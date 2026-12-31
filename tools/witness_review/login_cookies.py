"""Missing flags on new or edited Python login cookies."""
import ast
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


LOGIN = re.compile(r"(?:__(?:Host|Secure)-)?(?:session(?:[_-]?id)?|sid|login|auth|remember[_-]?me|"
                   r"(?:access|refresh|auth|session)_token|jwt)", re.I)


def _clears_cookie(options):
    """Max-Age takes precedence. http.cookies reads integer expires as seconds from now."""
    age = options.get("max_age")
    has_age = age is not None and not (isinstance(age, ast.Constant) and age.value is None)
    node = age if has_age else options.get("expires")
    if not isinstance(node, (ast.Constant, ast.UnaryOp)):
        return False
    try:
        value = ast.literal_eval(node)
        # Like http.cookies, include bool with int. A float expires isn't formatted as a date.
        if isinstance(value, int) or (has_age and isinstance(value, float)):
            return value <= 0
        if not has_age and isinstance(value, str):
            date = parsedate_to_datetime(value)
            return date.tzinfo is not None and date <= datetime.now(timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return False
    return False


def _calls(mod):
    if not mod or not mod.parsed:
        return
    todo = [mod._tree.root_node]
    while todo:
        node = todo.pop()
        todo.extend(reversed(node.named_children))
        if node.type != "call" or node.has_error:
            continue
        func = node.child_by_field_name("function")
        method = func.child_by_field_name("attribute") if func.type == "attribute" else None
        if not method or mod._p.text(method) != "set_cookie":
            continue
        yield method.start_point[0] + 1, node, mod._p.text(node).replace("\r\n", "\n")


def _matching_lines(fc):
    """The lines outside the diff pair up in order, even when a call straddles a hunk."""
    removed = {n for n, _ in fc.removed}
    base = (n for n, _ in enumerate(fc.base.splitlines(), 1) if n not in removed)
    head = (n for n, _ in enumerate(fc.head.splitlines(), 1) if n not in fc.added_lines)
    return dict(zip(head, base))


def questions(fc):
    old = {(line, source) for line, _, source in _calls(fc.base_mod)}
    to_base = _matching_lines(fc) if old and fc.head else {}
    for line, node, source in _calls(fc.head_mod):
        end = node.end_point[0] + 1
        # A deletion counts only between two lines of this call. Exclude the receiver in a chain.
        if fc.added_lines.isdisjoint(range(line, end + 1)) and fc.deleted_after.isdisjoint(range(line, end)):
            continue
        # Adjacent calls can share an opening or closing line in the diff. A surviving line
        # at the same offset in an identical base call identifies the unchanged copy.
        if any((to_base[n] - (n - line), source) in old for n in range(line, end + 1) if n in to_base):
            continue
        question = _question(fc.head_mod._p.text(node.child_by_field_name("arguments")))
        if question:
            yield line, question


def _question(args):
    """Let Python handle literal spelling, positional arguments and unpacking."""
    try:
        call = ast.parse("set_cookie" + args, mode="eval").body
    except (SyntaxError, ValueError, RecursionError):
        return None
    options = {kw.arg: kw.value for kw in call.keywords}
    # Extra positional arguments and unpacked options can supply either flag.
    if len(call.args) > 2 or None in options or any(isinstance(a, ast.Starred) for a in call.args):
        return None
    name = call.args[0] if call.args else options.get("key", options.get("name"))
    if not (isinstance(name, ast.Constant) and isinstance(name.value, str) and LOGIN.fullmatch(name.value)):
        return None
    if _clears_cookie(options):
        return None
    missing = []
    for flags, reason in ((("secure",), "Secure to keep it off plain HTTP"),
                          (("httponly", "http_only"), "HttpOnly to keep page scripts from reading it")):
        values = [options[flag] for flag in flags if flag in options]
        if not values or all(isinstance(value, ast.Constant) and not value.value for value in values):
            missing.append(reason)
    if missing:
        return "Should this login cookie use %s?" % " and ".join(missing)
