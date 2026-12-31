"""Missing flags on new or edited Python login cookies."""
import ast
import re


LOGIN = re.compile(r"(?:__(?:Host|Secure)-)?(?:session(?:[_-]?id)?|sid|login|auth|remember[_-]?me)", re.I)


def questions(fc):
    mod = fc.head_mod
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
        line, end = method.start_point[0] + 1, node.end_point[0] + 1
        # A deletion counts only between two lines of this call. Exclude the receiver in a chain.
        if fc.added_lines.isdisjoint(range(line, end + 1)) and fc.deleted_after.isdisjoint(range(line, end)):
            continue
        question = _question(mod._p.text(node.child_by_field_name("arguments")))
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
    age = options.get("max_age")
    if isinstance(age, ast.Constant) and age.value == 0:  # clearing the cookie
        return None
    missing = []
    for flags, reason in ((("secure",), "Secure to keep it off plain HTTP"),
                          (("httponly", "http_only"), "HttpOnly to keep page scripts from reading it")):
        values = [options[flag] for flag in flags if flag in options]
        if not values or all(isinstance(value, ast.Constant) and not value.value for value in values):
            missing.append(reason)
    if missing:
        return "Should this login cookie use %s?" % " and ".join(missing)
