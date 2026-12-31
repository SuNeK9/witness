"""Missing flags on newly added Python login cookies."""
import ast
import re


LOGIN = re.compile(r"(?:__(?:Host|Secure)-)?(?:session(?:[_-]?id)?|sid|login|auth|remember[_-]?me)", re.I)


def questions(source, added_lines):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "set_cookie"):
            continue
        options = {kw.arg: kw.value for kw in call.keywords}
        # Extra positional arguments and unpacked options can supply either flag.
        if len(call.args) > 2 or None in options or any(isinstance(a, ast.Starred) for a in call.args):
            continue
        name = call.args[0] if call.args else options.get("key", options.get("name"))
        if not (isinstance(name, ast.Constant) and isinstance(name.value, str) and LOGIN.fullmatch(name.value)):
            continue
        if call.func.end_lineno not in added_lines and name.lineno not in added_lines:
            continue
        age = options.get("max_age")
        if isinstance(age, ast.Constant) and age.value == 0:  # clearing the cookie
            continue
        missing = []
        for flag, reason in (("secure", "Secure to keep it off plain HTTP"),
                             ("httponly", "HttpOnly to keep page scripts from reading it")):
            value = options.get(flag)
            if value is None or isinstance(value, ast.Constant) and not value.value:
                missing.append(reason)
        if missing:
            yield call.lineno, "Should this login cookie use %s?" % " and ".join(missing)
