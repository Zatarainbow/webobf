"""FastAPI-based Python obfuscation server (Tsunami OBF).

POST /obfuscate
    body: {
        "code": "<python source>",
        "more_obf": true,                 # optional
        "anti_requests": false            # optional (inject anti-sniffer snippet)
    }
    response: {"code": "<obfuscated python source>"}

Notes:
- No use of `compile()` or `marshal` anywhere in the pipeline.
- All obfuscation is done at the AST/source level, then the final source
  is compressed (zlib + bz2 + base64.a85) and wrapped in an `exec(...)` call.
"""

import ast
import base64
import bz2
import random
import secrets
import string
import sys
import zlib

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

sys.setrecursionlimit(500_000)


# --------------------------------------------------------------------------- #
# Random identifier helpers                                                   #
# --------------------------------------------------------------------------- #
def _rd():
    return "".join(random.sample([chr(i) for i in range(97, 123)], k=5))


def _rd1():
    return "".join(random.sample([chr(i) for i in range(97, 123)], k=1))


# Limit to 0x4E00..0x9FA5 which is valid as an identifier across all supported
# Python versions (older Pythons ship older Unicode tables).
_CJK_CHARS = [chr(i) for i in range(0x4E00, 0x9FA5)]


def rd():
    return ''.join(random.choices(_CJK_CHARS, k=3))


def rd4():
    return ''.join(random.choices(_CJK_CHARS, k=5))


def rd2():
    return ''.join(random.choices(_CJK_CHARS, k=4))


def randomint():
    return "".join(random.sample([str(i) for i in range(1, 20)], k=2))


_memoryerror = rd()
_eval = 'eval'


# --------------------------------------------------------------------------- #
# Control-flow obfuscation (AST)                                              #
# --------------------------------------------------------------------------- #
def random_match_case():
    var1 = ast.Constant(value=rd(), kind=None)
    var2 = ast.Constant(value=rd(), kind=None)
    return ast.Match(
        subject=ast.Compare(left=var1, ops=[ast.Eq()], comparators=[var2]),
        cases=[
            ast.match_case(
                pattern=ast.MatchValue(value=ast.Constant(value=True, kind=None)),
                body=[ast.Assign(
                    lineno=0, col_offset=0,
                    targets=[],
                    value=[ast.Raise(exc=ast.Call(
                        func=ast.Name(id=_memoryerror, ctx=ast.Load()),
                        args=[], keywords=[],
                    ))],
                )],
            ),
            ast.match_case(
                pattern=ast.MatchValue(value=ast.Constant(value=False, kind=None)),
                body=[
                    ast.Assign(
                        lineno=0, col_offset=0,
                        targets=[ast.Name(id=rd(), ctx=ast.Store())],
                        value=ast.Constant(value=[[True], [False]], kind=None),
                    ),
                    ast.Expr(
                        lineno=0, col_offset=0,
                        value=ast.Call(
                            func=ast.Name(id="str", ctx=ast.Load()),
                            args=[ast.Constant(value=[rd()], kind=None)],
                            keywords=[],
                        ),
                    ),
                ],
            ),
        ],
    )


def _moreobf(tree):
    def junk(en, max_value):
        cases = []
        line = max_value + 1
        for _ in range(random.randint(1, 5)):
            case_name = "__" + rd()
            cases.append(
                ast.If(
                    test=ast.Compare(
                        left=ast.Subscript(
                            value=ast.Attribute(value=ast.Name(id=en), attr='args'),
                            slice=ast.Constant(value=0),
                        ),
                        ops=[ast.Eq()],
                        comparators=[ast.Constant(value=line)],
                    ),
                    body=[ast.Assign(
                        targets=[ast.Name(id=case_name)],
                        value=ast.Constant(value=random.randint(0xFFFFF, 0xFFFFFFFFFFFF)),
                        lineno=None,
                    )],
                    orelse=[],
                )
            )
            line += 1
        return cases

    def HAHAA(base_lineno, n=5):
        out = []
        for i in range(n):
            lineno = base_lineno + i + 1
            var_name = "__" + rd() + "__"
            out.append(
                ast.Assign(
                    targets=[ast.Name(id=var_name, ctx=ast.Store(), lineno=lineno)],
                    value=ast.Constant(value=rd(), lineno=lineno),
                    lineno=lineno,
                )
            )
        return out

    def bl(body):
        var = "__" + rd()
        en = "__" + rd()
        tb = [
            ast.AugAssign(
                target=ast.Name(id=var),
                op=ast.Add(),
                value=ast.Constant(value=1),
            ),
            ast.Try(
                body=[ast.Raise(
                    exc=ast.Call(
                        func=ast.Name(id=_memoryerror),
                        args=[ast.Name(id=var)],
                        keywords=[],
                    ),
                )],
                handlers=[ast.ExceptHandler(
                    type=ast.Name(id=_memoryerror),
                    name=en,
                    body=[],
                )],
                orelse=[],
                finalbody=[],
            ),
        ]

        for i in body:
            tb[1].handlers[0].body.append(
                ast.If(
                    test=ast.Compare(
                        left=ast.Subscript(
                            value=ast.Attribute(value=ast.Name(id=en), attr='args'),
                            slice=ast.Constant(value=0),
                        ),
                        ops=[ast.Eq()],
                        comparators=[ast.Constant(value=1)],
                    ),
                    body=[i],
                    orelse=[],
                )
            )

        tb[1].handlers[0].body.extend(junk(en, len(body) + 1))
        tb[1].handlers[0].body.extend(HAHAA(base_lineno=100))
        node = ast.Assign(
            targets=[ast.Name(id=var)],
            value=ast.Constant(value=0),
            lineno=None,
        )
        return [node] + tb

    def _bl(node):
        olb = node.body
        var = rd()
        en = rd()
        tb = [
            ast.AugAssign(
                target=ast.Name(id=var),
                op=ast.Add(),
                value=ast.Constant(value=1),
            ),
            ast.Try(
                body=[ast.Raise(
                    exc=ast.Call(
                        func=ast.Name(id=_memoryerror),
                        args=[ast.Name(id=var)],
                        keywords=[],
                    ),
                )],
                handlers=[ast.ExceptHandler(
                    type=ast.Name(id=_memoryerror),
                    name=en,
                    body=[],
                )],
                orelse=[],
                finalbody=[],
            ),
        ]
        for i in olb:
            tb[1].handlers[0].body.append(
                ast.If(
                    test=ast.Compare(
                        left=ast.Subscript(
                            value=ast.Attribute(value=ast.Name(id=en), attr='args'),
                            slice=ast.Constant(value=0),
                        ),
                        ops=[ast.Eq()],
                        comparators=[ast.Constant(value=1)],
                    ),
                    body=[i],
                    orelse=[],
                )
            )
        tb[1].handlers[0].body.extend(junk(en, len(olb) + 1))
        node.body = [ast.Assign(
            targets=[ast.Name(id=var)],
            value=ast.Constant(value=0),
            lineno=None,
        )] + tb
        return node

    def on(node):
        if isinstance(node, ast.FunctionDef):
            return _bl(node)
        return node

    nb = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            nb.append(on(node))
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            nb.extend(bl([node]))
        elif isinstance(node, ast.Expr):
            nb.extend(bl([node]))
        else:
            nb.append(node)
    tree.body = nb
    return tree


def __moreobf(x):
    return ast.unparse(_moreobf(ast.parse(x)))


# --------------------------------------------------------------------------- #
# String / int / f-string obfuscation                                         #
# --------------------------------------------------------------------------- #
__punctuation_an_toan__ = string.punctuation.replace('"', '').replace('\\', '')
__cothenoilangau__ = (
    string.ascii_lowercase
    + string.digits
    + string.ascii_uppercase
    + string.hexdigits
    + __punctuation_an_toan__
)


def obfstr(__ngauchua__):
    if not __ngauchua__:
        return '""'
    __ngauvai__ = __ngauchua__.encode('utf-8').hex()
    __ngauvcl__ = ''.join(
        secrets.choice(__cothenoilangau__) for _ in range(len(__ngauvai__))
    )
    __core__ = "".join(j + p for j, p in zip(__ngauvcl__, __ngauvai__))
    __cothethoi__ = zlib.compress(__core__.encode())
    return f'_run(__import__("zlib").decompress({repr(__cothethoi__)} ))'


def obfint(v):
    if isinstance(v, bool):
        return repr(v)
    return str(v)


def obffloat(v):
    return f"float('{v}')"


def fm(joined: ast.JoinedStr) -> ast.Call:
    fmt_str = ""
    args = []
    arg_counter = 0
    for val in joined.values:
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            safe = val.value.replace("{", "{{").replace("}", "}}")
            fmt_str += safe
        elif isinstance(val, ast.FormattedValue):
            value_expr = val.value
            if isinstance(value_expr, ast.Constant) and isinstance(value_expr.value, str):
                value_expr = ast.parse(obfstr(value_expr.value)).body[0].value
            args.append(value_expr)
            value_index = arg_counter
            arg_counter += 1
            fmt_str_part = "{" + str(value_index)
            if val.format_spec:
                fmt_str_part += ":"
                if isinstance(val.format_spec, ast.JoinedStr):
                    spec_nodes = val.format_spec.values
                else:
                    spec_nodes = [val.format_spec]
                spec_str_parts = []
                for part in spec_nodes:
                    if isinstance(part, ast.Constant):
                        spec_str_parts.append(part.value)
                    elif isinstance(part, ast.FormattedValue):
                        spec_expr = part.value
                        if isinstance(spec_expr, ast.Constant) and isinstance(spec_expr.value, str):
                            spec_expr = ast.parse(obfstr(spec_expr.value)).body[0].value
                        args.append(spec_expr)
                        spec_index = arg_counter
                        arg_counter += 1
                        spec_str_parts.append("{" + str(spec_index) + "}")
                fmt_str_part += "".join(spec_str_parts)
            fmt_str_part += "}"
            fmt_str += fmt_str_part
    fmt_str_obf_ast = ast.parse(obfstr(fmt_str)).body[0].value
    return ast.Call(
        func=ast.Attribute(value=fmt_str_obf_ast, attr="format", ctx=ast.Load()),
        args=args,
        keywords=[],
    )


def obfuscate(node):
    for i in ast.walk(node):
        if isinstance(i, (ast.Global, ast.Nonlocal)):
            continue
        for field, value in ast.iter_fields(i):
            if isinstance(value, list):
                new_list = []
                for item in value:
                    if isinstance(item, ast.Constant):
                        if isinstance(item.value, bool):
                            new_list.append(item)
                        elif isinstance(item.value, str):
                            new_list.append(ast.parse(obfstr(item.value)).body[0].value)
                        else:
                            new_list.append(item)
                    elif isinstance(item, ast.JoinedStr):
                        new_list.append(fm(item))
                    else:
                        new_list.append(item)
                setattr(i, field, new_list)

            elif isinstance(value, ast.Constant):
                if isinstance(value.value, bool):
                    continue
                elif isinstance(value.value, str):
                    if field in {"id", "arg", "attr", "format_spec"}:
                        continue
                    if value.value.replace(".", "").replace("<", "").replace(">", "").replace("^", "").isdigit():
                        continue
                    if value.value in {"pi", "number", "width", "format_spec"}:
                        continue
                    setattr(i, field, ast.parse(obfstr(value.value)).body[0].value)
                elif isinstance(value.value, int):
                    setattr(i, field, ast.parse(obfint(value.value)).body[0].value)

            elif isinstance(value, ast.JoinedStr):
                setattr(i, field, fm(value))


# --------------------------------------------------------------------------- #
# Try/except wrapping of function bodies                                      #
# --------------------------------------------------------------------------- #
def _syntax(x):
    def z(statement):
        return ast.Try(
            body=[ast.parse(f"{_eval}('0/0')")],
            handlers=[ast.ExceptHandler(
                type=ast.Name(id='ZeroDivisionError', ctx=ast.Load()),
                name=None,
                body=[statement],
            )],
            orelse=[ast.Pass()],
            finalbody=[ast.parse("str(100)")],
        )

    def v(node):
        if node.name:
            for statement in node.body:
                wrapped = ast.Try(
                    body=[
                        ast.parse(f"{_eval}('0/0')"),
                        ast.parse(
                            f"""if "ngocuyen" == "deptrai":{rd()},{rd()},{rd()},{rd()}\nelse:pass"""
                        ),
                    ],
                    handlers=[ast.ExceptHandler(
                        type=ast.Name(id='ZeroDivisionError', ctx=ast.Load()),
                        name=None,
                        body=[z(statement)],
                    )],
                    orelse=[],
                    finalbody=[],
                )
                node.body[node.body.index(statement)] = wrapped
            return node

    tree = ast.parse(x)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            v(node)
    return ast.unparse(tree)


# --------------------------------------------------------------------------- #
# Runtime helpers injected into the obfuscated output                         #
# --------------------------------------------------------------------------- #
jj = """


import sys
sys.setrecursionlimit(999999999)

def _run(__v1):
    try:
        if isinstance(__v1, bytes):
            __v1 = __v1.decode('utf-8')
        __v2 = __v1[1::2]
        __v3 = bytes.fromhex(__v2)
        return __v3.decode('utf-8')
    except Exception as e:
        return f"[err:{e}]"
"""

antiglobals = """

a = 'deptrai'
c = 'b = xautrai'

d = globals()
e = locals()
f = vars
g = dir
h = lambda: {k: v for k, v in d.items() if k.startswith('__')}
i = lambda: {k: v for k, v in e.items() if k.startswith('__')}
j = lambda o=None: i() if o is None else f(o)
k = lambda o=None: [n for n in g(o) if n.startswith('__')] if o else [n for n in g() if n.startswith('__')]
__import__('builtins').globals = h
__import__('builtins').locals = i
__import__('builtins').vars = j
__import__('builtins').dir = k
"""


def add(x):
    return f"""class {_memoryerror}(MemoryError):pass\n{jj}\n\n""" + x + antiglobals


# Optional: anti requests-sniffer snippet (no marshal / compile inside)
ANTI_REQUESTS_SNIPPET = r"""
import subprocess
import platform
def ___ok___ok___():
    if platform.system().lower() != 'windows':
        return
    __covekhacang__ = ['wireshark', 'httptoolkit', 'fiddler', 'charles', 'burp', 'tcpdump']
    try:
        output = subprocess.check_output('tasklist', shell=True, text=True)
    except Exception:
        return
    output = output.lower()
    for s in __covekhacang__:
        if s.lower() in output:
            raise MemoryError('bypass requests????')
___ok___ok___()
"""


# --------------------------------------------------------------------------- #
# Pipeline                                                                    #
# --------------------------------------------------------------------------- #
def _obf_to_tree(code: str):
    code = __moreobf(code)
    tree = ast.parse(code)
    ast.fix_missing_locations(tree)
    obfuscate(tree)
    return tree


def _pack_source(code: str) -> str:
    """Compress a python source string and wrap it in an exec(...) call.

    Uses only zlib / bz2 / base64.a85 - no marshal, no compile().
    """
    payload = zlib.compress(code.encode('utf-8'), level=9)
    payload = bz2.compress(payload)
    payload = base64.a85encode(payload)
    return (
        "exec("
        "__import__('zlib').decompress("
        "__import__('bz2').decompress("
        f"__import__('base64').a85decode({payload!r})"
        ")).decode('utf-8')"
        ")"
    )


def obfuscate_code(
    code: str,
    more_obf: bool = True,
    anti_requests: bool = False,
) -> str:
    header = ""
    if anti_requests:
        header += ANTI_REQUESTS_SNIPPET

    source = header + code

    tree = _obf_to_tree(source)
    unparsed = ast.unparse(tree)
    wrapped = _syntax(unparsed)
    final_src = add(wrapped)
    if more_obf:
        final_src = __moreobf(final_src)

    return _pack_source(final_src)


# --------------------------------------------------------------------------- #
# FastAPI                                                                     #
# --------------------------------------------------------------------------- #
class ObfRequest(BaseModel):
    code: str
    more_obf: bool = True
    anti_requests: bool = False


class ObfResponse(BaseModel):
    code: str


app = FastAPI(title="Tsunami OBF API", version="1.0.0")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/obfuscate", response_model=ObfResponse)
def obfuscate_endpoint(req: ObfRequest):
    if not req.code or not req.code.strip():
        raise HTTPException(status_code=400, detail="`code` must not be empty")
    try:
        out = obfuscate_code(
            req.code,
            more_obf=req.more_obf,
            anti_requests=req.anti_requests,
        )
    except SyntaxError as e:
        raise HTTPException(status_code=400, detail=f"Syntax error in input code: {e}")
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Obfuscation failed: {e}")
    return ObfResponse(code=out)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
