import ast
import io
import re
import time
import math
from typing import List

try:
    from backend.schemas import VulnerabilityDetail
except ImportError:
    from dataclasses import dataclass
    @dataclass
    class VulnerabilityDetail:
        flaw_type: str
        line_number: int
        severity_level: str
        vulnerability_description: str
        remediation_patch: str

# ── Entropy helper ────────────────────────────────────────────────────────────
def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())

# ── Patterns ──────────────────────────────────────────────────────────────────
_SECRET_PATTERNS = re.compile(
    r"(secret|password|passwd|pwd|api[_\-]?key|token|auth|credential|"
    r"private[_\-]?key|access[_\-]?key|aws[_\-]?secret|jwt[_\-]?key|"
    r"client[_\-]?secret)",
    re.IGNORECASE,
)

_ROUTE_DECORATORS = {
    "route", "get", "post", "put", "patch", "delete", "head", "options", "api_route"
}

_AUTH_KEYWORDS = re.compile(
    r"(auth|login|require|permission|token|depend|security|protect|jwt|"
    r"oauth|current_user|verify|admin|scope|bearer|scheme|session|header|"
    r"role|credential|principal|identity|guard|policy|claim|access)",
    re.IGNORECASE,
)

# A separate, narrower pattern used ONLY for matching bare parameter names.
# Excludes generic words like "user" or "id" which appear constantly in
# harmless params like user_id, account_id etc. and would otherwise cause
# false positives (e.g. user_id being mistaken for an auth dependency).
_AUTH_PARAM_NAME_PATTERNS = re.compile(
    r"^(current_user|auth|token|jwt|bearer|session|credential|principal)$",
    re.IGNORECASE,
)

_XSS_DANGEROUS_PATTERNS = re.compile(
    r"(Markup|mark_safe|HTMLResponse|render_template_string)",
    re.IGNORECASE,
)

_VALUE_PATTERNS = re.compile(
    r"(AKIA[A-Z0-9]{16}"                 # AWS Access Key
    r"|eyJ[a-zA-Z0-9_-]{10,}"             # JWT token
    r"|gh[pousr]_[A-Za-z0-9]{36}"         # GitHub token
    r"|sk-[a-zA-Z0-9]{32,}"               # OpenAI / Stripe secret
    r"|[a-f0-9]{32,})"                    # Generic hex secret
)

_PATH_PARAM_PATTERNS = re.compile(
    r"^(user_id|account_id|order_id|profile_id|customer_id|record_id|"
    r"resource_id|doc_id|file_id|item_id|post_id|comment_id|id|pk|uid|"
    r"oid|rid|fid|pid|cid|mid|tid|sid)$",
    re.IGNORECASE,
)

_OWNERSHIP_CHECK_PATTERNS = re.compile(
    r"(current_user\.(id|user_id|account_id)|"
    r"token\.(id|sub|user_id)|"
    r"payload\.(id|sub|user_id)|"
    r"raise HTTPException|"
    r"403|forbidden|unauthorized|"
    r"== user_id|== account_id|== id|"
    r"!= user_id|!= account_id|!= id|"
    r"verify_ownership|check_ownership|assert_owner|"
    r"validate_access|authorize_resource)",
    re.IGNORECASE,
)

_HTML_TAG_HINT = re.compile(r"<[a-z]+", re.IGNORECASE)

_SENSITIVE_ENDPOINTS = re.compile(
    r"(login|signin|sign-in|register|signup|sign-up|forgot.?password|"
    r"reset.?password|verify|payment|checkout|charge|subscribe|"
    r"auth|token|refresh|2fa|otp|mfa)",
    re.IGNORECASE,
)

_RATE_LIMIT_PATTERNS = re.compile(
    r"(limiter|ratelimit|rate_limit|throttle|slowapi|limits|"
    r"RateLimiter|Throttle|limit\(|@limiter|bottleneck|upstash)",
    re.IGNORECASE,
)

_IMPORTED_AUTH_NAMES: set = set()


# ── Main scanner ──────────────────────────────────────────────────────────────
class SecurityScanner(ast.NodeVisitor):

    def __init__(self) -> None:
        self.findings: List[VulnerabilityDetail] = []
        self._unsafe_vars: set = set()                     # vars holding unsafe SQL strings
        self._unsafe_returning_functions: set = set()       # functions that RETURN unsafe SQL
        self._unsafe_secret_returning_functions: set = set()  # functions that RETURN secrets
        self._unsafe_html_returning_functions: set = set()  # functions that RETURN unsafe HTML

    # ── Pass 0 — catalog helper functions BEFORE scanning call sites ────────
    def visit_Module(self, node: ast.Module) -> None:
        """
        First pass: walk every function definition in the file and record
        which ones return unsafe SQL, unsafe secrets, or unsafe HTML.
        This catalog is then used by visit_Assign / visit_Return / visit_Call
        to catch taint that flows THROUGH a helper function call — e.g.

            def build_query(uid):
                return f"SELECT * FROM users WHERE id = {uid}"

            sql = build_query(user_id)   # <- now correctly flagged
            cursor.execute(sql)
        """
        for stmt in ast.walk(node):
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for inner in ast.walk(stmt):
                if not isinstance(inner, ast.Return) or inner.value is None:
                    continue
                val = inner.value

                # unsafe SQL string construction
                is_unsafe_sql = (
                    isinstance(val, ast.JoinedStr) or
                    (isinstance(val, ast.BinOp) and isinstance(val.op, (ast.Add, ast.Mod))) or
                    (isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute)
                     and val.func.attr == "format") or
                    (isinstance(val, ast.Name) and val.id in self._unsafe_vars)
                )
                if is_unsafe_sql:
                    self._unsafe_returning_functions.add(stmt.name)

                # unsafe secret literal returned directly
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    secret_str = val.value
                    if len(secret_str) >= 8 and (
                        _shannon_entropy(secret_str) > 3.0
                        or _VALUE_PATTERNS.search(secret_str)
                    ):
                        self._unsafe_secret_returning_functions.add(stmt.name)

                # unsafe HTML f-string returned directly
                if isinstance(val, ast.JoinedStr):
                    ret_src = ast.unparse(val)
                    if _HTML_TAG_HINT.search(ret_src):
                        self._unsafe_html_returning_functions.add(stmt.name)

        self.generic_visit(node)

    # ── SQL Injection ────────────────────────────────────────────────────────
    def visit_Call(self, node: ast.Call) -> None:
        """Detect database execute calls that embed dynamic strings."""
        is_execute_call = False

        if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
            is_execute_call = True
        elif isinstance(node.func, ast.Name) and node.func.id in ("execute", "executemany"):
            is_execute_call = True

        if is_execute_call and node.args:
            arg = node.args[0]
            is_unsafe = False
            desc = ""

            if isinstance(arg, ast.JoinedStr):
                is_unsafe = True
                desc = "f-string passed directly to execute() – vulnerability to injection."
            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                is_unsafe = True
                desc = "String concatenation (+) inside execute() – vulnerability to injection."
            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                is_unsafe = True
                desc = "Modulo (%) string formatting inside execute() – vulnerability to injection."
            elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
                is_unsafe = True
                desc = ".format() string evaluation inside execute() – vulnerability to injection."
            elif isinstance(arg, ast.Name) and arg.id in self._unsafe_vars:
                is_unsafe = True
                desc = (
                    f"Variable `{arg.id}` holding a dynamically built string "
                    "passed to execute() — SQL injection risk from earlier assignment."
                )

            if is_unsafe:
                self.findings.append(VulnerabilityDetail(
                    flaw_type="SQL_INJECTION",
                    line_number=node.lineno,
                    severity_level="HIGH",
                    vulnerability_description=desc,
                    remediation_patch='cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
                ))

        self.generic_visit(node)

    # ── Exposed Routes / Missing Auth ─────────────────────────────────────────
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Flag route-decorated functions that have no auth protection."""
        has_route = False
        has_auth = False

        for dec in node.decorator_list:
            dec_src = ast.unparse(dec)

            # Extract only the decorator name — never search its string arguments,
            # which is what prevents "/admin/delete" from falsely matching "admin".
            if isinstance(dec, ast.Call):
                decorator_name_only = ast.unparse(dec.func)
                func = dec.func
                decorator_method = (func.attr if isinstance(func, ast.Attribute) else
                                     func.id if isinstance(func, ast.Name) else "")
            elif isinstance(dec, ast.Attribute):
                decorator_name_only = dec_src
                decorator_method = dec.attr
            elif isinstance(dec, ast.Name):
                decorator_name_only = dec_src
                decorator_method = dec.id
            else:
                decorator_name_only = dec_src
                decorator_method = ""

            if decorator_method.lower() in _ROUTE_DECORATORS:
                has_route = True

            if _AUTH_KEYWORDS.search(decorator_name_only):
                has_auth = True

            if any(name in dec_src for name in _IMPORTED_AUTH_NAMES):
                has_auth = True

        for arg in node.args.args:
            if _AUTH_PARAM_NAME_PATTERNS.search(arg.arg):
                has_auth = True

        for default in node.args.defaults + [d for d in node.args.kw_defaults if d]:
            if _AUTH_KEYWORDS.search(ast.unparse(default)):
                has_auth = True

        # Heuristic: a call to a function whose NAME suggests it performs an
        # auth check (e.g. check_permissions(user)) is treated as auth present.
        # This is name-based, not semantic — it will miss unconventional names.
        if not has_auth:
            for call_node in ast.walk(node):
                if isinstance(call_node, ast.Call) and isinstance(call_node.func, ast.Name):
                    if _AUTH_KEYWORDS.search(call_node.func.id):
                        has_auth = True
                        break

        if has_route and not has_auth:
            self.findings.append(VulnerabilityDetail(
                flaw_type="MISSING_AUTH",
                line_number=node.lineno,
                severity_level="HIGH",
                vulnerability_description=(
                    f"Route handler `{node.name}` has no authentication "
                    "dependency or auth decorator – endpoint is publicly accessible."
                ),
                remediation_patch=(
                    f'from fastapi import Depends\n'
                    f'from app.auth import get_current_user\n\n'
                    f'@app.get("/your-route")\n'
                    f'def {node.name}(\n'
                    f'    current_user=Depends(get_current_user),  # enforces auth\n'
                    f'):\n'
                    f'    ...'
                ),
            ))

        self._check_bola(node)
        self._check_rate_limit(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _check_rate_limit(self, node: ast.FunctionDef) -> None:
        """
        Flag sensitive endpoints (login, payment, password reset, etc.) that
        have no rate-limiting decorator or middleware present. This does not
        check non-sensitive routes — rate limiting everything would be noise;
        the value is catching brute-force-able auth/payment endpoints.
        """
        has_route = False
        route_path = ""

        for dec in node.decorator_list:
            dec_src = ast.unparse(dec)

            if isinstance(dec, ast.Call):
                func = dec.func
                name = (func.attr if isinstance(func, ast.Attribute) else
                        func.id if isinstance(func, ast.Name) else "")
            elif isinstance(dec, ast.Attribute):
                name = dec.attr
            elif isinstance(dec, ast.Name):
                name = dec.id
            else:
                name = ""

            if name.lower() in _ROUTE_DECORATORS:
                has_route = True
                if isinstance(dec, ast.Call) and dec.args:
                    if isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_path = dec.args[0].value

            # if a rate-limit decorator is already present anywhere — safe, stop checking
            if _RATE_LIMIT_PATTERNS.search(dec_src):
                return

        if not has_route:
            return

        if not _SENSITIVE_ENDPOINTS.search(route_path):
            return

        body_src = ast.unparse(node)
        if _RATE_LIMIT_PATTERNS.search(body_src):
            return

        self.findings.append(VulnerabilityDetail(
            flaw_type="MISSING_RATE_LIMIT",
            line_number=node.lineno,
            severity_level="MEDIUM",
            vulnerability_description=(
                f"Sensitive endpoint `{route_path}` on handler `{node.name}` "
                "has no rate limiting — vulnerable to brute force and credential stuffing."
            ),
            remediation_patch=(
                "from slowapi import Limiter\n"
                "from slowapi.util import get_remote_address\n\n"
                "limiter = Limiter(key_func=get_remote_address)\n\n"
                f"@app.post(\"{route_path}\")\n"
                f"@limiter.limit(\"5/minute\")\n"
                f"def {node.name}(request: Request):\n"
                f"    ..."
            ),
        ))

    def _check_bola(self, node: ast.FunctionDef) -> None:
        """
        Detect Broken Object Level Authorization (BOLA/IDOR).
        Flags route handlers that accept an object-level ID parameter
        but never verify the authenticated user owns that resource.
        """
        has_route = False
        has_auth = False
        for dec in node.decorator_list:
            dec_src = ast.unparse(dec)
            name = ""
            if isinstance(dec, ast.Call):
                func = dec.func
                name = (func.attr if isinstance(func, ast.Attribute) else
                        func.id if isinstance(func, ast.Name) else "")
            elif isinstance(dec, ast.Attribute):
                name = dec.attr
            elif isinstance(dec, ast.Name):
                name = dec.id
            if name.lower() in _ROUTE_DECORATORS:
                has_route = True
            if isinstance(dec, ast.Call):
                if _AUTH_KEYWORDS.search(ast.unparse(dec.func)):
                    has_auth = True
            elif _AUTH_KEYWORDS.search(name):
                has_auth = True

        if not has_route:
            return

        suspicious_params = []
        for arg in node.args.args:
            if _AUTH_PARAM_NAME_PATTERNS.search(arg.arg):
                has_auth = True
            if _PATH_PARAM_PATTERNS.match(arg.arg) and arg.arg not in ("self",):
                suspicious_params.append(arg.arg)

        for default in node.args.defaults + node.args.kw_defaults:
            if default and _AUTH_KEYWORDS.search(ast.unparse(default)):
                has_auth = True

        if not has_auth:
            return
        if not suspicious_params:
            return

        body_src = ast.unparse(node)
        if not _OWNERSHIP_CHECK_PATTERNS.search(body_src):
            for param in suspicious_params:
                self.findings.append(VulnerabilityDetail(
                    flaw_type="BOLA_IDOR",
                    line_number=node.lineno,
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Route handler `{node.name}` accepts `{param}` but never "
                        "verifies the authenticated user owns that resource. "
                        "Any authenticated user can access any other user's data "
                        "by manipulating this parameter."
                    ),
                    remediation_patch=(
                        f"@app.get(\"/resource/{{{param}}}\")\n"
                        f"def {node.name}(\n"
                        f"    {param}: int,\n"
                        f"    current_user=Depends(get_current_user),\n"
                        f"):\n"
                        f"    if current_user.id != {param}:\n"
                        f"        raise HTTPException(status_code=403, detail=\"Forbidden\")\n"
                        f"    # safe to proceed\n"
                        f"    return db.query(\"SELECT * FROM resource WHERE id = %s\", ({param},))"
                    ),
                ))

    # ── Hardcoded Secrets + SQL/Secret taint propagation through assignment ──
    def visit_Assign(self, node: ast.Assign) -> None:
        """
        Flags direct hardcoded secrets, AND propagates taint when a variable
        is assigned the return value of a function we already know (from the
        Pass-0 catalog) returns unsafe SQL or an unsafe secret.
        """

        def get_assigned_names(target_node):
            if isinstance(target_node, ast.Name):
                return [target_node.id]
            if isinstance(target_node, ast.Attribute):
                return [target_node.attr]
            if isinstance(target_node, (ast.Tuple, ast.List)):
                names = []
                for element in target_node.elts:
                    names.extend(get_assigned_names(element))
                return names
            return []

        targets = []
        for t in node.targets:
            targets.extend(get_assigned_names(t))

        val = node.value

        # ── SQL taint tracking (direct construction OR via helper function) ──
        is_unsafe_sql = (
            isinstance(val, ast.JoinedStr) or
            (isinstance(val, ast.BinOp) and isinstance(val.op, ast.Add)) or
            (isinstance(val, ast.BinOp) and isinstance(val.op, ast.Mod)) or
            (isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute)
             and val.func.attr == "format") or
            (isinstance(val, ast.Call) and isinstance(val.func, ast.Name)
             and val.func.id in self._unsafe_returning_functions)
        )

        for target_name in targets:
            if is_unsafe_sql:
                self._unsafe_vars.add(target_name)
            else:
                self._unsafe_vars.discard(target_name)

        # ── Secret taint tracking via helper function call ──────────────────
        # e.g. config_value = get_secret()  <- flagged even though "config_value"
        # doesn't match _SECRET_PATTERNS by name, because we know get_secret()
        # returns a high-entropy/known-format secret from the Pass-0 catalog.
        if (isinstance(val, ast.Call) and isinstance(val.func, ast.Name)
                and val.func.id in self._unsafe_secret_returning_functions):
            self.findings.append(VulnerabilityDetail(
                flaw_type="HARDCODED_SECRET",
                line_number=node.lineno,
                severity_level="HIGH",
                vulnerability_description=(
                    f"Variable `{', '.join(targets)}` is assigned the return value of "
                    f"`{val.func.id}()`, which returns a hardcoded secret literal."
                ),
                remediation_patch=(
                    f"import os\n"
                    f"def {val.func.id}():\n"
                    f"    return os.getenv(\"{val.func.id.upper()}\")"
                ),
            ))

        # ── Direct hardcoded secrets (existing logic, unchanged) ────────────
        has_secret_name = any(_SECRET_PATTERNS.search(name) for name in targets)

        values_to_check = []
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            values_to_check.append(node.value.value)
        elif isinstance(node.value, (ast.Tuple, ast.List)):
            for elt in node.value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    values_to_check.append(elt.value)

        for secret_str in values_to_check:
            if len(secret_str) >= 8 and (
                _shannon_entropy(secret_str) > 3.0
                or _VALUE_PATTERNS.search(secret_str)
            ):
                if has_secret_name:
                    self.findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=node.lineno,
                        severity_level="HIGH",
                        vulnerability_description=(
                            f"Variable `{'`, `'.join(targets)}` looks like a credential "
                            "and holds a high-entropy string."
                        ),
                        remediation_patch=(
                            f"import os\n"
                            f"{''.join(targets)} = os.getenv(\"{''.join(targets).upper()}\")"
                        ),
                    ))
                    break

        self.generic_visit(node)

    # ── XSS (direct returns AND taint through helper function calls) ────────
    def _check_xss(self, node: ast.Return) -> None:
        """Detect XSS vulnerabilities in returned HTML responses."""
        if node.value is None:
            return
        ret_src = ast.unparse(node.value)

        if isinstance(node.value, ast.JoinedStr) and _HTML_TAG_HINT.search(ret_src):
            self.findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=node.lineno,
                severity_level="HIGH",
                vulnerability_description=(
                    "f-string containing HTML tags returned directly — "
                    "user input embedded in HTML without sanitization is an XSS vector."
                ),
                remediation_patch=(
                    "from markupsafe import escape\n\n"
                    "return f'<h1>Hello {escape(name)}</h1>'"
                ),
            ))

        elif (isinstance(node.value, ast.Call) and
              isinstance(node.value.func, ast.Name) and
              node.value.func.id == "HTMLResponse"):
            if node.value.args and isinstance(node.value.args[0], ast.JoinedStr):
                self.findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=node.lineno,
                    severity_level="HIGH",
                    vulnerability_description=(
                        "HTMLResponse wrapping an f-string — "
                        "unescaped user input in HTML response is an XSS vector."
                    ),
                    remediation_patch=(
                        "from markupsafe import escape\n\n"
                        "return HTMLResponse(f'<p>Results for: {escape(q)}</p>')"
                    ),
                ))

        elif _XSS_DANGEROUS_PATTERNS.search(ret_src):
            if any(isinstance(n, ast.Name) for n in ast.walk(node.value)):
                self.findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=node.lineno,
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Use of `{_XSS_DANGEROUS_PATTERNS.search(ret_src).group()}` "
                        "bypasses framework autoescaping — potential XSS if wrapping user input."
                    ),
                    remediation_patch=(
                        "# Only use Markup/mark_safe on trusted, static strings\n"
                        "from markupsafe import escape\n"
                        "safe_output = escape(user_input)"
                    ),
                ))

        # NEW — taint through helper function: return render_greeting(name)
        elif (isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
              and node.value.func.id in self._unsafe_html_returning_functions):
            self.findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=node.lineno,
                severity_level="HIGH",
                vulnerability_description=(
                    f"Return value of `{node.value.func.id}()` contains unescaped HTML "
                    "built from an f-string — XSS risk propagated through a helper function."
                ),
                remediation_patch=(
                    "from markupsafe import escape\n\n"
                    f"def {node.value.func.id}(name):\n"
                    "    return f'<h1>Hello {escape(name)}</h1>'"
                ),
            ))

    def visit_Return(self, node: ast.Return) -> None:
        self._check_xss(node)
        self.generic_visit(node)

    # ── Hardcoded Secrets — dict values ──────────────────────────────────────
    def visit_Dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                if _SECRET_PATTERNS.search(key.value):
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        if len(value.value) >= 8 and (
                            _shannon_entropy(value.value) > 3.0
                            or _VALUE_PATTERNS.search(value.value)
                        ):
                            self.findings.append(VulnerabilityDetail(
                                flaw_type="HARDCODED_SECRET",
                                line_number=node.lineno,
                                severity_level="HIGH",
                                vulnerability_description=(
                                    f"Dictionary key `{key.value}` contains a hardcoded secret value."
                                ),
                                remediation_patch=(
                                    f'config = {{\n'
                                    f'    "{key.value}": os.getenv("{key.value.upper()}"),\n'
                                    f'}}'
                                ),
                            ))
        self.generic_visit(node)

    # ── Hardcoded Secrets — keyword arguments ────────────────────────────────
    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg and _SECRET_PATTERNS.search(node.arg):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                secret_str = node.value.value
                if len(secret_str) >= 8 and (
                    _shannon_entropy(secret_str) > 3.0
                    or _VALUE_PATTERNS.search(secret_str)
                ):
                    self.findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=node.lineno,
                        severity_level="HIGH",
                        vulnerability_description=(
                            f"Keyword argument `{node.arg}` contains a hardcoded secret value."
                        ),
                        remediation_patch=(
                            f'# Pass via environment variable instead\n'
                            f'{node.arg}=os.getenv("{node.arg.upper()}")'
                        ),
                    ))
        self.generic_visit(node)

    # ── Cross-file-style import tracking (best-effort, same file only) ──────
    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and _AUTH_KEYWORDS.search(node.module):
            for alias in node.names:
                name = alias.asname or alias.name
                _IMPORTED_AUTH_NAMES.add(name)
        self.generic_visit(node)


def run_scan(source_code: str) -> tuple[List[VulnerabilityDetail], float]:
    start = time.perf_counter()
    stream = io.StringIO(source_code)
    raw = stream.read()
    stream.close()

    try:
        tree = ast.parse(raw)
    except SyntaxError as exc:
        _non_python_hints = re.compile(
            r"(IDENTIFICATION DIVISION|PROGRAM-ID|"
            r"<\?php|echo\s+\"|namespace\s+\w+;|"
            r"#include\s*<|int\s+main\s*\(|"
            r"def\s+\w+\s*\(.*\)\s*do|end\s*$|"
            r"SELECT\s+\*\s+FROM|CREATE\s+TABLE)",
            re.IGNORECASE | re.MULTILINE
        )
        if _non_python_hints.search(raw):
            return ([
                VulnerabilityDetail(
                    flaw_type="UNSUPPORTED_LANGUAGE",
                    line_number=0,
                    severity_level="LOW",
                    vulnerability_description=(
                        "Sorry.. The current Scope of the project is only limited to "
                        "Python, Go, Rust, Java and JavaScript."
                    ),
                    remediation_patch=(
                        "Select the correct language from the dropdown "
                        "or switch to a supported language."
                    ),
                )
            ], (time.perf_counter() - start) * 1000)

        return ([
            VulnerabilityDetail(
                flaw_type="PARSE_ERROR",
                line_number=exc.lineno or 0,
                severity_level="LOW",
                vulnerability_description=f"SyntaxError: {exc.msg}",
                remediation_patch="Fix the syntax error before scanning.",
            )
        ], (time.perf_counter() - start) * 1000)

    scanner = SecurityScanner()
    scanner.visit(tree)

    duration_ms = (time.perf_counter() - start) * 1000
    return scanner.findings, duration_ms