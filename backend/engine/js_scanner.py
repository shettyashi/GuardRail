"""
GuardRail AI – JavaScript/TypeScript Security Scanner
Uses esprima to build a real AST (ESTree spec) and walks it recursively —
same structural approach as the Python ast.NodeVisitor scanner, instead of
line-by-line regex matching.
"""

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

try:
    import esprima
except ImportError:
    esprima = None


# ── Patterns ──────────────────────────────────────────────────────────────────

_SECRET_NAME_PATTERNS = re.compile(
    r"(secret|password|passwd|pwd|api[_]?key|token|auth|credential|"
    r"private[_]?key|access[_]?key|aws[_]?secret|jwt[_]?key|client[_]?secret)",
    re.IGNORECASE,
)

_VALUE_PATTERNS = re.compile(
    r"(AKIA[A-Z0-9]{16}"
    r"|eyJ[a-zA-Z0-9_-]{10,}"
    r"|gh[pousr]_[A-Za-z0-9]{36}"
    r"|sk-[a-zA-Z0-9]{32,}"
    r"|[a-f0-9]{32,})"
)

# Only matched against function/method NAMES — never against string literal
# arguments (like URL paths) to avoid the "/admin/delete" false positive.
_AUTH_KEYWORDS = re.compile(
    r"(auth|login|require|permission|token|depend|security|protect|jwt|"
    r"oauth|currentuser|verify|scope|bearer|scheme|session|header|"
    r"role|credential|principal|identity|user|guard|policy|claim|access|"
    r"passport|middleware|isauthenticated|ensureauth)",
    re.IGNORECASE,
)

_SENSITIVE_ENDPOINTS = re.compile(
    r"(login|signin|sign-in|register|signup|sign-up|forgot.?password|"
    r"reset.?password|verify|payment|checkout|charge|subscribe|"
    r"auth|token|refresh|2fa|otp|mfa)",
    re.IGNORECASE,
)

_RATE_LIMIT_PATTERNS = re.compile(
    r"(ratelimit|throttle|slowdown|express-rate-limit|bottleneck|upstash)",
    re.IGNORECASE,
)

_OWNERSHIP_CHECK_PATTERNS = re.compile(
    r"(req\.user\.(id|userid|_id)|currentuser\.(id|userid)|"
    r"token\.(id|sub|userid)|403|forbidden|unauthorized)",
    re.IGNORECASE,
)

_PATH_PARAM_PATTERNS = re.compile(
    r"^:(user_?id|account_?id|order_?id|profile_?id|customer_?id|"
    r"record_?id|resource_?id|doc_?id|file_?id|item_?id|post_?id|"
    r"comment_?id|id|pk|uid|oid|rid|fid|pid|cid|mid|tid|sid)$",
    re.IGNORECASE,
)

_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "use", "all"}

_DANGEROUS_HTML_SINKS = {"innerHTML", "outerHTML", "insertAdjacentHTML"}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _get_line(node) -> int:
    try:
        return node.loc.start.line
    except Exception:
        return 0


def _node_type(node) -> str:
    return getattr(node, "type", "")


# ── Tree walker ──────────────────────────────────────────────────────────────

class JSSecurityScanner:
    """
    Walks the esprima ESTree-format AST recursively, mirroring the visitor
    pattern used by Python's ast.NodeVisitor.
    """

    def __init__(self) -> None:
        self.findings: List[VulnerabilityDetail] = []
        self._unsafe_vars: set = set()  # tracks variables holding unsafe SQL strings
        self._unsafe_returning_functions: set = set()        # functions that RETURN unsafe SQL
        self._unsafe_secret_returning_functions: set = set()  # functions that RETURN secrets
        self._unsafe_html_returning_functions: set = set()    # functions that RETURN unsafe HTML

    # ── Pass 0 — catalog function declarations that return tainted values ───

    def catalog_functions(self, root) -> None:
        """
        Walk the whole program once BEFORE the main scan and record which
        named functions return unsafe SQL, unsafe secrets, or unsafe HTML.
        Mirrors the Python scanner's visit_Module two-pass approach so that
        calls like `const sql = buildQuery(id); db.query(sql);` are caught
        even though the unsafe construction happens inside buildQuery().
        """
        self._walk_for_functions(root)

    def _walk_for_functions(self, node) -> None:
        if node is None:
            return
        if isinstance(node, list):
            for item in node:
                self._walk_for_functions(item)
            return
        if not hasattr(node, "type"):
            return

        if node.type in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            fn_name = getattr(getattr(node, "id", None), "name", None)
            if fn_name:
                self._catalog_single_function(fn_name, node)

        for key, value in vars(node).items():
            if key in ("loc", "range", "type"):
                continue
            if isinstance(value, list):
                for item in value:
                    self._walk_for_functions(item)
            elif hasattr(value, "type"):
                self._walk_for_functions(value)

    def _catalog_single_function(self, fn_name: str, fn_node) -> None:
        for ret in self._find_returns(fn_node.body):
            val = ret.argument if hasattr(ret, "argument") else None
            if val is None:
                continue

            is_unsafe_sql = (
                (_node_type(val) == "TemplateLiteral" and len(val.expressions) > 0) or
                (_node_type(val) == "BinaryExpression" and val.operator == "+")
            )
            if is_unsafe_sql:
                self._unsafe_returning_functions.add(fn_name)

            if _node_type(val) == "Literal" and isinstance(getattr(val, "value", None), str):
                v = val.value
                if len(v) >= 8 and (_shannon_entropy(v) > 3.0 or _VALUE_PATTERNS.search(v)):
                    self._unsafe_secret_returning_functions.add(fn_name)

            if _node_type(val) == "TemplateLiteral" and len(val.expressions) > 0:
                # crude reconstruction of literal parts to check for HTML tags
                quasis_text = "".join(getattr(q, "value", {}).get("raw", "") if isinstance(getattr(q, "value", None), dict)
                                       else getattr(getattr(q, "value", None), "raw", "")
                                       for q in val.quasis)
                if re.search(r"<[a-z]+", quasis_text, re.IGNORECASE):
                    self._unsafe_html_returning_functions.add(fn_name)

    def _find_returns(self, node) -> list:
        """Collect all ReturnStatement nodes within a function body (non-nested-function-aware enough for this use case)."""
        results = []
        if node is None:
            return results
        if isinstance(node, list):
            for item in node:
                results.extend(self._find_returns(item))
            return results
        if not hasattr(node, "type"):
            return results
        if node.type == "ReturnStatement":
            results.append(node)
        if node.type in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            # don't descend into nested function defs when collecting an outer fn's returns,
            # except when this IS the function body we were asked to scan (top-level call)
            pass
        for key, value in vars(node).items():
            if key in ("loc", "range", "type"):
                continue
            if isinstance(value, list):
                for item in value:
                    results.extend(self._find_returns(item))
            elif hasattr(value, "type"):
                results.extend(self._find_returns(value))
        return results

    # ── Public entrypoint ────────────────────────────────────────────────────

    def visit(self, node) -> None:
        if node is None:
            return
        if isinstance(node, list):
            for item in node:
                self.visit(item)
            return
        if not hasattr(node, "type"):
            return

        node_type = node.type

        if node_type == "CallExpression":
            self._visit_call(node)
        elif node_type in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            self._visit_function(node)
        elif node_type == "VariableDeclarator":
            self._visit_variable_declarator(node)
        elif node_type == "Property":
            self._visit_property(node)
        elif node_type == "AssignmentExpression":
            self._visit_assignment(node)
        elif node_type == "ReturnStatement":
            self._visit_return(node)

        # generic recursive descent into all child fields
        for key, value in vars(node).items():
            if key in ("loc", "range", "type"):
                continue
            if isinstance(value, list):
                for item in value:
                    self.visit(item)
            elif hasattr(value, "type"):
                self.visit(value)

    # ── SQL Injection ────────────────────────────────────────────────────────

    def _visit_call(self, node) -> None:
        callee = node.callee
        method_name = ""
        if _node_type(callee) == "MemberExpression" and hasattr(callee.property, "name"):
            method_name = callee.property.name
        elif _node_type(callee) == "Identifier":
            method_name = callee.name

        if method_name in ("query", "execute", "run") and node.arguments:
            arg = node.arguments[0]
            is_unsafe = False
            desc = ""

            if _node_type(arg) == "TemplateLiteral" and len(arg.expressions) > 0:
                is_unsafe = True
                desc = "Template literal (`${}`) passed directly to query/execute() – SQL injection risk."
            elif _node_type(arg) == "BinaryExpression" and arg.operator == "+":
                is_unsafe = True
                desc = "String concatenation (+) inside query/execute() – SQL injection risk."
            elif _node_type(arg) == "Identifier" and arg.name in self._unsafe_vars:
                is_unsafe = True
                desc = (
                    f"Variable `{arg.name}` holding a dynamically built string "
                    "passed to query/execute() – SQL injection risk from earlier assignment."
                )
            elif (_node_type(arg) == "CallExpression" and _node_type(arg.callee) == "Identifier"
                  and arg.callee.name in self._unsafe_returning_functions):
                is_unsafe = True
                desc = (
                    f"Return value of `{arg.callee.name}()` passed directly to query/execute() — "
                    "that function builds SQL using string interpolation, a SQL injection risk."
                )

            if is_unsafe:
                self.findings.append(VulnerabilityDetail(
                    flaw_type="SQL_INJECTION",
                    line_number=_get_line(node),
                    severity_level="HIGH",
                    vulnerability_description=desc,
                    remediation_patch='db.query("SELECT * FROM users WHERE id = $1", [userId]);',
                ))

        # ── Route registration (app.get / router.post etc.) ────────────────
        if _node_type(callee) == "MemberExpression" and hasattr(callee.property, "name"):
            if callee.property.name in _HTTP_METHODS:
                self._check_route(node, callee.property.name)

        # ── XSS sinks ────────────────────────────────────────────────────────
        if method_name == "insertAdjacentHTML" and len(node.arguments) > 1:
            self._check_xss_arg(node.arguments[1], node)

    def _check_route(self, node, http_method: str) -> None:
        if not node.arguments:
            return
        path_arg = node.arguments[0]
        route_path = path_arg.value if _node_type(path_arg) == "Literal" else ""

        # gather everything *except* the path string literal — middleware names,
        # handler function bodies — to search for auth keywords without false
        # positives from words appearing inside the URL itself (e.g. /admin/delete)
        middleware_src_parts = []
        for handler_arg in node.arguments[1:]:
            middleware_src_parts.append(self._stringify_shallow(handler_arg))
        combined = " ".join(middleware_src_parts)

        has_auth = bool(_AUTH_KEYWORDS.search(combined))

        if not has_auth:
            self.findings.append(VulnerabilityDetail(
                flaw_type="MISSING_AUTH",
                line_number=_get_line(node),
                severity_level="HIGH",
                vulnerability_description=f"Route `{route_path}` defined without auth middleware.",
                remediation_patch=f'app.{http_method}("{route_path}", verifyToken, (req, res) => {{ ... }});',
            ))

        if has_auth and _PATH_PARAM_PATTERNS.search(
            "/" + route_path.split("/")[-1] if route_path else ""
        ):
            pass  # path param ownership handled via simple body text scan below

        # BOLA check: only when route has a param placeholder and auth present
        if has_auth and re.search(r":(\w*id\w*|pk|uid|oid)", route_path, re.IGNORECASE):
            body_src = self._stringify_shallow(node.arguments[-1]) if node.arguments else ""
            if not _OWNERSHIP_CHECK_PATTERNS.search(body_src):
                self.findings.append(VulnerabilityDetail(
                    flaw_type="BOLA_IDOR",
                    line_number=_get_line(node),
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Route `{route_path}` accepts an object-level ID but never "
                        "verifies the authenticated user owns that resource."
                    ),
                    remediation_patch=(
                        "if (req.user.id !== parseInt(req.params.userId)) {\n"
                        "    return res.status(403).json({ error: 'Forbidden' });\n"
                        "}"
                    ),
                ))

        if _SENSITIVE_ENDPOINTS.search(route_path):
            full_src = self._stringify_shallow(node)
            if not _RATE_LIMIT_PATTERNS.search(full_src):
                self.findings.append(VulnerabilityDetail(
                    flaw_type="MISSING_RATE_LIMIT",
                    line_number=_get_line(node),
                    severity_level="MEDIUM",
                    vulnerability_description=(
                        f"Sensitive endpoint `{route_path}` has no rate limiting — "
                        "vulnerable to brute force attacks."
                    ),
                    remediation_patch=(
                        "const rateLimit = require('express-rate-limit');\n"
                        "const limiter = rateLimit({ windowMs: 15*60*1000, max: 5 });\n"
                        f'app.{http_method}("{route_path}", limiter, handler);'
                    ),
                ))

    # ── Hardcoded Secrets ────────────────────────────────────────────────────

    def _visit_variable_declarator(self, node) -> None:
        if not hasattr(node, "id") or _node_type(node.id) != "Identifier":
            return
        var_name = node.id.name
        init = node.init

        if init is None:
            return

        # SQL data-flow tracking — direct construction OR via a cataloged helper function
        is_unsafe_sql = (
            (_node_type(init) == "TemplateLiteral" and len(init.expressions) > 0) or
            (_node_type(init) == "BinaryExpression" and init.operator == "+") or
            (_node_type(init) == "CallExpression" and _node_type(init.callee) == "Identifier"
             and init.callee.name in self._unsafe_returning_functions)
        )
        if is_unsafe_sql:
            self._unsafe_vars.add(var_name)
        else:
            self._unsafe_vars.discard(var_name)

        # secret taint via a cataloged helper function — flagged regardless of
        # whether var_name itself looks like a secret, since we already know
        # the function it's assigned from returns a hardcoded secret literal.
        if (_node_type(init) == "CallExpression" and _node_type(init.callee) == "Identifier"
                and init.callee.name in self._unsafe_secret_returning_functions):
            self.findings.append(VulnerabilityDetail(
                flaw_type="HARDCODED_SECRET",
                line_number=_get_line(node),
                severity_level="HIGH",
                vulnerability_description=(
                    f"Variable `{var_name}` is assigned the return value of "
                    f"`{init.callee.name}()`, which returns a hardcoded secret literal."
                ),
                remediation_patch=f'const {var_name} = process.env.{init.callee.name.upper()};',
            ))

        # secret detection
        if _node_type(init) == "Literal" and isinstance(getattr(init, "value", None), str):
            value = init.value
            if _SECRET_NAME_PATTERNS.search(var_name) and len(value) >= 8:
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    self.findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=_get_line(node),
                        severity_level="HIGH",
                        vulnerability_description=f"Variable `{var_name}` contains a hardcoded secret.",
                        remediation_patch=f'const {var_name} = process.env.{var_name.upper()};',
                    ))

    def _visit_property(self, node) -> None:
        """Catch secrets as object literal values: { jwtSecret: 'abc123...' }"""
        key = node.key
        key_name = getattr(key, "name", None) or getattr(key, "value", None)
        value_node = node.value

        if key_name and _node_type(value_node) == "Literal":
            value = getattr(value_node, "value", None)
            if isinstance(value, str) and _SECRET_NAME_PATTERNS.search(str(key_name)) and len(value) >= 8:
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    self.findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=_get_line(node),
                        severity_level="HIGH",
                        vulnerability_description=f"Object key `{key_name}` contains a hardcoded secret.",
                        remediation_patch=f'{{ {key_name}: process.env.{str(key_name).upper()} }}',
                    ))

    def _visit_assignment(self, node) -> None:
        """Catch secrets passed as keyword-style assignment in calls (kwargs equivalent)."""
        left = node.left
        right = node.right
        if _node_type(left) == "MemberExpression" and hasattr(left.property, "name"):
            name = left.property.name
            if _node_type(right) == "Literal" and isinstance(getattr(right, "value", None), str):
                value = right.value
                if _SECRET_NAME_PATTERNS.search(name) and len(value) >= 8:
                    if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                        self.findings.append(VulnerabilityDetail(
                            flaw_type="HARDCODED_SECRET",
                            line_number=_get_line(node),
                            severity_level="HIGH",
                            vulnerability_description=f"Property `{name}` assigned a hardcoded secret.",
                            remediation_patch=f'this.{name} = process.env.{name.upper()};',
                        ))

    # ── Function-level (auth on bare function defs, not just route calls) ────

    def _visit_function(self, node) -> None:
        pass  # route-level auth already handled at the CallExpression level

    def _visit_return(self, node) -> None:
        """Detect XSS in return statements: direct HTML template literals,
        or returning the result of a function we've cataloged as HTML-unsafe."""
        arg = getattr(node, "argument", None)
        if arg is None:
            return

        if _node_type(arg) == "TemplateLiteral" and len(arg.expressions) > 0:
            quasis_text = "".join(
                getattr(q, "value", {}).get("raw", "") if isinstance(getattr(q, "value", None), dict)
                else getattr(getattr(q, "value", None), "raw", "")
                for q in arg.quasis
            )
            if re.search(r"<[a-z]+", quasis_text, re.IGNORECASE):
                self.findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=_get_line(node),
                    severity_level="HIGH",
                    vulnerability_description=(
                        "Template literal containing HTML tags returned directly — "
                        "unescaped user input embedded in HTML is an XSS vector."
                    ),
                    remediation_patch=(
                        "// Sanitize before embedding\n"
                        "const safe = DOMPurify.sanitize(userInput);\n"
                        "return `<h1>Hello ${safe}</h1>`;"
                    ),
                ))

        elif (_node_type(arg) == "CallExpression" and _node_type(arg.callee) == "Identifier"
              and arg.callee.name in self._unsafe_html_returning_functions):
            self.findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=_get_line(node),
                severity_level="HIGH",
                vulnerability_description=(
                    f"Return value of `{arg.callee.name}()` contains unescaped HTML built "
                    "from a template literal — XSS risk propagated through a helper function."
                ),
                remediation_patch=(
                    "// Sanitize inside the helper function itself\n"
                    f"function {arg.callee.name}(name) {{\n"
                    "    return `<h1>Hello ${DOMPurify.sanitize(name)}</h1>`;\n"
                    "}"
                ),
            ))

    # ── XSS ──────────────────────────────────────────────────────────────────

    def _check_xss_arg(self, arg, parent_node) -> None:
        is_dynamic = (
            (_node_type(arg) == "TemplateLiteral" and len(arg.expressions) > 0) or
            (_node_type(arg) == "BinaryExpression" and arg.operator == "+")
        )
        if is_dynamic:
            self.findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=_get_line(parent_node),
                severity_level="HIGH",
                vulnerability_description=(
                    "Dynamic content passed to insertAdjacentHTML — "
                    "unsanitized user input is an XSS vector."
                ),
                remediation_patch=(
                    "element.textContent = userInput;  // for plain text\n"
                    "// or sanitize with DOMPurify for HTML content\n"
                    "element.innerHTML = DOMPurify.sanitize(userInput);"
                ),
            ))

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _stringify_shallow(self, node, _depth: int = 0) -> str:
        """
        Produce a rough source-like string for a node by walking identifiers
        and member expressions, WITHOUT including string literal values.
        This is what prevents the '/admin/delete' URL-path false positive —
        literal string contents are deliberately excluded from this output.
        """
        if node is None or _depth > 6:
            return ""
        t = _node_type(node)
        if t == "Identifier":
            return node.name
        if t == "MemberExpression":
            obj = self._stringify_shallow(node.object, _depth + 1)
            prop = getattr(node.property, "name", "")
            return f"{obj}.{prop}"
        if t == "CallExpression":
            callee = self._stringify_shallow(node.callee, _depth + 1)
            args = " ".join(self._stringify_shallow(a, _depth + 1) for a in node.arguments)
            return f"{callee}({args})"
        if t in ("FunctionExpression", "ArrowFunctionExpression"):
            params = " ".join(getattr(p, "name", "") for p in node.params)
            body = self._stringify_shallow(node.body, _depth + 1)
            return f"function {params} {{ {body} }}"
        if t == "BlockStatement":
            return " ".join(self._stringify_shallow(s, _depth + 1) for s in node.body)
        if t == "IfStatement":
            parts = [self._stringify_shallow(node.test, _depth + 1),
                     self._stringify_shallow(node.consequent, _depth + 1)]
            if getattr(node, "alternate", None) is not None:
                parts.append(self._stringify_shallow(node.alternate, _depth + 1))
            return " ".join(parts)
        if t in ("ReturnStatement", "ExpressionStatement"):
            parts = []
            for key in ("argument", "expression"):
                child = getattr(node, key, None)
                if child is not None:
                    parts.append(self._stringify_shallow(child, _depth + 1))
            return " ".join(parts)
        if t == "BinaryExpression" or t == "LogicalExpression":
            left = self._stringify_shallow(node.left, _depth + 1)
            right = self._stringify_shallow(node.right, _depth + 1)
            op = getattr(node, "operator", "")
            return f"{left} {op} {right}"
        if t == "UnaryExpression":
            return self._stringify_shallow(node.argument, _depth + 1)
        if t == "ConditionalExpression":
            return " ".join([
                self._stringify_shallow(node.test, _depth + 1),
                self._stringify_shallow(node.consequent, _depth + 1),
                self._stringify_shallow(node.alternate, _depth + 1),
            ])
        if t == "ThrowStatement":
            return self._stringify_shallow(node.argument, _depth + 1)
        if t == "NewExpression":
            callee = self._stringify_shallow(node.callee, _depth + 1)
            return f"new {callee}"
        # Deliberately skip Literal string *values* — only structural names matter
        if t == "Literal":
            return ""
        return ""


# ── Public API ────────────────────────────────────────────────────────────────

def run_scan(source_code: str):
    """
    Parse source_code into a real ESTree AST via esprima and walk it.
    Falls back to a clear error finding if esprima is unavailable or
    the code fails to parse (e.g. unsupported syntax, JSX, etc).
    """
    start = time.perf_counter()

    if esprima is None:
        return ([
            VulnerabilityDetail(
                flaw_type="SCANNER_UNAVAILABLE",
                line_number=0,
                severity_level="LOW",
                vulnerability_description="esprima is not installed on the backend — AST-based JS/TS scanning unavailable.",
                remediation_patch="pip install esprima",
            )
        ], (time.perf_counter() - start) * 1000)

    try:
        tree = esprima.parseScript(source_code, options={"loc": True, "jsx": False})
    except Exception:
        try:
            tree = esprima.parseModule(source_code, options={"loc": True})
        except Exception as exc:
            return ([
                VulnerabilityDetail(
                    flaw_type="PARSE_ERROR",
                    line_number=0,
                    severity_level="LOW",
                    vulnerability_description=f"Unable to parse as JavaScript/TypeScript: {exc}",
                    remediation_patch="Fix the syntax error, or note that advanced TS-only syntax (generics, decorators) may need stripping before AST parsing.",
                )
            ], (time.perf_counter() - start) * 1000)

    scanner = JSSecurityScanner()
    scanner.catalog_functions(tree)
    scanner.visit(tree)

    duration_ms = (time.perf_counter() - start) * 1000
    return scanner.findings, duration_ms