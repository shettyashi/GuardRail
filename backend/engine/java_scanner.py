"""
GuardRail AI – Java Security Scanner
Uses javalang to build a real AST and walks method declarations, call
expressions, and binary operations — structural analysis instead of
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
    import javalang
except ImportError:
    javalang = None


# ── Patterns ──────────────────────────────────────────────────────────────────

_SECRET_NAME_PATTERNS = re.compile(
    r"(secret|password|passwd|pwd|apikey|api_key|token|auth|credential|"
    r"privatekey|accesskey|awssecret|jwtkey|clientsecret)",
    re.IGNORECASE,
)

_VALUE_PATTERNS = re.compile(
    r"(AKIA[A-Z0-9]{16}"
    r"|eyJ[a-zA-Z0-9_-]{10,}"
    r"|gh[pousr]_[A-Za-z0-9]{36}"
    r"|sk-[a-zA-Z0-9]{32,}"
    r"|[a-f0-9]{32,})"
)

# Real Spring Security annotations + generic auth keywords. Matched only
# against annotation names / method names / parameter types — never against
# the route path string, which is what caused the "/admin/delete" false
# positive in the old regex-based scanner.
_AUTH_ANNOTATIONS = {
    "preauthorize", "secured", "rolesallowed", "postauthorize",
}
_AUTH_KEYWORDS = re.compile(
    r"(auth|verify|protect|jwt|token|oauth|bearer|session|role|guard|"
    r"permission|credential|principal|identity|securitycontext|"
    r"userdetails|authenticationprincipal|hasrole|hasauthority|authenticated)",
    re.IGNORECASE,
)

_SENSITIVE_ENDPOINTS = re.compile(
    r"(login|signin|sign-in|register|signup|sign-up|forgot.?password|"
    r"reset.?password|verify|payment|checkout|charge|subscribe|"
    r"auth|token|refresh|2fa|otp|mfa)",
    re.IGNORECASE,
)

_RATE_LIMIT_PATTERNS = re.compile(
    r"(ratelimiter|bucket4j|resilience4j|ratelimit|throttle)",
    re.IGNORECASE,
)

_OWNERSHIP_CHECK_PATTERNS = re.compile(
    r"(getname|getusername|getcurrentuser|getid|getuserid|"
    r"403|forbidden|accessdeniedexception)",
    re.IGNORECASE,
)

_ROUTE_ANNOTATIONS = {
    "getmapping", "postmapping", "putmapping", "deletemapping",
    "patchmapping", "requestmapping",
}

_PATH_PARAM_HINT = re.compile(r"\{(\w*id\w*|pk|uid|oid|rid)\}", re.IGNORECASE)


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
        return node.position.line if node.position else 0
    except Exception:
        return 0


def _annotation_name(annotation) -> str:
    try:
        return annotation.name.lower()
    except Exception:
        return ""


def _annotation_arg_string(annotation) -> str:
    """Extract the literal string argument from an annotation, e.g. the path in @GetMapping("/users")."""
    try:
        if annotation.element is None:
            return ""
        elements = annotation.element if isinstance(annotation.element, list) else [annotation.element]
        for el in elements:
            # el may be a Literal directly, or an ElementValuePair wrapping one
            candidates = [el, getattr(el, "value", None)]
            for candidate in candidates:
                value = getattr(candidate, "value", None)
                if isinstance(value, str):
                    return value.strip('"')
    except Exception:
        pass
    return ""


def _stringify_method_body(method_node) -> str:
    """
    Render method body as identifier/method-call names only — deliberately
    excluding string literal contents so a path like '/admin/delete' never
    leaks into the auth-keyword search and causes a false positive.
    """
    parts = []
    try:
        for path, node in method_node.filter(javalang.tree.MethodInvocation):
            parts.append(node.member or "")
            if node.qualifier:
                parts.append(node.qualifier)
        for path, node in method_node.filter(javalang.tree.MemberReference):
            parts.append(node.member or "")
        for path, node in method_node.filter(javalang.tree.ClassCreator):
            try:
                parts.append(node.type.name or "")
            except Exception:
                pass
    except Exception:
        pass
    return " ".join(parts)


def _catalog_tainted_methods(tree):
    """
    Pass 0 — walk every method declaration in the file and record which
    ones RETURN unsafe SQL (string concatenation), an unsafe hardcoded
    secret literal, or unsafe HTML built from concatenation. Mirrors the
    Python/JS scanners' two-pass approach so that taint flowing through a
    helper method call is still caught, e.g.

        String buildQuery(int id) {
            return "SELECT * FROM users WHERE id = " + id;
        }
        String sql = buildQuery(userId);   // <- now correctly flagged
        stmt.executeQuery(sql);
    """
    unsafe_sql_methods = set()
    unsafe_secret_methods = set()
    unsafe_html_methods = set()

    for path, method_node in tree.filter(javalang.tree.MethodDeclaration):
        method_name = method_node.name
        try:
            return_stmts = list(method_node.filter(javalang.tree.ReturnStatement))
        except Exception:
            return_stmts = []

        for _, ret in return_stmts:
            expr = getattr(ret, "expression", None)
            if expr is None:
                continue

            if isinstance(expr, javalang.tree.BinaryOperation) and expr.operator == "+":
                unsafe_sql_methods.add(method_name)
                # crude HTML-tag check on any literal operand within the concatenation
                try:
                    literal_text = "".join(
                        n.value.strip('"') for _, n in expr if isinstance(n, javalang.tree.Literal)
                        and isinstance(n.value, str)
                    )
                except Exception:
                    literal_text = ""
                if re.search(r"<[a-z]+", literal_text, re.IGNORECASE):
                    unsafe_html_methods.add(method_name)

            if isinstance(expr, javalang.tree.Literal) and isinstance(expr.value, str):
                value = expr.value.strip('"')
                if len(value) >= 8 and (_shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value)):
                    unsafe_secret_methods.add(method_name)

    return unsafe_sql_methods, unsafe_secret_methods, unsafe_html_methods


# ── Main scanner ──────────────────────────────────────────────────────────────

def run_scan(source_code: str):
    start = time.perf_counter()
    findings: List[VulnerabilityDetail] = []

    if javalang is None:
        return ([
            VulnerabilityDetail(
                flaw_type="SCANNER_UNAVAILABLE",
                line_number=0,
                severity_level="LOW",
                vulnerability_description="javalang is not installed on the backend — AST-based Java scanning unavailable.",
                remediation_patch="pip install javalang",
            )
        ], (time.perf_counter() - start) * 1000)

    # javalang requires a compileable unit; wrap bare snippets in a dummy class
    code_to_parse = source_code
    needs_wrap = "class " not in source_code and "interface " not in source_code
    if needs_wrap:
        code_to_parse = f"class GuardRailWrapper {{\n{source_code}\n}}"

    try:
        tree = javalang.parse.parse(code_to_parse)
    except javalang.parser.JavaSyntaxError as exc:
        return ([
            VulnerabilityDetail(
                flaw_type="PARSE_ERROR",
                line_number=0,
                severity_level="LOW",
                vulnerability_description=f"Unable to parse as Java: {exc}",
                remediation_patch="Fix the syntax error before scanning.",
            )
        ], (time.perf_counter() - start) * 1000)
    except Exception as exc:
        return ([
            VulnerabilityDetail(
                flaw_type="PARSE_ERROR",
                line_number=0,
                severity_level="LOW",
                vulnerability_description=f"Unable to parse as Java: {exc}",
                remediation_patch="Fix the syntax error before scanning.",
            )
        ], (time.perf_counter() - start) * 1000)

    unsafe_vars: set = set()

    # ── Pass 0 — catalog methods that return tainted values ─────────────────
    unsafe_sql_methods, unsafe_secret_methods, unsafe_html_methods = _catalog_tainted_methods(tree)

    # ── SQL Injection (with variable data-flow tracking) ───────────────────
    for path, node in tree.filter(javalang.tree.LocalVariableDeclaration):
        for declarator in node.declarators:
            var_name = declarator.name
            init = declarator.initializer

            is_unsafe = isinstance(init, javalang.tree.BinaryOperation) and init.operator == "+"

            # taint via helper method call: String sql = buildQuery(id);
            is_tainted_call = (
                isinstance(init, javalang.tree.MethodInvocation)
                and init.member in unsafe_sql_methods
            )
            if is_tainted_call:
                is_unsafe = True

            if is_unsafe:
                unsafe_vars.add(var_name)
            else:
                unsafe_vars.discard(var_name)

            # secret taint via helper method call — flagged regardless of
            # variable name, since we already know the called method returns
            # a hardcoded secret literal.
            if isinstance(init, javalang.tree.MethodInvocation) and init.member in unsafe_secret_methods:
                findings.append(VulnerabilityDetail(
                    flaw_type="HARDCODED_SECRET",
                    line_number=_get_line(node),
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Variable `{var_name}` is assigned the return value of "
                        f"`{init.member}()`, which returns a hardcoded secret literal."
                    ),
                    remediation_patch=f'String {var_name} = System.getenv("{init.member.upper()}");',
                ))

    for path, node in tree.filter(javalang.tree.MethodInvocation):
        if node.member in ("createQuery", "executeQuery", "prepareStatement",
                            "createNativeQuery", "execute"):
            if node.arguments:
                arg = node.arguments[0]
                is_unsafe = False
                desc = ""

                if isinstance(arg, javalang.tree.BinaryOperation) and arg.operator == "+":
                    is_unsafe = True
                    desc = "String concatenation (+) inside SQL call — injection risk."
                elif isinstance(arg, javalang.tree.MethodInvocation) and arg.member == "format":
                    is_unsafe = True
                    desc = "String.format() used to build SQL query — injection risk."
                elif isinstance(arg, javalang.tree.MemberReference) and arg.member in unsafe_vars:
                    is_unsafe = True
                    desc = (
                        f"Variable `{arg.member}` holding a dynamically built string "
                        "passed to a SQL call — injection risk from earlier assignment."
                    )

                if is_unsafe:
                    findings.append(VulnerabilityDetail(
                        flaw_type="SQL_INJECTION",
                        line_number=_get_line(node),
                        severity_level="HIGH",
                        vulnerability_description=desc,
                        remediation_patch=(
                            'PreparedStatement ps = conn.prepareStatement(\n'
                            '    "SELECT * FROM users WHERE id = ?");\n'
                            'ps.setInt(1, userId);'
                        ),
                    ))

    # ── Hardcoded Secrets — field/local variable declarations ──────────────
    for path, node in tree.filter(javalang.tree.VariableDeclarator):
        var_name = node.name
        init = node.initializer
        if isinstance(init, javalang.tree.Literal) and isinstance(init.value, str):
            value = init.value.strip('"')
            if _SECRET_NAME_PATTERNS.search(var_name) and len(value) >= 8:
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=_get_line(node),
                        severity_level="HIGH",
                        vulnerability_description=f"Variable `{var_name}` contains a hardcoded secret.",
                        remediation_patch=f'String {var_name} = System.getenv("{var_name.upper()}");',
                    ))

    # ── Hardcoded Secrets — annotation/method call arguments (kwargs-equiv) ─
    for path, node in tree.filter(javalang.tree.MethodInvocation):
        for arg in node.arguments:
            if isinstance(arg, javalang.tree.Literal) and isinstance(arg.value, str):
                value = arg.value.strip('"')
                if _SECRET_NAME_PATTERNS.search(node.member or "") and len(value) >= 8:
                    if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                        findings.append(VulnerabilityDetail(
                            flaw_type="HARDCODED_SECRET",
                            line_number=_get_line(node),
                            severity_level="HIGH",
                            vulnerability_description=(
                                f"Call to `{node.member}` passes a hardcoded secret argument."
                            ),
                            remediation_patch=(
                                f'{node.member}(System.getenv("SECRET_KEY"));'
                            ),
                        ))

    # ── Missing Auth, BOLA, Rate Limiting on route methods ──────────────────
    for path, node in tree.filter(javalang.tree.MethodDeclaration):
        route_annotation = None
        for ann in node.annotations:
            if _annotation_name(ann) in _ROUTE_ANNOTATIONS:
                route_annotation = ann
                break

        if route_annotation is None:
            continue

        route_path = _annotation_arg_string(route_annotation)

        # has_auth: check annotation names (NOT the path argument) + method body calls
        has_auth = any(_annotation_name(a) in _AUTH_ANNOTATIONS for a in node.annotations)
        if not has_auth:
            method_body_src = _stringify_method_body(node)
            has_auth = bool(_AUTH_KEYWORDS.search(method_body_src))
        if not has_auth:
            # check parameter types for things like @AuthenticationPrincipal UserDetails user
            for param in node.parameters:
                param_annotations = " ".join(_annotation_name(a) for a in getattr(param, "annotations", []))
                type_name = getattr(getattr(param, "type", None), "name", "") or ""
                if _AUTH_KEYWORDS.search(param_annotations) or _AUTH_KEYWORDS.search(type_name):
                    has_auth = True
                    break

        if not has_auth:
            findings.append(VulnerabilityDetail(
                flaw_type="MISSING_AUTH",
                line_number=_get_line(node),
                severity_level="HIGH",
                vulnerability_description=(
                    f"Spring route `{route_path}` on method `{node.name}` missing "
                    "@PreAuthorize/@Secured annotation or auth dependency."
                ),
                remediation_patch=(
                    '@PreAuthorize("hasRole(\'USER\')")\n'
                    f'@{_annotation_name(route_annotation).replace("mapping","Mapping").capitalize()}("{route_path}")\n'
                    f'public ResponseEntity<?> {node.name}() {{ ... }}'
                ),
            ))

        # BOLA check: route has an id-like path param AND auth present AND no ownership check
        if has_auth and _PATH_PARAM_HINT.search(route_path):
            body_src = _stringify_method_body(node)
            if not _OWNERSHIP_CHECK_PATTERNS.search(body_src):
                findings.append(VulnerabilityDetail(
                    flaw_type="BOLA_IDOR",
                    line_number=_get_line(node),
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Route `{route_path}` on method `{node.name}` accepts an object-level "
                        "ID but never verifies the authenticated user owns that resource."
                    ),
                    remediation_patch=(
                        "Authentication auth = SecurityContextHolder.getContext().getAuthentication();\n"
                        "if (!auth.getName().equals(userId.toString())) {\n"
                        "    throw new AccessDeniedException(\"Forbidden\");\n"
                        "}"
                    ),
                ))

        # Rate limiting on sensitive endpoints
        if _SENSITIVE_ENDPOINTS.search(route_path):
            body_src = _stringify_method_body(node)
            ann_src = " ".join(_annotation_name(a) for a in node.annotations)
            if not _RATE_LIMIT_PATTERNS.search(body_src + " " + ann_src):
                findings.append(VulnerabilityDetail(
                    flaw_type="MISSING_RATE_LIMIT",
                    line_number=_get_line(node),
                    severity_level="MEDIUM",
                    vulnerability_description=(
                        f"Sensitive endpoint `{route_path}` on method `{node.name}` has no "
                        "rate limiting — vulnerable to brute force attacks."
                    ),
                    remediation_patch=(
                        "@RateLimit(limit = 5, duration = 60)\n"
                        f'@PostMapping("{route_path}")\n'
                        f"public ResponseEntity<?> {node.name}(@RequestBody Request req) {{ ... }}"
                    ),
                ))

    # ── XSS — direct string-concatenation HTML returns + taint via helper methods ──
    for path, ret_node in tree.filter(javalang.tree.ReturnStatement):
        expr = getattr(ret_node, "expression", None)
        if expr is None:
            continue

        if isinstance(expr, javalang.tree.BinaryOperation) and expr.operator == "+":
            try:
                literal_text = "".join(
                    n.value.strip('"') for _, n in expr if isinstance(n, javalang.tree.Literal)
                    and isinstance(n.value, str)
                )
            except Exception:
                literal_text = ""
            if re.search(r"<[a-z]+", literal_text, re.IGNORECASE):
                findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=_get_line(ret_node),
                    severity_level="HIGH",
                    vulnerability_description=(
                        "String concatenation containing HTML tags returned directly — "
                        "unescaped user input embedded in HTML is an XSS vector."
                    ),
                    remediation_patch=(
                        "// Use OWASP Java HTML Sanitizer\n"
                        "import org.owasp.html.HtmlPolicyBuilder;\n"
                        "String safe = new HtmlPolicyBuilder().toFactory().sanitize(userInput);"
                    ),
                ))

        elif isinstance(expr, javalang.tree.MethodInvocation) and expr.member in unsafe_html_methods:
            findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=_get_line(ret_node),
                severity_level="HIGH",
                vulnerability_description=(
                    f"Return value of `{expr.member}()` contains unescaped HTML built "
                    "from string concatenation — XSS risk propagated through a helper method."
                ),
                remediation_patch=(
                    "// Sanitize inside the helper method itself\n"
                    "import org.owasp.html.HtmlPolicyBuilder;\n"
                    f"String {expr.member}(String name) {{\n"
                    "    String safe = new HtmlPolicyBuilder().toFactory().sanitize(name);\n"
                    "    return \"<h1>Hello \" + safe + \"</h1>\";\n"
                    "}"
                ),
            ))

    duration_ms = (time.perf_counter() - start) * 1000
    return findings, duration_ms