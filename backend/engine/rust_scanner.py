import re
import time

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

# ── Patterns ──────────────────────────────────────────────────────────────────

_SECRET_NAME_PATTERNS = re.compile(
    r"(secret|password|passwd|pwd|api[_]?key|token|auth|credential|"
    r"private[_]?key|access[_]?key|aws[_]?secret|jwt[_]?key|"
    r"client[_]?secret)",
    re.IGNORECASE,
)

_VALUE_PATTERNS = re.compile(
    r"(AKIA[A-Z0-9]{16}"
    r"|eyJ[a-zA-Z0-9_-]{10,}"
    r"|gh[pousr]_[A-Za-z0-9]{36}"
    r"|sk-[a-zA-Z0-9]{32,}"
    r"|[a-f0-9]{32,})"
)

_AUTH_KEYWORDS = re.compile(
    r"(auth|login|require|permission|token|security|protect|jwt|"
    r"oauth|verify|scope|bearer|session|role|guard|policy|claim|access|"
    r"middleware|Middleware|AuthLayer|JwtAuth|validate_token|"
    r"from_request|Extension.*Claims|TypedHeader.*Authorization)",
    re.IGNORECASE,
)

_SENSITIVE_ENDPOINTS = re.compile(
    r"(login|signin|sign-in|register|signup|sign-up|forgot.?password|"
    r"reset.?password|verify|payment|checkout|charge|subscribe|"
    r"auth|token|refresh|2fa|otp|mfa)",
    re.IGNORECASE,
)

_RATE_LIMIT_PATTERNS = re.compile(
    r"(ratelimit|rate_limit|limiter|governor|throttle|"
    r"actix.governor|tower.governor|leaky.bucket)",
    re.IGNORECASE,
)

_OWNERSHIP_CHECK_PATTERNS = re.compile(
    r"(claims\.user_id|claims\.sub|claims\.id|"
    r"user\.id|current_user\.id|"
    r"403|forbidden|unauthorized|StatusCode::FORBIDDEN|"
    r"== user_id|== account_id|!= user_id|!= account_id)",
    re.IGNORECASE,
)

_PATH_PARAM_PATTERNS = re.compile(
    r":(user_?id|account_?id|order_?id|profile_?id|customer_?id|"
    r"record_?id|resource_?id|doc_?id|file_?id|item_?id|post_?id|"
    r"comment_?id|id|pk|uid|oid|rid|fid|pid|cid|mid|tid|sid)",
    re.IGNORECASE,
)

_ROUTE_PATTERNS = re.compile(
    r'\.(get|post|put|patch|delete)\s*\(\s*"'   # Actix style: .get("/path")
    r'|\.route\s*\(\s*"',                        # Axum style: .route("/path", get(handler))
    re.IGNORECASE,
)

_AXUM_METHOD_PATTERN = re.compile(
    r'\.route\s*\(\s*"[^"]*"\s*,\s*(get|post|put|patch|delete)\s*\(',
    re.IGNORECASE,
)

_XSS_DANGEROUS_PATTERNS = re.compile(
    r"(format!\s*\(.*<[a-z]+|Html::from|PreEscaped|"
    r"maud::html!|askama.*raw)",
    re.IGNORECASE,
)


def _shannon_entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


# ── Pass 0 — best-effort function cataloging (regex-based approximation) ──────
#
# Same disclosed limitation as the Go scanner: Rust uses regex rather than a
# real AST (via `syn`), since shelling out to a Rust toolchain would conflict
# with the pure-Python design goal. This is a same-file, brace-matching
# heuristic — it will miss multi-file taint and unusual formatting, but
# catches the common case of a helper fn returning unsafe SQL/secrets/HTML.

_FN_BLOCK_PATTERN = re.compile(
    r"fn\s+(\w+)\s*\([^)]*\)[^{]*\{",
)


def _catalog_tainted_functions(source_code: str):
    unsafe_sql_funcs = set()
    unsafe_secret_funcs = set()
    unsafe_html_funcs = set()

    for match in _FN_BLOCK_PATTERN.finditer(source_code):
        func_name = match.group(1)
        start_idx = match.end()

        depth = 1
        idx = start_idx
        while idx < len(source_code) and depth > 0:
            if source_code[idx] == "{":
                depth += 1
            elif source_code[idx] == "}":
                depth -= 1
            idx += 1
        body = source_code[start_idx:idx]

        # unsafe SQL: format! macro building a query, or string + concatenation
        if re.search(r"format!\s*\(", body) and re.search(r"(SELECT|INSERT|UPDATE|DELETE)", body, re.IGNORECASE):
            unsafe_sql_funcs.add(func_name)
        elif re.search(r'"\s*\+\s*\w+|\w+\s*\+\s*"', body):
            unsafe_sql_funcs.add(func_name)

        # unsafe secret: standalone string literal return, not SQL-shaped text
        standalone_match = re.search(r'"([^"]{8,})"\.to_(string|owned)\(\)\s*;?\s*\}', body)
        if standalone_match:
            value = standalone_match.group(1)
            if not re.search(r"(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)", value, re.IGNORECASE):
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    unsafe_secret_funcs.add(func_name)

        # unsafe HTML: concatenation containing HTML tags
        if re.search(r'"[^"]*<[a-z]+[^"]*"', body, re.IGNORECASE) and re.search(r'\+|format!', body):
            unsafe_html_funcs.add(func_name)

    return unsafe_sql_funcs, unsafe_secret_funcs, unsafe_html_funcs


def run_scan(source_code: str):
    start = time.perf_counter()
    findings = []
    lines = source_code.splitlines()

    unsafe_sql_funcs, unsafe_secret_funcs, unsafe_html_funcs = _catalog_tainted_functions(source_code)
    unsafe_vars: set = set()  # variables assigned from a tainted function call

    for i, line in enumerate(lines, start=1):

        # ── Taint propagation via variable assignment from a cataloged fn ────
        # e.g.  let sql = build_query(user_id);
        assign_call_match = re.search(r"let\s+(?:mut\s+)?(\w+)\s*=\s*(\w+)\s*\(", line)
        if assign_call_match:
            var_name, called_func = assign_call_match.group(1), assign_call_match.group(2)
            if called_func in unsafe_sql_funcs:
                unsafe_vars.add(var_name)
            if called_func in unsafe_secret_funcs:
                findings.append(VulnerabilityDetail(
                    flaw_type="HARDCODED_SECRET",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description=(
                        f"Variable `{var_name}` is assigned the return value of "
                        f"`{called_func}()`, which returns a hardcoded secret literal "
                        "(detected via same-file function body scan)."
                    ),
                    remediation_patch=(
                        f'let {var_name} = std::env::var("{called_func.upper()}")\n'
                        f'    .expect("{called_func.upper()} must be set");'
                    ),
                ))

        # ── SQL Injection ─────────────────────────────────────────────────────
        if re.search(r'(query|execute|fetch_all|fetch_one|fetch)\s*\(', line):
            if re.search(r'format!\s*\(', line):
                findings.append(VulnerabilityDetail(
                    flaw_type="SQL_INJECTION",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description="format! macro used to build SQL query — injection risk.",
                    remediation_patch=(
                        'sqlx::query("SELECT * FROM users WHERE id = $1")\n'
                        '    .bind(user_id)\n'
                        '    .fetch_all(&pool).await?;'
                    ),
                ))
            elif re.search(r'\+\s*\w+|\w+\s*\+', line):
                findings.append(VulnerabilityDetail(
                    flaw_type="SQL_INJECTION",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description="String concatenation in SQL query — injection risk.",
                    remediation_patch=(
                        'sqlx::query("SELECT * FROM users WHERE id = $1")\n'
                        '    .bind(user_id)\n'
                        '    .fetch_all(&pool).await?;'
                    ),
                ))
            else:
                var_arg_match = re.search(r'(?:query|execute|fetch_all|fetch_one|fetch)\s*\(\s*&?(\w+)', line)
                if var_arg_match and var_arg_match.group(1) in unsafe_vars:
                    findings.append(VulnerabilityDetail(
                        flaw_type="SQL_INJECTION",
                        line_number=i,
                        severity_level="HIGH",
                        vulnerability_description=(
                            f"Variable `{var_arg_match.group(1)}` holding SQL built by a "
                            "helper function (detected via same-file function body scan) "
                            "passed to a query call — injection risk."
                        ),
                        remediation_patch=(
                            'sqlx::query("SELECT * FROM users WHERE id = $1")\n'
                            '    .bind(user_id)\n'
                            '    .fetch_all(&pool).await?;'
                        ),
                    ))

        # ── Hardcoded Secrets — direct assignment ─────────────────────────────
        secret_assign = re.search(
            r'(?:let|const|static)\s+(?:mut\s+)?(\w+)\s*(?::\s*\S+)?\s*=\s*"([^"]{8,})"', line
        )
        if secret_assign:
            var_name = secret_assign.group(1)
            value = secret_assign.group(2)
            if _SECRET_NAME_PATTERNS.search(var_name):
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=i,
                        severity_level="HIGH",
                        vulnerability_description=f"Variable `{var_name}` contains a hardcoded secret.",
                        remediation_patch=(
                            f'let {var_name} = std::env::var("{var_name.upper()}")\n'
                            f'    .expect("{var_name.upper()} must be set");'
                        ),
                    ))

        # ── Hardcoded Secrets — struct fields / map entries ───────────────────
        secret_field = re.search(
            r'(\w+)\s*:\s*"([^"]{8,})"\.to_', line
        )
        if secret_field:
            field_name = secret_field.group(1)
            value = secret_field.group(2)
            if _SECRET_NAME_PATTERNS.search(field_name):
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=i,
                        severity_level="HIGH",
                        vulnerability_description=f"Struct field `{field_name}` contains a hardcoded secret.",
                        remediation_patch=(
                            f'{field_name}: std::env::var("{field_name.upper()}")\n'
                            f'    .expect("{field_name.upper()} must be set"),'
                        ),
                    ))

        # ── Missing Auth on Actix/Axum routes ────────────────────────────────
        if _ROUTE_PATTERNS.search(line):
            path_match = re.search(r'"(/[^"]*)"', line)
            route_path = path_match.group(1) if path_match else ""

            # method name: try Actix style first (.get("...")), then Axum style
            method_match = re.search(r'\.(get|post|put|patch|delete)\s*\(\s*"', line, re.IGNORECASE)
            if method_match:
                method_name = method_match.group(1)
            else:
                axum_match = _AXUM_METHOD_PATTERN.search(line)
                method_name = axum_match.group(1) if axum_match else "get"

            # check surrounding lines — strip path from window to avoid false positives
            window = "\n".join(lines[i-1:min(len(lines), i+8)])
            window_no_path = window.replace(route_path, "")
            has_auth = bool(_AUTH_KEYWORDS.search(window_no_path))

            if not has_auth:
                findings.append(VulnerabilityDetail(
                    flaw_type="MISSING_AUTH",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description=f"Route `{route_path}` defined without auth middleware or guard.",
                    remediation_patch=f'.route("{route_path}", {method_name}(handler).layer(AuthLayer::new()))',
                ))

            # ── BOLA / IDOR ───────────────────────────────────────────────────
            if has_auth and _PATH_PARAM_PATTERNS.search(route_path):
                window_body = "\n".join(lines[i-1:min(len(lines), i+15)])
                if not _OWNERSHIP_CHECK_PATTERNS.search(window_body):
                    findings.append(VulnerabilityDetail(
                        flaw_type="BOLA_IDOR",
                        line_number=i,
                        severity_level="HIGH",
                        vulnerability_description=(
                            f"Route `{route_path}` accepts an object-level ID but never "
                            "verifies the authenticated user owns that resource."
                        ),
                        remediation_patch=(
                            "// Verify ownership before returning data\n"
                            "if claims.user_id != path_user_id {\n"
                            "    return Err(StatusCode::FORBIDDEN);\n"
                            "}"
                        ),
                    ))

            # ── Rate Limiting ─────────────────────────────────────────────────
            if _SENSITIVE_ENDPOINTS.search(route_path):
                window_full = "\n".join(lines[max(0,i-3):min(len(lines),i+8)])
                if not _RATE_LIMIT_PATTERNS.search(window_full):
                    findings.append(VulnerabilityDetail(
                        flaw_type="MISSING_RATE_LIMIT",
                        line_number=i,
                        severity_level="MEDIUM",
                        vulnerability_description=(
                            f"Sensitive endpoint `{route_path}` has no rate limiting — "
                            "vulnerable to brute force attacks."
                        ),
                        remediation_patch=(
                            "use actix_governor::{Governor, GovernorConfigBuilder};\n\n"
                            "let governor_conf = GovernorConfigBuilder::default()\n"
                            "    .per_second(60)\n"
                            "    .burst_size(5)\n"
                            "    .finish()\n"
                            "    .unwrap();\n\n"
                            f'.route("{route_path}", {method_name}(handler)\n'
                            "    .layer(Governor::new(&governor_conf)))"
                        ),
                    ))

        # ── XSS ──────────────────────────────────────────────────────────────
        if re.search(r'PreEscaped\s*\(', line):
            if re.search(r'\w+\s*\+|format!', line):
                findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description=(
                        "PreEscaped() used with dynamic content — "
                        "bypasses Maud/Askama auto-escaping, potential XSS."
                    ),
                    remediation_patch=(
                        "// Never wrap user input in PreEscaped()\n"
                        "// Use the auto-escaping default in Maud/Askama\n"
                        "html! { p { (user_input) } }  // auto-escaped safely"
                    ),
                ))

        # XSS taint via helper function call — e.g. render_greeting(name) returned/used directly
        html_call_match = re.search(r"(\w+)\s*\(", line)
        if html_call_match and html_call_match.group(1) in unsafe_html_funcs:
            findings.append(VulnerabilityDetail(
                flaw_type="XSS",
                line_number=i,
                severity_level="HIGH",
                vulnerability_description=(
                    f"Call to `{html_call_match.group(1)}()` returns unescaped HTML built "
                    "from string concatenation (detected via same-file function body scan) "
                    "— XSS risk propagated through a helper function."
                ),
                remediation_patch=(
                    "// Use Maud or Askama's auto-escaping templates instead of\n"
                    "// returning raw concatenated HTML strings from helper functions"
                ),
            ))

    return findings, (time.perf_counter() - start) * 1000