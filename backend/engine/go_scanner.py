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
    r"middleware|Middleware|AuthRequired|JWTAuth|BasicAuth|"
    r"GetClaims|ValidateToken|CheckPermission)",
    re.IGNORECASE,
)

_SENSITIVE_ENDPOINTS = re.compile(
    r"(login|signin|sign-in|register|signup|sign-up|forgot.?password|"
    r"reset.?password|verify|payment|checkout|charge|subscribe|"
    r"auth|token|refresh|2fa|otp|mfa)",
    re.IGNORECASE,
)

_RATE_LIMIT_PATTERNS = re.compile(
    r"(ratelimit|rate_limit|limiter|tollbooth|throttle|"
    r"golang\.org/x/time/rate|ulule/limiter|didip/tollbooth)",
    re.IGNORECASE,
)

_OWNERSHIP_CHECK_PATTERNS = re.compile(
    r"(claims\.(UserID|UserId|ID|Id|Sub)|"
    r"ctx\.Value.*user|GetUserID|getUserId|"
    r"403|forbidden|unauthorized|StatusForbidden|"
    r"== userID|== userId|!= userID|!= userId)",
    re.IGNORECASE,
)

_PATH_PARAM_PATTERNS = re.compile(
    r":(user_?id|account_?id|order_?id|profile_?id|customer_?id|"
    r"record_?id|resource_?id|doc_?id|file_?id|item_?id|post_?id|"
    r"comment_?id|id|pk|uid|oid|rid|fid|pid|cid|mid|tid|sid)"
    r"|\{(user_?id|account_?id|order_?id|id|pk|uid)\}",
    re.IGNORECASE,
)

_ROUTE_PATTERNS = re.compile(
    r"(http\.HandleFunc|r\.(GET|POST|PUT|DELETE|PATCH)|"
    r"router\.(GET|POST|PUT|DELETE|PATCH)|"
    r"mux\.Handle|e\.(GET|POST|PUT|DELETE|PATCH))\s*\(",
    re.IGNORECASE,
)

_XSS_DANGEROUS_PATTERNS = re.compile(
    r"(fmt\.Fprintf.*w,|template\.HTML\(|"
    r"w\.Write\(\[\]byte|html/template)",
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
# Go/Rust scanners are regex-based rather than true-AST (see project README
# for the rationale: real Go/Rust ASTs require shelling out to native
# toolchains, which conflicts with the pure-Python design goal). This means
# the taint tracking below is a heuristic, same-file approximation — it looks
# for `func name(...) ... { ... return <unsafe-pattern> ... }` blocks and
# remembers the function name, then checks if that name is later called and
# assigned to a variable. It will miss multi-return-statement functions,
# functions split across files, and unusual formatting. This is a deliberate
# and disclosed limitation, not a silent gap.

_FUNC_BLOCK_PATTERN = re.compile(
    r"func\s+(?:\([^)]*\)\s+)?(\w+)\s*\([^)]*\)[^{]*\{",
)


def _catalog_tainted_functions(source_code: str):
    """
    Scan the whole file for function definitions and flag any whose body
    (up to the next top-level closing brace, approximated by indentation-
    naive brace counting) returns unsafe SQL, a hardcoded secret, or unsafe
    HTML — so calls to that function elsewhere can be treated as tainted.
    """
    unsafe_sql_funcs = set()
    unsafe_secret_funcs = set()
    unsafe_html_funcs = set()

    for match in _FUNC_BLOCK_PATTERN.finditer(source_code):
        func_name = match.group(1)
        start_idx = match.end()

        # naive brace-matching to find the end of this function body
        depth = 1
        idx = start_idx
        while idx < len(source_code) and depth > 0:
            if source_code[idx] == "{":
                depth += 1
            elif source_code[idx] == "}":
                depth -= 1
            idx += 1
        body = source_code[start_idx:idx]

        # unsafe SQL: a return statement building a string with + or fmt.Sprintf
        if re.search(r"return\s+.*\+\s*\w+", body) or re.search(r"return\s+fmt\.Sprintf\s*\(.*(SELECT|INSERT|UPDATE|DELETE)", body, re.IGNORECASE):
            unsafe_sql_funcs.add(func_name)

        # unsafe secret: a return statement with a high-entropy literal — ONLY
        # when it's a standalone return (not part of a + concatenation, since
        # that's the SQL/HTML-building case already handled separately above
        # and free text like "SELECT * FROM ..." can also score high entropy).
        standalone_return_match = re.search(r'return\s+"([^"]{8,})"\s*$', body, re.MULTILINE)
        if standalone_return_match:
            value = standalone_return_match.group(1)
            if not re.search(r"(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)", value, re.IGNORECASE):
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    unsafe_secret_funcs.add(func_name)

        # unsafe HTML: a return statement concatenating a string containing HTML tags
        for str_match in re.finditer(r'return\s+.*"([^"]*<[a-z]+[^"]*)"', body, re.IGNORECASE):
            unsafe_html_funcs.add(func_name)

    return unsafe_sql_funcs, unsafe_secret_funcs, unsafe_html_funcs


def run_scan(source_code: str):
    start = time.perf_counter()
    findings = []
    lines = source_code.splitlines()

    unsafe_sql_funcs, unsafe_secret_funcs, unsafe_html_funcs = _catalog_tainted_functions(source_code)
    unsafe_vars: set = set()  # variables assigned from a tainted function call

    for i, line in enumerate(lines, start=1):

        # ── Taint propagation via variable assignment from a cataloged func ──
        # e.g.  sql := buildQuery(userID)
        assign_call_match = re.search(r"(\w+)\s*:?=\s*(\w+)\s*\(", line)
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
                    remediation_patch=f'{var_name} := os.Getenv("{called_func.upper()}")',
                ))

        # ── SQL Injection ─────────────────────────────────────────────────────
        if re.search(r'(db\.Query|db\.Exec|db\.QueryRow|rows\.Scan)\s*\(', line):
            if re.search(r'\+\s*\w+|\w+\s*\+', line):
                findings.append(VulnerabilityDetail(
                    flaw_type="SQL_INJECTION",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description="String concatenation in Go SQL query — injection risk.",
                    remediation_patch='rows, err := db.Query("SELECT * FROM users WHERE id = $1", userID)',
                ))
            else:
                # check if the argument is a variable we've tainted via a helper function
                var_arg_match = re.search(r'(?:db\.Query|db\.Exec|db\.QueryRow)\s*\(\s*(\w+)', line)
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
                        remediation_patch='rows, err := db.Query("SELECT * FROM users WHERE id = $1", userID)',
                    ))

        if re.search(r'fmt\.Sprintf\s*\(.*(?:SELECT|INSERT|UPDATE|DELETE)', line, re.IGNORECASE):
            findings.append(VulnerabilityDetail(
                flaw_type="SQL_INJECTION",
                line_number=i,
                severity_level="HIGH",
                vulnerability_description="fmt.Sprintf() used to build SQL query — injection risk.",
                remediation_patch='rows, err := db.Query("SELECT * FROM users WHERE id = $1", userID)',
            ))

        # ── Hardcoded Secrets — direct assignment ─────────────────────────────
        secret_assign = re.search(
            r'(\w+)\s*:?=\s*"([^"]{8,})"', line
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
                        remediation_patch=f'{var_name} := os.Getenv("{var_name.upper()}")',
                    ))

        # ── Hardcoded Secrets — struct/map keys ───────────────────────────────
        secret_map = re.search(
            r'"(\w+)":\s*"([^"]{8,})"', line
        )
        if secret_map:
            key_name = secret_map.group(1)
            value = secret_map.group(2)
            if _SECRET_NAME_PATTERNS.search(key_name):
                if _shannon_entropy(value) > 3.0 or _VALUE_PATTERNS.search(value):
                    findings.append(VulnerabilityDetail(
                        flaw_type="HARDCODED_SECRET",
                        line_number=i,
                        severity_level="HIGH",
                        vulnerability_description=f"Map key `{key_name}` contains a hardcoded secret.",
                        remediation_patch=f'"{key_name}": os.Getenv("{key_name.upper()}")',
                    ))

        # ── Missing Auth on HTTP routes ───────────────────────────────────────
        if _ROUTE_PATTERNS.search(line):
            path_match = re.search(r'"(/[^"]*)"', line)
            route_path = path_match.group(1) if path_match else ""

            # check surrounding lines for auth — strip path from window first
            window = "\n".join(lines[i-1:min(len(lines), i+8)])
            window_no_path = window.replace(route_path, "")
            has_auth = bool(_AUTH_KEYWORDS.search(window_no_path))

            if not has_auth:
                findings.append(VulnerabilityDetail(
                    flaw_type="MISSING_AUTH",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description=f"HTTP route `{route_path}` registered without auth middleware.",
                    remediation_patch=f'r.GET("{route_path}", authMiddleware, handlerFunc)',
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
                            "claims := ctx.Value(\"claims\").(jwt.MapClaims)\n"
                            "if claims[\"userId\"] != userID {\n"
                            "    http.Error(w, \"Forbidden\", http.StatusForbidden)\n"
                            "    return\n"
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
                            'import "golang.org/x/time/rate"\n\n'
                            "limiter := rate.NewLimiter(rate.Every(time.Minute), 5)\n\n"
                            "func rateLimitMiddleware(next http.Handler) http.Handler {\n"
                            "    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                            "        if !limiter.Allow() {\n"
                            "            http.Error(w, \"Too Many Requests\", 429)\n"
                            "            return\n"
                            "        }\n"
                            "        next.ServeHTTP(w, r)\n"
                            "    })\n"
                            "}"
                        ),
                    ))

        # ── XSS ──────────────────────────────────────────────────────────────
        if re.search(r'template\.HTML\s*\(', line):
            if re.search(r'\+|\bfmt\.Sprintf\b', line):
                findings.append(VulnerabilityDetail(
                    flaw_type="XSS",
                    line_number=i,
                    severity_level="HIGH",
                    vulnerability_description=(
                        "template.HTML() used with dynamic content — "
                        "bypasses Go's auto-escaping, potential XSS."
                    ),
                    remediation_patch=(
                        "// Use html/template which auto-escapes by default\n"
                        "// Never cast user input to template.HTML\n"
                        "tmpl := template.Must(template.ParseFiles(\"tmpl.html\"))\n"
                        "tmpl.Execute(w, data)  // auto-escaped safely"
                    ),
                ))

        # XSS taint via helper function call — e.g. w.Write([]byte(renderGreeting(name)))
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
                    "// Use html/template which auto-escapes by default instead of\n"
                    "// returning raw concatenated HTML strings from helper functions"
                ),
            ))

    return findings, (time.perf_counter() - start) * 1000