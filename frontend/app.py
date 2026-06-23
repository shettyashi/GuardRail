"""
GuardRail AI  Streamlit frontend (port 8501).
Provides the code-editor playground and renders the vulnerability
remediation report returned by the FastAPI backend.
"""

import httpx
import streamlit as st


# ── Page config ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="GuardRail",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Custom CSS – dark terminal aesthetic ──────────────────────────────────────

st.markdown(
    """
    <style>
    /* ---------- global ---------- */
    html, body, [data-testid="stAppViewContainer"] {
        background-color: #0d1117;
        color: #e6edf3;
        font-family: 'JetBrains Mono', 'Fira Code', monospace;
    }
    [data-testid="stSidebar"] { background-color: #161b22; }

    /* ---------- headings ---------- */
    h1 { color: #58a6ff; letter-spacing: -0.5px; }
    h2, h3 { color: #8b949e; font-weight: 500; }

    /* ---------- buttons ---------- */
    .stButton > button {
        background: linear-gradient(135deg, #238636 0%, #2ea043 100%);
        color: #ffffff;
        border: none;
        border-radius: 6px;
        font-family: inherit;
        font-weight: 600;
        padding: 0.5rem 1.5rem;
        transition: opacity 0.15s;
    }
    .stButton > button:hover { opacity: 0.85; }

    /* ---------- severity badges ---------- */
    .badge-high   { background:#da3633; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.75rem; font-weight:700; }
    .badge-medium { background:#d29922; color:#000; padding:2px 8px; border-radius:4px; font-size:0.75rem; font-weight:700; }
    .badge-low    { background:#388bfd; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.75rem; font-weight:700; }

    /* ---------- code blocks ---------- */
    .stCodeBlock { border-radius: 8px; }

    /* ---------- metric cards ---------- */
    [data-testid="metric-container"] {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 0.75rem 1rem;
    }

    /* ---------- expanders ---------- */
    [data-testid="stExpander"] {
        border: 1px solid #30363d;
        border-radius: 8px;
        background: #161b22;
    }

    /* ---------- text area ---------- */
    textarea {
        font-family: 'JetBrains Mono', 'Fira Code', monospace !important;
        font-size: 0.85rem !important;
        background-color: #0d1117 !important;
        color: #e6edf3 !important;
        border: 1px solid #30363d !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# ── Constants ─────────────────────────────────────────────────────────────────
import os
from dotenv import load_dotenv

load_dotenv()

BACKEND_URL = "http://127.0.0.1:8000/api/v1/scan"
GUARDRAIL_API_KEY = os.getenv("GUARDRAIL_API_KEY")

if not GUARDRAIL_API_KEY:
    st.error(
        "❌ GUARDRAIL_API_KEY is not set. Create a .env file with "
        "GUARDRAIL_API_KEY=<your-secret> in the project root."
    )
    st.stop()

SEVERITY_ICONS = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🔵"}
FLAW_LABELS = {
    "SQL_INJECTION":    "SQL Injection",
    "MISSING_AUTH":     "Missing Auth",
    "HARDCODED_SECRET": "Hardcoded Secret",
    "BOLA_IDOR":        "Broken Object Level Authorization (IDOR)",
    "PARSE_ERROR":      "Parse Error",
    "XSS":                  "Cross-Site Scripting (XSS)",
    "UNSUPPORTED_LANGUAGE": "Unsupported Language",
}

SAMPLE_VULNERABLE_CODE = '''\
import os
from fastapi import FastAPI
import sqlite3

app = FastAPI()

# Hardcoded secret – never do this
JWT_SECRET_KEY = "s3cr3t-jwt-key-abc123XYZ!"
AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMI"

@app.get("/users")
def get_users(user_id: str):
    """No auth dependency – endpoint is publicly exposed."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # SQL injection via f-string
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchall()

@app.post("/admin/delete")
def delete_user(user_id: str):
    """Another unprotected route."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # SQL injection via string concatenation
    cursor.execute("DELETE FROM users WHERE id = " + user_id)
    conn.commit()
'''

# ── Header ────────────────────────────────────────────────────────────────────

st.markdown("# 🛡️ Guardrail AI")
st.markdown(
    "<p style='color:#8b949e; margin-top:-0.5rem;'>"
    "Static Application Security Testing &nbsp;·&nbsp; "
    "Python AST engine &nbsp;·&nbsp; Zero code execution &nbsp;·&nbsp; Zero telemetry"
    "</p>",
    unsafe_allow_html=True,
)
st.divider()

# ── Input panel ───────────────────────────────────────────────────────────────

col_input, col_spacer = st.columns([3, 1])

with col_input:
    st.markdown("### Paste code to scan")

left, right = st.columns([1, 1])

with left:
    if st.button("Load vulnerable example"):
        st.session_state["code_input"] = SAMPLE_VULNERABLE_CODE

source_code: str = st.text_area(
    label="source_code",
    value=st.session_state.get("code_input", SAMPLE_VULNERABLE_CODE),
    height=340,
    max_chars=50_000,
    label_visibility="collapsed",
    key="code_input",
    placeholder="# paste your code here…",
)

char_count = len(source_code)
st.caption(f"{char_count:,} / 50,000 characters")

col_lang, col_fw = st.columns(2)

with col_lang:
    language = st.selectbox(
        "Language",
        ["Python", "JavaScript", "TypeScript", "Java", "Go", "Rust","Other"],
        index=0,
    )

with col_fw:
    framework = st.selectbox(
        "Framework context",
        ["FastAPI", "Flask", "Django", "Express", "Spring", "Gin", "Actix", "Generic"],
        index=0,
    )

scan_button = st.button("▶  Run Security Scan", use_container_width=False)

# ── Scan logic ────────────────────────────────────────────────────────────────

if scan_button:
    if char_count < 10:
        st.warning("Please enter at least 10 characters of Python code.")
        st.stop()

    with st.spinner("Scanning… (AST walker running)"):
        try:
            resp = httpx.post(
                BACKEND_URL,
                json={"source_code": source_code, "framework_context": framework, "language": language.lower()},
                timeout=15.0,
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.ConnectError:
            st.error(
                "❌ Cannot reach the GuardRail backend. "
                "Make sure `uvicorn backend.main:app --port 8000` is running."
            )
            st.stop()
        except httpx.HTTPStatusError as exc:
            st.error(f"Backend returned {exc.response.status_code}: {exc.response.text}")
            st.stop()

    vulns = data["vulnerabilities_list"]
    total = data["total_flaws_identified"]
    duration = data["execution_duration_ms"]

    # ── Summary metrics ───────────────────────────────────────────────────────

    st.divider()
    st.markdown("## Scan Results")

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Vulnerabilities found", total)
    m2.metric("Scan duration", f"{duration:.1f} ms")
    high_count = sum(1 for v in vulns if v["severity_level"] == "HIGH")
    m3.metric("HIGH severity", high_count, delta=None)
    m4.metric("Lines of code scanned", source_code.count("\n") + 1)

    if total == 0:
        st.success("✅ No vulnerabilities detected in this code block.")
        st.stop()

    st.markdown(f"**{total} issue{'s' if total != 1 else ''} identified** – review each finding below.")
    st.divider()

    # ── Per-vulnerability cards ───────────────────────────────────────────────

    for i, vuln in enumerate(vulns, start=1):
        sev   = vuln["severity_level"]
        ftype = vuln["flaw_type"]
        icon  = SEVERITY_ICONS.get(sev, "⚪")
        label = FLAW_LABELS.get(ftype, ftype)
        badge_cls = f"badge-{sev.lower()}"

        header_html = (
            f"{icon} &nbsp;<strong>#{i} – {label}</strong>"
            f"&nbsp;&nbsp;<span class='{badge_cls}'>{sev}</span>"
            f"&nbsp;&nbsp;<span style='color:#8b949e; font-size:0.85rem;'>line {vuln['line_number']}</span>"
        )

        with st.expander(f"#{i} – {label}  ·  Line {vuln['line_number']}  ·  {sev}", expanded=True):
            st.markdown(header_html, unsafe_allow_html=True)
            st.markdown("")

            left_col, right_col = st.columns(2)

            with left_col:
                st.markdown("**🔍 Vulnerability**")
                st.info(vuln["vulnerability_description"])

                # Highlight the vulnerable source line
                lines = source_code.splitlines()
                lineno = vuln["line_number"] - 1
                if 0 <= lineno < len(lines):
                    snippet_start = max(0, lineno - 1)
                    snippet_end   = min(len(lines), lineno + 2)
                    snippet       = "\n".join(lines[snippet_start:snippet_end])
                    st.markdown(f"*Source context (line {vuln['line_number']}):*")
                    st.code(snippet, language="python")

            with right_col:
                st.markdown("**✅ Remediation patch**")
                st.success("Apply this fix:")
                st.code(vuln["remediation_patch"], language="python")

    st.divider()
    st.caption(
        "GuardRail performs **static analysis only** – your code is never executed "
        "and is discarded from memory immediately after scanning."
    )
