SUPPORTED_LANGUAGES = ["python", "javascript", "typescript", "java", "go", "rust"]

UNSUPPORTED_MESSAGE = (
    "Sorry.. The current Scope of the project is only limited to "
    "Python, Go, Rust, Java, JavaScript/Transcript."
)

def run_scan(source_code: str, language: str = "python"):
    lang = language.lower().strip()

    if lang == "typescript":
        lang = "javascript"  # same scanner

    if lang not in SUPPORTED_LANGUAGES:
        from backend.schemas import VulnerabilityDetail
        return ([
            VulnerabilityDetail(
                flaw_type="UNSUPPORTED_LANGUAGE",
                line_number=0,
                severity_level="LOW",
                vulnerability_description=UNSUPPORTED_MESSAGE,
                remediation_patch="Switch to a supported language.",
            )
        ], 0.0)

    if lang == "python":
        from backend.engine.core_scanner import run_scan as _scan
    elif lang == "javascript":
        from backend.engine.js_scanner import run_scan as _scan
    elif lang == "java":
        from backend.engine.java_scanner import run_scan as _scan
    elif lang == "go":
        from backend.engine.go_scanner import run_scan as _scan
    elif lang == "rust":
        from backend.engine.rust_scanner import run_scan as _scan

    return _scan(source_code)