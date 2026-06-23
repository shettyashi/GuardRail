"""
GuardRail AI FastAPI microservice.
Receives scan requests from the Streamlit UI, delegates to the AST engine,
and returns structured vulnerability reports.
"""

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

from backend.schemas import ScanRequest, ScanResponse
from backend.engine import run_scan
load_dotenv()
API_KEY = os.getenv("GUARDRAIL_API_KEY")
if not API_KEY:
    raise RuntimeError(
        "GUARDRAIL_API_KEY is not set. Create a .env file with "
        "GUARDRAIL_API_KEY=<your-secret> before starting the server."
    )

app = FastAPI(
    title="GuardRail AI – Security Scanner API",
    description=(
        "Static Application Security Testing (SAST) microservice. "
        "Analyses Python source code via AST walking – code is never executed."
    ),
    version="1.0.0",
)

# Allow the Streamlit frontend (any localhost origin during development)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "guardrail-ai-backend"}


@app.post("/api/v1/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    """
    Accepts a raw Python source string, runs AST-based static analysis,
    and returns a structured list of identified vulnerabilities.

    The source code is processed entirely in-memory and is never written
    to disk (zero-telemetry ephemeral model – §5.1).
    """
    try:
        findings, duration_ms = run_scan(request.source_code, request.language)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Scanner error: {exc}") from exc

    return ScanResponse(
        execution_duration_ms=round(duration_ms, 3),
        total_flaws_identified=len(findings),
        vulnerabilities_list=findings,
    )
