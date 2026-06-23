"""
GuardRail AI Pydantic data contracts.
These models are the strict boundary between the Streamlit UI and the
FastAPI analysis engine (§4 of the spec).
"""

from typing import List, Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    source_code: str = Field(
        ...,
        min_length=10,
        max_length=50_000,
        description="Raw Python source to be evaluated (never persisted).",
    )
    framework_context: str = Field(
        "FastAPI",
        description="Target framework hint for route-parser rule filters.",
    )
    language: str = Field(
        "python",
        description="Programming language of the submitted code.",
    )


class VulnerabilityDetail(BaseModel):
    flaw_type: str
    line_number: int
    severity_level: Literal["HIGH", "MEDIUM", "LOW"]
    vulnerability_description: str
    remediation_patch: str


class ScanResponse(BaseModel):
    execution_duration_ms: float
    total_flaws_identified: int
    vulnerabilities_list: List[VulnerabilityDetail]
