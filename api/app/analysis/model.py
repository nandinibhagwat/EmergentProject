"""Shared data types for the analysis pipeline."""

from dataclasses import asdict, dataclass, field
from typing import Literal

Category = Literal["security", "quality", "deploy"]
Severity = Literal["critical", "high", "medium", "low", "info"]

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Finding:
    rule_id: str
    category: Category
    severity: Severity
    title: str
    detail: str
    fix: str
    file: str | None = None
    line: int | None = None
    evidence: str | None = None  # always redacted for secrets
    cwe: str | None = None
    confidence: float = 0.9
    feature: str | None = None  # feature key, filled in by the feature mapper
    agent: dict | None = None  # the triage agent's verdict, reason and cited evidence

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Route:
    method: str  # GET, POST, ... or ANY
    path: str
    file: str
    line: int
    framework: str
    has_auth: bool
    auth_evidence: str | None = None
    kind: Literal["api", "page"] = "api"


@dataclass
class CheckResult:
    """One deployment-readiness check."""

    key: str
    label: str
    passed: bool
    weight: int
    detail: str
    gate: bool = False  # a failed gate caps the deployment score


@dataclass
class AnalysisContext:
    findings: list[Finding] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    checks: list[CheckResult] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
