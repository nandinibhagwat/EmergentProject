"""Feature importance (0-100) and fix priority.

importance = w_crit * criticality + w_reach * reach + w_blast * blast radius + w_sens * sensitivity

Default weights come from the plan. Teams can label pairs of features ("which
matters more?") in the app; ml/importance fits new weights from those labels and
writes them to IMPORTANCE_MODEL_PATH.
"""

import json
import math
import os
import re
from dataclasses import dataclass
from functools import lru_cache

from app.analysis.features import Feature, FeatureGraph
from app.analysis.impact import blast_radius
from app.analysis.model import SEVERITY_ORDER, Finding
from app.analysis.models import model_path

CRITICALITY = [
    (
        re.compile(r"auth|login|session|password"),
        0.95,
        "Sign-in: if it breaks nobody can use the app",
    ),
    (
        re.compile(r"checkout|payment|billing|subscription|invoice|order"),
        0.95,
        "Handles money or orders",
    ),
    (re.compile(r"webhook"), 0.8, "Receives events from other services, often payments"),
    (re.compile(r"admin"), 0.75, "Admin access: mistakes affect every user"),
    (re.compile(r"user|account|profile|customer|patient|employee"), 0.75, "Holds personal data"),
    (
        re.compile(r"booking|appointment|reservation|inventory|stock|product|cart"),
        0.8,
        "Core business flow",
    ),
    (re.compile(r"upload|file|message|chat|notification|email"), 0.65, "Moves user content"),
    (
        re.compile(r"search|list|catalog|report|analytics|dashboard"),
        0.55,
        "Helps users find or review data",
    ),
    (re.compile(r"setting|preference"), 0.45, "Settings"),
    (re.compile(r"home"), 0.6, "Landing page: first thing visitors see"),
    (
        re.compile(r"content|about|blog|faq|terms|privacy|contact|career|help|legal"),
        0.25,
        "Informational page",
    ),
]
SENSITIVE_TABLE = re.compile(
    r"user|account|profile|payment|order|invoice|card|customer|patient|session|token|address|message"
)

DEFAULT_WEIGHTS = {"criticality": 0.45, "reach": 0.20, "blast": 0.20, "sensitivity": 0.15}


@lru_cache
def _weights(path: str | None) -> dict:
    if path and os.path.isfile(path):
        with open(path) as fh:
            return json.load(fh)["weights"]
    return DEFAULT_WEIGHTS


def criticality(feature: Feature) -> tuple[float, str]:
    for pattern, score, why in CRITICALITY:
        if pattern.search(feature.key):
            return score, why
    return 0.5, "General feature"


@dataclass
class Importance:
    score: float
    signals: dict
    reasons: list[str]


def feature_importance(graph: FeatureGraph, key: str) -> Importance:
    f = graph.features[key]
    crit, why = criticality(f)
    reach = min(1.0, (len(f.routes) + (2 if f.has_page else 0)) / 8)
    blast = min(1.0, blast_radius(graph, key) / 2)
    sens = min(1.0, sum(1 for t in f.tables if SENSITIVE_TABLE.search(t)) / 2) or (
        0.5 if crit >= 0.75 else 0.0
    )
    signals = {
        "criticality": round(crit, 3),
        "reach": round(reach, 3),
        "blast": round(blast, 3),
        "sensitivity": round(sens, 3),
    }
    w = _weights(model_path("importance"))
    score = 100 * sum(w[k] * v for k, v in signals.items()) / sum(w.values())
    reasons = [why]
    if blast >= 0.3:
        reasons.append("Other features depend on it")
    if sens >= 0.5:
        reasons.append("Touches sensitive data")
    if reach >= 0.5:
        reasons.append("Many routes or pages")
    return Importance(round(score, 1), signals, reasons)


EFFORT = {  # rough fix effort, 1 (minutes) to 5 (days)
    "secret": 1,
    "env-file-committed": 1,
    "tls-disabled": 1,
    "debug-enabled": 1,
    "cors": 1,
    "insecure-cookie": 1,
    "deploy-": 2,
    "rls-disabled": 2,
    "rls-policy-true": 2,
    "firebase": 2,
    "route-no-auth": 2,
    "webhook-unsigned": 2,
    "deps-": 2,
    "hardcoded-jwt-secret": 1,
    "secret-env-fallback": 1,
    "route-idor": 3,
    "sql-injection": 3,
    "py-sql": 3,
    "nosql": 3,
    "xss": 2,
    "plaintext-password": 3,
    "weak-password-hash": 3,
    "command-injection": 3,
    "path-traversal": 3,
    "complex-function": 4,
    "long-file": 4,
    "no-tests": 5,
    "live-broken": 3,
}
SEV_WEIGHT = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.15, "info": 0.0}


def effort_for(rule_id: str) -> int:
    for prefix, e in EFFORT.items():
        if rule_id.startswith(prefix):
            return e
    return 2


def prioritise(findings: list[Finding], importance: dict[str, float]) -> list[dict]:
    rows = []
    for idx, f in enumerate(findings):
        if f.severity == "info":
            continue
        imp = importance.get(f.feature or "", 50.0)
        effort = effort_for(f.rule_id)
        priority = imp / 100 * SEV_WEIGHT[f.severity] * f.confidence / math.sqrt(effort) * 100
        if f.category == "security" and f.severity == "critical":
            bucket = "fix_now"
        elif priority >= 25 or (f.category == "security" and f.severity == "high"):
            bucket = "fix_now" if priority >= 35 else "fix_soon"
        elif f.severity in ("low",) and imp < 45 or priority < 6:
            bucket = "safe_to_skip"
        else:
            bucket = "fix_soon"
        rows.append(
            {
                "finding": idx,
                "priority": round(priority, 1),
                "bucket": bucket,
                "effort": effort,
                "importance": imp,
            }
        )
    return sorted(
        rows,
        key=lambda r: (
            -SEVERITY_ORDER[findings[r["finding"]].severity] * (r["bucket"] == "fix_now"),
            -r["priority"],
        ),
    )
