"""Score Shipgate's engine against the benchmark apps in this folder.

Usage (from the repository root):
    python examples/evaluate.py            # human-readable report
    python examples/evaluate.py --json     # machine-readable, for CI or the metrics doc

Each example folder has an expected.json with the issues the engine must find,
issues it must not report, grade bounds, impact pairs and importance orderings.
The script prints precision and recall over labelled findings plus pass/fail for
the other checks, and exits non-zero if any example regresses.
"""

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "api"))

from app.analysis.repo import Repo  # noqa: E402
from app.analysis.report import build_report  # noqa: E402

SEV = ["info", "low", "medium", "high", "critical"]


def load(folder: Path) -> Repo:
    files = {}
    for path in folder.rglob("*"):
        rel = path.relative_to(folder).as_posix()
        if path.is_file() and rel != "expected.json":
            files[rel] = path.read_text(errors="replace")
    return Repo.from_dict(files)


def matches(f: dict, spec: dict) -> bool:
    return (
        f["rule_id"] == spec["rule_id"]
        and (spec.get("file") is None or f["file"] == spec["file"])
        and spec.get("title_contains", "") in f["title"]
    )


def evaluate(folder: Path) -> dict:
    exp = json.loads((folder / "expected.json").read_text())
    report = build_report(load(folder))
    findings = report["findings"]
    out = {"example": folder.name, "checks": [], "scores": report["scores"]}

    def check(name, ok, detail=""):
        out["checks"].append({"name": name, "ok": bool(ok), "detail": detail})

    found = [any(matches(f, s) for f in findings) for s in exp["must_find"]]
    for spec, ok in zip(exp["must_find"], found, strict=True):
        check(f"finds {spec['rule_id']} {spec.get('title_contains', '')}".strip(), ok)
    for spec in exp.get("must_not_find", []):
        hit = [f["title"] for f in findings if matches(f, spec)]
        check(f"does not report {spec['rule_id']} {spec.get('title_contains', '')}".strip(), not hit, "; ".join(hit))

    # Precision over security findings: a security finding counts as correct when it
    # matches a must_find entry. Deploy hygiene findings are not labelled.
    security = [f for f in findings if f["category"] == "security" and f["severity"] != "info"]
    tp = sum(1 for f in security if any(matches(f, s) for s in exp["must_find"]))
    out["recall"] = round(sum(found) / len(found), 3) if found else None
    out["precision"] = round(tp / len(security), 3) if security and exp["must_find"] else None

    cap = exp.get("max_findings_at_or_above")
    if cap:
        n = sum(1 for f in findings if SEV.index(f["severity"]) >= SEV.index(cap["severity"]))
        check(f"at most {cap['count']} findings at {cap['severity']} or above", n <= cap["count"],
              "; ".join(f["title"] for f in findings if SEV.index(f["severity"]) >= SEV.index(cap["severity"])))

    s, g = report["scores"], exp.get("grades", {})
    for key, label in (("overall", "overall"), ("security", "security"), ("deploy", "deploy")):
        if f"{key}_max" in g:
            check(f"{label} score <= {g[key + '_max']}", s[key] <= g[key + "_max"], str(s[key]))
        if f"{key}_min" in g:
            check(f"{label} score >= {g[key + '_min']}", s[key] >= g[key + "_min"], str(s[key]))

    feats = {f["key"]: f for f in report["features"]}
    for pair in exp.get("impact", []):
        ranked = [i["feature"] for i in feats.get(pair["broken"], {}).get("impact", [])]
        probs = {i["feature"]: i["probability"] for i in feats.get(pair["broken"], {}).get("impact", [])}
        if "within_top" in pair:
            n = pair["within_top"]
            rank = ranked.index(pair["affects"]) + 1 if pair["affects"] in ranked else None
            check(f"{pair['broken']} breaking: {pair['affects']} in its top {n} affected features",
                  rank is not None and rank <= n, f"rank={rank}")
        if "min_probability" in pair:
            p = probs.get(pair["affects"], 0)
            check(f"{pair['broken']} breaking affects {pair['affects']} (p >= {pair['min_probability']})",
                  p >= pair["min_probability"], f"p={p}")
    for hi, lo in exp.get("importance_order", []):
        a, b = feats.get(hi, {}).get("importance", -1), feats.get(lo, {}).get("importance", -1)
        check(f"{hi} is more important than {lo}", a > b, f"{a} vs {b}")
    out["passed"] = all(c["ok"] for c in out["checks"])
    return out


def main() -> int:
    results = [evaluate(p) for p in sorted(HERE.iterdir()) if (p / "expected.json").is_file()]
    if "--json" in sys.argv:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"\n{r['example']}: grade {r['scores']['grade']} (overall {r['scores']['overall']}, "
                  f"security {r['scores']['security']}, quality {r['scores']['quality']}, deploy {r['scores']['deploy']})")
            if r["recall"] is not None:
                print(f"  recall {r['recall']:.0%}, precision {r['precision']:.0%}")
            for c in r["checks"]:
                print(f"  {'PASS' if c['ok'] else 'FAIL'}  {c['name']}" + (f"  [{c['detail']}]" if c["detail"] and not c["ok"] else ""))
    return 0 if all(r["passed"] for r in results) else 1


if __name__ == "__main__":
    os.environ.setdefault("SECRET_KEY", "x" * 40)
    sys.exit(main())
