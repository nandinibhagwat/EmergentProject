"""Fit the impact model: P(B breaks with A) from edge signals.

Logistic regression on the rows from generate_cochange.py, split by repository
so the score reflects unseen apps. Reports AUC and Brier score next to the
hand-set heuristic, and writes the JSON the API loads via IMPACT_MODEL_PATH:

    {"bias": b, "weights": {"calls_api": w, ...}, "metrics": {...}}

    python -m impact.train_impact --rows data/impact_rows.jsonl --out models/impact.json
"""

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

FEATURES = ["calls_api", "shared_tables", "shared_specific_code", "shared_common_code", "same_file"]


def load(path: Path):
    rows = [json.loads(line) for line in path.open()]
    X = np.array([[r["signals"].get(k, 0.0) for k in FEATURES] for r in rows])
    y = np.array([r["label"] for r in rows])
    h = np.array([r["heuristic"] for r in rows])
    groups = np.array([r["repo"] for r in rows])
    return X, y, h, groups


def safe_auc(y, p):
    return float(roc_auc_score(y, p)) if len(set(y)) == 2 else None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", default="data/impact_rows.jsonl")
    ap.add_argument("--out", default="models/impact.json")
    args = ap.parse_args()
    X, y, h, groups = load(Path(args.rows))
    print(f"{len(y)} rows from {len(set(groups))} repos, positive rate {y.mean():.3f}")

    split = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=7)
    tr, te = next(split.split(X, y, groups))
    model = LogisticRegression(C=1.0, class_weight=None, max_iter=1000).fit(X[tr], y[tr])
    p = model.predict_proba(X[te])[:, 1]
    metrics = {
        "rows": int(len(y)),
        "repos": int(len(set(groups))),
        "test_auc": safe_auc(y[te], p),
        "test_brier": float(brier_score_loss(y[te], p)),
        "heuristic_auc": safe_auc(y[te], h[te]),
        "heuristic_brier": float(brier_score_loss(y[te], np.clip(h[te], 0, 1))),
    }
    print(json.dumps(metrics, indent=2))

    final = LogisticRegression(C=1.0, max_iter=1000).fit(X, y)
    out = {
        "bias": float(final.intercept_[0]),
        "weights": {k: float(w) for k, w in zip(FEATURES, final.coef_[0], strict=True)},
        "metrics": metrics,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
