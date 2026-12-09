"""Distil the LLM's judgement into a tiny model the API can run anywhere.

Trains logistic regression on Shipgate's secret_features() with the teacher's
soft labels (p >= 0.5 is a secret), split by repository, and compares it with
the hand-written heuristic. Writes the JSON loaded via SECRET_MODEL_PATH.

    python -m secretmodel.train_secret_model --labels data/secret_labels.jsonl --out models/secret.json
"""

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from common.engine import secret_features

import app.analysis.secrets as engine_secrets  # noqa: E402 - path set by common.engine


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", default="data/secret_labels.jsonl")
    ap.add_argument("--out", default="models/secret.json")
    args = ap.parse_args()
    rows = [json.loads(line) for line in Path(args.labels).open()]
    keys = list(secret_features("a", "b", "c"))
    X = np.array([[secret_features(r["name"], r["value"], r["context"])[k] for k in keys] for r in rows])
    y = np.array([int(r["p_secret"] >= 0.5) for r in rows])
    groups = np.array([r["repo"] for r in rows])
    heur = np.array([engine_secrets.heuristic_score(r["name"], r["value"], r["context"]) for r in rows])
    print(f"{len(y)} candidates, {y.mean():.1%} judged secret by the teacher")

    tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=7).split(X, y, groups))
    m = LogisticRegression(max_iter=2000, class_weight="balanced").fit(X[tr], y[tr])
    p = m.predict_proba(X[te])[:, 1]

    def report(prob):
        pred = prob >= 0.6  # the engine reports a finding at score >= 0.6
        return {
            "auc": float(roc_auc_score(y[te], prob)) if len(set(y[te])) == 2 else None,
            "precision": float(precision_score(y[te], pred, zero_division=0)),
            "recall": float(recall_score(y[te], pred, zero_division=0)),
            "f1": float(f1_score(y[te], pred, zero_division=0)),
        }

    metrics = {"rows": int(len(y)), "model": report(p), "heuristic": report(heur[te])}
    print(json.dumps(metrics, indent=2))
    final = LogisticRegression(max_iter=2000, class_weight="balanced").fit(X, y)
    out = {
        "bias": float(final.intercept_[0]),
        "weights": {k: float(w) for k, w in zip(keys, final.coef_[0], strict=True)},
        "metrics": metrics,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
