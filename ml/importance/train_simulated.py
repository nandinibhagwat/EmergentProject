"""Train the importance model on simulated judgements, tested on unseen apps.

    python -m importance.simulate_labels --apps 3000 --out data/sim_importance_labels.json
    python -m importance.train_simulated --labels data/sim_importance_labels.json --out models/importance.json

When a team exports real Teach Shipgate answers, train_importance.py retrains on
those instead (and they can be mixed in with --labels real.json).
"""

import argparse
import json
from pathlib import Path

import numpy as np

from importance.train_importance import DEFAULT, accuracy, fit, pairs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--out", default="models/importance.json")
    args = ap.parse_args()
    labels = json.loads(Path(args.labels).read_text())
    apps = sorted({r["app"] for r in labels})
    rng = np.random.default_rng(7)
    test_apps = set(rng.choice(apps, size=len(apps) // 4, replace=False).tolist())
    train = [r for r in labels if r["app"] not in test_apps]
    test = [r for r in labels if r["app"] in test_apps]
    Xtr, ytr = pairs(train)
    Xte, yte = pairs(test)
    w = fit(Xtr, ytr)
    metrics = {
        "source": "simulated founder judgements (see ml/importance/simulate_labels.py)",
        "train_judgements": len(train),
        "test_judgements": len(test),
        "test_apps": len(test_apps),
        "heldout_pairwise_accuracy": round(accuracy(w, Xte, yte), 4),
        "rules_pairwise_accuracy": round(accuracy(DEFAULT, Xte, yte), 4),
    }
    print(json.dumps({"weights": w, "metrics": metrics}, indent=2))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps({"version": "importance-sim-v1", "weights": w, "metrics": metrics}, indent=2))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
