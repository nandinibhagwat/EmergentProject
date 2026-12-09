"""Simulated founder judgements for the importance model, until real ones exist.

The app learns feature importance from "which feature matters more?" answers
(Teach Shipgate). Before a team has answered any, the model is trained on
simulated judgements with a known answer:

* Each simulated app has 5-12 features drawn from a catalogue of realistic
  feature types (payments, sign-in, orders, admin, content, marketing, ...).
  Every type has a hidden business value: what a founder would lose if it broke.
* A feature gets a realistic name (sometimes an unhelpful one like "flow" or
  "dashboard"), routes, pages, tables and dependants, and the app's own signal
  code (criticality, reach, blast, sensitivity) is computed from those.
* A simulated founder compares two features and picks the one with the higher
  hidden value, with noise (founders disagree and make mistakes).

The model never sees the hidden value, only the signals, so it must learn how
much each signal says about what founders actually care about.

    python -m importance.simulate_labels --apps 3000 --out data/sim_importance_labels.json
"""

import argparse
import json
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "api"))

from app.analysis.features import Edge, Feature, FeatureGraph  # noqa: E402
from app.analysis.importance import feature_importance  # noqa: E402

# type: (hidden value, name variants, route range, page prob, tables, dependants range)
CATALOGUE = {
    "payments": (0.97, ["checkout", "payment", "billing", "subscription", "stripe", "pay", "purchase"], (2, 6), 0.8, ["payments", "orders", "customers"], (1, 4)),
    "auth": (0.93, ["auth", "login", "session", "signin", "account-access", "identity"], (2, 6), 0.9, ["users", "sessions"], (2, 6)),
    "orders": (0.85, ["order", "orders", "fulfilment", "shipment", "booking", "reservation"], (2, 7), 0.7, ["orders", "order_items"], (1, 4)),
    "core": (0.75, ["product", "inventory", "listing", "project", "workspace", "course", "menu"], (3, 9), 0.9, ["products", "items"], (1, 5)),
    "accounts": (0.7, ["user", "profile", "account", "customer", "member", "patient"], (2, 6), 0.7, ["users", "profiles", "addresses"], (1, 4)),
    "webhook": (0.72, ["webhook", "events", "callback", "integration"], (1, 2), 0.0, ["orders", "payments"], (0, 2)),
    "admin": (0.6, ["admin", "backoffice", "staff", "moderation", "ops"], (2, 8), 0.8, ["users", "audit_log"], (0, 2)),
    "messaging": (0.55, ["message", "chat", "notification", "email", "inbox"], (2, 5), 0.7, ["messages", "notifications"], (0, 3)),
    "files": (0.5, ["upload", "file", "media", "attachment", "document"], (1, 4), 0.5, ["files"], (0, 2)),
    "search": (0.42, ["search", "catalog", "explore", "browse", "discover"], (1, 3), 0.8, [], (0, 2)),
    "analytics": (0.35, ["analytics", "report", "dashboard", "stats", "insights"], (1, 4), 0.9, ["events"], (0, 1)),
    "settings": (0.3, ["settings", "preferences", "config", "theme"], (1, 3), 0.8, ["settings"], (0, 1)),
    "content": (0.25, ["blog", "post", "article", "faq", "help", "docs"], (1, 4), 0.9, ["posts"], (0, 1)),
    "marketing": (0.2, ["home", "landing", "pricing", "about", "contact", "newsletter"], (0, 2), 1.0, ["leads"], (0, 1)),
}
VAGUE = ["flow", "main", "app", "page", "module", "feature", "core", "service", "dashboard", "manage"]


def make_feature(rng: random.Random, i: int, kind: str) -> tuple[Feature, float]:
    value, names, (r0, r1), p_page, tables, _ = CATALOGUE[kind]
    name = rng.choice(names) if rng.random() > 0.2 else rng.choice(VAGUE)  # 20% unhelpful names
    key = f"{name}{i}" if rng.random() < 0.3 else name
    routes = [f"GET /api/{key}/{j}" for j in range(rng.randint(r0, r1))]
    own_tables = [t for t in tables if rng.random() < 0.7]
    if rng.random() < 0.15:  # sometimes a sensitive-looking table in an unimportant feature
        own_tables.append(rng.choice(["users", "sessions", "customers"]))
    f = Feature(key=key, name=key.title(), routes=routes, tables=own_tables, has_api=bool(routes), has_page=rng.random() < p_page)
    # the founder's view: type value plus this app's own circumstances
    return f, min(1.0, max(0.0, value + rng.gauss(0, 0.08)))


def make_app(rng: random.Random) -> list[tuple[str, dict, float]]:
    kinds = rng.sample(list(CATALOGUE), rng.randint(5, min(12, len(CATALOGUE))))
    feats, values = {}, {}
    for i, kind in enumerate(kinds):
        f, v = make_feature(rng, i, kind)
        while f.key in feats:
            f.key += "x"
        feats[f.key] = f
        values[f.key] = (kind, v)
    keys = list(feats)
    edges = []
    for k in keys:
        lo, hi = CATALOGUE[values[k][0]][5]
        for t in rng.sample([x for x in keys if x != k], min(len(keys) - 1, rng.randint(lo, hi))):
            edges.append(Edge(source=k, target=t, weight=rng.uniform(0.2, 0.9), reasons=["calls the API"]))
    graph = FeatureGraph(features=feats, edges=edges, file_owner={})
    return [(k, feature_importance(graph, k).signals, values[k][1]) for k in keys]


def judge(rng: random.Random, va: float, vb: float) -> bool:
    """True if the simulated founder picks a. Close calls are coin flips; 7% are plain mistakes."""
    if rng.random() < 0.07:
        return rng.random() < 0.5
    return rng.random() < 1 / (1 + math.exp(-(va - vb) / 0.06))


def simulate(n_apps: int, seed: int = 11) -> list[dict]:
    rng = random.Random(seed)
    labels = []
    for app_id in range(n_apps):
        rows = make_app(rng)
        pairs = [(a, b) for i, a in enumerate(rows) for b in rows[i + 1 :]]
        for a, b in rng.sample(pairs, min(len(pairs), 12)):
            win = judge(rng, a[2], b[2])
            labels.append({
                "app": app_id,
                "a": a[0], "b": b[0],
                "winner": a[0] if win else b[0],
                "signals": {a[0]: a[1], b[0]: b[1]},
            })
    return labels


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apps", type=int, default=3000)
    ap.add_argument("--out", default="data/sim_importance_labels.json")
    args = ap.parse_args()
    labels = simulate(args.apps)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(labels))
    print(f"{len(labels)} simulated judgements from {args.apps} apps -> {args.out}")


if __name__ == "__main__":
    main()
