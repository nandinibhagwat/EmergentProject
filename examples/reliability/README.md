# Reliability check

Fifteen real repositories, each pinned to one commit, scanned three times with the rules
alone (no AI, no OSV lookups). It runs in CI on every push and pull request.

```
python examples/reliability/run.py            # from the repository root
python examples/reliability/run.py --runs 5 --json results.json
```

What it checks:

- **Same code, same result.** Every run must give identical scores and findings.
- **The guard.** Each repository's overall score and deploy-gate verdict must stay where
  they were recorded in `repos.json`. A change that moves a grade fails CI until the new
  result is reviewed and recorded on purpose.
- **Agreement with a hand review.** `human` in `repos.json` is the verdict after reading
  the serious findings by hand, with the reason in `why`.

Results with the rules alone (December 2026):

| | |
|---|---|
| Same result in all 3 runs | 15 of 15 |
| Flawed or unsafe repositories blocked | 7 of 7 |
| Gate verdict agrees with the hand review | 14 of 15 |
| Disagreement | CTFd: blocked, though a mature product. Its 11 serious findings (eval in admin pages, the one-time setup page, an allow-listed plugin path) need the AI agent's judgement |

Limits, stated plainly:

- The hand review checked the serious findings that were reported. It cannot count the
  bugs nothing reported: an A means nothing serious was found, not that the code is safe.
- The hand review was a quick read by the project itself, not an independent audit.
- These are rules-only results. The AI agent's verdicts are measured separately.
