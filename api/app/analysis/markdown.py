"""A scan report as a Markdown document people can attach to a ticket or a PR."""

from app.agent.tradeoffs import LABELS as TRADEOFF_LABEL
from app.analysis.text import plural

SEVERITIES = ["critical", "high", "medium", "low", "info"]
EFFORT = {"S": "under an hour", "M": "a few hours", "L": "a day or more"}


def _cell(text) -> str:
    return str(text if text is not None else "–").replace("|", "\\|").replace("\n", " ")


def _bar(value: float, width: int = 20) -> str:
    filled = round(max(0.0, min(100.0, value)) / 100 * width)
    return "█" * filled + "░" * (width - filled)


ENGINE_TEXT = {"agent": "AI agent", "model": "trained AI model", "rules": "fallback rules"}


def report_markdown(report: dict, project_name: str, scan_meta: dict) -> str:
    s = report["scores"]
    findings = report["findings"]
    feat_name = {f["key"]: f["name"] for f in report.get("features", [])}
    out: list[str] = []
    w = out.append

    w(f"# Shipgate report: {project_name}")
    meta = [f"Scanned {scan_meta.get('finished_at') or ''}".strip()]
    if scan_meta.get("commit_sha"):
        meta.append(f"commit `{scan_meta['commit_sha'][:7]}`")
    if scan_meta.get("git_ref"):
        meta.append(f"ref `{scan_meta['git_ref']}`")
    w(" · ".join(meta))
    w("")

    crit, high = s["counts"].get("critical", 0), s["counts"].get("high", 0)
    if crit:
        answer = f"**Not yet.** {crit} critical and {plural(high, 'high-severity issue')}."
        if not high:
            answer = f"**Not yet.** {plural(crit, 'critical issue')}."
    elif high:
        answer = f"**Risky.** No critical issues, but {plural(high, 'high-severity issue')}."
    else:
        answer = "**Yes.** No critical or high-severity issues."
    w("## Can I ship this?")
    w(answer)
    verdict = report.get("verdict")
    if verdict:
        w("")
        w(f"Deploy gate: **{'pass' if verdict['verdict'] == 'pass' else 'blocked'}**")
        for reason in verdict.get("reasons", []):
            w(f"- {reason}")
    w("")
    engine = report.get("engine")
    if engine:
        names = {
            "secret": "secret detection",
            "impact": "what breaks together",
            "importance": "feature importance",
        }
        failed = {
            "importance": (report.get("agent") or {}).get("features_error"),
            "impact": (report.get("agent") or {}).get("links_error"),
        }
        w(
            "Decided by: "
            + " · ".join(
                f"{label}: **{ENGINE_TEXT.get(engine.get(k), 'fallback rules')}**"
                + (" (AI agent failed, see below)" if failed.get(k) else "")
                for k, label in names.items()
            )
        )
        for k, label in names.items():
            if failed.get(k):
                w("")
                w(
                    f"**The AI agent could not judge {label}**, so the trained model's estimate "
                    f"is shown instead. Reason: {failed[k]}"
                )
        fixes_error = (report.get("agent") or {}).get("fixes_error")
        if fixes_error:
            w("")
            w(f"**The AI agent could not write fixes.** Reason: {fixes_error}")
        a = report.get("agent") or {}
        carried = [
            (what, a[key])
            for key, what in (
                ("carried", "checking findings"),
                ("features_carried", "feature importance and links"),
                ("fixes_carried", "fixes"),
            )
            if a.get(key)
        ]
        if a.get("reused"):
            r = a["reused"]
            w("")
            w(
                f"**Same commit as the scan of {r['when']}:** the AI agent's verdicts from then "
                "are kept, so identical code gets the same grade"
                + (
                    f"; it checked {plural(r['judged_now'], 'finding')} it had not judged before."
                    if r.get("judged_now")
                    else "."
                )
            )
        rejected = a.get("second_look_rejected") or []
        if rejected:
            w("")
            w(
                f"A second AI check rejected {plural(len(rejected), 'issue')} the agent first "
                "reported, so they do not count:"
            )
            for x in rejected[:20]:
                where = f"{x.get('file')}:{x.get('line')}" if x.get("file") else ""
                w(f"- {x['title']} {where}: {x.get('why', '')}".rstrip())
        if carried:
            first = carried[0][1]
            w("")
            w(
                f"**The AI agent could not run for this scan** ({first['why']}). It already "
                f"checked this same commit on {first['when']}, so its results from then are "
                "used for " + ", ".join(what for what, _ in carried) + "."
            )
        w("")
    agent = report.get("agent") or {}
    if agent.get("ran"):
        dismissed = agent.get("dismissed") or []
        w(
            f"Checking each finding: **AI agent ({agent.get('model')})**. It read the code behind "
            f"{plural(agent.get('checked') or 0, 'serious finding')}: {agent.get('confirmed')} confirmed, "
            f"{agent.get('downgraded')} downgraded, {len(dismissed)} dismissed as "
            + ("a false alarm." if len(dismissed) == 1 else "false alarms.")
            + (
                f" It also found {plural(agent['found'], 'issue')} the rules missed."
                if agent.get("found")
                else ""
            )
            + (
                f" It read {agent.get('files_reviewed', 0)} of the "
                f"{plural(agent['files_to_review'], 'file')} that answer requests, hold a "
                "finding, handle keys or logins, or write to the page."
                if agent.get("files_to_review")
                else ""
            )
            + (
                f" It could not judge the features ({agent['features_error']})."
                if agent.get("features_error")
                else ""
            )
            + (
                f" It judged {plural(agent['features_judged'], 'feature')} from the code"
                f" and wrote {plural(agent.get('fixes_written', 0), 'fix')},"
                f" {agent.get('fixes_verified', 0)} proven by a re-scan."
                if agent.get("features_judged")
                else f" It wrote {plural(agent.get('fixes_written', 0), 'fix')},"
                f" {agent.get('fixes_verified', 0)} proven by a re-scan."
                if agent.get("fixes_written")
                else ""
            )
        )
        if agent.get("decisions_logged"):
            w("")
            w(
                f"{plural(agent['decisions_logged'], 'decision')} of the agent were saved; mark "
                "each one right or wrong in the app's **Review the AI agent** tab."
            )
        w("")
        if dismissed:
            w("### Dismissed by the AI agent")
            for d in dismissed:
                where = f"{d['file']}:{d['line']}" if d.get("file") and d.get("line") else ""
                cited = ", ".join(f"{e['file']}:{e['line']}" for e in d.get("evidence", []))
                w(
                    f"- **{d['title']}** ({d['severity']}) {where}: {d['reason']}"
                    + (f" Checked in {cited}." if cited else "")
                )
            w("")
    elif agent.get("enabled"):
        w(
            f"Checking each finding: AI agent did not run ({agent.get('error') or agent.get('stopped')})."
        )
        w("")

    w("## Scores")
    w("| Area | Score | Grade | |")
    w("|---|---:|:---:|---|")
    w(f"| **Overall** | {round(s['overall'])} | {s['grade']} | `{_bar(s['overall'])}` |")
    for key, label in (("security", "Security"), ("quality", "Code quality"), ("deploy", "Deploy")):
        w(f"| {label} | {round(s[key])} | {s[key + '_grade']} | `{_bar(s[key])}` |")
    w("")

    parts = s.get("security_parts") or {}
    if parts:
        w("### Security by area")
        w("| Area | Score | Issues |")
        w("|---|---:|---:|")
        for group, v in parts.items():
            w(f"| {group} | {round(v['score'])} | {v['count']} |")
        w("")
        if s.get("security_note"):
            w(s["security_note"])
            w("")

    w("### Issues by severity")
    w(" · ".join(f"{sev}: **{s['counts'].get(sev, 0)}**" for sev in SEVERITIES))
    w("")

    top = [p for p in report.get("priorities", []) if p["bucket"] != "safe_to_skip"][:3]
    if top:
        w("## Fix these first")
        for i, p in enumerate(top, 1):
            f = findings[p["finding"]]
            where = f" ({_loc(f)})" if f.get("file") else ""
            effort = f" · effort {f['effort']} ({EFFORT[f['effort']]})" if f.get("effort") else ""
            w(f"{i}. **[{f['severity']}] {f['title']}**{where}{effort}")
            w(f"   - Fix: {f['fix']}")
        after = s.get("security_after_top3")
        n_sec = s.get("security_items_in_top3", 0)
        if after is not None and after > s["security"] and n_sec:
            which = "this security issue" if n_sec == 1 else f"these {n_sec} security issues"
            if n_sec == len(top):
                which = "these" if n_sec > 1 else "this"
            w("")
            w(
                f"Fixing {which} raises the security score from {round(s['security'])} "
                f"to about {round(after)}."
            )
        w("")

    fixes = report.get("fixes") or []
    rejected = agent.get("fixes_rejected") or []
    if fixes or rejected:
        w("## Fixes written by the AI agent")
        w(
            "Each change was checked (syntax, undefined names, unused functions, leftover "
            "notes, and that every existing call still gets the same values), applied to a "
            "copy of the code, and the scanner ran again. The code was checked, not run."
        )
        w("")
        for r in rejected:
            w(f"### {r['title']} (fix thrown away)")
            w(f"No fix is shown because it failed the checks: {r['why']}")
            w("")
            for n, note in enumerate(r.get("history") or [], 1):
                w(f"- Attempt {n}: {note}")
            if r.get("history"):
                w("")
        for x in fixes:
            state = {True: "proven by re-scan", False: "re-scan still flags it"}.get(
                x["verified"], "applied cleanly"
            )
            w(f"### {x['title']} ({state})")
            w(x["summary"])
            w("")
            if x.get("follow_up"):
                w(f"**Also do this:** {x['follow_up']}")
                w("")
            t = x.get("tradeoffs")
            if t:
                w(f"**Tradeoffs:** risk {t['risk']}, {t['size']}. Effort: {t['effort']}")
                for item in t.get("items") or []:
                    w(f"- {TRADEOFF_LABEL.get(item['kind'], item['kind'])}: {item['text']}")
                w("")
            tries = x.get("history") or ([x["check"]] if x.get("check") else [])
            for n, note in enumerate(tries, 1):
                w(f"- Attempt {n}: {note}" if len(tries) > 1 else f"- Check: {note}")
            if tries:
                w("")
            w("```diff")
            w(x["diff"].rstrip())
            w("```")
            w("")

    if report.get("features"):
        w("## Features")
        w("| Feature | Status | Importance | Security | Quality | Issues |")
        w("|---|---|---:|:---:|:---:|---:|")
        for f in report["features"]:
            by = ""
            if f.get("importance_by") == "agent":
                model = f.get("importance_model")
                by = " (AI agent" + (f"; model {round(model)}" if model is not None else "") + ")"
            w(
                f"| {_cell(f['name'])} | {f['status'].replace('_', ' ')} | {round(f['importance'])}"
                f"{by} | {f['security_grade']} | {f['quality_grade']} | {f['findings']} |"
            )
        w("")
        judged = [f for f in report["features"] if f.get("importance_by") == "agent"]
        if judged:
            w("Why the AI agent scored them this way:")
            for f in judged:
                reason = (f.get("importance_reasons") or [""])[0]
                w(f"- **{_cell(f['name'])}:** {reason}")
            w("")

    w("## All issues")
    for sev in SEVERITIES:
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        w(f"### {sev.capitalize()} ({len(group)})")
        for f in group:
            loc = f"`{_loc(f)}`" if f.get("file") else ""
            w(f"#### {f['title']}")
            tags = [t for t in (f.get("group"), f.get("owasp"), f.get("cwe"), loc) if t]
            if f.get("feature") in feat_name:
                tags.append(f"feature: {feat_name[f['feature']]}")
            if tags:
                w(" · ".join(tags))
            w("")
            a = f.get("agent")
            if a:
                label = {"confirm": "Confirmed", "downgrade": "Downgraded", "found": "Found"}.get(
                    a["verdict"], "Checked"
                )
                was = f" (was {a['from_severity']})" if a.get("from_severity") else ""
                cited = ", ".join(f"{e['file']}:{e['line']}" for e in a.get("evidence", []))
                w(
                    f"**{label} by the AI agent{was}.** {a['reason']}"
                    + (f" Checked in {cited}." if cited else "")
                )
                w("")
            w(f"**What we found.** {f['detail']}")
            if f.get("why"):
                w("")
                w(f"**Why it matters.** {f['why']}")
            if f.get("attack"):
                w("")
                w(f"**How an attacker uses it.** {f['attack']}")
            if f.get("snippet"):
                w("")
                w("```")
                for ln in f["snippet"]:
                    w(f"{'>' if ln['hit'] else ' '} {ln['n']:>4} | {ln['text']}")
                w("```")
            w("")
            w(f"**Fix.** {f['fix']}")
            w("")

    failed = [c for c in report.get("checks", []) if not c["passed"]]
    if report.get("checks"):
        w("## Deploy checklist")
        for c in report["checks"]:
            w(f"- [{'x' if c['passed'] else ' '}] {c['label']}: {c['detail']}")
        w("")
        if not failed:
            w("All deploy checks pass.")
            w("")

    w("---")
    w("Generated by Shipgate. Secrets in code excerpts are masked.")
    return "\n".join(out) + "\n"


def _loc(f: dict) -> str:
    return f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
