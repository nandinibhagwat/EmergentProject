"""Dependency checks: known vulnerabilities via the OSV database, lockfiles and pinning."""

import json
import re
from dataclasses import dataclass

import httpx

from app.analysis.model import Finding
from app.analysis.repo import Repo

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
MAX_PACKAGES = 400
MAX_DETAILS = 40


@dataclass(frozen=True)
class Package:
    ecosystem: str  # "npm" or "PyPI"
    name: str
    version: str
    manifest: str
    exact: bool


def _npm_packages(repo: Repo) -> list[Package]:
    pkgs: dict[tuple[str, str], Package] = {}
    for lock_path in repo.find("package-lock.json"):
        try:
            lock = json.loads(repo.files[lock_path])
        except json.JSONDecodeError:
            continue
        root = lock.get("packages", {}).get("", {})
        direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
        for key, meta in lock.get("packages", {}).items():
            if not key.startswith("node_modules/") or "version" not in meta:
                continue
            name = key.split("node_modules/")[-1]
            if name in direct:
                pkgs[(name, meta["version"])] = Package(
                    "npm", name, meta["version"], lock_path, True
                )
    if pkgs:
        return list(pkgs.values())
    for manifest in repo.find("package.json"):
        try:
            data = json.loads(repo.files[manifest])
        except json.JSONDecodeError:
            continue
        for section in ("dependencies", "devDependencies"):
            for name, spec in (data.get(section) or {}).items():
                m = re.search(r"(\d+\.\d+\.\d+)", str(spec))
                if m:
                    pkgs[(name, m.group(1))] = Package("npm", name, m.group(1), manifest, False)
    return list(pkgs.values())


def _py_packages(repo: Repo) -> list[Package]:
    pkgs = []
    for manifest in repo.find("requirements.txt"):
        for line in repo.files[manifest].splitlines():
            line = line.split("#")[0].strip()
            m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-]+)", line)
            if m:
                pkgs.append(Package("PyPI", m.group(1), m.group(3), manifest, True))
    return pkgs


def list_packages(repo: Repo) -> list[Package]:
    return (_npm_packages(repo) + _py_packages(repo))[:MAX_PACKAGES]


def _severity(vuln: dict) -> str:
    sev = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MODERATE": "medium",
        "MEDIUM": "medium",
        "LOW": "low",
    }.get(sev, "medium")


def _fixed_version(vuln: dict, name: str) -> str | None:
    for affected in vuln.get("affected", []):
        if affected.get("package", {}).get("name", "").lower() != name.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if "fixed" in event:
                    return event["fixed"]
    return None


def check_dependencies(repo: Repo, client: httpx.Client | None = None) -> list[Finding]:
    findings: list[Finding] = []

    # Hygiene checks that need no network.
    for manifest in repo.find("package.json"):
        folder = manifest.rsplit("/", 1)[0] + "/" if "/" in manifest else ""
        if not any(
            f"{folder}{lock}" in repo.files
            for lock in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb")
        ):
            findings.append(
                Finding(
                    "deps-no-lockfile",
                    "deploy",
                    "medium",
                    f"No lockfile next to {manifest}",
                    "Without a lockfile each deploy can install different package versions, so builds are not reproducible.",
                    "Commit package-lock.json (or yarn.lock / pnpm-lock.yaml).",
                    file=manifest,
                )
            )
    for manifest in repo.find("requirements.txt"):
        lines = [ln.split("#")[0].strip() for ln in repo.files[manifest].splitlines()]
        reqs = [ln for ln in lines if ln and not ln.startswith(("-", "git+"))]
        unpinned = [ln for ln in reqs if "==" not in ln]
        if reqs and len(unpinned) / len(reqs) > 0.3:
            findings.append(
                Finding(
                    "deps-unpinned",
                    "quality",
                    "low",
                    f"{len(unpinned)} of {len(reqs)} Python dependencies are not pinned",
                    "Unpinned packages can upgrade silently and break the app or add vulnerabilities.",
                    "Pin exact versions (package==1.2.3), for example with pip-compile.",
                    file=manifest,
                    evidence=", ".join(unpinned[:5]),
                )
            )

    packages = list_packages(repo)
    if not packages or client is None:
        return findings
    try:
        resp = client.post(
            OSV_BATCH,
            json={
                "queries": [
                    {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                    for p in packages
                ]
            },
            timeout=20,
        )
        resp.raise_for_status()
        results = resp.json().get("results", [])
    except (httpx.HTTPError, ValueError):
        findings.append(
            Finding(
                "deps-osv-unavailable",
                "quality",
                "info",
                "Vulnerability database was unreachable",
                "Dependencies could not be checked against OSV during this scan.",
                "Re-run the scan later.",
            )
        )
        return findings

    details_fetched = 0
    for pkg, result in zip(packages, results, strict=False):
        vulns = result.get("vulns") or []
        if not vulns:
            continue
        worst, fixed, ids = "low", None, []
        for v in vulns[:5]:
            ids.append(v["id"])
            if details_fetched < MAX_DETAILS:
                details_fetched += 1
                try:
                    detail = client.get(OSV_VULN.format(id=v["id"]), timeout=10).json()
                    sev = _severity(detail)
                    if ("critical", "high", "medium", "low").index(sev) < (
                        "critical",
                        "high",
                        "medium",
                        "low",
                    ).index(worst):
                        worst = sev
                    fixed = fixed or _fixed_version(detail, pkg.name)
                except (httpx.HTTPError, ValueError):
                    worst = "high" if worst == "low" else worst
            else:
                worst = "high" if worst == "low" else worst
        findings.append(
            Finding(
                "deps-vulnerable",
                "security",
                worst,
                f"{pkg.name} {pkg.version} has {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}",
                f"Advisories: {', '.join(ids)}{'…' if len(vulns) > 5 else ''}.",
                f"Upgrade {pkg.name} to {fixed} or later."
                if fixed
                else f"Upgrade {pkg.name} to a patched version.",
                file=pkg.manifest,
                evidence=f"{pkg.ecosystem}:{pkg.name}@{pkg.version}",
                cwe="CWE-1395",
                confidence=0.95 if pkg.exact else 0.6,
            )
        )
    return findings
