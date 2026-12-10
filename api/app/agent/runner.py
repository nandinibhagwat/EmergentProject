"""The Shipgate agent as the scan pipeline sees it: three jobs sharing one client.

1. triage: confirm, downgrade or dismiss each finding, and report what the rules missed
2. features: judge importance and what breaks together from the code
3. fixes: write and re-scan a patch for the most important issues
"""

from dataclasses import dataclass

from app.agent.features import FeatureResult, run_features
from app.agent.fixes import FixResult, run_fixes
from app.agent.triage import TriageResult, run_triage
from app.analysis.features import FeatureGraph
from app.analysis.model import Finding, Route
from app.analysis.repo import Repo


@dataclass
class ShipgateAgent:
    client: object
    model: str = "claude-opus-5-5"
    effort: str = "high"
    max_findings: int = 30
    max_turns: int = 40
    triage_seconds: float = 300
    features_seconds: float = 150
    fixes_seconds: float = 180
    fix_count: int = 3
    fallbacks: bool = True
    on_stage: object = None  # callable(stage_name) to show progress

    def _stage(self, name: str) -> None:
        if callable(self.on_stage):
            self.on_stage(name)

    def triage(self, repo: Repo, findings: list[Finding], routes: list[Route]) -> TriageResult:
        self._stage("AI agent checking findings")
        return run_triage(
            self.client,
            repo,
            findings,
            model=self.model,
            effort=self.effort,
            max_findings=self.max_findings,
            max_turns=self.max_turns,
            time_budget_s=self.triage_seconds,
            fallbacks=self.fallbacks,
            routes=routes,
        )

    def features(
        self, repo: Repo, graph: FeatureGraph, importance: dict[str, float]
    ) -> FeatureResult:
        self._stage("AI agent mapping features")
        return run_features(
            self.client,
            repo,
            graph,
            importance,
            model=self.model,
            effort=self.effort,
            time_budget_s=self.features_seconds,
            fallbacks=self.fallbacks,
        )

    def fixes(self, repo: Repo, findings: list[Finding], targets: list[int]) -> FixResult:
        self._stage("AI agent writing fixes")
        return run_fixes(
            self.client,
            repo,
            findings,
            targets,
            model=self.model,
            effort=self.effort,
            time_budget_s=self.fixes_seconds,
            fallbacks=self.fallbacks,
            limit=self.fix_count,
        )


def make_runner(settings, on_stage=None) -> ShipgateAgent | None:
    """The agent for this deployment, or None when no API key is configured."""
    if not settings.agent_enabled or not settings.anthropic_api_key:
        return None
    import anthropic

    return ShipgateAgent(
        client=anthropic.Anthropic(api_key=settings.anthropic_api_key, timeout=120, max_retries=2),
        model=settings.agent_model,
        effort=settings.agent_effort,
        max_findings=settings.agent_max_findings,
        max_turns=settings.agent_max_turns,
        triage_seconds=settings.agent_time_budget_seconds,
        on_stage=on_stage,
    )
