// Small API client. Cookies carry the session; the CSRF token is echoed in a header.

export type User = { id: string; email: string };
export type Team = { id: string; name: string; role: "owner" | "admin" | "member" };
export type Member = { user_id: string; email: string | null; role: string };
export type Project = {
  id: string;
  team_id: string;
  name: string;
  repo_url: string;
  preview_url: string | null;
  created_at: string;
  verify_token: string;
  preview_verified_at: string | null;
  gate_policy: Partial<GatePolicy>;
  latest_scan?: LatestScan | null;
};
export type LatestScan = {
  id: string;
  status: ScanStatus;
  grade: string | null;
  overall: number | null;
  verdict: "pass" | "block" | null;
  finished_at: string | null;
};
export type GatePolicy = {
  block_on_critical: boolean;
  block_on_secret: boolean;
  min_security: number;
  block_on_new_high: boolean;
  block_on_regression: boolean;
};
export type AgentDecision = {
  id: number;
  stage: "triage" | "importance" | "link" | "fix";
  item: string;
  title: string;
  summary: string;
  model: string | null;
  prompt_hash: string;
  user_verdict: "accept" | "reject" | null;
  user_note: string | null;
};
export type ScanStatus = "queued" | "running" | "done" | "failed" | "cancelled";
export type Scan = {
  id: string;
  project_id: string;
  status: ScanStatus;
  trigger: string;
  git_ref: string | null;
  commit_sha: string | null;
  stage: string | null;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  overall: number | null;
  grade: string | null;
  security: number | null;
  quality: number | null;
  deploy: number | null;
  verdict: "pass" | "block" | null;
};
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Finding = {
  rule_id: string;
  category: "security" | "quality" | "deploy";
  severity: Severity;
  title: string;
  detail: string;
  fix: string;
  file: string | null;
  line: number | null;
  evidence: string | null;
  cwe: string | null;
  confidence: number;
  feature: string | null;
  fingerprint: string;
  group?: string;
  owasp?: string | null;
  why?: string;
  attack?: string | null;
  effort?: "S" | "M" | "L";
  snippet?: { n: number; text: string; hit: boolean }[];
  agent?: AgentVerdict | null;
};
export type Evidence = { file: string; line: number };
export type AgentVerdict = { verdict: "confirm" | "downgrade" | "dismiss" | "found"; from_severity: Severity | null; reason: string; evidence: Evidence[] };
export type AgentFix = {
  finding: number;
  fingerprint: string;
  title: string;
  severity: Severity;
  file: string | null;
  line: number | null;
  summary: string;
  diff: string;
  files: string[];
  verified: boolean | null;
  check: string;
  attempts: number;
  history?: string[];
  follow_up?: string | null;
  edits?: { file: string; find: string; replace: string }[];
  tradeoffs?: Tradeoffs;
  approval_key?: string;
  applied?: AppliedFix | null;
  source?: "agent";
  job?: "auto" | "on_demand";
  covers?: string[];
  cached_from?: string;
};
export type FixJob = {
  fingerprint: string;
  kind: "auto" | "on_demand";
  status: "queued" | "running" | "done" | "failed" | "skipped";
  note: string | null;
  created_at: string | null;
  finished_at: string | null;
};
export type TradeoffKind = "config" | "breaks" | "behaviour" | "migration" | "performance" | "compat";
export type Tradeoffs = {
  risk: "low" | "medium" | "high";
  risk_by: "agent" | "check";
  effort: string;
  size: string;
  items: { kind: TradeoffKind; text: string; by: "agent" | "check" }[];
  from_agent: boolean;
};
export type AppliedFix = { url: string; number: number; branch: string; base: string; at: string; risk?: string | null; tests?: PrTests };
export type PrTests = {
  state: "passed" | "failed" | "pending" | "none" | "unknown";
  checks: { name: string; state: "passed" | "failed" | "pending"; url: string | null }[];
  sha?: string;
  error?: string;
  stale?: string;
};
export type AgentRun = {
  enabled: boolean;
  ran?: boolean;
  model?: string;
  checked?: number;
  confirmed?: number;
  downgraded?: number;
  unchecked?: number;
  dismissed?: { rule_id: string; title: string; severity: Severity; file: string | null; line: number | null; reason: string; evidence: Evidence[] }[];
  found?: number;
  features_judged?: number;
  links_judged?: number;
  fixes_written?: number;
  fixes_verified?: number;
  features_error?: string | null;
  fixes_error?: string | null;
  carried?: { when: string; why: string } | null;
  features_carried?: { when: string; why: string } | null;
  fixes_carried?: { when: string; why: string } | null;
  reused?: { when: string; kept: number; judged_now: number } | null;
  second_look_rejected?: { title: string; file: string | null; line: number | null; why: string }[];
  links_error?: string | null;
  fixes_rejected?: { title: string; why: string; history?: string[] }[];
  decisions_logged?: number;
  seconds?: number;
  turns?: number;
  input_tokens?: number;
  output_tokens?: number;
  stopped?: string;
  error?: string | null;
};
export type Impact = { feature: string; probability: number; path: string[]; reasons: string[]; by?: "agent" | "model"; model_probability?: number | null };
export type Feature = {
  key: string;
  name: string;
  status: "ok" | "at_risk" | "broken";
  routes: string[];
  files: string[];
  tables: string[];
  importance: number;
  importance_signals: Record<string, number>;
  importance_reasons: string[];
  importance_by?: "agent" | "model";
  importance_model?: number | null;
  security: number;
  security_grade: string;
  quality: number;
  quality_grade: string;
  findings: number;
  smoke: { checked: number; failed: number; failures: string[] } | null;
  impact: Impact[];
};
export type Check = { key: string; label: string; passed: boolean; weight: number; detail: string; gate: boolean };
export type Priority = { finding: number; priority: number; bucket: "fix_now" | "fix_soon" | "safe_to_skip"; effort: number; importance: number };
export type Report = {
  version: number;
  scores: {
    overall: number;
    grade: string;
    security: number;
    security_grade: string;
    quality: number;
    quality_grade: string;
    quality_parts: Record<string, number>;
    deploy: number;
    deploy_grade: string;
    counts: Record<Severity, number>;
    security_parts?: Record<string, { score: number; count: number }>;
    security_after_top3?: number;
    security_note?: string;
  };
  findings: Finding[];
  features: Feature[];
  graph: { edges: { source: string; target: string; weight: number; reasons: string[] }[] };
  checks: Check[];
  routes: { method: string; path: string; file: string; line: number; framework: string; has_auth: boolean; kind: string }[];
  metrics: Record<string, number | string | null>;
  priorities: Priority[];
  engine?: Record<"secret" | "impact" | "importance", "model" | "rules" | "agent"> & { triage?: "agent" | "off"; fixes?: "agent" | "off" };
  agent?: AgentRun;
  fixes?: AgentFix[];
  fix_queue?: { queued: number; budget: number; beyond_budget: number };
  live: { reachable: boolean; pass_rate: number | null; pages: { url: string; status: number | null; ms: number | null; title: string | null }[] } | null;
  verdict?: { verdict: "pass" | "block"; reasons: string[] };
};
export type Diff =
  | { baseline: true }
  | {
      baseline: false;
      new: Finding[];
      fixed: Finding[];
      new_counts: Record<Severity, number>;
      fixed_count: number;
      feature_regressions: { feature: string; name: string; from: string; to: string }[];
      feature_improvements: { feature: string; name: string; from: string; to: string }[];
      score_change: number;
    };
export type ScanDetail = Scan & { report: Report | null; diff: Diff | null };
export type Token = { id: string; name: string; prefix: string; created_at: string; last_used_at: string | null };
type PairFeature = { key: string; name: string; routes: string[]; tables: string[]; status: string; importance: number };
export type LabelPair =
  | { done: false; answered: number; total: number; a: PairFeature; b: PairFeature }
  | { done: true; answered: number; total: number; skipped: number };

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

function csrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)sg_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : "";
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["X-CSRF-Token"] = csrfToken();
  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const fieldErrors = Array.isArray(data.errors)
      ? data.errors.map((e: { field: string; message: string }) => `${e.field}: ${e.message}`)
      : [];
    throw new ApiError(res.status, [data.detail ?? "Request failed", ...fieldErrors].join(" · "));
  }
  return data as T;
}

export const api = {
  me: () => request<User>("GET", "/auth/me"),
  signup: (email: string, password: string) =>
    request<User>("POST", "/auth/signup", { email, password }),
  login: (email: string, password: string) =>
    request<User>("POST", "/auth/login", { email, password }),
  logout: () => request<void>("POST", "/auth/logout"),
  teams: () => request<Team[]>("GET", "/teams"),
  createTeam: (name: string) => request<Team>("POST", "/teams", { name }),
  members: (teamId: string) => request<Member[]>("GET", `/teams/${teamId}/members`),
  addMember: (teamId: string, email: string, role: "admin" | "member") =>
    request<Member>("POST", `/teams/${teamId}/members`, { email, role }),
  projects: (teamId: string) => request<Project[]>("GET", `/teams/${teamId}/projects`),
  createProject: (teamId: string, body: { name: string; repo_url: string; preview_url?: string }) =>
    request<Project>("POST", `/teams/${teamId}/projects`, body),
  deleteProject: (projectId: string) => request<void>("DELETE", `/projects/${projectId}`),
  project: (id: string) => request<Project>("GET", `/projects/${id}`),
  updateProject: (id: string, body: { preview_url: string | null }) =>
    request<Project>("PATCH", `/projects/${id}`, body),
  verifyPreview: (id: string) => request<Project>("POST", `/projects/${id}/verify-preview`),
  setGatePolicy: (id: string, policy: GatePolicy) =>
    request<Project>("PUT", `/projects/${id}/gate-policy`, policy),
  scans: (projectId: string) => request<Scan[]>("GET", `/projects/${projectId}/scans`),
  startScan: (projectId: string, git_ref?: string) =>
    request<Scan>("POST", `/projects/${projectId}/scans`, git_ref ? { git_ref } : {}),
  scan: (id: string) => request<ScanDetail>("GET", `/scans/${id}`),
  cancelScan: (id: string) => request<ScanDetail>("POST", `/scans/${id}/cancel`),
  labelPair: (scanId: string, skip: string[] = []) =>
    request<LabelPair>("GET", `/scans/${scanId}/label-pair${skip.length ? `?skip=${encodeURIComponent(skip.join(","))}` : ""}`),
  addLabel: (scanId: string, feature_a: string, feature_b: string, winner: string) =>
    request<{ labels: number }>("POST", `/scans/${scanId}/labels`, { feature_a, feature_b, winner }),
  decisions: (scanId: string) => request<AgentDecision[]>("GET", `/scans/${scanId}/decisions`),
  judgeDecision: (scanId: string, id: number, verdict: "accept" | "reject" | null, note?: string) =>
    request<AgentDecision>("PUT", `/scans/${scanId}/decisions/${id}`, { verdict, note: note ?? null }),
  applyFix: (scanId: string, fingerprint: string, approval_key: string, github_token: string) =>
    request<AppliedFix>("POST", `/scans/${scanId}/fixes/${encodeURIComponent(fingerprint)}/apply`, { approved: true, approval_key, github_token }),
  generateFix: (scanId: string, fingerprint: string) =>
    request<FixJob>("POST", `/scans/${scanId}/findings/${encodeURIComponent(fingerprint)}/fix`),
  fixTests: (scanId: string, fingerprint: string) =>
    request<PrTests>("GET", `/scans/${scanId}/fixes/${encodeURIComponent(fingerprint)}/tests`),
  fixJobs: (scanId: string) => request<FixJob[]>("GET", `/scans/${scanId}/fix-jobs`),
  tokens: (projectId: string) => request<Token[]>("GET", `/projects/${projectId}/tokens`),
  createToken: (projectId: string, name: string) =>
    request<Token & { token: string }>("POST", `/projects/${projectId}/tokens`, { name }),
  deleteToken: (projectId: string, tokenId: string) =>
    request<void>("DELETE", `/projects/${projectId}/tokens/${tokenId}`),
};
