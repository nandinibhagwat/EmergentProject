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
};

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
};
