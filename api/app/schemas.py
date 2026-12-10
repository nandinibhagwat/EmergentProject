"""Request and response bodies."""

import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

_GITHUB_REPO = re.compile(
    r"^https://github\.com/[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}"
    r"(/tree/[A-Za-z0-9._/-]{1,200})?/?$"
)


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=320)
    password: str = Field(min_length=12, max_length=128)


class UserOut(BaseModel):
    id: UUID
    email: str


class TeamCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v


class TeamOut(BaseModel):
    id: UUID
    name: str
    role: Literal["owner", "admin", "member"]


class MemberAdd(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    role: Literal["admin", "member"] = "member"


class MemberOut(BaseModel):
    user_id: UUID
    email: str | None
    role: str


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)
    repo_url: str = Field(max_length=300)
    preview_url: str | None = Field(default=None, max_length=300)

    @field_validator("name")
    @classmethod
    def _strip_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("repo_url")
    @classmethod
    def _github_repo(cls, v: str) -> str:
        v = v.strip()
        if not _GITHUB_REPO.match(v):
            raise ValueError(
                "repo_url must look like https://github.com/owner/repo "
                "(optionally /tree/<branch>/<folder>)"
            )
        if ".." in v:
            raise ValueError("repo_url must not contain '..'")
        return v.rstrip("/")

    @field_validator("preview_url")
    @classmethod
    def _https_url(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip()
        parsed = urlparse(v)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("preview_url must be an https:// URL without credentials")
        return v


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    team_id: UUID
    name: str
    repo_url: str
    preview_url: str | None
    created_at: datetime
    verify_token: str
    preview_verified_at: datetime | None
    gate_policy: dict


class LatestScan(BaseModel):
    id: UUID
    status: str
    grade: str | None
    overall: float | None
    verdict: str | None
    finished_at: datetime | None


class ProjectListItem(ProjectOut):
    latest_scan: LatestScan | None = None


class ProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preview_url: str | None = Field(default=None, max_length=300)

    _https = field_validator("preview_url")(ProjectCreate._https_url.__func__)


class GatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    block_on_critical: bool = True
    block_on_secret: bool = True
    min_security: int = Field(default=60, ge=0, le=100)
    block_on_new_high: bool = True
    block_on_regression: bool = True


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    git_ref: str | None = Field(default=None, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    status: str
    trigger: str
    git_ref: str | None
    commit_sha: str | None
    stage: str | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    overall: float | None
    grade: str | None
    security: float | None
    quality: float | None
    deploy: float | None
    verdict: str | None


class ScanDetail(ScanOut):
    report: dict | None
    diff: dict | None


class TokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80)


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None


class TokenCreated(TokenOut):
    token: str


class CIScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    git_ref: str | None = Field(default=None, max_length=200, pattern=r"^[A-Za-z0-9._/-]+$")


class LabelCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature_a: str = Field(max_length=80)
    feature_b: str = Field(max_length=80)
    winner: str = Field(max_length=80)


class DecisionVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["accept", "reject"] | None
    note: str | None = Field(default=None, max_length=500)
