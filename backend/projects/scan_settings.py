"""Per-project scan settings (D-016), validated with Pydantic before they are stored."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

CATEGORIES = (
    "broken_access_control",
    "injection",
    "exposed_secret",
    "auth_weakness",
    "vulnerable_dependency",
)


class TestUser(BaseModel):
    """A *test* account inside the target app — never a real credential (D-014)."""

    __test__ = False
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)
    role: str = Field(default="user", max_length=50)


class TestAccounts(BaseModel):
    __test__ = False
    model_config = ConfigDict(extra="forbid")

    login_path: str = Field(default="/api/login", max_length=200, pattern=r"^/")
    token_field: str = Field(default="token", max_length=50, pattern=r"^[A-Za-z0-9_.]+$")
    scheme: str = Field(default="Bearer", max_length=20, pattern=r"^[A-Za-z]+$")
    users: list[TestUser] = Field(default_factory=list, max_length=5)


class ScanSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled_categories: list[Literal[CATEGORIES]] = Field(  # type: ignore[valid-type]
        default_factory=lambda: list(CATEGORIES)
    )
    start_mode: Literal["npm", "compose"] = "npm"
    start_command: str = Field(default="npm start", max_length=200)
    app_port: int = Field(default=3000, ge=1, le=65535)
    health_path: str = Field(default="/", max_length=200, pattern=r"^/")
    test_accounts: TestAccounts = Field(default_factory=TestAccounts)
    llm_token_budget: int = Field(default=2_000_000, ge=10_000, le=50_000_000)
    remediation_max_attempts: int = Field(default=2, ge=1, le=5)

    @field_validator("start_command")
    @classmethod
    def no_shell_metacharacters(cls, value: str) -> str:
        # The sandbox splits this into argv itself; shell syntax is not supported.
        if any(ch in value for ch in ";&|`$<>\n"):
            raise ValueError("shell operators are not allowed in start_command")
        return value


def normalize(raw: dict | None) -> dict:
    return ScanSettings.model_validate(raw or {}).model_dump()
