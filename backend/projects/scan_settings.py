"""Per-project scan settings (D-016, D-038), validated with Pydantic before they are stored.

Everything here configures how the *sandbox* runs the owner's app. Values are test values
(test accounts, local database URLs); never production credentials.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

CATEGORIES = (
    "broken_access_control",
    "injection",
    "exposed_secret",
    "auth_weakness",
    "vulnerable_dependency",
)
SERVICES = ("postgres", "mysql", "mongo", "redis", "ollama")
SHELL_CHARS = set(";&|`$<>\n\r")
ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _no_shell(value: str, field: str) -> str:
    # The sandbox splits commands into argv itself; shell syntax is not supported.
    if any(ch in SHELL_CHARS for ch in value):
        raise ValueError(f"shell operators are not allowed in {field}")
    return value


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
    # token: JSON response field holds a bearer token; cookie: the session cookie is kept.
    # auto (D-046): find out from the app's response (token or session cookie, CSRF).
    login_mode: Literal["auto", "token", "cookie"] = "auto"
    login_format: Literal["json", "form"] = "json"
    username_field: str = Field(default="username", max_length=50, pattern=r"^[A-Za-z0-9_.]+$")
    password_field: str = Field(default="password", max_length=50, pattern=r"^[A-Za-z0-9_.]+$")
    token_field: str = Field(default="token", max_length=50, pattern=r"^[A-Za-z0-9_.]+$")
    scheme: str = Field(default="Bearer", max_length=20, pattern=r"^[A-Za-z]+$")
    users: list[TestUser] = Field(default_factory=list, max_length=5)


def _safe_folder(value: str) -> str:
    value = value.strip().strip("/")
    if value and (not re.fullmatch(r"[A-Za-z0-9_./-]+", value) or ".." in value.split("/")):
        raise ValueError("app folders must be relative folders inside the repository")
    return value


def _safe_env(env: dict[str, str]) -> dict[str, str]:
    for key, value in env.items():
        if not ENV_KEY.match(key):
            raise ValueError(f"invalid environment variable name: {key!r}")
        if len(value) > 1000 or "\n" in value or "\x00" in value:
            raise ValueError(f"invalid value for {key}")
    return env


def _safe_setup(values: list[str]) -> list[str]:
    clean = []
    for value in values:
        value = value.strip()
        if value:
            if len(value) > 200:
                raise ValueError("setup commands are limited to 200 characters")
            clean.append(_no_shell(value, "setup_commands"))
    return clean


class AppOverride(BaseModel):
    """Settings for one app of a monorepo (D-043); unset fields fall back to the defaults."""

    model_config = ConfigDict(extra="forbid")

    build_command: str | None = Field(default=None, max_length=200)
    start_command: str | None = Field(default=None, max_length=200)
    setup_commands: list[str] | None = Field(default=None, max_length=5)
    env: dict[str, str] | None = Field(default=None, max_length=30)
    app_port: int | None = Field(default=None, ge=1, le=65535)
    health_path: str | None = Field(default=None, max_length=200, pattern=r"^/")
    test_accounts: TestAccounts | None = None

    @field_validator("start_command", "build_command")
    @classmethod
    def no_shell_metacharacters(cls, value: str | None, info) -> str | None:
        return value if value is None else _no_shell(value, info.field_name)

    @field_validator("setup_commands")
    @classmethod
    def safe_setup(cls, values: list[str] | None) -> list[str] | None:
        return values if values is None else _safe_setup(values)

    @field_validator("env")
    @classmethod
    def safe_env(cls, env: dict[str, str] | None) -> dict[str, str] | None:
        return env if env is None else _safe_env(env)


class ScanSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled_categories: list[Literal[CATEGORIES]] = Field(  # type: ignore[valid-type]
        default_factory=lambda: list(CATEGORIES)
    )
    start_mode: Literal["npm", "compose"] = "npm"
    # Monorepos (D-039): folder of the app the sandbox runs; "" = detect (the backend).
    app_root: str = Field(default="", max_length=200)
    build_command: str = Field(default="", max_length=200)
    start_command: str = Field(default="npm start", max_length=200)
    setup_commands: list[str] = Field(default_factory=list, max_length=5)
    services: list[Literal[SERVICES]] = Field(default_factory=list, max_length=5)  # type: ignore[valid-type]
    env: dict[str, str] = Field(default_factory=dict, max_length=30)
    app_port: int = Field(default=3000, ge=1, le=65535)
    health_path: str = Field(default="/", max_length=200, pattern=r"^/")
    test_accounts: TestAccounts = Field(default_factory=TestAccounts)
    # Monorepos with several backends (D-043): per-app overrides keyed by app folder.
    app_overrides: dict[str, AppOverride] = Field(default_factory=dict, max_length=6)
    llm_token_budget: int = Field(default=2_000_000, ge=10_000, le=50_000_000)
    remediation_max_attempts: int = Field(default=2, ge=1, le=5)

    @field_validator("start_command", "build_command")
    @classmethod
    def no_shell_metacharacters(cls, value: str, info) -> str:
        return _no_shell(value, info.field_name)

    @field_validator("app_root")
    @classmethod
    def safe_app_root(cls, value: str) -> str:
        return _safe_folder(value)

    @field_validator("app_overrides")
    @classmethod
    def safe_override_keys(cls, overrides: dict[str, AppOverride]) -> dict[str, AppOverride]:
        return {(_safe_folder(key) or "."): value for key, value in overrides.items()}

    @field_validator("setup_commands")
    @classmethod
    def safe_setup(cls, values: list[str]) -> list[str]:
        return _safe_setup(values)

    @field_validator("services")
    @classmethod
    def unique_services(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))

    @field_validator("env")
    @classmethod
    def safe_env(cls, env: dict[str, str]) -> dict[str, str]:
        return _safe_env(env)


def normalize(raw: dict | None) -> dict:
    return ScanSettings.model_validate(raw or {}).model_dump()
