"""Per-user GitHub tokens (D-051).

Each VibeShield user saves their own fine-grained GitHub token once (Settings → GitHub). It is
checked against GitHub when saved — it must belong to the user's GitHub account — and stored
encrypted. VibeShield then uses that user's token, and only it, for their projects: checking
repository access, cloning, pushing the fix branch and opening the pull request. The token in
`.env` (GITHUB_TOKEN) stays a fallback; it only works for the account that owns it, because the
access check compares the token's GitHub login with the user's GitHub username.
"""

from __future__ import annotations

import base64
import hashlib
import re

from django.conf import settings
from django.db import transaction
from django.utils import timezone

TOKEN_RE = re.compile(r"^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{20,255})$")


class CredentialError(Exception):
    """The token could not be saved (bad format, rejected by GitHub, wrong account)."""


def _fernet():
    from cryptography.fernet import Fernet

    key = settings.TOKEN_ENCRYPTION_KEY
    if not key:
        digest = hashlib.sha256(b"vibeshield-github-token:" + settings.SECRET_KEY.encode()).digest()
        key = base64.urlsafe_b64encode(digest).decode()
    return Fernet(key.encode() if isinstance(key, str) else key)


def encrypt(token: str) -> str:
    return _fernet().encrypt(token.encode()).decode()


def decrypt(blob: str) -> str:
    return _fernet().decrypt(blob.encode()).decode()


def token_for_user(user) -> str:
    """The GitHub token to act for `user`: their saved token, else the `.env` fallback."""
    from integrations.models import GitHubCredential

    credential = GitHubCredential.objects.filter(user=user).first() if user else None
    if credential is not None:
        try:
            return decrypt(credential.token_encrypted)
        except Exception:  # noqa: BLE001 - key changed: treat as not saved
            return ""
    return settings.GITHUB_TOKEN or ""


def status(user) -> dict:
    """What the settings page shows. Never includes the token itself."""
    from integrations.models import GitHubCredential

    credential = GitHubCredential.objects.filter(user=user).first()
    if credential is not None:
        return {
            "connected": True,
            "source": "saved",
            "github_login": credential.github_login,
            "token_last4": credential.token_last4,
            "verified_at": credential.verified_at.isoformat(),
        }
    return {
        "connected": False,
        "source": "env" if settings.GITHUB_TOKEN else None,
        "github_login": None,
        "token_last4": None,
        "verified_at": None,
    }


@transaction.atomic
def save_token(user, token: str) -> dict:
    """Check the token with GitHub and save it encrypted for `user`."""
    from integrations.github import GitHubError, TokenGitHubClient
    from integrations.models import GitHubCredential

    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise CredentialError(
            "That does not look like a GitHub token. Create a fine-grained token on GitHub "
            "(it starts with github_pat_) and paste it here."
        )
    try:
        account = TokenGitHubClient(token).get_authenticated_user()
    except GitHubError as exc:
        if exc.status == 401:
            raise CredentialError("GitHub rejected this token (it is wrong or expired).") from exc
        raise CredentialError(f"Could not check the token with GitHub: {exc}") from exc
    login = account.get("login") or ""
    if not login:
        raise CredentialError("GitHub did not say which account this token belongs to.")
    if user.github_username and user.github_username.lower() != login.lower():
        raise CredentialError(
            f"This token belongs to @{login}, but your VibeShield account is linked to "
            f"@{user.github_username}. Use a token from your own GitHub account."
        )
    if not user.github_username:
        user.github_username = login
        user.save(update_fields=["github_username"])
    GitHubCredential.objects.update_or_create(
        user=user,
        defaults={
            "token_encrypted": encrypt(token),
            "token_last4": token[-4:],
            "github_login": login,
            "verified_at": timezone.now(),
        },
    )
    return status(user)


def remove_token(user) -> dict:
    from integrations.models import GitHubCredential

    GitHubCredential.objects.filter(user=user).delete()
    return status(user)
