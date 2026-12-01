"""Per-scan workspace layout on the shared `workspaces` volume.

/workspaces/scan-<id>/repo        clone of the repository at Scan.commit_sha (read by tools)
/workspaces/scan-<id>/patched-<n> isolated copies used to apply and test patches
"""

from pathlib import Path

from django.conf import settings


def scan_dir(scan_id: int) -> Path:
    return Path(settings.WORKSPACES_ROOT) / f"scan-{int(scan_id)}"


def repo_dir(scan_id: int) -> Path:
    return scan_dir(scan_id) / "repo"


def patched_dir(scan_id: int, patch_id: int) -> Path:
    """Isolated copy of the repository with one patch applied (Feature 9)."""
    return scan_dir(scan_id) / f"patched-{int(patch_id)}"
