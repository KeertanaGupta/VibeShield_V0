"""Remediation tools (design doc §11): create_patch, apply_patch_to_workspace, generate_diff.

Patches are *structured edits* (exact `find` -> `replace` per file, or a new file). The tool
applies them to a temporary copy of the repository and lets git produce the unified diff, so a
model never hand-writes diffs. The original clone is never modified (D-012).
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from pydantic import Field, field_validator

from tools.registry import ToolArgs, ToolContext, ToolDenied, ToolError, tool

MAX_DIFF = 100_000
MAX_EDITS = 10
SAFE_GIT = [
    "git",
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "user.name=VibeShield",
    "-c",
    "user.email=vibeshield@localhost",
]


def _git(cwd: Path, *args: str, stdin: str | None = None) -> str:
    done = subprocess.run(  # noqa: S603 — fixed argv, no shell
        [*SAFE_GIT, *args],
        cwd=cwd,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if done.returncode != 0:
        raise ToolError(f"git {args[0]} failed: {done.stderr.strip()[-500:]}")
    return done.stdout


def _safe_relative(path: str) -> str:
    pure = PurePosixPath(path.replace("\\", "/"))
    # ValueError: rejected during argument validation (the executor records a denial).
    if pure.is_absolute() or ".." in pure.parts or not pure.parts or ".git" in pure.parts:
        raise ValueError(f"invalid path in patch: {path!r}")
    if "node_modules" in pure.parts:
        raise ValueError("patches may not modify node_modules")
    return pure.as_posix()


class Edit(ToolArgs):
    path: str = Field(min_length=1, max_length=500)
    find: str | None = Field(default=None, max_length=20_000)  # None = create a new file
    replace: str = Field(max_length=50_000)

    @field_validator("path")
    @classmethod
    def check_path(cls, value: str) -> str:
        return _safe_relative(value)


class CreatePatchArgs(ToolArgs):
    edits: list[Edit] = Field(min_length=1, max_length=MAX_EDITS)
    rationale: str = Field(min_length=1, max_length=3000)


def _apply_edits(root: Path, edits: list[Edit]) -> list[str]:
    changed = []
    for edit in edits:
        target = (root / edit.path).resolve()
        if root.resolve() not in target.parents:
            raise ToolDenied(f"path escapes the workspace: {edit.path}")
        if target.is_symlink():
            raise ToolDenied(f"refusing to edit a symlink: {edit.path}")
        if edit.find is None:
            if target.exists():
                raise ToolError(f"{edit.path} already exists; use find/replace to edit it")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(edit.replace, encoding="utf-8")
        else:
            if not target.is_file():
                raise ToolError(f"{edit.path} does not exist")
            text = target.read_text(encoding="utf-8")
            count = text.count(edit.find)
            if count != 1:
                raise ToolError(
                    f"`find` must match exactly once in {edit.path} (matched {count} times); "
                    "copy the exact current text"
                )
            target.write_text(text.replace(edit.find, edit.replace, 1), encoding="utf-8")
        changed.append(edit.path)
    return sorted(set(changed))


@tool("create_patch", CreatePatchArgs, timeout_seconds=120, needs_workspace=True)
def create_patch(ctx: ToolContext, args: CreatePatchArgs) -> dict:
    from agents.models import AgentTask
    from remediation.models import Patch

    if ctx.finding_id is None:
        raise ToolDenied("create_patch needs a finding")
    assert ctx.workspace is not None
    with tempfile.TemporaryDirectory(prefix="vs-patch-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(
            ctx.workspace, work, symlinks=True, ignore=shutil.ignore_patterns("node_modules")
        )
        changed = _apply_edits(work, args.edits)
        _git(work, "add", "-A", "--", *changed)
        diff = _git(work, "diff", "--cached", "--no-color", "--no-ext-diff")
    if not diff.strip():
        raise ToolError("the edits did not change anything")
    if len(diff) > MAX_DIFF:
        raise ToolError("patch is too large; keep fixes minimal")
    _git(ctx.workspace, "apply", "--check", "-", stdin=diff)  # applies cleanly to the clone
    version = Patch.objects.filter(finding_id=ctx.finding_id).count() + 1
    patch = Patch.objects.create(
        finding_id=ctx.finding_id,
        version=version,
        diff=diff,
        files_changed=changed,
        rationale=args.rationale,
        created_by_task=AgentTask.objects.filter(pk=ctx.agent_task_id).first(),
    )
    return {"patch_id": patch.pk, "version": version, "files_changed": changed, "diff": diff}


class PatchRef(ToolArgs):
    patch_id: int = Field(ge=1)


def _patch_for(ctx: ToolContext, patch_id: int):
    from remediation.models import Patch

    patch = Patch.objects.filter(pk=patch_id, finding_id=ctx.finding_id).first()
    if patch is None:
        raise ToolDenied("patch_id must be a patch of this task's finding")
    return patch


@tool("apply_patch_to_workspace", PatchRef, timeout_seconds=180, needs_workspace=True)
def apply_patch_to_workspace(ctx: ToolContext, args: PatchRef) -> dict:
    """Copy the clone to /workspaces/scan-<id>/patched-<patch> and apply the patch there."""
    from remediation.models import PatchStatus
    from scans.workspace import patched_dir

    assert ctx.workspace is not None and ctx.scan_id is not None
    patch = _patch_for(ctx, args.patch_id)
    dest = patched_dir(ctx.scan_id, patch.pk)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        ctx.workspace, dest, symlinks=True, ignore=shutil.ignore_patterns("node_modules")
    )
    _git(dest, "apply", "--whitespace=nowarn", "-", stdin=patch.diff)
    patch.status = PatchStatus.APPLIED
    patch.save(update_fields=["status"])
    return {"patch_id": patch.pk, "workspace": "patched", "files_changed": patch.files_changed}


@tool("generate_diff", PatchRef, timeout_seconds=60, needs_workspace=True)
def generate_diff(ctx: ToolContext, args: PatchRef) -> dict:
    """The patch's diff; if it was applied and tested, the diff of the patched workspace
    (including a regenerated lockfile)."""
    from scans.workspace import patched_dir

    assert ctx.scan_id is not None
    patch = _patch_for(ctx, args.patch_id)
    dest = patched_dir(ctx.scan_id, patch.pk)
    if dest.is_dir():
        _git(dest, "add", "-A")
        diff = _git(dest, "diff", "--cached", "--no-color", "--no-ext-diff")
        files = [
            line for line in _git(dest, "diff", "--cached", "--name-only").splitlines() if line
        ]
        return {
            "patch_id": patch.pk,
            "diff": diff[:MAX_DIFF],
            "files_changed": files,
            "source": "patched_workspace",
        }
    return {
        "patch_id": patch.pk,
        "diff": patch.diff,
        "files_changed": patch.files_changed,
        "source": "patch",
    }
