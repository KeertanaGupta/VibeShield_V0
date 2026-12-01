"""Reusable argument guards for tools. Each raises ToolDenied when a call must not run."""

from pathlib import Path, PurePosixPath

from tools.registry import ToolContext, ToolDenied


def resolve_in_workspace(ctx: ToolContext, relative_path: str) -> Path:
    """Resolve `relative_path` inside the call's workspace, refusing any escape.

    Rejects absolute paths, `..` components, and symlinks that point outside the workspace.
    """
    if ctx.workspace is None:
        raise ToolDenied("no workspace is available for this call")
    pure = PurePosixPath(relative_path.replace("\\", "/"))
    if pure.is_absolute() or (pure.parts and pure.parts[0].endswith(":")):
        raise ToolDenied("absolute paths are not allowed")
    if ".." in pure.parts:
        raise ToolDenied("'..' is not allowed in paths")
    root = ctx.workspace.resolve()
    candidate = (root / Path(*pure.parts)).resolve() if pure.parts else root
    if candidate != root and root not in candidate.parents:
        raise ToolDenied("path resolves outside the workspace")
    return candidate


def relative_to_workspace(ctx: ToolContext, path: Path) -> str:
    assert ctx.workspace is not None
    return path.resolve().relative_to(ctx.workspace.resolve()).as_posix()
