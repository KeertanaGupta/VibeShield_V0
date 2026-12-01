"""Repository tools (design doc §11): list_files, read_file, search_code, inspect_git_diff.

All paths are relative to the scan workspace and pass through `resolve_in_workspace`.
These tools only *read* files; they never execute repository code.
"""

from __future__ import annotations

import fnmatch
import os
import subprocess
from pathlib import Path
from typing import Literal

from pydantic import Field

from tools.guards import relative_to_workspace, resolve_in_workspace
from tools.registry import ToolArgs, ToolContext, ToolError, tool

SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "coverage", "__pycache__", ".venv"}
MAX_FILE_BYTES = 1_000_000
MAX_READ_LINES = 400
GIT_TIMEOUT_SECONDS = 30
MAX_DIFF_CHARS = 200_000


def _is_binary(path: Path) -> bool:
    with path.open("rb") as fh:
        return b"\0" in fh.read(8192)


def _walk_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            yield path


# --- list_files -------------------------------------------------------------------------------


class ListFilesArgs(ToolArgs):
    path: str = Field(default=".", max_length=1024)
    recursive: bool = False
    limit: int = Field(default=500, ge=1, le=2000)


@tool("list_files", ListFilesArgs, needs_workspace=True)
def list_files(ctx: ToolContext, args: ListFilesArgs) -> dict:
    base = resolve_in_workspace(ctx, args.path)
    if not base.is_dir():
        raise ToolError(f"not a directory: {args.path}")
    entries: list[dict] = []
    if args.recursive:
        for path in _walk_files(base):
            entries.append(
                {
                    "path": relative_to_workspace(ctx, path),
                    "type": "file",
                    "size": path.stat().st_size,
                }
            )
            if len(entries) >= args.limit:
                break
    else:
        for path in sorted(base.iterdir()):
            if path.name in SKIP_DIRS or path.is_symlink():
                continue
            kind = "dir" if path.is_dir() else "file"
            entry = {"path": relative_to_workspace(ctx, path), "type": kind}
            if kind == "file":
                entry["size"] = path.stat().st_size
            entries.append(entry)
            if len(entries) >= args.limit:
                break
    return {"path": args.path, "entries": entries, "truncated": len(entries) >= args.limit}


# --- read_file --------------------------------------------------------------------------------


class ReadFileArgs(ToolArgs):
    path: str = Field(min_length=1, max_length=1024)
    start_line: int = Field(default=1, ge=1)
    end_line: int | None = Field(default=None, ge=1)


@tool("read_file", ReadFileArgs, needs_workspace=True)
def read_file(ctx: ToolContext, args: ReadFileArgs) -> dict:
    path = resolve_in_workspace(ctx, args.path)
    if not path.is_file():
        raise ToolError(f"not a file: {args.path}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ToolError(f"file is larger than {MAX_FILE_BYTES} bytes; read a line range instead")
    if _is_binary(path):
        raise ToolError(f"binary file: {args.path}")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    end = args.end_line or len(lines)
    if end < args.start_line:
        raise ToolError("end_line must be >= start_line")
    end = min(end, len(lines), args.start_line + MAX_READ_LINES - 1)
    selected = lines[args.start_line - 1 : end]
    return {
        "path": relative_to_workspace(ctx, path),
        "start_line": args.start_line,
        "end_line": args.start_line + len(selected) - 1 if selected else args.start_line - 1,
        "total_lines": len(lines),
        "content": "\n".join(selected),
    }


# --- search_code ------------------------------------------------------------------------------


class SearchCodeArgs(ToolArgs):
    query: str = Field(min_length=1, max_length=200)
    mode: Literal["text", "semantic"] = "text"
    path: str = Field(default=".", max_length=1024)
    file_glob: str | None = Field(default=None, max_length=100)
    case_sensitive: bool = False
    max_results: int = Field(default=50, ge=1, le=200)


@tool("search_code", SearchCodeArgs, needs_workspace=True)
def search_code(ctx: ToolContext, args: SearchCodeArgs) -> dict:
    if args.mode == "semantic":
        from scans.semantic import semantic_search

        return semantic_search(ctx, args.query, args.max_results)

    base = resolve_in_workspace(ctx, args.path)
    needle = args.query if args.case_sensitive else args.query.lower()
    matches: list[dict] = []
    for path in _walk_files(base):
        if args.file_glob and not fnmatch.fnmatch(path.name, args.file_glob):
            continue
        if path.stat().st_size > MAX_FILE_BYTES or _is_binary(path):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            haystack = line if args.case_sensitive else line.lower()
            if needle in haystack:
                matches.append(
                    {"path": relative_to_workspace(ctx, path), "line": number, "text": line[:300]}
                )
                if len(matches) >= args.max_results:
                    return {
                        "query": args.query,
                        "mode": "text",
                        "matches": matches,
                        "truncated": True,
                    }
    return {"query": args.query, "mode": "text", "matches": matches, "truncated": False}


# --- inspect_git_diff -------------------------------------------------------------------------

COMMIT_PATTERN = r"^([0-9a-fA-F]{7,40}|HEAD)$"


class GitDiffArgs(ToolArgs):
    base: str = Field(pattern=COMMIT_PATTERN)
    head: str = Field(default="HEAD", pattern=COMMIT_PATTERN)
    name_only: bool = False


def _git(ctx: ToolContext, *git_args: str) -> str:
    assert ctx.workspace is not None
    command = ["git", "-c", "safe.directory=*", "-C", str(ctx.workspace), *git_args]
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell
            command, capture_output=True, text=True, timeout=GIT_TIMEOUT_SECONDS, check=False
        )
    except subprocess.TimeoutExpired as exc:
        from tools.executor import ToolTimeout

        raise ToolTimeout("git timed out") from exc
    if completed.returncode != 0:
        raise ToolError(f"git failed: {completed.stderr.strip()[:500]}")
    return completed.stdout


@tool("inspect_git_diff", GitDiffArgs, needs_workspace=True)
def inspect_git_diff(ctx: ToolContext, args: GitDiffArgs) -> dict:
    # "--" ends options so the refs can never be read as flags.
    files = _git(ctx, "diff", "--name-status", args.base, args.head, "--").splitlines()
    result: dict = {"base": args.base, "head": args.head, "files": files}
    if not args.name_only:
        diff = _git(ctx, "diff", "--no-color", "--no-ext-diff", args.base, args.head, "--")
        result["diff"] = diff[:MAX_DIFF_CHARS]
        result["truncated"] = len(diff) > MAX_DIFF_CHARS
    return result
