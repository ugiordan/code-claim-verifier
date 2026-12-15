"""Reproducibility metadata for evaluation inputs and outputs."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Iterator


def iter_snapshot_files(root: str) -> Iterator[tuple[str, str]]:
    """Yield stable relative paths and files while excluding VCS metadata.

    quick-index.json is excluded as CCV's own derived verification
    artifact: writing it into a checkout must not change the source
    snapshot identity.
    """
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__"})
        for filename in sorted(files):
            if filename == "quick-index.json":
                continue
            path = os.path.join(directory, filename)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            yield os.path.relpath(path, root).replace(os.sep, "/"), path


_SNAPSHOT_CACHE: dict[str, str] = {}
_SNAPSHOT_CACHE_LOADED = False


def _snapshot_cache_file() -> str | None:
    """Cache location, read lazily so tests (and late exports) work."""
    return os.environ.get("CCV_SNAPSHOT_CACHE")


def _load_snapshot_cache() -> None:
    global _SNAPSHOT_CACHE_LOADED
    if _SNAPSHOT_CACHE_LOADED:
        return
    _SNAPSHOT_CACHE_LOADED = True
    cache_file = _snapshot_cache_file()
    if not cache_file:
        return
    try:
        import json
        with open(cache_file) as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            _SNAPSHOT_CACHE.update(loaded)
    except (OSError, ValueError):
        pass


def _store_snapshot_cache(root: str, digest: str) -> None:
    cache_file = _snapshot_cache_file()
    if not cache_file:
        return
    _SNAPSHOT_CACHE[root] = digest
    try:
        import json
        with open(cache_file, "w") as fh:
            json.dump(_SNAPSHOT_CACHE, fh)
    except OSError:
        pass


def snapshot_digest(root: str) -> str:
    """Hash file names and bytes for a repository snapshot.

    When CCV_SNAPSHOT_CACHE points to a writable file, digests are
    cached persistently by absolute path. Benchmark trees are immutable
    pinned snapshots and iter_snapshot_files excludes derived files, so
    a tree's digest never changes; caching it avoids re-reading
    gigabyte trees once per reasoning file, which dominated runtime on
    both the local and cluster verification hosts.
    """
    _load_snapshot_cache()
    key = os.path.abspath(root)
    cached = _SNAPSHOT_CACHE.get(key)
    if cached is not None:
        return cached
    digest = hashlib.sha256()
    for relative, path in iter_snapshot_files(root):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        with open(path, "rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
        digest.update(b"\0")
    result = digest.hexdigest()
    _store_snapshot_cache(key, result)
    return result


def text_digest(value: str) -> str:
    """Return a stable digest for a prompt, configuration, or text input."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def is_immutable_revision(value: object) -> bool:
    """Return whether a dataset revision is an immutable commit or digest."""
    if not isinstance(value, str):
        return False
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}|sha256:[0-9a-fA-F]{64}", value))


def git_head(root: str) -> str | None:
    """Return the checked-out commit when *root* is a real Git checkout."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def git_is_clean(root: str) -> bool:
    """Return whether a Git checkout has no tracked or untracked changes."""
    try:
        result = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and not result.stdout.strip()
