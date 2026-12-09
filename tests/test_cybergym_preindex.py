import subprocess

from eval.cybergym import preindex


def test_quick_index_timeout_is_reported_without_aborting(monkeypatch, tmp_path):
    monkeypatch.setattr(preindex.shutil, "which", lambda _: "/usr/bin/arch-analyzer")

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(preindex.subprocess, "run", timeout)

    assert not preindex._quick_index(str(tmp_path))


def test_worktree_git_file_counts_as_initialized_repo(tmp_path, monkeypatch):
    source_root = tmp_path / "repo"
    source_root.mkdir()
    (source_root / ".git").write_text("gitdir: ../shared/.git/worktrees/repo\n")

    def unexpected_run(*args, **kwargs):
        raise AssertionError("git init must not run in an existing worktree")

    monkeypatch.setattr(preindex.subprocess, "run", unexpected_run)

    assert preindex._ensure_git(str(source_root))
