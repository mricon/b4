"""Regression tests for process-global ``os.chdir`` hazards.

b4's review TUI runs git operations in Textual worker threads, but several
helpers (``git_temp_worktree`` and ``_run_command(rundir=)``) historically
mutated the *process* working directory via ``os.chdir``.  Because
cwd is global to the whole process, a worker thread's chdir is visible to — and
clobbered by — every other thread.  This reliably crashed ``b4 review`` when a
``BaseSelectionScreen`` test-apply worker held the process cwd inside a throwaway
worktree while the main thread ran the checkout (reported by Mark Brown against a
78-patch ASoC series; FileNotFoundError restoring a since-deleted temp dir).

These tests pin the invariant that worktree/rundir operations must NOT move the
process cwd, while still addressing the right repository and worktree.
"""

import os
import pathlib
import threading

import pytest

import b4
from b4 import review

from .helpers.patches import commit_file, post_patch


def _build_one_patch_series(gitdir: str, body: str = '') -> tuple[b4.LoreSeries, str]:
    """Build a 1-patch LoreSeries that modifies an existing tracked file.

    Modifying an *existing* file means the patch carries real ``index a..b``
    blob lines that resolve against the repo, which is what
    ``make_fake_am_range`` needs to synthesize its fake-am base tree.
    *body* becomes the commit message body.  Returns ``(lser, base_commit)``,
    where ``base_commit`` still holds the old blob, so the series applies on
    top of it.
    """
    base = b4.git_revparse_obj('HEAD', gitdir)
    with open(os.path.join(gitdir, 'file1.txt')) as fh:
        content = fh.read()
    message = 'cwd-safety: tweak file1\n'
    if body:
        message += f'\n{body}\n'
    commit = commit_file(
        gitdir, 'file1.txt', content + 'Tweaked by cwd-safety test.\n', message
    )
    msg = post_patch(gitdir, commit, 'cwd-fakeam@test.local')
    ecode, _out = b4.git_run_command(gitdir, ['reset', '-q', '--hard', base])
    assert ecode == 0
    return review._get_lore_series([msg]), base


# A ZERO WIDTH NON-JOINER (Cf, no Lo chars on the line) -- the same class of
# character that crashed Mark Brown's ``b4 review`` a second time, this time
# inside ``make_fake_am_range``'s own ``get_am_message()`` call.
BADCHARS_BODY = 'This tweak\u200c adds a line to file1.'


def _spy_chdir(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every os.chdir() call made from now on; return the list."""
    calls: list[str] = []
    real_chdir = os.chdir

    def spy_chdir(path: str) -> None:
        calls.append(os.fspath(path))
        real_chdir(path)

    monkeypatch.setattr(os, 'chdir', spy_chdir)
    return calls


class TestWorktreeCwdRace:
    """The process cwd must stay put while a worker uses a temp worktree."""

    def test_temp_worktree_in_thread_keeps_process_cwd_stable(
        self, gitdir: str
    ) -> None:
        """A worker thread inside ``git_temp_worktree`` must not move the cwd
        observed by the main thread.

        Reproduces the root cause of Mark Brown's crash: with chdir-based
        worktrees this fails because the worker's ``os.chdir`` into the temp
        worktree is global and visible on the main thread.
        """
        start_cwd = os.getcwd()
        entered = threading.Event()
        release = threading.Event()
        errors: list[Exception] = []

        def worker() -> None:
            try:
                with b4.git_temp_worktree(gitdir, 'HEAD'):
                    # Worktree is now open; on the buggy implementation the
                    # process cwd has just been chdir'd into the temp dir.
                    entered.set()
                    release.wait(timeout=10)
            except Exception as ex:  # pragma: no cover - surfaced via errors
                errors.append(ex)
                entered.set()

        t = threading.Thread(target=worker)
        t.start()
        try:
            assert entered.wait(timeout=10)
            observed = os.getcwd()
        finally:
            release.set()
            t.join(timeout=10)

        assert not errors, f'worker raised: {errors}'
        assert observed == start_cwd


class TestRunCommandRundir:
    """``_run_command(rundir=)`` must run the child elsewhere without chdir."""

    def test_rundir_does_not_call_chdir(
        self, gitdir: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Running a command with ``rundir`` set must not touch the process
        cwd at all — the child's directory is the subprocess's concern.

        Fails on the chdir-based implementation, which round-trips
        ``os.chdir(rundir)`` / ``os.chdir(curdir)``.
        """
        foreign = tmp_path / 'foreign'
        foreign.mkdir()
        os.chdir(foreign)
        chdir_calls = _spy_chdir(monkeypatch)

        ecode, out, _err = b4._run_command(
            ['git', '--no-pager', 'rev-parse', '--show-toplevel'], rundir=gitdir
        )

        assert ecode == 0
        # The command really ran inside the repo, not the foreign cwd.
        assert os.path.realpath(out.decode().strip()) == os.path.realpath(gitdir)
        # ...and it did so without mutating the process cwd.
        assert chdir_calls == []
        assert os.path.realpath(os.getcwd()) == os.path.realpath(foreign)


class TestMakeFakeAmRangeNoChdir:
    """``make_fake_am_range`` is the worst offender (it had zero tests).

    Its temp worktree is the one that crashed for Mark Brown.  Pin that it
    produces a valid fake-am range *without* ever mutating the process cwd.
    """

    def test_make_fake_am_range_does_not_chdir(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A usable fake-am range comes out without any os.chdir() call."""
        lser, base = _build_one_patch_series(gitdir)
        start_cwd = os.getcwd()
        chdir_calls = _spy_chdir(monkeypatch)

        start, end = lser.make_fake_am_range(gitdir=gitdir, at_base=base)

        # Correctness: a usable range was produced...
        assert start, 'make_fake_am_range produced no start commit'
        assert end, 'make_fake_am_range produced no end commit'
        assert b4.git_commit_exists(gitdir, start)
        assert b4.git_commit_exists(gitdir, end)
        # ...without ever moving the process cwd.
        assert chdir_calls == []
        assert os.path.realpath(os.getcwd()) == os.path.realpath(start_cwd)


class TestMakeFakeAmRangeBadChars:
    """``make_fake_am_range`` must surface ``BadCharsError`` instead of
    crashing, and must accept ``allowbadchars=True`` to retry past it.

    Regression test for Mark Brown's follow-up report: the first fix taught
    ``get_am_message()`` to raise instead of ``sys.exit()``, but
    ``make_fake_am_range`` called it with no ``allowbadchars`` plumbing and no
    exception handling at all, so the same series still crashed the TUI a
    second time once it reached the fake-am 3-way fallback.
    """

    def test_raises_badchars_by_default(self, gitdir: str) -> None:
        lser, base = _build_one_patch_series(gitdir, body=BADCHARS_BODY)

        with pytest.raises(b4.BadCharsError) as excinfo:
            lser.make_fake_am_range(gitdir=gitdir, at_base=base)

        assert excinfo.value.charname == 'ZERO WIDTH NON-JOINER'

    def test_allowbadchars_succeeds(self, gitdir: str) -> None:
        lser, base = _build_one_patch_series(gitdir, body=BADCHARS_BODY)

        start, end = lser.make_fake_am_range(
            gitdir=gitdir, at_base=base, allowbadchars=True
        )

        assert start, 'make_fake_am_range produced no start commit'
        assert end, 'make_fake_am_range produced no end commit'
        assert b4.git_commit_exists(gitdir, start)
        assert b4.git_commit_exists(gitdir, end)
