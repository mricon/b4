# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for b4._rewrite.rewrite_commits() and notes migration."""

from __future__ import annotations

from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple, Union, cast
from unittest.mock import patch

import pygit2
import pytest

import b4
import b4._rewrite


def _commit(repo: pygit2.Repository, oid: Union[pygit2.Oid, str]) -> pygit2.Commit:
    """Helper: look up a commit and return it typed as Commit."""
    return cast(pygit2.Commit, repo[oid])


SIG = pygit2.Signature('Test Author', 'test@example.com', 1700000000, 0)
BRANCH = 'refs/heads/master'

# The identity the rewrite engine stamps as committer on every rewritten
# commit. Same email as SIG (so seeded commits count as "ours" and clear the
# third-party-committer guard) but a different name, which still proves the
# committer line was re-stamped rather than copied.
CURRENT_USER = {'name': 'Current User', 'email': 'test@example.com'}


# -- Fixtures ----------------------------------------------------------------


@pytest.fixture(autouse=True)
def _current_user() -> Any:
    """Pin the rewrite committer identity so tests are deterministic.

    ``rewrite_commits`` re-stamps the committer from ``b4.get_user_config``;
    without this the result would depend on the developer's / CI's git
    config (or fail outright when none is set).
    """
    with patch('b4.get_user_config', return_value=dict(CURRENT_USER)):
        yield


@pytest.fixture()
def bare_repo(tmp_path: Path) -> pygit2.Repository:
    """A bare repo with HEAD symbolically pointing at refs/heads/master.

    ``core.logAllRefUpdates = always`` is enabled so ref updates write
    reflog entries, matching the default behavior of non-bare user repos
    where b4 is actually run.
    """
    repo_dir = tmp_path / 'repo'
    pygit2.init_repository(str(repo_dir), bare=True)
    repo = pygit2.Repository(str(repo_dir))
    repo.config['core.logAllRefUpdates'] = 'always'
    return repo


def _mkcommit(
    repo: pygit2.Repository,
    message: str,
    parent_oid: Optional[pygit2.Oid] = None,
    file_content: bytes = b'hello\n',
) -> pygit2.Oid:
    """Create a one-file commit and return its OID.

    Tree is a single blob at path ``file``; callers override ``file_content``
    when they want different trees across a chain.
    """
    blob_oid = repo.create_blob(file_content)
    tb = repo.TreeBuilder()
    tb.insert('file', blob_oid, pygit2.GIT_FILEMODE_BLOB)
    tree_oid = tb.write()
    parents = [parent_oid] if parent_oid is not None else []
    return repo.create_commit(None, SIG, SIG, message, tree_oid, parents)


def _seed(repo: pygit2.Repository, messages: List[str]) -> List[pygit2.Oid]:
    """Seed a linear chain of commits with distinct trees; return OIDs."""
    oids: List[pygit2.Oid] = []
    parent: Optional[pygit2.Oid] = None
    for i, msg in enumerate(messages):
        oid = _mkcommit(repo, msg, parent_oid=parent, file_content=f'v{i}\n'.encode())
        oids.append(oid)
        parent = oid
    # A fresh bare repo already has HEAD -> refs/heads/master symbolically;
    # creating refs/heads/master makes it resolvable.
    repo.references.create(BRANCH, oids[-1])
    return oids


def _patch_gitdir(repo: pygit2.Repository) -> AbstractContextManager[Any]:
    """Patch b4.git_get_gitdir to return this repo's path."""
    return patch('b4.git_get_gitdir', return_value=repo.path.rstrip('/'))


@pytest.fixture()
def repo(bare_repo: pygit2.Repository) -> Generator[pygit2.Repository, None, None]:
    """``bare_repo`` as the repo b4 works on, with the rewrite hooks stubbed.

    The hooks shell out to user commands; the hook tests below cover them,
    so everything else runs the engine alone.
    """
    with _patch_gitdir(bare_repo), patch('b4.ez.run_rewrite_hook'):
        yield bare_repo


# -- rewrite_commits core tests --------------------------------------


def _rewrite(
    oids: List[pygit2.Oid], edit_map: Dict[str, str], **kwargs: Any
) -> Dict[str, str]:
    """Rewrite everything after the first seeded commit up to HEAD."""
    return b4._rewrite.rewrite_commits(
        edit_map=edit_map, start=str(oids[0]), end='HEAD', **kwargs
    )


class TestRewriteCore:
    def test_empty_edit_map_shortcircuits(self, bare_repo: pygit2.Repository) -> None:
        """Nothing to edit means no new commits, no ref move and no hooks."""
        oids = _seed(bare_repo, ['a\n', 'b\n', 'c\n'])
        tip_before = bare_repo.references[BRANCH].target
        with _patch_gitdir(bare_repo), patch('b4.ez.run_rewrite_hook') as mock_hook:
            result = _rewrite(oids, {})
        assert result == {}
        assert bare_repo.references[BRANCH].target == tip_before
        mock_hook.assert_not_called()

    def test_rewrite_preserves_author_restamps_committer(
        self, repo: pygit2.Repository
    ) -> None:
        """An edited commit keeps its tree and author; the committer is us, now."""
        oids = _seed(repo, ['a\n', 'b\n', 'c\n'])
        middle_hex = str(oids[1])
        result = _rewrite(oids, {middle_hex: 'b (edited)\n'})
        new_middle = _commit(repo, result[middle_hex])
        old_middle = _commit(repo, oids[1])
        assert new_middle.tree_id == old_middle.tree_id
        # Authorship is credit -> preserved verbatim.
        assert new_middle.author.name == old_middle.author.name
        assert new_middle.author.email == old_middle.author.email
        assert new_middle.author.time == old_middle.author.time
        # Committer is provenance -> re-stamped to the current user, never
        # the original (preserving it would be a lie about who committed it).
        assert new_middle.committer.name == CURRENT_USER['name']
        assert new_middle.committer.email == CURRENT_USER['email']
        # The committer line was re-stamped, not copied: the name changed...
        assert new_middle.committer.name != old_middle.committer.name
        # ...and the timestamp is fresh, not the original committer date.
        assert new_middle.committer.time > old_middle.committer.time
        assert new_middle.message == 'b (edited)\n'

    def test_rewrite_refuses_thirdparty_committer(
        self, repo: pygit2.Repository
    ) -> None:
        """A rewrite must refuse to re-create commits committed by someone
        else -- doing so would falsely record us as their committer."""
        oids = _seed(repo, ['a\n', 'b\n', 'c\n'])
        # Become a different identity than the one that committed the seeds.
        notme = {'name': 'Someone Else', 'email': 'someone-else@example.com'}
        with patch('b4.get_user_config', return_value=notme):
            with pytest.raises(b4._rewrite.ThirdpartyCommitterError) as ei:
                _rewrite(oids, {str(oids[1]): 'b (edited)\n'})
        # The error names every offending commit and its committer.
        offenders = {sha for sha, _email in ei.value.commits}
        assert str(oids[1]) in offenders
        assert all(email == 'test@example.com' for _sha, email in ei.value.commits)
        # Nothing was rewritten: the branch tip is unchanged.
        assert repo.references[BRANCH].target == oids[-1]

    def test_rewrite_allows_thirdparty_committer_when_claimed(
        self, repo: pygit2.Repository
    ) -> None:
        """With allow_thirdparty_committer=True (the prep --claim path), the
        same rewrite proceeds and re-stamps the committer to the claimer."""
        oids = _seed(repo, ['a\n', 'b\n', 'c\n'])
        claimer = {'name': 'Claimer', 'email': 'claimer@example.com'}
        with patch('b4.get_user_config', return_value=claimer):
            result = _rewrite(oids, {}, force=True, allow_thirdparty_committer=True)
        assert set(result) == {str(oids[1]), str(oids[2])}
        new_mid = _commit(repo, result[str(oids[1])])
        # Committer re-stamped to the claimer; authorship still the original.
        assert new_mid.committer.email == 'claimer@example.com'
        assert new_mid.author.email == 'test@example.com'

    def test_rewrite_descendants_reparented(self, repo: pygit2.Repository) -> None:
        """Commits after an edited one are re-emitted on top of it, unedited.

        Their parents change, so they get new ids, but their messages must
        come through as they were.
        """
        oids = _seed(repo, ['a\n', 'b\n', 'c\n', 'd\n'])
        result = _rewrite(oids, {str(oids[1]): 'b!\n'})
        # Every commit after the first should have been re-emitted.
        assert set(result) == {str(old) for old in oids[1:]}
        # Chain should be walk-able from the new tip.
        new_tip = _commit(repo, result[str(oids[3])])
        assert str(new_tip.parents[0].id) == result[str(oids[2])]
        assert str(new_tip.parents[0].parents[0].id) == result[str(oids[1])]
        # Commits not in the edit map keep their messages.
        for old in oids[2:]:
            assert _commit(repo, result[str(old)]).message == _commit(repo, old).message

    def test_branch_backup_created(self, repo: pygit2.Repository) -> None:
        """The pre-rewrite tip is kept under refs/original/ for recovery."""
        oids = _seed(repo, ['a\n', 'b\n'])
        pre_tip = repo.references[BRANCH].target
        _rewrite(oids, {str(oids[1]): 'b!\n'})
        assert repo.references['refs/original/master'].target == pre_tip

    def test_reflog_entry_written(self, repo: pygit2.Repository) -> None:
        """The branch move is logged with the caller's reflog message."""
        oids = _seed(repo, ['a\n', 'b\n'])
        reflog_msg = 'b4: custom reflog message'
        _rewrite(oids, {str(oids[1]): 'b!\n'}, reflog_msg=reflog_msg)
        entries = list(repo.references[BRANCH].log())
        assert any(e.message == reflog_msg for e in entries)

    def test_trailing_newline_normalized(self, repo: pygit2.Repository) -> None:
        """An edited message always ends in a newline, as git writes them."""
        oids = _seed(repo, ['a\n', 'b\n'])
        result = _rewrite(oids, {str(oids[1]): 'no trailing newline'})
        assert _commit(repo, result[str(oids[1])]).message == 'no trailing newline\n'


# -- Notes migration ---------------------------------------------------------


class TestNotesMigration:
    def test_notes_migrated_to_rewritten_commit(self, repo: pygit2.Repository) -> None:
        """Notes under every notes ref follow the commit to its new id.

        The default ref and a custom one are both carried over, and the
        notes on the old id are left alone: nothing is deleted.
        """
        oids = _seed(repo, ['a\n', 'b\n', 'c\n'])
        repo.create_note('default', SIG, SIG, str(oids[1]))
        repo.create_note('review', SIG, SIG, str(oids[1]), 'refs/notes/review')
        result = _rewrite(oids, {str(oids[1]): 'b (edited)\n'})
        new_hex = result[str(oids[1])]
        assert repo.lookup_note(new_hex).message == 'default'
        assert repo.lookup_note(new_hex, 'refs/notes/review').message == 'review'
        # Old-OID notes are still reachable (we don't delete).
        assert repo.lookup_note(str(oids[1])).message == 'default'
        assert repo.lookup_note(str(oids[1]), 'refs/notes/review').message == 'review'

    def test_no_notes_no_work(self, repo: pygit2.Repository) -> None:
        """A rewrite without notes must not create any refs/notes/* ref."""
        oids = _seed(repo, ['a\n', 'b\n'])
        result = _rewrite(oids, {str(oids[1]): 'b!\n'})
        assert set(result) == {str(oids[1])}
        notes_refs = [r for r in repo.references if r.startswith('refs/notes/')]
        assert notes_refs == []


# -- Hook integration (moved from test_ez.py) -------------------------------


class TestHookIntegration:
    # settestdefaults hands every test its own MAIN_CONFIG, so the hook
    # settings below need no cleanup.

    def test_pre_hook_blocks_rewrite(self, bare_repo: pygit2.Repository) -> None:
        """A failing pre-hook prevents any rewrite work from happening."""
        oids = _seed(bare_repo, ['a\n', 'b\n'])
        pre_tip = bare_repo.references[BRANCH].target
        b4.MAIN_CONFIG['prep-pre-rewrite-hook'] = 'false'
        with (
            patch('b4.ez.b4._run_command', return_value=(1, b'', b'hook failed\n')),
            patch('b4.ez.b4.git_get_toplevel', return_value='/tmp'),
            _patch_gitdir(bare_repo),
        ):
            with pytest.raises(RuntimeError, match='Pre-rewrite hook'):
                _rewrite(oids, {str(oids[1]): 'b!\n'})
        # Branch must not have moved.
        assert bare_repo.references[BRANCH].target == pre_tip
        # No backup ref should have been created.
        assert 'refs/original/master' not in bare_repo.references

    def test_hooks_bracket_rewrite(self, bare_repo: pygit2.Repository) -> None:
        """Both hooks run around a successful rewrite, in the right order."""
        oids = _seed(bare_repo, ['a\n', 'b\n'])
        b4.MAIN_CONFIG['prep-pre-rewrite-hook'] = 'pre-cmd'
        b4.MAIN_CONFIG['prep-post-rewrite-hook'] = 'post-cmd'
        call_order: List[str] = []

        def _track_run(cmdargs: List[str], **kwargs: Any) -> Tuple[int, bytes, bytes]:
            call_order.append(cmdargs[0])
            return (0, b'', b'')

        with (
            patch('b4.ez.b4._run_command', side_effect=_track_run),
            patch('b4.ez.b4.git_get_toplevel', return_value='/tmp'),
            _patch_gitdir(bare_repo),
        ):
            _rewrite(oids, {str(oids[1]): 'b!\n'})

        # pre-cmd must run before the rewrite; post-cmd after. We don't
        # have a direct "rewrite happened" marker in call_order, but if
        # both are present in order and the branch moved, that's the
        # guarantee we care about.
        assert call_order == ['pre-cmd', 'post-cmd']
        assert bare_repo.references[BRANCH].target != oids[1]
