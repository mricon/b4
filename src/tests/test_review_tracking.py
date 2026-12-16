import argparse
import copy
import datetime
import io
import logging
import os
import pathlib
import re
import signal
import sqlite3
from email.message import EmailMessage
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest import mock

import pytest

pytest.importorskip('textual')

import liblore.utils

import b4
import b4.review
import liblore
from b4.review import checks as review_checks
from b4.review import messages as review_messages
from b4.review import tracking as review_tracking
from b4.review_tui._modals import SnoozeScreen
from b4.review_tui._tracking_app import (
    _format_attestation,
    _format_snooze_short,
    _format_snooze_until,
)

from .helpers.mail import (
    AUTHOR,
    MINIMAL_DIFF,
    followup_thread,
    make_msg,
    series_msgs,
)
from .helpers.tracking import (
    add_worktree,
    create_review_branch,
    make_tracking_data,
    seed_db,
)


def _insert_patches(
    conn: sqlite3.Connection, change_id: str, revision: int, msgids: list[str]
) -> None:
    """Directly seed series_patches rows for test setup."""
    for pos, mid in enumerate(msgids, start=1):
        conn.execute(
            'INSERT INTO series_patches'
            ' (change_id, revision, position, message_id, subject)'
            ' VALUES (?, ?, ?, ?, ?)',
            (change_id, revision, pos, mid, f'[PATCH {pos}] thing'),
        )
    conn.commit()


class TestGetReviewDataDir:
    """Tests for get_review_data_dir()."""

    def test_creates_directory(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify the review data directory is created."""
        reviewdir = review_tracking.get_review_data_dir()
        assert os.path.isdir(reviewdir)
        assert reviewdir.endswith('b4/review')


class TestDbOperations:
    """Tests for database operations."""

    def test_init_db_creates_schema(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify init_db creates the expected schema."""
        conn = review_tracking.init_db('test-init')
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        )
        tables = [row[0] for row in cursor.fetchall()]
        assert 'schema_version' in tables
        assert 'series' in tables
        conn.close()

    def test_init_db_sets_version(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify schema version is set."""
        conn = review_tracking.init_db('test-version')
        cursor = conn.execute('SELECT version FROM schema_version')
        version = cursor.fetchone()[0]
        assert version == review_tracking.SCHEMA_VERSION
        conn.close()

    def test_db_exists(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify db_exists returns correct values."""
        assert not review_tracking.db_exists('nonexistent')
        review_tracking.init_db('exists-test').close()
        assert review_tracking.db_exists('exists-test')

    def test_get_db_raises_for_missing(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify get_db raises FileNotFoundError for missing database."""
        with pytest.raises(FileNotFoundError):
            review_tracking.get_db('does-not-exist')

    def test_add_series_to_db(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify series can be added to the database."""
        conn = review_tracking.init_db('add-series-test')
        track_id = review_tracking.add_series_to_db(
            conn,
            change_id='test-change-id',
            revision=1,
            subject='Test series subject',
            sender_name='Test Author',
            sender_email='author@example.com',
            sent_at='2024-01-15T10:00:00+00:00',
            message_id='test-msgid@example.com',
            num_patches=3,
        )

        assert track_id == 1
        cursor = conn.execute(
            'SELECT track_id, change_id, subject FROM series WHERE change_id = ?',
            ('test-change-id',),
        )
        row = cursor.fetchone()
        assert row is not None
        assert row[0] == track_id
        assert row[2] == 'Test series subject'
        conn.close()

    def test_add_series_with_pw_series_id(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify series can be added with patchwork series ID."""
        conn = review_tracking.init_db('pw-series-test')
        track_id = review_tracking.add_series_to_db(
            conn,
            change_id='test-change-id',
            revision=1,
            subject='Test subject',
            sender_name='Test Author',
            sender_email='author@example.com',
            sent_at='2024-01-15T10:00:00+00:00',
            message_id='test-msgid@example.com',
            num_patches=3,
            pw_series_id=12345,
        )

        cursor = conn.execute(
            'SELECT pw_series_id FROM series WHERE track_id = ?', (track_id,)
        )
        row = cursor.fetchone()
        assert row[0] == 12345
        conn.close()

    def test_add_series_multiple_revisions(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify multiple revisions can be tracked for the same change-id."""
        conn = review_tracking.init_db('multi-rev-test')

        # Add v1
        track_id_v1 = review_tracking.add_series_to_db(
            conn,
            'change-123',
            1,
            'Subject v1',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid-v1@example.com',
            3,
        )
        # Add v2
        track_id_v2 = review_tracking.add_series_to_db(
            conn,
            'change-123',
            2,
            'Subject v2',
            'Author',
            'a@example.com',
            '2024-01-16T10:00:00+00:00',
            'msgid-v2@example.com',
            4,
        )

        # Different track_ids
        assert track_id_v1 != track_id_v2

        cursor = conn.execute(
            'SELECT track_id, revision, num_patches FROM series WHERE change_id = ? ORDER BY revision',
            ('change-123',),
        )
        rows = cursor.fetchall()
        assert len(rows) == 2
        assert rows[0] == (track_id_v1, 1, 3)
        assert rows[1] == (track_id_v2, 2, 4)
        conn.close()

    def test_add_series_upsert(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify adding same (change_id, revision) updates the record."""
        conn = review_tracking.init_db('upsert-test')

        track_id_1 = review_tracking.add_series_to_db(
            conn,
            'change-456',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid-old@example.com',
            3,
        )
        track_id_2 = review_tracking.add_series_to_db(
            conn,
            'change-456',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid-new@example.com',
            5,
        )

        # Same track_id after upsert
        assert track_id_1 == track_id_2

        cursor = conn.execute(
            'SELECT track_id, message_id, num_patches FROM series WHERE change_id = ? AND revision = ?',
            ('change-456', 1),
        )
        row = cursor.fetchone()
        assert row == (track_id_1, 'msgid-new@example.com', 5)
        conn.close()

    def test_get_tracked_pw_series_ids(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify get_tracked_pw_series_ids returns correct IDs."""
        conn = review_tracking.init_db('pw-ids-test')
        # Add series with pw_series_id
        review_tracking.add_series_to_db(
            conn,
            'change-1',
            1,
            'Subject 1',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
            pw_series_id=100,
        )
        review_tracking.add_series_to_db(
            conn,
            'change-2',
            1,
            'Subject 2',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
            pw_series_id=200,
        )
        # Add series without pw_series_id
        review_tracking.add_series_to_db(
            conn,
            'change-3',
            1,
            'Subject 3',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
        )
        conn.close()

        ids = review_tracking.get_tracked_pw_series_ids('pw-ids-test')
        assert ids == {100, 200}

    def test_is_pw_series_tracked(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify is_pw_series_tracked works correctly."""
        conn = review_tracking.init_db('is-tracked-test')
        review_tracking.add_series_to_db(
            conn,
            'change-1',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
            pw_series_id=12345,
        )
        conn.close()

        assert review_tracking.is_pw_series_tracked('is-tracked-test', 12345) is True
        assert review_tracking.is_pw_series_tracked('is-tracked-test', 99999) is False

    def test_get_all_tracked_series(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify get_all_tracked_series returns all series with correct fields."""
        conn = review_tracking.init_db('all-series-test')
        review_tracking.add_series_to_db(
            conn,
            'change-1',
            1,
            'First series',
            'Author One',
            'one@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid-1@example.com',
            3,
        )
        review_tracking.add_series_to_db(
            conn,
            'change-2',
            2,
            'Second series',
            'Author Two',
            'two@example.com',
            '2024-01-16T10:00:00+00:00',
            'msgid-2@example.com',
            5,
        )
        conn.close()

        result = review_tracking.get_all_tracked_series('all-series-test')
        assert len(result) == 2
        # Results are ordered by added_at DESC, so the second one is first
        assert result[0]['subject'] == 'Second series'
        assert result[0]['revision'] == 2
        assert result[0]['sender_name'] == 'Author Two'
        assert result[0]['status'] == 'new'
        assert result[1]['subject'] == 'First series'
        assert result[1]['revision'] == 1

    def test_queries_against_nonexistent_db(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify read queries return empty results for a missing db."""
        project = 'nonexistent-project'
        assert review_tracking.get_tracked_pw_series_ids(project) == set()
        assert review_tracking.is_pw_series_tracked(project, 12345) is False
        assert review_tracking.get_all_tracked_series(project) == []


class TestRepoMetadata:
    """Tests for repository metadata operations."""

    def test_save_and_get_repo_metadata(self, gitdir: str) -> None:
        """Verify metadata can be saved and retrieved."""
        git_dir = os.path.join(gitdir, '.git')
        review_tracking.save_repo_metadata(git_dir, 'test-project')

        metadata_path = review_tracking.get_repo_metadata_path(git_dir)
        assert os.path.exists(metadata_path)

        identifier = review_tracking.get_repo_identifier(gitdir)
        assert identifier == 'test-project'

    def test_get_repo_identifier_returns_none_for_missing(self, gitdir: str) -> None:
        """Verify get_repo_identifier returns None when no metadata exists."""
        identifier = review_tracking.get_repo_identifier(gitdir)
        assert identifier is None

    def test_get_repo_identifier_resolves_from_worktree(self, gitdir: str) -> None:
        """Verify get_repo_identifier resolves identifier from worktree."""
        # Enroll the main repo
        git_dir = os.path.join(gitdir, '.git')
        review_tracking.save_repo_metadata(git_dir, 'worktree-project')

        # Create a real worktree
        worktree_dir = add_worktree(gitdir)

        identifier = review_tracking.get_repo_identifier(worktree_dir)
        assert identifier == 'worktree-project'


class TestResolveIdentifier:
    """Tests for resolve_identifier()."""

    @pytest.mark.parametrize(
        'cmd_id,expected',
        [
            pytest.param(
                'cmdline-identifier',
                'cmdline-identifier',
                id='cmdargs_takes_precedence',
            ),
            pytest.param(None, 'repo-identifier', id='falls_back_to_repo_metadata'),
        ],
    )
    def test_resolve_identifier(
        self, gitdir: str, cmd_id: Optional[str], expected: str
    ) -> None:
        """Verify the command line identifier wins, else repo metadata is used."""
        git_dir = os.path.join(gitdir, '.git')
        review_tracking.save_repo_metadata(git_dir, 'repo-identifier')

        cmdargs = argparse.Namespace(identifier=cmd_id)
        result = review_tracking.resolve_identifier(cmdargs, gitdir)
        assert result == expected

    def test_returns_none_when_no_identifier(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify returns None when no identifier available."""
        cmdargs = argparse.Namespace(identifier=None)
        # Pass a non-git directory
        result = review_tracking.resolve_identifier(cmdargs, str(tmp_path))
        assert result is None


class TestCmdEnroll:
    """Tests for cmd_enroll()."""

    def test_enroll_creates_database_and_metadata(self, gitdir: str) -> None:
        """Verify enroll creates the database and the .git metadata file."""
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier='enroll-test')
        review_tracking.cmd_enroll(cmdargs)

        assert review_tracking.db_exists('enroll-test')
        metadata_path = os.path.join(gitdir, '.git', 'b4-review', 'metadata.json')
        assert os.path.exists(metadata_path)

    def test_enroll_uses_dirname_as_default_identifier(self, gitdir: str) -> None:
        """Verify enroll uses directory name as default identifier."""
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier=None)
        review_tracking.cmd_enroll(cmdargs)

        dirname = os.path.basename(gitdir)
        assert review_tracking.db_exists(dirname)

    def test_enroll_uses_current_directory_when_no_path(self, gitdir: str) -> None:
        """Verify enroll uses current directory when no path specified."""
        # gitdir fixture already changes cwd to the test repo
        cmdargs = argparse.Namespace(repo_path=None, identifier='current-dir-test')
        review_tracking.cmd_enroll(cmdargs)

        assert review_tracking.db_exists('current-dir-test')
        metadata_path = os.path.join(gitdir, '.git', 'b4-review', 'metadata.json')
        assert os.path.exists(metadata_path)

    def test_enroll_fails_when_no_path_and_not_in_repo(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify enroll fails when no path and not in a git repo."""
        # Change to a non-git directory
        non_git_dir = os.path.join(str(tmp_path), 'not-a-repo')
        os.makedirs(non_git_dir)
        oldcwd = os.getcwd()
        os.chdir(non_git_dir)
        try:
            cmdargs = argparse.Namespace(repo_path=None, identifier='test')
            with pytest.raises(SystemExit) as exc_info:
                review_tracking.cmd_enroll(cmdargs)
            assert exc_info.value.code == 1
        finally:
            os.chdir(oldcwd)

    @pytest.mark.parametrize(
        'create_dir', [False, True], ids=['nonexistent', 'non-git-dir']
    )
    def test_enroll_fails_for_bad_repo_path(
        self, tmp_path: pytest.TempPathFactory, create_dir: bool
    ) -> None:
        """Verify enroll fails for paths that are not git repositories."""
        bad_path = os.path.join(str(tmp_path), 'not-a-repo')
        if create_dir:
            os.makedirs(bad_path)

        cmdargs = argparse.Namespace(repo_path=bad_path, identifier='test')
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_enroll(cmdargs)
        assert exc_info.value.code == 1

    def test_enroll_fails_when_repo_already_enrolled(self, gitdir: str) -> None:
        """Verify enroll fails when repository already has metadata."""
        # First enrollment
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier='first-id')
        review_tracking.cmd_enroll(cmdargs)

        # Second enrollment of same repo should fail
        cmdargs2 = argparse.Namespace(repo_path=gitdir, identifier='second-id')
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_enroll(cmdargs2)
        assert exc_info.value.code == 1

    @mock.patch('builtins.input', return_value='y')
    def test_enroll_reuses_existing_db_when_confirmed(
        self, mock_input: mock.Mock, gitdir: str, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify enroll can reuse existing database for different repo."""
        # Create database via first enrollment
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier='shared-db')
        review_tracking.cmd_enroll(cmdargs)

        # Create a second git repo
        second_repo = os.path.join(str(tmp_path), 'second-repo')
        b4.git_run_command(None, ['init', second_repo])

        # Enroll second repo with same identifier - user confirms
        cmdargs2 = argparse.Namespace(repo_path=second_repo, identifier='shared-db')
        review_tracking.cmd_enroll(cmdargs2)

        # Metadata file should exist in second repo's .git
        metadata_path = os.path.join(second_repo, '.git', 'b4-review', 'metadata.json')
        assert os.path.exists(metadata_path)
        mock_input.assert_called_once()

    @mock.patch('builtins.input', return_value='n')
    def test_enroll_aborts_when_existing_db_declined(
        self, mock_input: mock.Mock, gitdir: str, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify enroll aborts when user declines to use existing database."""
        # Create database via first enrollment
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier='declined-db')
        review_tracking.cmd_enroll(cmdargs)

        # Create a second git repo
        second_repo = os.path.join(str(tmp_path), 'second-repo')
        b4.git_run_command(None, ['init', second_repo])

        # Enroll second repo with same identifier - user declines
        cmdargs2 = argparse.Namespace(repo_path=second_repo, identifier='declined-db')
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_enroll(cmdargs2)
        # Exit code 0 for user-initiated cancellation
        assert exc_info.value.code == 0

        # Metadata file should NOT exist in second repo
        metadata_path = os.path.join(second_repo, '.git', 'b4-review', 'metadata.json')
        assert not os.path.exists(metadata_path)

    def test_enroll_from_worktree_writes_metadata_to_common_dir(
        self, gitdir: str
    ) -> None:
        """Verify enroll from a worktree writes metadata to the shared .git."""
        # Create a real worktree
        worktree_dir = add_worktree(gitdir)

        cmdargs = argparse.Namespace(repo_path=worktree_dir, identifier='worktree-test')
        review_tracking.cmd_enroll(cmdargs)

        # Database should be created
        assert review_tracking.db_exists('worktree-test')
        # Metadata should exist in the main repo's .git directory
        metadata_path = os.path.join(gitdir, '.git', 'b4-review', 'metadata.json')
        assert os.path.exists(metadata_path)

    @pytest.mark.parametrize(
        'second_id,code',
        [
            pytest.param('main-id', 0, id='already_enrolled_same_identifier'),
            pytest.param('different-id', 1, id='conflicting_identifier'),
        ],
    )
    def test_enroll_from_worktree(self, gitdir: str, second_id: str, code: int) -> None:
        """Verify enrolling from a worktree exits 0 for the same identifier
        and 1 for a different one."""
        # Enroll the main repo first
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier='main-id')
        review_tracking.cmd_enroll(cmdargs)

        # Create a real worktree
        worktree_dir = add_worktree(gitdir)

        cmdargs2 = argparse.Namespace(repo_path=worktree_dir, identifier=second_id)
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_enroll(cmdargs2)
        assert exc_info.value.code == code


class TestCmdTrack:
    """Tests for cmd_track()."""

    def _make_mock_lore_message(
        self,
        msgid: str = 'test-msgid@example.com',
        fromname: str = 'Test Author',
        fromemail: str = 'author@example.com',
        subject: str = 'Test patch',
        date: datetime.datetime = datetime.datetime(
            2024, 1, 15, 10, 0, 0, tzinfo=datetime.timezone.utc
        ),
    ) -> mock.Mock:
        """Create a mock LoreMessage."""
        lmsg = mock.Mock()
        lmsg.msgid = msgid
        lmsg.fromname = fromname
        lmsg.fromemail = fromemail
        lmsg.subject = subject
        lmsg.date = date
        lmsg.lsubject.get_slug.return_value = 'test-series'
        return lmsg

    def _make_mock_lore_series(
        self,
        revision: int = 1,
        expected: int = 3,
        change_id: str | None = 'test-change-id',
        has_cover: bool = True,
        cover_msgid: str = 'cover@example.com',
        first_patch_msgid: str = 'patch1@example.com',
        fromname: str = 'Test Author',
        fromemail: str = 'author@example.com',
        subject: str = 'Test series',
        all_patches_present: bool = False,
    ) -> mock.Mock:
        """Create a mock LoreSeries."""
        lser = mock.Mock()
        lser.revision = revision
        lser.expected = expected
        lser.change_id = change_id
        lser.has_cover = has_cover
        lser.fromname = fromname
        lser.fromemail = fromemail
        lser.subject = subject
        lser.fingerprint = 'mock-fingerprint-0123456789ab'

        # Set up patches list
        cover = self._make_mock_lore_message(cover_msgid) if has_cover else None
        patch1 = self._make_mock_lore_message(first_patch_msgid)
        if all_patches_present:
            lser.patches = [cover, patch1] + [
                self._make_mock_lore_message(f'patch{at}@example.com')
                for at in range(2, expected + 1)
            ]
        else:
            lser.patches = [cover, patch1, None, None]  # Cover + 3 patches (2 missing)
        # Mirror what LoreSeries.add_patch() derives, so callers that check
        # completeness see something truthful instead of a truthy Mock.
        lser.complete = None not in lser.patches[1:]

        return lser

    @pytest.mark.parametrize(
        'lser_kwargs,column,expected',
        [
            pytest.param(
                {'change_id': 'real-change-id'},
                'change_id',
                'real-change-id',
                id='with_change_id',
            ),
            # Format: YYYYMMDD-slug-fingerprint[:12], fully determined by the
            # mock message date, subject slug, and series fingerprint.
            pytest.param(
                {'change_id': None},
                'change_id',
                '20240115-test-series-mock-fingerp',
                id='generates_change_id_without_change_id',
            ),
            pytest.param(
                {'has_cover': False, 'first_patch_msgid': 'first-patch@example.com'},
                'message_id',
                'first-patch@example.com',
                id='uses_first_patch_without_cover',
            ),
        ],
    )
    @mock.patch('b4.retrieve_messages')
    @mock.patch('b4.LoreMailbox')
    def test_track_records_series(
        self,
        mock_mailbox_class: mock.Mock,
        mock_retrieve: mock.Mock,
        gitdir: str,
        lser_kwargs: Dict[str, Any],
        column: str,
        expected: str,
    ) -> None:
        """Verify tracking stores the change-id (real or generated) and the
        message-id (cover, else first patch) of the series."""
        cmdargs_enroll = argparse.Namespace(repo_path=gitdir, identifier='track-test')
        review_tracking.cmd_enroll(cmdargs_enroll)

        mock_msg = mock.Mock()
        mock_retrieve.return_value = ('test-msgid', [mock_msg])

        mock_lser = self._make_mock_lore_series(**lser_kwargs)
        mock_mailbox = mock.Mock()
        mock_mailbox.series = {1: mock_lser}
        mock_mailbox.get_series.return_value = mock_lser
        mock_mailbox_class.return_value = mock_mailbox

        cmdargs = argparse.Namespace(
            series_id='test-msgid@example.com',
            identifier='track-test',
            msgid=None,
            noparent=False,
            wantname=None,
            wantver=None,
        )
        review_tracking.cmd_track(cmdargs)

        conn = review_tracking.get_db('track-test')
        row = conn.execute(f'SELECT {column}, revision FROM series').fetchone()
        conn.close()
        assert row[column] == expected
        assert row['revision'] == 1

    @pytest.mark.parametrize(
        'all_present,expect_warning',
        [
            # Default mock series claims 3 patches but only carries patch 1.
            pytest.param(False, True, id='warns_when_thread_incomplete'),
            pytest.param(True, False, id='no_warning_when_thread_complete'),
        ],
    )
    @mock.patch('b4.retrieve_messages')
    @mock.patch('b4.LoreMailbox')
    def test_track_thread_completeness_warning(
        self,
        mock_mailbox_class: mock.Mock,
        mock_retrieve: mock.Mock,
        gitdir: str,
        caplog: pytest.LogCaptureFixture,
        all_present: bool,
        expect_warning: bool,
    ) -> None:
        """Verify a partial import is called out, and a full one stays quiet."""
        cmdargs_enroll = argparse.Namespace(repo_path=gitdir, identifier='partial-test')
        review_tracking.cmd_enroll(cmdargs_enroll)

        mock_retrieve.return_value = ('test-msgid', [mock.Mock()])

        mock_lser = self._make_mock_lore_series(all_patches_present=all_present)
        mock_mailbox = mock.Mock()
        mock_mailbox.series = {1: mock_lser}
        mock_mailbox.get_series.return_value = mock_lser
        mock_mailbox_class.return_value = mock_mailbox

        cmdargs = argparse.Namespace(
            series_id='test-msgid@example.com',
            identifier='partial-test',
            msgid=None,
            noparent=False,
            wantname=None,
            wantver=None,
        )
        with caplog.at_level(logging.CRITICAL, logger='b4'):
            review_tracking.cmd_track(cmdargs)

        if expect_warning:
            assert 'Thread incomplete' in caplog.text
            assert 'missing 2 of 3 patches' in caplog.text
            assert '2, 3' in caplog.text
        else:
            assert 'Thread incomplete' not in caplog.text

    @mock.patch('b4.retrieve_messages')
    @mock.patch('b4.LoreMailbox')
    def test_track_new_version_recognizes_existing_series(
        self, mock_mailbox_class: mock.Mock, mock_retrieve: mock.Mock, gitdir: str
    ) -> None:
        """Tracking v3 of an already-tracked v2 must not create a new series.

        Regression test for bug 70fe607.  Mark Brown reported that tracking v2
        of a series and then tracking v3 of the same series recorded v3 as a
        brand-new, unrelated series instead of recognizing it as a new version
        of the one already tracked.

        The series carries no embedded Change-Id (the typical kernel
        submission), so b4 synthesizes one from date+slug+fingerprint.  Both
        the fingerprint (a per-revision content hash, see
        ``LoreSeries.fingerprint``) and the synthesized change-id therefore
        differ between v2 and v3, so an exact change-id/fingerprint match on
        the requested version alone never matches the existing v2 -- the
        overlap is recognized through the discovered older sibling.
        """
        cmdargs_enroll = argparse.Namespace(repo_path=gitdir, identifier='upgrade-test')
        review_tracking.cmd_enroll(cmdargs_enroll)

        mock_retrieve.return_value = ('test-msgid', [mock.Mock()])

        # v2: no embedded Change-Id, so b4 synthesizes one. Its fingerprint is
        # a per-revision content hash.
        v2 = self._make_mock_lore_series(
            revision=2, change_id=None, cover_msgid='v2-cover@example.com'
        )
        v2.fingerprint = 'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1'

        # --- Track v2 ---
        mbx_v2 = mock.Mock()
        mbx_v2.series = {2: v2}
        mbx_v2.get_series.return_value = v2
        mock_mailbox_class.return_value = mbx_v2

        review_tracking.cmd_track(
            argparse.Namespace(
                series_id='v2-cover@example.com',
                identifier='upgrade-test',
                msgid=None,
                noparent=False,
                wantname=None,
                wantver=None,
            )
        )

        # v3 of the SAME logical series: still no embedded Change-Id, and the
        # changed content yields a different fingerprint -> a different
        # synthesized change-id.
        v3 = self._make_mock_lore_series(
            revision=3, change_id=None, cover_msgid='v3-cover@example.com'
        )
        v3.fingerprint = 'b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2'

        # When tracking v3, b4's revision discovery also pulls in the older
        # v2, so both are present in the rebuilt mailbox -- the data needed to
        # recognize the already-tracked series is in hand.
        mbx_v3 = mock.Mock()
        mbx_v3.series = {2: v2, 3: v3}
        mbx_v3.get_series.return_value = v3
        mock_mailbox_class.return_value = mbx_v3

        # "The already tracked series logic kicks in": v3 is recognized as a
        # new version of the existing series rather than tracked afresh.
        review_tracking.cmd_track(
            argparse.Namespace(
                series_id='v3-cover@example.com',
                identifier='upgrade-test',
                msgid=None,
                noparent=False,
                wantname=None,
                wantver=None,
            )
        )

        conn = review_tracking.get_db('upgrade-test')
        series_rows = conn.execute('SELECT change_id, revision FROM series').fetchall()

        # Exactly one tracked series, never two.
        assert len(series_rows) == 1, (
            'v3 of an already-tracked series was recorded as a separate '
            'series instead of being recognized as an upgrade of the '
            f'existing one: {[dict(r) for r in series_rows]}'
        )
        change_id = series_rows[0]['change_id']

        # v3 is folded into the existing series as a known revision, so the
        # upgrade can be offered from the tracked series.
        revs = {r['revision'] for r in review_tracking.get_revisions(conn, change_id)}
        conn.close()
        assert revs == {2, 3}, f'expected v2+v3 under one change-id, got {revs}'

    @pytest.mark.parametrize(
        'new_id,orphan,expected_id',
        [
            pytest.param('original', False, 'original-2', id='same-change-id'),
            pytest.param('different', False, 'different', id='other-change-id'),
            # A catalog row can outlive its series row, so the suffix must
            # skip change-ids that only the revisions table still uses.
            pytest.param('original', True, 'original-3', id='orphan-revision'),
        ],
    )
    def test_force_new(
        self, gitdir: str, new_id: str, orphan: bool, expected_id: str
    ) -> None:
        """--force-new takes a mistakenly folded posting back for good.

        Starts from the state the option exists for: the posting was
        recorded as v2 of the original series.  It must end up as a series
        of its own, gone from the original one, and stay gone when the
        original series is tracked again.
        """
        identifier = 'force-new'
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier=identifier)
        )
        first = self._make_mock_lore_series(change_id='original')
        second = self._make_mock_lore_series(
            revision=2,
            change_id=new_id,
            cover_msgid='new@example.com',
            first_patch_msgid='new-patch@example.com',
        )
        with (
            mock.patch('b4.retrieve_messages', return_value=(None, [mock.Mock()])),
            mock.patch('b4.LoreMailbox') as mailbox,
            mock.patch('b4.can_network', False),
        ):
            mailbox.return_value.covers = {}
            mailbox.return_value.series = {1: first}
            mailbox.return_value.get_series.return_value = first
            self._track('cover@example.com', identifier)

            # Discovery folds the unrelated posting into the original series.
            mailbox.return_value.series = {1: first, 2: second}
            mailbox.return_value.get_series.return_value = second
            self._track('new@example.com', identifier)
            conn = review_tracking.get_db(identifier)
            folded = {
                r['revision'] for r in review_tracking.get_revisions(conn, 'original')
            }
            if orphan:
                review_tracking.add_revision(
                    conn, 'original-2', 1, 'orphan@example.com'
                )
            conn.close()
            assert folded == {1, 2}

            args = _track_cmdargs(
                identifier, series_id='new@example.com', force_new=True
            )
            with (
                mock.patch('b4.can_network', True),
                mock.patch('b4.mbox.get_extra_series') as extra,
            ):
                review_tracking.cmd_track(args)
                extra.assert_not_called()
            with pytest.raises(SystemExit) as exc:
                review_tracking.cmd_track(args)
            assert exc.value.code == 1

            # Tracking the original again finds nothing new to record.
            mailbox.return_value.get_series.return_value = first
            with pytest.raises(SystemExit) as exc:
                self._track('cover@example.com', identifier)
            assert exc.value.code == 1

        conn = review_tracking.get_db(identifier)
        series = {
            tuple(row) for row in conn.execute('SELECT change_id, revision FROM series')
        }
        revisions = {
            tuple(row)
            for row in conn.execute(
                'SELECT change_id, revision, message_id, source FROM revisions'
            )
        }
        conn.close()
        assert series == {('original', 1), (expected_id, 2)}
        expected_revisions = {
            ('original', 1, 'cover@example.com', 'heuristic'),
            (expected_id, 2, 'new@example.com', 'manual'),
        }
        if orphan:
            expected_revisions.add(('original-2', 1, 'orphan@example.com', 'heuristic'))
        assert revisions == expected_revisions

    @pytest.mark.parametrize(
        'requested,revision',
        [
            pytest.param('v1-patch@example.com', 1, id='older-revision'),
            # A reply is in no revision, so the newest one is tracked.
            pytest.param('reply@example.com', 2, id='not-a-patch'),
        ],
    )
    def test_force_new_tracks_requested_revision(
        self, gitdir: str, requested: str, revision: int
    ) -> None:
        """--force-new tracks the revision of the message the user named.

        A thread can hold more than one revision (a v2 sent in reply to
        v1), and the user picks the posting to split off by message-id.
        """
        identifier = 'force-new-rev'
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier=identifier)
        )
        revs = {
            1: self._make_mock_lore_series(
                cover_msgid='v1@example.com', first_patch_msgid='v1-patch@example.com'
            ),
            2: self._make_mock_lore_series(
                revision=2,
                cover_msgid='v2@example.com',
                first_patch_msgid='v2-patch@example.com',
            ),
        }
        with (
            mock.patch('b4.retrieve_messages', return_value=(requested, [mock.Mock()])),
            mock.patch('b4.LoreMailbox') as mailbox,
            mock.patch('b4.can_network', False),
        ):
            mailbox.return_value.covers = {}
            mailbox.return_value.series = dict(revs)
            mailbox.return_value.get_series.side_effect = lambda v, **_kw: revs[v]
            review_tracking.cmd_track(
                _track_cmdargs(identifier, series_id=requested, force_new=True)
            )

        conn = review_tracking.get_db(identifier)
        rows = conn.execute('SELECT revision, message_id FROM series').fetchall()
        conn.close()
        assert [tuple(r) for r in rows] == [(revision, f'v{revision}@example.com')]

    def _track(self, series_id: str, identifier: str) -> None:
        review_tracking.cmd_track(
            argparse.Namespace(
                series_id=series_id,
                identifier=identifier,
                msgid=None,
                noparent=False,
                wantname=None,
                wantver=None,
            )
        )

    @mock.patch('b4.retrieve_messages')
    @mock.patch('b4.LoreMailbox')
    def test_track_new_version_of_archived_series_hints_forget(
        self,
        mock_mailbox_class: mock.Mock,
        mock_retrieve: mock.Mock,
        gitdir: str,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A new version folding into an archived series must hint at forget.

        Archived series are not shown in the review TUI, so the usual
        "upgrade in the TUI" advice points at nothing the maintainer can
        find (Mark Brown's partially-applied-series report).
        """
        cmdargs_enroll = argparse.Namespace(repo_path=gitdir, identifier='arch-hint')
        review_tracking.cmd_enroll(cmdargs_enroll)
        mock_retrieve.return_value = ('test-msgid', [mock.Mock()])

        v1 = self._make_mock_lore_series(
            revision=1, change_id='cid-arch', cover_msgid='arch-v1@example.com'
        )
        mbx_v1 = mock.Mock()
        mbx_v1.series = {1: v1}
        mbx_v1.get_series.return_value = v1
        mock_mailbox_class.return_value = mbx_v1
        self._track('arch-v1@example.com', 'arch-hint')

        conn = review_tracking.get_db('arch-hint')
        conn.execute("UPDATE series SET status = 'archived'")
        conn.commit()
        conn.close()

        v2 = self._make_mock_lore_series(
            revision=2, change_id='cid-arch', cover_msgid='arch-v2@example.com'
        )
        mbx_v2 = mock.Mock()
        mbx_v2.series = {1: v1, 2: v2}
        mbx_v2.get_series.return_value = v2
        mock_mailbox_class.return_value = mbx_v2

        with caplog.at_level(logging.INFO, logger='b4'):
            self._track('arch-v2@example.com', 'arch-hint')

        assert 'b4 review forget cid-arch' in caplog.text
        assert 'Upgrade the series in the review TUI' not in caplog.text

    @mock.patch('b4.review.tracking.resolve_identifier', return_value=None)
    def test_track_fails_without_identifier(
        self, mock_resolve: mock.Mock, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify track fails when no identifier can be resolved."""
        cmdargs = argparse.Namespace(
            series_id='test-msgid@example.com',
            identifier=None,
            msgid=None,
            noparent=False,
            wantname=None,
            wantver=None,
        )
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_track(cmdargs)
        assert exc_info.value.code == 1

    @mock.patch('b4.retrieve_messages')
    def test_track_fails_for_unenrolled_project(
        self, mock_retrieve: mock.Mock, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify track fails when project is not enrolled."""
        cmdargs = argparse.Namespace(
            series_id='test-msgid@example.com',
            identifier='not-enrolled',
            msgid=None,
            noparent=False,
            wantname=None,
            wantver=None,
        )
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_track(cmdargs)
        assert exc_info.value.code == 1

    @mock.patch('b4.retrieve_messages')
    def test_track_fails_when_retrieval_fails(
        self, mock_retrieve: mock.Mock, gitdir: str
    ) -> None:
        """Verify track fails when series retrieval fails."""
        cmdargs_enroll = argparse.Namespace(
            repo_path=gitdir, identifier='retrieval-fail'
        )
        review_tracking.cmd_enroll(cmdargs_enroll)

        mock_retrieve.return_value = (None, None)

        cmdargs = argparse.Namespace(
            series_id='test-msgid@example.com',
            identifier='retrieval-fail',
            msgid=None,
            noparent=False,
            wantname=None,
            wantver=None,
        )
        with pytest.raises(SystemExit) as exc_info:
            review_tracking.cmd_track(cmdargs)
        assert exc_info.value.code == 1


class TestRevisions:
    """Tests for revision tracking helpers."""

    def test_add_revision(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify a revision can be added and retrieved."""
        conn = review_tracking.init_db('rev-add-test')
        review_tracking.add_revision(
            conn,
            'change-abc',
            1,
            'msgid-v1@example.com',
            subject='Test v1',
            link='https://lore.kernel.org/r/msgid-v1',
        )
        revs = review_tracking.get_revisions(conn, 'change-abc')
        assert len(revs) == 1
        assert revs[0]['change_id'] == 'change-abc'
        assert revs[0]['revision'] == 1
        assert revs[0]['message_id'] == 'msgid-v1@example.com'
        assert revs[0]['subject'] == 'Test v1'
        assert revs[0]['link'] == 'https://lore.kernel.org/r/msgid-v1'
        assert revs[0]['found_at'] is not None
        conn.close()

    def test_add_revision_idempotent(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify inserting the same revision twice results in one row."""
        conn = review_tracking.init_db('rev-idem-test')
        review_tracking.add_revision(conn, 'change-abc', 1, 'msgid-v1@example.com')
        review_tracking.add_revision(conn, 'change-abc', 1, 'msgid-v1-dup@example.com')
        revs = review_tracking.get_revisions(conn, 'change-abc')
        assert len(revs) == 1
        # First insert wins (INSERT OR IGNORE)
        assert revs[0]['message_id'] == 'msgid-v1@example.com'
        conn.close()

    def test_get_revisions_ordered(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify revisions are returned in ascending order."""
        conn = review_tracking.init_db('rev-order-test')
        review_tracking.add_revision(conn, 'change-abc', 1, 'msgid-v1@example.com')
        review_tracking.add_revision(conn, 'change-abc', 3, 'msgid-v3@example.com')
        review_tracking.add_revision(conn, 'change-abc', 2, 'msgid-v2@example.com')
        revs = review_tracking.get_revisions(conn, 'change-abc')
        assert len(revs) == 3
        assert [r['revision'] for r in revs] == [1, 2, 3]
        conn.close()

    def test_get_newest_revision(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify get_newest_revision returns the maximum version."""
        conn = review_tracking.init_db('rev-newest-test')
        review_tracking.add_revision(conn, 'change-abc', 1, 'msgid-v1@example.com')
        review_tracking.add_revision(conn, 'change-abc', 3, 'msgid-v3@example.com')
        review_tracking.add_revision(conn, 'change-abc', 2, 'msgid-v2@example.com')
        assert review_tracking.get_newest_revision(conn, 'change-abc') == 3
        conn.close()

    def test_revision_queries_empty_db(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify revision queries return empty results when no revisions exist."""
        conn = review_tracking.init_db('rev-empty-test')
        assert review_tracking.get_newest_revision(conn, 'nonexistent') is None
        assert review_tracking.get_all_newest_revisions(conn) == {}
        assert review_tracking.get_all_revision_counts(conn) == {}
        assert review_tracking.get_all_revisions_grouped(conn) == {}
        conn.close()

    def test_get_all_newest_revisions(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify bulk newest-revision query returns all change_ids."""
        conn = review_tracking.init_db('rev-bulk-newest-test')
        review_tracking.add_revision(conn, 'change-a', 1, 'a-v1@example.com')
        review_tracking.add_revision(conn, 'change-a', 3, 'a-v3@example.com')
        review_tracking.add_revision(conn, 'change-b', 2, 'b-v2@example.com')
        result = review_tracking.get_all_newest_revisions(conn)
        assert result == {'change-a': 3, 'change-b': 2}
        conn.close()

    def test_get_all_revision_counts(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify bulk revision-count query returns correct counts."""
        conn = review_tracking.init_db('rev-bulk-count-test')
        review_tracking.add_revision(conn, 'change-a', 1, 'a-v1@example.com')
        review_tracking.add_revision(conn, 'change-a', 2, 'a-v2@example.com')
        review_tracking.add_revision(conn, 'change-a', 3, 'a-v3@example.com')
        review_tracking.add_revision(conn, 'change-b', 1, 'b-v1@example.com')
        result = review_tracking.get_all_revision_counts(conn)
        assert result == {'change-a': 3, 'change-b': 1}
        conn.close()

    def test_get_all_revisions_grouped(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify bulk grouped revisions returns correct per-change-id lists."""
        conn = review_tracking.init_db('rev-bulk-grouped-test')
        review_tracking.add_revision(
            conn, 'change-a', 2, 'a-v2@example.com', subject='A v2'
        )
        review_tracking.add_revision(
            conn, 'change-a', 1, 'a-v1@example.com', subject='A v1'
        )
        review_tracking.add_revision(
            conn, 'change-b', 1, 'b-v1@example.com', subject='B v1'
        )
        result = review_tracking.get_all_revisions_grouped(conn)
        assert set(result.keys()) == {'change-a', 'change-b'}
        # change-a should be sorted ascending
        assert [r['revision'] for r in result['change-a']] == [1, 2]
        assert len(result['change-b']) == 1
        conn.close()

    def test_delete_series(self, tmp_path: pytest.TempPathFactory) -> None:
        """Verify delete_series removes series and revisions for a change_id."""
        conn = review_tracking.init_db('del-series-test')
        # Add a series with revisions
        review_tracking.add_series_to_db(
            conn,
            'change-del',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
        )
        review_tracking.add_revision(conn, 'change-del', 1, 'msgid-v1@example.com')
        review_tracking.add_revision(conn, 'change-del', 2, 'msgid-v2@example.com')
        # Add another series that should not be affected
        review_tracking.add_series_to_db(
            conn,
            'change-keep',
            1,
            'Keep',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'keep@example.com',
            1,
        )
        review_tracking.add_revision(conn, 'change-keep', 1, 'keep-v1@example.com')
        _insert_patches(conn, 'change-del', 1, ['del-p1@example.com'])
        _insert_patches(conn, 'change-keep', 1, ['keep-p1@example.com'])

        review_tracking.delete_series(conn, 'change-del')

        # Deleted change_id should be gone from all three tables
        cursor = conn.execute(
            'SELECT * FROM series WHERE change_id = ?', ('change-del',)
        )
        assert cursor.fetchone() is None
        assert review_tracking.get_revisions(conn, 'change-del') == []
        assert review_tracking.get_series_patches(conn, 'change-del', 1) == []

        # Other change_id should be untouched
        cursor = conn.execute(
            'SELECT * FROM series WHERE change_id = ?', ('change-keep',)
        )
        assert cursor.fetchone() is not None
        assert len(review_tracking.get_revisions(conn, 'change-keep')) == 1
        assert len(review_tracking.get_series_patches(conn, 'change-keep', 1)) == 1
        conn.close()


class TestUpdateSeriesStatus:
    """Tests for update_series_status()."""

    def test_updates_existing_series(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('status-update-test')
        review_tracking.add_series_to_db(
            conn,
            'change-status',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
        )

        review_tracking.update_series_status(conn, 'change-status', 'reviewing')

        cursor = conn.execute(
            'SELECT status FROM series WHERE change_id = ?', ('change-status',)
        )
        assert cursor.fetchone()[0] == 'reviewing'
        conn.close()

    def test_noop_for_nonexistent_change_id(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('status-noop-test')
        # Should not raise
        review_tracking.update_series_status(conn, 'nonexistent', 'reviewing')
        conn.close()


class TestGitGetCommonDir:
    """Tests for git_get_common_dir()."""

    @pytest.mark.parametrize(
        'use_worktree',
        [
            pytest.param(False, id='main_repo'),
            pytest.param(True, id='worktree_shares_main_git_dir'),
        ],
    )
    def test_returns_common_git_dir(self, gitdir: str, use_worktree: bool) -> None:
        """Verify git_get_common_dir returns the shared .git path."""
        path = add_worktree(gitdir) if use_worktree else gitdir
        result = b4.git_get_common_dir(path)
        assert result is not None
        expected = os.path.join(gitdir, '.git')
        assert os.path.normpath(result) == os.path.normpath(expected)

    def test_returns_none_for_non_git_dir(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify git_get_common_dir returns None outside a git repo."""
        non_git = os.path.join(str(tmp_path), 'not-a-repo')
        os.makedirs(non_git)
        result = b4.git_get_common_dir(non_git)
        assert result is None


class TestUpdateTrackingStatus:
    """Tests for update_tracking_status() helper."""

    def test_round_trip(self, gitdir: str) -> None:
        """Verify status survives a write-then-read round-trip."""
        branch = create_review_branch(
            gitdir,
            'roundtrip-test',
            identifier='test-proj',
            revision=2,
            subject='Roundtrip',
        )

        for new_status in ('replied', 'waiting', 'accepted', 'thanked'):
            assert b4.review.update_tracking_status(gitdir, branch, new_status) is True
            _cover, trk = b4.review.load_tracking(gitdir, branch)
            assert trk['series']['status'] == new_status

    def test_returns_false_for_missing_branch(self, gitdir: str) -> None:
        """Verify update_tracking_status returns False for non-existent branch."""
        result = b4.review.update_tracking_status(
            gitdir, 'b4/review/nonexistent', 'replied'
        )
        assert result is False


class TestGetReviewBranches:
    """Tests for get_review_branches()."""

    def test_lists_review_branches(self, gitdir: str) -> None:
        """Verify get_review_branches finds b4/review/* branches."""
        create_review_branch(gitdir, 'branch-list-1', identifier='test-proj')
        create_review_branch(gitdir, 'branch-list-2', identifier='test-proj')

        branches = review_tracking.get_review_branches(gitdir)
        names = set(branches)
        assert 'b4/review/branch-list-1' in names
        assert 'b4/review/branch-list-2' in names

    def test_returns_empty_when_none(self, gitdir: str) -> None:
        """Verify get_review_branches returns empty list with no review branches."""
        branches = review_tracking.get_review_branches(gitdir)
        assert branches == []


class TestRescanBranches:
    """Tests for rescan_branches()."""

    def _make_tracking_data(
        self,
        change_id: str,
        identifier: str = 'rescan-proj',
        status: str = 'reviewing',
        revision: int = 1,
        subject: str = 'Test series',
    ) -> Dict[str, Any]:
        return make_tracking_data(
            change_id,
            identifier=identifier,
            status=status,
            revision=revision,
            subject=subject,
            sender_email='author@example.com',
            expected=3,
            header_info={
                'msgid': f'{change_id}@example.com',
                'sentdate': 'Mon, 15 Jan 2024 10:00:00 +0000',
            },
            link=f'https://lore.kernel.org/r/{change_id}',
        )

    def test_rescan_single_branch(self, gitdir: str) -> None:
        """Verify rescan populates DB from a single branch."""
        identifier = 'rescan-single'
        review_tracking.init_db(identifier).close()

        tracking_data = self._make_tracking_data(
            'single-change', identifier=identifier, status='replied'
        )
        branch = create_review_branch(
            gitdir, 'single-change', tracking_data=tracking_data
        )

        review_tracking.rescan_branches(identifier, gitdir, branch=branch)

        conn = review_tracking.get_db(identifier)
        cursor = conn.execute(
            'SELECT change_id, status, revision FROM series WHERE change_id = ?',
            ('single-change',),
        )
        row = cursor.fetchone()
        assert row is not None
        assert row['change_id'] == 'single-change'
        assert row['status'] == 'replied'
        assert row['revision'] == 1
        conn.close()

    @pytest.mark.parametrize(
        ('status', 'branch_sha', 'prior_sha', 'expected'),
        [
            ('reviewing', None, None, 'gone'),
            ('waiting', 'deadbeef', None, 'gone'),
            # A new series can be marked waiting before it is imported, so
            # having no branch is its normal state, not a deleted branch.
            ('waiting', None, None, 'waiting'),
            # The branch of an older, archived revision says nothing about
            # the revision that is waiting now.
            ('waiting', None, 'deadbeef', 'waiting'),
        ],
    )
    def test_rescan_marks_gone(
        self,
        gitdir: str,
        status: str,
        branch_sha: Optional[str],
        prior_sha: Optional[str],
        expected: str,
    ) -> None:
        """Verify full rescan marks missing branches as 'gone'."""
        identifier = 'rescan-gone'
        conn = review_tracking.init_db(identifier)
        revision = 2 if prior_sha else 1
        # Add each revision to the DB without a corresponding branch
        for rev, rev_status, sha in (
            (1, 'archived', prior_sha),
            (revision, status, branch_sha),
        ):
            review_tracking.add_series_to_db(
                conn,
                'gone-change',
                rev,
                'Gone series',
                'Author',
                'a@example.com',
                '2024-01-15T10:00:00+00:00',
                f'msgid-v{rev}@example.com',
                3,
            )
            review_tracking.update_series_status(
                conn, 'gone-change', rev_status, revision=rev
            )
            conn.execute(
                'UPDATE series SET branch_sha = ? WHERE change_id = ? AND revision = ?',
                (sha, 'gone-change', rev),
            )
        conn.commit()
        conn.close()

        review_tracking.rescan_branches(identifier, gitdir)

        conn = review_tracking.get_db(identifier)
        cursor = conn.execute(
            'SELECT status FROM series WHERE change_id = ? AND revision = ?',
            ('gone-change', revision),
        )
        row = cursor.fetchone()
        assert row['status'] == expected
        conn.close()

    def test_rescan_skips_mismatched_identifier(self, gitdir: str) -> None:
        """Verify rescan skips branches with a different identifier."""
        identifier = 'rescan-mismatch'
        review_tracking.init_db(identifier).close()

        # Create branch with a different identifier
        tracking_data = self._make_tracking_data(
            'mismatch-change', identifier='other-project'
        )
        create_review_branch(gitdir, 'mismatch-change', tracking_data=tracking_data)

        review_tracking.rescan_branches(identifier, gitdir)

        conn = review_tracking.get_db(identifier)
        cursor = conn.execute(
            'SELECT * FROM series WHERE change_id = ?', ('mismatch-change',)
        )
        row = cursor.fetchone()
        assert row is None
        conn.close()

    def test_rescan_preserves_non_active_statuses(self, gitdir: str) -> None:
        """Verify full rescan does not mark accepted/thanked series as gone."""
        identifier = 'rescan-preserve'
        conn = review_tracking.init_db(identifier)
        # Add an 'accepted' series with no branch — should NOT become 'gone'
        review_tracking.add_series_to_db(
            conn,
            'accepted-change',
            1,
            'Accepted',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'msgid@example.com',
            3,
        )
        review_tracking.update_series_status(conn, 'accepted-change', 'accepted')
        conn.close()

        review_tracking.rescan_branches(identifier, gitdir)

        conn = review_tracking.get_db(identifier)
        cursor = conn.execute(
            'SELECT status FROM series WHERE change_id = ?', ('accepted-change',)
        )
        row = cursor.fetchone()
        assert row['status'] == 'accepted'
        conn.close()

    def test_rescan_all_branches(self, gitdir: str) -> None:
        """Verify full rescan processes all review branches."""
        identifier = 'rescan-all'
        review_tracking.init_db(identifier).close()

        for i in range(3):
            cid = f'all-change-{i}'
            tracking_data = self._make_tracking_data(cid, identifier=identifier)
            create_review_branch(gitdir, cid, tracking_data=tracking_data)

        review_tracking.rescan_branches(identifier, gitdir)

        conn = review_tracking.get_db(identifier)
        cursor = conn.execute('SELECT COUNT(*) FROM series')
        count = cursor.fetchone()[0]
        assert count == 3
        conn.close()

    def test_sha_skips_unchanged_branch(self, gitdir: str) -> None:
        """Verify that a second rescan with no branch changes reports changed=0."""
        identifier = 'rescan-sha-skip'
        review_tracking.init_db(identifier).close()

        tracking_data = self._make_tracking_data('sha-skip', identifier=identifier)
        create_review_branch(gitdir, 'sha-skip', tracking_data=tracking_data)

        # First rescan: new branch, should be processed.
        result = review_tracking.rescan_branches(identifier, gitdir)
        assert result['changed'] == 1

        # Second rescan: branch unchanged, should be skipped entirely.
        result = review_tracking.rescan_branches(identifier, gitdir)
        assert result['changed'] == 0
        assert result['gone'] == 0

    def test_sha_detects_changed_branch(self, gitdir: str) -> None:
        """Verify that updating a branch's tracking commit triggers a re-read."""
        identifier = 'rescan-sha-change'
        review_tracking.init_db(identifier).close()

        tracking_data = self._make_tracking_data(
            'sha-change', identifier=identifier, status='reviewing'
        )
        branch = create_review_branch(gitdir, 'sha-change', tracking_data=tracking_data)

        # First rescan: registers the branch with status 'reviewing'.
        result = review_tracking.rescan_branches(identifier, gitdir)
        assert result['changed'] == 1

        # Amend the tracking commit on the branch with a different status.
        tracking_data['series']['status'] = 'replied'
        new_msg = 'Cover\n\n' + b4.review.make_review_magic_json(tracking_data)
        _ecode, tree = b4.git_run_command(gitdir, ['rev-parse', f'{branch}^{{tree}}'])
        tree = tree.strip()
        _ecode, parent = b4.git_run_command(gitdir, ['rev-parse', branch])
        parent = parent.strip()
        _ecode, new_sha = b4.git_run_command(
            gitdir,
            ['commit-tree', tree, '-p', parent, '-F', '-'],
            stdin=new_msg.encode(),
        )
        b4.git_run_command(
            gitdir, ['update-ref', f'refs/heads/{branch}', new_sha.strip()]
        )

        # Second rescan: SHA changed, should re-read and update status.
        result = review_tracking.rescan_branches(identifier, gitdir)
        assert result['changed'] == 1

        conn = review_tracking.get_db(identifier)
        row = conn.execute(
            'SELECT status FROM series WHERE change_id = ?', ('sha-change',)
        ).fetchone()
        assert row['status'] == 'replied'
        conn.close()


class TestFollowupCounts:
    """Tests for message_count / seen_message_count tracking."""

    def test_schema_has_followup_columns(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify fresh DB has message_count, seen_message_count, last_update_check, last_activity_at."""
        conn = review_tracking.init_db('fc-schema-test')
        cursor = conn.execute('PRAGMA table_info(series)')
        col_names = {row[1] for row in cursor.fetchall()}
        assert 'message_count' in col_names
        assert 'seen_message_count' in col_names
        assert 'last_update_check' in col_names
        assert 'last_activity_at' in col_names
        conn.close()

    def test_migration_adds_followup_columns(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Verify v1 DB gets followup/update columns during migration."""
        db_path = review_tracking.get_db_path('fc-migration-test')
        # Manually build a schema-version 1 database (no branch_sha, no followup cols)
        raw = sqlite3.connect(db_path)
        raw.executescript("""
            CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
            CREATE TABLE series (
                track_id INTEGER PRIMARY KEY,
                change_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                status TEXT DEFAULT 'new',
                UNIQUE (change_id, revision)
            );
        """)
        raw.execute('INSERT INTO schema_version (version) VALUES (1)')
        raw.commit()
        raw.close()

        # open via get_db which triggers migration
        conn = review_tracking.get_db('fc-migration-test')
        cursor = conn.execute('PRAGMA table_info(series)')
        col_names = {row[1] for row in cursor.fetchall()}
        assert 'branch_sha' in col_names
        assert 'message_count' in col_names
        assert 'seen_message_count' in col_names
        assert 'last_update_check' in col_names
        assert 'last_activity_at' in col_names
        assert 'has_cover' not in col_names
        row = conn.execute('SELECT version FROM schema_version').fetchone()
        assert row[0] == review_tracking.SCHEMA_VERSION
        conn.close()

    def test_mark_all_messages_seen_clears_badge(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """mark_all_messages_seen sets seen_message_count = message_count."""
        conn = review_tracking.init_db('fc-seen-test')
        review_tracking.add_series_to_db(
            conn,
            'fc-seen',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'cover3@example.com',
            3,
        )
        # Manually set a delta
        conn.execute(
            'UPDATE series SET message_count = 10, seen_message_count = 6'
            ' WHERE change_id = ?',
            ('fc-seen',),
        )
        conn.commit()

        review_tracking.mark_all_messages_seen(conn, 'fc-seen', 1)
        conn.close()

        # Reopen with get_db to get row_factory for named column access
        conn = review_tracking.get_db('fc-seen-test')
        row = conn.execute(
            'SELECT message_count, seen_message_count FROM series WHERE change_id = ?',
            ('fc-seen',),
        ).fetchone()
        assert row['message_count'] == 10
        assert row['seen_message_count'] == 10
        conn.close()


def _make_test_msg(msgid: str = 'test@example.com') -> EmailMessage:
    """Return a minimal EmailMessage suitable for passing to _store_thread_blob."""
    msg = EmailMessage()
    msg['Message-ID'] = f'<{msgid}>'
    msg['From'] = 'Test Author <author@example.com>'
    msg['Date'] = 'Mon, 15 Jan 2024 10:00:00 +0000'
    msg['Subject'] = 'Test'
    msg.set_payload('Hello world\n')
    return msg


def _make_blob_tracking_data(
    change_id: str, identifier: str = 'blob-proj'
) -> Dict[str, Any]:
    """Return a minimal tracking dict for blob tests."""
    return make_tracking_data(
        change_id,
        identifier=identifier,
        sender_email='author@example.com',
        expected=3,
        header_info={
            'msgid': f'{change_id}@example.com',
            'sentdate': 'Mon, 15 Jan 2024 10:00:00 +0000',
        },
        link=f'https://lore.kernel.org/r/{change_id}',
    )


class TestFollowupBlob:
    """Tests for _store_thread_blob() and get_thread_mbox()."""

    def test_store_thread_blob_writes_blob_and_updates_tracking_json(
        self, gitdir: str
    ) -> None:
        """_store_thread_blob serializes msgs via save_mboxrd_mbox and records SHA."""
        change_id = 'blob-write-test'
        create_review_branch(
            gitdir, change_id, tracking_data=_make_blob_tracking_data(change_id)
        )

        msgs = [_make_test_msg('cover@example.com')]
        blob_sha = review_tracking._store_thread_blob(gitdir, change_id, msgs)
        assert blob_sha is not None

        # Blob content must equal what save_mboxrd_mbox produces for those messages
        expected_buf = io.BytesIO()
        b4.save_mboxrd_mbox(msgs, expected_buf)
        ecode, content = b4.git_run_command(
            gitdir, ['cat-file', 'blob', blob_sha], decode=False
        )
        assert ecode == 0
        assert content == expected_buf.getvalue()

        # Tracking commit JSON must carry the blob SHA
        _cover, loaded = b4.review.load_tracking(gitdir, f'b4/review/{change_id}')
        assert loaded['series']['thread-blob'] == blob_sha

    def test_store_thread_blob_skips_update_when_sha_unchanged(
        self, gitdir: str
    ) -> None:
        """_store_thread_blob avoids a new tracking commit when SHA is unchanged."""
        change_id = 'blob-nochurn-test'
        create_review_branch(
            gitdir, change_id, tracking_data=_make_blob_tracking_data(change_id)
        )

        msgs = [_make_test_msg('nochurn@example.com')]

        sha1 = review_tracking._store_thread_blob(gitdir, change_id, msgs)
        assert sha1 is not None

        ecode, tip1 = b4.git_run_command(
            gitdir, ['rev-parse', f'b4/review/{change_id}']
        )
        assert ecode == 0

        # Second call with identical messages — SHA and branch tip unchanged
        sha2 = review_tracking._store_thread_blob(gitdir, change_id, msgs)
        assert sha2 == sha1

        ecode, tip2 = b4.git_run_command(
            gitdir, ['rev-parse', f'b4/review/{change_id}']
        )
        assert ecode == 0
        assert tip2.strip() == tip1.strip()

    def test_store_thread_blob_keeps_inline_format_patch(self, gitdir: str) -> None:
        """A reply that pastes a git format-patch header reads back whole."""
        change_id = 'blob-inline-patch-test'
        create_review_branch(
            gitdir, change_id, tracking_data=_make_blob_tracking_data(change_id)
        )
        reply = _make_test_msg('reply@example.com')
        body = (
            'So I think we could go with something like\n'
            '\n'
            'From 008046b33ef4b476048e3ddb2c679a453254e535 Mon Sep 17 00:00:00 2001\n'
            'From: Test Author <author@example.com>\n'
            'Subject: [PATCH] kbuild: do the thing\n'
        )
        reply.set_payload(body)
        msgs = [_make_test_msg('cover@example.com'), reply]

        blob_sha = review_tracking._store_thread_blob(gitdir, change_id, msgs)
        assert blob_sha is not None
        mbox_bytes = review_tracking.get_thread_mbox(gitdir, blob_sha)
        assert mbox_bytes is not None

        back = b4.mailsplit_bytes(mbox_bytes)
        assert [b4.LoreMessage.get_clean_msgid(m) for m in back] == [
            'cover@example.com',
            'reply@example.com',
        ]
        payload = back[1].get_payload(decode=True)
        assert isinstance(payload, bytes)
        assert payload.decode().rstrip('\n') == body.rstrip('\n')

    def test_get_thread_mbox_returns_bytes(self, gitdir: str) -> None:
        """get_thread_mbox returns the exact bytes written to the blob."""
        sample = b'From mboxrd@z Thu Jan  1 00:00:00 1970\nSubject: hi\n\nbody\n'
        ecode, blob_sha = b4.git_run_command(
            gitdir, ['hash-object', '-w', '--stdin'], stdin=sample
        )
        assert ecode == 0

        result = review_tracking.get_thread_mbox(gitdir, blob_sha.strip())
        assert result == sample

    def test_get_thread_mbox_returns_none_for_missing_sha(self, gitdir: str) -> None:
        """get_thread_mbox returns None (not an exception) for a bogus SHA."""
        result = review_tracking.get_thread_mbox(gitdir, 'deadbeef' * 5)
        assert result is None


_PS_EMAIL = 'reviewer@example.com'


def _ps_target(review_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return a minimal target dict, optionally with review data."""
    if review_data is None:
        return {}
    return {'reviews': {_PS_EMAIL: {'name': 'Test Reviewer', **review_data}}}


class TestPatchState:
    """Tests for _get_patch_state() and _set_patch_state()."""

    _EMAIL = _PS_EMAIL
    _USERCFG: b4.ConfigDictT = {'email': _PS_EMAIL, 'name': 'Test Reviewer'}
    _make_target = staticmethod(_ps_target)

    @pytest.mark.parametrize(
        'target,expected',
        [
            pytest.param(_ps_target(), '', id='no_data'),
            pytest.param(
                _ps_target({'note': 'just a private note'}),
                '',
                id='note_only_never_draft',
            ),
            pytest.param(
                _ps_target({'comments': [{'path': 'a.c', 'line': 1, 'text': 'hi'}]}),
                'draft',
                id='comments',
            ),
            pytest.param(
                _ps_target({'reply': 'Looks good overall but...'}),
                'draft',
                id='reply',
            ),
            pytest.param(
                _ps_target(
                    {'trailers': ['Reviewed-by: Test Reviewer <reviewer@example.com>']}
                ),
                'done',
                id='reviewed_by',
            ),
            pytest.param(
                _ps_target(
                    {'trailers': ['Acked-by: Test Reviewer <reviewer@example.com>']}
                ),
                'done',
                id='acked_by',
            ),
            pytest.param(
                _ps_target(
                    {'trailers': ['NACKed-by: Test Reviewer <reviewer@example.com>']}
                ),
                'draft',
                id='nacked_by_alone_needs_explanation',
            ),
            pytest.param(
                _ps_target(
                    {
                        'trailers': [
                            'NACKed-by: Test Reviewer <reviewer@example.com>',
                            'Acked-by: Test Reviewer <reviewer@example.com>',
                        ]
                    }
                ),
                'draft',
                id='nack_wins_over_acked',
            ),
            pytest.param(
                _ps_target({'patch-state': 'done'}), 'done', id='explicit_done'
            ),
            pytest.param(
                _ps_target({'patch-state': 'skip'}), 'skip', id='explicit_skip'
            ),
            pytest.param(
                _ps_target(
                    {
                        'patch-state': 'done',
                        'trailers': ['NACKed-by: Test Reviewer <reviewer@example.com>'],
                    }
                ),
                'done',
                id='explicit_done_beats_nack',
            ),
            pytest.param(
                _ps_target(
                    {
                        'patch-state': 'draft',
                        'trailers': [
                            'Reviewed-by: Test Reviewer <reviewer@example.com>'
                        ],
                    }
                ),
                'draft',
                id='explicit_draft_beats_trailer',
            ),
            # Approval trailers I sent to the list before tracking.
            pytest.param(
                {
                    'followups': [
                        {
                            'fromemail': _PS_EMAIL,
                            'trailers': [
                                'Reviewed-by: Test Reviewer <reviewer@example.com>'
                            ],
                        }
                    ]
                },
                'done',
                id='thread_reviewed_by_from_me',
            ),
            pytest.param(
                {
                    'followups': [
                        {
                            'fromemail': 'Reviewer@Example.COM',  # case-insensitive
                            'trailers': [
                                'Acked-by: Test Reviewer <reviewer@example.com>'
                            ],
                        }
                    ]
                },
                'done',
                id='thread_acked_by_from_me',
            ),
            pytest.param(
                {
                    'followups': [
                        {
                            'fromemail': 'somebody@else.example.com',
                            'trailers': [
                                'Reviewed-by: Some Body <somebody@else.example.com>'
                            ],
                        }
                    ]
                },
                '',
                id='thread_approval_from_other_ignored',
            ),
            pytest.param(
                {
                    'followups': [
                        {
                            'fromemail': _PS_EMAIL,
                            'trailers': [
                                'Acked-by: Test Reviewer <reviewer@example.com>',
                                'NACKed-by: Test Reviewer <reviewer@example.com>',
                            ],
                        }
                    ]
                },
                '',
                id='thread_nack_from_me_vetoes',
            ),
            pytest.param(
                {
                    'reviews': {
                        _PS_EMAIL: {'name': 'Test Reviewer', 'patch-state': 'skip'}
                    },
                    'followups': [
                        {
                            'fromemail': _PS_EMAIL,
                            'trailers': [
                                'Reviewed-by: Test Reviewer <reviewer@example.com>'
                            ],
                        }
                    ],
                },
                'skip',
                id='manual_skip_beats_thread_approval',
            ),
            pytest.param(
                {
                    'reviews': {
                        _PS_EMAIL: {
                            'name': 'Test Reviewer',
                            'comments': [{'path': 'a.c', 'line': 1, 'text': 'wait'}],
                        }
                    },
                    'followups': [
                        {
                            'fromemail': _PS_EMAIL,
                            'trailers': [
                                'Reviewed-by: Test Reviewer <reviewer@example.com>'
                            ],
                        }
                    ],
                },
                'draft',
                id='draft_comment_beats_thread_approval',
            ),
            pytest.param(
                {
                    'reviews': {
                        'other@example.com': {
                            'name': 'Other',
                            'comments': [{'path': 'a.c', 'line': 1, 'text': 'nit'}],
                        }
                    },
                    'followups': [
                        {
                            'fromemail': _PS_EMAIL,
                            'trailers': [
                                'Reviewed-by: Test Reviewer <reviewer@example.com>'
                            ],
                        }
                    ],
                },
                'done',
                id='thread_approval_beats_external',
            ),
        ],
    )
    def test_get_patch_state(self, target: Dict[str, Any], expected: str) -> None:
        """_get_patch_state() derives the state from review data and followups.

        Stored human choices (explicit patch-state, in-progress comments)
        outrank auto-detected trailers; a NACK needs an explanation (draft)
        and my own thread NACK vetoes auto-done; approvals from others are
        ignored.
        """
        assert b4.review._get_patch_state(target, self._USERCFG) == expected

    def test_set_and_clear(self) -> None:
        """_set_patch_state done then clear → state '' and entry cleaned up."""
        target: dict[str, Any] = {}
        b4.review._set_patch_state(target, self._USERCFG, 'done')
        assert b4.review._get_patch_state(target, self._USERCFG) == 'done'
        b4.review._set_patch_state(target, self._USERCFG, '')
        assert b4.review._get_patch_state(target, self._USERCFG) == ''
        # The review entry should have been cleaned up entirely
        assert not target.get('reviews', {})

    def test_set_skip_preserves_entry(self) -> None:
        """_set_patch_state skip keeps the review entry (not GC'd)."""
        target: dict[str, Any] = {}
        b4.review._set_patch_state(target, self._USERCFG, 'skip')
        assert b4.review._get_patch_state(target, self._USERCFG) == 'skip'
        # Entry must still be present so the skip is persisted
        assert self._USERCFG['email'] in target.get('reviews', {})

    def test_toggle_plain_done_round_trip(self) -> None:
        """Toggle on a bare patch: '' → done → '' (no lingering state)."""
        target: dict[str, Any] = {}
        assert b4.review._toggle_patch_done(target, self._USERCFG) == 'done'
        assert b4.review._get_patch_state(target, self._USERCFG) == 'done'
        assert b4.review._toggle_patch_done(target, self._USERCFG) == ''
        assert b4.review._get_patch_state(target, self._USERCFG) == ''
        assert not target.get('reviews', {})

    def test_toggle_unmarks_trailer_backed_done(self) -> None:
        """Unmarking a Reviewed-by patch stores explicit 'draft', not '' (which
        would re-derive 'done' from the trailer)."""
        target = self._make_target(
            {'trailers': ['Reviewed-by: Test Reviewer <reviewer@example.com>']}
        )
        assert b4.review._get_patch_state(target, self._USERCFG) == 'done'
        # Pressing 'd' must actually take it out of the done state.
        assert b4.review._toggle_patch_done(target, self._USERCFG) == 'draft'
        assert b4.review._get_patch_state(target, self._USERCFG) == 'draft'
        # Toggling again returns it to done so it can be sent.
        assert b4.review._toggle_patch_done(target, self._USERCFG) == 'done'
        assert b4.review._get_patch_state(target, self._USERCFG) == 'done'

    def test_toggle_unmarks_thread_approval_done(self) -> None:
        """Unmarking a patch that derives 'done' from a prior list approval also
        falls back to explicit 'draft'."""
        target = {
            'followups': [
                {
                    'fromemail': self._EMAIL,
                    'trailers': ['Reviewed-by: Test Reviewer <reviewer@example.com>'],
                }
            ]
        }
        assert b4.review._get_patch_state(target, self._USERCFG) == 'done'
        assert b4.review._toggle_patch_done(target, self._USERCFG) == 'draft'
        assert b4.review._get_patch_state(target, self._USERCFG) == 'draft'


class TestDiscardReviewDraft:
    """Discarding drops the current maintainer's unsent draft and nothing else."""

    _EMAIL = 'reviewer@example.com'
    _USERCFG: b4.ConfigDictT = {'email': _EMAIL, 'name': 'Test Reviewer'}

    def _target(self, review: Dict[str, Any]) -> Dict[str, Any]:
        return {'reviews': {self._EMAIL: {'name': 'Test Reviewer', **review}}}

    @pytest.mark.parametrize(
        'review',
        [
            {
                'reply': 'Please fix this.',
                'comments': [{'path': 'a.c', 'line': 3, 'text': 'Why?'}],
                'trailers': ['Reviewed-by: Test Reviewer <reviewer@example.com>'],
                'patch-state': 'draft',
            },
            {'reply': 'Looks good.', 'patch-state': 'done'},
            {'patch-state': 'skip'},
        ],
    )
    def test_unsent_draft_is_removed_and_cleaned_up(
        self, review: Dict[str, Any]
    ) -> None:
        target = self._target(review)

        assert b4.review._discard_review_draft(target, self._USERCFG)
        assert 'reviews' not in target

    @pytest.mark.parametrize(
        'review',
        [
            {'note': 'Keep this', 'sent-revision': 2, 'patch-state': 'unchanged'},
            # A send with nothing added since leaves nothing to discard.
            {
                'sent-revision': 1,
                'sent': {'trailers': ['Acked-by: T <reviewer@example.com>']},
                'trailers': ['Acked-by: T <reviewer@example.com>'],
                'comments': [{'path': 'a.c', 'line': 1, 'text': 'x', 'sent': True}],
            },
        ],
    )
    def test_nothing_to_discard_is_a_strict_noop(self, review: Dict[str, Any]) -> None:
        target = self._target(review)
        before = copy.deepcopy(target)

        assert not b4.review._has_review_draft(target['reviews'][self._EMAIL])
        assert not b4.review._discard_review_draft(target, self._USERCFG)
        assert target == before

    def test_unchanged_state_becomes_visible_after_draft_removal(self) -> None:
        target = self._target(
            {
                'patch-state': 'unchanged',
                'reply': 'Carried-over draft text',
                'comments': [{'path': 'a.c', 'line': 2, 'text': 'old'}],
            }
        )
        assert b4.review._get_patch_state(target, self._USERCFG) == 'draft'

        assert b4.review._discard_review_draft(target, self._USERCFG)
        assert target['reviews'][self._EMAIL]['patch-state'] == 'unchanged'
        assert b4.review._get_patch_state(target, self._USERCFG) == 'unchanged'

    def test_sent_review_keeps_what_was_sent(self) -> None:
        # Follow-up sends and the prior-review summary build on the sent
        # parts, so only what was added since the send may go.
        nack = 'Nacked-by: Test Reviewer <reviewer@example.com>'
        ack = 'Acked-by: Test Reviewer <reviewer@example.com>'
        sent_comment = {'path': 'a.c', 'line': 1, 'text': 'sent', 'sent': True}
        sent = {'trailers': [nack], 'replies': ['First reply']}
        target = self._target(
            {
                'sent-revision': 1,
                'sent': copy.deepcopy(sent),
                'reply': 'Second thoughts',
                'comments': [sent_comment, {'path': 'a.c', 'line': 5, 'text': 'new'}],
                # Adding an approval after a send takes the sent NACK back.
                'trailers': [ack],
            }
        )

        assert b4.review._discard_review_draft(target, self._USERCFG)
        review = target['reviews'][self._EMAIL]
        assert review == {
            'name': 'Test Reviewer',
            'sent-revision': 1,
            'sent': sent,
            'comments': [sent_comment],
            'trailers': [nack],
        }
        assert not b4.review._has_unsent(review)

    def test_everything_outside_my_draft_survives(self) -> None:
        external = {
            'name': 'Other Reviewer',
            'comments': [{'path': 'a.c', 'line': 1, 'text': 'external'}],
            'provenance': 'https://example.com/review',
        }
        followups = [{'msgid': 'followup@example.com', 'body': b'raw bytes'}]
        header_info = {'msgid': 'patch@example.com', 'to': 'list@example.com'}
        target = self._target(
            {
                'reply': 'Discard me',
                'note': 'Private reminder',
                'future-field': {'opaque': True},
            }
        )
        target['reviews']['other@example.com'] = external
        target['followups'] = followups
        target['header-info'] = header_info

        assert b4.review._discard_review_draft(target, self._USERCFG)
        assert target == {
            'reviews': {
                self._EMAIL: {
                    'name': 'Test Reviewer',
                    'note': 'Private reminder',
                    'future-field': {'opaque': True},
                },
                'other@example.com': external,
            },
            'followups': followups,
            'header-info': header_info,
        }


class TestBuildReplyFromComments:
    """Tests for _build_reply_from_comments() context-limiting logic."""

    # Minimal diff with a 40-line added hunk so we can test truncation.
    # Lines are numbered from 1 in the diff (b_line), matching comment['line'].
    _DIFF = (
        'diff --git a/foo.py b/foo.py\n'
        '--- a/foo.py\n'
        '+++ b/foo.py\n'
        '@@ -0,0 +1,40 @@\n' + ''.join(f'+line{i}\n' for i in range(1, 41))
    )

    def _make_comment(self, line: int, text: str) -> dict[str, Any]:
        return {'path': 'b/foo.py', 'line': line, 'text': text}

    def _call(self, comments: list[dict[str, Any]]) -> list[str]:
        result = b4.review._build_reply_from_comments(self._DIFF, comments, [])
        return result.splitlines()

    def _skip_markers(self, lines: list[str]) -> list[str]:
        """Return all skip-marker lines from the output."""
        return [line for line in lines if line.startswith('> [ ... skip')]

    def test_short_hunk_no_skip_marker(self) -> None:
        """Comment within 5 lines of hunk start → no skip marker of any kind."""
        lines = self._call([self._make_comment(3, 'nice')])
        assert not self._skip_markers(lines)
        # @@ header always present
        assert any('@@ -0,0 +1,40 @@' in line for line in lines)
        # All 3 added lines quoted
        assert '> +line1' in lines
        assert '> +line2' in lines
        assert '> +line3' in lines
        # Line 4 not quoted
        assert '> +line4' not in lines

    def test_few_skipped_lines_included_directly(self) -> None:
        """Gap of fewer than 3 lines → lines included, no skip marker."""
        # Comment on line 8: window_start=3, skipped=2 (lines 1-2 before window)
        lines = self._call([self._make_comment(8, 'here')])
        assert not self._skip_markers(lines)
        # Lines 1 and 2 should be included directly (gap < 3)
        assert '> +line1' in lines
        assert '> +line2' in lines
        assert '> +line8' in lines

    def test_distant_comment_gets_skip_marker(self) -> None:
        """Comment far from hunk start → skip marker with line count inserted."""
        lines = self._call([self._make_comment(20, 'issue here')])
        markers = self._skip_markers(lines)
        assert len(markers) == 1
        assert 'skip 14 lines' in markers[0]
        # @@ header present
        assert any('@@ -0,0 +1,40 @@' in line for line in lines)
        # Only lines 15-20 quoted (5 context + the commented line)
        assert '> +line15' in lines
        assert '> +line20' in lines
        # Line 14 not quoted
        assert '> +line14' not in lines
        # Comment text present
        assert 'issue here' in lines

    def test_two_distant_comments_skip_marker_between(self) -> None:
        """Two comments far apart produce exactly one skip marker between them.

        Comment at line 2 is close to the @@ header (no leading marker);
        comment at line 30 is far enough from line 2 to need a gap marker.
        """
        comments = [
            self._make_comment(2, 'first comment'),
            self._make_comment(30, 'second comment'),
        ]
        lines = self._call(comments)
        assert len(self._skip_markers(lines)) == 1
        assert 'first comment' in lines
        assert 'second comment' in lines

    def test_two_comments_both_distant_two_skip_markers(self) -> None:
        """Two comments both far from hunk start and each other → two skip markers."""
        comments = [
            self._make_comment(20, 'first comment'),
            self._make_comment(40, 'second comment'),
        ]
        lines = self._call(comments)
        assert len(self._skip_markers(lines)) == 2
        assert 'first comment' in lines
        assert 'second comment' in lines

    def test_two_adjacent_comments_no_extra_skip_marker(self) -> None:
        """Two comments close together → only one skip marker (before first window)."""
        comments = [
            self._make_comment(20, 'a'),
            self._make_comment(22, 'b'),
        ]
        lines = self._call(comments)
        assert len(self._skip_markers(lines)) == 1
        # Context window for comment at 20: lines 15-20
        # Comment at 22: lines 21-22 (adjacent, no second skip)
        assert '> +line15' in lines
        assert '> +line22' in lines

    def test_no_duplicate_lines_between_comments(self) -> None:
        """Lines are never quoted twice when two comments share context."""
        comments = [
            self._make_comment(8, 'x'),
            self._make_comment(10, 'y'),
        ]
        lines = self._call(comments)
        quoted = [line for line in lines if line.startswith('> +')]
        # Each quoted diff line should appear exactly once
        assert len(quoted) == len(set(quoted))


class TestFormatSnoozeUntil:
    """Tests for the _format_snooze_until() display helper."""

    @pytest.mark.parametrize(
        'value,expected',
        [
            pytest.param('2026-04-01', 'until 2026-04-01', id='date-only'),
            pytest.param('tag:v6.15-rc3', 'until tag v6.15-rc3', id='tag'),
            pytest.param('NOT_A_DATE', 'NOT_A_DATE', id='invalid-datetime'),
        ],
    )
    def test_literal_values(self, value: str, expected: str) -> None:
        """Non-datetime values are formatted without computing a countdown."""
        assert _format_snooze_until(value) == expected

    def test_expired_datetime(self) -> None:
        """A datetime in the past returns 'expired'."""
        past = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        ).isoformat()
        assert _format_snooze_until(past) == 'expired'

    @pytest.mark.parametrize(
        'delta,expected_prefix',
        [
            pytest.param(
                datetime.timedelta(days=1, hours=2, minutes=30, seconds=30),
                'wakes in 1d 2h 30m',
                id='days-hours-minutes',
            ),
            pytest.param(
                datetime.timedelta(hours=3, seconds=30),
                'wakes in 3h',
                id='hours-only',
            ),
            pytest.param(
                datetime.timedelta(minutes=45, seconds=30),
                'wakes in 45m',
                id='minutes-only',
            ),
            pytest.param(
                datetime.timedelta(seconds=20),
                'wakes in <1m',
                id='under-a-minute',
            ),
        ],
    )
    def test_future_countdown(
        self, delta: datetime.timedelta, expected_prefix: str
    ) -> None:
        """Future datetimes show only the leading nonzero countdown components."""
        target = datetime.datetime.now(datetime.timezone.utc) + delta
        result = _format_snooze_until(target.isoformat())
        assert result.startswith(expected_prefix)

    def test_local_time_shown(self) -> None:
        """The parenthesised local time uses YYYY-MM-DD HH:MM format."""
        target = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            hours=6
        )
        result = _format_snooze_until(target.isoformat())
        local_dt = target.astimezone()
        expected_str = local_dt.strftime('%Y-%m-%d %H:%M')
        assert expected_str in result
        assert re.search(r'\(\d{4}-\d{2}-\d{2} \d{2}:\d{2}\)', result)


class TestFormatSnoozeShort:
    """Tests for _format_snooze_short(), the compact form used in list rows.

    List rows are rebuilt only when the database changes, so the row form
    must not contain anything relative to "now" that would go stale.
    """

    @pytest.mark.parametrize(
        'value,expected',
        [
            pytest.param('2026-04-01', 'until 2026-04-01', id='date-only'),
            pytest.param('tag:v6.15-rc3', 'until tag v6.15-rc3', id='tag'),
            pytest.param('NOT_A_DATE', 'NOT_A_DATE', id='invalid-datetime'),
        ],
    )
    def test_literal_values(self, value: str, expected: str) -> None:
        """Non-datetime values match the details-pane wording."""
        assert _format_snooze_short(value) == expected

    @pytest.mark.parametrize(
        'value,year',
        [
            pytest.param('2099-11-19T10:00:00+00:00', 2099, id='future'),
            pytest.param('2020-11-19T10:00:00+00:00', 2020, id='past'),
            pytest.param('2099-11-19T10:00:00', 2099, id='naive-is-utc'),
        ],
    )
    def test_datetime_is_absolute_local_time(self, value: str, year: int) -> None:
        """Datetimes render as a plain local time, never a countdown or
        'expired', so the row stays correct however long it is on screen."""
        target = datetime.datetime(year, 11, 19, 10, 0, tzinfo=datetime.timezone.utc)
        expected = f'until {target.astimezone():%Y-%m-%d %H:%M}'
        assert _format_snooze_short(value) == expected


class TestSnoozeDurationRegex:
    """Tests for SnoozeScreen._DURATION_RE pattern matching."""

    @pytest.mark.parametrize(
        'input_str,expected_value,expected_unit',
        [
            ('30m', 30, 'm'),
            ('3h', 3, 'h'),
            ('1d', 1, 'd'),
            ('2w', 2, 'w'),
            ('7', 7, ''),
            ('30 m', 30, 'm'),
            ('3H', 3, 'H'),
            ('1D', 1, 'D'),
            ('2W', 2, 'W'),
            ('45M', 45, 'M'),
        ],
    )
    def test_valid_durations(
        self, input_str: str, expected_value: int, expected_unit: str
    ) -> None:
        """Valid duration strings are parsed correctly."""
        m = SnoozeScreen._DURATION_RE.match(input_str)
        assert m is not None
        assert int(m.group(1)) == expected_value
        assert m.group(2) == expected_unit

    @pytest.mark.parametrize(
        'input_str',
        [
            'abc',
            '3x',
            'h3',
            'm',
            '',
            '3.5h',
            '-1d',
            '3hh',
        ],
    )
    def test_invalid_durations(self, input_str: str) -> None:
        """Invalid duration strings are rejected."""
        assert SnoozeScreen._DURATION_RE.match(input_str) is None


class TestGetExpiredSnoozedDatetime:
    """Verify get_expired_snoozed() works with full ISO datetimes."""

    def _make_snoozed_series(
        self, conn: Any, change_id: str, snoozed_until: str
    ) -> None:
        """Insert a snoozed series with a given wake-up time."""
        review_tracking.add_series_to_db(
            conn,
            change_id=change_id,
            revision=1,
            subject='Test subject',
            sender_name='Test Author',
            sender_email='test@example.com',
            sent_at='2026-01-01T10:00:00+00:00',
            message_id=f'{change_id}@example.com',
            num_patches=1,
        )
        review_tracking.snooze_series(conn, change_id, snoozed_until)

    @pytest.mark.parametrize(
        'until_fn,expired',
        [
            pytest.param(
                lambda: (
                    datetime.datetime.now(datetime.timezone.utc)
                    - datetime.timedelta(minutes=5)
                ).isoformat(),
                1,
                id='past_datetime_is_expired',
            ),
            pytest.param(
                lambda: (
                    datetime.datetime.now(datetime.timezone.utc)
                    + datetime.timedelta(hours=2)
                ).isoformat(),
                0,
                id='future_datetime_not_expired',
            ),
            # Legacy date-only values still work.
            pytest.param(
                lambda: (
                    datetime.datetime.now(datetime.timezone.utc).date()
                    - datetime.timedelta(days=1)
                ).isoformat(),
                1,
                id='past_date_only_is_expired',
            ),
            pytest.param(
                lambda: (
                    datetime.datetime.now(datetime.timezone.utc).date()
                    + datetime.timedelta(days=2)
                ).isoformat(),
                0,
                id='future_date_only_not_expired',
            ),
            pytest.param(lambda: 'tag:v6.15-rc3', 0, id='tag_snoozed_not_in_expired'),
        ],
    )
    def test_expiry(self, until_fn: Callable[[], str], expired: int) -> None:
        """Only past time-based snoozes expire; tag-based ones never do."""
        conn = review_tracking.init_db('snooze-expiry')
        self._make_snoozed_series(conn, 'snooze-id', until_fn())
        result = review_tracking.get_expired_snoozed(conn)
        assert len(result) == expired
        if expired:
            assert result[0]['change_id'] == 'snooze-id'
        conn.close()

    def test_mixed_date_and_datetime(self) -> None:
        """Both legacy date-only and new datetime values handled together."""
        conn = review_tracking.init_db('snooze-mixed')
        past_dt = (
            datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(minutes=30)
        ).isoformat()
        yesterday = (
            datetime.datetime.now(datetime.timezone.utc).date()
            - datetime.timedelta(days=1)
        ).isoformat()
        future_dt = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=5)
        ).isoformat()
        self._make_snoozed_series(conn, 'expired-dt', past_dt)
        self._make_snoozed_series(conn, 'expired-date', yesterday)
        self._make_snoozed_series(conn, 'still-sleeping', future_dt)
        expired = review_tracking.get_expired_snoozed(conn)
        expired_ids = {e['change_id'] for e in expired}
        assert expired_ids == {'expired-dt', 'expired-date'}
        conn.close()

    def test_get_tag_snoozed(self) -> None:
        """get_tag_snoozed returns only tag: prefixed entries."""
        conn = review_tracking.init_db('snooze-tag-query')
        # Add a tag-based snooze
        self._make_snoozed_series(conn, 'tag-id', 'tag:v6.15-rc3')
        # Add a time-based snooze
        future = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)
        ).isoformat()
        self._make_snoozed_series(conn, 'time-id', future)
        tag_results = review_tracking.get_tag_snoozed(conn)
        assert len(tag_results) == 1
        assert tag_results[0]['change_id'] == 'tag-id'
        assert tag_results[0]['snoozed_until'] == 'tag:v6.15-rc3'
        conn.close()


# -- Tests for attestation DB operations -------------------------------------


class TestAttestationDb:
    """Tests for attestation storage and schema migration."""

    def _add_test_series(
        self, conn: Any, change_id: str = 'att-test-id', revision: int = 1
    ) -> int:
        """Insert a minimal series row and return its track_id."""
        return review_tracking.add_series_to_db(
            conn,
            change_id=change_id,
            revision=revision,
            subject='Test attestation series',
            sender_name='Test Author',
            sender_email='author@example.com',
            sent_at='2024-06-01T10:00:00+00:00',
            message_id='att-test@example.com',
            num_patches=2,
        )

    def test_new_series_has_pending_attestation(self) -> None:
        """Newly added series default to 'pending' attestation."""
        conn = review_tracking.init_db('att-default')
        self._add_test_series(conn)
        row = conn.execute(
            "SELECT attestation FROM series WHERE change_id = 'att-test-id'"
        ).fetchone()
        assert row[0] == 'pending'
        conn.close()

    @pytest.mark.parametrize(
        'value',
        [
            pytest.param('signed:DKIM/kernel.org', id='stores_value'),
            pytest.param(None, id='none_value_policy_off'),
        ],
    )
    def test_update_attestation_stores(self, value: Optional[str]) -> None:
        """update_attestation() writes a value, or None when policy is off."""
        ident = 'att-update'
        conn = review_tracking.init_db(ident)
        self._add_test_series(conn)
        conn.close()
        review_tracking.update_attestation(ident, 'att-test-id', 1, value)
        conn = review_tracking.get_db(ident)
        row = conn.execute(
            "SELECT attestation FROM series WHERE change_id = 'att-test-id'"
        ).fetchone()
        assert row[0] == value
        conn.close()

    def test_update_attestation_overwrite(self) -> None:
        """update_attestation() overwrites a previous value."""
        ident = 'att-overwrite'
        conn = review_tracking.init_db(ident)
        self._add_test_series(conn)
        conn.close()
        review_tracking.update_attestation(ident, 'att-test-id', 1, 'none')
        review_tracking.update_attestation(
            ident, 'att-test-id', 1, 'signed:DKIM/kernel.org'
        )
        conn = review_tracking.get_db(ident)
        row = conn.execute(
            "SELECT attestation FROM series WHERE change_id = 'att-test-id'"
        ).fetchone()
        assert row[0] == 'signed:DKIM/kernel.org'
        conn.close()

    def test_update_attestation_wrong_revision_no_crash(self) -> None:
        """update_attestation() for a non-existent revision silently does nothing."""
        ident = 'att-wrong-rev'
        conn = review_tracking.init_db(ident)
        self._add_test_series(conn)
        conn.close()
        # revision 99 doesn't exist — should not raise
        review_tracking.update_attestation(
            ident, 'att-test-id', 99, 'signed:DKIM/kernel.org'
        )
        conn = review_tracking.get_db(ident)
        row = conn.execute(
            "SELECT attestation FROM series WHERE change_id = 'att-test-id'"
        ).fetchone()
        assert row[0] == 'pending'  # unchanged
        conn.close()

    def test_get_all_tracked_series_includes_attestation(self) -> None:
        """get_all_tracked_series() includes the attestation field."""
        ident = 'att-listing'
        conn = review_tracking.init_db(ident)
        self._add_test_series(conn)
        conn.close()
        review_tracking.update_attestation(
            ident, 'att-test-id', 1, 'nokey:ed25519/dev@example.com'
        )
        series_list = review_tracking.get_all_tracked_series(ident)
        assert len(series_list) == 1
        assert series_list[0]['attestation'] == 'nokey:ed25519/dev@example.com'

    def test_get_all_tracked_series_includes_snoozed_until(self) -> None:
        """get_all_tracked_series() includes snoozed_until for snoozed series."""
        ident = 'snoozed-listing'
        conn = review_tracking.init_db(ident)
        self._add_test_series(conn)
        review_tracking.snooze_series(
            conn, 'att-test-id', '2026-06-01T00:00:00', revision=1
        )
        conn.close()
        series_list = review_tracking.get_all_tracked_series(ident)
        assert len(series_list) == 1
        assert series_list[0]['snoozed_until'] == '2026-06-01T00:00:00'

    def test_schema_v4_migration_adds_attestation(self) -> None:
        """Migrating from schema v4 adds the attestation column."""
        ident = 'att-migrate-v4'
        # Create a v4-style database manually
        db_path = review_tracking.get_db_path(ident)
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path)
        # Create the tables without the attestation column
        conn.executescript("""
            CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
            INSERT INTO schema_version VALUES (4);
            CREATE TABLE series (
                track_id INTEGER PRIMARY KEY,
                change_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                subject TEXT,
                sender_name TEXT,
                sender_email TEXT,
                sent_at TEXT,
                added_at TEXT,
                message_id TEXT,
                num_patches INTEGER,
                pw_series_id INTEGER,
                status TEXT DEFAULT 'new',
                fingerprint TEXT,
                branch_sha TEXT,
                message_count INT,
                seen_message_count INT,
                last_update_check TEXT,
                last_activity_at TEXT,
                snoozed_until TEXT,
                UNIQUE (change_id, revision)
            );
            INSERT INTO series (change_id, revision, subject) VALUES ('migrate-id', 1, 'Test');
        """)
        conn.close()
        # Opening via get_db triggers migration
        conn = review_tracking.get_db(ident)
        row = conn.execute(
            "SELECT attestation FROM series WHERE change_id = 'migrate-id'"
        ).fetchone()
        assert row[0] == 'pending'
        version = conn.execute('SELECT version FROM schema_version').fetchone()[0]
        assert version == review_tracking.SCHEMA_VERSION
        conn.close()


# -- Tests for _format_attestation() display helper --------------------------


class TestFormatAttestation:
    """Tests for the _format_attestation() display helper."""

    @pytest.mark.parametrize('status', ['pending', 'none', ''])
    def test_no_display_text(self, status: str) -> None:
        """Pending, no-signature and empty statuses produce no display text."""
        assert _format_attestation(status) is None

    @pytest.mark.parametrize(
        'value,fragments',
        [
            pytest.param(
                'signed:DKIM/kernel.org',
                ['\u2714', 'DKIM/kernel.org'],  # ✔
                id='signed',
            ),
            pytest.param(
                'nokey:ed25519/user@example.com',
                ['?', 'ed25519/user@example.com', '(no key)'],
                id='nokey',
            ),
            pytest.param(
                'badsig:ed25519/user@example.com',
                ['\u2718', 'ed25519/user@example.com', '(signature failed)'],  # ✘
                id='badsig',
            ),
        ],
    )
    def test_entry_shows_mark_identity_and_hint(
        self, value: str, fragments: List[str]
    ) -> None:
        """Each attestation status renders its mark, identity and hint."""
        text = _format_attestation(value)
        assert text is not None
        for fragment in fragments:
            assert fragment in text.plain

    @pytest.mark.parametrize(
        'value',
        [
            pytest.param('mystery:foo/bar', id='unknown-status'),
            pytest.param('weirdvalue', id='no-colon'),
        ],
    )
    def test_unrecognised_entry_shown_verbatim(self, value: str) -> None:
        """Unknown statuses and colon-less entries are shown verbatim."""
        text = _format_attestation(value)
        assert text is not None
        assert value in text.plain

    def test_multiple_attestors_comma_separated(self) -> None:
        """Multiple attestors are comma-separated in the output."""
        text = _format_attestation(
            'signed:DKIM/kernel.org;nokey:ed25519/dev@example.com'
        )
        assert text is not None
        plain = text.plain
        assert ', ' in plain
        assert 'DKIM/kernel.org' in plain
        assert 'ed25519/dev@example.com' in plain


# ---------------------------------------------------------------------------
# Cancellation: update_series_tracking
# ---------------------------------------------------------------------------


class TestUpdateSeriesTrackingCancellation:
    """OperationCancelledError propagates rather than being swallowed."""

    def test_propagates_when_retrieve_raises(self) -> None:
        """OperationCancelledError from retrieve_series_messages is re-raised.

        The broad ``except (LookupError, Exception)`` guard in
        update_series_tracking must not swallow a cancellation — it must
        bubble up so the TUI worker loop and CLI signal handler can act on it.
        """
        series: Dict[str, Any] = {
            'change_id': 'cancel-test',
            'revision': 1,
            'status': 'new',
            'message_id': 'test@example.com',
        }
        with mock.patch(
            'b4.review._review.retrieve_series_messages',
            side_effect=liblore.OperationCancelledError('network stalled'),
        ):
            with pytest.raises(liblore.OperationCancelledError):
                b4.review.update_series_tracking(
                    series, 'test-id', 'https://example.com/%s'
                )


# ---------------------------------------------------------------------------
# local_sufficient: update_series_tracking
# ---------------------------------------------------------------------------


class TestUpdateSeriesTrackingLocalSufficient:
    """A series the mirror already answered for stops follow-up searches
    from asking upstream just because they come up empty.

    retrieve_series_messages is mocked to not touch the network at all, so
    it reports its own Source by calling _log_lore_source directly, the
    same way get_pi_thread_by_msgid does after a real fetch.
    """

    @staticmethod
    def _retrieve_with_source(source: liblore.Source) -> Any:
        def _fn(
            series: Dict[str, Any], identifier: str, progress_cb: Any = None
        ) -> List[EmailMessage]:
            node = mock.Mock(
                last_source=source,
                hostname='localhost',
                upstream_url='https://lore.kernel.org/all/',
            )
            b4._log_lore_source(node, logging.DEBUG)
            return [_make_test_msg('cover@example.com')]

        return _fn

    def _run(self, source: liblore.Source) -> mock.Mock:
        series: Dict[str, Any] = {
            'change_id': 'local-sufficient-test',
            'revision': 1,
            'status': 'new',
            'message_id': 'cover@example.com',
        }
        mock_lmbx = mock.Mock()
        mock_lmbx.series = {}
        mock_lmbx.covers = {}
        mock_lmbx.get_series.return_value = None
        get_extra_series = mock.Mock(side_effect=lambda msgs, **_kw: msgs)
        with (
            mock.patch('b4.can_network', True),
            mock.patch(
                'b4.review._review.retrieve_series_messages',
                side_effect=self._retrieve_with_source(source),
            ),
            mock.patch('b4.mbox.get_extra_series', get_extra_series),
            mock.patch('b4.LoreMailbox', return_value=mock_lmbx),
        ):
            b4.review.update_series_tracking(
                series, 'local-sufficient-id', 'https://example.com/%s'
            )
        return get_extra_series

    @pytest.mark.parametrize(
        'source,expected',
        [
            pytest.param(
                liblore.Source.LOCAL, True, id='series_on_the_mirror_stays_local'
            ),
            pytest.param(
                liblore.Source.UPSTREAM,
                False,
                id='series_fetched_from_upstream_may_ask_upstream_again',
            ),
        ],
    )
    def test_local_sufficient(self, source: liblore.Source, expected: bool) -> None:
        """Only a mirror-sourced series is flagged local_sufficient."""
        get_extra_series = self._run(source)

        assert get_extra_series.call_args.kwargs['local_sufficient'] is expected


# ---------------------------------------------------------------------------
# Message counts: update_series_tracking
# ---------------------------------------------------------------------------


class TestUpdateSeriesTrackingCounts:
    """The message count is refreshed regardless of series status."""

    def test_accepted_series_still_updates_counts(self) -> None:
        """An accepted (applied) series still gets its message count refreshed.

        Regression: the count update used to be skipped for
        accepted/thanked/snoozed series, so once a series was applied the
        unread badge never appeared again — new follow-up mail was fetched
        on update but message_count stayed frozen.
        """
        identifier = 'count-accepted-test'
        change_id = 'count-accepted-1'
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'cover@example.com',
            3,
        )
        review_tracking.update_series_status(conn, change_id, 'accepted')
        # Baseline from the reviewing days: 5 messages, all seen
        conn.execute(
            'UPDATE series SET message_count = 5, seen_message_count = 5'
            ' WHERE change_id = ?',
            (change_id,),
        )
        conn.commit()
        conn.close()

        # The refetched thread has grown to 7 messages
        msgs = [_make_test_msg(f'reply-{i}@example.com') for i in range(7)]

        v1_patch = mock.Mock()
        v1_patch.msgid = 'cover@example.com'
        v1_patch.full_subject = '[PATCH 0/3] test'
        v1_mock = mock.Mock()
        v1_mock.revision = 1
        v1_mock.patches = [v1_patch, None, None, None]
        v1_mock.fingerprint = None
        mock_lmbx = mock.Mock()
        mock_lmbx.series = {1: v1_mock}
        mock_lmbx.covers = {}
        mock_lmbx.get_series.return_value = None

        series_dict: Dict[str, Any] = {
            'change_id': change_id,
            'revision': 1,
            'status': 'accepted',
            'message_id': 'cover@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=msgs),
            mock.patch('b4.LoreMailbox', return_value=mock_lmbx),
        ):
            result = b4.review.update_series_tracking(
                series_dict, identifier, 'https://example.com/%s'
            )

        assert result.get('error') is None
        assert result.get('counts_updated') is True

        conn = review_tracking.get_db(identifier)
        row = conn.execute(
            'SELECT message_count, seen_message_count FROM series WHERE change_id = ?',
            (change_id,),
        ).fetchone()
        conn.close()
        # Count refreshed, seen untouched — the badge shows (2)
        assert row['message_count'] == 7
        assert row['seen_message_count'] == 5


# ---------------------------------------------------------------------------
# Cancellation: cmd_track
# ---------------------------------------------------------------------------


def _track_cmdargs(identifier: str, **kwargs: Any) -> argparse.Namespace:
    """Build the namespace "b4 review track" hands to cmd_track.

    Mirrors what sp_rev_track defines, so the tests drive the same code path
    the CLI does, with --no-stdin set so no test reads the real stdin.
    """
    defaults: Dict[str, Any] = {
        'series_id': None,
        'identifier': identifier,
        'rethread': None,
        'no_stdin': True,
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


class TestCmdTrackCancellation:
    """cmd_track exits with code 130 when the network operation is interrupted."""

    def _make_cmdargs(self) -> argparse.Namespace:
        return argparse.Namespace(
            series_id='test@example.com',
            rethread=None,
            wantver=None,
            identifier='test-id',
        )

    @pytest.mark.parametrize(
        'exc',
        [
            pytest.param(
                liblore.OperationCancelledError('cancelled'),
                id='operation_cancelled',
            ),
            pytest.param(KeyboardInterrupt(), id='keyboard_interrupt'),
        ],
    )
    def test_interrupt_exits_130(
        self, tmp_path: pathlib.Path, exc: BaseException
    ) -> None:
        """OperationCancelledError or KeyboardInterrupt from retrieve_messages
        causes sys.exit(130)."""
        cmdargs = self._make_cmdargs()
        with (
            mock.patch('b4.review.tracking.resolve_identifier', return_value='test-id'),
            mock.patch('b4.review.tracking.db_exists', return_value=True),
            mock.patch('b4.retrieve_messages', side_effect=exc),
            mock.patch('b4.git_get_toplevel', return_value=str(tmp_path)),
        ):
            with pytest.raises(SystemExit) as exc_info:
                review_tracking.cmd_track(cmdargs)

        assert exc_info.value.code == 130


# ---------------------------------------------------------------------------
# Manual revision linking (feature/review-manual-revision-link)
#
# These pin down the schema-v9 groundwork (per-revision fingerprint + source
# provenance) and the precedence rule that a manual link must win over, and
# never be downgraded by, heuristic auto-discovery.  See plan.otl v0.16
# "Manual revision linking", git-bug 47d5a4c.
# ---------------------------------------------------------------------------


def _make_legacy_v8_db(identifier: str) -> str:
    """Create a schema-v8 database on disk (revisions without fingerprint/source).

    Returns the database path.  Used to exercise the v8 -> v9 migration.
    """
    path = review_tracking.get_db_path(identifier)
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
        CREATE TABLE series (
            track_id  INTEGER PRIMARY KEY,
            change_id TEXT NOT NULL,
            revision  INTEGER NOT NULL
        );
        CREATE TABLE revisions (
            change_id   TEXT NOT NULL,
            revision    INTEGER NOT NULL,
            message_id  TEXT NOT NULL,
            subject     TEXT,
            link        TEXT,
            found_at    TEXT,
            thread_blob TEXT,
            PRIMARY KEY (change_id, revision)
        );
        """
    )
    conn.execute('INSERT INTO schema_version (version) VALUES (8)')
    conn.execute(
        'INSERT INTO revisions (change_id, revision, message_id, subject, link, found_at)'
        ' VALUES (?, ?, ?, ?, ?, ?)',
        (
            'legacy-change',
            2,
            'legacy-v2@example.com',
            'Legacy v2',
            '',
            '2026-01-01T00:00:00+00:00',
        ),
    )
    conn.commit()
    conn.close()
    return path


class TestRevisionFingerprintSchema:
    """Tier 1: schema-v9 groundwork for manual revision linking."""

    def test_revisions_has_fingerprint_and_source_columns(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Fresh databases carry fingerprint + source on the revisions table."""
        conn = review_tracking.init_db('mrl-cols-test')
        cols = {row[1] for row in conn.execute('PRAGMA table_info(revisions)')}
        conn.close()
        assert 'fingerprint' in cols
        assert 'source' in cols

    def test_revisions_fingerprint_is_indexed(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A fingerprint lookup index exists so absorption stays cheap at scale."""
        conn = review_tracking.init_db('mrl-index-test')
        indexed_cols = set()
        for idx in conn.execute('PRAGMA index_list(revisions)'):
            idx_name = idx[1]
            for col in conn.execute(f'PRAGMA index_info({idx_name})'):
                indexed_cols.add(col[2])
        conn.close()
        assert 'fingerprint' in indexed_cols

    def test_migration_v8_to_v9_preserves_rows(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Migrating a populated v8 DB adds the columns without losing data."""
        _make_legacy_v8_db('mrl-migrate-test')
        # get_db() runs _migrate_db_if_needed() on open.
        conn = review_tracking.get_db('mrl-migrate-test')

        cols = {row[1] for row in conn.execute('PRAGMA table_info(revisions)')}
        assert 'fingerprint' in cols
        assert 'source' in cols

        version = conn.execute('SELECT version FROM schema_version').fetchone()[0]
        assert version == review_tracking.SCHEMA_VERSION

        revs = review_tracking.get_revisions(conn, 'legacy-change')
        conn.close()
        assert len(revs) == 1
        assert revs[0]['message_id'] == 'legacy-v2@example.com'
        # Pre-existing rows are auto-discovered, so they default to 'heuristic'.
        assert revs[0]['source'] == 'heuristic'
        assert revs[0]['fingerprint'] is None


class TestRevisionSourceProvenance:
    """Tier 2: add_revision fingerprint/source contract and precedence."""

    def test_add_revision_stores_fingerprint_and_source(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-store-test')
        review_tracking.add_revision(
            conn,
            'change-abc',
            4,
            'v4@example.com',
            fingerprint='fp-deadbeef',
            source='manual',
        )
        revs = review_tracking.get_revisions(conn, 'change-abc')
        conn.close()
        assert revs[0]['fingerprint'] == 'fp-deadbeef'
        assert revs[0]['source'] == 'manual'

    def test_add_revision_defaults_to_heuristic(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-default-test')
        review_tracking.add_revision(conn, 'change-abc', 1, 'v1@example.com')
        revs = review_tracking.get_revisions(conn, 'change-abc')
        conn.close()
        assert revs[0]['source'] == 'heuristic'

    @pytest.mark.parametrize(
        'first,second',
        [
            # A manual link over a heuristic row promotes the source to manual.
            pytest.param('heuristic', 'manual', id='manual_upgrades_heuristic'),
            # A later heuristic pass must not clobber a manual link.
            pytest.param(
                'manual', 'heuristic', id='heuristic_does_not_downgrade_manual'
            ),
        ],
    )
    def test_manual_source_wins(
        self, tmp_path: pytest.TempPathFactory, first: str, second: str
    ) -> None:
        """Re-adding a revision never lets a heuristic source beat a manual one."""
        conn = review_tracking.init_db('mrl-precedence-test')
        review_tracking.add_revision(
            conn, 'change-abc', 3, 'v3@example.com', source=first
        )
        review_tracking.add_revision(
            conn, 'change-abc', 3, 'v3@example.com', source=second
        )
        revs = review_tracking.get_revisions(conn, 'change-abc')
        conn.close()
        assert len(revs) == 1
        assert revs[0]['source'] == 'manual'

    def test_add_revision_backfills_missing_fingerprint(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A fingerprint-less row gets its fingerprint filled in on a later add."""
        conn = review_tracking.init_db('mrl-backfill-test')
        review_tracking.add_revision(conn, 'change-abc', 1, 'v1@example.com')
        review_tracking.add_revision(
            conn, 'change-abc', 1, 'v1@example.com', fingerprint='fp-late'
        )
        revs = review_tracking.get_revisions(conn, 'change-abc')
        conn.close()
        assert revs[0]['fingerprint'] == 'fp-late'
        # message_id remains first-wins, as before.
        assert revs[0]['message_id'] == 'v1@example.com'

    def test_find_revision_by_fingerprint(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Fingerprint lookup locates the owning (change_id, revision)."""
        conn = review_tracking.init_db('mrl-find-test')
        review_tracking.add_revision(
            conn, 'change-xyz', 5, 'v5@example.com', fingerprint='fp-unique'
        )
        hit = review_tracking.find_revision_by_fingerprint(conn, 'fp-unique')
        conn.close()
        assert hit is not None
        assert hit['change_id'] == 'change-xyz'
        assert hit['revision'] == 5

    def test_find_revision_by_fingerprint_misses(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Unknown or empty fingerprints return None rather than raising."""
        conn = review_tracking.init_db('mrl-find-miss-test')
        review_tracking.add_revision(
            conn, 'change-xyz', 5, 'v5@example.com', fingerprint='fp-unique'
        )
        assert review_tracking.find_revision_by_fingerprint(conn, 'nope') is None
        assert review_tracking.find_revision_by_fingerprint(conn, '') is None
        assert review_tracking.find_revision_by_fingerprint(conn, None) is None
        conn.close()


class TestFindExistingChangeId:
    """find_existing_change_id() recognizes an already-tracked thread.

    Underpins bug 70fe607: a new version of a tracked series is recognized
    through its discovered older siblings, not the requested version itself.
    """

    def test_matches_series_fingerprint(self, tmp_path: pytest.TempPathFactory) -> None:
        """A discovered revision matches the tracked version's fingerprint.

        The originally-tracked revision's fingerprint lives in the ``series``
        table (auto-discovered revisions store none), so that is the signal
        for a thread tracked by the b4 review track / update flow.
        """
        conn = review_tracking.init_db('fec-series-fp')
        review_tracking.add_series_to_db(
            conn,
            change_id='tracked-cid',
            revision=2,
            subject='Tracked v2',
            sender_name='A',
            sender_email='a@example.com',
            sent_at=None,
            message_id='v2-cover@example.com',
            num_patches=1,
            fingerprint='fp-v2',
        )
        # Probe with the *new* version first (no match), then the discovered
        # older sibling whose fingerprint is on record.
        found = review_tracking.find_existing_change_id(
            conn,
            [('fp-v3', 'v3-cover@example.com'), ('fp-v2', 'v2-cover@example.com')],
        )
        conn.close()
        assert found == 'tracked-cid'

    def test_message_id_wins_over_colliding_fingerprint(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A message-id match must win over a colliding fingerprint.

        Hardening for bug 78c0fa1: fingerprints can collide for content-poor
        series, so they are consulted only as a fallback.  Here a discovered
        revision carries a fingerprint that matches series A but a message-id
        that belongs to series B; it must resolve to B, not A.
        """
        conn = review_tracking.init_db('fec-precedence')
        review_tracking.add_series_to_db(
            conn,
            change_id='series-a',
            revision=1,
            subject='Series A',
            sender_name='A',
            sender_email='a@example.com',
            sent_at=None,
            message_id='a-cover@example.com',
            num_patches=1,
            fingerprint='COLLIDE',
        )
        review_tracking.add_series_to_db(
            conn,
            change_id='series-b',
            revision=1,
            subject='Series B',
            sender_name='A',
            sender_email='a@example.com',
            sent_at=None,
            message_id='b-cover@example.com',
            num_patches=1,
            fingerprint='distinct-b',
        )
        found = review_tracking.find_existing_change_id(
            conn, [('COLLIDE', 'b-cover@example.com')]
        )
        conn.close()
        assert found == 'series-b'

    def test_matches_revision_message_id(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A discovered revision matches a recorded revision message-id.

        Message-ids are the reliable signal: every auto-discovered revision
        records one even though it stores no fingerprint.
        """
        conn = review_tracking.init_db('fec-rev-msgid')
        review_tracking.add_series_to_db(
            conn,
            change_id='tracked-cid',
            revision=2,
            subject='Tracked v2',
            sender_name='A',
            sender_email='a@example.com',
            sent_at=None,
            message_id='v2-cover@example.com',
            num_patches=1,
            fingerprint='fp-v2',
        )
        # Auto-discovered revision: message-id on record, no fingerprint.
        review_tracking.add_revision(conn, 'tracked-cid', 1, 'v1-cover@example.com')
        found = review_tracking.find_existing_change_id(
            conn,
            [(None, 'v1-cover@example.com'), (None, 'v3-cover@example.com')],
        )
        conn.close()
        assert found == 'tracked-cid'

    def test_no_match_returns_none(self, tmp_path: pytest.TempPathFactory) -> None:
        """An unrelated thread (no shared fingerprint or message-id) misses."""
        conn = review_tracking.init_db('fec-miss')
        review_tracking.add_series_to_db(
            conn,
            change_id='tracked-cid',
            revision=2,
            subject='Tracked v2',
            sender_name='A',
            sender_email='a@example.com',
            sent_at=None,
            message_id='v2-cover@example.com',
            num_patches=1,
            fingerprint='fp-v2',
        )
        found = review_tracking.find_existing_change_id(
            conn,
            [('fp-other', 'other-cover@example.com'), (None, None)],
        )
        conn.close()
        assert found is None


# ---------------------------------------------------------------------------
# Tier 3: duplicate absorption.  When a posting being linked is already
# tracked as its own stray series, absorb it as a revision of the target
# change_id rather than leaving a duplicate behind.
# ---------------------------------------------------------------------------


def _seed_stray_series(
    conn: sqlite3.Connection, change_id: str, revision: int, fingerprint: str
) -> None:
    """Seed a fully tracked stand-alone series (series + revision + patches)."""
    review_tracking.add_series_to_db(
        conn,
        change_id=change_id,
        revision=revision,
        subject=f'Stray {change_id} v{revision}',
        sender_name='Srinivas',
        sender_email='srinivas@example.com',
        sent_at='2026-03-20T00:00:00+00:00',
        message_id=f'{change_id}-v{revision}@example.com',
        num_patches=2,
        fingerprint=fingerprint,
    )
    review_tracking.add_revision(
        conn,
        change_id,
        revision,
        f'{change_id}-v{revision}@example.com',
        subject=f'Stray {change_id} v{revision}',
        fingerprint=fingerprint,
    )
    _insert_patches(
        conn,
        change_id,
        revision,
        [f'{change_id}-p1@example.com', f'{change_id}-p2@example.com'],
    )


class TestAbsorbSeriesAsRevision:
    """Tier 3: absorb_series_as_revision() re-homes a stray duplicate."""

    def test_absorb_rehomes_revision_and_deletes_stray(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-absorb-test')
        # Target series A with v1 already tracked (heuristic).
        review_tracking.add_revision(conn, 'series-A', 1, 'a-v1@example.com')
        # Stray series B independently tracked as its own v2.
        _seed_stray_series(conn, 'series-B', 2, 'fp-stray-b')

        absorbed = review_tracking.absorb_series_as_revision(
            conn, 'series-A', 'series-B', 2
        )
        assert absorbed is True

        revs_a = review_tracking.get_revisions(conn, 'series-A')
        assert [r['revision'] for r in revs_a] == [1, 2]
        rev2 = next(r for r in revs_a if r['revision'] == 2)
        assert rev2['message_id'] == 'series-B-v2@example.com'
        assert rev2['fingerprint'] == 'fp-stray-b'
        assert rev2['source'] == 'manual'
        # v1 left untouched.
        rev1 = next(r for r in revs_a if r['revision'] == 1)
        assert rev1['source'] == 'heuristic'

        # Patches copied across.
        patches = review_tracking.get_series_patches(conn, 'series-A', 2)
        assert [p['message_id'] for p in patches] == [
            'series-B-p1@example.com',
            'series-B-p2@example.com',
        ]

        # Stray fully removed.
        assert review_tracking.get_revisions(conn, 'series-B') == []
        assert review_tracking.get_series_patches(conn, 'series-B', 2) == []
        srow = conn.execute(
            "SELECT COUNT(*) FROM series WHERE change_id = 'series-B'"
        ).fetchone()
        conn.close()
        assert srow[0] == 0

    def test_absorb_missing_stray_is_noop(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-absorb-noop-test')
        review_tracking.add_revision(conn, 'series-A', 1, 'a-v1@example.com')
        absorbed = review_tracking.absorb_series_as_revision(
            conn, 'series-A', 'series-B', 2
        )
        revs_a = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert absorbed is False
        assert [r['revision'] for r in revs_a] == [1]

    def test_absorb_idempotent_when_called_twice(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-absorb-twice-test')
        review_tracking.add_revision(conn, 'series-A', 1, 'a-v1@example.com')
        _seed_stray_series(conn, 'series-B', 2, 'fp-stray-b')

        first = review_tracking.absorb_series_as_revision(
            conn, 'series-A', 'series-B', 2
        )
        second = review_tracking.absorb_series_as_revision(
            conn, 'series-A', 'series-B', 2
        )
        revs_a = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert first is True
        assert second is False
        assert [r['revision'] for r in revs_a] == [1, 2]


# ---------------------------------------------------------------------------
# Tier 4: fingerprint semantics guard.  These pin the LoreSeries.fingerprint
# and __eq__ contracts the absorption logic and its consumers rely on.
# They pass against current behaviour; their job is to fail loudly if a
# refactor ever changes it.
# ---------------------------------------------------------------------------


def _build_series(
    subject: str, from_addr: str, revision: int, msgid: str = ''
) -> 'b4.LoreSeries':
    """Build a one-patch LoreSeries from a synthetic message."""
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = from_addr
    msg['Date'] = 'Thu, 19 Mar 2026 08:51:12 +0530'
    msg['Message-Id'] = msgid or f'<{abs(hash(subject + from_addr))}@test.com>'
    msg.set_payload(MINIMAL_DIFF)
    lmbx = b4.LoreMailbox()
    lmbx.add_message(msg)
    lser = lmbx.get_series(revision)
    assert lser is not None
    return lser


class TestFingerprintSemantics:
    """Tier 4: guard the fingerprint/__eq__ contract."""

    def test_different_revisions_differ(self) -> None:
        """Two revisions never share a fingerprint (revision is folded in)."""
        v1 = _build_series('[PATCH] foo: fix bar', AUTHOR, 1)
        v2 = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)
        assert v1.fingerprint != v2.fingerprint

    def test_identical_posting_matches(self) -> None:
        """The same exact posting hashes identically (idempotent ingest)."""
        a = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2, msgid='<x@test.com>')
        b = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2, msgid='<x@test.com>')
        assert a.fingerprint == b.fingerprint

    def test_same_patches_different_sender(self) -> None:
        """Same patch-ids, different sender: fingerprints differ, __eq__ True."""
        a = _build_series('[PATCH v2] foo: fix bar', 'Alice <alice@example.com>', 2)
        b = _build_series('[PATCH v2] foo: fix bar', 'Bob <bob@example.com>', 2)
        assert a.fingerprint != b.fingerprint
        assert a == b


# ---------------------------------------------------------------------------
# Tier 5: link-a-revision orchestration.  record_linked_revision() folds a
# fetched series into an existing change_id as a manual link (absorbing a
# stray duplicate when one exists, surfacing a revision collision, and
# promoting a waiting series); unlink_revision() undoes a manual link;
# link_revision() is the thin fetch+delegate wrapper.
# ---------------------------------------------------------------------------


def _patch_email(subject: str, from_addr: str, msgid: str) -> EmailMessage:
    """Build a raw one-patch EmailMessage for fetch-wrapper tests."""
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = from_addr
    msg['Date'] = 'Fri, 20 Mar 2026 14:49:18 +0000'
    msg['Message-Id'] = msgid
    msg.set_payload(MINIMAL_DIFF)
    return msg


def _seed_target(
    conn: sqlite3.Connection,
    change_id: str,
    revision: int,
    status: str = 'reviewing',
) -> None:
    """Seed a tracked target series (series row + one heuristic revision)."""
    review_tracking.add_series_to_db(
        conn,
        change_id=change_id,
        revision=revision,
        subject=f'{change_id} v{revision}',
        sender_name='Author',
        sender_email='author@example.com',
        sent_at='2026-03-09T00:00:00+00:00',
        message_id=f'{change_id}-v{revision}@example.com',
        num_patches=1,
    )
    conn.execute(
        'UPDATE series SET status = ? WHERE change_id = ? AND revision = ?',
        (status, change_id, revision),
    )
    review_tracking.add_revision(
        conn,
        change_id,
        revision,
        f'{change_id}-v{revision}@example.com',
    )
    conn.commit()


class TestRecordLinkedRevision:
    """Tier 5: record_linked_revision() core logic."""

    def test_link_newer_revision_records_manual(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-link-new-test')
        _seed_target(conn, 'series-A', 1)
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)

        assert result['status'] == 'linked'
        assert result['revision'] == 2
        revs = review_tracking.get_revisions(conn, 'series-A')
        assert [r['revision'] for r in revs] == [1, 2]
        rev2 = next(r for r in revs if r['revision'] == 2)
        assert rev2['source'] == 'manual'
        # Patches were recorded for the linked revision.
        assert len(review_tracking.get_series_patches(conn, 'series-A', 2)) == 1
        # No new series row was created.
        cids = {row[0] for row in conn.execute('SELECT DISTINCT change_id FROM series')}
        conn.close()
        assert cids == {'series-A'}

    def test_link_older_revision(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('mrl-link-old-test')
        _seed_target(conn, 'series-A', 3)
        lser = _build_series('[PATCH] foo: fix bar', AUTHOR, 1)

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert result['status'] == 'linked'
        assert [r['revision'] for r in revs] == [1, 3]

    @pytest.mark.parametrize(
        'force,status,source',
        [
            pytest.param(False, 'collision', 'heuristic', id='blocks_without_force'),
            pytest.param(True, 'linked', 'manual', id='force_overrides'),
        ],
    )
    def test_link_collision(
        self, tmp_path: pytest.TempPathFactory, force: bool, status: str, source: str
    ) -> None:
        """A colliding revision is left untouched unless force is given."""
        conn = review_tracking.init_db('mrl-link-collide-test')
        _seed_target(conn, 'series-A', 1)
        review_tracking.add_revision(conn, 'series-A', 2, 'pre-v2@example.com')
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)

        result = review_tracking.record_linked_revision(
            conn, 'series-A', lser, force=force
        )
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert result['status'] == status
        rev2 = next(r for r in revs if r['revision'] == 2)
        if not force:
            # Existing v2 untouched.
            assert rev2['message_id'] == 'pre-v2@example.com'
        assert rev2['source'] == source

    def test_link_promotes_waiting_series(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-link-promote-test')
        _seed_target(conn, 'series-A', 1, status='waiting')
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)
        status = conn.execute(
            "SELECT status FROM series WHERE change_id = 'series-A'"
        ).fetchone()[0]
        conn.close()
        assert result['promoted'] is True
        assert status == 'reviewing'

    def test_link_absorbs_stray_duplicate(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('mrl-link-absorb-test')
        _seed_target(conn, 'series-A', 1)
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)
        # The stray was tracked from the same posting, so it shares a fingerprint.
        _seed_stray_series(conn, 'series-B', 2, lser.fingerprint)

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)

        assert result['status'] == 'linked'
        assert result['absorbed'] is True
        revs = review_tracking.get_revisions(conn, 'series-A')
        assert [r['revision'] for r in revs] == [1, 2]
        # Stray is gone.
        assert review_tracking.get_revisions(conn, 'series-B') == []
        conn.close()

    def test_absorbing_a_stray_releases_other_guesses(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """Absorbing a stray copy still corrects the other wrong guesses.

        The link says which series the posting belongs to, whether or not
        it was also tracked on its own.  A third series that discovery gave
        the posting to must stop offering it as an upgrade either way.
        """
        conn = review_tracking.init_db('mrl-link-absorb-release-test')
        _seed_target(conn, 'series-A', 1)
        _seed_target(conn, 'series-C', 1)
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2, '<v2@example.com>')
        _seed_stray_series(conn, 'series-B', 2, lser.fingerprint)
        review_tracking.add_revision(
            conn, 'series-C', 2, 'v2@example.com', fingerprint=lser.fingerprint
        )

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)

        c_revs = review_tracking.get_revisions(conn, 'series-C')
        conn.close()
        assert result['absorbed'] is True
        assert [r['revision'] for r in c_revs] == [1]
        assert result['released'] == [('series-C', 2)]

    def test_preview_changes_nothing(self, tmp_path: pytest.TempPathFactory) -> None:
        """The preview names what a link would absorb and release.

        The confirmation screen shows it before the user decides, so the
        database must be the same afterwards.
        """
        conn = review_tracking.init_db('mrl-link-preview-test')
        _seed_target(conn, 'series-A', 1)
        _seed_target(conn, 'series-C', 1)
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2, '<v2@example.com>')
        _seed_stray_series(conn, 'series-B', 2, lser.fingerprint)
        review_tracking.add_revision(conn, 'series-C', 2, 'v2@example.com')
        before = list(conn.iterdump())

        preview = review_tracking.preview_linked_revision(conn, 'series-A', lser)

        after = list(conn.iterdump())
        conn.close()
        assert preview == {
            'collision': False,
            'stray': 'series-B',
            'released': [('series-C', 2)],
        }
        assert after == before

    def test_link_absorbs_stray_without_fingerprint(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A stray series is known by its tracked message, too.

        Not every catalog entry has a fingerprint.  A series that tracks
        this very posting is a stray copy all the same: it must be
        absorbed, not left behind without the entry for its own revision.
        """
        conn = review_tracking.init_db('mrl-link-absorb-nofp-test')
        _seed_target(conn, 'series-A', 1)
        _seed_target(conn, 'series-B', 2)
        lser = _build_series(
            '[PATCH v2] foo: fix bar', AUTHOR, 2, '<series-B-v2@example.com>'
        )

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)

        a_revs = review_tracking.get_revisions(conn, 'series-A')
        b_rows = conn.execute(
            "SELECT COUNT(*) FROM series WHERE change_id = 'series-B'"
        ).fetchone()[0]
        conn.close()
        assert result['absorbed'] is True
        assert result['released'] == []
        assert b_rows == 0
        assert [(r['revision'], r['message_id']) for r in a_revs] == [
            (1, 'series-A-v1@example.com'),
            (2, 'series-B-v2@example.com'),
        ]

    def test_link_keeps_series_that_only_guessed_the_posting(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A guessed catalog entry is not a stray series to absorb.

        Update sweeps store fingerprints on the revisions they discover, so
        a posting that discovery wrongly gave to series-B matches by
        fingerprint.  series-B tracks a different posting of its own and
        must survive the link, but stop offering the posting as an upgrade.
        """
        conn = review_tracking.init_db('mrl-link-guessed-test')
        _seed_target(conn, 'series-A', 2)
        _seed_target(conn, 'series-B', 1)
        lser = _build_series('[PATCH v3] foo: fix bar', AUTHOR, 3, '<v3@example.com>')
        review_tracking.add_revision(
            conn, 'series-B', 3, 'v3@example.com', fingerprint=lser.fingerprint
        )

        result = review_tracking.record_linked_revision(conn, 'series-A', lser)

        a_revs = review_tracking.get_revisions(conn, 'series-A')
        b_revs = review_tracking.get_revisions(conn, 'series-B')
        b_series = conn.execute(
            "SELECT revision, message_id FROM series WHERE change_id = 'series-B'"
        ).fetchall()
        conn.close()
        assert result['absorbed'] is False
        assert [(r['revision'], r['message_id']) for r in a_revs] == [
            (2, 'series-A-v2@example.com'),
            (3, 'v3@example.com'),
        ]
        assert [tuple(r) for r in b_series] == [(1, 'series-B-v1@example.com')]
        assert [r['revision'] for r in b_revs] == [1]
        assert result['released'] == [('series-B', 3)]


class TestUnlinkRevision:
    """Tier 5: unlink_revision() undoes a manual link only."""

    def test_unlink_manual_revision(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('mrl-unlink-test')
        review_tracking.add_revision(
            conn, 'series-A', 2, 'v2@example.com', source='manual'
        )
        _insert_patches(conn, 'series-A', 2, ['v2-p1@example.com'])

        removed = review_tracking.unlink_revision(conn, 'series-A', 2)
        revs = review_tracking.get_revisions(conn, 'series-A')
        patches = review_tracking.get_series_patches(conn, 'series-A', 2)
        conn.close()
        assert removed is True
        assert revs == []
        assert patches == []

    def test_unlink_refuses_heuristic(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('mrl-unlink-refuse-test')
        review_tracking.add_revision(conn, 'series-A', 2, 'v2@example.com')

        removed = review_tracking.unlink_revision(conn, 'series-A', 2)
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert removed is False
        assert [r['revision'] for r in revs] == [2]


class TestLinkRevisionWrapper:
    """Tier 5: link_revision() fetch+delegate wrapper."""

    @mock.patch('b4.retrieve_messages')
    def test_link_revision_not_found_graceful(
        self, mock_retrieve: mock.Mock, tmp_path: pytest.TempPathFactory
    ) -> None:
        review_tracking.init_db('mrl-wrap-miss-test').close()
        conn = review_tracking.get_db('mrl-wrap-miss-test')
        _seed_target(conn, 'series-A', 1)
        conn.close()

        mock_retrieve.return_value = ('x', [])
        result = review_tracking.link_revision(
            'mrl-wrap-miss-test', 'series-A', 'bogus@msgid'
        )

        conn = review_tracking.get_db('mrl-wrap-miss-test')
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert result == {
            'status': 'not-found',
            'revision': None,
            'absorbed': False,
            'promoted': False,
        }
        assert [r['revision'] for r in revs] == [1]

    @mock.patch('b4.retrieve_messages')
    def test_link_revision_success_path(
        self, mock_retrieve: mock.Mock, tmp_path: pytest.TempPathFactory
    ) -> None:
        review_tracking.init_db('mrl-wrap-ok-test').close()
        conn = review_tracking.get_db('mrl-wrap-ok-test')
        _seed_target(conn, 'series-A', 1)
        conn.close()

        msg = _patch_email('[PATCH v2] foo: fix bar', AUTHOR, '<v2@example.com>')
        mock_retrieve.return_value = ('v2@example.com', [msg])
        result = review_tracking.link_revision(
            'mrl-wrap-ok-test', 'series-A', 'v2@example.com'
        )

        conn = review_tracking.get_db('mrl-wrap-ok-test')
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        assert result['status'] == 'linked'
        assert [r['revision'] for r in revs] == [1, 2]
        rev2 = next(r for r in revs if r['revision'] == 2)
        assert rev2['source'] == 'manual'


class TestFetchSeriesForLink:
    """Tier 6 support: fetch_series_for_link() builds a series or returns None."""

    @mock.patch('b4.retrieve_messages')
    def test_returns_series_on_success(self, mock_retrieve: mock.Mock) -> None:
        msg = _patch_email('[PATCH v2] foo: fix bar', AUTHOR, '<v2@example.com>')
        mock_retrieve.return_value = ('v2@example.com', [msg])
        lser = review_tracking.fetch_series_for_link('v2@example.com')
        assert lser is not None
        assert lser.revision == 2

    @mock.patch('b4.retrieve_messages')
    def test_returns_none_on_empty_fetch(self, mock_retrieve: mock.Mock) -> None:
        mock_retrieve.return_value = ('x', [])
        assert review_tracking.fetch_series_for_link('bogus@msgid') is None

    @mock.patch('b4.retrieve_messages')
    def test_returns_none_on_fetch_error(self, mock_retrieve: mock.Mock) -> None:
        """A fetch that raises is swallowed and reported as None."""
        mock_retrieve.side_effect = RuntimeError('lore unreachable')
        assert review_tracking.fetch_series_for_link('x@example.com') is None

    @mock.patch('b4.retrieve_messages')
    def test_returns_none_for_non_patch_messages(
        self, mock_retrieve: mock.Mock
    ) -> None:
        """Messages that don't form a parseable series yield None."""
        msg = EmailMessage()
        msg['From'] = AUTHOR
        msg['Subject'] = 'Re: some discussion'
        msg['Message-Id'] = '<x@example.com>'
        msg.set_content('just words, no patch')
        mock_retrieve.return_value = ('x', [msg])
        assert review_tracking.fetch_series_for_link('x@example.com') is None


# ---------------------------------------------------------------------------
# Rethread <-> version-upgrade composition (feature/rethread-upgrade-compose)
#
# A series tracked at vN and rethreaded at vN+1 reassembles correctly on
# upgrade.  That relies on per-revision rethread state (schema v10), patch
# storage on the upgrade-link recording path, and a retrieval seam that
# honours the per-revision flag.
# ---------------------------------------------------------------------------


def _build_lmbx(
    base: str, author: str, rev: int, n: int, cover: bool = False
) -> 'b4.LoreMailbox':
    """Build a LoreMailbox holding one n-patch series at the given revision.

    With *cover*, a 0/n cover letter is included; it lands in the mailbox's
    parse-time ``covers`` dict (never injected into the series, since these
    tests do not run ``get_series()``).
    """
    lmbx = b4.LoreMailbox()
    for msg in series_msgs(base, author, rev, n, cover=cover):
        lmbx.add_message(msg)
    return lmbx


def _make_legacy_v9_db(identifier: str) -> str:
    """Create a schema-v9 database (revisions without is_rethreaded)."""
    path = review_tracking.get_db_path(identifier)
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
        CREATE TABLE series (
            track_id  INTEGER PRIMARY KEY,
            change_id TEXT NOT NULL,
            revision  INTEGER NOT NULL
        );
        CREATE TABLE revisions (
            change_id   TEXT NOT NULL,
            revision    INTEGER NOT NULL,
            message_id  TEXT NOT NULL,
            subject     TEXT,
            link        TEXT,
            found_at    TEXT,
            thread_blob TEXT,
            fingerprint TEXT,
            source      TEXT DEFAULT 'heuristic',
            PRIMARY KEY (change_id, revision)
        );
        """
    )
    conn.execute('INSERT INTO schema_version (version) VALUES (9)')
    conn.execute(
        'INSERT INTO revisions (change_id, revision, message_id, source)'
        ' VALUES (?, ?, ?, ?)',
        ('legacy-change', 5, 'legacy-v5@example.com', 'heuristic'),
    )
    conn.commit()
    conn.close()
    return path


class TestSchemaV10Rethread:
    """Layer 1: per-revision rethread tracking lands in schema v10."""

    def test_revisions_has_is_rethreaded_column(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('rt-up-cols')
        cols = {row[1] for row in conn.execute('PRAGMA table_info(revisions)')}
        conn.close()
        assert 'is_rethreaded' in cols

    def test_migration_v9_to_v10_adds_column_and_keeps_rows(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        _make_legacy_v9_db('rt-up-migrate')
        conn = review_tracking.get_db('rt-up-migrate')  # runs migration on open
        cols = {row[1] for row in conn.execute('PRAGMA table_info(revisions)')}
        assert 'is_rethreaded' in cols
        version = conn.execute('SELECT version FROM schema_version').fetchone()[0]
        assert version == review_tracking.SCHEMA_VERSION
        revs = review_tracking.get_revisions(conn, 'legacy-change')
        conn.close()
        assert len(revs) == 1
        # Pre-existing rows default to "not rethreaded".
        assert not revs[0]['is_rethreaded']


class TestAddRevisionRethreadFlag:
    """Layer 1: add_revision stores the flag and never downgrades it."""

    def test_flag_round_trips(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('rt-up-flag')
        review_tracking.add_revision(
            conn, 'cid', 2, 'v2@example.com', is_rethreaded=True
        )
        revs = review_tracking.get_revisions(conn, 'cid')
        conn.close()
        assert revs[0]['is_rethreaded']

    def test_flag_not_downgraded_on_readd(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('rt-up-flag-keep')
        review_tracking.add_revision(
            conn, 'cid', 2, 'v2@example.com', is_rethreaded=True
        )
        # A later heuristic re-add (no flag) must not clear it.
        review_tracking.add_revision(conn, 'cid', 2, 'v2@example.com')
        revs = review_tracking.get_revisions(conn, 'cid')
        conn.close()
        assert revs[0]['is_rethreaded']


class TestRecordDiscoveredRethreaded:
    """Layer 2: the upgrade-link recording path stores patches + flag."""

    @pytest.mark.parametrize(
        'rethreaded_revs,flag,n_patches',
        [
            pytest.param({6}, True, 3, id='rethreaded_rev_gets_patches_and_flag'),
            pytest.param(None, False, 0, id='normal_rev_left_unflagged'),
        ],
    )
    def test_record_discovered_rethreaded(
        self,
        rethreaded_revs: Optional[set[int]],
        flag: bool,
        n_patches: int,
    ) -> None:
        conn = review_tracking.init_db('rt-up-rdr')
        lmbx = _build_lmbx('thing', AUTHOR, 6, 3)
        kwargs: Dict[str, Any] = {}
        if rethreaded_revs is not None:
            kwargs['rethreaded_revs'] = rethreaded_revs
        new = review_tracking._record_discovered_revisions(
            conn, 'cid-X', lmbx, '', **kwargs
        )
        if flag:
            assert 6 in new
        revs = review_tracking.get_revisions(conn, 'cid-X')
        r6 = next(r for r in revs if r['revision'] == 6)
        patches = review_tracking.get_series_patches(conn, 'cid-X', 6)
        conn.close()
        assert bool(r6['is_rethreaded']) is flag
        assert len(patches) == n_patches


# ---------------------------------------------------------------------------
# Discovered revisions must be identified by their cover letter when the
# author sent one (bug 8bb6e4c): a raw, never-get_series()'d revision has no
# cover injected into patches[0], so recording used to fall through to the
# first patch's subject/msgid.
# ---------------------------------------------------------------------------


class TestRecordDiscoveredCoverSubject:
    """_record_discovered_revisions prefers the parse-time cover letter."""

    @pytest.mark.parametrize(
        'cover,rethreaded,exp_subject,exp_msgid',
        [
            pytest.param(
                True,
                None,
                '[PATCH v6 0/3] thing: do things better',
                'thing-v6-p0@example.com',
                id='cover_subject_and_msgid_preferred',
            ),
            pytest.param(
                False,
                None,
                '[PATCH v6 1/3] thing: part 1',
                'thing-v6-p1@example.com',
                id='no_cover_falls_back_to_first_patch',
            ),
            # A rethreaded revision's msgid must stay a real, fetchable patch.
            pytest.param(
                True,
                {6},
                None,
                'thing-v6-p1@example.com',
                id='rethreaded_rev_skips_cover',
            ),
        ],
    )
    def test_cover_subject_and_msgid(
        self,
        cover: bool,
        rethreaded: Optional[set[int]],
        exp_subject: Optional[str],
        exp_msgid: str,
    ) -> None:
        """Identify a discovered revision by its cover, else its first patch."""
        conn = review_tracking.init_db('rdr-cover')
        lmbx = _build_lmbx('thing', AUTHOR, 6, 3, cover=cover)
        review_tracking._record_discovered_revisions(
            conn, 'cid-C', lmbx, '', rethreaded_revs=rethreaded
        )
        revs = review_tracking.get_revisions(conn, 'cid-C')
        conn.close()
        r6 = next(r for r in revs if r['revision'] == 6)
        if exp_subject is not None:
            assert r6['subject'] == exp_subject
        assert r6['message_id'] == exp_msgid

    @pytest.mark.parametrize(
        'source, expected_subject',
        [
            pytest.param(
                'heuristic',
                '[PATCH v6 0/3] thing: do things better',
                id='heuristic-row-healed',
            ),
            pytest.param(
                'manual',
                '[PATCH v6 1/3] thing: part 1',
                id='manual-link-preserved',
            ),
        ],
    )
    def test_cover_subject_heal_respects_provenance(
        self,
        source: str,
        expected_subject: str,
        tmp_path: pytest.TempPathFactory,
    ) -> None:
        """Re-recording with a cover heals a heuristic row, never a manual one.

        Both rows start from the same stale first-patch subject and differ
        only in provenance, so the diverging outcomes prove the distinction —
        a manual link is preserved even when its subject looks like the
        pre-fix fallback.
        """
        conn = review_tracking.init_db(f'rdr-heal-{source}')
        review_tracking.add_revision(
            conn,
            'cid-H',
            6,
            'thing-v6-p1@example.com',
            subject='[PATCH v6 1/3] thing: part 1',
            source=source,
        )
        lmbx = _build_lmbx('thing', AUTHOR, 6, 3, cover=True)
        review_tracking._record_discovered_revisions(conn, 'cid-H', lmbx, '')
        revs = review_tracking.get_revisions(conn, 'cid-H')
        conn.close()
        r6 = next(r for r in revs if r['revision'] == 6)
        assert r6['subject'] == expected_subject
        # Other core fields keep first-wins semantics.
        assert r6['message_id'] == 'thing-v6-p1@example.com'


class TestUpdateSeriesTrackingCoverSubject:
    """[u]pdate discovers revisions too, and must name them the same way.

    update_series_tracking() recorded them by hand instead of going through
    _record_discovered_revisions(), so it kept picking the first present patch
    of a raw LoreSeries (bug 8bb6e4c).  That is the path the TUI actually runs,
    so an upgrade re-titled the series after patch 1/N.
    """

    def _update(
        self, identifier: str, change_id: str, revision: int, msgs: list[EmailMessage]
    ) -> Dict[str, Any]:
        series: Dict[str, Any] = {
            'change_id': change_id,
            'revision': revision,
            'status': 'new',
            'message_id': f'thing-v{revision}-p0@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=msgs),
            mock.patch('b4.review._review.check_series_attestation', return_value=None),
        ):
            return b4.review.update_series_tracking(
                series, identifier, 'https://example.com/%s'
            )

    def test_discovered_revision_named_after_cover(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        identifier = 'ust-cover'
        change_id = 'cid-U'
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'thing: do things better',
            'Author',
            'author@example.com',
            '2026-03-19T08:51:10+00:00',
            'thing-v1-p0@example.com',
            3,
        )
        review_tracking.add_revision(
            conn,
            change_id,
            1,
            'thing-v1-p0@example.com',
            subject='[PATCH v1 0/3] thing: do things better',
        )
        conn.close()

        msgs = series_msgs('thing', AUTHOR, 1, 3, cover=True)
        msgs += series_msgs('thing', AUTHOR, 2, 3, cover=True)
        result = self._update(identifier, change_id, 1, msgs)

        assert result['error'] is None
        assert result['new_revisions'] == 1
        conn = review_tracking.get_db(identifier)
        revs = review_tracking.get_revisions(conn, change_id)
        conn.close()
        r2 = next(r for r in revs if r['revision'] == 2)
        assert r2['subject'] == '[PATCH v2 0/3] thing: do things better'
        assert r2['message_id'] == 'thing-v2-p0@example.com'

    def test_stale_series_title_is_realigned(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """A series an upgrade left titled after patch 1/N heals on update."""
        identifier = 'ust-realign'
        change_id = 'cid-V'
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            2,
            '[PATCH v2 1/3] thing: part 1',
            'Author',
            'author@example.com',
            '2026-03-19T08:51:12+00:00',
            'thing-v2-p1@example.com',
            3,
        )
        review_tracking.add_revision(
            conn,
            change_id,
            2,
            'thing-v2-p1@example.com',
            subject='[PATCH v2 1/3] thing: part 1',
        )
        conn.close()

        msgs = series_msgs('thing', AUTHOR, 2, 3, cover=True)
        result = self._update(identifier, change_id, 2, msgs)

        assert result['error'] is None
        conn = review_tracking.get_db(identifier)
        row = conn.execute(
            'SELECT subject FROM series WHERE change_id = ? AND revision = ?',
            (change_id, 2),
        ).fetchone()
        conn.close()
        assert row['subject'] == '[PATCH v2 0/3] thing: do things better'


class TestUpdateSeriesTrackingCodeReviewSearch:
    """update_series_tracking() builds the tracked revision only once.

    The same series serves the attestation check and the branch update.
    The patch-id search for code-review trailers runs only when there is
    a branch to update, because only the branch update stores them.  It
    still finds a late review sent to v1 after v2 is out, as long as the
    patch-id did not change.
    """

    _LATE_REVIEW = 'Reviewed-by: Late Reviewer <late@example.com>'

    @classmethod
    def _late_review_of_v1(cls) -> list[EmailMessage]:
        """Patch 1 of v1, and a review of it sent after v2 came out."""
        v1_patch = series_msgs('thing', AUTHOR, 1, 2, cover=True)[1]
        reply = EmailMessage()
        reply['Subject'] = 'Re: [PATCH v1 1/2] thing: part 1'
        reply['From'] = 'Late Reviewer <late@example.com>'
        reply['Date'] = 'Mon, 23 Mar 2026 10:00:00 +0530'
        reply['Message-Id'] = '<late-review@example.com>'
        reply['In-Reply-To'] = '<thing-v1-p1@example.com>'
        reply['References'] = '<thing-v1-p1@example.com>'
        reply.set_payload(f'Looks good.\n\n{cls._LATE_REVIEW}\n')
        return [v1_patch, reply]

    @staticmethod
    def _tracking_data(change_id: str) -> Dict[str, Any]:
        return make_tracking_data(
            change_id,
            identifier='crs-proj',
            revision=2,
            subject='thing: do things better',
            sender_name='Author',
            sender_email='author@example.com',
            expected=2,
            patches=[
                {
                    'title': f'thing: part {n}',
                    'header-info': {'msgid': f'thing-v2-p{n}@example.com'},
                }
                for n in (1, 2)
            ],
        )

    def _update(
        self, status: str, topdir: str | None = None
    ) -> tuple[Dict[str, Any], list[str], mock.Mock]:
        """Run one update of v2; return the result, the code-review
        searches made, and the attestation check mock."""
        series: Dict[str, Any] = {
            'change_id': 'cid-crs',
            'revision': 2,
            'status': status,
            'message_id': 'thing-v2-p0@example.com',
        }
        searches: list[str] = []
        late = self._late_review_of_v1()

        def _search(query: str, **_kw: Any) -> list[EmailMessage]:
            assert 'patchid:' in query
            searches.append(query)
            return late

        check_att = mock.Mock(return_value=None)
        with (
            mock.patch('b4.can_network', True),
            mock.patch(
                'b4.review._review.retrieve_series_messages',
                return_value=series_msgs('thing', AUTHOR, 2, 2, cover=True),
            ),
            mock.patch(
                'b4.mbox.get_extra_series', side_effect=lambda msgs, **_kw: msgs
            ),
            mock.patch('b4.get_pi_search_results', side_effect=_search),
            mock.patch('b4.review._review.check_series_attestation', check_att),
        ):
            result = b4.review.update_series_tracking(
                series, 'crs-proj', 'https://example.com/%s', topdir=topdir
            )
        return result, searches, check_att

    @pytest.mark.parametrize('status', ['reviewing', 'waiting'])
    def test_late_review_of_v1_lands_on_v2(self, gitdir: str, status: str) -> None:
        branch = create_review_branch(
            gitdir, 'cid-crs', tracking_data=self._tracking_data('cid-crs')
        )

        result, searches, check_att = self._update(status, topdir=gitdir)

        assert result['error'] is None
        assert len(searches) == 1
        check_att.assert_called_once()
        _cover, trk = b4.review.load_tracking(gitdir, branch)
        p1_trailers = [
            t for fu in trk['patches'][0]['followups'] for t in fu['trailers']
        ]
        assert p1_trailers == [self._LATE_REVIEW]
        assert trk['patches'][1]['followups'] == []
        assert result['new_trailers'] == 1

    def test_series_without_branch_skips_search(self) -> None:
        result, searches, check_att = self._update('new')

        assert result['error'] is None
        assert searches == []
        check_att.assert_called_once()

    def test_waiting_without_branch_keeps_updating(self, gitdir: str) -> None:
        conn = review_tracking.init_db('crs-proj')
        review_tracking.add_series_to_db(
            conn,
            'cid-crs',
            2,
            'thing: do things better',
            'Author',
            'author@example.com',
            '2026-03-23T00:00:00+00:00',
            'thing-v2-p0@example.com',
            2,
        )
        review_tracking.update_series_status(conn, 'cid-crs', 'waiting')
        conn.close()

        result, searches, check_att = self._update('waiting', topdir=gitdir)

        assert result['error'] is None
        assert result['counts_updated'] is True
        assert result['new_revisions'] == 1
        assert searches == []
        check_att.assert_called_once()
        assert not b4.git_branch_exists(gitdir, 'b4/review/cid-crs')
        conn = review_tracking.get_db('crs-proj')
        row = conn.execute(
            'SELECT status, message_count FROM series WHERE change_id = ?',
            ('cid-crs',),
        ).fetchone()
        conn.close()
        assert row['status'] == 'waiting'
        assert row['message_count'] == 3

    def test_checked_out_branch_skips_search(self, gitdir: str) -> None:
        branch = create_review_branch(
            gitdir, 'cid-crs', tracking_data=self._tracking_data('cid-crs')
        )
        before = b4.review.load_tracking(gitdir, branch)
        ecode, _ = b4.git_run_command(gitdir, ['checkout', branch])
        assert ecode == 0

        result, searches, check_att = self._update('reviewing', topdir=gitdir)

        assert result['error'] is None
        assert result['checked_out'] is True
        assert searches == []
        check_att.assert_called_once()
        assert b4.review.load_tracking(gitdir, branch) == before


class TestRealignSeriesSubject:
    """realign_series_subject() re-titles only from an actual cover letter."""

    def _seed(self, identifier: str, series_subject: str) -> None:
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            'cid-A',
            3,
            series_subject,
            'Author',
            'author@example.com',
            '2026-03-19T08:51:10+00:00',
            'thing-v3-p1@example.com',
            2,
        )
        conn.close()

    def _realign(self, identifier: str, cover: bool) -> bool:
        lmbx = _build_lmbx('thing', AUTHOR, 3, 2, cover=cover)
        conn = review_tracking.get_db(identifier)
        ret = review_tracking.realign_series_subject(conn, 'cid-A', 3, lmbx)
        conn.close()
        return ret

    def _subject(self, identifier: str) -> str:
        conn = review_tracking.get_db(identifier)
        row = conn.execute(
            "SELECT subject FROM series WHERE change_id = 'cid-A'"
        ).fetchone()
        conn.close()
        return str(row['subject'])

    @pytest.mark.parametrize(
        'seed_subject,cover,ret,final_subject',
        [
            pytest.param(
                '[PATCH v3 1/2] thing: part 1',
                True,
                True,
                '[PATCH v3 0/2] thing: do things better',
                id='realigns_first_patch_title',
            ),
            pytest.param(
                'thing: do things better',
                True,
                False,
                'thing: do things better',
                id='prefix_only_difference_is_left_alone',
            ),
            pytest.param(
                'thing: do things better',
                False,
                False,
                'thing: do things better',
                id='coverless_thread_never_overwrites',
            ),
        ],
    )
    def test_realign_series_subject(
        self,
        seed_subject: str,
        cover: bool,
        ret: bool,
        final_subject: str,
    ) -> None:
        """Re-title only from a real cover letter, never from a first patch.

        The track and upgrade paths format the prefix differently, so a
        prefix-only difference is left alone. Re-titling from the first-patch
        fallback would corrupt every correctly titled row whose cover letter
        is not in the fetched thread.
        """
        self._seed('rsj', seed_subject)
        assert self._realign('rsj', cover=cover) is ret
        assert self._subject('rsj') == final_subject

    def test_missing_series_row_is_a_noop(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('rsj-none')
        lmbx = _build_lmbx('thing', AUTHOR, 3, 2, cover=True)
        assert review_tracking.realign_series_subject(conn, 'cid-A', 3, lmbx) is False
        conn.close()


class TestCmdTrackRethreadUpgrade:
    """Layer 2 (integration): rethreaded vN+1 links onto a tracked vN."""

    def test_rethreaded_upgrade_records_patches_and_flag(self, gitdir: str) -> None:
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='rt-up-track')
        )
        # An already-tracked v5 under change-id cid-A.
        conn = review_tracking.get_db('rt-up-track')
        review_tracking.add_series_to_db(
            conn,
            change_id='cid-A',
            revision=5,
            subject='thing',
            sender_name='Author',
            sender_email='author@example.com',
            sent_at='2026-03-09T00:00:00+00:00',
            message_id='cid-A-v5@example.com',
            num_patches=3,
            fingerprint='fp-v5',
        )
        review_tracking.add_revision(conn, 'cid-A', 5, 'cid-A-v5@example.com')
        conn.close()

        # A rethreaded v6 that carries the same embedded change-id (so it lands
        # in the already-tracked branch) — modelling the upgrade.
        cover = mock.Mock(msgid='v6-cover@example.com', subject='thing cover')
        p1 = mock.Mock(msgid='v6-p1@example.com', subject='[PATCH v6 1/3] a')
        mock_lser = mock.Mock()
        mock_lser.revision = 6
        mock_lser.expected = 3
        mock_lser.change_id = 'cid-A'
        mock_lser.fromname = 'Author'
        mock_lser.fromemail = 'author@example.com'
        mock_lser.subject = 'thing'
        mock_lser.fingerprint = 'fp-v6'
        mock_lser.has_cover = True
        mock_lser.patches = [cover, p1, None, None]

        mock_mbx = mock.Mock()
        mock_mbx.series = {6: mock_lser}
        mock_mbx.get_series.return_value = mock_lser

        cmdargs = argparse.Namespace(
            series_id=None,
            rethread=['c1@q', 'c2@q', 'c3@q', 'c4@q'],
            identifier='rt-up-track',
            wantver=None,
        )
        with (
            mock.patch(
                'b4.retrieve_rethreaded_messages',
                return_value=('v6-p1@example.com', [mock.Mock()], True),
            ),
            mock.patch('b4.LoreMailbox', return_value=mock_mbx),
            mock.patch('b4.can_network', False),
        ):
            review_tracking.cmd_track(cmdargs)

        conn = review_tracking.get_db('rt-up-track')
        revs = review_tracking.get_revisions(conn, 'cid-A')
        r6 = next((r for r in revs if r['revision'] == 6), None)
        patches = review_tracking.get_series_patches(conn, 'cid-A', 6)
        # No duplicate stray series got created.
        cids = {row[0] for row in conn.execute('SELECT DISTINCT change_id FROM series')}
        conn.close()
        assert r6 is not None
        assert r6['is_rethreaded']
        assert len(patches) >= 1
        assert cids == {'cid-A'}


class TestRetrieveSeriesMessagesRethreadSeam:
    """Layer 3: the upgrade retrieval seam honours the per-revision flag."""

    def test_reassembles_from_patches_when_flag_set(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        review_tracking.init_db('rt-up-seam').close()
        conn = review_tracking.get_db('rt-up-seam')
        review_tracking.add_revision(
            conn, 'cid', 6, 'v6-root@example.com', is_rethreaded=True
        )
        _insert_patches(conn, 'cid', 6, ['p1@q', 'p2@q', 'p3@q'])
        # Derive the flag the way the upgrade path will — from get_revisions.
        r6 = next(
            r for r in review_tracking.get_revisions(conn, 'cid') if r['revision'] == 6
        )
        conn.close()
        series = {
            'change_id': 'cid',
            'revision': 6,
            'message_id': 'v6-root@example.com',
            'is_rethreaded': bool(r6['is_rethreaded']),
        }

        reassembled = [mock.Mock(), mock.Mock(), mock.Mock()]
        forwarded_callback: list[Any] = []

        def _fetch_rethread_messages(
            msgids: list[str], nocache: bool = False, progress_cb: Any = None
        ) -> tuple[list[str], list[Any]]:
            assert nocache is True
            forwarded_callback.append(progress_cb)
            return msgids, reassembled

        progress_cb = mock.Mock()
        with (
            mock.patch('b4.can_network', True),
            mock.patch(
                'b4.fetch_rethread_messages',
                side_effect=_fetch_rethread_messages,
            ),
            mock.patch(
                'b4.LoreSeries.rethread_series',
                return_value=('p1@q', reassembled),
            ),
        ):
            out = b4.review.retrieve_series_messages(
                series, 'rt-up-seam', progress_cb=progress_cb
            )
        assert out == reassembled
        assert forwarded_callback == [progress_cb]

    def test_normal_fetch_reports_single_step_progress(self) -> None:
        """A normal single-thread fetch reports its start and completion."""
        series = {
            'change_id': 'cid',
            'revision': 6,
            'message_id': 'v6-root@example.com',
            'is_rethreaded': False,
        }
        msgs = [mock.Mock()]
        events: list[Any] = []

        def _retrieve(message_id: str) -> list[Any]:
            events.append(('fetch', message_id))
            return msgs

        with mock.patch('b4.review._review._retrieve_messages', side_effect=_retrieve):
            out = b4.review.retrieve_series_messages(
                series,
                'rt-up-seam-normal',
                progress_cb=lambda completed, total: events.append(
                    ('progress', completed, total)
                ),
            )

        assert out == msgs
        assert events == [
            ('progress', 0, 1),
            ('fetch', 'v6-root@example.com'),
            ('progress', 1, 1),
        ]


class TestRethreadFlagCarriedOnLink:
    """Layer 5: absorb + manual link carry the rethread flag onto the target."""

    def test_absorb_carries_flag(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('rt-up-absorb')
        review_tracking.add_revision(conn, 'series-A', 1, 'a-v1@example.com')
        _seed_stray_series(conn, 'series-B', 2, 'fp-stray-b')
        conn.execute("UPDATE series SET is_rethreaded = 1 WHERE change_id = 'series-B'")
        conn.commit()

        review_tracking.absorb_series_as_revision(conn, 'series-A', 'series-B', 2)
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        rev2 = next(r for r in revs if r['revision'] == 2)
        assert rev2['is_rethreaded']

    def test_record_linked_carries_flag(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('rt-up-link')
        _seed_target(conn, 'series-A', 1)
        lser = _build_series('[PATCH v2] foo: fix bar', AUTHOR, 2)
        review_tracking.record_linked_revision(
            conn, 'series-A', lser, is_rethreaded=True
        )
        revs = review_tracking.get_revisions(conn, 'series-A')
        conn.close()
        rev2 = next(r for r in revs if r['revision'] == 2)
        assert rev2['is_rethreaded']


# ---------------------------------------------------------------------------
# Cross-machine portability of the rethread/upgrade catalog
# (feature/rethread-upgrade-portable)
#
# The revisions catalog (incl. rethreaded patch lists) travels in the review
# branch tracking commit so another machine can rebuild it, via
# build_known_revisions/record_known_revisions and the rescan replay.
# ---------------------------------------------------------------------------


def _make_review_branch_with_catalog(
    gitdir: str,
    identifier: str,
    change_id: str,
    revision: int,
    known_revisions: list[dict[str, Any]],
) -> str:
    """Create a review branch whose tracking commit carries known-revisions."""
    trk = make_tracking_data(
        change_id,
        identifier=identifier,
        revision=revision,
        subject=change_id,
        sender_name='Author',
        sender_email='author@example.com',
        header_info={'msgid': f'{change_id}-v{revision}@example.com'},
        series_extra={'is-rethreaded': False},
        extra={'known-revisions': known_revisions},
    )
    return create_review_branch(gitdir, change_id, tracking_data=trk)


class TestKnownRevisionsCatalog:
    """Step 1: serialize/replay the revisions catalog for the tracking commit."""

    def test_build_record_round_trip(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = review_tracking.init_db('rt-port-rt')
        review_tracking.add_revision(conn, 'cid', 5, 'v5@example.com')
        review_tracking.add_revision(
            conn,
            'cid',
            6,
            'v6@example.com',
            fingerprint='fp6',
            source='manual',
            is_rethreaded=True,
        )
        _insert_patches(conn, 'cid', 6, ['p1@example.com', 'p2@example.com'])
        known = review_tracking.build_known_revisions(conn, 'cid')
        conn.close()

        conn2 = review_tracking.init_db('rt-port-rt2')
        review_tracking.record_known_revisions(conn2, 'cid', known)
        revs = review_tracking.get_revisions(conn2, 'cid')
        r6 = next(r for r in revs if r['revision'] == 6)
        patches = review_tracking.get_series_patches(conn2, 'cid', 6)
        conn2.close()

        assert {r['revision'] for r in revs} == {5, 6}
        assert r6['is_rethreaded']
        assert r6['source'] == 'manual'
        assert r6['fingerprint'] == 'fp6'
        assert [p['message_id'] for p in patches] == [
            'p1@example.com',
            'p2@example.com',
        ]

    def test_record_is_sticky_and_no_downgrade(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        conn = review_tracking.init_db('rt-port-sticky')
        review_tracking.add_revision(
            conn, 'cid', 6, 'v6@example.com', source='manual', is_rethreaded=True
        )
        # Replaying a weaker/older catalog entry must not clobber state.
        review_tracking.record_known_revisions(
            conn,
            'cid',
            [{'revision': 6, 'message-id': 'v6@example.com', 'source': 'heuristic'}],
        )
        revs = review_tracking.get_revisions(conn, 'cid')
        conn.close()
        r6 = next(r for r in revs if r['revision'] == 6)
        assert r6['is_rethreaded']
        assert r6['source'] == 'manual'

    def test_refused_revision_leaves_no_patches(
        self, tmp_path: pytest.TempPathFactory
    ) -> None:
        """An entry that a manual claim refuses records nothing at all.

        Patches without a catalog entry would never be read or cleaned up.
        """
        conn = review_tracking.init_db('rt-port-claimed')
        review_tracking.add_revision(
            conn, 'other', 6, 'v6@example.com', source='manual'
        )
        review_tracking.record_known_revisions(
            conn,
            'cid',
            [
                {
                    'revision': 6,
                    'message-id': 'v6@example.com',
                    'source': 'heuristic',
                    'is-rethreaded': True,
                    'patches': [
                        {'position': 1, 'message-id': 'p1@example.com', 'subject': 'p1'}
                    ],
                }
            ],
        )
        revs = review_tracking.get_revisions(conn, 'cid')
        patches = review_tracking.get_series_patches(conn, 'cid', 6)
        conn.close()
        assert revs == []
        assert patches == []


class TestRescanReplaysCatalog:
    """Step 2: rescan_branches rebuilds the catalog from a synced branch."""

    def test_pending_rethreaded_revision_survives_sync(self, gitdir: str) -> None:
        identifier = 'rt-port-rescan'
        known = [
            {'revision': 5, 'message-id': 'v5@example.com', 'source': 'heuristic'},
            {
                'revision': 6,
                'message-id': 'v6cover@example.com',
                'is-rethreaded': True,
                'patches': [
                    {'position': 1, 'message-id': 'p1@example.com', 'subject': 'a'},
                    {'position': 2, 'message-id': 'p2@example.com', 'subject': 'b'},
                    {'position': 3, 'message-id': 'p3@example.com', 'subject': 'c'},
                ],
            },
        ]
        _make_review_branch_with_catalog(gitdir, identifier, 'cid-A', 5, known)
        # Fresh DB (as on a second machine) with no knowledge of v6.
        review_tracking.init_db(identifier).close()
        review_tracking.rescan_branches(identifier, gitdir, 'b4/review/cid-A')

        conn = review_tracking.get_db(identifier)
        revs = review_tracking.get_revisions(conn, 'cid-A')
        r6 = next((r for r in revs if r['revision'] == 6), None)
        patches = review_tracking.get_series_patches(conn, 'cid-A', 6)
        conn.close()
        assert {r['revision'] for r in revs} == {5, 6}
        assert r6 is not None
        assert r6['is_rethreaded']
        assert [p['message_id'] for p in patches] == [
            'p1@example.com',
            'p2@example.com',
            'p3@example.com',
        ]


class TestSyncRevisionsCatalogToBranch:
    """Step 3: the writer mirrors the DB catalog onto the review branch."""

    def test_sync_writes_catalog_to_branch(self, gitdir: str) -> None:
        identifier = 'rt-port-sync'
        # A review branch exists for v5 with no catalog yet.
        _make_review_branch_with_catalog(gitdir, identifier, 'cid-A', 5, [])
        conn = review_tracking.init_db(identifier)
        review_tracking.add_revision(conn, 'cid-A', 5, 'v5@example.com')
        review_tracking.add_revision(
            conn, 'cid-A', 6, 'v6@example.com', is_rethreaded=True
        )
        _insert_patches(conn, 'cid-A', 6, ['p1@example.com', 'p2@example.com'])
        conn.close()

        wrote = review_tracking.sync_revisions_catalog_to_branch(
            gitdir, identifier, 'cid-A'
        )
        assert wrote is True

        _cover, tracking = b4.review.load_tracking(gitdir, 'b4/review/cid-A')
        known = {e['revision']: e for e in tracking.get('known-revisions', [])}
        assert set(known) == {5, 6}
        assert known[6].get('is-rethreaded') is True
        assert [p['message-id'] for p in known[6]['patches']] == [
            'p1@example.com',
            'p2@example.com',
        ]

        # Idempotent: a second sync with no DB change rewrites nothing.
        assert (
            review_tracking.sync_revisions_catalog_to_branch(
                gitdir, identifier, 'cid-A'
            )
            is False
        )

    def test_sync_leaves_checked_out_branch_alone(self, gitdir: str) -> None:
        """A branch someone has checked out keeps its tip.

        The maintainer is working on it right there, and a sync can come
        from an action on another series.  The next update of the series
        refreshes the catalog once the branch is free again.
        """
        identifier = 'rt-port-sync-checked-out'
        _make_review_branch_with_catalog(gitdir, identifier, 'cid-A', 5, [])
        conn = review_tracking.init_db(identifier)
        review_tracking.add_revision(conn, 'cid-A', 5, 'v5@example.com')
        conn.close()
        ecode, _out = b4.git_run_command(gitdir, ['checkout', '-q', 'b4/review/cid-A'])
        assert ecode == 0
        _ecode, tip = b4.git_run_command(gitdir, ['rev-parse', 'HEAD'])

        wrote = review_tracking.sync_revisions_catalog_to_branch(
            gitdir, identifier, 'cid-A'
        )

        _ecode, new_tip = b4.git_run_command(gitdir, ['rev-parse', 'HEAD'])
        assert wrote is False
        assert new_tip == tip

    def test_sync_no_branch_is_noop(self, tmp_path: pytest.TempPathFactory) -> None:
        review_tracking.init_db('rt-port-sync-nobranch').close()
        assert (
            review_tracking.sync_revisions_catalog_to_branch(
                None, 'rt-port-sync-nobranch', 'cid-A'
            )
            is False
        )


class TestManualClaims:
    """A manual claim on a message-id beats automated discovery.

    The user says which series a posting belongs to by linking it by hand
    or by tracking it with --force-new.  Discovery that matched the posting
    to another series by mistake must not take it back on the next sweep,
    or the user's correction lasts only until the next update.
    """

    @pytest.mark.parametrize(
        'other_source,own_manual,source,recorded',
        [
            pytest.param('manual', False, 'heuristic', False, id='other-manual'),
            pytest.param('heuristic', True, 'heuristic', False, id='own-manual'),
            pytest.param('heuristic', False, 'heuristic', True, id='no-manual'),
            pytest.param('manual', False, 'manual', True, id='manual-add'),
        ],
    )
    def test_add_revision_respects_manual_claims(
        self,
        tmp_path: pytest.TempPathFactory,
        other_source: str,
        own_manual: bool,
        source: str,
        recorded: bool,
    ) -> None:
        conn = review_tracking.init_db('manual-claims')
        review_tracking.add_revision(
            conn, 'other', 1, 'posting@example.com', source=other_source
        )
        if own_manual:
            review_tracking.add_revision(
                conn, 'own', 1, 'own-v1@example.com', source='manual'
            )
        ret = review_tracking.add_revision(
            conn, 'own', 2, 'posting@example.com', source=source
        )
        revs = {r['revision'] for r in review_tracking.get_revisions(conn, 'own')}
        conn.close()
        assert ret is recorded
        assert (2 in revs) is recorded

    def test_update_sweep_skips_manually_claimed_revision(self, gitdir: str) -> None:
        """A sweep of the original series neither records nor offers it."""
        identifier = 'manual-claims-sweep'
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            'original',
            1,
            'Subject',
            'Author',
            'a@example.com',
            '2024-01-15T10:00:00+00:00',
            'v1@example.com',
            1,
        )
        review_tracking.add_revision(conn, 'original', 1, 'v1@example.com')
        review_tracking.add_revision(
            conn, 'separate', 2, 'v2@example.com', source='manual'
        )
        conn.close()
        branch = create_review_branch(gitdir, 'original', identifier=identifier)

        # No patches on v1: the sweep then has no follow-ups to collect.
        v1 = mock.Mock(revision=1, expected=1, has_cover=False, patches=[None, None])
        v2 = mock.Mock(revision=2, patches=[None, None], fingerprint=None)
        v2_cover = mock.Mock(msgid='v2@example.com', full_subject='[PATCH v2] test')
        mock_lmbx = mock.Mock()
        mock_lmbx.series = {1: v1, 2: v2}
        mock_lmbx.covers = {2: v2_cover}
        mock_lmbx.get_series.return_value = v1
        series_dict: Dict[str, Any] = {
            'change_id': 'original',
            'revision': 1,
            'status': 'reviewing',
            'message_id': 'v1@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=[]),
            mock.patch('b4.review._review.check_series_attestation', return_value=None),
            mock.patch('b4.LoreMailbox', return_value=mock_lmbx),
        ):
            result = b4.review.update_series_tracking(
                series_dict, identifier, 'https://example.com/%s', topdir=gitdir
            )

        conn = review_tracking.get_db(identifier)
        revs = {r['revision'] for r in review_tracking.get_revisions(conn, 'original')}
        conn.close()
        _cover, tracking = b4.review.load_tracking(gitdir, branch)
        assert result['error'] is None
        assert result['new_revisions'] == 0
        assert revs == {1}
        assert 'newer-versions' not in tracking['series']

    def test_sync_drops_newer_versions_missing_from_catalog(self, gitdir: str) -> None:
        """newer-versions on the branch never names a revision b4 dropped."""
        identifier = 'manual-claims-sync'
        trk = make_tracking_data(
            'cid-A',
            identifier=identifier,
            revision=1,
            subject='cid-A',
            sender_name='Author',
            sender_email='author@example.com',
            header_info={'msgid': 'cid-A-v1@example.com'},
            series_extra={'newer-versions': [2, 3]},
        )
        create_review_branch(gitdir, 'cid-A', tracking_data=trk)
        conn = review_tracking.init_db(identifier)
        review_tracking.add_revision(conn, 'cid-A', 1, 'cid-A-v1@example.com')
        review_tracking.add_revision(conn, 'cid-A', 3, 'cid-A-v3@example.com')
        conn.close()

        assert review_tracking.sync_revisions_catalog_to_branch(
            gitdir, identifier, 'cid-A'
        )
        _cover, tracking = b4.review.load_tracking(gitdir, 'b4/review/cid-A')
        assert tracking['series'].get('newer-versions') == [3]


class TestKnownProjects:
    """Tests for the identifier→repository reverse mapping."""

    def test_record_and_list(self, gitdir: str) -> None:
        conn = review_tracking.init_db('mapped')
        conn.close()
        review_tracking.save_repo_metadata(os.path.join(gitdir, '.git'), 'mapped')
        review_tracking.record_repo_path('mapped', gitdir)
        assert review_tracking.get_known_projects() == [('mapped', gitdir)]

    def test_stale_path_yields_none(self, tmp_path: pathlib.Path) -> None:
        conn = review_tracking.init_db('ghost')
        conn.close()
        review_tracking.record_repo_path('ghost', str(tmp_path / 'moved-away'))
        assert review_tracking.get_known_projects() == [('ghost', None)]

    def test_unrecorded_yields_none(self, tmp_path: pathlib.Path) -> None:
        conn = review_tracking.init_db('bare')
        conn.close()
        assert review_tracking.get_known_projects() == [('bare', None)]

    def test_sibling_caches_are_not_projects(self, tmp_path: pathlib.Path) -> None:
        """The message-flag and CI caches share the directory but are not projects."""
        conn = review_tracking.init_db('real-project')
        conn.close()
        # Create the real sibling caches the way their own modules do
        review_messages.get_db().close()
        review_checks.get_db().close()
        reviewdir = review_tracking.get_review_data_dir()
        assert os.path.exists(os.path.join(reviewdir, 'messages.sqlite3'))
        assert os.path.exists(os.path.join(reviewdir, 'ci.sqlite3'))
        assert review_tracking.get_known_projects() == [('real-project', None)]

    def test_unreadable_file_is_skipped(self, tmp_path: pathlib.Path) -> None:
        """A file that is not a database at all must not become a project."""
        reviewdir = review_tracking.get_review_data_dir()
        with open(os.path.join(reviewdir, 'garbage.sqlite3'), 'w') as fh:
            fh.write('not a database\n')
        assert review_tracking.get_known_projects() == []


class TestAutoWakeSnoozed:
    """Tests for the extracted snooze wake-up sweep."""

    def test_wakes_expired(self, tmp_path: pathlib.Path) -> None:
        conn = review_tracking.init_db('wakeful')
        review_tracking.add_series_to_db(
            conn,
            'cid-1',
            1,
            'subj',
            'Name',
            'e@example.com',
            None,
            '<m@id>',
            1,
        )
        review_tracking.snooze_series(conn, 'cid-1', '2000-01-01T00:00:00')
        conn.close()
        assert review_tracking.auto_wake_snoozed('wakeful', None) == 1
        conn = review_tracking.get_db('wakeful')
        row = conn.execute(
            'SELECT status FROM series WHERE change_id = ?', ('cid-1',)
        ).fetchone()
        conn.close()
        assert row[0] == 'reviewing'


class TestUpdateMessageCountSeenBump:
    """Tests for the seen_bump handling in update_message_count_from_msgs()."""

    @staticmethod
    def _make_msgs(count: int) -> list[EmailMessage]:
        msgs = []
        for i in range(count):
            msg = EmailMessage()
            msg['Message-Id'] = f'<m{i}@example.com>'
            msg['Date'] = f'Mon, 27 Jul 2026 10:{i:02d}:00 +0000'
            msgs.append(msg)
        return msgs

    @staticmethod
    def _setup_series(identifier: str) -> sqlite3.Connection:
        conn = review_tracking.init_db(identifier)
        conn.row_factory = sqlite3.Row
        review_tracking.add_series_to_db(
            conn,
            'bump-cid',
            1,
            'Test series',
            'Author',
            'author@example.com',
            '2026-07-27T09:00:00+00:00',
            'm0@example.com',
            2,
        )
        return conn

    @staticmethod
    def _get_counts(conn: sqlite3.Connection) -> tuple[int, int]:
        row = conn.execute(
            'SELECT message_count, seen_message_count FROM series'
            ' WHERE change_id = ? AND revision = ?',
            ('bump-cid', 1),
        ).fetchone()
        return row['message_count'], row['seen_message_count']

    def test_first_fetch_ignores_bump(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = self._setup_series('bump-first')
        review_tracking.update_message_count_from_msgs(
            conn, 'bump-cid', 1, self._make_msgs(3), seen_bump=5
        )
        assert self._get_counts(conn) == (3, 3)
        conn.close()

    @pytest.mark.parametrize(
        'second_n,bump,expected',
        [
            pytest.param(5, 1, (5, 4), id='bump_advances_seen'),
            pytest.param(5, 0, (5, 3), id='no_bump_keeps_seen'),
            pytest.param(4, 10, (4, 4), id='bump_clamped_to_count'),
        ],
    )
    def test_seen_bump_after_growth(
        self, second_n: int, bump: int, expected: Tuple[int, int]
    ) -> None:
        """Verify seen_bump advances, is skipped when absent, and is clamped."""
        conn = self._setup_series('bump-grow')
        review_tracking.update_message_count_from_msgs(
            conn, 'bump-cid', 1, self._make_msgs(3)
        )
        review_tracking.update_message_count_from_msgs(
            conn, 'bump-cid', 1, self._make_msgs(second_n), seen_bump=bump
        )
        assert self._get_counts(conn) == expected
        conn.close()

    def test_unchanged_count_no_write(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = self._setup_series('bump-same')
        review_tracking.update_message_count_from_msgs(
            conn, 'bump-cid', 1, self._make_msgs(3)
        )
        changed = review_tracking.update_message_count_from_msgs(
            conn, 'bump-cid', 1, self._make_msgs(3), seen_bump=2
        )
        assert changed is False
        assert self._get_counts(conn) == (3, 3)
        conn.close()


class TestFindTrackedChangeId:
    """Tests for find_tracked_change_id()."""

    def _seed(self, conn: sqlite3.Connection) -> None:
        review_tracking.add_series_to_db(
            conn,
            'cid-forget',
            2,
            'Subject',
            'Author',
            'a@example.com',
            '2026-07-01T10:00:00+00:00',
            'primary-v2@example.com',
            2,
        )
        review_tracking.add_revision(conn, 'cid-forget', 3, 'linked-v3@example.com')
        _insert_patches(
            conn, 'cid-forget', 2, ['p1-v2@example.com', 'p2-v2@example.com']
        )

    @pytest.mark.parametrize(
        'query,expected',
        [
            pytest.param('cid-forget', 'cid-forget', id='by_change_id'),
            pytest.param(
                'primary-v2@example.com', 'cid-forget', id='by_series_message_id'
            ),
            pytest.param(
                'linked-v3@example.com', 'cid-forget', id='by_revision_message_id'
            ),
            pytest.param('p2-v2@example.com', 'cid-forget', id='by_patch_message_id'),
            pytest.param('nope@example.com', None, id='no_match'),
            pytest.param('', None, id='empty_query'),
        ],
    )
    def test_find_tracked_change_id(self, query: str, expected: Optional[str]) -> None:
        """Verify change-id, series, revision and patch msgids all resolve."""
        conn = review_tracking.init_db('ftci')
        self._seed(conn)
        assert review_tracking.find_tracked_change_id(conn, query) == expected
        conn.close()


class TestCmdForget:
    """Tests for cmd_forget()."""

    def _enroll_and_seed(self, gitdir: str, identifier: str) -> None:
        cmdargs = argparse.Namespace(repo_path=gitdir, identifier=identifier)
        review_tracking.cmd_enroll(cmdargs)
        conn = review_tracking.get_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            'cid-gone',
            1,
            'Archived series',
            'Mark',
            'mark@example.com',
            '2026-06-01T10:00:00+00:00',
            'gone-v1@example.com',
            3,
        )
        conn.execute(
            "UPDATE series SET status = 'archived' WHERE change_id = 'cid-gone'"
        )
        review_tracking.add_revision(conn, 'cid-gone', 1, 'gone-v1@example.com')
        review_tracking.add_revision(conn, 'cid-gone', 2, 'gone-v2@example.com')
        _insert_patches(conn, 'cid-gone', 1, ['gone-p1@example.com'])
        review_tracking.add_series_to_db(
            conn,
            'cid-keep',
            1,
            'Unrelated series',
            'Other',
            'other@example.com',
            '2026-06-02T10:00:00+00:00',
            'keep-v1@example.com',
            1,
        )
        conn.commit()
        conn.close()

    def _rows_left(self, identifier: str, change_id: str) -> Dict[str, int]:
        conn = review_tracking.get_db(identifier)
        counts = {}
        for table in ('series', 'revisions', 'series_patches'):
            counts[table] = conn.execute(
                f'SELECT COUNT(*) FROM {table} WHERE change_id = ?', (change_id,)
            ).fetchone()[0]
        conn.close()
        return counts

    def test_forget_confirmed(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Confirming erases every record of the series, and only that one."""
        self._enroll_and_seed(gitdir, 'forget-yes')
        monkeypatch.setattr('builtins.input', lambda _prompt: 'y')
        cmdargs = argparse.Namespace(
            series_id='gone-v2@example.com', identifier='forget-yes'
        )
        review_tracking.cmd_forget(cmdargs)
        assert self._rows_left('forget-yes', 'cid-gone') == {
            'series': 0,
            'revisions': 0,
            'series_patches': 0,
        }
        assert self._rows_left('forget-yes', 'cid-keep')['series'] == 1

    def test_forget_declined(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Declining the confirmation leaves everything in place."""
        self._enroll_and_seed(gitdir, 'forget-no')
        monkeypatch.setattr('builtins.input', lambda _prompt: 'n')
        cmdargs = argparse.Namespace(series_id='cid-gone', identifier='forget-no')
        with pytest.raises(SystemExit) as excinfo:
            review_tracking.cmd_forget(cmdargs)
        assert excinfo.value.code == 0
        assert self._rows_left('forget-no', 'cid-gone') == {
            'series': 1,
            'revisions': 2,
            'series_patches': 1,
        }

    def test_forget_no_match(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unknown identifier fails without asking for confirmation."""
        self._enroll_and_seed(gitdir, 'forget-miss')

        def _no_input(_prompt: str) -> str:
            raise AssertionError('confirmation must not be requested')

        monkeypatch.setattr('builtins.input', _no_input)
        cmdargs = argparse.Namespace(
            series_id='unknown@example.com', identifier='forget-miss'
        )
        with pytest.raises(SystemExit) as excinfo:
            review_tracking.cmd_forget(cmdargs)
        assert excinfo.value.code == 1

    def test_forget_deletes_review_branch(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A leftover review branch is deleted along with the records."""
        self._enroll_and_seed(gitdir, 'forget-branch')
        ecode, _ = b4.git_run_command(gitdir, ['branch', 'b4/review/cid-gone'])
        assert ecode == 0
        monkeypatch.setattr('builtins.input', lambda _prompt: 'yes')
        cmdargs = argparse.Namespace(
            series_id='gone-v1@example.com', identifier='forget-branch'
        )
        review_tracking.cmd_forget(cmdargs)
        assert not b4.git_branch_exists(gitdir, 'b4/review/cid-gone')
        assert self._rows_left('forget-branch', 'cid-gone')['series'] == 0

    def test_forget_refuses_checked_out_branch(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The review branch being checked out aborts before confirmation."""
        self._enroll_and_seed(gitdir, 'forget-checkedout')
        ecode, _ = b4.git_run_command(gitdir, ['checkout', '-b', 'b4/review/cid-gone'])
        assert ecode == 0

        def _no_input(_prompt: str) -> str:
            raise AssertionError('confirmation must not be requested')

        monkeypatch.setattr('builtins.input', _no_input)
        cmdargs = argparse.Namespace(
            series_id='cid-gone', identifier='forget-checkedout'
        )
        with pytest.raises(SystemExit) as excinfo:
            review_tracking.cmd_forget(cmdargs)
        assert excinfo.value.code == 1
        assert self._rows_left('forget-checkedout', 'cid-gone')['series'] == 1

    def test_forget_requires_a_series_argument(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The series has to be named on the command line, never on stdin.

        "b4 review track" accepts a piped message, but forget asks for a
        confirmation on that same stdin, so a piped run could never be
        answered.  The parser refuses before anything looks at the pipe.
        """
        piped = io.TextIOWrapper(io.BytesIO(b'Message-ID: <gone-v1@example.com>\n\n'))
        monkeypatch.setattr('sys.stdin', piped)

        with pytest.raises(SystemExit) as excinfo:
            _parse_b4_args(['review', 'forget'])

        assert excinfo.value.code == 2
        assert piped.tell() == 0

    def test_forget_without_an_answer_forgets_nothing(
        self,
        gitdir: str,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A prompt that hits end-of-file is a refusal, not a traceback.

        input() is deliberately not mocked: the point is what happens when
        stdin really has nothing to give, as with "< /dev/null".
        """
        self._enroll_and_seed(gitdir, 'forget-eof')
        monkeypatch.setattr('sys.stdin', io.TextIOWrapper(io.BytesIO(b'')))
        cmdargs = argparse.Namespace(series_id='cid-gone', identifier='forget-eof')

        with caplog.at_level(logging.CRITICAL, logger='b4'):
            with pytest.raises(SystemExit) as excinfo:
                review_tracking.cmd_forget(cmdargs)

        assert excinfo.value.code == 1
        assert 'nothing forgotten' in caplog.text
        assert self._rows_left('forget-eof', 'cid-gone')['series'] == 1


class TestUpdateSkipsCheckedOutBranch:
    """update_series_tracking leaves a checked-out review branch alone."""

    def _tracking_data(self, change_id: str) -> Dict[str, Any]:
        return make_tracking_data(change_id, identifier='co-test', subject='Test')

    def _run_update(self, gitdir: str, change_id: str) -> Dict[str, Any]:
        conn = review_tracking.init_db('co-test')
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'Test',
            'Author',
            'a@example.com',
            '2026-07-01T00:00:00+00:00',
            'cover@example.com',
            1,
        )
        review_tracking.update_series_status(conn, change_id, 'reviewing')
        conn.close()

        msgs = [_make_test_msg('cover@example.com')]
        mock_lmbx = mock.Mock()
        mock_lmbx.series = {}
        mock_lmbx.covers = {}
        # get_series returning None makes the branch-update section fail
        # with a recognizable error — a sentinel showing it was entered.
        mock_lmbx.get_series.return_value = None

        series_dict: Dict[str, Any] = {
            'change_id': change_id,
            'revision': 1,
            'status': 'reviewing',
            'message_id': 'cover@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=msgs),
            mock.patch('b4.LoreMailbox', return_value=mock_lmbx),
        ):
            return b4.review.update_series_tracking(
                series_dict, 'co-test', 'https://example.com/%s', topdir=gitdir
            )

    def test_checked_out_branch_left_alone(self, gitdir: str) -> None:
        """A checked-out branch is skipped: flag set, tip untouched."""
        change_id = 'co-checkedout'
        branch = create_review_branch(
            gitdir, change_id, tracking_data=self._tracking_data(change_id)
        )
        ecode, _ = b4.git_run_command(gitdir, ['checkout', branch])
        assert ecode == 0
        ecode, tip_before = b4.git_run_command(gitdir, ['rev-parse', branch])
        assert ecode == 0

        result = self._run_update(gitdir, change_id)

        assert result.get('checked_out') is True
        assert result.get('error') is None
        ecode, tip_after = b4.git_run_command(gitdir, ['rev-parse', branch])
        assert ecode == 0
        assert tip_after == tip_before
        # DB-side maintenance still ran
        assert result.get('counts_updated') is True

    def test_parked_branch_still_updated(self, gitdir: str) -> None:
        """Control: with the branch not checked out the section is entered
        (and fails on the mocked-away series — the sentinel error)."""
        change_id = 'co-parked'
        create_review_branch(
            gitdir, change_id, tracking_data=self._tracking_data(change_id)
        )

        result = self._run_update(gitdir, change_id)

        assert result.get('checked_out') is None
        assert result.get('error') == 'Could not find series v1 in retrieved messages'


class TestThreadCacheOnCheckedOutBranch:
    """The cached thread never rewrites a checked-out branch, and catches up later.

    The review TUI reads the cached thread instead of asking lore, so a
    write skipped while the branch was checked out must still happen once
    it no longer is, even if no new message has arrived since.
    """

    IDENT = 'thread-cache-test'

    def _update(self, gitdir: str, change_id: str, msgs: List[EmailMessage]) -> None:
        series = {
            'change_id': change_id,
            'revision': 1,
            'status': 'accepted',
            'message_id': f'{change_id}-v1-p0@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=msgs),
            mock.patch('b4.review._review.check_series_attestation', return_value=None),
        ):
            b4.review.update_series_tracking(
                series, self.IDENT, 'https://example.com/%s', topdir=gitdir
            )

    def _cached_msgids(self, gitdir: str, branch: str) -> List[str]:
        _cover, tracking = b4.review.load_tracking(gitdir, branch)
        mbox = review_tracking.get_thread_mbox(
            gitdir, tracking['series']['thread-blob']
        )
        assert mbox is not None
        return sorted(
            str(b4.LoreMessage.get_clean_msgid(m))
            for m in liblore.utils.split_mbox(mbox)
        )

    def test_checked_out_branch_keeps_its_tip_and_catches_up(self, gitdir: str) -> None:
        change_id = 'thread-cache'
        msgs = series_msgs(change_id, AUTHOR, 1, 2, cover=True)
        conn = review_tracking.init_db(self.IDENT)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'Test',
            'Author',
            'author@example.com',
            '2026-03-19T00:00:00+00:00',
            f'{change_id}-v1-p0@example.com',
            2,
        )
        conn.close()
        branch = create_review_branch(
            gitdir, change_id, tracking_data=make_tracking_data(change_id)
        )
        self._update(gitdir, change_id, msgs[:2])
        assert len(self._cached_msgids(gitdir, branch)) == 2

        ecode, _out = b4.git_run_command(gitdir, ['checkout', '-q', branch])
        assert ecode == 0
        tip = b4.git_revparse_obj(branch, gitdir)
        self._update(gitdir, change_id, msgs)
        assert b4.git_revparse_obj(branch, gitdir) == tip

        ecode, _out = b4.git_run_command(gitdir, ['checkout', '-q', 'master'])
        assert ecode == 0
        self._update(gitdir, change_id, msgs)
        assert len(self._cached_msgids(gitdir, branch)) == 3


class TestOwnRepliesAreCountedReadOnce:
    """A reply the maintainer sent never hides a later reply from someone else.

    The maintainer's own messages count as read when they first show up in
    the thread. That must happen once per message, however many updates
    see it, or the unread badge stays dark for the next real reply. A
    checked-out review branch matters here because its cached thread is
    not refreshed, so it cannot tell which messages an update already saw.
    """

    IDENT = 'own-replies-test'
    ME = 'maint@example.com'

    def _update(self, gitdir: str, change_id: str, msgs: List[EmailMessage]) -> None:
        series = {
            'change_id': change_id,
            'revision': 1,
            'status': 'reviewing',
            'message_id': f'{change_id}-v1-p0@example.com',
        }
        with (
            mock.patch('b4.review._review.retrieve_series_messages', return_value=msgs),
            mock.patch('b4.review._review.check_series_attestation', return_value=None),
            mock.patch('b4.get_mailfrom', return_value=('Maint', self.ME)),
        ):
            b4.review.update_series_tracking(
                series, self.IDENT, 'https://example.com/%s', topdir=gitdir
            )

    def _unread(self, change_id: str) -> int:
        conn = review_tracking.get_db(self.IDENT)
        row = conn.execute(
            'SELECT message_count, seen_message_count FROM series WHERE change_id = ?',
            (change_id,),
        ).fetchone()
        conn.close()
        return int(row['message_count'] - row['seen_message_count'])

    @pytest.mark.parametrize('checked_out', [False, True])
    def test_reply_after_own_reply_is_unread(
        self, gitdir: str, checked_out: bool
    ) -> None:
        change_id = 'own-replies'
        root = f'{change_id}-v1-p0@example.com'
        msgs = series_msgs(change_id, AUTHOR, 1, 2, cover=True)
        mine = make_msg(
            'mine@example.com',
            'Re: v1',
            from_addr=f'Maint <{self.ME}>',
            in_reply_to=root,
        )
        theirs = make_msg('theirs@example.com', 'Re: v1', in_reply_to=root)
        conn = review_tracking.init_db(self.IDENT)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'Test',
            'Author',
            'author@example.com',
            '2026-03-19T00:00:00+00:00',
            root,
            2,
        )
        conn.close()
        branch = create_review_branch(
            gitdir, change_id, tracking_data=make_tracking_data(change_id)
        )
        self._update(gitdir, change_id, msgs)
        if checked_out:
            ecode, _out = b4.git_run_command(gitdir, ['checkout', '-q', branch])
            assert ecode == 0

        self._update(gitdir, change_id, msgs + [mine])
        assert self._unread(change_id) == 0
        self._update(gitdir, change_id, msgs + [mine, theirs])
        assert self._unread(change_id) == 1


class TestAutoWakeSkipsCheckedOutBranch:
    """auto_wake_snoozed defers waking a checked-out review branch."""

    def _seed_snoozed(self, gitdir: str, identifier: str, change_id: str) -> str:
        branch = create_review_branch(
            gitdir,
            change_id,
            identifier=identifier,
            status='snoozed',
            subject='Test',
            series_extra={'snoozed': {'previous_state': 'replied'}},
        )
        conn = review_tracking.init_db(identifier)
        review_tracking.add_series_to_db(
            conn,
            change_id,
            1,
            'Test',
            'Author',
            'a@example.com',
            '2026-07-01T00:00:00+00:00',
            'cover@example.com',
            1,
        )
        review_tracking.snooze_series(conn, change_id, '2020-01-01')
        conn.close()
        return branch

    def _status(self, identifier: str, change_id: str) -> str:
        conn = review_tracking.get_db(identifier)
        row = conn.execute(
            'SELECT status FROM series WHERE change_id = ?', (change_id,)
        ).fetchone()
        conn.close()
        return str(row[0])

    def test_wake_deferred_while_checked_out(self, gitdir: str) -> None:
        identifier = 'wake-co-test'
        change_id = 'wake-co'
        branch = self._seed_snoozed(gitdir, identifier, change_id)
        ecode, _ = b4.git_run_command(gitdir, ['checkout', branch])
        assert ecode == 0
        ecode, tip_before = b4.git_run_command(gitdir, ['rev-parse', branch])
        assert ecode == 0

        woken = review_tracking.auto_wake_snoozed(identifier, gitdir)

        assert woken == 0
        assert self._status(identifier, change_id) == 'snoozed'
        ecode, tip_after = b4.git_run_command(gitdir, ['rev-parse', branch])
        assert tip_after == tip_before

        # Once the maintainer moves away, the next sweep wakes it up.
        ecode, _ = b4.git_run_command(gitdir, ['checkout', 'master'])
        assert ecode == 0
        woken = review_tracking.auto_wake_snoozed(identifier, gitdir)
        assert woken == 1
        assert self._status(identifier, change_id) == 'replied'


class TestCmdTrackRetrievalFailure:
    """A LookupError from the retrieval becomes one CRITICAL line and exit 1."""

    @staticmethod
    def _cmdargs(identifier: str) -> argparse.Namespace:
        return _track_cmdargs(identifier, series_id='wanted@example.com')

    def test_offline_retrieval_is_reported_not_raised(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """conftest pins b4.can_network off, as --offline-mode does."""
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='track-offline')
        )

        with caplog.at_level(logging.CRITICAL, logger='b4'):
            with pytest.raises(SystemExit) as excinfo:
                review_tracking.cmd_track(self._cmdargs('track-offline'))

        assert excinfo.value.code == 1
        assert (
            'CRITICAL: Cannot retrieve threads from remote in offline mode'
            in caplog.text
        )

    def test_the_retrievals_own_words_reach_the_user(
        self, gitdir: str, tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Whatever the retrieval named is what the user is told.

        retrieve_messages() raises a LookupError per reason it can have --
        a mailbox that is not there, a message-id missing from the one that
        is -- and the handler must pass that text through rather than
        substitute a report of its own.
        """
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='track-nombox')
        )
        missing = tmp_path / 'nonexistent.mbox'

        with mock.patch(
            'b4.retrieve_messages',
            side_effect=LookupError(f'Mailbox {missing} does not exist'),
        ):
            with caplog.at_level(logging.CRITICAL, logger='b4'):
                with pytest.raises(SystemExit) as excinfo:
                    review_tracking.cmd_track(self._cmdargs('track-nombox'))

        assert excinfo.value.code == 1
        assert f'CRITICAL: Mailbox {missing} does not exist' in caplog.text

    def test_the_sigint_handler_is_still_restored(self, gitdir: str) -> None:
        """The finally: clause has to run on this exit path too.

        cmd_track installs a SIGINT handler that cancels the in-flight lore
        request; leaving it behind would have the next Ctrl-C in the process
        cancel a request that is no longer running.
        """
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='track-sigint')
        )
        before = signal.getsignal(signal.SIGINT)

        with pytest.raises(SystemExit):
            review_tracking.cmd_track(self._cmdargs('track-sigint'))

        assert signal.getsignal(signal.SIGINT) is before

    def test_unrelated_exceptions_still_propagate(self, gitdir: str) -> None:
        """Only LookupError is turned into an exit; nothing else is swallowed."""
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='track-propagate')
        )

        with mock.patch(
            'b4.retrieve_messages', side_effect=RuntimeError('something else')
        ):
            with pytest.raises(RuntimeError, match='something else'):
                review_tracking.cmd_track(self._cmdargs('track-propagate'))

    def test_a_lookup_error_past_the_retrieval_still_propagates(
        self, gitdir: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyError and IndexError are LookupErrors too, and past the
        retrieval they are bugs that want their traceback.

        get_extra_series() reads getaddresses(...)[0][1] off the base message,
        so a message with no From: raises IndexError from inside the block a
        handler around the whole retrieval would have turned into "CRITICAL:
        list index out of range" and exit 1.
        """
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='track-lookup')
        )
        monkeypatch.setattr(b4, 'can_network', True)
        msgs = series_msgs('lookup', AUTHOR, 1, 2)

        with (
            mock.patch(
                'b4.retrieve_messages', return_value=('lookup-v1-p1@example.com', msgs)
            ),
            mock.patch(
                'b4.mbox.get_extra_series',
                side_effect=IndexError('list index out of range'),
            ),
        ):
            with pytest.raises(IndexError, match='list index out of range'):
                review_tracking.cmd_track(self._cmdargs('track-lookup'))


class TestGetCurrentRevisionState:
    """Layer 1: which of a series' per-revision rows stands for the series."""

    @staticmethod
    def _seed(
        identifier: str, rows: list[tuple[int, str | None]]
    ) -> sqlite3.Connection:
        """Insert (revision, status) rows for 'cid' in the order given."""
        review_tracking.init_db(identifier).close()
        conn = review_tracking.get_db(identifier)
        for revision, status in rows:
            conn.execute(
                'INSERT INTO series (change_id, revision, status) VALUES (?, ?, ?)',
                ('cid', revision, status),
            )
        conn.commit()
        return conn

    def test_live_revision_wins_over_an_archived_one(self) -> None:
        """The archived leftover of an upgrade never speaks for the series."""
        conn = self._seed('state-live', [(2, 'archived'), (3, 'reviewing')])
        assert review_tracking.get_current_revision_state(conn, 'cid') == (
            'reviewing',
            3,
        )
        conn.close()

    def test_live_revision_wins_even_when_it_is_the_older_one(self) -> None:
        """Highest live, not highest revision: v3 can be abandoned before v2."""
        conn = self._seed('state-older', [(2, 'reviewing'), (3, 'archived')])
        assert review_tracking.get_current_revision_state(conn, 'cid') == (
            'reviewing',
            2,
        )
        conn.close()

    def test_newest_of_several_live_revisions_wins(self) -> None:
        """Among live rows the newest revision is the one being worked on."""
        conn = self._seed('state-newest', [(2, 'reviewing'), (3, 'replied')])
        assert review_tracking.get_current_revision_state(conn, 'cid') == ('replied', 3)
        conn.close()

    def test_snoozed_counts_as_live(self) -> None:
        """The TUI hides only archived rows, so a snoozed series is still shown."""
        conn = self._seed('state-snoozed', [(2, 'archived'), (3, 'snoozed')])
        assert review_tracking.get_current_revision_state(conn, 'cid') == ('snoozed', 3)
        conn.close()

    def test_newest_archived_stands_in_when_all_are_archived(self) -> None:
        """A wholly archived series is described by its last revision."""
        conn = self._seed('state-dead', [(2, 'archived'), (3, 'archived')])
        assert review_tracking.get_current_revision_state(conn, 'cid') == (
            'archived',
            3,
        )
        conn.close()

    def test_null_status_reads_as_new_and_counts_as_live(self) -> None:
        """A row with no status is not archived, and reports the column default."""
        conn = self._seed('state-null', [(2, 'archived'), (3, None)])
        assert review_tracking.get_current_revision_state(conn, 'cid') == ('new', 3)
        conn.close()

    def test_untracked_change_id_is_unknown(self) -> None:
        """No rows at all: the caller gets the placeholder, not a crash."""
        conn = self._seed('state-none', [])
        assert review_tracking.get_current_revision_state(conn, 'other') == (
            'unknown',
            0,
        )
        conn.close()


class TestCmdTrackAlreadyTrackedState:
    """Re-tracking reports the live revision, not a superseded one.

    cmd_track used to describe whichever row an unordered lookup by
    change-id handed back, so a series under active review was announced as
    archived and offered "b4 review forget" -- which erases its rows and
    deletes its review branch.
    """

    CHANGE_ID = 'cid-state'

    @classmethod
    def _retrieved(cls, revision: int) -> mock.Mock:
        """A retrieved vN carrying the tracked change-id."""
        cover = mock.Mock(
            msgid=f'v{revision}-cover@example.com',
            full_subject=f'[PATCH v{revision} 0/2] thing',
        )
        p1 = mock.Mock(
            msgid=f'v{revision}-p1@example.com',
            full_subject=f'[PATCH v{revision} 1/2] thing: part 1',
        )
        lser = mock.Mock()
        lser.revision = revision
        lser.expected = 2
        lser.change_id = cls.CHANGE_ID
        lser.fromname = 'Author'
        lser.fromemail = 'author@example.com'
        lser.subject = 'thing'
        lser.fingerprint = f'fp-v{revision}'
        lser.has_cover = True
        lser.patches = [cover, p1, None]

        mbx = mock.Mock()
        mbx.series = {revision: lser}
        mbx.covers = {revision: cover}
        mbx.get_series.return_value = lser
        return mbx

    @classmethod
    def _seed_upgraded_series(
        cls, gitdir: str, identifier: str, v3_status: str
    ) -> None:
        """Leave rows (v2, archived) and (v3, *v3_status*), v2 inserted first.

        That is the order an upgrade leaves behind, and it makes the unordered
        lookup return the archived row deterministically: v2 is both the
        earlier rowid and the lower key in the UNIQUE (change_id, revision)
        index that serves the lookup.
        """
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier=identifier)
        )
        conn = review_tracking.get_db(identifier)
        for revision in (2, 3):
            review_tracking.add_series_to_db(
                conn,
                change_id=cls.CHANGE_ID,
                revision=revision,
                subject='thing',
                sender_name='Author',
                sender_email='author@example.com',
                sent_at='2026-03-09T00:00:00+00:00',
                message_id=f'v{revision}-cover@example.com',
                num_patches=2,
                fingerprint=f'fp-v{revision}',
            )
            review_tracking.add_revision(
                conn, cls.CHANGE_ID, revision, f'v{revision}-cover@example.com'
            )
        review_tracking.update_series_status(conn, cls.CHANGE_ID, v3_status, revision=3)
        review_tracking.update_series_status(
            conn, cls.CHANGE_ID, 'archived', revision=2
        )
        rows = conn.execute(
            'SELECT revision, status FROM series WHERE change_id = ?',
            (cls.CHANGE_ID,),
        ).fetchall()
        conn.close()
        # Guard the premise: the raw lookup really does hand back the v2 row.
        assert [(row[0], row[1]) for row in rows] == [(2, 'archived'), (3, v3_status)]

    @classmethod
    def _track(cls, identifier: str, revision: int) -> None:
        cmdargs = _track_cmdargs(identifier, series_id='thing@example.com')
        with (
            mock.patch('b4.retrieve_messages', return_value=(None, [mock.Mock()])),
            mock.patch('b4.LoreMailbox', return_value=cls._retrieved(revision)),
        ):
            review_tracking.cmd_track(cmdargs)

    def test_live_revision_is_reported_not_the_archived_leftover(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """v3 is under review, so re-tracking at v4 offers the TUI upgrade."""
        identifier = 'state-live-track'
        self._seed_upgraded_series(gitdir, identifier, 'reviewing')

        with caplog.at_level(logging.INFO, logger='b4'):
            self._track(identifier, revision=4)

        assert (
            f'Series already tracked as {self.CHANGE_ID} (status: reviewing, v3)'
            in caplog.text
        )
        assert 'Recorded new revision(s): v4' in caplog.text
        assert 'Upgrade the series in the review TUI' in caplog.text
        assert 'This series is archived' not in caplog.text
        assert 'review forget' not in caplog.text

    def test_wholly_archived_series_still_gets_the_forget_advice(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """With every revision archived the TUI shows nothing, so forget it."""
        identifier = 'state-dead-track'
        self._seed_upgraded_series(gitdir, identifier, 'archived')

        with caplog.at_level(logging.INFO, logger='b4'):
            self._track(identifier, revision=4)

        assert (
            f'Series already tracked as {self.CHANGE_ID} (status: archived, v3)'
            in caplog.text
        )
        assert 'This series is archived and not shown in the TUI.' in caplog.text
        assert f'Use "b4 review forget {self.CHANGE_ID}"' in caplog.text
        assert 'Upgrade the series in the review TUI' not in caplog.text

    @pytest.mark.parametrize(
        ('v3_status', 'advice', 'not_advice'),
        [
            pytest.param('reviewing', '"b4 review tui"', 'review forget', id='live'),
            pytest.param('archived', '"b4 review forget', 'review tui', id='archived'),
        ],
    )
    def test_no_new_revisions_reports_the_live_revision(
        self,
        gitdir: str,
        caplog: pytest.LogCaptureFixture,
        v3_status: str,
        advice: str,
        not_advice: str,
    ) -> None:
        """Re-tracking v3 refuses, naming the revision it already has.

        Forgetting deletes the review branch, so it is only offered for a
        series the TUI no longer shows; a live one is pointed at the TUI.
        """
        identifier = f'state-same-track-{v3_status}'
        self._seed_upgraded_series(gitdir, identifier, v3_status)

        with (
            caplog.at_level(logging.CRITICAL, logger='b4'),
            pytest.raises(SystemExit) as excinfo,
        ):
            self._track(identifier, revision=3)

        assert excinfo.value.code == 1
        assert (
            f'This series is already tracked (status: {v3_status}, v3)' in caplog.text
        )
        assert advice in caplog.text
        assert not_advice not in caplog.text


class TestCmdTrackRethreadOffline:
    """--rethread refuses in offline mode instead of querying lore.

    cmd_track calls b4.retrieve_rethreaded_messages() directly instead of
    going through retrieve_messages(), where the offline guard used to live,
    so "b4 --offline-mode review track --rethread" asked the list archive for
    every message-id on the command line.
    """

    def test_refuses_without_querying_lore(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='rt-offline')
        )
        cmdargs = _track_cmdargs(
            'rt-offline', rethread=['one@example.com', 'two@example.com']
        )

        with (
            mock.patch('b4.get_pi_thread_by_msgid') as mock_thread,
            mock.patch('b4.get_pi_search_results') as mock_search,
        ):
            with caplog.at_level(logging.CRITICAL, logger='b4'):
                with pytest.raises(SystemExit) as excinfo:
                    review_tracking.cmd_track(cmdargs)

        assert excinfo.value.code == 1
        assert 'offline mode' in caplog.text
        mock_thread.assert_not_called()
        mock_search.assert_not_called()
        conn = review_tracking.get_db('rt-offline')
        count = conn.execute('SELECT COUNT(*) FROM series').fetchone()[0]
        conn.close()
        assert count == 0


class TestRetrieveSeriesMessagesOffline:
    """A rethreaded series refuses offline instead of querying lore."""

    @staticmethod
    def _seed(identifier: str) -> Dict[str, Any]:
        """Track a rethreaded v6 whose three patches are stored individually."""
        conn = review_tracking.init_db(identifier)
        review_tracking.add_revision(
            conn, 'cid-rt', 6, 'rt-v6-p1@example.com', is_rethreaded=True
        )
        _insert_patches(conn, 'cid-rt', 6, ['rt-p1@q', 'rt-p2@q', 'rt-p3@q'])
        conn.close()
        return {
            'change_id': 'cid-rt',
            'revision': 6,
            'message_id': 'rt-v6-p1@example.com',
            'is_rethreaded': True,
        }

    def test_refuses_without_querying_lore(self) -> None:
        """Not one of the stored patches is fetched before the refusal."""
        series = self._seed('rt-offline-fetch')

        with mock.patch('b4.get_pi_thread_by_msgid') as mock_thread:
            with pytest.raises(
                LookupError, match='Cannot retrieve threads from remote in offline mode'
            ):
                b4.review.retrieve_series_messages(series, 'rt-offline-fetch')

        mock_thread.assert_not_called()

    def test_refusal_matches_the_normal_path_word_for_word(self) -> None:
        """Callers must not be able to tell the two paths apart.

        Nothing downstream should come to treat an offline rethreaded series
        as a different kind of failure from an offline ordinary one, and the
        cheapest way to keep that true is to say the same thing on both.
        """
        series = self._seed('rt-offline-same')
        seen: List[str] = []

        for is_rethreaded in (True, False):
            with pytest.raises(LookupError) as exc_info:
                b4.review.retrieve_series_messages(
                    {**series, 'is_rethreaded': is_rethreaded}, 'rt-offline-same'
                )
            seen.append(str(exc_info.value))

        assert seen == ['Cannot retrieve threads from remote in offline mode'] * 2


def _parse_b4_args(argv: List[str]) -> argparse.Namespace:
    """Parse *argv* with the real b4 parser.

    b4.command is imported here rather than at module scope so the whole CLI
    is only built for the handful of tests that need it.
    """
    import b4.command

    parser = b4.command.setup_parser()
    return parser.parse_args(argv)


class TestCmdTrackHonoursNoStdin:
    """--no-stdin has to stop cmd_track's own look at stdin as well.

    b4.get_msgid() consults cmdargs.no_stdin, but cmd_track reaches for a
    series identifier on stdin itself, well before the retrieval gets that
    far.  Ungated, "cat something | b4 --no-stdin review track" ate the pipe
    the caller had asked it to leave alone.
    """

    def test_no_stdin_leaves_the_pipe_alone(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='nostdin-gate')
        )
        cmdargs = _parse_b4_args(
            ['--no-stdin', 'review', 'track', '-i', 'nostdin-gate']
        )

        with mock.patch(
            'b4.get_msgid_from_stdin', return_value='piped@example.com'
        ) as mock_stdin:
            with caplog.at_level(logging.CRITICAL, logger='b4'):
                with pytest.raises(SystemExit) as excinfo:
                    review_tracking.cmd_track(cmdargs)

        mock_stdin.assert_not_called()
        assert excinfo.value.code == 1
        assert 'No series identifier provided' in caplog.text

    def test_a_hand_assembled_namespace_leaves_the_pipe_alone(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A namespace without no_stdin defaults to True here too."""
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='nostdin-gate-default')
        )
        cmdargs = _track_cmdargs('nostdin-gate-default')
        delattr(cmdargs, 'no_stdin')

        with mock.patch(
            'b4.get_msgid_from_stdin', return_value='piped@example.com'
        ) as mock_stdin:
            with caplog.at_level(logging.CRITICAL, logger='b4'):
                with pytest.raises(SystemExit) as excinfo:
                    review_tracking.cmd_track(cmdargs)

        mock_stdin.assert_not_called()
        assert excinfo.value.code == 1
        assert 'No series identifier provided' in caplog.text

    def test_stdin_is_still_read_without_no_stdin(
        self, gitdir: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The gate must not cost the piped-message workflow its input."""
        review_tracking.cmd_enroll(
            argparse.Namespace(repo_path=gitdir, identifier='nostdin-open')
        )
        cmdargs = _parse_b4_args(['review', 'track', '-i', 'nostdin-open'])

        with mock.patch(
            'b4.get_msgid_from_stdin', return_value='piped@example.com'
        ) as mock_stdin:
            with caplog.at_level(logging.INFO, logger='b4'):
                with pytest.raises(SystemExit) as excinfo:
                    review_tracking.cmd_track(cmdargs)

        mock_stdin.assert_called_once()
        assert excinfo.value.code == 1
        assert 'Retrieving series: piped@example.com' in caplog.text


class TestParseFollowupComments:
    """_parse_msgs_to_followup_comments() feeds both the TUI and the agent's
    thread context, so it must see every reply and say what it replies to."""

    def _parse(self) -> Dict[int, List[Dict[str, Any]]]:
        return review_tracking._parse_msgs_to_followup_comments(
            followup_thread('p1@x'), None, [{'header-info': {'msgid': 'p1@x'}}]
        )

    @pytest.mark.parametrize(
        'msgid,expected',
        [
            # Its quoted diff is the additional patch's, not the series
            # patch's it is filed under, so it must not become inline
            # comments on the series patch.
            pytest.param('on-alt@x', True, id='reply-to-additional-patch'),
            pytest.param('on-p1@x', False, id='reply-to-series-patch'),
        ],
    )
    def test_replies_to_diff_marked(self, msgid: str, expected: bool) -> None:
        entry = next(e for e in self._parse()[1] if e['msgid'] == msgid)
        assert entry.get('replies-to-diff') is expected

    def test_reply_without_re_prefix_included(self) -> None:
        assert 'no-re@x' in [e['msgid'] for e in self._parse()[1]]

    def test_entries_carry_their_message(self) -> None:
        """The TUI replies to a follow-up through its LoreMessage."""
        for entry in self._parse()[1]:
            assert entry['lmsg'].msgid == entry['msgid']

    @pytest.mark.parametrize(
        'replies,depth',
        [
            pytest.param(['late@x'], 0, id='missing-parent'),
            pytest.param(['mid@x', 'late@x'], 1, id='missing-grandparent'),
        ],
    )
    def test_reply_below_missing_message_is_filed(
        self, replies: List[str], depth: int
    ) -> None:
        """A reply below a message that is missing from the archive still
        lands under its patch, because its References header bridges the gap.

        on-p1@x is dropped from the thread, and each of *replies* answers
        the one before it. The missing message does not count for depth.
        """
        msgs = [m for m in followup_thread('p1@x') if m['Message-Id'] != '<on-p1@x>']
        chain = ['p1@x', 'on-p1@x']
        for i, msgid in enumerate(replies):
            msgs.append(
                make_msg(
                    msgid,
                    'Re: [PATCH] foo: fix bar',
                    from_addr='Rev <rev@example.com>',
                    in_reply_to=chain[-1],
                    references=' '.join(f'<{m}>' for m in chain),
                    date=f'Mon, 23 Mar 2026 17:0{i}:00 +0000',
                    body=f'Reply {i}.\n',
                )
            )
            chain.append(msgid)
        comments = review_tracking._parse_msgs_to_followup_comments(
            msgs, None, [{'header-info': {'msgid': 'p1@x'}}]
        )
        entries = {e['msgid']: e for e in comments.get(1, [])}
        assert 'late@x' in entries
        assert entries['late@x']['depth'] == depth


class TestLatePatchesCount:
    """The number of patches that reached lore after the review branch was
    created is kept with the series, for the tracking list to show."""

    def test_count_is_stored_with_the_series(self) -> None:
        seed_db('late-count', [{'change_id': 'late-1'}, {'change_id': 'whole-1'}])

        review_tracking.set_late_patches('late-count', 'late-1', 1, 2)

        rows = review_tracking.get_all_tracked_series('late-count')
        assert {r['change_id']: r['late_patches'] for r in rows} == {
            'late-1': 2,
            'whole-1': 0,
        }

    def test_same_count_does_not_touch_the_database(self) -> None:
        """The tracking list reloads when the database file changes, and
        every update of every series records its count."""
        seed_db('late-same', [{'change_id': 'late-1'}])
        review_tracking.set_late_patches('late-same', 'late-1', 1, 2)
        db_path = review_tracking.get_db_path('late-same')
        os.utime(db_path, (1, 1))

        review_tracking.set_late_patches('late-same', 'late-1', 1, 2)

        assert os.path.getmtime(db_path) == 1

    def test_older_database_gets_the_column(self) -> None:
        seed_db('late-older', [{'change_id': 'late-1'}])
        raw = sqlite3.connect(review_tracking.get_db_path('late-older'))
        raw.execute('ALTER TABLE series DROP COLUMN late_patches')
        raw.execute('UPDATE schema_version SET version = 11')
        raw.commit()
        raw.close()

        rows = review_tracking.get_all_tracked_series('late-older')

        assert [r['late_patches'] for r in rows] == [0]
