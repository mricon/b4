#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Unit tests for b4 bugs helpers.

Tests the pure-logic functions in _import.py and _tui.py that don't
need Textual, git-bug, or network access, plus one Textual-driven
test of bug-list scroll preservation (with a stubbed repo, so still
no git-bug or network).
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, cast
from unittest import mock

import pytest

import b4.bugs

pytest.importorskip('textual')

# Not importorskip('ezgb'): the ezgb submodule directory in a b4 checkout
# shadows the real package as an empty namespace package, so a bare import
# succeeds even when the optional [bugs] extra is not installed.
if not b4.bugs.has_ezgb():
    pytest.skip('needs the optional [bugs] extra', allow_module_level=True)

from b4.bugs import bug_last_activity
from b4.bugs._import import (
    format_comment,
    is_comment_removed,
    make_tombstone,
    parse_comment_header,
    parse_comment_msgid,
)
from b4.bugs._tui import (
    BugDetailScreen,
    BugListApp,
    ImportScreen,
    UpdateBugsScreen,
    _bug_lifecycle,
    _bug_tier,
    _relative_time,
    build_label_text,
    label_color,
)
from ezgb import Bug, BugSummary, Comment, GitBugRepo, Identity, Status

from .helpers.mail import make_msg

# ---------------------------------------------------------------------------
# Helpers -- factory functions for real Bug and BugSummary objects
# ---------------------------------------------------------------------------

_EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
_IDENTITY = Identity(id='test', name='Test', email='test@test.com', login='')


def make_bug(
    *,
    status: Status = Status.OPEN,
    labels: Set[str] | None = None,
    comments: list[Comment] | None = None,
    created_at: datetime | None = None,
    title: str = '',
) -> Bug:
    return Bug(
        id='deadbeef' * 8,
        title=title,
        status=status,
        creator=_IDENTITY,
        created_at=created_at or _EPOCH,
        labels=labels or set(),
        comments=comments or [],
    )


def make_comment(created_at: datetime) -> Comment:
    return Comment(
        id='c0ffee' * 11,
        author=_IDENTITY,
        text='',
        created_at=created_at,
        count=0,
        attachment_ids=[],
    )


def make_summary(
    *,
    status: Status = Status.OPEN,
    labels: frozenset[str] | None = None,
    edited_at: datetime | None = None,
    created_at: datetime | None = None,
    title: str = '',
    comment_count: int = 0,
    author_name: str = '',
    bug_id: str | None = None,
) -> BugSummary:
    return BugSummary(
        id=bug_id or 'deadbeef' * 8,
        title=title,
        status=status,
        creator_id='test',
        created_at=created_at or _EPOCH,
        labels=labels or frozenset(),
        comment_count=comment_count,
        author_name=author_name,
        edited_at=edited_at or _EPOCH,
    )


# ===========================================================================
# _import.py tests
# ===========================================================================


class TestParseCommentHeader:
    """parse_comment_header() reads only the header block of a comment."""

    @pytest.mark.parametrize(
        'text,header,expected',
        [
            pytest.param(
                'From: Alice <alice@example.com>\nDate: Mon, 1 Jan 2026\n\nBody',
                'From',
                'Alice <alice@example.com>',
                id='from',
            ),
            pytest.param(
                'Message-ID: <abc@example.com>\n\nBody',
                'Message-ID',
                '<abc@example.com>',
                id='message-id',
            ),
            pytest.param(
                'message-id: <abc@example.com>\n\nBody',
                'Message-ID',
                '<abc@example.com>',
                id='case-insensitive',
            ),
            pytest.param('From: Alice\n\nBody', 'Date', None, id='missing'),
            # A header-like line in the body must not be picked up.
            pytest.param(
                'From: Alice\n\nMessage-ID: <fake@body>',
                'Message-ID',
                None,
                id='not-in-body',
            ),
            pytest.param('', 'From', None, id='empty-text'),
            pytest.param('From: Alice', 'From', 'Alice', id='no-body-separator'),
        ],
    )
    def test_parse(self, text: str, header: str, expected: Optional[str]) -> None:
        assert parse_comment_header(text, header) == expected


class TestParseCommentMsgid:
    @pytest.mark.parametrize(
        'text,expected',
        [
            pytest.param(
                'Message-ID: <abc@example.com>\n\nBody',
                'abc@example.com',
                id='strips-angle-brackets',
            ),
            pytest.param('From: Alice\n\nBody', None, id='missing'),
        ],
    )
    def test_parse(self, text: str, expected: Optional[str]) -> None:
        """The message-id comes back bare, as the import dedup compares it."""
        assert parse_comment_msgid(text) == expected


class TestIsCommentRemoved:
    @pytest.mark.parametrize(
        'text,expected',
        [
            pytest.param(
                'Message-ID: <abc@example.com>\n'
                'X-B4-Bug-Comment: removed by Alice <alice@test.com>',
                True,
                id='tombstone',
            ),
            pytest.param(
                'From: Alice\nMessage-ID: <abc@example.com>\n\nNormal body',
                False,
                id='normal-comment',
            ),
            pytest.param('', False, id='empty-text'),
        ],
    )
    def test_detects_tombstone(self, text: str, expected: bool) -> None:
        """Only the tombstone header marks a comment as removed."""
        assert is_comment_removed(text) is expected


class TestMakeTombstone:
    ADMIN = 'Admin <admin@test.com>'

    @pytest.mark.parametrize(
        'text,expected',
        [
            pytest.param(
                'From: Alice\nDate: Mon, 1 Jan\nMessage-ID: <abc@example.com>\n'
                'In-Reply-To: <parent@example.com>\n\nSensitive body',
                'Message-ID: <abc@example.com>\n'
                'In-Reply-To: <parent@example.com>\n'
                'X-B4-Bug-Comment: removed by Admin <admin@test.com>',
                id='keeps-threading-drops-personal-data',
            ),
            pytest.param(
                'From: Alice\n\nInternal comment',
                'X-B4-Bug-Comment: removed by Admin <admin@test.com>',
                id='no-message-id',
            ),
        ],
    )
    def test_content(self, text: str, expected: str) -> None:
        """A tombstone keeps only what threading needs: From, Date and the
        body go, so personal data is no longer visible via cgit or the TUI."""
        assert make_tombstone(text, self.ADMIN) == expected

    def test_roundtrip(self) -> None:
        """A tombstone is recognised as removed and keeps its message-id,
        so a later import does not bring the comment back."""
        tomb = make_tombstone('Message-ID: <abc@example.com>\n\nBody', self.ADMIN)
        assert is_comment_removed(tomb)
        assert parse_comment_msgid(tomb) == 'abc@example.com'


class TestFormatComment:
    @pytest.mark.parametrize(
        'scope,headers,expected',
        [
            pytest.param(
                '',
                {
                    'date': 'Thu, 01 Jan 2026 00:00:00 +0000',
                    'in_reply_to': 'parent@test.com',
                },
                'From: Alice <alice@test.com>\n'
                'Date: Thu, 01 Jan 2026 00:00:00 +0000\n'
                'Message-ID: <abc@test.com>\n'
                'In-Reply-To: <parent@test.com>\n'
                '\n'
                'Body text',
                id='headers',
            ),
            # A message without Date or In-Reply-To gets no empty lines for
            # them, and the scope still follows the headers it does have.
            pytest.param(
                'no-parent',
                {'date': None, 'in_reply_to': None},
                'From: Alice <alice@test.com>\n'
                'Message-ID: <abc@test.com>\n'
                'X-B4-Bug-Scope: no-parent\n'
                '\n'
                'Body text',
                id='scope-header-missing-headers',
            ),
        ],
    )
    def test_format(
        self, scope: str, headers: Dict[str, Optional[str]], expected: str
    ) -> None:
        """An imported message becomes a comment with the threading headers
        it has and, when given, the import scope."""
        msg = make_msg(
            'abc@test.com',
            'Re: a bug',
            from_addr='Alice <alice@test.com>',
            body='Body text\n',
            **headers,
        )
        assert format_comment(msg, scope=scope) == expected


# ===========================================================================
# _tui.py tests
# ===========================================================================


class TestLabelColor:
    def test_pinned_colours(self) -> None:
        """The colour comes from a hash of the name, so it is the same in
        every session; a change here means the hashing changed.  The palette
        is small, so not every pair differs -- but this pair does."""
        assert label_color('review') == '#9c27b0'
        assert label_color('priority/high') == '#2196f3'


class TestBuildLabelText:
    @pytest.mark.parametrize(
        'labels,expected',
        [
            pytest.param([], '', id='empty'),
            pytest.param(
                ['lifecycle:confirmed', 'lifecycle:fixed'], '', id='lifecycle-only'
            ),
            pytest.param(['area/network'], '■ area/network  ', id='normal'),
            pytest.param(
                ['lifecycle:confirmed', 'priority/high'],
                '■ priority/high  ',
                id='lifecycle-mixed-with-normal',
            ),
            pytest.param(['zzz', 'aaa', 'mmm'], '■ aaa  ■ mmm  ■ zzz  ', id='sorted'),
            # Only a lifecycle: *prefix* hides a label, not a mention of it.
            pytest.param(
                ['not-lifecycle:foo'], '■ not-lifecycle:foo  ', id='contains-lifecycle'
            ),
        ],
    )
    def test_text(self, labels: List[str], expected: str) -> None:
        """Lifecycle labels are shown as the status symbol instead, so they
        are left out; the rest are sorted for a stable display."""
        assert str(build_label_text(labels)) == expected


def _bug_like(summary: bool, status: Status, labels: Set[str]) -> Any:
    """A Bug, or the BugSummary the list view works from."""
    if summary:
        return make_summary(status=status, labels=frozenset(labels))
    return make_bug(status=status, labels=labels)


class TestBugTier:
    @pytest.mark.parametrize(
        'summary,status,labels,expected',
        [
            pytest.param(False, Status.OPEN, set(), 0, id='new'),
            pytest.param(
                False, Status.OPEN, {'lifecycle:confirmed'}, 0, id='confirmed'
            ),
            pytest.param(False, Status.OPEN, {'lifecycle:needinfo'}, 1, id='needinfo'),
            pytest.param(False, Status.OPEN, {'lifecycle:fixed'}, 2, id='fixed'),
            pytest.param(False, Status.CLOSED, set(), 2, id='closed'),
            pytest.param(True, Status.OPEN, {'lifecycle:needinfo'}, 1, id='summary'),
        ],
    )
    def test_tier(
        self, summary: bool, status: Status, labels: Set[str], expected: int
    ) -> None:
        """Active bugs sort first, waiting ones next, resolved ones last."""
        assert _bug_tier(_bug_like(summary, status, labels)) == expected


class TestBugLifecycle:
    @pytest.mark.parametrize(
        'status,labels,expected',
        [
            pytest.param(Status.OPEN, set(), '\u2605', id='new-default'),  # ★
            pytest.param(
                Status.OPEN, {'lifecycle:confirmed'}, '\u00a4', id='confirmed'
            ),  # ¤
            pytest.param(Status.OPEN, {'lifecycle:fixed'}, '\u2713', id='fixed'),  # ✓
            pytest.param(
                Status.OPEN, {'lifecycle:duplicate'}, '\u2261', id='duplicate'
            ),  # ≡
            pytest.param(Status.CLOSED, set(), '\u00d7', id='closed-no-lifecycle'),  # ×
        ],
    )
    def test_symbol(self, status: Status, labels: Set[str], expected: str) -> None:
        """Each lifecycle state has its own symbol in the bug list."""
        assert _bug_lifecycle(make_bug(status=status, labels=labels)) == expected


class TestBugLastActivity:
    def test_uses_last_comment(self) -> None:
        comment_time = datetime(2026, 3, 15, tzinfo=timezone.utc)
        created_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
        bug = make_bug(
            created_at=created_time,
            comments=[make_comment(comment_time)],
        )
        assert bug_last_activity(bug) == comment_time

    def test_fallback_to_created_at(self) -> None:
        created_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
        bug = make_bug(created_at=created_time, comments=[])
        assert bug_last_activity(bug) == created_time

    def test_summary_uses_edited_at(self) -> None:
        edited_time = datetime(2026, 4, 1, tzinfo=timezone.utc)
        s = make_summary(comment_count=1, edited_at=edited_time)
        assert bug_last_activity(s) == edited_time


class TestRelativeTime:
    @pytest.mark.parametrize(
        'delta,expected',
        [
            pytest.param(timedelta(0), 'just now', id='just-now'),
            pytest.param(timedelta(minutes=5), '5m ago', id='minutes'),
            pytest.param(timedelta(hours=3), '3h ago', id='hours'),
            pytest.param(timedelta(days=7), '7d ago', id='days'),
        ],
    )
    def test_format(self, delta: timedelta, expected: str) -> None:
        """The list shows the age in the largest whole unit."""
        assert _relative_time(datetime.now(tz=timezone.utc) - delta) == expected


class TestMatchesLimit:
    @pytest.mark.parametrize(
        'summary,title,status,labels,pattern,expected',
        [
            pytest.param(
                False,
                'Crash on startup',
                Status.OPEN,
                set(),
                'crash',
                True,
                id='bare-matches-title',
            ),
            pytest.param(
                False,
                'Crash on startup',
                Status.OPEN,
                set(),
                'CRASH',
                True,
                id='bare-case-insensitive',
            ),
            pytest.param(
                False,
                'Crash on startup',
                Status.OPEN,
                set(),
                'login',
                False,
                id='bare-no-match',
            ),
            pytest.param(
                False, '', Status.OPEN, set(), 's:open', True, id='open-s-open'
            ),
            pytest.param(
                False, '', Status.OPEN, set(), 's:closed', False, id='open-s-closed'
            ),
            pytest.param(
                False, '', Status.CLOSED, set(), 's:closed', True, id='closed-s-closed'
            ),
            pytest.param(
                False, '', Status.CLOSED, set(), 's:open', False, id='closed-s-open'
            ),
            pytest.param(
                False,
                '',
                Status.OPEN,
                {'area/network', 'priority/high'},
                'l:network',
                True,
                id='label-match',
            ),
            pytest.param(
                False,
                '',
                Status.OPEN,
                {'area/network', 'priority/high'},
                'l:web',
                False,
                id='label-no-match',
            ),
            pytest.param(
                False,
                'Network crash',
                Status.OPEN,
                {'area/network'},
                'crash l:network',
                True,
                id='combined-match',
            ),
            pytest.param(
                False,
                'Network crash',
                Status.OPEN,
                {'area/network'},
                'crash l:web',
                False,
                id='combined-one-fails',
            ),
            pytest.param(False, 'Anything', Status.OPEN, set(), '', True, id='empty'),
            pytest.param(
                True,
                'Network bug',
                Status.OPEN,
                {'area/network'},
                'network l:network s:open',
                True,
                id='summary',
            ),
        ],
    )
    def test_matches(
        self,
        summary: bool,
        title: str,
        status: Status,
        labels: Set[str],
        pattern: str,
        expected: bool,
    ) -> None:
        """Bare tokens match the title, s: the status and l: a label; all
        tokens must match.  The engine itself is tested in test_tui_common."""
        if summary:
            bug: Any = make_summary(
                title=title, status=status, labels=frozenset(labels)
            )
        else:
            bug = make_bug(title=title, status=status, labels=labels)
        assert BugListApp._matches_limit(bug, pattern) is expected


class TestBuildActions:
    """Test context-sensitive action list building."""

    CLOSE = ['fixed', 'worksforme', 'wontfix', 'duplicate', 'delete']

    @pytest.mark.parametrize(
        'status,lifecycle,expected',
        [
            pytest.param(Status.OPEN, '', ['confirmed', 'needinfo'], id='no-label'),
            pytest.param(Status.OPEN, 'new', ['confirmed', 'needinfo'], id='new'),
            pytest.param(Status.OPEN, 'confirmed', ['needinfo'], id='confirmed'),
            pytest.param(Status.OPEN, 'needinfo', ['confirmed'], id='needinfo'),
        ],
    )
    def test_open_bug(
        self, status: Status, lifecycle: str, expected: List[str]
    ) -> None:
        """An open bug offers the lifecycle moves it has not made yet, and
        every close reason from any state."""
        labels = {f'lifecycle:{lifecycle}'} if lifecycle else set()
        actions = BugListApp._build_actions(make_bug(status=status, labels=labels))
        assert [k for k, _label in actions] == expected + self.CLOSE

    def test_closed_bug(self) -> None:
        """A closed bug can only be reopened or deleted."""
        actions = BugListApp._build_actions(make_bug(status=Status.CLOSED))
        assert [k for k, _label in actions] == ['reopen', 'delete']


class TestRefreshScrollPreservation:
    """The bug list is rebuilt wholesale on refresh; the viewport must stay put."""

    @pytest.mark.asyncio
    async def test_refresh_preserves_scroll_position(self) -> None:
        from textual.widgets import ListView

        many = [
            make_summary(
                bug_id=f'{i:064x}',
                title=f'bug {i:02d}',
                edited_at=_EPOCH + timedelta(hours=40 - i),
            )
            for i in range(40)
        ]
        repo = mock.Mock()
        repo._repo = '/nonexistent/bugs-repo'
        repo.list_bug_summaries.return_value = many

        app = BugListApp(cast(GitBugRepo, repo))
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            await pilot.pause()
            lv = app.query_one('#bug-list', ListView)
            # Move deep enough into the list that the view scrolls down,
            # then back up a bit so the cursor sits mid-viewport rather
            # than at the bottom edge (which a minimal scroll-into-view
            # after the rebuild would happen to reproduce).
            lv.index = 30
            await pilot.pause()
            await pilot.pause()
            lv.index = 26
            await pilot.pause()
            await pilot.pause()
            scroll_before = round(lv.scroll_y)
            assert scroll_before > 0
            selected = app._get_selected_bug()
            assert selected is not None
            bug_id = selected.id

            # Reload the same way _check_cache_changed does
            app._save_focus()
            app.run_worker(app._load_bugs, name='load_bugs', thread=True)
            await app.workers.wait_for_complete()
            await pilot.pause()
            await pilot.pause()
            await pilot.pause()

            new_lv = app.query_one('#bug-list', ListView)
            assert new_lv is not lv
            assert new_lv.index == 26
            assert round(new_lv.scroll_y) == scroll_before
            assert round(new_lv.vertical_scrollbar.position) == scroll_before
            selected = app._get_selected_bug()
            assert selected is not None
            assert selected.id == bug_id


# ---------------------------------------------------------------------------
# Lore-fetch chokepoint wiring
# ---------------------------------------------------------------------------


class TestLoreChokepoint:
    """Every bugs-TUI lore fetch must route through run_lore_worker().

    The chokepoint launches with thread=True so the blocking fetch stays
    off the UI thread, and exit_on_error=False so a fetch failure surfaces
    as a toast instead of tearing down the whole app.  Each test calls a
    launching method with a mock host and asserts those worker options.
    """

    def _assert_worker_contract(self, host: mock.Mock, name: str) -> None:
        kwargs = host.run_worker.call_args.kwargs
        assert kwargs.get('thread') is True
        assert kwargs.get('exit_on_error') is False
        assert kwargs.get('name') == name

    def test_import_fetch_goes_through_chokepoint(self) -> None:
        host = mock.Mock()
        event = mock.Mock(value='<x@y.z>')
        cast(Any, ImportScreen).on_input_submitted(host, event)
        self._assert_worker_contract(host, 'import')

    def test_reply_fetch_goes_through_chokepoint(self) -> None:
        host = mock.Mock()
        host._get_selected_comment.return_value = mock.Mock(
            text='Message-ID: <x@y.z>\n\nbody'
        )
        cast(Any, BugDetailScreen).action_reply(host)
        self._assert_worker_contract(host, 'reply_fetch')

    def test_update_all_goes_through_chokepoint(self) -> None:
        host = mock.Mock()
        cast(Any, UpdateBugsScreen).on_mount(host)
        self._assert_worker_contract(host, '_do_updates')

    @pytest.mark.asyncio
    async def test_reply_fetch_failure_notifies_instead_of_crashing(self) -> None:
        """With exit_on_error=False the error must surface as a toast."""
        from textual.worker import WorkerState

        host = mock.Mock()
        event = mock.Mock()
        event.worker.name = 'reply_fetch'
        event.worker.error = RuntimeError('boom')
        event.state = WorkerState.ERROR
        await cast(Any, BugDetailScreen).on_worker_state_changed(host, event)
        host.notify.assert_called_once()
        assert host.notify.call_args.kwargs.get('severity') == 'error'

    @pytest.mark.asyncio
    async def test_other_worker_states_are_ignored(self) -> None:
        from textual.worker import WorkerState

        host = mock.Mock()
        event = mock.Mock()
        event.worker.name = 'reply_fetch'
        event.state = WorkerState.SUCCESS
        await cast(Any, BugDetailScreen).on_worker_state_changed(host, event)
        host.notify.assert_not_called()
