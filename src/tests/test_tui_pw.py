#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Integration tests for the PwApp (Patchwork) TUI.

Uses real SQLite databases (via b4.review.tracking) but no network access:
the Patchwork REST calls and lore retrieval are mocked.
"""

import asyncio
import datetime
import threading
from typing import Any, Dict, List, Optional
from unittest import mock

import pytest
import requests

pytest.importorskip('textual')

from textual.widgets import Label, ListView, ProgressBar
from textual.worker import WorkerFailed

import b4
import b4.review
import b4.review.tracking as tracking
import liblore
from b4.review._review import PwFetchResult
from b4.review_tui._modals import (
    PW_PATCH_TIMEOUT,
    ApplyStateModal,
    ConfirmScreen,
    SetDelegateScreen,
    SetStateScreen,
)
from b4.review_tui._pw_app import PwApp, PwFetchProgress

from .helpers.tui import current_screen, static_text

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeLoreNode:
    """Stand-in for the shared lore node with liblore 0.9 scoped semantics.

    cancel_active() only affects operations already in flight, so it leaves
    no state behind; shutdown() is terminal and makes every later fetch
    raise OperationCancelledError.
    """

    def __init__(self) -> None:
        self.is_shutdown = False

    def cancel_active(self) -> None:
        pass

    def shutdown(self) -> None:
        self.is_shutdown = True


def _make_lore_series(revision: int = 1, msgid: str = 'cover@example.com') -> Any:
    """Build a minimal LoreSeries-like object for tracking metadata."""
    lser = mock.Mock()
    lser.revision = revision
    lser.fromname = 'Test Author'
    lser.fromemail = 'author@example.com'
    lser.expected = 1
    lser.subject = 'test series'
    lser.change_id = 'test-change-id-123'
    lser.fingerprint = f'abcdef0123456789-v{revision}'
    lser.has_cover = True

    ref_msg = mock.Mock()
    ref_msg.msgid = msgid
    ref_msg.full_subject = f'[PATCH v{revision} 0/1] test series'
    ref_msg.date = datetime.datetime(2026, 1, 15, 10, 0, tzinfo=datetime.timezone.utc)
    return lser, ref_msg


def _highlight_series(app: PwApp, sid: int) -> None:
    """Move the list highlight to the Patchwork series with id *sid*."""
    lv = app.query_one('#pw-list', ListView)
    for idx, child in enumerate(lv.children):
        if getattr(child, 'series', {}).get('id') == sid:
            lv.index = idx
            return
    raise AssertionError(f'series {sid} not in the list')


# ---------------------------------------------------------------------------
# action_track_series
# ---------------------------------------------------------------------------


class TestPwTrackSeries:
    """Tracking a Patchwork series fetches the thread from lore.

    Historic regression coverage: under liblore 0.8 the shared node kept a
    sticky cancel flag, so starting to track a series right after another
    app (e.g. TrackingApp) cancelled the node aborted immediately with
    "Request cancelled".  liblore 0.9 scopes cancellation to in-flight
    operations, so a cancel that landed before the fetch started must not
    affect it.
    """

    @pytest.mark.asyncio
    async def test_track_series_unaffected_by_earlier_cancel(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        identifier = 'pw-test-project'
        tracking.init_db(identifier)

        series: Dict[str, Any] = {
            'id': 42,
            'name': 'Test series',
            'msgid': 'cover@example.com',
            'state': 'new',
        }

        # The series list loads via the Patchwork REST API (not the lore node).
        monkeypatch.setattr(
            b4.review,
            'pw_fetch_series',
            lambda *a, **k: PwFetchResult([series], 1, None),
        )
        monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
        # Resolve the tracking identifier from the patchwork project name.
        monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)

        # A previous app cancelled the shared node before this fetch started.
        node = _FakeLoreNode()
        node.cancel_active()
        monkeypatch.setattr(b4, 'get_lore_node', lambda: node)

        def _fake_retrieve(msgid: str) -> List[Any]:
            # Honour the scoped semantics exactly like liblore does: only a
            # shut-down node refuses new fetches.
            if node.is_shutdown:
                raise liblore.OperationCancelledError('Node is shut down')
            return [object()]

        lser, ref_msg = _make_lore_series()
        monkeypatch.setattr(b4.review, '_retrieve_messages', _fake_retrieve)
        monkeypatch.setattr(b4.review, '_get_lore_series', lambda msgs: lser)
        monkeypatch.setattr(b4.review, 'get_reference_message', lambda lser: ref_msg)

        app = PwApp('fakekey', 'https://pw.example.org', identifier)
        assert app._tracking_enabled is True

        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            # The series list is populated and the first item highlighted.
            item = app._get_highlighted_item()
            assert item is not None
            assert item.series['id'] == 42

            app.action_track_series()
            await app.workers.wait_for_complete()
            await pilot.pause()

            # The earlier cancel only applied to operations in flight at the
            # time, so the retrieve succeeded and the series is now tracked
            # both in memory and in the database.  (Asserted inside the
            # context: on_unmount shuts the node down on app exit.)
            assert not node.is_shutdown
            assert 42 in app._tracked_ids
            assert 42 in tracking.get_tracked_pw_series_ids(identifier)

    @pytest.mark.asyncio
    async def test_track_series_does_not_suspend(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fetch runs in a worker, not by suspending the TUI.

        Suspending dropped out of the alternate screen and back, which the user
        saw as a flicker.  We now fetch in a worker thread (quietly), so suspend
        must not be touched -- this guards against regressing to the old path.
        """
        identifier = 'pwflicker'
        tracking.init_db(identifier)

        series = {
            'id': 7,
            'name': 'flicker series',
            'msgid': 'flick@example.com',
            'state': 'new',
            'submitter': 'Someone',
            'date': '2026-01-15T10:00:00',
        }
        monkeypatch.setattr(
            b4.review,
            'pw_fetch_series',
            lambda *a, **k: PwFetchResult([series], 1, None),
        )
        monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
        monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)

        node = _FakeLoreNode()
        monkeypatch.setattr(b4, 'get_lore_node', lambda: node)
        lser, ref_msg = _make_lore_series()
        monkeypatch.setattr(b4.review, '_retrieve_messages', lambda msgid: [object()])
        monkeypatch.setattr(b4.review, '_get_lore_series', lambda msgs: lser)
        monkeypatch.setattr(b4.review, 'get_reference_message', lambda lser: ref_msg)

        # Any call to suspend() means we regressed to the flickering path.
        def _boom(self: PwApp) -> Any:
            raise AssertionError('action_track_series must not suspend the TUI')

        monkeypatch.setattr(PwApp, 'suspend', _boom, raising=False)

        app = PwApp('fakekey', 'https://pw.example.org', identifier)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_track_series()
            await app.workers.wait_for_complete()
            await pilot.pause()

            # Tracked successfully, and suspend() was never invoked.
            assert 7 in app._tracked_ids
            assert 7 in tracking.get_tracked_pw_series_ids(identifier)

    @pytest.mark.asyncio
    async def test_track_series_surfaces_fetch_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A fetch failure notifies and leaves the series untracked.

        With the worker running exit_on_error=False, a raised error flows to
        on_worker_state_changed instead of crashing the app.
        """
        identifier = 'pwerr'
        tracking.init_db(identifier)

        series = {
            'id': 9,
            'name': 'doomed series',
            'msgid': 'doom@example.com',
            'state': 'new',
            'submitter': 'Someone',
            'date': '2026-01-15T10:00:00',
        }
        monkeypatch.setattr(
            b4.review,
            'pw_fetch_series',
            lambda *a, **k: PwFetchResult([series], 1, None),
        )
        monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
        monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)

        node = _FakeLoreNode()
        monkeypatch.setattr(b4, 'get_lore_node', lambda: node)

        def _boom_fetch(msgid: str) -> List[Any]:
            raise RuntimeError('network is down')

        monkeypatch.setattr(b4.review, '_retrieve_messages', _boom_fetch)

        app = PwApp('fakekey', 'https://pw.example.org', identifier)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_track_series()
            # The worker drains during this pause and is removed from the
            # manager (errored workers re-raise via wait_for_complete()).
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            # App stayed alive; nothing got tracked and the context was cleared.
            assert 9 not in app._tracked_ids
            assert 9 not in tracking.get_tracked_pw_series_ids(identifier)
            assert app._track_ctx is None


# ---------------------------------------------------------------------------
# Tracking a revision of an already-tracked series
# ---------------------------------------------------------------------------

SIBLING_IDENTIFIER = 'pwsibling'
SIBLING_CHANGE_ID = 'test-change-id-123'


@pytest.fixture
def sibling_app(monkeypatch: pytest.MonkeyPatch) -> PwApp:
    """A PwApp whose project lists v1 (id 42) and v2 (id 43) of one series."""
    tracking.init_db(SIBLING_IDENTIFIER)

    pw_series = [
        {'id': 42, 'name': 'test series', 'msgid': 'v1@example.com'},
        {'id': 43, 'name': 'test series', 'msgid': 'v2@example.com'},
    ]
    for s in pw_series:
        s.update({'state': 'new', 'submitter': 'Someone', 'date': '2026-01-15'})
    monkeypatch.setattr(
        b4.review,
        'pw_fetch_series',
        lambda *a, **k: PwFetchResult(pw_series, 2, None),
    )
    monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
    monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)
    monkeypatch.setattr(b4, 'get_lore_node', lambda: _FakeLoreNode())

    by_msgid = {
        'v1@example.com': _make_lore_series(1, 'v1@example.com'),
        'v2@example.com': _make_lore_series(2, 'v2@example.com'),
    }
    # The fake "messages" are just the msgid, so later stubs can tell
    # which revision is being tracked.
    monkeypatch.setattr(b4.review, '_retrieve_messages', lambda msgid: [msgid])
    monkeypatch.setattr(
        b4.review, '_get_lore_series', lambda msgs: by_msgid[msgs[0]][0]
    )
    monkeypatch.setattr(
        b4.review,
        'get_reference_message',
        lambda lser: by_msgid[f'v{lser.revision}@example.com'][1],
    )
    return PwApp('fakekey', 'https://pw.example.org', SIBLING_IDENTIFIER)


async def _track(app: PwApp, pilot: Any, sid: int) -> None:
    """Track the Patchwork series *sid* and wait for the result."""
    _highlight_series(app, sid)
    app.action_track_series()
    await app.workers.wait_for_complete()
    await pilot.pause()


def _series_rows(change_id: str = SIBLING_CHANGE_ID) -> List[Any]:
    """Return (revision, pw_series_id, is_rethreaded) of each series row."""
    conn = tracking.get_db(SIBLING_IDENTIFIER)
    try:
        return [
            tuple(r)
            for r in conn.execute(
                'SELECT revision, pw_series_id, is_rethreaded FROM series'
                ' WHERE change_id = ? ORDER BY revision',
                (change_id,),
            )
        ]
    finally:
        conn.close()


def _catalog() -> Dict[int, str]:
    """Return {revision: message_id} recorded for the series."""
    conn = tracking.get_db(SIBLING_IDENTIFIER)
    try:
        return {
            r['revision']: r['message_id']
            for r in tracking.get_revisions(conn, SIBLING_CHANGE_ID)
        }
    finally:
        conn.close()


class TestPwTrackSiblingRevision:
    """Patchwork lists each revision as its own series, so a maintainer can
    press "track" on more than one of them.  A second series row for the
    same series breaks the review TUI: its v1->v2 upgrade failed on the
    (change_id, revision) uniqueness constraint.  Other revisions belong in
    the revisions catalog instead.
    """

    @pytest.mark.asyncio
    async def test_newer_revision_is_offered_as_upgrade(
        self, sibling_app: PwApp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """v2 of a series tracked at v1 goes to the catalog, and the
        catalog is mirrored to the review branch like "b4 review track"
        does, so the pending upgrade travels with the branch."""
        synced: List[str] = []
        monkeypatch.setattr(
            tracking,
            'sync_revisions_catalog_to_branch',
            lambda topdir, identifier, change_id: synced.append(change_id),
        )
        async with sibling_app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await _track(sibling_app, pilot, 42)
            await _track(sibling_app, pilot, 43)
            notes = [n.message for n in sibling_app._notifications]
            assert any('recorded v2; upgrade to it' in m for m in notes), notes

        assert _series_rows() == [(1, 42, 0)]
        assert _catalog()[2] == 'v2@example.com'
        assert synced == [SIBLING_CHANGE_ID]
        # The upgrade that used to hit the uniqueness constraint.
        conn = tracking.get_db(SIBLING_IDENTIFIER)
        tracking.update_series_revision(conn, SIBLING_CHANGE_ID, 1, 2, 'v2@example.com')
        conn.close()

    @pytest.mark.asyncio
    async def test_claimed_revision_is_not_reported_as_recorded(
        self, sibling_app: PwApp, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A manual claim keeps v2 out of the catalog, and b4 must say so.

        Telling the user to upgrade to a revision that was not recorded
        sends them looking for an upgrade that the review TUI never offers.
        """
        synced: List[str] = []
        monkeypatch.setattr(
            tracking,
            'sync_revisions_catalog_to_branch',
            lambda topdir, identifier, change_id: synced.append(change_id),
        )
        async with sibling_app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await _track(sibling_app, pilot, 42)
            conn = tracking.get_db(SIBLING_IDENTIFIER)
            tracking.add_revision(conn, 'other', 2, 'v2@example.com', source='manual')
            conn.close()
            await _track(sibling_app, pilot, 43)
            notes = [n.message for n in sibling_app._notifications]
            assert not any('recorded v2' in m for m in notes), notes
            assert any('v2 belongs to another series' in m for m in notes), notes

        assert 2 not in _catalog()
        assert synced == []

    @pytest.mark.asyncio
    async def test_older_revision_is_recorded(self, sibling_app: PwApp) -> None:
        """v1 of a series tracked at v2 must not be called an upgrade."""
        async with sibling_app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await _track(sibling_app, pilot, 43)
            await _track(sibling_app, pilot, 42)
            notes = [n.message for n in sibling_app._notifications]
            assert any('recorded v1 as an older revision' in m for m in notes), notes

        assert _series_rows() == [(2, 43, 0)]
        assert _catalog()[1] == 'v1@example.com'

    @pytest.mark.parametrize('tracked_as', [SIBLING_CHANGE_ID, 'synthesized-from-v1'])
    @pytest.mark.asyncio
    async def test_tracked_revision_gets_patchwork_id(
        self, sibling_app: PwApp, tracked_as: str
    ) -> None:
        """Tracking the revision the review db already holds only links it.

        This is the normal state after a revision switch, which forgets the
        Patchwork id.  A series without an embedded change-id keeps the id
        synthesized from its first revision, so the match must not depend on
        the change-id.  The row belongs to whoever tracked it first: only
        the Patchwork id may change.
        """
        conn = tracking.get_db(SIBLING_IDENTIFIER)
        tracking.add_series_to_db(
            conn,
            tracked_as,
            2,
            'test series',
            'Test Author',
            'author@example.com',
            None,
            'v2@example.com',
            1,
            is_rethreaded=True,
        )
        conn.close()

        async with sibling_app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await _track(sibling_app, pilot, 43)
            notes = [n.message for n in sibling_app._notifications]
            assert not any('recorded' in m for m in notes), notes
            assert 43 in sibling_app._tracked_ids

        assert _series_rows(tracked_as) == [(2, 43, 1)]
        conn = tracking.get_db(SIBLING_IDENTIFIER)
        assert conn.execute('SELECT COUNT(*) FROM series').fetchone()[0] == 1
        conn.close()

    @pytest.mark.asyncio
    async def test_archived_series_is_not_called_upgradable(
        self, sibling_app: PwApp
    ) -> None:
        """The review TUI hides archived series, so pointing the maintainer
        there for the upgrade would leave them with nothing to act on."""
        async with sibling_app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await _track(sibling_app, pilot, 42)
            conn = tracking.get_db(SIBLING_IDENTIFIER)
            tracking.update_series_status(conn, SIBLING_CHANGE_ID, 'archived')
            conn.close()
            await _track(sibling_app, pilot, 43)
            notes = [n.message for n in sibling_app._notifications]
            assert not any('upgrade' in m for m in notes), notes
            assert any(
                'archived' in m and f'b4 review forget {SIBLING_CHANGE_ID}' in m
                for m in notes
            ), notes

        assert _catalog()[2] == 'v2@example.com'


# ---------------------------------------------------------------------------
# Large-backlog notice
# ---------------------------------------------------------------------------


def _backlog_series() -> Dict[str, Any]:
    return {
        'id': 1,
        'name': 'a series',
        'msgid': 'a@example.com',
        'state': 'new',
        'submitter': 'Someone',
        'date': '2026-06-01T00:00:00',
    }


def _backlog_toasts(app: PwApp) -> List[Any]:
    """The active large-backlog notifications, if any."""
    return [n for n in app._notifications if n.title == 'Large Patchwork backlog']


def _stub_pw_fetch(
    monkeypatch: pytest.MonkeyPatch, total: int, window: Optional[int]
) -> None:
    """Make the Patchwork fetch return one series with the given backlog shape."""
    monkeypatch.setattr(
        b4.review,
        'pw_fetch_series',
        lambda *a, **k: PwFetchResult([_backlog_series()], total, window),
    )
    monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
    monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)


class TestPwBacklogNotice:
    """When the fetch is windowed, the user gets a one-shot, self-dismissing
    notification (not a blocking modal)."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'total,window,project,substrs',
        [
            pytest.param(
                28180, 30, 'linux-kselftest', ['28,180', '30 days'], id='windowed'
            ),
            pytest.param(42, None, 'proj', None, id='full-fetch-silent'),
            # The project name is the one user-controlled field in the toast.
            # It used to be neutralised with notify(markup=False), but that
            # kwarg only exists in newer Textual and raised TypeError on the
            # 2.x Debian ships (github #80). It is escaped instead, so markup
            # in the project name must survive as literal text everywhere.
            pytest.param(
                28180,
                30,
                '[bold red]evil[/]',
                [r'\[bold red]evil\[/]'],
                id='project-markup-escaped',
            ),
        ],
    )
    async def test_windowed_fetch_notifies(
        self,
        monkeypatch: pytest.MonkeyPatch,
        total: int,
        window: Optional[int],
        project: str,
        substrs: Optional[List[str]],
    ) -> None:
        """A windowed fetch posts one warning toast carrying the count and
        window; a full fetch posts nothing."""
        _stub_pw_fetch(monkeypatch, total, window)

        app = PwApp('fakekey', 'https://pw.example.org', project)
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            toasts = _backlog_toasts(app)
            if substrs is None:
                assert toasts == []
                return
            assert len(toasts) == 1
            assert toasts[0].severity == 'warning'
            for substr in substrs:
                assert substr in toasts[0].message
            assert app._backlog_count == total
            assert app._window_days == window

    @pytest.mark.asyncio
    async def test_notifies_once_across_refresh(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A manual refresh must not re-post the notice once shown."""
        monkeypatch.setattr(
            b4.review,
            'pw_fetch_series',
            lambda *a, **k: PwFetchResult([_backlog_series()], 28180, 30),
        )
        monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
        monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)

        app = PwApp('fakekey', 'https://pw.example.org', 'linux-kselftest')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert len(_backlog_toasts(app)) == 1
            # Clear toasts and refresh: the flag keeps it from posting again.
            app._notifications.clear()
            await app.action_refresh()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert _backlog_toasts(app) == []


# ---------------------------------------------------------------------------
# Loading progress bar
# ---------------------------------------------------------------------------


class TestPwLoadingProgress:
    """While fetching, the loading widget is a determinate progress bar driven
    by the fetch worker (rather than an indeterminate spinner)."""

    @pytest.mark.asyncio
    async def test_fetch_passes_progress_callback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The worker hands pw_fetch_series a callable that posts progress."""
        captured: Dict[str, Any] = {}

        def _fake_fetch(
            pwkey: str, pwurl: str, pwproj: str, progress_cb: Any = None
        ) -> PwFetchResult:
            captured['cb'] = progress_cb
            # Exercise the callback the way the real fetch does.
            if progress_cb is not None:
                progress_cb(0, 5)
                progress_cb(5, 5)
            return PwFetchResult([_backlog_series()], 5, None)

        monkeypatch.setattr(b4.review, 'pw_fetch_series', _fake_fetch)
        monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: [])
        monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)

        app = PwApp('fakekey', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert callable(captured['cb'])

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'fetched,total,determinate,status_substr',
        [
            pytest.param(
                b4.review.PW_PER_PAGE,
                b4.review.PW_PER_PAGE * 3,
                True,
                'of',
                id='multi-page-determinate',
            ),
            pytest.param(0, 204, False, 'Loading 204 patches', id='single-page-pulses'),
        ],
    )
    async def test_progress_bar_mode(
        self,
        monkeypatch: pytest.MonkeyPatch,
        fetched: int,
        total: int,
        determinate: bool,
        status_substr: str,
    ) -> None:
        """A multi-page result drives a determinate bar; a single page can't
        advance one, so the bar keeps pulsing while the status shows the
        count."""
        _stub_pw_fetch(monkeypatch, 1, None)

        app = PwApp('fakekey', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            # The initial dialog is gone once the list is populated; mount a
            # fresh loading panel to exercise the handler deterministically.
            await app.mount(app._make_loading())
            app.on_pw_fetch_progress(PwFetchProgress(fetched=fetched, total=total))
            await pilot.pause()
            bar = app.query_one('#pw-loading-bar', ProgressBar)
            if determinate:
                assert bar.total == total
                assert bar.progress == fetched
            else:
                assert bar.total is None
            status = app.query_one('#pw-loading-status', Label)
            assert status_substr in static_text(status)


# ---------------------------------------------------------------------------
# Multi-select marking and bulk state changes
# ---------------------------------------------------------------------------


def _mk_series(sid: int, state: str = 'new') -> Dict[str, Any]:
    """A Patchwork series row carrying two patches."""
    return {
        'id': sid,
        'name': f'series {sid}',
        'msgid': f's{sid}@example.com',
        'state': state,
        'submitter': 'Someone',
        'date': '2026-06-01T00:00:00',
        'check': 'pending',
        'patch_ids': [sid * 10, sid * 10 + 1],
    }


def _pw_states() -> List[Dict[str, Any]]:
    return [
        {'slug': 'new', 'name': 'New'},
        {'slug': 'reviewing', 'name': 'Reviewing'},
        {'slug': 'accepted', 'name': 'Accepted'},
    ]


class _FakeResp:
    def raise_for_status(self) -> None:
        return None


class _FakePwSession:
    """Records PATCH calls so a test can assert which patches were updated."""

    def __init__(self) -> None:
        self.patched: List[str] = []
        self.payloads: List[Any] = []
        self.timeouts: List[Optional[float]] = []

    def patch(
        self,
        url: str,
        data: Any = None,
        stream: bool = False,
        timeout: Optional[float] = None,
    ) -> _FakeResp:
        self.patched.append(url)
        self.payloads.append(data)
        self.timeouts.append(timeout)
        return _FakeResp()


class _BlockingPwSession(_FakePwSession):
    """Holds the *block_at*-th PATCH call until the test releases it.

    That gives a test a fixed point in the middle of a bulk run where it
    can press Esc.
    """

    def __init__(self, block_at: int) -> None:
        super().__init__()
        self._block_at = block_at
        self.entered = threading.Event()
        self.release = threading.Event()

    def patch(
        self,
        url: str,
        data: Any = None,
        stream: bool = False,
        timeout: Optional[float] = None,
    ) -> _FakeResp:
        if len(self.patched) + 1 == self._block_at:
            self.entered.set()
            self.release.wait(timeout=10)
        return super().patch(url, data=data, stream=stream, timeout=timeout)


def _install_series(
    monkeypatch: pytest.MonkeyPatch, series: List[Dict[str, Any]]
) -> None:
    monkeypatch.setattr(
        b4.review,
        'pw_fetch_series',
        lambda *a, **k: PwFetchResult(series, len(series), None),
    )
    monkeypatch.setattr(b4.review, 'pw_fetch_states', lambda *a, **k: _pw_states())
    monkeypatch.setattr(b4, 'git_get_toplevel', lambda: None)


def _notices(app: PwApp) -> List[str]:
    """Messages of the toasts the app has shown."""
    return [str(n.message) for n in app._notifications]


class TestPwMarkSelection:
    """Marking series with space/Ctrl-a/Esc tracks ids and renders a leading '*'."""

    @pytest.mark.asyncio
    async def test_space_marks_and_advances(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            lv = app.query_one('#pw-list', ListView)
            assert lv.index == 0

            await pilot.press('space')
            await pilot.pause()
            # First series marked and the cursor stepped to the second row.
            assert app._selected_ids == {1}
            assert lv.index == 1
            assert '1 selected' in static_text(app.query_one('#pw-title'))

            await pilot.press('space')
            await pilot.pause()
            assert app._selected_ids == {1, 2}

            # Toggling a marked row clears just that mark.
            lv.index = 0
            app.action_toggle_mark()
            await pilot.pause()
            assert app._selected_ids == {2}

    @pytest.mark.asyncio
    async def test_marker_glyph_rendered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            item = app._get_highlighted_item()
            assert item is not None
            assert not static_text(item.query_one(Label)).startswith('*')
            app.action_toggle_mark()
            await pilot.pause()
            assert static_text(item.query_one(Label)).startswith('*')

    @pytest.mark.asyncio
    async def test_mark_all_then_unmark_all(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_mark_all()
            await pilot.pause()
            assert app._selected_ids == {1, 2, 3}
            # A second mark-all, with everything already marked, clears them.
            app.action_mark_all()
            await pilot.pause()
            assert app._selected_ids == set()

    @pytest.mark.asyncio
    async def test_ctrl_a_marks_all(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Mark-all is Ctrl-a, as "select all" is elsewhere; plain 'a' is
        "action" in the other TUIs and 'A' is "abandon" in tracking."""
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            await pilot.press('a')
            await pilot.pause()
            assert app._selected_ids == set()
            await pilot.press('A')
            await pilot.pause()
            assert app._selected_ids == set()
            await pilot.press('ctrl+a')
            await pilot.pause()
            assert app._selected_ids == {1, 2}

    @pytest.mark.asyncio
    async def test_escape_clears_marks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_mark_all()
            await pilot.pause()
            assert app._selected_ids == {1, 2}
            await pilot.press('escape')
            await pilot.pause()
            assert app._selected_ids == set()
            assert all(not it.selected for it in app._visible_items())

    @pytest.mark.asyncio
    async def test_marks_pruned_on_refetch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A re-fetch keeps marks for surviving series and drops vanished ones."""
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_mark_all()
            await pilot.pause()
            assert app._selected_ids == {1, 2, 3}
            # Series 3 is gone on the next fetch.
            monkeypatch.setattr(
                b4.review,
                'pw_fetch_series',
                lambda *a, **k: PwFetchResult([_mk_series(1), _mk_series(2)], 2, None),
            )
            await app.action_refresh()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert app._selected_ids == {1, 2}


class TestPwBulkSetState:
    """`s` applies the chosen state to every marked series, else the current."""

    @pytest.mark.asyncio
    async def test_set_state_applies_to_all_marked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakePwSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            # Mark the first two series (each toggle advances the cursor).
            app.action_toggle_mark()
            await pilot.pause()
            app.action_toggle_mark()
            await pilot.pause()
            assert app._selected_ids == {1, 2}

            app.action_set_state()
            await pilot.pause()
            assert isinstance(app.screen, SetStateScreen)
            await app.screen.dismiss(('reviewing', False))
            await pilot.pause()
            # Several series: a summary asks for confirmation first.
            assert isinstance(app.screen, ConfirmScreen)
            assert (
                static_text(app.screen.query_one('#confirm-title'))
                == 'Marking 2 series as "reviewing"'
            )
            assert fake.patched == []
            await pilot.press('y')
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            by_id = {s['id']: s for s in app._all_series}
            assert by_id[1]['state'] == 'reviewing'
            assert by_id[2]['state'] == 'reviewing'
            # The unmarked third series is untouched.
            assert by_id[3]['state'] == 'new'
            # One PATCH per patch across the two marked series.
            assert len(fake.patched) == 4
            # Every request is bounded, so a hung server can't block Esc.
            assert fake.timeouts == [PW_PATCH_TIMEOUT] * 4
            # Marks are consumed once applied.
            assert app._selected_ids == set()
            assert '2 series set to reviewing (4 patches)' in _notices(app)

    @pytest.mark.asyncio
    async def test_set_state_falls_back_to_highlighted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakePwSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            # No marks: act on the highlighted (second) row only.
            app.query_one('#pw-list', ListView).index = 1
            app.action_set_state()
            await pilot.pause()
            await app.screen.dismiss(('accepted', False))
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            by_id = {s['id']: s for s in app._all_series}
            assert by_id[1]['state'] == 'new'
            assert by_id[2]['state'] == 'accepted'
            assert len(fake.patched) == 2
            assert '2 patch(es) set to accepted' in _notices(app)

    @pytest.mark.asyncio
    async def test_bulk_confirm_escape_changes_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = _FakePwSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_mark_all()
            app.action_set_state()
            await pilot.pause()
            await app.screen.dismiss(('accepted', False))
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            await pilot.press('escape')
            await pilot.pause()

            assert not isinstance(current_screen(app), (ConfirmScreen, ApplyStateModal))
            assert fake.patched == []
            assert all(s['state'] == 'new' for s in app._all_series)
            # Backing out keeps the marks, so the user can pick another state.
            assert app._selected_ids == {1, 2}

    @pytest.mark.asyncio
    async def test_escape_stops_bulk_apply(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Esc mid-run stops it; only finished series take the new state.

        Each series has two patches. The run is held on the third PATCH (the
        first patch of series 2) while Esc is pressed, so series 1 is done,
        series 2 is half done and series 3 is not touched.
        """
        fake = _BlockingPwSession(block_at=3)
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_mark_all()
            app.action_set_state()
            await pilot.pause()
            await app.screen.dismiss(('reviewing', False))
            await pilot.pause()
            await pilot.press('y')
            await pilot.pause()
            assert isinstance(app.screen, ApplyStateModal)

            assert await asyncio.to_thread(fake.entered.wait, 5)
            await pilot.press('escape')
            await pilot.pause()
            fake.release.set()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert not isinstance(current_screen(app), ApplyStateModal)
            # The held request finishes, then the loop stops.
            assert len(fake.patched) == 3
            by_id = {s['id']: s for s in app._all_series}
            assert by_id[1]['state'] == 'reviewing'
            assert by_id[2]['state'] == 'new'
            assert by_id[3]['state'] == 'new'
            # Unfinished series stay marked for another try; Esc on the
            # modal must not have reached the app's clear-marks binding.
            assert app._selected_ids == {2, 3}
            assert 'Stopped: 1 of 3 series set to reviewing (3 patches)' in _notices(
                app
            )

    @pytest.mark.asyncio
    async def test_set_state_needs_states_loaded(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _install_series(monkeypatch, [_mk_series(1)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            # States never arrived: the action warns and opens nothing.
            app._states = []
            app.action_set_state()
            await pilot.pause()
            assert not isinstance(app.screen, SetStateScreen)


class TestPwShowStates:
    """Rows in a state outside b4.pw-show-states are dimmed, on load and
    after a state change, so custom states like needs-ack read as open."""

    @pytest.mark.asyncio
    async def test_dimming_follows_configured_states(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        b4.MAIN_CONFIG['pw-show-states'] = ['needs-ack']
        fake = _FakePwSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(
            monkeypatch,
            [
                _mk_series(1, 'needs-ack'),
                _mk_series(2, 'new'),
                _mk_series(3, 'needs-ack'),
            ],
        )
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()

            def dimmed() -> Dict[int, bool]:
                return {
                    it.series['id']: it.has_class('--dimmed')
                    for it in app._visible_items()
                }

            # 'new' is a default show state, but not one this project lists.
            assert dimmed() == {1: False, 2: True, 3: False}

            app.query_one('#pw-list', ListView).index = 0
            app.action_set_state()
            await pilot.pause()
            await app.screen.dismiss(('accepted', False))
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert dimmed() == {1: True, 2: True, 3: False}

    @pytest.mark.parametrize(
        'configured,series,hinted',
        [
            pytest.param('new, needs-ak', [], True, id='custom-state-empty'),
            pytest.param('new, needs-ack', [_mk_series(1)], False, id='custom-state'),
            pytest.param('under-review', [], False, id='stock-states-empty'),
            pytest.param(None, [], False, id='default-states-empty'),
        ],
    )
    @pytest.mark.asyncio
    async def test_empty_listing_names_custom_states(
        self,
        monkeypatch: pytest.MonkeyPatch,
        configured: Optional[str],
        series: List[Dict[str, Any]],
        hinted: bool,
    ) -> None:
        """Patchwork answers a query that has one unknown state slug with an
        empty list, not an error, so a typo looks like a project with nothing
        to do.  Name the custom states when the listing is empty.  Stock
        states exist on every Patchwork, so an empty listing with only those
        needs no notice."""
        if configured is not None:
            b4.MAIN_CONFIG['pw-show-states'] = configured
        _install_series(monkeypatch, series)
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            hints = [n for n in _notices(app) if 'b4.pw-show-states' in n]
            assert bool(hints) is hinted
            if hinted:
                # Only the custom slug is suspect; 'new' is always valid.
                assert 'needs-ak' in hints[0]
                assert 'new' not in hints[0]


class TestPwSetStateNullName:
    """A Patchwork series with a null ``name`` must not crash set-state.

    Patchwork returns ``name: null`` for a series with no cover letter. The
    bulk set-state path built the apply modal's heading with
    ``series.get('name', '(no subject)')``, whose default only applies when the
    key is *absent* -- a present-but-None name sailed through as ``None`` into
    ``ApplyStateModal``'s Label, which Textual refuses to render ("unable to
    display 'NoneType'"). It must fall back to '(no subject)'.
    """

    @pytest.mark.asyncio
    async def test_null_name_falls_back_to_no_subject(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Skip the apply worker (the only thing on_mount starts) so the modal
        # stays up and off the network; we just need it to compose and lay out
        # its Labels -- the render pass that raised VisualError before the fix.
        monkeypatch.setattr(ApplyStateModal, 'on_mount', lambda self: None)

        series = _mk_series(1)
        series['name'] = None
        _install_series(monkeypatch, [series])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_set_state()
            await pilot.pause()
            assert isinstance(app.screen, SetStateScreen)
            await app.screen.dismiss(('reviewing', False))
            # Mounting + laying out the modal is what crashed before the fix;
            # reaching the assertions at all proves it now renders.
            await pilot.pause()

            modal = app.screen
            assert isinstance(modal, ApplyStateModal)
            assert modal._series_name == '(no subject)'
            label = modal.query_one('#apply-series', Label)
            assert static_text(label) == '(no subject)'


class TestPwApplyErrorText:
    """A rejected PATCH reports the server's reason, not just a count."""

    @pytest.mark.asyncio
    async def test_failure_reason_in_notice(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _RejectingSession(_FakePwSession):
            def patch(
                self,
                url: str,
                data: Any = None,
                stream: bool = False,
                timeout: Optional[float] = None,
            ) -> _FakeResp:
                super().patch(url, data=data, stream=stream, timeout=timeout)
                rsp = requests.Response()
                rsp.status_code = 400
                rsp.reason = 'Bad Request'
                rsp._content = (
                    b'{"state": ["Object with slug=reviewing does not exist."]}'
                )
                raise requests.HTTPError('400 Client Error', response=rsp)

        fake = _RejectingSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        _install_series(monkeypatch, [_mk_series(1)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        notices: List[str] = []
        orig_notify = app.notify

        def _notify(message: str, *a: Any, **k: Any) -> None:
            notices.append(message)
            orig_notify(message, *a, **k)

        monkeypatch.setattr(app, 'notify', _notify)
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_set_state()
            await pilot.pause()
            await app.screen.dismiss(('reviewing', False))
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._all_series[0]['state'] == 'new'
            assert (
                '0 updated, 2 failed: state: Object with slug=reviewing does not exist.'
            ) in notices


# ---------------------------------------------------------------------------
# Changing the delegate
# ---------------------------------------------------------------------------


def _pw_maintainers() -> List[Dict[str, Any]]:
    return [
        {'id': 7, 'username': 'alice', 'name': 'Alice A', 'email': 'a@example.com'},
        {'id': 9, 'username': 'bob', 'name': '', 'email': 'b@example.com'},
    ]


class TestPwSetDelegate:
    """`d` delegates the marked (or highlighted) series to a maintainer."""

    def _install(
        self, monkeypatch: pytest.MonkeyPatch, series: List[Dict[str, Any]]
    ) -> _FakePwSession:
        fake = _FakePwSession()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (fake, 'https://pw/api')
        )
        self.maintainer_calls = 0

        def _maintainers(*a: Any, **k: Any) -> List[Dict[str, Any]]:
            self.maintainer_calls += 1
            return _pw_maintainers()

        monkeypatch.setattr(b4.review, 'pw_fetch_maintainers', _maintainers)
        _install_series(monkeypatch, series)
        return fake

    @pytest.mark.asyncio
    async def test_delegate_highlighted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fake = self._install(monkeypatch, [_mk_series(1), _mk_series(2)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.query_one('#pw-list', ListView).index = 1
            await pilot.press('d')
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert isinstance(app.screen, SetDelegateScreen)
            # "(no delegate)" first, then the maintainers.
            lv = app.screen.query_one('#delegate-list', ListView)
            assert len(lv.children) == 3
            await app.screen.dismiss((7, 'alice'))
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            by_id = {s['id']: s for s in app._all_series}
            assert by_id[1].get('delegate', '') == ''
            assert by_id[2]['delegate'] == 'alice'
            assert fake.patched == [
                'https://pw/api/patches/20/',
                'https://pw/api/patches/21/',
            ]
            assert fake.payloads == [{'delegate': 7}, {'delegate': 7}]
            assert '2 patch(es) delegated to alice' in _notices(app)
            # Delegates now differ, so the delegate column shows up.
            assert all(it.show_delegate for it in app._visible_items())
            # The cursor stays on the row that was changed.
            assert app.query_one('#pw-list', ListView).index == 1

            # The maintainers are fetched once and reused.
            await pilot.press('d')
            await pilot.pause()
            assert isinstance(app.screen, SetDelegateScreen)
            assert self.maintainer_calls == 1

    @pytest.mark.asyncio
    async def test_bulk_delegate_confirms(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake = self._install(monkeypatch, [_mk_series(1), _mk_series(2), _mk_series(3)])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_toggle_mark()
            app.action_toggle_mark()
            await pilot.pause()
            assert app._selected_ids == {1, 2}
            app.action_set_delegate()
            await app.workers.wait_for_complete()
            await pilot.pause()
            await app.screen.dismiss((9, 'bob'))
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)
            assert (
                static_text(app.screen.query_one('#confirm-title'))
                == 'Delegating 2 series to "bob"'
            )
            assert fake.patched == []
            await pilot.press('y')
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            by_id = {s['id']: s for s in app._all_series}
            assert by_id[1]['delegate'] == 'bob'
            assert by_id[2]['delegate'] == 'bob'
            assert by_id[3].get('delegate', '') == ''
            assert len(fake.patched) == 4
            assert '2 series delegated to bob (4 patches)' in _notices(app)
            assert app._selected_ids == set()

    @pytest.mark.asyncio
    async def test_clear_delegate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        series = _mk_series(1)
        series['delegate'] = 'alice'
        fake = self._install(monkeypatch, [series])
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_set_delegate()
            await app.workers.wait_for_complete()
            await pilot.pause()
            screen = app.screen
            assert isinstance(screen, SetDelegateScreen)
            # The current delegate is pre-selected.
            lv = screen.query_one('#delegate-list', ListView)
            assert lv.index == 1
            lv.index = 0
            await pilot.press('enter')
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

            assert app._all_series[0]['delegate'] == ''
            assert fake.payloads == [{'delegate': ''}, {'delegate': ''}]
            assert '2 patch(es) undelegated' in _notices(app)

    @pytest.mark.asyncio
    async def test_repeat_press_during_fetch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pressing 'd' again while the maintainers load must not start a
        second fetch: it costs one request per maintainer."""
        self._install(monkeypatch, [_mk_series(1)])
        release = threading.Event()
        calls = 0

        def _slow(*a: Any, **k: Any) -> List[Dict[str, Any]]:
            nonlocal calls
            calls += 1
            release.wait(timeout=10)
            return _pw_maintainers()

        monkeypatch.setattr(b4.review, 'pw_fetch_maintainers', _slow)
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            await pilot.press('d')
            await pilot.pause()
            await pilot.press('d')
            await pilot.pause()
            release.set()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert calls == 1
            assert isinstance(app.screen, SetDelegateScreen)

    @pytest.mark.asyncio
    async def test_maintainer_fetch_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._install(monkeypatch, [_mk_series(1)])

        def _boom(*a: Any, **k: Any) -> List[Dict[str, Any]]:
            raise RuntimeError('Patchwork API error: 404 Not Found')

        monkeypatch.setattr(b4.review, 'pw_fetch_maintainers', _boom)
        app = PwApp('k', 'https://pw.example.org', 'proj')
        async with app.run_test(size=(120, 30)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            app.action_set_delegate()
            with pytest.raises(WorkerFailed):
                await app.workers.wait_for_complete()
            await pilot.pause()
            assert not isinstance(app.screen, SetDelegateScreen)
            # A later press tries the fetch again.
            assert app._maintainers is None


class TestPwFetchMaintainers:
    """pw_fetch_maintainers reads the project's maintainers list."""

    @pytest.mark.parametrize(
        'page_size',
        [
            pytest.param(30, id='one-page'),
            # A short username's substring search can spill onto later
            # pages, with the exact match on page 2.
            pytest.param(1, id='paginated'),
        ],
    )
    def test_resolves_user_ids(
        self, monkeypatch: pytest.MonkeyPatch, page_size: int
    ) -> None:
        """The maintainers list carries UserProfile ids; the delegate field
        wants User ids, so each maintainer is looked up by username."""

        class _Resp:
            status_code = 200
            reason = 'OK'

            def __init__(self, body: Any, next_url: Optional[str] = None) -> None:
                self._body = body
                self.links = {'next': {'url': next_url}} if next_url else {}

            def json(self) -> Any:
                return self._body

        # Users endpoint search is a substring match across several fields.
        users_db: List[Dict[str, Any]] = [
            {'id': 101, 'username': 'zed'},
            {'id': 103, 'username': 'amyx'},
            {'id': 102, 'username': 'amy'},
        ]

        class _Session:
            def __init__(self) -> None:
                self.calls: List[Any] = []

            def get(self, url: str, params: Optional[Dict[str, str]] = None) -> _Resp:
                self.calls.append((url, params))
                if url.endswith('/projects/proj/'):
                    return _Resp(
                        {
                            'maintainers': [
                                {
                                    'id': 2,
                                    'username': 'zed',
                                    'first_name': 'Zed',
                                    'last_name': 'Zee',
                                    'email': 'z@x',
                                },
                                {'id': 1, 'username': 'amy', 'email': 'a@x'},
                                {'id': 3, 'username': 'ghost', 'email': 'g@x'},
                            ]
                        }
                    )
                # Like the real API, a 'next' link carries the query along,
                # so only the first request passes params.
                if params is not None:
                    assert url.endswith('/users/')
                    q, page = params['q'], 1
                else:
                    q, _, page_s = url.partition('/users/?q=')[2].partition('&page=')
                    page = int(page_s)
                found = [u for u in users_db if q in u['username']]
                start = (page - 1) * page_size
                next_url = None
                if start + page_size < len(found):
                    next_url = f'https://pw/api/1.2/users/?q={q}&page={page + 1}'
                return _Resp(found[start : start + page_size], next_url)

        sess = _Session()
        monkeypatch.setattr(
            b4, 'get_patchwork_session', lambda key, url: (sess, 'https://pw/api/1.2')
        )
        users = b4.review.pw_fetch_maintainers('k', 'https://pw', 'proj')
        assert sess.calls[0] == ('https://pw/api/1.2/projects/proj/', None)
        # 'ghost' has no matching user and is left out.
        assert users == [
            {'id': 102, 'username': 'amy', 'name': '', 'email': 'a@x'},
            {'id': 101, 'username': 'zed', 'name': 'Zed Zee', 'email': 'z@x'},
        ]
