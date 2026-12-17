#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Unit tests for the Patchwork series-fetch backlog gate.

pw_fetch_series() must not try to load a neglected project's entire history
(linux-kselftest had 28k+ outstanding patches).  It first probes the backlog
size cheaply, and only when that exceeds PW_BACKLOG_GATE does it restrict the
fetch to the last PW_WINDOW_DAYS days.  No network access: the Patchwork
session is faked.
"""

from typing import Any, Dict, List, Optional, Tuple, cast

import pytest

import b4
import b4.review
from b4.review._review import (
    PW_BACKLOG_GATE,
    PW_WINDOW_DAYS,
    PwFetchResult,
    _pw_count_outstanding,
    pw_fetch_series,
    pw_fetch_states,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeResp:
    def __init__(
        self,
        payload: Optional[List[Dict[str, Any]]] = None,
        links: Optional[Dict[str, Dict[str, str]]] = None,
        status_code: int = 200,
        reason: str = 'OK',
    ) -> None:
        self._payload = payload if payload is not None else []
        self.links = links or {}
        self.status_code = status_code
        self.reason = reason

    def json(self) -> List[Dict[str, Any]]:
        return self._payload


def _patch(pid: int, sid: int, date: str, state: str = 'new') -> Dict[str, Any]:
    """A minimal Patchwork patch dict carrying one series."""
    return {
        'id': pid,
        'date': date,
        'state': state,
        'msgid': f'm{pid}@example.com',
        'name': f'patch {pid}',
        'submitter': {'name': 'Sub', 'email': 'sub@example.com'},
        'series': [{'id': sid, 'name': f'series {sid}'}],
        'check': 'success',
    }


class _FakeSession:
    """Fakes the Patchwork pagination contract.

    The per_page=1 probe answers with a ``last`` link whose page number equals
    *count* (mirroring real Patchwork); the actual fetch returns a single page
    of patches with no ``next`` link.  Every request's params are recorded.
    *states* gives the states of the two fetched patches, oldest first.
    """

    def __init__(
        self,
        count: int,
        window_count: Optional[int] = None,
        states: Tuple[str, str] = ('new', 'new'),
    ) -> None:
        self._count = count
        self._states = states
        # The count returned by the per_page=1 probe when a 'since' filter is
        # present (i.e. the windowed re-probe); defaults to the full count.
        self._window_count = window_count if window_count is not None else count
        self.requests: List[Dict[str, Any]] = []

    def get(self, url: str, params: Optional[Dict[str, Any]] = None) -> _FakeResp:
        params = dict(params or {})
        self.requests.append(params)
        if str(params.get('per_page')) == '1':
            n = self._window_count if 'since' in params else self._count
            links: Dict[str, Dict[str, str]] = {}
            if n > 1:
                links['last'] = {
                    'url': f'https://pw.example.org/api/1.2/patches/'
                    f'?page={n}&per_page=1'
                }
            payload = [_patch(1, 1, '2026-06-01T00:00:00')] if n else []
            return _FakeResp(payload=payload, links=links)
        # Actual fetch: one page, two patches in one series, no next link.
        return _FakeResp(
            payload=[
                _patch(1, 1, '2026-06-01T00:00:00', self._states[0]),
                _patch(2, 1, '2026-06-02T00:00:00', self._states[1]),
            ],
            links={},
        )

    @property
    def fetch_params(self) -> List[Dict[str, Any]]:
        """Params of the non-probe (actual fetch) requests."""
        return [p for p in self.requests if str(p.get('per_page')) != '1']


def _fetch_with_backlog(
    monkeypatch: pytest.MonkeyPatch, count: int, **kwargs: Any
) -> Tuple[_FakeSession, PwFetchResult]:
    sess = _FakeSession(count, **kwargs)
    monkeypatch.setattr(
        b4,
        'get_patchwork_session',
        lambda key, url: (sess, 'https://pw.example.org/api/1.2'),
    )
    result = pw_fetch_series('fakekey', 'https://pw.example.org', 'proj')
    return sess, result


# ---------------------------------------------------------------------------
# _pw_count_outstanding()
# ---------------------------------------------------------------------------


class TestCountOutstanding:
    @pytest.mark.parametrize(
        'count',
        [
            pytest.param(28180, id='reads-count-from-last-link'),
            # count<=1 yields no 'last' link, so we count the returned rows
            # instead.
            pytest.param(1, id='falls-back-to-row-count-without-last-link'),
            pytest.param(0, id='zero-outstanding'),
        ],
    )
    def test_count_outstanding(self, count: int) -> None:
        sess = _FakeSession(count=count)
        n = _pw_count_outstanding(
            cast(Any, sess), 'https://pw/patches', {'per_page': '250'}
        )
        assert n == count
        # Probed with a single item, not the full page size.
        assert sess.requests[0]['per_page'] == '1'


# ---------------------------------------------------------------------------
# pw_fetch_series() two-step gate
# ---------------------------------------------------------------------------


class TestFetchSeriesGate:
    @pytest.mark.parametrize(
        'count,windowed',
        [
            pytest.param(42, False, id='small-backlog-fetches-everything'),
            # The gate is strict: exactly at it does not window, one over does.
            pytest.param(PW_BACKLOG_GATE, False, id='at-gate'),
            pytest.param(PW_BACKLOG_GATE + 1, True, id='over-gate'),
            pytest.param(28180, True, id='large-backlog-windows-to-recent'),
        ],
    )
    def test_backlog_gate(
        self, monkeypatch: pytest.MonkeyPatch, count: int, windowed: bool
    ) -> None:
        """Only a backlog above PW_BACKLOG_GATE restricts the fetch to a window.

        The window shows up both in the result and as a 'since' filter on
        the fetch itself; the outstanding count is always the full backlog.
        """
        sess, result = _fetch_with_backlog(monkeypatch, count=count)
        assert result.window_days == (PW_WINDOW_DAYS if windowed else None)
        assert result.outstanding == count
        assert len(sess.fetch_params) == 1
        assert ('since' in sess.fetch_params[0]) is windowed
        # The two patches grouped into a single series.
        assert len(result.series) == 1


# ---------------------------------------------------------------------------
# progress_cb
# ---------------------------------------------------------------------------


class TestProgressCallback:
    def _run(
        self, monkeypatch: pytest.MonkeyPatch, sess: _FakeSession
    ) -> List[Tuple[int, int]]:
        monkeypatch.setattr(
            b4,
            'get_patchwork_session',
            lambda key, url: (sess, 'https://pw.example.org/api/1.2'),
        )
        calls: List[Tuple[int, int]] = []
        pw_fetch_series(
            'fakekey',
            'https://pw.example.org',
            'proj',
            progress_cb=lambda fetched, total: calls.append((fetched, total)),
        )
        return calls

    @pytest.mark.parametrize(
        'count,window_count,total',
        [
            pytest.param(42, None, 42, id='full-count-when-not-windowed'),
            # Huge all-time backlog, but only 17 patches inside the recent
            # window: progress must track the windowed total.
            pytest.param(28180, 17, 17, id='windowed-count-when-gated'),
        ],
    )
    def test_reports_against_fetched_total(
        self,
        monkeypatch: pytest.MonkeyPatch,
        count: int,
        window_count: Optional[int],
        total: int,
    ) -> None:
        """Progress is primed at zero, then reported once per fetched page.

        The total is the number of patches actually being fetched, so a
        gated fetch must not report against the all-time backlog.
        """
        sess = _FakeSession(count=count, window_count=window_count)
        # One page of two patches.
        assert self._run(monkeypatch, sess) == [(0, total), (2, total)]


# ---------------------------------------------------------------------------
# b4.pw-show-states
# ---------------------------------------------------------------------------


class TestShowStates:
    @pytest.mark.parametrize(
        'value,expected',
        [
            pytest.param(None, ['new', 'under-review'], id='default'),
            pytest.param('', ['new', 'under-review'], id='empty-is-default'),
            pytest.param('needs-review', ['needs-review'], id='single'),
            pytest.param(
                'new, Changes-Requested  needs-review',
                ['new', 'changes-requested', 'needs-review'],
                id='comma-and-space-separated',
            ),
            pytest.param(
                ['new', 'needs-review,new'], ['new', 'needs-review'], id='multi-value'
            ),
        ],
    )
    def test_parse(self, value: Any, expected: List[str]) -> None:
        if value is None:
            b4.MAIN_CONFIG.pop('pw-show-states', None)
        else:
            b4.MAIN_CONFIG['pw-show-states'] = value
        assert b4.review.pw_show_states() == expected

    def test_fetch_requests_configured_states(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        b4.MAIN_CONFIG['pw-show-states'] = ['new', 'needs-review']
        sess, _result = _fetch_with_backlog(monkeypatch, count=2)
        assert sess.requests
        for params in sess.requests[:1] + sess.fetch_params[:1]:
            assert params['state'] == ['new', 'needs-review']

    @pytest.mark.parametrize(
        'states',
        [
            pytest.param(('new', 'needs-ack'), id='newest-moved-on'),
            pytest.param(('needs-ack', 'new'), id='oldest-moved-on'),
        ],
    )
    def test_series_takes_state_of_patch_that_moved_on(
        self, monkeypatch: pytest.MonkeyPatch, states: Tuple[str, str]
    ) -> None:
        """A series whose patches have mixed states shows the one that is not
        'new', whatever the patch order, for custom states too."""
        b4.MAIN_CONFIG['pw-show-states'] = ['new', 'needs-ack']
        _sess, result = _fetch_with_backlog(monkeypatch, count=2, states=states)
        assert [s['state'] for s in result.series] == ['needs-ack']

    def test_state_picker_offers_configured_states(self) -> None:
        """A custom state the browser lists must also be one the user can
        set, else series in it can be seen but not moved back into it."""
        b4.MAIN_CONFIG['pw-show-states'] = 'new, needs-ack'
        states = pw_fetch_states('k', 'https://pw', 'proj')
        assert [s['slug'] for s in states].count('new') == 1
        assert states[-1] == {'slug': 'needs-ack', 'name': 'Needs Ack'}
