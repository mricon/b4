#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Headless Textual tests for review-TUI modal screens.

Uses Textual's built-in ``App.run_test()`` / ``Pilot`` harness so the
tests run without a real terminal.  Only lightweight, self-contained
modals are exercised here — no database, network, or git needed.
"""

import datetime
import email.message
import importlib
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import pytest

pytest.importorskip('textual')

from textual.app import App, ComposeResult
from textual.widgets import Checkbox, Input, Label, ListView, RichLog, Select, Static

import b4
import b4.bugs
import b4.review.landed
import liblore
from b4.review_tui._modals import (
    TRACKING_HELP_LINES,
    ActionScreen,
    BaseSelectionScreen,
    ConfirmScreen,
    FollowupReplyPreviewScreen,
    HelpScreen,
    LimitScreen,
    LinkRevisionConfirmScreen,
    LinkRevisionScreen,
    NoteScreen,
    PriorReviewScreen,
    RevisionChoiceScreen,
    SendScreen,
    SetStateScreen,
    SnoozeScreen,
    TakeScreen,
    TrailerScreen,
    UpdateAllScreen,
    UpdateRevisionScreen,
    WorkerScreen,
    _FetchViewerScreen,
)

from .helpers.tui import CUT_BUFFER, CUT_INSTRUCTION, CUT_TRIMMED, static_text

# ---------------------------------------------------------------------------
# Minimal host app — just enough to push modal screens onto
# ---------------------------------------------------------------------------


class ModalTestApp(App[None]):
    """Bare app that serves as a host for pushing modal screens."""

    def compose(self) -> ComposeResult:
        yield Label('host')


# ---------------------------------------------------------------------------
# SendScreen
# ---------------------------------------------------------------------------


class TestSendScreen:
    @pytest.mark.asyncio
    async def test_bcc_count_is_per_message(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The confirmation counts the Bcc recipients that send_mail() will
        actually add: the message's own Bcc header, and nothing from
        send-series-bcc, which only b4 send uses."""
        monkeypatch.setitem(b4.MAIN_CONFIG, 'send-series-bcc', 'dave@example.org')
        with_bcc = email.message.EmailMessage()
        with_bcc['Subject'] = 'Re: [PATCH 1/2] one'
        with_bcc['To'] = 'bob@example.org'
        with_bcc['Bcc'] = 'secret@example.org'
        without_bcc = email.message.EmailMessage()
        without_bcc['Subject'] = 'Re: [PATCH 2/2] two'
        without_bcc['To'] = 'bob@example.org'
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(SendScreen([with_bcc, without_bcc]))
            await pilot.pause()

            text = static_text(app.screen.query(Static).first())
            assert text.count('1 To, 1 Bcc') == 1
            assert text.count('1 To\n') == 1

    @pytest.mark.asyncio
    async def test_skipped_patch_reply_is_labelled(self) -> None:
        """A skipped patch still sends its reply, so the confirmation says
        which outgoing mail belongs to one."""
        msgs = []
        for n in (1, 2):
            msg = email.message.EmailMessage()
            msg['Subject'] = f'Re: [PATCH {n}/2] patch {n}'
            msg['Message-Id'] = f'<reply{n}@example.org>'
            msgs.append(msg)
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(SendScreen(msgs, skipped_msgids={'<reply2@example.org>'}))
            await pilot.pause()

            text = static_text(app.screen.query(Static).first())
            assert 'patch 1 (skipped)' not in text
            assert 'patch 2 (skipped)' in text

    @pytest.mark.asyncio
    async def test_drafts_to_mark_done_are_listed(self) -> None:
        """Sending marks every draft as done, so the confirmation names them
        and flags the two drafts that mean more than "has comments": one
        the maintainer un-marked on purpose, and one that carries a NACK."""
        msg = email.message.EmailMessage()
        msg['Subject'] = 'Re: [PATCH 1/3] one'
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(
                SendScreen(
                    [msg],
                    mark_done=[('1/3', ''), ('2/3', 'un-marked'), ('3/3', 'NACK')],
                )
            )
            await pilot.pause()

            text = static_text(app.screen.query(Static).first())
            assert 'Mark these as done and send your reply?' in text
            assert '1/3\n' in text
            assert '2/3 (un-marked)' in text
            assert '3/3 (NACK)' in text
            assert 'Send 1 review email' not in text

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'offer_preview,key,result',
        [
            (False, 'y', 'send'),
            (False, 'escape', 'cancel'),
            (True, 'e', 'preview'),
            # Without the offer, e must not quietly cancel or send
            (False, 'e', None),
        ],
    )
    async def test_answers(
        self, offer_preview: bool, key: str, result: Optional[str]
    ) -> None:
        """The caller tells apart sending, cancelling and asking to read the
        emails first; e is only offered where there is an email mode to go to."""
        msg = email.message.EmailMessage()
        msg['Subject'] = 'Re: [PATCH] one'
        app = ModalTestApp()
        answers: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                SendScreen([msg], offer_preview=offer_preview), answers.append
            )
            await pilot.pause()
            hint = static_text(app.screen.query_one('#send-hint', Static))
            assert ('e show emails' in hint) == offer_preview
            await pilot.press(key)
            await pilot.pause()

        assert answers == ([] if result is None else [result])


# ---------------------------------------------------------------------------
# HelpScreen
# ---------------------------------------------------------------------------


class TestHelpScreen:
    """Tests for the HelpScreen modal."""

    @staticmethod
    def _lines() -> List[str]:
        return [
            '[bold]Test Help[/bold]\n',
            '\n',
            '  [bold]a[/bold]  Do alpha\n',
            '  [bold]b[/bold]  Do bravo\n',
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize('key', ['escape', 'question_mark', 'q'])
    async def test_dismiss_keys(self, key: str) -> None:
        app = ModalTestApp()
        dismissed: List[Any] = []

        async with app.run_test() as pilot:
            app.push_screen(HelpScreen(self._lines()), dismissed.append)
            await pilot.pause()
            # The help screen should now be on top
            assert isinstance(app.screen, HelpScreen)

            await pilot.press(key)
            await pilot.pause()
            # Should be back on the host screen
            assert not isinstance(app.screen, HelpScreen)
            assert dismissed == [None]

    @pytest.mark.asyncio
    async def test_scroll_bindings_do_not_dismiss(self) -> None:
        """j, k, space, etc. should scroll but keep the modal open."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(HelpScreen(TRACKING_HELP_LINES))
            await pilot.pause()
            assert isinstance(app.screen, HelpScreen)

            for key in (
                'j',
                'k',
                'down',
                'up',
                'space',
                'backspace',
                'pagedown',
                'pageup',
            ):
                await pilot.press(key)
                await pilot.pause()
                assert isinstance(app.screen, HelpScreen), (
                    f'{key!r} unexpectedly closed the help screen'
                )


# ---------------------------------------------------------------------------
# ConfirmScreen
# ---------------------------------------------------------------------------


class TestConfirmScreen:
    """Tests for the ConfirmScreen modal."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'key,expected',
        [
            pytest.param('y', True, id='y-confirms'),
            pytest.param('escape', False, id='escape-cancels'),
        ],
    )
    async def test_dismiss_keys(self, key: str, expected: bool) -> None:
        app = ModalTestApp()
        results: List[Optional[bool]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                ConfirmScreen('Delete?', ['This is permanent.']),
                results.append,
            )
            await pilot.pause()
            assert isinstance(app.screen, ConfirmScreen)

            await pilot.press(key)
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmScreen)
            assert results == [expected]

    @pytest.mark.asyncio
    async def test_subject_shown(self) -> None:
        """The subject names what is being confirmed, above the body."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(
                ConfirmScreen('Title', ['body'], subject='My Subject'),
            )
            await pilot.pause()

            title_widget = app.screen.query_one('#confirm-title')
            assert static_text(title_widget) == 'My Subject'

    @pytest.mark.asyncio
    async def test_warning_border(self) -> None:
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(
                ConfirmScreen('Oops', ['careful'], border='$warning'),
            )
            await pilot.pause()

            dialog = app.screen.query_one('#confirm-dialog')
            assert dialog.has_class('--border-warning')


# ---------------------------------------------------------------------------
# TrailerScreen
# ---------------------------------------------------------------------------


class TestTrailerScreen:
    """Tests for the TrailerScreen modal."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'existing,keys,expected',
        [
            pytest.param([], ['escape'], None, id='escape-cancels'),
            pytest.param([], ['q'], [], id='q-confirms-nothing'),
            pytest.param(
                ['Reviewed-by: Alice <a@b.com>'],
                ['q'],
                ['Reviewed-by'],
                id='existing-pretoggled',
            ),
            pytest.param(
                ['Acked-by: Bob <b@c.com>'],
                ['enter'],
                ['Acked-by'],
                id='enter-confirms',
            ),
            pytest.param([], ['space', 'space', 'q'], [], id='toggle-twice-deselects'),
            pytest.param(
                [],
                ['j', 'j', 'space', 'q'],
                ['Tested-by'],
                id='jk-moves-without-toggling',
            ),
            pytest.param(
                [],
                ['space', 'j', 'space', 'q'],
                ['Acked-by', 'Reviewed-by'],
                id='space-toggles-highlighted',
            ),
        ],
    )
    async def test_selection(
        self, existing: List[str], keys: List[str], expected: Optional[List[str]]
    ) -> None:
        """Space toggles, j/k move, q/enter confirm, escape cancels; trailers
        already present start toggled on."""
        app = ModalTestApp()
        results: List[Optional[List[str]]] = []

        async with app.run_test() as pilot:
            app.push_screen(TrailerScreen(existing), results.append)
            await pilot.pause()
            assert isinstance(app.screen, TrailerScreen)

            for key in keys:
                await pilot.press(key)
            await pilot.pause()
            assert results == [expected]


# ---------------------------------------------------------------------------
# NoteScreen
# ---------------------------------------------------------------------------


class TestNoteScreen:
    """Tests for the NoteScreen modal."""

    @staticmethod
    def _entries() -> List[Tuple[str, str, str]]:
        return [
            ('Alice <alice@example.com>', 'green', 'Looks good to me.'),
            ('Bob <bob@example.com>', 'blue', 'Needs a rebase.'),
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'key,expected',
        [
            pytest.param('escape', None, id='escape-cancels'),
            pytest.param('e', '__EDIT__', id='e-edits'),
            pytest.param('d', '__DELETE__', id='d-deletes'),
        ],
    )
    async def test_dismiss_keys(self, key: str, expected: Optional[str]) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(NoteScreen(self._entries()), results.append)
            await pilot.pause()
            assert isinstance(app.screen, NoteScreen)

            await pilot.press(key)
            await pilot.pause()
            assert results == [expected]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'with_entries',
        [pytest.param(True, id='entries'), pytest.param(False, id='empty')],
    )
    async def test_entries_rendered(self, with_entries: bool) -> None:
        """Each note is shown under its reviewer's name, and a modal with no
        notes still opens, just empty."""
        app = ModalTestApp()
        entries = self._entries() if with_entries else []

        async with app.run_test() as pilot:
            app.push_screen(NoteScreen(entries))
            await pilot.pause()
            viewer = app.screen.query_one('#note-viewer', RichLog)
            expected = []
            for header, _colour, note in entries:
                expected += [header, *note.splitlines(), '']
            assert [line.text.rstrip() for line in viewer.lines] == expected


# ---------------------------------------------------------------------------
# PriorReviewScreen
# ---------------------------------------------------------------------------


class TestPriorReviewScreen:
    """Tests for the PriorReviewScreen modal."""

    @pytest.mark.asyncio
    async def test_escape_dismisses(self) -> None:
        app = ModalTestApp()
        results: List[Any] = []

        async with app.run_test() as pilot:
            app.push_screen(
                PriorReviewScreen('== Patch 1 ==\nLGTM'),
                results.append,
            )
            await pilot.pause()
            assert isinstance(app.screen, PriorReviewScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert not isinstance(app.screen, PriorReviewScreen)
            assert results == [None]

    @pytest.mark.asyncio
    async def test_content_rendered(self) -> None:
        """The prior review context is shown line by line."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(PriorReviewScreen('== Header ==\nSome text'))
            await pilot.pause()
            viewer = app.screen.query_one('#prior-review-viewer', RichLog)
            assert [line.text.rstrip() for line in viewer.lines] == [
                '== Header ==',
                'Some text',
            ]


# ---------------------------------------------------------------------------
# RevisionChoiceScreen
# ---------------------------------------------------------------------------


class TestRevisionChoiceScreen:
    """Tests for the RevisionChoiceScreen modal."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'key,expected',
        [
            pytest.param('n', 5, id='n-newest'),
            pytest.param('o', 2, id='o-current'),
            pytest.param('escape', None, id='escape-cancels'),
        ],
    )
    async def test_dismiss_keys(self, key: str, expected: Optional[int]) -> None:
        app = ModalTestApp()
        results: List[Optional[int]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                RevisionChoiceScreen(current_rev=2, newest_rev=5),
                results.append,
            )
            await pilot.pause()
            assert isinstance(app.screen, RevisionChoiceScreen)

            await pilot.press(key)
            await pilot.pause()
            assert results == [expected]


# ---------------------------------------------------------------------------
# SnoozeScreen
# ---------------------------------------------------------------------------


class TestSnoozeScreen:
    """Tests for the SnoozeScreen modal."""

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[Dict[str, str]]] = []

        async with app.run_test() as pilot:
            app.push_screen(SnoozeScreen(), results.append)
            await pilot.pause()
            assert isinstance(app.screen, SnoozeScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    async def test_duration_snooze(self) -> None:
        """Entering a duration and confirming returns an ISO datetime in until."""
        app = ModalTestApp()
        results: List[Optional[Dict[str, str]]] = []

        async with app.run_test() as pilot:
            app.push_screen(SnoozeScreen(), results.append)
            await pilot.pause()

            # The duration input should be focused by default
            dur_input = app.screen.query_one('#snooze-duration', Input)
            dur_input.value = '3d'
            now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)

            await pilot.press('ctrl+y')
            await pilot.pause()

            assert len(results) == 1
            assert results[0] is not None
            assert results[0]['source'] == 'duration'
            assert results[0]['input'] == '3d'
            # Stored without a timezone, but meant as UTC
            until = datetime.datetime.fromisoformat(results[0]['until'])
            ahead = until.replace(tzinfo=datetime.timezone.utc) - now
            assert (
                datetime.timedelta(days=3)
                <= ahead
                < datetime.timedelta(days=3, minutes=1)
            )

    @pytest.mark.asyncio
    async def test_tag_snooze(self) -> None:
        app = ModalTestApp()
        results: List[Optional[Dict[str, str]]] = []

        async with app.run_test() as pilot:
            app.push_screen(SnoozeScreen(), results.append)
            await pilot.pause()

            tag_input = app.screen.query_one('#snooze-tag', Input)
            tag_input.value = 'v6.15-rc3'

            await pilot.press('ctrl+y')
            await pilot.pause()

            assert len(results) == 1
            assert results[0] is not None
            assert results[0]['until'] == 'tag:v6.15-rc3'
            assert results[0]['source'] == 'tag'

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'duration,tag,error',
        [
            pytest.param('', '', 'please enter', id='nothing-filled'),
            pytest.param('1d', 'v6.15', 'only one', id='two-fields'),
            pytest.param('banana', '', 'invalid duration', id='bad-duration'),
        ],
    )
    async def test_bad_input_shows_error(
        self, duration: str, tag: str, error: str
    ) -> None:
        """Bad input shows an error and keeps the dialog open."""
        app = ModalTestApp()
        results: List[Optional[Dict[str, str]]] = []

        async with app.run_test() as pilot:
            app.push_screen(SnoozeScreen(), results.append)
            await pilot.pause()

            app.screen.query_one('#snooze-duration', Input).value = duration
            app.screen.query_one('#snooze-tag', Input).value = tag

            await pilot.press('ctrl+y')
            await pilot.pause()
            assert isinstance(app.screen, SnoozeScreen)
            assert results == []
            error_text = static_text(app.screen.query_one('#snooze-error')).lower()
            assert error in error_text, error_text

    @pytest.mark.asyncio
    async def test_prepopulate_last_source(self) -> None:
        """Re-opening with last_source/last_input should pre-fill the field."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(SnoozeScreen(last_source='tag', last_input='v6.14'))
            await pilot.pause()

            tag_input = app.screen.query_one('#snooze-tag', Input)
            assert tag_input.value == 'v6.14'


# ---------------------------------------------------------------------------
# SetStateScreen
# ---------------------------------------------------------------------------


class TestSetStateScreen:
    """Tests for the SetStateScreen modal."""

    @staticmethod
    def _states() -> List[Dict[str, Any]]:
        return [
            {'slug': 'new', 'name': 'New'},
            {'slug': 'reviewing', 'name': 'Reviewing'},
            {'slug': 'replied', 'name': 'Replied'},
            {'slug': 'waiting', 'name': 'Waiting'},
        ]

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[Tuple[str, bool]]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                SetStateScreen(self._states(), 'new'),
                results.append,
            )
            await pilot.pause()
            assert isinstance(app.screen, SetStateScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'keys,expected',
        [
            pytest.param(['j', 'enter'], ('reviewing', False), id='j-enter-selects'),
            pytest.param(['a', 'enter'], ('new', True), id='a-toggles-archive'),
        ],
    )
    async def test_select(self, keys: List[str], expected: Tuple[str, bool]) -> None:
        app = ModalTestApp()
        results: List[Optional[Tuple[str, bool]]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                SetStateScreen(self._states(), 'new'),
                results.append,
            )
            await pilot.pause()

            for key in keys:
                await pilot.press(key)
            await pilot.pause()
            assert results == [expected]

    @pytest.mark.asyncio
    async def test_current_state_preselected(self) -> None:
        """The ListView index should start on the current state."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(SetStateScreen(self._states(), 'replied'))
            await pilot.pause()

            lv = app.screen.query_one('#state-list', ListView)
            assert lv.index == 2  # 'replied' is at index 2


# ---------------------------------------------------------------------------
# LimitScreen
# ---------------------------------------------------------------------------


class TestLimitScreen:
    """Tests for the LimitScreen modal."""

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(LimitScreen(), results.append)
            await pilot.pause()
            assert isinstance(app.screen, LimitScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'value',
        [pytest.param('netfilter', id='pattern'), pytest.param('', id='empty-clears')],
    )
    async def test_enter_submits_value(self, value: str) -> None:
        """Enter returns the typed pattern; an empty one means clear the filter."""
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(LimitScreen(), results.append)
            await pilot.pause()

            app.screen.query_one('#limit-input', Input).value = value

            await pilot.press('enter')
            await pilot.pause()
            assert results == [value]

    @pytest.mark.asyncio
    async def test_current_pattern_prepopulated(self) -> None:
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(LimitScreen(current_pattern='drm'))
            await pilot.pause()

            inp = app.screen.query_one('#limit-input', Input)
            assert inp.value == 'drm'


# ---------------------------------------------------------------------------
# ActionScreen
# ---------------------------------------------------------------------------


class TestActionScreen:
    """Tests for the ActionScreen modal."""

    _SHORTCUTS = {
        'review': 'r',
        'take': 'T',
        'snooze': 's',
        'archive': 'x',
    }

    @staticmethod
    def _actions() -> List[Tuple[str, str]]:
        return [
            ('review', 'Review this series'),
            ('take', 'Take (apply) this series'),
            ('snooze', 'Snooze this series'),
            ('archive', 'Archive this series'),
        ]

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(ActionScreen(self._actions()), results.append)
            await pilot.pause()
            assert isinstance(app.screen, ActionScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'keys,expected',
        [
            pytest.param(['enter'], 'review', id='enter-takes-first'),
            pytest.param(['j', 'j', 'enter'], 'snooze', id='j-moves-highlight'),
        ],
    )
    async def test_enter_confirms_highlighted(
        self, keys: List[str], expected: str
    ) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(ActionScreen(self._actions()), results.append)
            await pilot.pause()

            for key in keys:
                await pilot.press(key)
            await pilot.pause()
            assert results == [expected]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'key,expected',
        [
            pytest.param('r', 'review', id='r-review'),
            pytest.param('T', 'take', id='T-take'),
            pytest.param('x', 'archive', id='x-archive'),
        ],
    )
    async def test_shortcut_key_selects_directly(self, key: str, expected: str) -> None:
        """Pressing the shortcut char should immediately dismiss."""
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                ActionScreen(self._actions(), shortcuts=self._SHORTCUTS), results.append
            )
            await pilot.pause()

            await pilot.press(key)
            await pilot.pause()
            assert results == [expected]


# ---------------------------------------------------------------------------
# UpdateRevisionScreen
# ---------------------------------------------------------------------------


class TestUpdateRevisionScreen:
    """Tests for the UpdateRevisionScreen modal."""

    @staticmethod
    def _revisions() -> List[Dict[str, Any]]:
        # Deliberately neither ascending nor descending: the screen must
        # order the list itself and not rely on what the caller passes.
        return [
            {'revision': 3, 'subject': '[PATCH v3] fix the thing properly'},
            {'revision': 4, 'subject': '[PATCH v4] fix the thing for real'},
            {'revision': 2, 'subject': '[PATCH v2] fix the thing'},
        ]

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[int]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                UpdateRevisionScreen(1, self._revisions()),
                results.append,
            )
            await pilot.pause()
            assert isinstance(app.screen, UpdateRevisionScreen)

            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'current,shown,keys,expected',
        [
            pytest.param(1, 3, ['enter'], 4, id='enter-takes-newest'),
            pytest.param(1, 3, ['j', 'j', 'enter'], 2, id='j-moves-highlight'),
            pytest.param(3, 1, ['enter'], 4, id='older-revisions-filtered'),
        ],
    )
    async def test_select(
        self, current: int, shown: int, keys: List[str], expected: int
    ) -> None:
        """Only revisions newer than *current* are listed, newest first, and
        enter picks the highlighted one.

        The newest revision has to be the default: an intermediate revision
        may contain patches that were already applied, and upgrading to it by
        accident sends the user into a git-am conflict on them.
        """
        app = ModalTestApp()
        results: List[Optional[int]] = []

        async with app.run_test() as pilot:
            app.push_screen(
                UpdateRevisionScreen(current, self._revisions()),
                results.append,
            )
            await pilot.pause()
            lv = app.screen.query_one('#update-rev-list', ListView)
            assert len(lv.children) == shown

            for key in keys:
                await pilot.press(key)
            await pilot.pause()
            assert results == [expected]

    @pytest.mark.asyncio
    async def test_title_names_highlighted_target(self) -> None:
        """The title names the revision Enter would upgrade to, and follows
        the highlight, so a wrong pick is visible before git-am runs."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(UpdateRevisionScreen(1, self._revisions()))
            await pilot.pause()
            title = app.screen.query_one('#update-rev-title', Static)
            assert static_text(title) == 'Upgrade v1 \N{RIGHTWARDS ARROW} v4'

            await pilot.press('j')
            await pilot.pause()
            assert static_text(title) == 'Upgrade v1 \N{RIGHTWARDS ARROW} v3'


# ---------------------------------------------------------------------------
# UpdateAllScreen — cancellation behaviour
# ---------------------------------------------------------------------------


class TestUpdateAllScreenCancellation:
    """UpdateAllScreen network-cancellation behaviour.

    These tests verify the two cancellation paths introduced when fixing the
    "goes off into space non-interruptably" bug:

    * action_cancel() — called by the Escape/q binding while the TUI is live
    * OperationCancelledError propagating up from update_series_tracking —
      tested without needing a real HTTP connection
    """

    # ------------------------------------------------------------------
    # Sync test — no app context needed
    # ------------------------------------------------------------------

    def test_action_cancel_sets_flag_and_cancels_node(self) -> None:
        """action_cancel() flips _cancelled and cancels the in-flight fetch.

        Both actions must happen together: setting _cancelled guards the Python
        loop, while cancel_active() closes the session so a blocked socket read
        raises immediately in the worker thread.
        """
        screen = UpdateAllScreen(
            [{'change_id': 'c1', 'subject': '[PATCH] test', 'revision': 1}],
            'test-id',
            'https://example.com/%s',
        )
        node = mock.Mock()

        with mock.patch.object(b4, 'get_lore_node', return_value=node):
            screen.action_cancel()

        assert screen._cancelled, '_cancelled must be True after action_cancel'
        node.cancel_active.assert_called_once_with()

    # ------------------------------------------------------------------
    # Async TUI test — exercises _do_updates loop-break path
    # ------------------------------------------------------------------

    @pytest.mark.asyncio
    async def test_operation_cancelled_error_breaks_loop(self) -> None:
        """OperationCancelledError breaks the update loop and preserves partial results.

        The first series succeeds; the second raises OperationCancelledError.
        The third series must never be attempted, and the modal must dismiss
        with series_checked == 1.
        """
        series_list = [
            {'change_id': 'c1', 'subject': '[PATCH] series 1', 'revision': 1},
            {'change_id': 'c2', 'subject': '[PATCH] series 2', 'revision': 1},
            {'change_id': 'c3', 'subject': '[PATCH] series 3', 'revision': 1},
        ]

        call_count = 0

        def _mock_update(
            series: Dict[str, Any],
            identifier: str,
            linkmask: str,
            topdir: Optional[str] = None,
            landed_index: Optional[b4.review.landed.LandedIndex] = None,
        ) -> Dict[str, Any]:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise liblore.OperationCancelledError('network stalled')
            return {
                'new_revisions': 0,
                'new_trailers': 0,
                'error': None,
                'counts_updated': False,
            }

        dismissed: List[Optional[Dict[str, Any]]] = []

        app = ModalTestApp()
        with mock.patch('b4.review.update_series_tracking', side_effect=_mock_update):
            async with app.run_test(size=(120, 30)) as pilot:
                app.push_screen(
                    UpdateAllScreen(series_list, 'test-id', 'https://ex.com/%s'),
                    dismissed.append,
                )
                for _ in range(5):
                    await pilot.pause()

        assert dismissed, 'modal should have dismissed with a result'
        result = dismissed[0]
        assert result is not None
        assert result['series_checked'] == 1, 'only first series should be counted'
        assert call_count == 2, 'cancelled on second call; third never attempted'


class TestLinkRevisionScreen:
    """Tests for the LinkRevisionScreen input modal."""

    @pytest.mark.asyncio
    async def test_escape_cancels(self) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []
        async with app.run_test() as pilot:
            app.push_screen(LinkRevisionScreen(subject='A series'), results.append)
            await pilot.pause()
            assert isinstance(app.screen, LinkRevisionScreen)
            await pilot.press('escape')
            await pilot.pause()
            assert results == [None]

    @pytest.mark.asyncio
    async def test_enter_returns_value(self) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []
        async with app.run_test() as pilot:
            app.push_screen(LinkRevisionScreen(), results.append)
            await pilot.pause()
            app.screen.query_one(
                '#link-rev-input', Input
            ).value = '  20260320@example.com  '
            await pilot.press('enter')
            await pilot.pause()
            assert results == ['20260320@example.com']

    @pytest.mark.asyncio
    async def test_empty_input_does_not_dismiss(self) -> None:
        app = ModalTestApp()
        results: List[Optional[str]] = []
        async with app.run_test() as pilot:
            app.push_screen(LinkRevisionScreen(), results.append)
            await pilot.pause()
            await pilot.press('enter')
            await pilot.pause()
            assert results == []
            assert isinstance(app.screen, LinkRevisionScreen)


class TestLinkRevisionConfirmScreen:
    """Tests for the LinkRevisionConfirmScreen confirmation modal."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'key,expected',
        [
            pytest.param('enter', True, id='enter-confirms'),
            pytest.param('escape', False, id='escape-cancels'),
        ],
    )
    async def test_dismiss_keys(self, key: str, expected: bool) -> None:
        app = ModalTestApp()
        results: List[Optional[bool]] = []
        async with app.run_test() as pilot:
            app.push_screen(
                LinkRevisionConfirmScreen('Sub', 4, 8, 'Srinivas'), results.append
            )
            await pilot.pause()
            await pilot.press(key)
            await pilot.pause()
            assert results == [expected]

    @pytest.mark.asyncio
    async def test_warning_is_shown(self) -> None:
        """The caller's warning (e.g. a series being absorbed) is shown as is."""
        app = ModalTestApp()
        async with app.run_test() as pilot:
            app.push_screen(
                LinkRevisionConfirmScreen(
                    'Sub', 4, 8, 'Srinivas', warning='will be absorbed'
                )
            )
            await pilot.pause()
            warning = app.screen.query_one('#link-confirm-warning', Static)
            assert static_text(warning) == 'will be absorbed'


# ---------------------------------------------------------------------------
# WorkerScreen
# ---------------------------------------------------------------------------


class TestWorkerScreen:
    """Tests for the generic worker modal.

    Historic regression coverage for the crash reported when opening a
    series right after another network request was cancelled (msgid
    21fe13c1-5c9a-4a47-b97b-251da4748aea@sirena.org.uk): liblore 0.8's
    sticky cancel flag made the fresh fetch raise OperationCancelledError
    immediately.  liblore 0.9 scopes cancellation to in-flight operations,
    so the modal only needs to route results and errors correctly.
    """

    @pytest.mark.asyncio
    async def test_status_line_can_be_updated(self) -> None:
        """The optional status line is visible and can be refreshed."""
        app = ModalTestApp()
        screen = WorkerScreen('Working…', lambda: 'done', status='Fetching 0/2…')
        with mock.patch('b4.review_tui._modals.run_lore_worker'):
            async with app.run_test() as pilot:
                app.push_screen(screen)
                await pilot.pause()

                status = screen.query_one('#ws-status', Static)
                assert static_text(status) == 'Fetching 0/2…'

                screen.update_status('Fetching 1/2…')
                await pilot.pause()
                assert static_text(status) == 'Fetching 1/2…'

    @pytest.mark.asyncio
    async def test_successful_fetch_dismisses_with_result(self) -> None:
        """A successful fetch dismisses the modal with the worker's result."""
        app = ModalTestApp()
        dismissed: List[Any] = []

        def _work() -> str:
            return 'done'

        async with app.run_test() as pilot:
            app.push_screen(WorkerScreen('Working…', _work), dismissed.append)
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()

        assert dismissed == ['done']

    @pytest.mark.asyncio
    async def test_worker_error_notifies_without_crashing(self) -> None:
        """A fetch failure surfaces as a notification, not a TUI crash."""
        app = ModalTestApp()
        dismissed: List[Any] = []

        def _work() -> str:
            raise ValueError('boom')

        async with app.run_test() as pilot:
            with mock.patch.object(app, 'notify') as notify:
                app.push_screen(WorkerScreen('Working…', _work), dismissed.append)
                await pilot.pause()
                await app.workers.wait_for_complete()
                await pilot.pause()
                # The app is still alive and the modal was dismissed.
                assert dismissed == [None]
                notify.assert_called_once()
                assert notify.call_args.kwargs.get('severity') == 'error'

    @pytest.mark.asyncio
    async def test_cancellation_dismisses_silently(self) -> None:
        """A genuine cancellation dismisses without an error popup."""
        app = ModalTestApp()
        dismissed: List[Any] = []

        def _work() -> str:
            raise liblore.OperationCancelledError('Request cancelled')

        async with app.run_test() as pilot:
            with mock.patch.object(app, 'notify') as notify:
                app.push_screen(WorkerScreen('Working…', _work), dismissed.append)
                await pilot.pause()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert dismissed == [None]
                notify.assert_not_called()


# ---------------------------------------------------------------------------
# _FetchViewerScreen
# ---------------------------------------------------------------------------


class _RaisingViewer(_FetchViewerScreen):
    """A fetch-viewer whose fetch raises a caller-supplied exception."""

    def __init__(self, error: Exception) -> None:
        super().__init__()
        self._error = error

    def _fetch(self) -> Any:
        raise self._error

    def _show_result(self, result: Any) -> None:  # pragma: no cover - never hit
        pass


class TestFetchViewerScreen:
    """The series/CI fetch viewer shares the crash-safe worker contract.

    It runs through run_lore_worker() (exit_on_error=False), so a fetch
    failure surfaces in the viewer and a genuine cancellation dismisses
    quietly instead of printing "Request cancelled".
    """

    @pytest.mark.asyncio
    async def test_fetch_error_stays_on_screen(self) -> None:
        """A failed fetch says why, in place of the result."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(_RaisingViewer(ValueError('boom')))
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            # The screen stays up showing the error rather than crashing.
            assert isinstance(app.screen, _FetchViewerScreen)
            title = app.screen.query_one('#fv-title', Static)
            viewer = app.screen.query_one('#fv-viewer', RichLog)
            assert static_text(title) == 'Error'
            assert [line.text.rstrip() for line in viewer.lines] == ['boom']

    @pytest.mark.asyncio
    async def test_cancellation_dismisses_quietly(self) -> None:
        """A cancelled fetch dismisses the viewer without an error screen."""
        app = ModalTestApp()
        dismissed: List[Any] = []
        err = liblore.OperationCancelledError('Request cancelled')

        async with app.run_test() as pilot:
            app.push_screen(_RaisingViewer(err), dismissed.append)
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            # Dismissed back to the host screen, no error left on display.
            assert dismissed == [None]
            assert not isinstance(app.screen, _FetchViewerScreen)


# ---------------------------------------------------------------------------
# TakeScreen
# ---------------------------------------------------------------------------


class TestTakeScreen:
    """Tests for the TakeScreen default take-method selection."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'num_patches,has_cover,default_method,expected_method,expect_hint',
        [
            pytest.param(3, True, None, 'merge', False, id='multipatch-with-cover'),
            pytest.param(3, False, None, 'linear', True, id='multipatch-no-cover'),
            pytest.param(1, True, None, 'linear', False, id='single-patch'),
            # A configured default method wins over the no-cover
            # heuristic, but the missing cover is still surfaced.
            pytest.param(3, False, 'merge', 'merge', True, id='explicit-default'),
        ],
    )
    async def test_default_method(
        self,
        num_patches: int,
        has_cover: bool,
        default_method: Optional[str],
        expected_method: str,
        expect_hint: bool,
    ) -> None:
        app = ModalTestApp()

        async with app.run_test() as pilot:
            kwargs: Dict[str, Any] = {}
            if default_method is not None:
                kwargs['default_method'] = default_method
            app.push_screen(
                TakeScreen(
                    'main',
                    'b4/review/test',
                    num_patches=num_patches,
                    has_cover=has_cover,
                    **kwargs,
                )
            )
            await pilot.pause()
            assert app.screen.query_one('#take-method', Select).value == expected_method
            if expect_hint:
                hint = app.screen.query_one('#take-nocover', Static)
                assert 'No cover letter' in static_text(hint)
            else:
                assert not app.screen.query('#take-nocover')

    @pytest.mark.asyncio
    @pytest.mark.parametrize('method, shown', [('merge', True), ('linear', False)])
    async def test_base_input_only_for_merge(self, method: str, shown: bool) -> None:
        """A base only matters when the series is merged."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            app.push_screen(
                TakeScreen(
                    'main',
                    'b4/review/test',
                    num_patches=3,
                    has_cover=True,
                    default_method=method,
                )
            )
            await pilot.pause()
            assert app.screen.query_one('#take-base', Input).display == shown

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'typed, accepted',
        [
            pytest.param('', True, id='auto'),
            pytest.param('_tag', True, id='tag-marker'),
            pytest.param('HEAD~1', True, id='ref'),
            pytest.param('no-such-ref', False, id='bad-ref'),
            # Need the original series, which a review branch no longer has.
            pytest.param('_specified', False, id='specified-marker'),
            pytest.param('_guess', False, id='guess-marker'),
        ],
    )
    async def test_base_input_validated(
        self, gitdir: str, typed: str, accepted: bool
    ) -> None:
        app = ModalTestApp()
        results: List[Any] = []

        async with app.run_test() as pilot:
            screen = TakeScreen(
                'master', 'b4/review/test', num_patches=3, has_cover=True
            )
            app.push_screen(screen, results.append)
            await pilot.pause()
            screen.query_one('#take-base', Input).value = typed
            await pilot.press('ctrl+y')
            await pilot.pause()
            assert (results == [True]) == accepted
            if accepted:
                assert screen.base_result == typed

    @pytest.mark.asyncio
    @pytest.mark.parametrize('preset', [False, True], ids=['preset-off', 'preset-on'])
    async def test_thank_and_archive_follows_the_checkbox(self, preset: bool) -> None:
        """The checkbox starts from default_thank_archive (the tracking app
        maps b4.review-thank-and-archive onto it), and confirming reports
        what the user left it at, so a per-take change wins over the config."""
        app = ModalTestApp()

        async with app.run_test() as pilot:
            screen = TakeScreen(
                'main',
                'b4/review/test',
                num_patches=3,
                has_cover=True,
                default_thank_archive=preset,
            )
            app.push_screen(screen)
            await pilot.pause()
            box = screen.query_one('#take-thank-archive', Checkbox)
            assert box.value is preset
            box.value = not preset
            await pilot.pause()
            with mock.patch('b4.git_branch_exists', return_value=True):
                await pilot.press('ctrl+y')
            await pilot.pause()
            assert screen.thank_and_archive is (not preset)


class TestBaseSelectionScreen:
    """Tests for the checkout base selection modal."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize('typed', ['HEAD~1', 'v-tag'], ids=['ref', 'annotated-tag'])
    async def test_confirm_uses_edited_base_without_enter(
        self, gitdir: str, typed: str
    ) -> None:
        """Ctrl-y confirms what is typed, not the pre-filled base.

        Regression (bug bd95e9f): the pre-fill is resolved on mount, and
        confirming without pressing Enter after editing returned that
        stale resolution -- the "lag" in honouring a typed base. An
        annotated tag must come back as its commit, not the tag object.
        """
        args = ['tag', '--no-sign', '-m', 'v-tag', 'v-tag', 'HEAD~1']
        assert b4.git_run_command(gitdir, args)[0] == 0
        ecode, out = b4.git_run_command(gitdir, ['rev-parse', 'HEAD~1'])
        assert ecode == 0
        typed_sha = out.strip()
        lser = mock.Mock(indexes=[])
        app = ModalTestApp()
        results: List[Optional[str]] = []

        async with app.run_test() as pilot:
            app.push_screen(BaseSelectionScreen('HEAD', lser, b''), results.append)
            await pilot.pause()
            app.screen.query_one('#base-input', Input).value = typed
            await pilot.press('ctrl+y')
            await pilot.pause()

        assert results == [typed_sha]


class TestSendKeybindings:
    """Ctrl-y is the official send chord everywhere mail is sent; the
    old capital-S binding survives as an unlisted legacy alias."""

    @staticmethod
    def _send_bindings(screen_cls: Any) -> Dict[str, Any]:
        return {b.key: b for b in screen_cls.BINDINGS if b.action == 'send'}

    @pytest.mark.parametrize(
        'screen_path',
        [
            'b4.review_tui._modals.ThankScreen',
            'b4.review_tui._modals.FollowupReplyPreviewScreen',
            'b4.review_tui._review_app.ReviewApp',
            pytest.param(
                'b4.bugs._tui.ReplyPreviewScreen',
                marks=pytest.mark.skipif(
                    not b4.bugs.has_ezgb(),
                    reason='needs the optional [bugs] extra',
                ),
            ),
        ],
    )
    def test_ctrl_y_official_s_legacy(self, screen_path: str) -> None:
        modpath, clsname = screen_path.rsplit('.', 1)
        mod = importlib.import_module(modpath)
        bindings = self._send_bindings(getattr(mod, clsname))
        assert set(bindings) == {'ctrl+y', 'S'}
        assert bindings['ctrl+y'].show
        assert not bindings['S'].show


class TestFollowupReplyPreviewTrim:
    """The followup reply preview must show the body that will be sent."""

    async def test_preview_renders_trimmed_body(self) -> None:
        """The instruction header, the >--cut-- marker and the trailing
        quote are resolved before the preview is rendered."""
        app = ModalTestApp()
        lmsg = mock.Mock()
        lmsg.make_reply.return_value = email.message.EmailMessage()
        entry = {'lmsg': lmsg, 'fromemail': 'reviewer@example.com'}

        async with app.run_test() as pilot:
            app.push_screen(
                FollowupReplyPreviewScreen(entry, CUT_INSTRUCTION + CUT_BUFFER)
            )
            await pilot.pause()

        lmsg.make_reply.assert_called_once_with(
            CUT_TRIMMED + '\n\n-- \n' + b4.get_email_signature()
        )
