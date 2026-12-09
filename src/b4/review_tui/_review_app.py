#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
__author__ = 'Konstantin Ryabitsev <konstantin@linuxfoundation.org>'

import email.message
import email.utils
import re
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple

from rich.rule import Rule
from rich.syntax import Syntax
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.events import Click
from textual.widgets import Label, ListItem, ListView, RichLog, Static

import b4
import b4.review
import b4.review.tracking
import liblore
from b4.review._review import BASEMENT_PATH, COMMIT_MESSAGE_PATH, NO_COVER_NOTE
from b4.review_tui._common import (
    PATCH_STATE_MARKERS,
    QUIT_BINDINGS,
    CheckRunnerMixin,
    LoreNodeShutdownMixin,
    SeparatedFooter,
    _fix_ansi_theme,
    _has_review_data,
    _make_initials,
    _quiet_worker,
    _render_email_to_viewer,
    _suspend_to_shell,
    _wait_for_enter,
    _write_comments,
    _write_followup_comments,
    _write_followup_trailers,
    compute_range_diff,
    filter_range_diff_for_commit,
    get_thread_msgs,
    logger,
    mark_outgoing_seen,
    notify_quit_hint,
    prepare_followup_reply_body,
    resolve_styles,
    reviewer_colours,
    run_lore_worker,
    send_suspended,
    suspend_and_edit,
    suspended,
    worker_cancelled,
)
from b4.review_tui._kernelci import KernelCISubmissionMixin
from b4.review_tui._modals import (
    CheckLoadingScreen,
    ConfirmScreen,
    FollowupReplyPreviewScreen,
    HelpScreen,
    NoteScreen,
    PriorReviewScreen,
    RangeDiffScreen,
    SendScreen,
    ToCcScreen,
    TrailerScreen,
    _review_help_lines,
)


class PatchListItem(ListItem):
    """A single entry in the patch list."""

    def __init__(self, label: str, patch_idx: int, state: str = '') -> None:
        super().__init__()
        self.patch_idx = patch_idx
        self._label_text = label
        self._state = state
        # Keep our own handle on the Label instead of querying it back later.
        # Textual < 7.0 runs a widget's on_mount() before its composed children
        # are mounted, so query_one(Label) there raises NoMatches and crashes
        # the whole app (github #80, hit on Debian/EL Textual). Styling a widget
        # we hold a reference to works whether or not it has mounted yet.
        self._label = Label(label, markup=False)

    def compose(self) -> ComposeResult:
        yield self._label

    def on_mount(self) -> None:
        self._apply_state_style()

    def _apply_state_style(self) -> None:
        if self._state in (*b4.review.SKIPPED_PATCH_STATES, 'unchanged'):
            self._label.styles.text_style = 'dim'
        elif self._state == 'done':
            self._label.styles.text_style = 'bold'
        else:
            self._label.styles.text_style = 'none'

    def update_label(self, label: str, state: str = '') -> None:
        self._label_text = label
        self._state = state
        self._label.update(label)
        self._apply_state_style()


class FollowupItem(ListItem):
    """A follow-up entry in the patch list sidebar."""

    def __init__(self, name: str, display_idx: int, msgid: str) -> None:
        super().__init__()
        self.display_idx = display_idx
        self.msgid = msgid
        self._display_name = name

    def compose(self) -> ComposeResult:
        st = Static(f'\u00a0\u00a0\u00a0\u00a0{self._display_name}', markup=False)
        st.styles.text_style = 'dim'
        yield st


class ReviewApp(
    LoreNodeShutdownMixin, KernelCISubmissionMixin, CheckRunnerMixin, App[None]
):
    """Textual app for b4 review TUI."""

    TITLE = 'b4 review'

    DEFAULT_CSS = """
    ReviewApp {
        layout: horizontal;
    }
    #left-pane {
        width: 1fr;
        min-width: 30;
        max-width: 50;
        border-right: solid $primary;
    }
    #patch-list {
        height: 1fr;
    }
    #diff-viewer {
        width: 3fr;
    }
    .diff-add {
        color: $success;
    }
    .diff-remove {
        color: $error;
    }
    .diff-hunk {
        color: $secondary;
        text-style: bold;
    }
    .comment-block {
        background: $surface;
        border: solid $warning;
        padding: 0 1;
    }
    #trailer-overlay {
        height: auto;
        max-height: 24;
        border-top: solid $accent;
        padding: 0 1;
        display: none;
    }
    #newer-warning {
        dock: top;
        width: 100%;
        height: 1;
        background: $warning;
        color: $text;
        text-style: bold;
        padding: 0 1;
        display: none;
    }
    #title-bar {
        dock: top;
        width: 100%;
        height: 1;
        background: $primary-darken-2;
        color: $text;
        text-style: bold;
        padding: 0 1;
    }
    ReviewApp:ansi #title-bar {
        background: ansi_bright_black;
        color: ansi_default;
        text-style: bold;
    }
    ReviewApp:ansi #newer-warning {
        background: ansi_bright_black;
        color: ansi_default;
        text-style: bold;
    }
    ReviewApp:ansi #left-pane {
        border-right: solid ansi_default;
    }
    ReviewApp:ansi #trailer-overlay {
        border-top: solid ansi_default;
    }
    ReviewApp:ansi .comment-block {
        background: ansi_default;
        border: solid ansi_default;
    }
    """

    # Actions visible only in review mode
    _REVIEW_ACTIONS = frozenset({'followups', 'agent'})
    # Actions visible only in email mode
    _EMAIL_ACTIONS = frozenset({'discard_review', 'edit_tocc'})

    BINDING_GROUPS = {
        'trailer': 'Review',
        'edit_note': 'Review',
        'edit_reply': 'Review',
        'followups': 'Review',
        'agent': 'Review',
        'prior_review': 'Review',
        'patch_done': 'Review',
        'patch_skip': 'Review',
        'check': 'Review',
        'kernelci_submit': 'Review',
        'edit_tocc': 'Review',
        'discard_review': 'Review',
        'send': 'Review',
        'toggle_preview': 'App',
        'suspend': 'App',
        'quit': 'App',
        'help': 'App',
    }

    BINDINGS = [
        # Hidden navigation bindings
        Binding('j', 'j_key', 'Next/Scroll down', show=False),
        Binding('k', 'k_key', 'Prev/Scroll up', show=False),
        Binding('down', 'j_key', 'Next/Scroll down', show=False),
        Binding('up', 'k_key', 'Prev/Scroll up', show=False),
        # Review mode bindings
        Binding('t', 'trailer', 'trailers'),
        Binding('N', 'edit_note', 'note', key_display='N'),
        Binding('r', 'edit_reply', 'reply'),
        Binding('f', 'followups', 'followups'),
        Binding('a', 'agent', 'agent'),
        Binding('d', 'patch_done', 'done'),
        Binding('x', 'patch_skip', 'skip'),
        Binding('H', 'hide_skipped', 'hide skipped', key_display='H', show=False),
        Binding('P', 'prior_review', 'prior', key_display='P'),
        Binding('D', 'range_diff', 'range-diff', key_display='D'),
        Binding('c', 'check', 'checks'),
        Binding('ctrl+k', 'kernelci_submit', 'KernelCI test', key_display='Ctrl-k'),
        Binding('full_stop', 'next_comment', 'Next comment', show=False),
        Binding('comma', 'prev_comment', 'Prev comment', show=False),
        # Email mode bindings
        Binding('T', 'edit_tocc', 'edit to/cc', key_display='T'),
        Binding('R', 'discard_review', 'discard draft', key_display='R'),
        Binding('ctrl+y', 'send', 'send'),
        # Legacy alias for maintainers used to the old binding
        Binding('S', 'send', 'send', key_display='S', show=False),
        # App bindings
        Binding('e', 'toggle_preview', 'email mode'),
        Binding('s', 'suspend', 'shell'),
        *QUIT_BINDINGS,
        Binding('question_mark', 'help', 'help', key_display='?'),
        Binding('tab', 'focus_next', 'Tab', show=False),
        Binding('space', 'page_down', 'Page down', show=False),
        Binding('backspace', 'page_up', 'Page up', show=False),
        Binding('pagedown', 'page_down', 'Page down', show=False),
        Binding('pageup', 'page_up', 'Page up', show=False),
        Binding('n', 'next_patch', 'Next patch', show=False),
        Binding('p', 'prev_patch', 'Prev patch', show=False),
        Binding('left_square_bracket', 'prev_patch', 'Prev patch', show=False),
        Binding('right_square_bracket', 'next_patch', 'Next patch', show=False),
        Binding('h', 'scroll_left', 'Scroll left', show=False),
        Binding('l', 'scroll_right', 'Scroll right', show=False),
    ]

    def __init__(self, session: Dict[str, Any]) -> None:
        super().__init__()
        self._session = session
        self._topdir: str = session['topdir']
        self._cover_text: str = session['cover_text']
        self._tracking: Dict[str, Any] = session['tracking']
        self._series: Dict[str, Any] = session['series']
        self._patches: List[Dict[str, Any]] = session['patches']
        self._base_commit: str = session['base_commit']
        self._commit_shas: List[str] = session['commit_shas']
        self._commit_subjects: List[str] = session['commit_subjects']
        self._sha_map: Dict[str, Tuple[str, int]] = session['sha_map']
        self._abbrev_len: int = session['abbrev_len']
        self._default_identity: str = session['default_identity']
        self._usercfg: b4.ConfigDictT = session['usercfg']
        self._reviewer_initials: str = _make_initials(
            session['usercfg'].get('name', '')
        )
        self._cover_subject_clean: str = session['cover_subject_clean']
        self._email_dryrun: bool = session.get('email_dryrun', False)
        self._patatt_sign: bool = session.get('patatt_sign', True)
        self._branch: str = session['branch']
        self._original_branch: Optional[str] = session.get('original_branch')
        self._original_head: List[str] = session.get('original_head') or (
            ['checkout', self._original_branch] if self._original_branch else []
        )
        self.branch_checked_out: bool = False
        # Where the branch was when the tracking data was last in step with it
        self._tracking_tip: Optional[str] = self._branch_tip()
        self._has_cover: bool = NO_COVER_NOTE not in self._cover_text
        self._selected_idx: int = (
            0 if self._has_cover else 1
        )  # 0 = cover, 1..N = patches
        self._preview_mode: bool = False
        self._comment_positions: List[int] = []
        self._followup_positions: Dict[str, int] = {}
        self._followup_comments: Dict[int, List[Dict[str, Any]]] = {}
        self._followup_header_map: Dict[int, Dict[str, Any]] = {}
        self._selected_followup_msgid: Optional[str] = None
        self._show_external_comments: bool = False
        self._collapsed_comment_lines: Dict[int, Tuple[str, int]] = {}
        self._reply_sent: bool = False
        self._hide_skipped: bool = False
        self._check_loading: Optional[CheckLoadingScreen] = None
        self._has_other_revisions: bool = self._check_other_revisions()

    def _check_other_revisions(self) -> bool:
        """True when tracking knows revisions of this series besides ours."""
        change_id = self._series.get('change-id', '')
        if not change_id:
            return False
        identifier = b4.review.tracking.get_repo_identifier(self._topdir)
        if not identifier or not b4.review.tracking.db_exists(identifier):
            return False
        try:
            conn = b4.review.tracking.get_db(identifier)
            revisions = b4.review.tracking.get_revisions(conn, change_id)
            conn.close()
        except Exception:
            return False
        current_rev = int(self._series.get('revision', 1))
        return any(r['revision'] != current_rev for r in revisions)

    def _get_check_context(self) -> Optional[Tuple[str, str, str]]:
        message_id = self._series.get('header-info', {}).get('msgid', '')
        subject = self._cover_subject_clean
        change_id = self._series.get('change-id', '')
        return (message_id, subject, change_id)

    def compose(self) -> ComposeResult:
        yield Static(id='newer-warning', markup=False)
        yield Static(id='title-bar', markup=False)
        with Horizontal():
            with Vertical(id='left-pane'):
                yield ListView(id='patch-list')
                yield Static(id='trailer-overlay', markup=False)
            yield RichLog(
                id='diff-viewer',
                highlight=False,
                wrap=False,
                markup=True,
                auto_scroll=False,
            )
        yield SeparatedFooter()

    def on_mount(self) -> None:
        _fix_ansi_theme(self)
        self._refresh_newer_warning()
        self._refresh_title_bar()
        self._populate_patch_list()
        self._show_content(self._selected_idx)
        switch_hint = self._session.get('_switch_hint')
        if switch_hint:
            self.notify(
                f"You're in a review branch. To see all tracked series, switch to {switch_hint}.",
                timeout=10,
            )

    def _refresh_title_bar(self) -> None:
        """Update the title bar to reflect current mode."""
        bar = self.query_one('#title-bar', Static)
        subject = self._series.get('subject', self._cover_subject_clean)
        if self._preview_mode:
            label = f' \u2709 {subject}'
            if self._email_dryrun:
                label += ' (dry-run)'
            bar.styles.background = self.get_css_variables()['accent']
        else:
            label = f' \u270e {subject}'
            bar.styles.background = self.get_css_variables()['primary-darken-2']
        bar.update(label)

    def _refresh_newer_warning(self) -> None:
        """Show or hide the newer-version warning bar based on tracking data."""
        widget = self.query_one('#newer-warning', Static)
        newer = self._series.get('newer-versions', [])
        if newer:
            versions = ', '.join(f'v{v}' for v in newer)
            widget.update(f' WARNING: newer version(s) available: {versions}')
            widget.styles.display = 'block'
        else:
            # Textual infers StringEnumProperty from the default ("block"),
            # so ty treats the valid "none" value as an invalid assignment.
            widget.styles.display = 'none'

    def _populate_patch_list(self) -> None:
        """Populate or refresh the patch list widget."""
        lv = self.query_one('#patch-list', ListView)
        lv.clear()

        total = len(self._commit_shas)
        # Track new-item count ourselves: lv.children may still
        # contain old items pending async removal after clear().
        new_count = 0
        restore_index = 0

        # Cover letter entry (skip if no actual cover letter)
        if self._has_cover:
            state = b4.review._get_patch_state(self._series, self._usercfg)
            mark = PATCH_STATE_MARKERS[state]
            cover_label = f'{mark} 0/{total} {self._cover_subject_clean[:40]}'
            lv.append(PatchListItem(cover_label, 0, state))
            if 0 == self._selected_idx:
                restore_index = new_count
            new_count += 1
            self._append_followup_items(lv, 0)
            new_count += len(self._followup_comments.get(0, []))

        # Patch entries
        for idx, _sha in enumerate(self._commit_shas):
            patch_num = idx + 1
            subject = (
                self._commit_subjects[idx]
                if idx < len(self._commit_subjects)
                else '(unknown)'
            )
            patch_meta = self._patches[idx] if idx < len(self._patches) else {}
            state = b4.review._get_patch_state(patch_meta, self._usercfg)
            if self._is_hidden(patch_meta):
                continue
            mark = PATCH_STATE_MARKERS[state]
            label = f'{mark} {patch_num}/{total} {subject[:40]}'
            lv.append(PatchListItem(label, patch_num, state))
            if patch_num == self._selected_idx:
                restore_index = new_count
            new_count += 1
            self._append_followup_items(lv, patch_num)
            new_count += len(self._followup_comments.get(patch_num, []))

        if new_count > 0:
            # Defer index restoration: clear() only schedules DOM
            # removal, so lv._nodes still contains old items right
            # now.  Setting the index immediately would highlight a
            # stale item that disappears once pruning completes.
            def _restore() -> None:
                lv.index = restore_index
                lv.scroll_visible()

            self.call_after_refresh(_restore)

    def _is_hidden(self, target: Dict[str, Any]) -> bool:
        """Return True if hiding skipped patches takes *target* off the list.

        Patches that landed elsewhere are hidden along with skipped ones. A
        skipped patch still sends its reply, so one with anything left to
        send stays visible: hidden rows must not carry mail out unseen.
        """
        return (
            self._hide_skipped
            and b4.review._get_patch_state(target, self._usercfg)
            in b4.review.SKIPPED_PATCH_STATES
            and not b4.review._has_unsent(
                b4.review._get_my_review(target, self._usercfg)
            )
        )

    def _rebuild_patch_list(self) -> None:
        """Repopulate the patch list, moving the selection off a hidden row."""
        target = self._get_current_review_target()
        if target and self._is_hidden(target):
            self._selected_idx = 0 if self._has_cover else 1
        self._populate_patch_list()
        self._show_content(self._selected_idx)

    def _append_followup_items(self, lv: ListView, display_idx: int) -> None:
        """Append FollowupItem entries to *lv* for each follow-up message."""
        fc_list = self._followup_comments.get(display_idx, [])
        if not fc_list:
            return
        for e in fc_list:
            name = str(e.get('fromname') or e.get('fromemail') or '(unknown)')
            msgid = str(e.get('msgid', ''))
            lv.append(FollowupItem(name, display_idx, msgid))

    def _refresh_patch_item(self, display_idx: int) -> None:
        """Refresh a single patch list item's label."""
        lv = self.query_one('#patch-list', ListView)
        item = None
        for child in lv.children:
            if isinstance(child, PatchListItem) and child.patch_idx == display_idx:
                item = child
                break
        if item is None:
            return
        total = len(self._commit_shas)
        if display_idx == 0:
            target = self._series
            subject = self._cover_subject_clean[:40]
            label_num = f'0/{total}'
        else:
            patch_idx = display_idx - 1
            subject = (
                self._commit_subjects[patch_idx]
                if patch_idx < len(self._commit_subjects)
                else '(unknown)'
            )
            target = self._patches[patch_idx] if patch_idx < len(self._patches) else {}
            label_num = f'{display_idx}/{total}'
            subject = subject[:40]
        state = b4.review._get_patch_state(target, self._usercfg)
        mark = PATCH_STATE_MARKERS[state]
        item.update_label(f'{mark} {label_num} {subject}', state)

    def _show_content(self, display_idx: int) -> None:
        """Show the diff/cover or email preview for the given index."""
        total = len(self._commit_shas)
        if display_idx < 0 or display_idx > total:
            return
        viewer = self.query_one('#diff-viewer', RichLog)
        viewer.clear()
        self._comment_positions = []
        self._followup_positions = {}
        self._followup_header_map = {}
        self._collapsed_comment_lines = {}
        self._selected_followup_msgid = None

        self._selected_idx = display_idx

        if self._preview_mode:
            self._show_email_preview(viewer, display_idx)
        elif display_idx == 0:
            self._show_cover(viewer)
        else:
            patch_idx = display_idx - 1
            self._show_diff(viewer, patch_idx)

        viewer.scroll_home()
        self._refresh_trailer_overlay()

    def _build_msg_comment_map(
        self,
        target: Dict[str, Any],
        ts: Dict[str, str],
        path: str = COMMIT_MESSAGE_PATH,
    ) -> Dict[int, List[Tuple[str, str, str]]]:
        """Build a comment map for comments anchored at *path*.

        Returns a dict mapping line number to list of
        ``(author, colour, text)`` tuples for the current user's comments.
        Defaults to :data:`COMMIT_MESSAGE_PATH`; pass
        :data:`BASEMENT_PATH` for basement comments.
        """
        all_reviews = target.get('reviews', {})
        my_email = str(self._usercfg.get('email', ''))
        result: Dict[int, List[Tuple[str, str, str]]] = {}
        my_review = all_reviews.get(my_email, {})
        colour = self._reviewer_colour(my_email, target, ts)
        for c in my_review.get('comments', []):
            if c['path'] == path:
                result.setdefault(c['line'], []).append(('You', colour, c['text']))
        return result

    def _show_cover(self, viewer: RichLog) -> None:
        """Render the cover letter in the diff viewer."""
        ts = resolve_styles(self)
        cover_lines = self._cover_text.strip().splitlines()
        # Render subject in accent colour, same as patches
        if cover_lines:
            viewer.write(Text(cover_lines[0], style=f'bold {ts["accent"]}'))
            viewer.write(Text(''))
        body_lines = b4.review._strip_subject(self._cover_text)
        body = '\n'.join(body_lines)
        if body:
            # Build cover comment map
            cv_comment_map = self._build_msg_comment_map(self._series, ts)

            # Render preamble comments (line 0)
            preamble_entries = cv_comment_map.pop(0, [])
            if preamble_entries:
                self._comment_positions.append(len(viewer.lines))
                _write_comments(viewer, preamble_entries, ts=ts)

            if cv_comment_map:
                # Render body line-by-line with inline comments
                body_lines = body.splitlines()
                for lineno, bline in enumerate(body_lines, start=1):
                    viewer.write(Text(bline))
                    entries = cv_comment_map.pop(lineno, [])
                    if entries:
                        self._comment_positions.append(len(viewer.lines))
                        _write_comments(viewer, entries, ts=ts)
            else:
                viewer.write(Syntax(body, 'markdown', theme=ts['syntax_theme']))
        # Show cover-level follow-up trailers
        _write_followup_trailers(viewer, self._tracking.get('followups', []), ts=ts)
        # Show cover-level follow-up comments
        _write_followup_comments(
            viewer,
            self._followup_comments.get(0, []),
            self._comment_positions,
            header_position_map=self._followup_header_map,
            ts=ts,
        )
        for line_pos, entry in self._followup_header_map.items():
            msgid = str(entry.get('msgid', ''))
            if msgid:
                self._followup_positions[msgid] = line_pos

    def _show_diff(self, viewer: RichLog, patch_idx: int) -> None:
        """Render a patch diff in the diff viewer with syntax colouring."""
        ts = resolve_styles(self)
        if patch_idx >= len(self._commit_shas):
            viewer.write(Text('Patch index out of range', style=ts['error']))
            return
        sha = self._commit_shas[patch_idx]

        # Show commit message with subject as a bright heading
        ecode, commit_msg = b4.git_run_command(
            self._topdir, ['show', '--format=%B', '--no-patch', sha, '--']
        )
        if ecode == 0 and commit_msg.strip():
            all_lines = commit_msg.strip().splitlines()
            # Render subject in accent colour
            if all_lines:
                viewer.write(Text(all_lines[0], style=f'bold {ts["accent"]}'))
                viewer.write(Text(''))
            body = '\n'.join(b4.review._strip_subject(commit_msg))
            if body:
                # Build commit message comment map
                patch_target_cm = (
                    self._patches[patch_idx] if patch_idx < len(self._patches) else {}
                )
                msg_comment_map = self._build_msg_comment_map(patch_target_cm, ts)

                # Render preamble comments (line 0 = before commit message)
                preamble_entries = msg_comment_map.pop(0, [])
                if preamble_entries:
                    self._comment_positions.append(len(viewer.lines))
                    _write_comments(viewer, preamble_entries, ts=ts)

                bheaders, message, btrailers, _basement, _signature = (
                    b4.LoreMessage.get_body_parts(body)
                )
                has_content = bool(preamble_entries)
                # Track line number through the body (1-based, after
                # subject and leading blanks — same as _build_annotated_diff)
                body_lines = body.splitlines()
                body_lineno = 0

                def _write_msg_line(text_obj: Text) -> None:
                    nonlocal body_lineno, has_content
                    body_lineno += 1
                    viewer.write(text_obj)
                    has_content = True
                    entries = msg_comment_map.pop(body_lineno, [])
                    if entries:
                        self._comment_positions.append(len(viewer.lines))
                        _write_comments(viewer, entries, ts=ts)

                if bheaders:
                    for lt in bheaders:
                        _write_msg_line(Text(lt.as_string(), style='dim'))
                if message:
                    if has_content:
                        viewer.write('')
                    for mline in message.rstrip('\n').splitlines():
                        _write_msg_line(Text(mline))
                if btrailers:
                    if has_content:
                        viewer.write('')
                    for lt in btrailers:
                        _write_msg_line(Text(lt.as_string(), style=ts['accent']))

                # Account for blank lines between parts that get_body_parts
                # consumed but we didn't render — advance the counter
                while body_lineno < len(body_lines):
                    body_lineno += 1
                    entries = msg_comment_map.pop(body_lineno, [])
                    if entries:
                        self._comment_positions.append(len(viewer.lines))
                        _write_comments(viewer, entries, ts=ts)

                # Show follow-up trailers not already in the commit,
                # including cover-letter trailers that apply to all patches
                patch_meta = (
                    self._patches[patch_idx] if patch_idx < len(self._patches) else {}
                )
                existing = set()
                if btrailers:
                    existing = {lt.as_string().lower() for lt in btrailers}
                all_followups = self._tracking.get('followups', []) + patch_meta.get(
                    'followups', []
                )
                _write_followup_trailers(viewer, all_followups, existing, ts=ts)
                if all_followups:
                    has_content = True
                # Show basement (content below ---) from the original email,
                # with any of the maintainer's own reply comments on it
                email_basement = patch_meta.get('basement', '')
                if email_basement.strip():
                    if has_content:
                        viewer.write(Text(''))
                    viewer.write(Text('---', style='dim'))
                    bas_comment_map = self._build_msg_comment_map(
                        patch_target_cm, ts, path=BASEMENT_PATH
                    )
                    preamble_bas = bas_comment_map.pop(0, [])
                    if preamble_bas:
                        self._comment_positions.append(len(viewer.lines))
                        _write_comments(viewer, preamble_bas, ts=ts)
                    for bas_lineno, bline in enumerate(
                        email_basement.strip('\n').splitlines(), start=1
                    ):
                        viewer.write(Text(bline, style='dim'))
                        entries = bas_comment_map.pop(bas_lineno, [])
                        if entries:
                            self._comment_positions.append(len(viewer.lines))
                            _write_comments(viewer, entries, ts=ts)
                    has_content = True

                if has_content:
                    viewer.write(Text(''))
                    viewer.write(Rule(style='dim'))
                    viewer.write(Text(''))

        ecode, diff_out = b4.git_run_command(
            self._topdir, ['diff', f'{sha}~1', sha, '--']
        )
        if ecode > 0:
            viewer.write(Text('Could not generate diff', style=ts['error']))
            return

        # Get review comments — own comments always, external only on "f"
        patch_target = (
            self._patches[patch_idx] if patch_idx < len(self._patches) else {}
        )
        all_reviews = patch_target.get('reviews', {})
        my_email = str(self._usercfg.get('email', ''))
        comment_map: Dict[Tuple[str, int], List[Tuple[str, str, str]]] = {}
        # Track lines with hidden external comments — map to (name, line_count)
        external_hints: Dict[Tuple[str, int], List[Tuple[str, int]]] = {}
        for rev_email, rev_data in all_reviews.items():
            if rev_email == my_email:
                colour = self._reviewer_colour(rev_email, patch_target, ts)
                for c in rev_data.get('comments', []):
                    key = (c['path'], c['line'])
                    comment_map.setdefault(key, []).append(('You', colour, c['text']))
            elif self._show_external_comments:
                rev_name = rev_data.get('name', '')
                colour = self._reviewer_colour(rev_email, patch_target, ts)
                for c in rev_data.get('comments', []):
                    key = (c['path'], c['line'])
                    comment_map.setdefault(key, []).append(
                        (rev_name, colour, c['text'])
                    )
            else:
                rev_name = rev_data.get('name', rev_email)
                for c in rev_data.get('comments', []):
                    key = (c['path'], c['line'])
                    nlines = len(c.get('text', '').splitlines())
                    external_hints.setdefault(key, []).append((rev_name, nlines))

        # Parse and render diff with line tracking
        hunk_re = re.compile(r'^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@')
        current_a_file = ''
        current_b_file = ''
        a_line = 0
        b_line = 0
        hint_style = f'bold {ts["warning"]}'
        self._collapsed_comment_lines = {}

        def _write_hints(key: Tuple[str, int]) -> None:
            entries = external_hints.get(key, [])
            if not entries:
                return
            # Aggregate line counts per reviewer (deduplicate)
            counts: Dict[str, int] = {}
            for name, nlines in entries:
                counts[name] = counts.get(name, 0) + nlines
            parts: List[str] = []
            for name, total in counts.items():
                parts.append(f'{name} ({total}L)')
            label = ', '.join(parts)
            self._collapsed_comment_lines[len(viewer.lines)] = key
            ruler = Text(f' \u2500\u2500 {label} \u2500\u2500', style=hint_style)
            viewer.write(ruler)

        for line in diff_out.splitlines():
            if line.startswith('diff --git '):
                viewer.write(Text(line, style='bold'))
                continue
            if line.startswith('--- '):
                if line.startswith(('--- a/', '--- /dev/null')):
                    current_a_file = line[4:]
                viewer.write(Text(line, style='bold'))
                continue
            if line.startswith('+++ '):
                if line.startswith(('+++ b/', '+++ /dev/null')):
                    current_b_file = line[4:]
                viewer.write(Text(line, style='bold'))
                continue

            hm = hunk_re.match(line)
            if hm:
                a_line = int(hm.group(1))
                b_line = int(hm.group(2))
                # Colour only the @@...@@ marker, leave context in default
                end = line.index(' @@', 3) + 3
                hunk_text = Text()
                hunk_text.append(line[:end], style=f'bold {ts["secondary"]}')
                if len(line) > end:
                    hunk_text.append(line[end:])
                viewer.write(hunk_text)
                continue

            if line.startswith('+'):
                key = (current_b_file, b_line)
                viewer.write(Text(line, style=ts['success']))
                entries = comment_map.pop(key, [])
                if entries:
                    self._comment_positions.append(len(viewer.lines))
                    _write_comments(viewer, entries, ts=ts)
                _write_hints(key)
                b_line += 1
            elif line.startswith('-'):
                key = (current_a_file, a_line)
                viewer.write(Text(line, style=ts['error']))
                entries = comment_map.pop(key, [])
                if entries:
                    self._comment_positions.append(len(viewer.lines))
                    _write_comments(viewer, entries, ts=ts)
                _write_hints(key)
                a_line += 1
            elif line.startswith(' '):
                key = (current_b_file, b_line)
                viewer.write(Text(line))
                entries = comment_map.pop(key, [])
                if entries:
                    self._comment_positions.append(len(viewer.lines))
                    _write_comments(viewer, entries, ts=ts)
                _write_hints(key)
                a_line += 1
                b_line += 1
            else:
                viewer.write(Text(line))

        # Render follow-up comments at the bottom
        _write_followup_comments(
            viewer,
            self._followup_comments.get(patch_idx + 1, []),
            self._comment_positions,
            header_position_map=self._followup_header_map,
            ts=ts,
        )
        for line_pos, entry in self._followup_header_map.items():
            msgid = str(entry.get('msgid', ''))
            if msgid:
                self._followup_positions[msgid] = line_pos

    def _show_email_preview(self, viewer: RichLog, display_idx: int) -> None:
        """Render the email that would be sent for the selected patch/cover."""
        if display_idx == 0:
            review = b4.review._get_my_review(self._series, self._usercfg)
            patch_meta = None
            commit_sha = None
        else:
            patch_idx = display_idx - 1
            if patch_idx < len(self._patches):
                patch_meta = self._patches[patch_idx]
                review = b4.review._get_my_review(patch_meta, self._usercfg)
            else:
                review = {}
                patch_meta = None
            commit_sha = (
                self._commit_shas[patch_idx]
                if patch_idx < len(self._commit_shas)
                else None
            )

        if not b4.review._has_unsent(review):
            viewer.write('[dim]No reply will be sent for this patch.[/dim]')
            return

        msg = b4.review._build_review_email(
            self._series, patch_meta, review, self._cover_text, self._topdir, commit_sha
        )
        if msg is None:
            viewer.write('[dim]No email to preview (missing message-id?).[/dim]')
            return

        _render_email_to_viewer(viewer, msg, ts=resolve_styles(self))

    def _refresh_trailer_overlay(self) -> None:
        """Update the review status overlay in the left pane."""
        overlay = self.query_one('#trailer-overlay', Static)
        target = self._get_current_review_target()
        if not target:
            overlay.display = False
            return

        ts = resolve_styles(self)
        my_email = str(self._usercfg.get('email', ''))
        text = Text()
        has_content = False
        for rev_email, review, review_target in self._get_display_reviews(target):
            if not _has_review_data(review):
                continue

            colour = self._reviewer_colour(rev_email, target, ts)
            if rev_email == my_email:
                header = 'Your review'
            else:
                header = review.get('name', rev_email)
            if review_target is not target:
                header += ' (series)'

            if has_content:
                text.append('\n')
            if getattr(self.app, 'native_ansi_color', self.app.ansi_color):
                text.append(f' {header} ', style=f'bold reverse {colour}')
            else:
                text.append(f' {header} ', style=f'bold {ts["surface"]} on {colour}')
            has_content = True

            comments = review.get('comments', [])
            if comments:
                files: set[str] = set(c.get('path', '') for c in comments)
                text.append(
                    f'\n    {len(comments)} comments across {len(files)} files',
                    style=ts['warning'],
                )
            reply = review.get('reply', '')
            if reply:
                non_quoted = sum(
                    1
                    for ln in reply.splitlines()
                    if ln.strip() and not ln.startswith('>')
                )
                text.append(
                    f'\n    {non_quoted} non-quoted reply lines', style=ts['accent']
                )
            # When a hand-edited buffer exists it is the source of truth, so
            # derive the trailers from it; otherwise fall back to the stored
            # quick-path list.  A follow-up buffer does not hold what was
            # already sent, so add that back.
            if reply:
                trailers = b4.review._merge_sent_trailers(
                    review, b4.review._parse_reply_trailers(reply)
                )
            else:
                trailers = review.get('trailers', [])
            if trailers:
                for t in trailers:
                    ttype = t.split(':', 1)[0] if ':' in t else t
                    text.append(f'\n    {ttype}', style=ts['success'])
            note = review.get('note', '')
            if note:
                lines = note.splitlines()
                summary = lines[0] if lines else ''
                text.append(f'\n    {summary}', style=ts['secondary'])
                # Find body after blank-line separator
                body_start = None
                for i, ln in enumerate(lines[1:], 1):
                    if not ln.strip():
                        body_start = i + 1
                        break
                if body_start is not None and body_start < len(lines):
                    body_words = ' '.join(lines[body_start:]).split()
                    if body_words:
                        text.append(
                            '\n    (view full note with N)', style=ts['secondary']
                        )

        if not has_content:
            overlay.display = False
            return

        overlay.update(text)
        overlay.display = True

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        """Handle patch selection in the list view."""
        item = event.item
        if isinstance(item, PatchListItem):
            self._show_content(item.patch_idx)
        elif isinstance(item, FollowupItem):
            self._show_followup_item(item)

    def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        """Handle patch highlight change in the list view."""
        item = event.item
        if isinstance(item, PatchListItem):
            self._show_content(item.patch_idx)
        elif isinstance(item, FollowupItem):
            self._show_followup_item(item)

    def _show_followup_item(self, item: 'FollowupItem') -> None:
        """Show the parent patch for a follow-up item and scroll to its comment."""
        if self._selected_idx != item.display_idx:
            self._show_content(item.display_idx)
        self._selected_followup_msgid = item.msgid
        pos = self._followup_positions.get(item.msgid)
        if pos is not None:
            viewer = self.query_one('#diff-viewer', RichLog)
            viewer.scroll_to(y=pos)

    def _get_current_review_target(self) -> Dict[str, Any]:
        """Return the tracking dict (series or patch) for the currently selected item."""
        if self._selected_idx == 0:
            return self._series
        patch_idx = self._selected_idx - 1
        if patch_idx < len(self._patches):
            return self._patches[patch_idx]
        return {}

    def _get_display_reviews(
        self, target: Dict[str, Any]
    ) -> List[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
        """Reviews to display, with their original targets for attribution.

        Without a cover letter there is no series entry in the patch list.
        Show its notes alongside each patch, keeping the review data separate
        so the same reviewer can have both a patch note and a series note.
        """
        targets = [target]
        if not self._has_cover and target is not self._series:
            targets.append(self._series)
        my_email = str(self._usercfg.get('email', ''))
        entries: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
        for review_target in targets:
            reviews = review_target.get('reviews', {})
            for addr in sorted(reviews, key=lambda addr: (addr != my_email, addr)):
                review = reviews[addr]
                if review_target is not target:
                    # Only notes belong in this extra display: comments and
                    # trailers remain attached to the message they refer to.
                    if not review.get('note'):
                        continue
                    review = {
                        'name': review.get('name', addr),
                        'note': review['note'],
                    }
                entries.append((addr, review, review_target))
        return entries

    def _ensure_review(self, target: Dict[str, Any]) -> Dict[str, Any]:
        """Return the current user's review sub-dict, creating it if needed."""
        return b4.review._ensure_my_review(target, self._usercfg)

    def _reviewer_colour(
        self, email: str, target: Dict[str, Any], ts: Optional[Dict[str, str]] = None
    ) -> str:
        """Return a stable colour for a reviewer email.

        Current user always gets index 0; others are sorted by email
        and assigned cyclically from the rest of the palette.
        *ts* is a resolved theme styles dict from :func:`resolve_styles`.
        """
        palette = (
            reviewer_colours(ts)
            if ts
            else [
                'dark_goldenrod',
                'dark_green',
                'dark_cyan',
                'dark_magenta',
                'dark_red',
                'dark_blue',
            ]
        )
        my_email = self._usercfg.get('email', '')
        if email == my_email:
            return palette[0]
        reviewers = set(target.get('reviews', {}))
        if not self._has_cover and target is not self._series:
            # Series notes are shown next to this patch, so count their
            # authors too: one person keeps one colour in the combined view.
            reviewers.update(self._series.get('reviews', {}))
        others = sorted(e for e in reviewers if e != my_email)
        idx = others.index(email) if email in others else 0
        return palette[1 + (idx % (len(palette) - 1))]

    def _is_diff_focused(self) -> bool:
        """Check if the diff viewer (right pane) has focus."""
        viewer = self.query_one('#diff-viewer', RichLog)
        return self.focused is viewer

    def action_j_key(self) -> None:
        if self._is_diff_focused():
            self.query_one('#diff-viewer', RichLog).scroll_down()
        else:
            self.action_next_patch()

    def action_k_key(self) -> None:
        if self._is_diff_focused():
            self.query_one('#diff-viewer', RichLog).scroll_up()
        else:
            self.action_prev_patch()

    def action_prev_patch(self) -> None:
        lv = self.query_one('#patch-list', ListView)
        if lv.index is not None and lv.index > 0:
            lv.index -= 1
            lv.scroll_visible()

    def action_next_patch(self) -> None:
        lv = self.query_one('#patch-list', ListView)
        if lv.index is not None and lv.index < len(lv.children) - 1:
            lv.index += 1
            lv.scroll_visible()

    def action_page_down(self) -> None:
        self.query_one('#diff-viewer', RichLog).scroll_page_down()

    def action_page_up(self) -> None:
        self.query_one('#diff-viewer', RichLog).scroll_page_up()

    def action_scroll_left(self) -> None:
        self.query_one('#diff-viewer', RichLog).scroll_left()

    def action_scroll_right(self) -> None:
        self.query_one('#diff-viewer', RichLog).scroll_right()

    def _get_navigable_comment_positions(self) -> List[int]:
        """Return comment positions to navigate, including collapsed hints."""
        if self._comment_positions:
            return self._comment_positions
        if self._collapsed_comment_lines:
            return sorted(self._collapsed_comment_lines.keys())
        return []

    def action_next_comment(self) -> None:
        """Scroll to the next review comment in the diff view."""
        positions = self._get_navigable_comment_positions()
        if not positions:
            self.notify('No comments in this patch', severity='warning')
            return
        viewer = self.query_one('#diff-viewer', RichLog)
        current_y = int(viewer.scroll_y)
        # Show a few lines of diff context above the comment
        context = 5
        # Account for the context offset when determining current position
        viewed_pos = current_y + context
        for pos in positions:
            if pos > viewed_pos:
                viewer.scroll_to(y=max(0, pos - context))
                return
        self.notify('No more comments below', severity='information')

    def action_prev_comment(self) -> None:
        """Scroll to the previous review comment in the diff view."""
        positions = self._get_navigable_comment_positions()
        if not positions:
            self.notify('No comments in this patch', severity='warning')
            return
        viewer = self.query_one('#diff-viewer', RichLog)
        current_y = int(viewer.scroll_y)
        # Show a few lines of diff context above the comment
        context = 5
        # Account for the context offset when determining current position
        viewed_pos = current_y + context
        for pos in reversed(positions):
            if pos < viewed_pos:
                viewer.scroll_to(y=max(0, pos - context))
                return
        self.notify('No more comments above', severity='information')

    def check_action(self, action: str, parameters: Tuple[Any, ...]) -> Optional[bool]:
        """Show/hide mode-specific bindings in the footer."""
        if action == 'edit_reply' and self._selected_followup_msgid is not None:
            return True
        if action == 'agent':
            config = b4.get_main_config()
            if not config.get('review-agent-command') or not config.get(
                'review-agent-prompt-path'
            ):
                return False
            return not self._preview_mode
        if action == 'prior_review':
            if not self._series.get('prior-review-context'):
                return False
            return not self._preview_mode
        if action == 'range_diff':
            if not self._has_other_revisions:
                return False
            return not self._preview_mode
        if action == 'check':
            return not self._preview_mode
        if action in self._REVIEW_ACTIONS:
            return not self._preview_mode
        if action in self._EMAIL_ACTIONS:
            return self._preview_mode
        return True

    def action_toggle_preview(self) -> None:
        """Toggle between review mode and email mode."""
        self._preview_mode = not self._preview_mode
        self._show_content(self._selected_idx)
        self._refresh_title_bar()
        self.refresh_bindings()

    def action_trailer(self) -> None:
        """Open the trailer selection popup with current state pre-populated."""
        target = self._get_current_review_target()
        if not target:
            return
        review_now = b4.review._get_my_review(target, self._usercfg)
        existing_reply = review_now.get('reply', '')
        if existing_reply:
            # Pre-toggle from what is actually in the buffer (the source of
            # truth), not a possibly-stale trailers list.  A follow-up buffer
            # does not hold what was already sent, so add that back.
            existing_trailers = b4.review._merge_sent_trailers(
                review_now, b4.review._parse_reply_trailers(existing_reply)
            )
        else:
            existing_trailers = review_now.get('trailers', [])

        def _on_trailer(result: Optional[List[str]]) -> None:
            if result is None:
                return
            review = self._ensure_review(target)

            # When a hand-edited reply buffer exists it is authoritative:
            # insert/remove the trailer line within the text itself and
            # re-derive the display index, rather than maintaining a separate
            # list and reassembling.  Only the menu's own trailer names are
            # touched — a hand-typed Fixes:/Cc:/... stays where the
            # maintainer put it.  Cross-patch consolidation is skipped in
            # this mode — the trailer lives inside the maintainer's prose.
            reply_text = review.get('reply', '')
            if reply_text:
                reply_text = b4.review._sync_reply_trailers(
                    reply_text,
                    result,
                    self._default_identity,
                    sent=review.get('sent', {}).get('trailers', []),
                )
                review['reply'] = reply_text
                trailers_now = b4.review._merge_sent_trailers(
                    review, b4.review._parse_reply_trailers(reply_text)
                )
                if trailers_now:
                    review['trailers'] = trailers_now
                else:
                    review.pop('trailers', None)
                self._save_tracking()
                self._refresh_patch_item(self._selected_idx)
                self._show_content(self._selected_idx)
                if trailers_now:
                    self.notify(f'Trailers updated ({len(trailers_now)})')
                else:
                    self.notify('Trailers removed')
                return

            # Build the new trailer list from the selected names
            result = b4.review._selected_trailer_names(
                result, review.get('sent', {}).get('trailers', [])
            )
            new_trailers = [f'{name}: {self._default_identity}' for name in result]
            # If adding to a patch, filter out trailers already on the cover letter
            if self._selected_idx > 0 and new_trailers:
                cover_trailers = b4.review._get_my_review(
                    self._series, self._usercfg
                ).get('trailers', [])
                cover_names = {
                    t.split(':', 1)[0].strip().lower() for t in cover_trailers
                }
                overlap = [r for r in result if r.lower() in cover_names]
                if overlap:
                    self.notify(
                        f'{", ".join(overlap)} already on cover letter',
                        severity='warning',
                    )
                    new_trailers = [
                        t
                        for t in new_trailers
                        if t.split(':', 1)[0].strip().lower() not in cover_names
                    ]
            old_trailers: List[str] = review.get('trailers', [])
            if new_trailers == old_trailers:
                return
            if new_trailers:
                review['trailers'] = new_trailers
            else:
                review.pop('trailers', None)
                b4.review._cleanup_review(target, self._usercfg)
            # Consolidate trailers between cover and patches
            promoted = False
            if self._selected_idx == 0 and new_trailers:
                # Cover letter trailer applies to all patches —
                # remove matching per-patch trailers
                new_names = {t.split(':', 1)[0].strip().lower() for t in new_trailers}
                for pidx, patch in enumerate(self._patches):
                    preview = b4.review._get_my_review(patch, self._usercfg)
                    pt = preview.get('trailers', [])
                    if not pt:
                        continue
                    remaining = [
                        t
                        for t in pt
                        if t.split(':', 1)[0].strip().lower() not in new_names
                    ]
                    if remaining != pt:
                        if remaining:
                            preview['trailers'] = remaining
                        else:
                            preview.pop('trailers', None)
                            b4.review._cleanup_review(patch, self._usercfg)
                        self._refresh_patch_item(pidx + 1)
            elif (
                self._has_cover
                and self._selected_idx > 0
                and new_trailers
                and self._patches
            ):
                # Check if all patches now have the same trailer set —
                # if so, promote to cover letter
                new_names = {t.split(':', 1)[0].strip().lower() for t in new_trailers}
                all_match = True
                for patch in self._patches:
                    preview = b4.review._get_my_review(patch, self._usercfg)
                    pt = preview.get('trailers', [])
                    patch_names = {t.split(':', 1)[0].strip().lower() for t in pt}
                    if patch_names != new_names:
                        all_match = False
                        break
                if all_match:
                    cover_review = self._ensure_review(self._series)
                    cover_review['trailers'] = new_trailers
                    for pidx, patch in enumerate(self._patches):
                        preview = b4.review._get_my_review(patch, self._usercfg)
                        preview.pop('trailers', None)
                        b4.review._cleanup_review(patch, self._usercfg)
                        self._refresh_patch_item(pidx + 1)
                    self._refresh_patch_item(0)
                    promoted = True
            self._save_tracking()
            self._refresh_patch_item(self._selected_idx)
            self._show_content(self._selected_idx)
            if promoted:
                self.notify(f'Trailers promoted to cover letter ({len(new_trailers)})')
            elif new_trailers:
                self.notify(f'Trailers updated ({len(new_trailers)})')
            else:
                self.notify('Trailers removed')

        self.push_screen(TrailerScreen(existing_trailers), _on_trailer)

    def action_edit_reply(self) -> None:
        """Open $EDITOR for reply editing."""
        if self._selected_followup_msgid is not None:
            for entry in self._followup_comments.get(self._selected_idx, []):
                if entry.get('msgid') == self._selected_followup_msgid:
                    self._compose_followup_reply(entry)
                    return
        target = self._get_current_review_target()
        if not target:
            return
        review = self._ensure_review(target)
        # Buffers stored by older versions may carry editor CRLF endings;
        # canonicalize before seeding the editor so the round-trip heals them.
        existing_reply = b4.review._normalize_line_endings(review.get('reply', ''))

        # Get the real diff and message body for position resolution when
        # parsing the edited buffer back.  message_text re-anchors :message
        # comments after the editor re-wraps the quoted body (see
        # _resolve_message_positions); real_diff re-anchors diff comments.
        if self._selected_idx > 0:
            patch_idx = self._selected_idx - 1
            if patch_idx >= len(self._commit_shas):
                return
            sha = self._commit_shas[patch_idx]
            ecode, real_diff = b4.git_run_command(
                self._topdir, ['diff', f'{sha}~1', sha, '--']
            )
            if ecode > 0:
                self.notify('Could not get diff', severity='error')
                return
            ecode, commit_msg = b4.git_run_command(
                self._topdir, ['show', '--format=%B', '--no-patch', sha, '--']
            )
            if ecode > 0:
                self.notify('Could not get commit message', severity='error')
                return
            message_text = commit_msg.strip()
            patch_meta = (
                self._patches[patch_idx] if patch_idx < len(self._patches) else {}
            )
            basement_text = patch_meta.get('basement', '')
            if existing_reply:
                editor_text = existing_reply
            else:
                all_reviews = target.get('reviews', {})
                my_email = str(self._usercfg.get('email', ''))
                editor_text = b4.review._render_quoted_diff_with_comments(
                    real_diff,
                    all_reviews,
                    my_email,
                    commit_msg=message_text,
                    basement=basement_text,
                )
        else:
            real_diff = ''
            message_text = self._cover_text
            basement_text = ''
            if existing_reply:
                editor_text = existing_reply
            else:
                all_reviews = target.get('reviews', {})
                my_email = str(self._usercfg.get('email', ''))
                editor_text = b4.review._render_quoted_diff_with_comments(
                    '', all_reviews, my_email, commit_msg=self._cover_text
                )

        result = suspend_and_edit(
            self,
            editor_text.encode(),
            'reply.b4-review.eml',
            topdir=self._topdir,
        )
        if result is None:
            return
        if not result:
            self.notify('Editor returned no content')
            return
        reply_text = result.decode(errors='replace')
        if reply_text == editor_text:
            if existing_reply and review.get('reply') != existing_reply:
                # No edits, but the stored buffer had legacy CRLF endings —
                # persist the canonicalized form so it stops confusing views.
                review['reply'] = existing_reply
                self._save_tracking()
            self.notify('No changes made')
            return
        # The edited buffer is the single source of truth: store it verbatim
        # and never mutate it here.  Trailers the maintainer typed stay where
        # they put them, and the buffer is what gets sent (trimmed only on the
        # quoted diff at send time).
        review['reply'] = reply_text

        # Derive the display index from the same buffer.  These drive the
        # code-viewer annotations and the trailer overlay/menu only; they are
        # never fed back to construct the outgoing email.
        #
        # _extract_editor_comments strips | lines (unadopted external
        # comments) before parsing, so only adopted ones are kept.
        new_comments = b4.review._merge_sent_comments(
            review,
            b4.review._extract_editor_comments(
                reply_text,
                diff_text=real_diff,
                message_text=message_text,
                basement_text=basement_text,
            ),
        )
        if new_comments:
            review['comments'] = new_comments
        else:
            review.pop('comments', None)

        trailer_strs = b4.review._merge_sent_trailers(
            review, b4.review._parse_reply_trailers(reply_text)
        )
        if trailer_strs:
            review['trailers'] = trailer_strs
        else:
            review.pop('trailers', None)
        self._save_tracking()
        self._refresh_patch_item(self._selected_idx)
        self._show_content(self._selected_idx)
        if new_comments:
            files = set(c['path'] for c in new_comments)
            self.notify(f'{len(new_comments)} comments across {len(files)} files')
        else:
            self.notify('Reply saved')

    def action_discard_review(self) -> None:
        """Confirm and discard the selected patch or cover review draft."""
        if not self._preview_mode:
            return
        target = self._get_current_review_target()
        if not target:
            return

        review = b4.review._get_my_review(target, self._usercfg)
        if not b4.review._has_review_draft(review):
            self.notify('No unsent review draft to discard')
            return

        if self._selected_idx == 0:
            target_kind = 'cover letter'
            subject = self._cover_subject_clean or str(self._series.get('subject', ''))
        else:
            target_kind = 'patch'
            patch_idx = self._selected_idx - 1
            subject = (
                self._commit_subjects[patch_idx]
                if patch_idx < len(self._commit_subjects)
                else str(target.get('title', ''))
            )

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if not confirmed:
                return
            if not b4.review._discard_review_draft(target, self._usercfg):
                return
            saved = self._save_tracking()
            self._refresh_patch_item(self._selected_idx)
            self._show_content(self._selected_idx)
            self.refresh_bindings()
            if saved:
                self.notify('Review draft discarded')
            else:
                self.notify(
                    f'Draft discarded, but could not record it on {self._branch}',
                    severity='warning',
                )

        self.push_screen(
            ConfirmScreen(
                'Discard review draft?',
                [
                    f'Discard your unsent review draft for this {target_kind}?',
                    '',
                    'Your unsent reply, inline comments, trailers, and manual '
                    'review state will be removed.',
                    "What you already sent, private notes, and other reviewers' "
                    'feedback are kept.',
                    'This does not change the patch commit or recall sent mail.',
                ],
                border='$warning',
                subject=subject,
            ),
            _on_confirm,
        )

    def action_prior_review(self) -> None:
        """Show prior revision review context."""
        context = self._series.get('prior-review-context', '')
        if not context:
            self.notify('No prior review context available', severity='information')
            return
        self.push_screen(PriorReviewScreen(context))

    def action_range_diff(self) -> None:
        """Show range-diff for the current patch against another revision."""
        change_id = self._series.get('change-id', '')
        if not change_id:
            self.notify('No change-id known for this series', severity='warning')
            return
        current_rev = int(self._series.get('revision', 1))

        identifier = b4.review.tracking.get_repo_identifier(self._topdir)
        if not identifier or not b4.review.tracking.db_exists(identifier):
            self.notify('No tracking data for this repository', severity='warning')
            return

        try:
            conn = b4.review.tracking.get_db(identifier)
            revisions = b4.review.tracking.get_revisions(conn, change_id)
            conn.close()
        except Exception as ex:
            self.notify(f'Could not load revisions: {ex}', severity='error')
            return

        others = [r for r in revisions if r['revision'] != current_rev]
        if not others:
            self.notify('No other known revisions of this series', severity='warning')
            return

        self.push_screen(
            RangeDiffScreen(current_rev, revisions),
            callback=lambda chosen: self._on_range_diff_selected(
                chosen, identifier, change_id, current_rev
            ),
        )

    def _on_range_diff_selected(
        self,
        chosen: Optional[int],
        identifier: str,
        change_id: str,
        current_rev: int,
    ) -> None:
        """Compute the range-diff and page the current patch's slice of it."""
        if chosen is None:
            return
        # Focus on the selected patch; the cover letter gets the full series
        sha = ''
        patch_idx = self._selected_idx - 1
        if patch_idx >= 0 and patch_idx < len(self._commit_shas):
            sha = self._commit_shas[patch_idx]

        with suspended(self):
            out = compute_range_diff(
                self._topdir, identifier, change_id, current_rev, chosen
            )
            if out is None:
                _wait_for_enter()
                return
            if not out:
                logger.info(
                    'No differences found between v%d and v%d',
                    min(chosen, current_rev),
                    max(chosen, current_rev),
                )
                _wait_for_enter()
                return
            if sha:
                block = filter_range_diff_for_commit(out, sha)
                if block is None:
                    logger.info(
                        'Current patch not found in range-diff, showing all patches'
                    )
                else:
                    out = block
            b4.view_in_pager(out.encode(), filehint='range-diff.txt')

    def action_edit_note(self) -> None:
        """View notes or jump straight to editor if none exist."""
        target = self._get_current_review_target()
        if not target:
            return

        display_reviews = self._get_display_reviews(target)
        has_any_notes = any(r.get('note', '') for _addr, r, _target in display_reviews)

        if not has_any_notes:
            # No notes at all — go straight to the external editor
            self._edit_note_in_editor(target, '')
            return

        # Build formatted text showing all reviewers' notes
        my_email = str(self._usercfg.get('email', ''))
        ts = resolve_styles(self)
        note_entries: List[Tuple[str, str, str]] = []
        for rev_email, review, review_target in display_reviews:
            note = review.get('note', '')
            if not note:
                continue
            if rev_email == my_email:
                header = 'Your note'
            else:
                name = review.get('name', rev_email)
                header = name
            if review_target is not target:
                header += ' (series)'
            colour = self._reviewer_colour(rev_email, target, ts)
            note_entries.append((header, colour, note))

        shows_series = any(t is not target for _a, _r, t in display_reviews)

        def _on_note(result: Optional[str]) -> None:
            if result is None:
                return
            if result == '__EDIT__':
                my_note = b4.review._get_my_review(target, self._usercfg).get(
                    'note', ''
                )
                self._edit_note_in_editor(target, my_note)
            elif result == '__DELETE__':
                if shows_series:
                    self._confirm_delete_with_series(target)
                else:
                    self._delete_all_notes(target)

        # Series notes are read-only here: e always opens the patch note.
        edit_label = 'edit patch note' if shows_series else 'edit'
        self.push_screen(NoteScreen(note_entries, edit_label), _on_note)

    def _confirm_delete_with_series(self, target: Dict[str, Any]) -> None:
        """Delete notes on *target* and the series, once the user agrees.

        Series notes are shown on every patch, so a single key press here
        removes far more than the notes of the selected patch.
        """

        def _on_confirm(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._delete_all_notes(target, include_series=True)

        self.push_screen(
            ConfirmScreen(
                title='Delete all notes?',
                body=[
                    'This also deletes the series notes,',
                    'which are shown on every patch.',
                ],
                border='$warning',
                title_colour='$warning',
            ),
            _on_confirm,
        )

    _NOTE_FOOTER = (
        '\n\n'
        '# Add a private note about this patch. It will not be sent in your\n'
        '# email reply, but it will be stored in the tracking commit and\n'
        '# viewable by anyone if you push this branch to any remote.\n'
        '#\n'
        '# This trailing block of # lines will be removed. Any # you write\n'
        '# above it is kept as part of your note.\n'
    )

    def _edit_note_in_editor(self, target: Dict[str, Any], existing: str) -> None:
        """Launch $EDITOR for the maintainer's note on *target*."""
        editor_text = existing + self._NOTE_FOOTER
        result = suspend_and_edit(
            self, editor_text.encode(), 'note.txt', topdir=self._topdir
        )
        if result is None:
            return
        if not result:
            self.notify('Editor returned no content')
            return
        raw_text = result.decode(errors='replace')
        note_text = b4.review._strip_note_footer(raw_text)
        if note_text == existing.strip():
            self.notify('No changes made')
            return
        review = self._ensure_review(target)
        if note_text:
            review['note'] = note_text
        elif 'note' in review:
            del review['note']
        b4.review._cleanup_review(target, self._usercfg)
        self._save_tracking()
        self._refresh_patch_item(self._selected_idx)
        self._show_content(self._selected_idx)
        if note_text:
            self.notify('Note saved')
        else:
            self.notify('Note deleted')

    def _delete_all_notes(
        self, target: Dict[str, Any], include_series: bool = False
    ) -> None:
        """Delete all displayed notes from their original review targets."""
        targets = [target]
        if include_series:
            targets.append(self._series)
        changed = False
        for note_target in targets:
            all_reviews = note_target.get('reviews', {})
            my_email = self._usercfg.get('email', '')
            for addr in list(all_reviews):
                review = all_reviews[addr]
                if 'note' not in review:
                    continue
                del review['note']
                changed = True
                # Drop reviewers left with nothing to show
                if _has_review_data(review):
                    continue
                if addr == my_email:
                    b4.review._cleanup_review(note_target, self._usercfg)
                else:
                    del all_reviews[addr]
        if changed:
            self._save_tracking()
            self._refresh_patch_item(self._selected_idx)
            self._show_content(self._selected_idx)
            self.notify('All notes deleted')
        else:
            self.notify('No notes to delete')

    def action_edit_tocc(self) -> None:
        """Edit To/Cc/Bcc recipients for the current patch or series."""
        if self._selected_idx == 0:
            target = self._series
        else:
            target = self._patches[self._selected_idx - 1]

        header_info = target.get('header-info', {})
        to_addrs = header_info.get('to', '')
        cc_addrs = header_info.get('cc', '')
        bcc_addrs = header_info.get('bcc', '')
        show_apply_all = len(self._patches) > 0

        def _on_tocc_result(saved: Optional[bool]) -> None:
            if not saved:
                return
            # The ToCcScreen was just dismissed; grab results from it
            to_str = _tocc_screen.to_result
            cc_str = _tocc_screen.cc_result
            bcc_str = _tocc_screen.bcc_result
            apply_all = _tocc_screen.apply_all

            if apply_all:
                targets = [self._series] + list(self._patches)
            else:
                targets = [target]

            for t in targets:
                hi = t.setdefault('header-info', {})
                hi['to'] = to_str
                hi['cc'] = cc_str
                hi['tocc-edited'] = True
                if bcc_str:
                    hi['bcc'] = bcc_str
                elif 'bcc' in hi:
                    del hi['bcc']

            self._save_tracking()
            self._show_content(self._selected_idx)
            self.notify('Recipients updated')

        _tocc_screen = ToCcScreen(to_addrs, cc_addrs, bcc_addrs, show_apply_all)
        self.push_screen(_tocc_screen, _on_tocc_result)

    def action_patch_done(self) -> None:
        """Toggle the explicit 'done' state on the current patch."""
        target = self._get_current_review_target()
        if not target:
            return
        new_state = b4.review._toggle_patch_done(target, self._usercfg)
        self._save_tracking()
        self._refresh_patch_item(self._selected_idx)
        total = len(self._commit_shas)
        label = 'cover' if self._selected_idx == 0 else f'{self._selected_idx}/{total}'
        self.notify(
            f'{label} marked as done'
            if new_state == 'done'
            else f'{label} unmarked done'
        )

    def action_patch_skip(self) -> None:
        """Toggle the explicit 'skip' state on the current patch."""
        target = self._get_current_review_target()
        if not target:
            return
        current = b4.review._get_patch_state(target, self._usercfg)
        new_state = '' if current == 'skip' else 'skip'
        b4.review._set_patch_state(target, self._usercfg, new_state)
        self._save_tracking()
        if self._is_hidden(target):
            # Patch just got skipped while hiding is on — repopulate
            self._selected_idx = 0 if self._has_cover else 1
            self._populate_patch_list()
            self._show_content(self._selected_idx)
        else:
            self._refresh_patch_item(self._selected_idx)
            if self._preview_mode:
                self._show_content(self._selected_idx)
        total = len(self._commit_shas)
        label = 'cover' if self._selected_idx == 0 else f'{self._selected_idx}/{total}'
        self.notify(f'{label} skipped' if new_state else f'{label} unskipped')
        self.refresh_bindings()

    def action_hide_skipped(self) -> None:
        """Toggle visibility of skipped patches in the patch list."""
        self._hide_skipped = not self._hide_skipped
        self._rebuild_patch_list()
        self.notify(
            'Skipped patches hidden' if self._hide_skipped else 'Skipped patches shown'
        )

    def action_send(self) -> None:
        """Collect review emails and show send confirmation dialog.

        Drafts do not hold the send back: the dialog lists them, and they
        are marked done once the mail is out.
        """
        self._save_tracking()

        drafts: List[Tuple[int, Dict[str, Any]]] = []
        mark_done: List[Tuple[str, str]] = []
        total = len(self._commit_shas)
        all_targets = [(0, self._series)] + [
            (i + 1, p) for i, p in enumerate(self._patches)
        ]
        for display_idx, target in all_targets:
            if b4.review._get_patch_state(target, self._usercfg) == 'draft':
                label = 'cover' if display_idx == 0 else f'{display_idx}/{total}'
                drafts.append((display_idx, target))
                mark_done.append((label, b4.review._draft_note(target, self._usercfg)))

        to_send = b4.review.collect_review_emails(
            self._series,
            self._patches,
            self._cover_text,
            self._topdir,
            self._commit_shas,
        )
        msgs = [msg for _review, msg in to_send]
        if not msgs:
            self.notify('No review data to send.')
            return
        skipped_msgids = {
            str(msg['Message-Id'])
            for review, msg in to_send
            if review.get('patch-state') == 'skip'
        }

        def _on_send_confirmed(answer: Optional[str]) -> None:
            if answer == 'preview':
                self.action_toggle_preview()
                return
            if answer != 'send':
                return
            sent = send_suspended(
                self, msgs, patatt_sign=self._patatt_sign, dryrun=self._email_dryrun
            )
            if sent is None:
                return
            if self._email_dryrun:
                # Nothing went out, so there is nothing to record. Stamping
                # sent-revision here would make the next real session treat
                # these reviews as already sent and offer none of them.
                self.notify(f'Dry-run: {len(msgs)} review email(s) logged, not sent')
                return
            self.notify(f'Sent {sent} review email(s).')

            # The mail is out; everything below only records that. It gets its
            # own handler so a bookkeeping failure is never reported as a send
            # failure, and never escapes this screen callback.
            try:
                self._reply_sent = True
                self._tracking['series']['status'] = 'replied'
                for _idx, target in drafts:
                    b4.review._set_patch_state(target, self._usercfg, 'done')
                # Record what every sent review carried, so that the next
                # send only carries what is added since.
                current_rev = int(self._series.get('revision', 1))
                for review, _msg in to_send:
                    b4.review._mark_review_sent(review, current_rev)
                if not self._save_tracking():
                    # Silence here means the next session offers these reviews
                    # as unsent and the maintainer sends them twice.
                    self.notify(
                        f'Sent, but could not record it on {self._branch}',
                        severity='warning',
                    )
                for display_idx, _target in drafts:
                    self._refresh_patch_item(display_idx)
                self._mark_patches_answered(msgs)
                mark_outgoing_seen(msgs)
                if self._hide_skipped:
                    # Skipped patches were only listed for the mail they
                    # had left to send
                    self._rebuild_patch_list()
            except Exception as ex:
                logger.debug('Post-send bookkeeping failed: %s', ex, exc_info=True)
                self.notify(f'Sent, but recording it failed: {ex}', severity='warning')

        self.push_screen(
            SendScreen(
                msgs,
                skipped_msgids=skipped_msgids,
                mark_done=mark_done,
                offer_preview=not self._preview_mode,
            ),
            _on_send_confirmed,
        )

    def on_click(self, event: Click) -> None:
        """Detect clicks on follow-up headers or hint gutter markers."""
        try:
            viewer = self.query_one('#diff-viewer', RichLog)
        except Exception:
            return
        region = viewer.content_region
        if not region.contains(event.screen_x, event.screen_y):
            return
        content_line = int(viewer.scroll_y) + (event.screen_y - region.y)
        # Click on hint gutter → nudge to press f
        click_col = event.screen_x - region.x + int(viewer.scroll_x)
        if click_col == 0 and content_line in self._collapsed_comment_lines:
            self.notify('Press f to display inline comments')
            event.stop()
            return
        # Click on follow-up header → quick reply
        if self._followup_header_map:
            entry = self._followup_header_map.get(content_line)
            if entry:
                self._compose_followup_reply(entry)
                event.stop()

    def _compose_followup_reply(
        self, entry: Dict[str, Any], initial_text: Optional[str] = None
    ) -> None:
        """Compose a reply to a follow-up message using the external editor.

        If *initial_text* is given (re-edit loop), use it directly instead of
        building the attribution+quote from the entry.
        """
        if initial_text is not None:
            editor_text = initial_text
        else:
            orig_date = entry.get('date', '')
            orig_author = entry.get('fromname', '') or entry.get('fromemail', '')
            body = entry.get('body', '')
            quoted = '\n'.join(f'> {line}' for line in body.splitlines())
            editor_text = (
                '# Put ">--cut--" alone on a line to discard quoted context above it\n'
                '# back to your last note; b4 resolves it when you send.\n'
                '#\n'
                f'On {orig_date}, {orig_author} wrote:\n{quoted}\n\n'
            )

        result = suspend_and_edit(
            self, editor_text.encode(), 'reply.eml', topdir=self._topdir
        )
        if result is None:
            return
        reply_text = result.decode(errors='replace')
        if reply_text == editor_text:
            self.notify('No changes made')
            return

        def _on_preview(action: Optional[str]) -> None:
            if action == 'send':
                self._send_followup_reply(entry, reply_text)
            elif action == 'edit':
                self._compose_followup_reply(entry, reply_text)

        self.push_screen(FollowupReplyPreviewScreen(entry, reply_text), _on_preview)

    def _send_followup_reply(self, entry: Dict[str, Any], text: str) -> None:
        """Build and immediately send a quick reply to a follow-up message."""
        reply_text = prepare_followup_reply_body(text)
        msg = entry['lmsg'].make_reply(reply_text)
        sent = send_suspended(
            self, [msg], patatt_sign=self._patatt_sign, dryrun=self._email_dryrun
        )
        if sent is None:
            return
        if self._email_dryrun:
            self.notify(f'Dry-run: reply to {entry["fromemail"]} logged, not sent')
        else:
            mark_outgoing_seen([msg])
            self.notify(f'Reply sent to {entry["fromemail"]}')

    def _load_followup_msgs(self, msgs: List[Any]) -> None:
        """Parse msgs into follow-up comments and refresh the display."""
        cover_msgid = self._series.get('header-info', {}).get('msgid')

        self._followup_comments = b4.review.tracking._parse_msgs_to_followup_comments(
            msgs, cover_msgid, self._patches
        )
        count = sum(len(fc_list) for fc_list in self._followup_comments.values())

        # Extract inline diff comments from follow-ups that quote patches
        inline_count = self._integrate_followup_inline(self._followup_comments)

        # Count stored external inline comments (sashiko, agents)
        my_email = str(self._usercfg.get('email', ''))
        ext_count = sum(
            len(rev.get('comments', []))
            for patch in self._patches
            for addr, rev in patch.get('reviews', {}).items()
            if addr != my_email
        )

        parts = []
        if count:
            parts.append(f'{count} follow-up(s)')
        if inline_count:
            parts.append(f'{inline_count} inline comment(s)')
        if ext_count:
            parts.append(f'{ext_count} external review comment(s)')
        if parts:
            self.notify(f'Loaded {", ".join(parts)}')
        else:
            self.notify('No follow-up comments found')
        self._populate_patch_list()
        self._show_content(self._selected_idx)

    def _integrate_followup_inline(
        self,
        followup_comments: Dict[int, List[Dict[str, Any]]],
    ) -> int:
        """Store follow-up inline comments, see _apply_followup_inline_comments().

        Returns the number of inline comments integrated.
        """
        integrated = b4.review._apply_followup_inline_comments(
            self._topdir,
            self._commit_shas,
            self._patches,
            followup_comments,
            str(self._usercfg.get('email', '')),
        )
        if integrated:
            self._save_tracking()
        return integrated

    def action_followups(self) -> None:
        """Toggle follow-up comments on/off."""
        # ── Toggle off ────────────────────────────────────────────────────────
        if self._show_external_comments:
            self._show_external_comments = False
            self._followup_comments = {}
            self._followup_positions = {}
            self._populate_patch_list()
            self._show_content(self._selected_idx)
            return

        cover_msgid = self._series.get('header-info', {}).get('msgid')
        if not cover_msgid:
            self.notify('No message-id for cover letter', severity='error')
            return

        self._show_external_comments = True

        # ── Try local blob first, fall back to lore in background ────────────
        blob_sha = self._series.get('thread-blob', '')
        self.notify('Loading follow-ups\u2026')
        run_lore_worker(
            self,
            lambda: self._fetch_followups_bg(cover_msgid, blob_sha),
            name='_followup_worker',
        )

    def _fetch_rethreaded_threads(
        self, blob_sha: str
    ) -> Optional[List[email.message.EmailMessage]]:
        """Fetch threads for each real patch in a rethreaded series."""
        all_msgs: List[email.message.EmailMessage] = []
        seen_msgids: Set[str] = set()
        fetched_patches: Set[str] = set()
        for patch_meta in self._patches:
            # One lore fetch per patch; bail promptly on cancel/exit.
            if worker_cancelled():
                break
            pmsgid = patch_meta.get('header-info', {}).get('msgid', '')
            if not pmsgid or pmsgid in fetched_patches:
                continue
            fetched_patches.add(pmsgid)
            thread = get_thread_msgs(
                self._topdir, pmsgid, blob_sha=blob_sha, quiet=True
            )
            if thread:
                for msg in thread:
                    c_msgid = b4.LoreMessage.get_clean_msgid(msg)
                    if c_msgid and c_msgid not in seen_msgids:
                        all_msgs.append(msg)
                        seen_msgids.add(c_msgid)
        return all_msgs or None

    def _fetch_followups_bg(self, cover_msgid: str, blob_sha: str) -> None:
        """Load follow-ups from local blob or lore (background thread)."""
        try:
            with _quiet_worker():
                if self._series.get('is-rethreaded'):
                    # Rethreaded series: fetch each real patch's thread
                    msgs = self._fetch_rethreaded_threads(blob_sha)
                else:
                    msgs = get_thread_msgs(
                        self._topdir, cover_msgid, blob_sha=blob_sha, quiet=True
                    )
        except liblore.OperationCancelledError:
            # The fetch was cancelled (app shutdown or navigating away).
            # Leave the UI as-is rather than surfacing a spurious error.
            return
        except Exception as ex:
            # The worker runs with exit_on_error=False, so an unhandled
            # exception would otherwise vanish silently and leave the
            # "Loading follow-ups…" notice dangling.  Fall through to the
            # not-loaded path, which notifies and still shows the patch list.
            logger.debug('follow-up fetch failed: %s', ex, exc_info=True)
            msgs = None

        if not msgs:

            def _no_msgs() -> None:
                self.notify('Could not load thread', severity='error')
                # Still refresh to show external comments (sashiko etc.)
                self._populate_patch_list()
                self._show_content(self._selected_idx)

            self.app.call_from_thread(_no_msgs)
            return

        # Cache the thread locally if we fetched from lore.
        if not blob_sha:
            change_id = self._series.get('change-id')
            if change_id:
                with _quiet_worker():
                    new_sha = b4.review.tracking._store_thread_blob(
                        self._topdir, change_id, msgs
                    )
                if new_sha:
                    self._series['thread-blob'] = new_sha

        def _finish() -> None:
            self._load_followup_msgs(msgs)
            self._mark_followup_msgs_seen(msgs)
            self._detect_maintainer_replies(msgs)

        self.app.call_from_thread(_finish)

    def _mark_followup_msgs_seen(self, msgs: List[Any]) -> None:
        """Mark all follow-up messages as Seen in the messages DB."""
        entries = []
        for msg in msgs:
            mid = b4.LoreMessage.clean_header(msg.get('Message-ID', ''))
            if mid:
                mid = mid.strip('<>')
                date_val = msg.get('Date', '')
                msg_date = None
                if date_val:
                    try:
                        msg_date = email.utils.parsedate_to_datetime(
                            str(date_val)
                        ).isoformat()
                    except Exception:
                        pass
                entries.append({'msgid': mid, 'msg_date': msg_date})
        if not entries:
            return
        try:
            from b4.review import messages

            conn = messages.get_db()
            messages.set_flags_bulk(conn, entries, 'Seen')
            conn.close()
        except Exception:
            pass

    def _mark_patches_answered(self, msgs: List[Any]) -> None:
        """Mark the original patches as Answered based on In-Reply-To."""
        entries = []
        for msg in msgs:
            irt = msg.get('In-Reply-To', '')
            if irt:
                msgid = irt.strip('<>')
                if msgid:
                    entries.append({'msgid': msgid, 'msg_date': None})
        if not entries:
            return
        try:
            from b4.review import messages

            conn = messages.get_db()
            messages.set_flags_bulk(conn, entries, 'Answered')
            conn.close()
        except Exception:
            pass

    def _detect_maintainer_replies(self, msgs: List[Any]) -> None:
        """Detect replies sent by the maintainer via their own email client.

        Marks the immediate parent of each maintainer message as Answered.
        (All messages are already marked Seen by _mark_followup_msgs_seen.)
        """
        try:
            _, maintainer_email = b4.get_mailfrom()
        except Exception:
            return
        if not maintainer_email:
            return
        maintainer_email = maintainer_email.lower()
        # Build msgid map for ancestor lookups
        msgid_map: Dict[str, Dict[str, str]] = {}
        for msg in msgs:
            mid = b4.LoreMessage.clean_header(msg.get('Message-ID', ''))
            if mid:
                mid = mid.strip('<>')
                irt = b4.LoreMessage.clean_header(msg.get('In-Reply-To', ''))
                if irt:
                    irt = irt.strip('<>')
                msgid_map[mid] = {'irt': irt, 'from': msg.get('From', '')}

        answered_entries: List[Dict[str, Optional[str]]] = []
        for info in msgid_map.values():
            from_hdr = info['from']
            if not from_hdr:
                continue
            _, addr = email.utils.parseaddr(str(from_hdr))
            if addr.lower() != maintainer_email:
                continue
            # Immediate parent → Answered
            parent_id = info['irt']
            if parent_id and parent_id in msgid_map:
                answered_entries.append({'msgid': parent_id, 'msg_date': None})

        if not answered_entries:
            return
        try:
            from b4.review import messages

            conn = messages.get_db()
            messages.set_flags_bulk(conn, answered_entries, 'Answered')
            conn.close()
        except Exception:
            pass

    def _ensure_branch_checked_out(self) -> bool:
        """Check out the review branch if not already done.

        Shell suspend and agent runs need the working tree on the review
        branch. This defers the checkout to the first time it's needed
        so that normal review operations (reading diffs, saving tracking
        data) never switch branches.
        """
        if self.branch_checked_out:
            return True
        ecode, _out = b4.git_run_command(
            self._topdir, ['checkout', self._branch], logstderr=True
        )
        if ecode != 0:
            self.notify(f'Could not check out {self._branch}', severity='error')
            return False
        self.branch_checked_out = True
        return True

    def _restore_original_branch(self) -> None:
        """Put HEAD back where the session found it after shell/agent use."""
        if not self.branch_checked_out or not self._original_head:
            return
        # Only undo our own checkout. If HEAD is no longer on the review
        # branch we left it on, something else moved it -- the shell we just
        # suspended into, or another terminal in the same worktree -- and it
        # is not ours to move back.
        if b4.git_get_current_branch(self._topdir) != self._branch:
            self.branch_checked_out = False
            return
        ecode, _out = b4.git_run_command(
            self._topdir, self._original_head, logstderr=True
        )
        if ecode == 0:
            self.branch_checked_out = False

    def action_agent(self) -> None:
        """Run the configured review agent command."""
        try:
            agent = b4.review.get_agent_command(self._topdir)
        except b4.review.AgentConfigError as ex:
            self.notify(str(ex), severity='error')
            return
        if not self._ensure_branch_checked_out():
            return

        ecode, out = b4.git_run_command(self._topdir, ['rev-parse', 'HEAD'])
        if ecode != 0 or not out.strip():
            self.notify('Could not determine the review commit', severity='error')
            self._restore_original_branch()
            return
        review_dir = b4.review.get_agent_review_dir(self._topdir, out.strip())
        try:
            agent.make_review_dir(review_dir)
        except OSError as ex:
            self.notify(
                f'Could not create the agent review directory: {ex}', severity='error'
            )
            self._restore_original_branch()
            return
        cmdargs = agent.command_line(
            f'Read and execute the prompt from {agent.prompt_path}', review_dir
        )

        try:
            with suspended(self):
                logger.info('Running review agent: %s', ' '.join(cmdargs))
                try:
                    spop = subprocess.Popen(cmdargs, cwd=self._topdir)
                    spop.wait()
                except FileNotFoundError:
                    logger.critical('Agent command not found: %s', cmdargs[0])
                    _wait_for_enter()
                    return
                except OSError as ex:
                    logger.critical('Could not start agent: %s', ex)
                    _wait_for_enter()
                    return
                if spop.returncode != 0:
                    logger.warning('Agent exited with code %d', spop.returncode)
                else:
                    logger.info('Agent finished successfully')
                _wait_for_enter()
        finally:
            agent.drop_empty_review_dir(review_dir)

        # Integrate any review files the agent wrote
        integrated = b4.review._integrate_agent_reviews(
            self._topdir,
            self._cover_text,
            self._tracking,
            self._commit_shas,
            self._patches,
        )
        if integrated:
            self._tracking_tip = self._branch_tip()
            self._populate_patch_list()
            self._show_content(self._selected_idx)
            self.notify('Agent review data loaded')
        self._restore_original_branch()

    def _branch_tip(self) -> Optional[str]:
        """Return the commit the review branch points to, if it can be told."""
        ecode, out = b4.git_run_command(self._topdir, ['rev-parse', self._branch])
        return out.strip() or None if ecode == 0 else None

    def _adopt_agent_reviews(self) -> None:
        """Take over agent reviews stored on the branch behind our back.

        ``b4 review batch agent`` can store a review while this session is
        open, and saving what the session holds would then drop it.  The
        same goes for late patches added from the tracking list.
        """
        tip = self._branch_tip()
        if not tip or not self._tracking_tip or tip == self._tracking_tip:
            return
        try:
            _cover, stored = b4.review.load_tracking(self._topdir, self._branch, tip)
        except (Exception, SystemExit):
            return
        before = list(self._patches)
        added = b4.review.adopt_appended_patches(self._tracking, stored)
        if added:
            self._patches = self._tracking['patches']
            self._follow_moved_patches(before)
            self._reload_commits()
            self.notify(f'{added} late patch(es) were added to this series')
        if b4.review.adopt_agent_reviews(self._tracking, stored):
            self.notify('Agent review data added while this series was open')

    def _follow_moved_patches(self, before: List[Dict[str, Any]]) -> None:
        """Keep what is held by list position with its patch.

        A late patch added in the middle moves the patches after it down
        the list.  *before* is the patch list as it was.
        """
        now = {id(pmeta): at for at, pmeta in enumerate(self._patches, 1)}
        moved = {was: now.get(id(pmeta), was) for was, pmeta in enumerate(before, 1)}
        self._selected_idx = moved.get(self._selected_idx, self._selected_idx)
        self._followup_comments = {
            moved.get(at, at): comments
            for at, comments in self._followup_comments.items()
        }

    def _reload_commits(self) -> None:
        """Read the patch commits of the review branch again."""
        first_patch = self._series.get('first-patch-commit', '')
        start = f'{first_patch}~1' if first_patch else self._base_commit
        ecode, out = b4.git_run_command(
            self._topdir,
            ['log', '--reverse', '--format=%H %s', f'{start}..{self._branch}~1'],
        )
        if ecode > 0 or not out.strip():
            return
        commits = [line.split(' ', 1) for line in out.strip().splitlines()]
        self._commit_shas = [sha for sha, _subject in commits]
        self._commit_subjects = [subject for _sha, subject in commits]
        self._sha_map = {
            sha[: self._abbrev_len]: (sha, idx)
            for idx, sha in enumerate(self._commit_shas)
        }
        self._populate_patch_list()

    def _save_tracking(self) -> bool:
        """Save tracking data to the review branch.  True if it landed."""
        self._adopt_agent_reviews()
        saved = b4.review.save_tracking_ref(
            self._topdir, self._branch, self._cover_text, self._tracking
        )
        if saved:
            self._tracking_tip = self._branch_tip()
        return saved

    def action_suspend(self) -> None:
        """Suspend the TUI and drop to an interactive shell."""
        if not self._ensure_branch_checked_out():
            return
        old_shas = list(self._commit_shas)
        with suspended(self):
            _suspend_to_shell()
        self._reconcile_after_shell(old_shas)
        self._restore_original_branch()

    def _reconcile_after_shell(self, old_shas: List[str]) -> None:
        """Reconcile tracking data after returning from shell.

        Detects whether patch commits were rewritten (e.g. via
        ``git rebase -i`` to reword subjects) and updates the
        tracking metadata to match.  Assumes the number of patches
        has not changed and their order is preserved.
        """
        series = self._tracking.get('series', {})
        first_patch = series.get('first-patch-commit', '')
        if first_patch:
            range_spec = f'{first_patch}~1..HEAD~1'
        else:
            range_spec = f'{self._base_commit}..HEAD~1'

        ecode, out = b4.git_run_command(
            self._topdir, ['rev-list', '--reverse', range_spec]
        )
        if ecode != 0 or not out.strip():
            # Could not enumerate — tracking commit may be damaged
            self.notify(
                'Could not enumerate patch commits after shell', severity='warning'
            )
            return

        new_shas = out.strip().splitlines()

        if new_shas == old_shas:
            return

        if len(new_shas) != len(old_shas):
            self.notify(
                f'Patch count changed ({len(old_shas)} → {len(new_shas)}). '
                'Please exit and re-enter the review.',
                severity='warning',
            )
            return

        # Reload tracking from the (possibly rewritten) tip commit
        try:
            self._cover_text, self._tracking = b4.review.load_tracking(
                self._topdir, 'HEAD'
            )
        except SystemExit:
            self.notify(
                'Could not reload tracking data after shell', severity='warning'
            )
            return

        series = self._tracking.get('series', {})
        self._series = series
        self._patches = self._tracking.get('patches', [])

        # Update first-patch-commit
        series['first-patch-commit'] = new_shas[0]

        # Re-anchor inline comments against the rebased diffs
        b4.review.reanchor_patch_comments(self._topdir, new_shas, self._patches)

        # Persist updated tracking
        self._tracking['series'] = series
        self._save_tracking()

        # Refresh in-memory state
        self._commit_shas = new_shas
        ecode, out = b4.git_run_command(
            self._topdir, ['log', '--reverse', '--format=%s', range_spec]
        )
        if ecode == 0 and out.strip():
            self._commit_subjects = out.strip().splitlines()
        self._sha_map = {}
        for idx, full_sha in enumerate(new_shas):
            self._sha_map[full_sha[: self._abbrev_len]] = (full_sha, idx)

        # Refresh the patch list display
        self._populate_patch_list()

        self.notify('Tracking data reconciled after commit edits')

    async def action_quit(self) -> None:
        """Quit the TUI."""
        self.exit()

    def action_quit_hint(self) -> None:
        """Warn that quitting takes a capital Q."""
        notify_quit_hint(self)

    def action_help(self) -> None:
        """Show help overlay."""
        config = b4.get_main_config()
        has_agent = bool(
            config.get('review-agent-command')
            and config.get('review-agent-prompt-path')
        )
        self.push_screen(HelpScreen(_review_help_lines(has_agent=has_agent)))
