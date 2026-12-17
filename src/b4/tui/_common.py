#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Shared TUI utilities for b4 Textual apps."""

__author__ = 'Konstantin Ryabitsev <konstantin@linuxfoundation.org>'

import contextlib
import email.message
import email.utils
import signal
from typing import (
    Any,
    Callable,
    Dict,
    Generator,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    TypeVar,
    Union,
)

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.css.query import NoMatches
from textual.dom import DOMNode
from textual.widgets import Footer, ListItem, ListView
from textual.widgets._footer import FooterKey
from textual.worker import NoActiveWorker, Worker, get_current_worker

import b4

# _suspend_to_shell now lives in b4 itself (textual-free, so the non-TUI shazam
# conflict flow can reuse it). Re-export it so this stays the import home for the
# TUI callers (and b4.review_tui._common's re-export of it).
from b4 import _suspend_to_shell as _suspend_to_shell

# Likewise, the column arithmetic lives in b4._textwidth (textual-free, so the
# plain CLI listings can align their columns too).
from b4._textwidth import display_width as display_width
from b4._textwidth import pad_display as pad_display

logger = b4.logger

# Bare 'q' shares the key namespace with the heavily used navigation keys
# (j/k/n/p/h/l, space), so a single stray keypress used to quit an app
# outright. All b4 TUI apps quit on capital 'Q' instead; bare 'q' lands on
# quit_hint, which shows a warning pointing at 'Q'.
QUIT_BINDINGS: List[Binding] = [
    Binding('Q', 'quit', 'quit', key_display='Q'),
    Binding('q', 'quit_hint', 'quit', show=False),
]


def notify_quit_hint(app: 'App[Any]') -> None:
    """Tell the user that quitting takes a capital Q."""
    app.notify("Press 'Q' (capital) to quit", severity='warning')


@contextlib.contextmanager
def _suspended_sigint(interruptible: bool) -> Generator[None, None, None]:
    """Keep a Ctrl-C pressed while suspended away from the app's handler.

    asyncio's handler cancels the app's main task, so the TUI quits as soon
    as the block is done.  When *interruptible*, Ctrl-C raises
    KeyboardInterrupt in the running code, as in a CLI.  Otherwise it is
    left to the child alone.  We use a no-op handler, not SIG_IGN, because
    children inherit SIG_IGN and would then ignore Ctrl-C too.  A handled
    signal goes back to its default in a child at exec.
    """
    handler = signal.default_int_handler if interruptible else _ignore_sigint
    prev_sigint = signal.signal(signal.SIGINT, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, prev_sigint)


def _ignore_sigint(signum: int, frame: Any) -> None:
    pass


@contextlib.contextmanager
def suspended(
    app: 'App[Any]', *, interruptible: bool = False
) -> Generator[None, None, None]:
    """Like ``app.suspend()``, but the app comes back even if the block raises.

    Textual resumes the app only when the block exits normally.  After an
    exception the app stays suspended: input is off and the writer thread
    is stopped, so the next screen write blocks b4 for good.  We let
    Textual's block end normally and re-raise only after the app is live
    again.

    Set *interruptible* only when the caller catches KeyboardInterrupt:
    Ctrl-C then raises in the block, and an uncaught one takes the app down
    with a traceback.  Without it Ctrl-C only reaches the child process the
    block is running.  The Python code after it still runs, and the TUI
    carries on.  Most blocks have cleanup there, such as going back to the
    user's branch.
    """
    caught: Optional[BaseException] = None
    with app.suspend():
        try:
            with _suspended_sigint(interruptible):
                yield
        except BaseException as ex:
            caught = ex
    if caught is not None:
        raise caught


def pw_key_suspended(app: 'App[Any]') -> str:
    """Return the Patchwork API key, fetching it with the TUI out of the way.

    A git credential helper may ask for a passphrase on the terminal, so it
    cannot run while Textual owns it.  Call this from the main thread before
    anything needs the key: later lookups, also from worker threads, are
    answered from the cache.  The app is only suspended when a helper really
    runs, to spare everyone else the flicker.
    """
    config = b4.get_main_config()
    if not b4.pw_key_needs_helper(config):
        return b4.get_pw_key(config)
    with suspended(app):
        return b4.get_pw_key(config)


def send_suspended(
    app: 'App[Any]',
    msgs: Sequence[email.message.EmailMessage],
    *,
    patatt_sign: bool,
    dryrun: bool,
) -> Optional[int]:
    """Drop out of the TUI and send *msgs*, the way every TUI send works.

    Returns how many messages were sent, or ``None`` if the send failed or
    the user pressed Ctrl-C.  The user has already been told by then.
    Signing can wait a long time on a hardware key, so Ctrl-C is the only
    way out, and it must cost the send, not the session.
    """
    smtp: Union[b4.SMTPConnector, List[str], None] = None
    try:
        with suspended(app, interruptible=True):
            smtp, fromaddr = b4.get_smtp(dryrun=dryrun)
            return b4.send_mail(
                smtp,
                msgs,
                fromaddr=fromaddr,
                patatt_sign=patatt_sign,
                dryrun=dryrun,
                output_dir=None,
                reflect=False,
            )
    except KeyboardInterrupt:
        # Signing comes before any delivery, and it is where people give up,
        # so only warn about duplicates when delivery could have started.  A
        # local command leaves no trace of having been run.
        if isinstance(smtp, b4.SMTPConnector):
            delivering = smtp.connected
        else:
            delivering = bool(smtp)
        if delivering:
            notice = 'Send interrupted, some messages may have gone out'
        else:
            notice = 'Send interrupted'
        app.notify(notice, severity='warning')
    except Exception as ex:
        app.notify(f'Send failed: {ex}', severity='error')
    return None


def suspend_and_edit(
    app: 'App[Any]',
    bdata: bytes,
    filehint: str,
    *,
    topdir: Optional[str] = None,
) -> Optional[bytes]:
    """Drop out of the TUI and run the user's editor on *bdata*.

    Returns what they saved, or ``None`` if the editor could not be run --
    it has already been reported through a notification by then.  Letting
    that escape instead would unwind out of the key handler and tear the app
    down, taking every other unsaved change in the session with it, over an
    editor that would not start.

    *topdir* is the working tree the edit belongs to; pass the one the app
    operates on, since it need not be the tree b4 was started in.
    """
    try:
        with suspended(app):
            return b4.edit_in_editor(bdata, filehint=filehint, topdir=topdir)
    except Exception as ex:
        logger.debug('Editor failed: %s', ex, exc_info=True)
        app.notify(f'Editor error: {ex}', severity='error')
        return None


def worker_cancelled() -> bool:
    """Return ``True`` if the active Textual thread worker was cancelled.

    Thread workers cannot be force-stopped: Textual sets a flag and the
    thread keeps running until it returns on its own.  For a worker that
    walks a long list (patches, series, follow-up threads) -- each step a
    slow git or network call -- poll this at the top of every iteration and
    break out when it returns ``True``.  That turns "run all remaining
    items to completion" into "finish the one in flight, then stop".

    The flag is raised both when the user cancels (``Worker.cancel()``, e.g.
    an Esc/q binding) and when the app quits, since Textual calls
    ``workers.cancel_all()`` during shutdown.  So polling this keeps the app
    from blocking on a half-finished background job on exit.

    Safe to call from anywhere: outside a worker thread there is no active
    worker, and this returns ``False`` rather than raising, so helpers that
    are shared with the synchronous CLI keep working unchanged.
    """
    try:
        return get_current_worker().is_cancelled
    except NoActiveWorker:
        return False


_WorkerResult = TypeVar('_WorkerResult')


class _WorkerHost(Protocol):
    """Anything (App or Screen) able to launch a Textual worker."""

    def run_worker(
        self,
        work: Callable[[], _WorkerResult],
        name: Optional[str] = ...,
        group: str = ...,
        description: str = ...,
        exit_on_error: bool = ...,
        start: bool = ...,
        exclusive: bool = ...,
        thread: bool = ...,
    ) -> Worker[_WorkerResult]: ...


def run_lore_worker(
    host: _WorkerHost,
    work: Callable[[], _WorkerResult],
    *,
    name: str,
    exit_on_error: bool = False,
    **kwargs: Any,
) -> Worker[_WorkerResult]:
    """Launch a threaded lore fetch with the right worker settings.

    The single sanctioned way to start a lore fetch in a worker thread.  It
    bundles the two things every such fetch needs, so a new site cannot
    forget either of them:

    * runs the work in a thread (``thread=True``);
    * keeps a fetch failure from tearing down the whole TUI via
      ``WorkerFailed`` (``exit_on_error=False``), so it surfaces through the
      host's ``on_worker_state_changed`` handler instead.

    Cancellation needs no setup here: liblore 0.9 scopes cancellation to
    the operations in flight when ``cancel_active()``/``shutdown()`` is
    called, so a new fetch cannot inherit a stale cancel from a previously
    aborted one.
    """
    return host.run_worker(
        work, name=name, thread=True, exit_on_error=exit_on_error, **kwargs
    )


class LoreNodeShutdownMixin:
    """App mixin that shuts the shared lore node down on app exit.

    A worker blocked inside a single liblore network fetch cannot be
    stopped by polling :func:`worker_cancelled` -- there is no loop to
    poll, just one long-running request.  When the app quits, Textual
    flips the worker's cancellation flag but the fetch keeps blocking, so
    the interpreter stalls at shutdown joining the worker thread until the
    request returns on its own.

    Textual dispatches an ``Unmount`` event to the app itself during
    shutdown (on every exit path: ``q``, Ctrl-C, programmatic exit, or an
    error), and that runs on the main thread while the worker is still
    parked in its fetch.  Shutting the shared lore node down here makes
    the in-flight request raise ``OperationCancelledError`` promptly, so
    the worker unwinds and the app exits without waiting on the network.
    Unlike a plain ``cancel_active()``, ``shutdown()`` also refuses any
    fetch a racing worker starts *after* this point, so teardown cannot
    be stalled by a straggler opening a fresh connection.

    ``shutdown()`` is terminal for the node, not for the process: when a
    sibling TUI app starts afterwards (e.g. switching between the
    tracking and review apps), ``b4.get_lore_node()`` notices the node is
    shut down and builds a fresh one.

    This complements :func:`worker_cancelled`, which already covers the
    workers that loop over many smaller fetches.
    """

    def on_unmount(self) -> None:
        # Textual's internal teardown uses _on_unmount(), so overriding the
        # public on_unmount() hook does not skip any framework cleanup.
        try:
            b4.get_lore_node().shutdown()
        except Exception:
            logger.debug('lore node shutdown failed', exc_info=True)


def limit_substring_matcher(*fields: str) -> Callable[[Dict[str, Any], str], bool]:
    """Return a limit-token matcher over dict *fields*.

    The returned matcher reports whether the needle is a case-insensitive
    substring of any of the named fields (missing or None fields count as
    empty).  For use with :func:`matches_limit`.
    """

    def _match(item: Dict[str, Any], needle: str) -> bool:
        return any(needle in (item.get(f, '') or '').lower() for f in fields)

    return _match


def matches_limit(
    item: Any,
    pattern: str,
    prefixed: Mapping[str, Callable[[Any, str], bool]],
    bare: Callable[[Any, str], bool],
) -> bool:
    """Test whether *item* matches the limit *pattern*.

    The pattern is lowercased and split on whitespace; every token must
    match (AND logic).  A token starting with a key of *prefixed* is
    handled by that key's matcher, called with the token minus the
    prefix; any other token is handled by the *bare* matcher.  Each app
    supplies its own field semantics through the matchers.
    """
    for token in pattern.lower().split():
        for prefix, matcher in prefixed.items():
            if token.startswith(prefix):
                if not matcher(item, token[len(prefix) :]):
                    return False
                break
        else:
            if not bare(item, token):
                return False
    return True


def _fix_ansi_theme(app: Any) -> None:
    """Work around Textual theme-watcher bug.

    The ``theme`` reactive in Textual's ``App`` uses ``init=False``,
    so ``_watch_theme()`` never fires for the initial theme set via
    ``TEXTUAL_THEME`` env-var.  This leaves ``ansi_color`` as False
    and all ``:ansi`` CSS pseudo-class overrides dead.  Call this
    from ``on_mount()`` to force the watcher when needed.
    """
    if app.current_theme.name == 'textual-ansi' and not app.ansi_color:
        app._watch_theme(app.theme)


def _to_rich_color(textual_color: str) -> str:
    """Convert a Textual CSS colour value to a Rich-compatible name.

    Textual uses ``ansi_green``, ``ansi_bright_blue``, etc. in its CSS
    variable system.  Rich expects ``green``, ``bright_blue``, etc.
    Non-ansi values (hex codes, named CSS colours) pass through unchanged.
    ``ansi_default`` maps to ``default``.

    Textual's ansi themes resolve ``$panel``/``$surface`` to the CSS
    keyword ``transparent``, every theme resolves ``$text-muted`` to
    ``auto``, and both can carry an alpha percentage (``default 50%``).
    Rich understands none of these, and feeding one into a style string
    raises ``MissingStyle``, so they are reduced to the terminal default
    colour.
    """
    parts = textual_color.rsplit(' ', 1)
    if len(parts) == 2 and parts[1].endswith('%'):
        textual_color = parts[0]  # drop the alpha suffix
    if textual_color.startswith('ansi_'):
        return textual_color[5:]  # strip 'ansi_' prefix
    if textual_color in ('transparent', 'auto'):
        return 'default'
    return textual_color


def resolve_styles(app: Any) -> Dict[str, str]:
    """Resolve Textual CSS variables into Rich-compatible colour strings.

    Call this once per render cycle and pass the resulting dict to
    helper functions like ``ci_styles()`` and ``reviewer_colours()``.

    The dict maps semantic names to colour strings that Rich ``Text``
    objects can use directly in *style* parameters.
    """
    v = app.get_css_variables()
    return {
        'success': _to_rich_color(v.get('success', 'green')),
        'error': _to_rich_color(v.get('error', 'red')),
        'warning': _to_rich_color(v.get('warning', 'dark_orange')),
        'accent': _to_rich_color(v.get('accent', 'cyan')),
        'secondary': _to_rich_color(v.get('secondary-lighten-3', 'magenta')),
        'foreground': _to_rich_color(v.get('foreground', 'bright_white')),
        'panel': _to_rich_color(v.get('panel', 'grey11')),
        'surface': _to_rich_color(v.get('surface', '#1e1e1e')),
        'primary': _to_rich_color(v.get('primary', 'dark_blue')),
        'text-muted': _to_rich_color(v.get('text-muted', 'grey70')),
        'syntax_theme': 'ansi_dark' if app.current_theme.dark else 'ansi_light',
    }


def ci_styles(ts: Dict[str, str]) -> Dict[str, str]:
    """Return CI indicator styles from a resolved theme dict."""
    return {
        'pending': 'dim',
        'success': ts['success'],
        'warning': ts['warning'],
        'fail': f'bold {ts["error"]}',
    }


def ci_markup(ts: Dict[str, str]) -> Dict[str, str]:
    """Return CI dot markup strings from a resolved theme dict."""
    return {
        state: f'[{style}]\u25cf[/{style}]' for state, style in ci_styles(ts).items()
    }


def ci_check_styles(ts: Dict[str, str]) -> Dict[str, str]:
    """Return CI check detail styles from a resolved theme dict."""
    return {
        'pending': 'dim',
        'success': ts['success'],
        'warning': ts['warning'],
        'fail': f'bold {ts["error"]}',
    }


def reviewer_colours(ts: Dict[str, str]) -> List[str]:
    """Return the reviewer colour palette from a resolved theme dict.

    Index 0 is always the current user; the rest cycle for others.
    """
    return [
        ts['warning'],  # index 0: current user (warm/distinct)
        ts['accent'],
        ts['secondary'],
        ts['error'],
        ts['primary'],
    ]


class _quiet_worker:
    """Context manager that silences b4 logger output from the current thread.

    Worker threads in Textual run while the TUI owns the terminal, so any
    logger output would overwrite the screen.  This installs a thread-aware
    filter on the b4 logger's handlers for the duration of the block.
    """

    def __enter__(self) -> '_quiet_worker':
        import logging
        import threading

        tid = threading.current_thread().ident

        class _Filter(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                return record.thread != tid

        self._filt = _Filter()
        self._logger = logging.getLogger('b4')
        for h in self._logger.handlers:
            h.addFilter(self._filt)
        return self

    def __exit__(self, *exc: object) -> None:
        for h in self._logger.handlers:
            h.removeFilter(self._filt)


def _wait_for_enter() -> None:
    try:
        input('Press Enter to continue...')
    except (KeyboardInterrupt, EOFError):
        pass


def _confirm_badchars_tty() -> bool:
    """Ask on the terminal whether to accept unicode control characters.

    Used by flows that run with the TUI suspended, where the modal
    equivalent (:class:`BadCharsScreen`) cannot be shown.  Defaults to no.
    """
    try:
        answer = input('         Proceed anyway? [y/N] ')
    except (KeyboardInterrupt, EOFError):
        return False
    return answer.strip().lower() in {'y', 'yes'}


def _addrs_to_lines(header_str: str) -> str:
    """Parse a comma-separated address header into one-per-line display."""
    if not header_str:
        return ''
    pairs = email.utils.getaddresses([header_str])
    lines = []
    for name, addr in pairs:
        if not addr:
            continue
        if name and name != addr:
            # Quote names with specials (usually "Last, First"), or the
            # edited line parses back as two addresses.  formataddr is not
            # used because it would RFC 2047-encode non-ASCII names in a
            # field meant for humans to edit.
            if b4.qspecials.search(name):
                name = f'"{email.utils.quote(name)}"'
            lines.append(f'{name} <{addr}>')
        else:
            lines.append(addr)
    return '\n'.join(lines)


def _lines_to_header(text: str) -> str:
    """Parse one-per-line addresses back to a comma-separated header string."""
    text = text.strip()
    if not text:
        return ''
    # getaddresses expects a list of header strings; join lines with commas
    pairs = email.utils.getaddresses(text.splitlines())
    pairs = [(n, a) for n, a in pairs if a]
    return b4.format_addrs(pairs, clean=False)


def _validate_addrs(text: str) -> Optional[str]:
    """Return an error message if any line has an invalid address, or None."""
    text = text.strip()
    if not text:
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        pairs = email.utils.getaddresses([line])
        if not pairs:
            return f'Cannot parse: {line}'
        for _name, addr in pairs:
            if not addr or '@' not in addr:
                return f'Invalid address: {line}'
    return None


class ReplacementListView(ListView):
    """A ListView that replaces a predecessor without moving the viewport.

    The tracker-style screens rebuild their ListView wholesale on every
    refresh, so the scroll position dies with the old widget.  Restoring
    the cursor index alone only scrolls the minimum needed to reveal
    that row, which made the viewport visibly jump towards the top on
    every refresh.  Capture the predecessor's offset with
    :meth:`capture_scroll` before removing it, pass it as *scroll_y*,
    and the replacement seeds its scroll state on mount, before the
    first paint.

    There is deliberately no ``initial_index``: ListView's default of 0
    schedules a scroll-into-view for row 0 on mount, which would fire
    after the restore and undo it.  Assign ``index`` explicitly after
    mounting instead — that schedules a minimal scroll-into-view which
    is a no-op when the restored offset already shows the row, and
    otherwise keeps the cursor visible (e.g. after a re-sort moved it).
    """

    def __init__(
        self, *children: ListItem, scroll_y: float = 0.0, id: Optional[str] = None
    ) -> None:
        super().__init__(*children, initial_index=None, id=id)
        self._replaced_scroll_y = scroll_y

    @staticmethod
    def capture_scroll(node: DOMNode, selector: str) -> float:
        """Return the scroll offset of *selector*'s ListView, or 0.0."""
        try:
            return node.query_one(selector, ListView).scroll_y
        except NoMatches:
            return 0.0

    def on_mount(self) -> None:
        if not self._replaced_scroll_y:
            return
        # scroll_to() cannot seed the position here: layout hasn't run
        # yet, so it would clamp against a zero virtual size.  The first
        # reflow re-validates these values against the real size, which
        # clamps them if the new list is shorter.  scroll_target_y feeds
        # wheel/page scrolling, and nothing syncs the scrollbar thumb
        # when that re-validation is a no-op, so seed both as well.
        self.set_scroll(None, self._replaced_scroll_y)
        self.set_reactive(
            ListView.scroll_target_y,  # pyright: ignore[reportArgumentType] # cannot pick Reactive's class-access __get__ overload
            float(round(self._replaced_scroll_y)),
        )
        self.vertical_scrollbar.position = round(self._replaced_scroll_y)


class _ListViewHost(Protocol):
    _list_id: str

    def query_one(self, selector: str, expect_type: type[ListView]) -> ListView: ...


class JKListNavMixin:
    """Mixin providing j/k cursor navigation for a named ListView.

    Classes using this mixin must set ``_list_id`` to the DOM id of the
    target :class:`ListView` (e.g. ``'#action-list'``).
    """

    def action_cursor_down(self: _ListViewHost) -> None:
        lv = self.query_one(self._list_id, ListView)
        if lv.index is not None and lv.index < len(lv.children) - 1:
            lv.index += 1

    def action_cursor_up(self: _ListViewHost) -> None:
        lv = self.query_one(self._list_id, ListView)
        if lv.index is not None and lv.index > 0:
            lv.index -= 1


_SENTINEL = object()


class SeparatedFooter(Footer):
    """Footer that shows full descriptions and a vertical separator between groups."""

    DEFAULT_CSS = """
    SeparatedFooter FooterKey.-group-first {
        border-left: vkey $foreground 20%;
    }
    SeparatedFooter:ansi {
        background: ansi_bright_black;
        .footer-key--key {
            background: ansi_bright_black;
        }
        .footer-key--description {
            background: ansi_bright_black;
        }
    }
    SeparatedFooter:ansi FooterKey.-group-first {
        border-left: vkey ansi_default;
    }
    """

    # What the footer shows now: one tuple per key, None before the first
    # build.  Kept to tell whether a bindings update changes anything.
    _shown_keys: Optional[List[Tuple[Any, ...]]] = None

    def _grouped_keys(self) -> List[Tuple[Binding, bool, str, str]]:
        """List the keys to show, as (binding, enabled, tooltip, classes)."""
        shown: Dict[str, Tuple[Binding, bool, str]] = {}
        for _, binding, enabled, tooltip in self.screen.active_bindings.values():
            # Several keys can share an action; the first one stands for it
            if binding.show and binding.action not in shown:
                shown[binding.action] = (binding, enabled, tooltip)

        group_map = getattr(self.app, 'BINDING_GROUPS', {})
        prev_group: object = _SENTINEL
        keys: List[Tuple[Binding, bool, str, str]] = []
        for binding, enabled, tooltip in shown.values():
            cur_group = group_map.get(binding.action)
            is_first = prev_group is not _SENTINEL and cur_group != prev_group
            prev_group = cur_group
            keys.append((binding, enabled, tooltip, '-group-first' if is_first else ''))
        return keys

    def _key_summary(self) -> List[Tuple[Any, ...]]:
        """Describe everything about the keys that the footer displays."""
        summary: List[Tuple[Any, ...]] = [
            (binding, self.app.get_key_display(binding), enabled, tooltip, classes)
            for binding, enabled, tooltip, classes in self._grouped_keys()
        ]
        palette = self.screen.active_bindings.get(self.app.COMMAND_PALETTE_BINDING)
        if palette is not None:
            _node, binding, enabled, _tooltip = palette
            summary.append((binding, self.app.get_key_display(binding), enabled))
        # A change to either setting also asks for a rebuild
        summary.append((self.show_command_palette, self.compact))
        return summary

    async def recompose(self) -> None:
        # Rebuilding removes and mounts every key and lays out the whole
        # screen again.  The apps refresh their bindings on every cursor
        # move, and most moves do not change what the footer shows.
        if self._key_summary() != self._shown_keys:
            await super().recompose()

    def compose(self) -> ComposeResult:
        if not self._bindings_ready:
            return
        active_bindings = self.screen.active_bindings
        keys = self._grouped_keys()
        self._shown_keys = self._key_summary()

        self.styles.grid_size_columns = len(keys)

        for binding, enabled, tooltip, classes in keys:
            yield FooterKey(
                binding.key,
                self.app.get_key_display(binding),
                binding.description,
                binding.action,
                disabled=not enabled,
                tooltip=tooltip,
                classes=classes,
            ).data_bind(compact=Footer.compact)

        if self.show_command_palette and self.app.ENABLE_COMMAND_PALETTE:
            try:
                _node, binding, enabled, tooltip = active_bindings[
                    self.app.COMMAND_PALETTE_BINDING
                ]
            except KeyError:
                pass
            else:
                yield FooterKey(
                    binding.key,
                    self.app.get_key_display(binding),
                    binding.description,
                    binding.action,
                    classes='-command-palette',
                    disabled=not enabled,
                    tooltip=binding.tooltip or binding.description,
                )
