# SPDX-License-Identifier: GPL-2.0-or-later
"""Request KernelCI tests for the selected email revision."""

from typing import Any, List, Optional, Tuple

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Static

import b4
from b4 import kernelci_submit
from b4.review_tui._common import _quiet_worker, get_thread_msgs
from b4.review_tui._modals import ConfirmScreen, WorkerScreen


class KernelCISubmitScreen(
    ModalScreen[Optional[Tuple[str, List[str], List[str], bool]]]
):
    BINDINGS = [Binding('escape', 'cancel', 'Cancel')]
    DEFAULT_CSS = """
    KernelCISubmitScreen { align: center middle; }
    #kernelci-dialog {
        width: 80; height: auto; max-height: 90%;
        border: solid $accent; background: $surface; padding: 1 2;
    }
    #kernelci-dialog Input { margin-bottom: 1; }
    """

    def __init__(self, submission: kernelci_submit.Submission) -> None:
        super().__init__()
        self.submission = submission

    def compose(self) -> ComposeResult:
        config = b4.get_main_config()
        with VerticalScroll(id='kernelci-dialog'):
            yield Static(
                f'{self.submission.subject}\nv{self.submission.revision}: '
                f'{len(self.submission.patches)} patches\n'
                f'Instance: {self.submission.instance}\n'
                f'Pipeline: {self.submission.endpoint["pipeline"]}',
                markup=False,
            )
            yield Static('Checkout node ID (from kci-dev checkout)')
            yield Input(
                str(config.get('kernelci-checkout-node') or ''), id='kci-checkout'
            )
            yield Static('Job filters (comma separated; empty = all jobs)')
            yield Input(str(config.get('kernelci-job-filter') or ''), id='kci-jobs')
            yield Static('Platform filters (comma separated; empty = all platforms)')
            yield Input(
                str(config.get('kernelci-platform-filter') or ''), id='kci-platforms'
            )
            yield Checkbox(
                'Submit another run if this request was sent before', id='kci-repeat'
            )
            yield Button('Review request', id='kci-prepare', variant='primary')
            yield Button('Cancel', id='kci-cancel')

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == 'kci-cancel':
            self.dismiss(None)
            return
        checkout = self.query_one('#kci-checkout', Input).value.strip()
        jobs = [
            v.strip()
            for v in self.query_one('#kci-jobs', Input).value.split(',')
            if v.strip()
        ]
        platforms = [
            v.strip()
            for v in self.query_one('#kci-platforms', Input).value.split(',')
            if v.strip()
        ]
        repeat = self.query_one('#kci-repeat', Checkbox).value
        self.dismiss((checkout, jobs, platforms, repeat))

    def action_cancel(self) -> None:
        self.dismiss(None)


class KernelCISubmitWorker(WorkerScreen):
    # Once sent, cancelling the UI cannot cancel the remote request. Keep
    # the modal open until its outcome has been saved and displayed.
    BINDINGS = []

    def action_cancel(self) -> None:
        pass


class KernelCISubmissionMixin:
    app: App[Any]
    _kernelci_busy = False

    def _get_check_context(self) -> Optional[Tuple[str, str, str]]:
        raise NotImplementedError

    def action_kernelci_submit(self) -> None:
        if self._kernelci_busy:
            return
        context = self._get_check_context()
        if context is None:
            return
        message_id, _subject, _change_id = context
        topdir = b4.git_get_toplevel()
        if not topdir or not message_id:
            self.app.notify(
                'Select a tracked series in a Git repository', severity='error'
            )
            return
        try:
            kernelci_submit.settings(topdir)
        except (OSError, ValueError) as ex:
            self.app.notify(str(ex), severity='error')
            return
        self._kernelci_busy = True

        def prepare() -> kernelci_submit.Submission:
            with _quiet_worker():
                msgs = get_thread_msgs(topdir, message_id, quiet=True)
                if not msgs:
                    raise ValueError('Could not load the selected series')
                return kernelci_submit.prepare(topdir, message_id, msgs)

        self.app.push_screen(
            WorkerScreen('Preparing KernelCI request', prepare), self._kernelci_prepared
        )

    def _kernelci_prepared(
        self, submission: Optional[kernelci_submit.Submission]
    ) -> None:
        if submission is None:
            self._kernelci_busy = False
            return

        def options(values: Optional[Tuple[str, List[str], List[str], bool]]) -> None:
            if values is None:
                self._kernelci_busy = False
                return

            def inspect() -> kernelci_submit.Submission:
                with _quiet_worker():
                    return kernelci_submit.inspect_checkout(submission, *values)

            self.app.push_screen(
                WorkerScreen('Reading KernelCI checkout', inspect),
                self._kernelci_confirm,
            )

        self.app.push_screen(KernelCISubmitScreen(submission), options)

    def _kernelci_confirm(
        self, submission: Optional[kernelci_submit.Submission]
    ) -> None:
        if submission is None:
            self._kernelci_busy = False
            return
        base = submission.base
        description = (
            f'Upload v{submission.revision}, {len(submission.patches)} patches, '
            f'to {submission.instance}?\n{str(submission.endpoint["pipeline"])}\n\n'
            f'Repository: {base["url"]}\nBranch: {base["branch"]}\n'
            f'Base commit: {base["commit"]}\nCheckout: {submission.checkout}\n'
            f'Jobs: {", ".join(submission.jobs) or "all"}\n'
            f'Platforms: {", ".join(submission.platforms) or "all"}'
        )
        if submission.base_commit and submission.base_commit != base['commit']:
            description += (
                f'\n\nSeries declares a different base: {submission.base_commit}'
            )
        if submission.repeat:
            description += (
                '\nSubmit another run even if this request was recorded previously.'
            )

        def confirmed(answer: Optional[bool]) -> None:
            if not answer:
                self._kernelci_busy = False
                return

            def send() -> dict[str, str]:
                with _quiet_worker():
                    return kernelci_submit.submit(submission)

            self.app.push_screen(
                KernelCISubmitWorker('Submitting KernelCI request', send),
                self._kernelci_submitted,
            )

        self.app.push_screen(
            ConfirmScreen(
                'Request KernelCI tests',
                description.splitlines(),
                subject=submission.subject,
            ),
            confirmed,
        )

    def _kernelci_submitted(self, result: Optional[dict[str, str]]) -> None:
        self._kernelci_busy = False
        if result:
            self.app.notify(
                f'KernelCI request accepted by {result["instance"]}. '
                f'Patchset: {result["node_id"]}. Press c to refresh results.',
                timeout=15,
            )
