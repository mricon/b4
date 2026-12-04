# SPDX-License-Identifier: GPL-2.0-or-later
"""Request and inspect KernelCI jobs from the tracking TUI."""

import pytest

pytest.importorskip('textual')

from textual.widgets import Input

import b4
from b4 import kernelci_submit as kci
from b4.review_tui._kernelci import KernelCISubmitScreen
from b4.review_tui._modals import ConfirmScreen, TrackingCheckResultsScreen
from b4.review_tui._tracking_app import TrackingApp

from . import test_kernelci_links as linked
from . import test_kernelci_submit as shared
from .helpers.mail import MINIMAL_DIFF, make_msg
from .helpers.tracking import seed_db
from .helpers.tui import settle_tracking_app
from .test_kernelci_submit import CHECKOUT, PATCHSET, checkout_node, job

configured = shared.configured
msgs = shared.msgs
client = shared.client
enrolled = linked.enrolled
dashboard_client = linked.client


async def wait_screen(app, pilot, screen_type):
    for _ in range(100):
        if isinstance(app.screen, screen_type):
            return
        await pilot.pause(0.02)
    assert isinstance(app.screen, screen_type)


async def test_existing_stable_results_without_review_tracking(
    enrolled, dashboard_client, monkeypatch
):
    import b4.review_tui._common as common

    dashboard_client.get_summary.return_value = linked.shared._summary(
        builds={'PASS': 30, 'FAIL': 11},
        boots={'PASS': 27},
        tests={'PASS': 1785, 'FAIL': 185, 'SKIP': 165, 'NULL': 1},
    )
    linked.link(enrolled)
    msgs = [make_msg(linked.MSGID, '[PATCH 5.15 000/319] 5.15.227-rc1 review')]
    msgs.extend(
        make_msg(
            f'stable-review-p{i}@example.com',
            f'[PATCH 5.15 {i:03}/319] Fix {i}',
            in_reply_to=linked.MSGID,
            body=MINIMAL_DIFF,
        )
        for i in range(1, 320)
    )
    monkeypatch.setattr(common, 'get_thread_msgs', lambda *_a, **_kw: msgs)
    dashboard_client.get_summary.reset_mock()
    app = TrackingApp('kci-links')
    async with app.run_test(size=(120, 45)) as pilot:
        await settle_tracking_app(app, pilot)
        await pilot.press('c')
        await wait_screen(app, pilot, TrackingCheckResultsScreen)
        assert len(app.screen._patch_labels) == 320
        result = app.screen._matrix[(0, 'kernelci')]
        assert result['status'] == 'fail'
        assert '1842 passed, 196 failed, 166 other' in result['summary']
        assert linked.SHA in result['details']
        assert 'explicitly linked' in result['details']
    dashboard_client.get_summary.assert_called_once_with(
        'maestro', linked.GIT_URL, 'linux-5.15.y', linked.SHA
    )
    assert not b4.git_branch_exists(enrolled, 'b4/review/stable-review')


def tracking_app():
    seed_db(
        'kernelci-tui',
        [
            {
                'change_id': 'kernelci-example',
                'subject': '[PATCH v2 0/2] Example series',
                'message_id': 'cover@x',
                'num_patches': 2,
                'revision': 2,
            }
        ],
    )
    return TrackingApp('kernelci-tui')


async def test_tracking_submit_and_refresh_without_review_branch(
    configured, msgs, client, monkeypatch
):
    import b4.review_tui._common as common
    import b4.review_tui._kernelci as ui

    monkeypatch.chdir(configured)
    thread = [
        *msgs,
        make_msg('cover-v3@x', '[PATCH v3 0/1] New revision', body='New cover'),
        make_msg(
            'patch-v3@x',
            '[PATCH v3 1/1] New patch',
            in_reply_to='cover-v3@x',
            body=MINIMAL_DIFF,
        ),
        make_msg('reply@x', 'Re: [PATCH v2 0/2] Example series', in_reply_to='cover@x'),
    ]
    monkeypatch.setattr(ui, 'get_thread_msgs', lambda *_a, **_kw: thread)
    monkeypatch.setattr(common, 'get_thread_msgs', lambda *_a, **_kw: thread)
    b4.MAIN_CONFIG['kernelci-checkout-node'] = CHECKOUT
    root = {**job(PATCHSET), 'name': 'patchset'}
    client.get_node.side_effect = lambda node: (
        checkout_node() if node == CHECKOUT else root
    )
    client.get_nodes.return_value = [root, job('build')]
    app = tracking_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await settle_tracking_app(app, pilot)
        await pilot.press('ctrl+k')
        await wait_screen(app, pilot, KernelCISubmitScreen)
        client.trigger_patchset.assert_not_called()
        app.screen.query_one('#kci-jobs', Input).value = 'kbuild, baseline'
        await pilot.click('#kci-prepare')
        await wait_screen(app, pilot, ConfirmScreen)
        client.trigger_patchset.assert_not_called()
        await pilot.press('y')
        for _ in range(100):
            if not app._kernelci_busy:
                break
            await pilot.pause(0.02)
        assert not app._kernelci_busy
        client.trigger_patchset.assert_called_once()
        assert client.trigger_patchset.call_args.kwargs['job_filter'] == [
            'kbuild',
            'baseline',
        ]
        await pilot.press('c')
        await wait_screen(app, pilot, TrackingCheckResultsScreen)
        assert len(app.screen._patch_labels) == 3
        assert any(
            result['tool'] == 'kernelci' and result['status'] == 'pass'
            for result in app.screen._matrix.values()
        )
    assert not b4.git_branch_exists(configured, 'b4/review/kernelci-example')
    assert kci.check_submission('cover@x', configured)[0]['status'] == 'pass'


@pytest.mark.parametrize('confirm_stage', [False, True])
async def test_cancel_does_not_submit(
    configured, msgs, client, monkeypatch, confirm_stage
):
    import b4.review_tui._kernelci as ui

    monkeypatch.chdir(configured)
    monkeypatch.setattr(ui, 'get_thread_msgs', lambda *_a, **_kw: msgs)
    b4.MAIN_CONFIG['kernelci-checkout-node'] = CHECKOUT
    app = tracking_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await settle_tracking_app(app, pilot)
        await pilot.press('ctrl+k')
        await wait_screen(app, pilot, KernelCISubmitScreen)
        if confirm_stage:
            await pilot.click('#kci-prepare')
            await wait_screen(app, pilot, ConfirmScreen)
        await pilot.press('escape')
        await pilot.pause()
        assert not app._kernelci_busy
        client.trigger_patchset.assert_not_called()
        assert kci.check_submission('cover@x', configured) is None


async def test_offline_action_does_not_fetch(configured, msgs, client, monkeypatch):
    from unittest.mock import Mock

    import b4.review_tui._kernelci as ui

    monkeypatch.chdir(configured)
    fetch = Mock()
    monkeypatch.setattr(ui, 'get_thread_msgs', fetch)
    monkeypatch.setattr(b4, 'can_network', False)
    app = tracking_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await settle_tracking_app(app, pilot)
        await pilot.press('ctrl+k')
        await pilot.pause()
        assert not app._kernelci_busy
    fetch.assert_not_called()
    client.trigger_patchset.assert_not_called()
