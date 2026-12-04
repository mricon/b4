# SPDX-License-Identifier: GPL-2.0-or-later
"""Submission isolation, authentication, revision selection and job results."""

import json
import logging
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
import requests

import b4
from b4 import kernelci
from b4 import kernelci_submit as kci
from b4.review import checks

from .helpers.mail import MINIMAL_DIFF, make_msg

CHECKOUT = 'a' * 24
PATCHSET = 'b' * 24
TREE = 'c' * 64
BASE = 'd' * 40


def checkout_node() -> dict[str, Any]:
    return {
        'id': CHECKOUT,
        'name': 'checkout',
        'state': 'done',
        'result': 'pass',
        'artifacts': {'tarball': 'https://storage.example/linux.tar.gz'},
        'data': {
            'kernel_revision': {
                'url': 'https://example.org/linux.git',
                'branch': 'master',
                'commit': BASE,
            }
        },
    }


def job(node_id: str, result: str = 'pass', state: str = 'done') -> dict[str, Any]:
    return {
        'id': node_id,
        'name': 'kbuild',
        'result': result,
        'state': state,
        'treeid': TREE,
    }


@pytest.fixture
def configured(gitdir, tmp_path, monkeypatch):
    monkeypatch.setattr(b4, 'can_network', True)
    path = tmp_path / 'kci.toml'
    path.write_text("""default_instance = "staging"
[staging]
api = "https://staging.example/api"
pipeline = "https://staging.example/pipeline"
token = "test-secret-token"
""")
    b4.MAIN_CONFIG['kernelci-settings'] = str(path)
    return gitdir


@pytest.fixture
def msgs():
    return [
        make_msg('cover@x', '[PATCH v2 0/2] Example series', body='Cover only'),
        make_msg(
            'one@x',
            '[PATCH v2 1/2] First fix',
            in_reply_to='cover@x',
            body=MINIMAL_DIFF,
        ),
        make_msg(
            'two@x',
            '[PATCH v2 2/2] Second fix',
            in_reply_to='cover@x',
            body=MINIMAL_DIFF.replace('bar()', 'baz()'),
        ),
    ]


@pytest.fixture
def client(monkeypatch):
    client = Mock()
    client.get_node.return_value = checkout_node()
    client.trigger_patchset.return_value = {'node': {'id': PATCHSET, 'treeid': TREE}}
    monkeypatch.setattr(kci, '_client', Mock(return_value=client))
    return client


def ready(configured, msgs, client):
    submission = kci.prepare(configured, 'cover@x', msgs)
    return kci.inspect_checkout(
        submission, CHECKOUT, ['kbuild-gcc-14-x86-tinyconfig'], ['qemu-x86_64']
    )


def test_prepare_selected_revision_and_order(configured, msgs, client):
    newer = [make_msg('new@x', '[PATCH v3 1/1] New fix', body=MINIMAL_DIFF)]
    submission = kci.prepare(configured, 'cover@x', [msgs[2], *newer, msgs[0], msgs[1]])
    assert submission.revision == 2
    assert len(submission.patches) == 2
    assert 'First fix' in submission.patches[0]
    assert 'Second fix' in submission.patches[1]
    assert 'Cover only' not in ''.join(submission.patches)
    assert 'New fix' not in ''.join(submission.patches)
    assert 'test-secret-token' not in repr(submission)
    client.trigger_patchset.assert_not_called()


def test_coverless_single_patch(configured):
    msgs = [make_msg('one@x', '[PATCH] Fix', body=MINIMAL_DIFF, charset='utf-8')]
    result = kci.prepare(configured, 'one@x', msgs)
    assert result.message_ids == ['one@x']
    assert len(result.patches) == 1
    assert 'diff --git' in result.patches[0]


def test_reject_partial_revision_instead_of_reroll(configured, msgs):
    msgs.pop()
    msgs.append(make_msg('old@x', '[PATCH v1 2/2] Old fix', body=MINIMAL_DIFF))
    with pytest.raises(ValueError, match='complete'):
        kci.prepare(configured, 'cover@x', msgs)


@pytest.mark.parametrize(
    'payload',
    ['\x00', '\nGIT binary patch\n', '\nBinary files a/foo and b/foo differ\n'],
)
def test_reject_binary(configured, msgs, payload):
    msgs[1].set_payload(MINIMAL_DIFF + payload)
    with pytest.raises(ValueError, match='binary'):
        kci.prepare(configured, 'cover@x', msgs)


def test_reject_size_and_count(configured, msgs, monkeypatch):
    monkeypatch.setattr(kci, 'MAX_PATCH_BYTES', 20)
    with pytest.raises(ValueError, match='10 MiB'):
        kci.prepare(configured, 'cover@x', msgs)
    monkeypatch.setattr(kci, 'MAX_PATCHES', 1)
    with pytest.raises(ValueError, match='between'):
        kci.prepare(configured, 'cover@x', msgs)


def test_missing_auth_and_offline_stop_before_network(
    configured, msgs, client, monkeypatch
):
    path = Path(b4.MAIN_CONFIG['kernelci-settings'])
    path.write_text(path.read_text().replace('token = "test-secret-token"', ''))
    with pytest.raises(ValueError, match='token'):
        kci.prepare(configured, 'cover@x', msgs)
    monkeypatch.setattr(b4, 'can_network', False)
    with pytest.raises(ValueError, match='offline'):
        kci.prepare(configured, 'cover@x', msgs)
    client.assert_not_called()
    client.get_node.assert_not_called()


@pytest.mark.parametrize(
    'update',
    [
        {'name': 'patchset'},
        {'result': 'fail'},
        {'state': 'running'},
        {'id': 'e' * 24},
        {'data': {}},
        {'artifacts': {}},
        {'data': {'kernel_revision': None}},
    ],
)
def test_reject_unsuitable_checkout(configured, msgs, client, update):
    submission = kci.prepare(configured, 'cover@x', msgs)
    client.get_node.return_value.update(update)
    with pytest.raises(ValueError):
        kci.inspect_checkout(submission, CHECKOUT, [], [])
    client.trigger_patchset.assert_not_called()


def test_persists_receipt_and_prevents_duplicate(configured, msgs, client):
    submission = ready(configured, msgs, client)
    assert kci.submit(submission)['node_id'] == PATCHSET
    client.trigger_patchset.assert_called_once_with(
        CHECKOUT,
        patches=submission.patches,
        job_filter=['kbuild-gcc-14-x86-tinyconfig'],
        platform_filter=['qemu-x86_64'],
    )
    with pytest.raises(ValueError, match='already sent'):
        kci.submit(submission)
    with closing(kci._db()) as conn:
        assert 'test-secret-token' not in '\n'.join(conn.iterdump())
        assert len(conn.execute('SELECT * FROM messages').fetchall()) == 3
    client.trigger_patchset.assert_called_once()


def test_unknown_outcome_not_retried(configured, msgs, client):
    submission = ready(configured, msgs, client)
    client.trigger_patchset.side_effect = requests.Timeout('test-secret-token')
    with pytest.raises(ValueError, match='outcome is unknown') as error:
        kci.submit(submission)
    assert 'test-secret-token' not in str(error.value)
    with pytest.raises(ValueError, match='already sent'):
        kci.submit(submission)
    assert 'unknown' in kci.check_submission('cover@x', configured)[0]['summary']
    client.trigger_patchset.assert_called_once()


def test_explicit_repeat_after_unknown_outcome(configured, msgs, client):
    submission = ready(configured, msgs, client)
    client.trigger_patchset.side_effect = requests.Timeout()
    with pytest.raises(ValueError, match='unknown'):
        kci.submit(submission)
    submission.repeat = True
    client.trigger_patchset.side_effect = None
    assert kci.submit(submission)['node_id'] == PATCHSET
    submission.repeat = False
    with pytest.raises(ValueError, match='already sent'):
        kci.submit(submission)
    assert client.trigger_patchset.call_count == 2


@pytest.mark.parametrize(
    'response',
    [
        None,
        {},
        {'node': None},
        {'node': {'id': PATCHSET}},
        {'node': {'id': 'bad', 'treeid': TREE}},
    ],
)
def test_invalid_response_keeps_unknown_receipt(configured, msgs, client, response):
    submission = ready(configured, msgs, client)
    client.trigger_patchset.return_value = response
    with pytest.raises(ValueError, match='unknown'):
        kci.submit(submission)
    assert kci.check_submission('cover@x', configured)[0]['status'] == 'warn'


@pytest.mark.parametrize(
    'nodes,root_state,expected',
    [
        ([], 'done', 'warn'),
        ([job('one')], 'done', 'pass'),
        ([job('one')], 'running', 'warn'),
        ([job('one', state='running')], 'done', 'warn'),
        ([job('one', result='fail')], 'running', 'fail'),
        ([job('one', result='incomplete')], 'done', 'fail'),
        ([job('one', result='skip')], 'done', 'warn'),
    ],
)
def test_patchset_results_without_review_metadata(
    configured, msgs, client, nodes, root_state, expected
):
    kci.submit(ready(configured, msgs, client))
    root = {**job(PATCHSET, state=root_state), 'name': 'patchset'}
    client.get_node.return_value = root
    client.get_nodes.return_value = [root, *nodes]
    result = kernelci.run_check(msgs[0], configured, tracking=None)[0]
    assert result['status'] == expected
    assert PATCHSET in result['details']
    client.get_summary.assert_not_called()
    client.get_nodes.assert_called_once_with(
        limit=200, offset=0, filters=[f'treeid={TREE}']
    )
    # A patch's message-id resolves to the same receipt.
    assert kernelci.run_check(msgs[1], configured)[0]['status'] == expected


def test_pagination_and_tree_isolation(configured, msgs, client):
    kci.submit(ready(configured, msgs, client))
    client.get_node.return_value = {**job(PATCHSET), 'name': 'patchset'}
    client.get_nodes.side_effect = [
        [job(str(i)) for i in range(200)],
        [job('200', 'fail')],
    ]
    result = kci.check_submission('cover@x', configured)[0]
    assert result['status'] == 'fail'
    assert '200 passed, 1 failed' in result['summary']
    client.get_nodes.side_effect = None
    client.get_nodes.return_value = [{**job('base-job'), 'treeid': 'unpatched-base'}]
    assert kci.check_submission('cover@x', configured)[0]['status'] == 'warn'


def test_no_receipt_for_other_revision_or_instance(configured, msgs, client):
    kci.submit(ready(configured, msgs, client))
    assert kci.check_submission('v3@x', configured) is None
    path = Path(b4.MAIN_CONFIG['kernelci-settings'])
    path.write_text(path.read_text().replace('staging.example', 'production.example'))
    assert kci.check_submission('cover@x', configured) is None


def test_settings_enable_readonly_checks(configured):
    assert checks.load_check_cmds()[1].count('_builtin_kernelci') == 1


def test_offline_after_preparation_never_submits(configured, msgs, client, monkeypatch):
    submission = ready(configured, msgs, client)
    monkeypatch.setattr(b4, 'can_network', False)
    with pytest.raises(ValueError, match='offline'):
        kci.submit(submission)
    client.trigger_patchset.assert_not_called()


def test_receipt_shared_between_worktrees(configured, msgs, client, tmp_path):
    kci.submit(ready(configured, msgs, client))
    worktree = str(tmp_path / 'other-worktree')
    assert (
        b4.git_run_command(
            configured, ['worktree', 'add', '--detach', worktree, 'HEAD']
        )[0]
        == 0
    )
    client.get_node.return_value = {**job(PATCHSET), 'name': 'patchset'}
    client.get_nodes.return_value = [job('build')]
    assert kci.check_submission('cover@x', worktree)[0]['status'] == 'pass'


@pytest.mark.parametrize('post_status', [200, 401])
def test_real_client_authenticated_http(
    configured, msgs, monkeypatch, capsys, caplog, post_status
):
    pytest.importorskip('kcidev.api')
    requests_seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            requests_seen.append(('GET', self.path, None, None))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(checkout_node()).encode())

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests_seen.append(
                ('POST', self.path, self.headers['Authorization'], payload)
            )
            self.send_response(post_status)
            self.end_headers()
            response = (
                {'node': {'id': PATCHSET, 'treeid': TREE}}
                if post_status == 200
                else {'error': 'test-secret-token'}
            )
            self.wfile.write(json.dumps(response).encode())

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        path = Path(b4.MAIN_CONFIG['kernelci-settings'])
        path.write_text(
            path.read_text().replace(
                'https://staging.example', f'http://127.0.0.1:{server.server_port}'
            )
        )
        submission = kci.inspect_checkout(
            kci.prepare(configured, 'cover@x', msgs), CHECKOUT, ['kbuild'], []
        )
        with caplog.at_level(logging.DEBUG):
            if post_status == 200:
                assert kci.submit(submission)['node_id'] == PATCHSET
            else:
                with pytest.raises(ValueError, match='unknown'):
                    kci.submit(submission)
        assert requests_seen[0][1] == f'/api/latest/node/{CHECKOUT}'
        assert requests_seen[1][1] == '/pipeline/api/patchset'
        assert requests_seen[1][2] == 'test-secret-token'
        assert requests_seen[1][3]['nodeid'] == CHECKOUT
        assert requests_seen[1][3]['patch'] == submission.patches
        assert requests_seen[1][3]['jobfilter'] == ['kbuild']
        assert 'test-secret-token' not in capsys.readouterr().err
        assert 'test-secret-token' not in caplog.text
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
