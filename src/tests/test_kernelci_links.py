# SPDX-License-Identifier: GPL-2.0-or-later
"""Exact-revision links to existing KernelCI results without a review branch."""

import argparse
import json
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import b4
from b4 import kernelci, kernelci_links
from b4.command import setup_parser
from b4.review import checks, tracking

from . import test_review_kernelci as shared
from .helpers.mail import make_msg
from .helpers.tracking import seed_db

client = shared.client
SHA = 'a9da0b4a13a74d7a1467763436363f282daf1dc3'
GIT_URL = 'https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux-stable-rc.git'
MSGID = '20261126144009.771637737@linuxfoundation.org'
LORE = f'https://lore.kernel.org/all/{MSGID}/'


@pytest.fixture
def enrolled(gitdir, monkeypatch):
    monkeypatch.setattr(b4, 'can_network', True)
    tracking.cmd_enroll(argparse.Namespace(repo_path=gitdir, identifier='kci-links'))
    seed_db(
        'kci-links',
        [
            {
                'change_id': 'stable-review',
                'subject': '[PATCH 5.15 000/319] 5.15.227-rc1 review',
                'message_id': MSGID,
                'num_patches': 319,
                'revision': 1,
                'revisions': [1, 2],
                'patch_rows': True,
            }
        ],
    )
    return gitdir


def link(enrolled, **kwargs):
    return kernelci_links.link(enrolled, LORE, GIT_URL, 'linux-5.15.y', SHA, **kwargs)


def test_link_unchecked_series_and_pin_coordinates(enrolled, client):
    client.get_summary.return_value = shared._summary(
        builds={'PASS': 30, 'FAIL': 11},
        boots={'PASS': 27},
        tests={'PASS': 1785, 'FAIL': 185, 'SKIP': 165, 'NULL': 1},
    )
    linked = link(enrolled, origin='maestro')[0]
    assert linked['status'] == 'fail'
    assert '1842 passed, 196 failed, 166 other' in linked['summary']
    assert not b4.git_branch_exists(enrolled, 'b4/review/stable-review')
    b4.MAIN_CONFIG.update(
        {
            'kernelci-git-url': 'https://wrong.example/linux.git',
            'kernelci-git-branch': 'wrong',
            'kernelci-origin': 'wrong',
        }
    )
    result = kernelci.run_check(make_msg(MSGID, 'Review'), enrolled)[0]
    assert result['status'] == 'fail'
    assert 'explicitly linked' in result['details']
    client.get_summary.assert_called_with('maestro', GIT_URL, 'linux-5.15.y', SHA)
    client.factory.assert_called_with(
        cfg={'dashboard_api': 'https://ci.example.org/api'}, instance=None
    )
    assert kernelci_links.check_link('stable-review-p319@example.com', enrolled)
    assert kernelci_links.check_link('stable-review-v2@example.com', enrolled) is None


def test_link_enables_check_and_remove_works_offline(enrolled, client, monkeypatch):
    assert '_builtin_kernelci' not in checks.load_check_cmds()[1]
    link(enrolled)
    assert '_builtin_kernelci' in checks.load_check_cmds()[1]
    client.get_summary.reset_mock()
    monkeypatch.setattr(b4, 'can_network', False)
    result = kernelci.run_check(make_msg(MSGID, 'Review'), enrolled)[0]
    assert result['status'] == 'warn'
    assert 'offline' in result['summary']
    kernelci_links.remove(enrolled, LORE)
    assert kernelci_links.check_link(MSGID, enrolled) is None
    assert '_builtin_kernelci' not in checks.load_check_cmds()[1]
    client.get_summary.assert_not_called()


def test_link_isolated_by_repository_and_old_revision(enrolled, client, tmp_path):
    link(enrolled)
    other = tmp_path / 'other-repo'
    other.mkdir()
    b4.git_run_command(str(other), ['init', '-q'])
    assert not kernelci_links.has_links(str(other))
    assert kernelci_links.check_link(MSGID, str(other)) is None
    client.get_summary.reset_mock()
    result = kernelci.run_check(
        make_msg('stable-review-v2@example.com', '[PATCH v2] Review'), enrolled
    )[0]
    assert result['status'] == 'warn'
    client.get_summary.assert_not_called()
    # Selecting the first revision must not follow the latest known revision.
    assert MSGID in kernelci_links._message_ids(enrolled, LORE)
    assert 'stable-review-v2@example.com' not in kernelci_links._message_ids(
        enrolled, LORE
    )


@pytest.mark.parametrize(
    'payload',
    [
        None,
        {},
        {'summary': {}},
        shared._summary(builds={'PASS': -1}),
        shared._summary(builds={'PASS': True}),
        shared._summary(builds={'PASS': 0}, boots={'PASS': 0}, tests={'PASS': 0}),
    ],
)
def test_missing_or_invalid_results_do_not_save(enrolled, client, payload):
    client.get_summary.return_value = payload
    with pytest.raises(ValueError):
        link(enrolled)
    assert not kernelci_links.has_links(enrolled)


def test_partial_valid_results_can_be_linked(enrolled, client):
    client.get_summary.return_value = {'summary': {'builds': {'status': {'PASS': 3}}}}
    assert link(enrolled)[0]['status'] == 'warn'
    assert kernelci_links.has_links(enrolled)


def test_failed_update_preserves_old_link(enrolled, client):
    link(enrolled)
    client.get_summary.side_effect = shared.ClientError('No results')
    with pytest.raises(ValueError, match='Cannot link'):
        link(enrolled, origin='other')
    client.get_summary.side_effect = None
    kernelci_links.check_link(MSGID, enrolled)
    client.get_summary.assert_called_with('maestro', GIT_URL, 'linux-5.15.y', SHA)


@pytest.mark.parametrize(
    'case', ['offline', 'unknown-message', 'short-sha', 'credentials']
)
def test_invalid_link_does_not_query(enrolled, client, monkeypatch, case):
    args = [enrolled, LORE, GIT_URL, 'linux-5.15.y', SHA]
    kwargs = {}
    if case == 'offline':
        monkeypatch.setattr(b4, 'can_network', False)
    elif case == 'unknown-message':
        args[1] = 'unknown@example.org'
    elif case == 'short-sha':
        args[-1] = 'HEAD'
    else:
        kwargs['dashboard_api'] = 'https://user:secret@example.org/api'
    with pytest.raises(ValueError):
        kernelci_links.link(*args, **kwargs)
    client.get_summary.assert_not_called()
    assert not kernelci_links.has_links(enrolled)


def test_cli_dispatch_and_remove(enrolled, client):
    import b4.review

    parser = setup_parser()
    args = parser.parse_args(
        [
            'review',
            'kernelci-link',
            LORE,
            '--git-url',
            GIT_URL,
            '--branch',
            'linux-5.15.y',
            '--commit',
            SHA,
            '--dashboard-api',
            'https://ci.example.org/api',
        ]
    )
    b4.review.main(args)
    assert kernelci_links.has_links(enrolled)
    b4.review.main(parser.parse_args(['review', 'kernelci-link', LORE, '--remove']))
    assert not kernelci_links.has_links(enrolled)
    with pytest.raises(SystemExit) as ex:
        b4.review.main(parser.parse_args(['review', 'kernelci-link', LORE]))
    assert ex.value.code == 1


def test_real_client_link_and_refresh_http(enrolled):
    pytest.importorskip('kcidev.api')
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append((self.path, self.headers.get('Authorization')))
            payload = json.dumps(
                shared._summary(builds={'PASS': 30, 'FAIL': 11})
            ).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f'http://127.0.0.1:{server.server_port}/api'
        assert link(enrolled, dashboard_api=endpoint)[0]['status'] == 'fail'
        # A subsequently changed dashboard setting must not retarget this link.
        b4.MAIN_CONFIG['kernelci-git-url'] = 'https://wrong.example/linux.git'
        result = kernelci.run_check(make_msg(MSGID, 'Review'), enrolled)[0]
        assert result['status'] == 'fail'
        assert result['url'].startswith(endpoint)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert len(received) == 2
    for path, auth in received:
        parsed = urlsplit(path)
        assert parsed.path == f'/api/tree/{SHA}/summary'
        assert parse_qs(parsed.query) == {
            'origin': ['maestro'],
            'git_url': [GIT_URL],
            'git_branch': ['linux-5.15.y'],
        }
        assert auth is None


def test_existing_submission_precedes_link(enrolled, client, monkeypatch):
    from b4 import kernelci_submit

    link(enrolled)
    b4.MAIN_CONFIG['kernelci-settings'] = '/unused/settings.toml'
    submitted = kernelci._result('warn', 'New patchset still running')
    monkeypatch.setattr(kernelci_submit, 'check_submission', lambda *_: submitted)
    client.get_summary.reset_mock()
    assert kernelci.run_check(make_msg(MSGID, 'Review'), enrolled) == submitted
    client.get_summary.assert_not_called()


def test_database_contains_no_credentials(enrolled, client):
    link(enrolled)
    with closing(kernelci_links._read()) as conn:
        row = conn.execute('SELECT * FROM links LIMIT 1').fetchone()
    assert set(row.keys()) == {
        'repo',
        'msgid',
        'git_url',
        'branch',
        'commit_id',
        'dashboard_api',
        'origin',
    }
