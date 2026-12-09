#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2020 by the Linux Foundation
import io
import json
import os
import sys
from email.message import EmailMessage
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import pytest
import requests

import b4
import b4.command
import b4.pr
from b4 import kernelci

from .helpers.mail import make_msg


# ---------------------------------------------------------------------------
# Helpers and fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope='function')
def prremote(gitdir: str, tmp_path: Any, sampledir: str) -> Dict[str, str]:
    """Build a separate "remote" repository with one extra commit on top of
    master, exposed both as a branch (``for-pull``) and a tag (``pull-tag``).

    The ``gitdir`` fixture leaves us cd'd inside a fresh local clone whose
    master does NOT contain the extra commit, so the local tree starts out
    not knowing about the pull request tip.
    """
    remote = os.path.join(str(tmp_path), 'remote')
    bfile = os.path.join(sampledir, 'gitdir.bundle')
    assert os.path.exists(bfile)
    ecode, _out = b4.git_run_command(
        None, ['clone', '--branch', 'master', bfile, remote]
    )
    assert ecode == 0
    b4.git_set_config(remote, 'user.name', 'Pull Author')
    b4.git_set_config(remote, 'user.email', 'pull@example.com')

    def _git(args: List[str]) -> str:
        # Run in the remote worktree (rundir), not via --git-dir, so that
        # working-tree operations like "add"/"commit" see the files we write.
        ecode, out = b4.git_run_command(None, args, rundir=remote)
        assert ecode == 0, f'git {args} failed: {out}'
        return str(out).strip()

    base = _git(['rev-parse', 'HEAD'])
    _git(['checkout', '-b', 'for-pull'])
    fpath = os.path.join(remote, 'pull-file.txt')
    with open(fpath, 'w', encoding='utf-8') as fh:
        fh.write('pull change\n')
    _git(['add', 'pull-file.txt'])
    _git(['commit', '-m', 'Add pull-file'])
    tip = _git(['rev-parse', 'HEAD'])
    assert tip != base
    _git(['tag', 'pull-tag'])

    return {'path': remote, 'base': base, 'tip': tip, 'ref': 'for-pull'}


def _make_msg(
    msgid: str = 'pull-1@example.com',
    subject: str = '[GIT PULL] test changes',
    body: str = 'Please pull the changes.\n',
) -> EmailMessage:
    return make_msg(
        msgid,
        subject,
        from_addr='Pull Author <pull@example.com>',
        date='Mon, 01 Jun 2026 10:00:00 +0000',
        to='Maintainer <maint@example.com>',
        cc='Some List <list@example.com>',
        references='<prev@example.com>',
        body=body,
    )


def _make_lmsg(
    remote: Dict[str, str],
    tip: Optional[str] = None,
    base: Optional[str] = None,
    msgid: str = 'pull-1@example.com',
) -> Tuple[EmailMessage, b4.LoreMessage]:
    msg = _make_msg(msgid=msgid)
    lmsg = b4.LoreMessage(msg)
    lmsg.pr_base_commit = base if base is not None else remote['base']
    lmsg.pr_repo = remote['path']
    lmsg.pr_ref = remote['ref']
    lmsg.pr_tip_commit = tip if tip is not None else remote['tip']
    lmsg.pr_remote_tip_commit = lmsg.pr_tip_commit
    return msg, lmsg


def _parse_main_args(extra: List[str]) -> Any:
    parser = b4.command.setup_parser()
    return parser.parse_args(['--no-stdin', 'pr', 'pull-1@example.com'] + extra)


def _patch_main_lookups(
    monkeypatch: pytest.MonkeyPatch, msg: EmailMessage, lmsg: b4.LoreMessage
) -> None:
    monkeypatch.setattr(b4, 'get_pi_thread_by_msgid', lambda m, **k: [msg])
    monkeypatch.setattr(b4.pr, 'parse_pr_data', lambda m: lmsg)


# ---------------------------------------------------------------------------
# parse_pr_data: extracting repo / ref / base / tip from the message body
# ---------------------------------------------------------------------------
def test_parse_pr_data_extracts_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    base = '1' * 40
    tip = '2' * 40
    body = (
        'Please pull.\n\n'
        f'The following changes since commit {base}:\n\n'
        '  Some commit (2026-01-01)\n\n'
        'are available in the git repository at:\n\n'
        '  git://example.com/repo.git for-pull\n\n'
        f'for you to fetch changes up to {tip}:\n\n'
        '  Tip commit (2026-01-02)\n'
    )
    msg = _make_msg(body=body)
    monkeypatch.setattr(
        b4.pr, 'git_get_commit_id_from_repo_ref', lambda repo, ref: 'deadbeef'
    )
    lmsg = b4.pr.parse_pr_data(msg)
    assert lmsg is not None
    assert lmsg.pr_base_commit == base
    assert lmsg.pr_repo == 'git://example.com/repo.git'
    assert lmsg.pr_ref == 'for-pull'
    assert lmsg.pr_tip_commit == tip
    assert lmsg.pr_remote_tip_commit == 'deadbeef'


def test_parse_pr_data_bare_repo_defaults_to_master(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = 'are available in the git repository at:\n\n  git://example.com/repo.git\n\n'
    msg = _make_msg(body=body)
    captured: Dict[str, str] = {}

    def _fake(repo: str, ref: str) -> str:
        captured['repo'] = repo
        captured['ref'] = ref
        return 'cafe'

    monkeypatch.setattr(b4.pr, 'git_get_commit_id_from_repo_ref', _fake)
    lmsg = b4.pr.parse_pr_data(msg)
    assert lmsg is not None
    assert lmsg.pr_repo == 'git://example.com/repo.git'
    assert lmsg.pr_ref == 'refs/heads/master'
    assert captured['ref'] == 'refs/heads/master'


def test_parse_pr_data_no_repo_leaves_remote_tip_none() -> None:
    msg = _make_msg(body='No pull instructions here at all.\n')
    lmsg = b4.pr.parse_pr_data(msg)
    assert lmsg is not None
    assert lmsg.pr_repo is None
    assert lmsg.pr_remote_tip_commit is None


# ---------------------------------------------------------------------------
# git_get_commit_id_from_repo_ref: protocol handling and ref resolution
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    'url',
    [
        pytest.param('/local/path/repo.git', id='local-path'),
        pytest.param('ssh://host/repo.git', id='ssh'),
    ],
)
def test_repo_ref_rejects_unsupported_protocol(url: str) -> None:
    assert b4.pr.git_get_commit_id_from_repo_ref(url, 'master') is None


def test_repo_ref_resolves_head(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_lines(gitdir: Optional[str], args: List[str]) -> List[str]:
        if 'refs/heads/for-pull' in args:
            return ['abc123\trefs/heads/for-pull']
        return []

    monkeypatch.setattr(b4, 'git_get_command_lines', _fake_lines)
    cid = b4.pr.git_get_commit_id_from_repo_ref('git://example.com/r.git', 'for-pull')
    assert cid == 'abc123'


def test_repo_ref_returns_none_when_unresolved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(b4, 'git_get_command_lines', lambda gitdir, args: [])
    cid = b4.pr.git_get_commit_id_from_repo_ref('https://example.com/r.git', 'nope')
    assert cid is None


# ---------------------------------------------------------------------------
# fetch_remote: validation and the actual fetch
# ---------------------------------------------------------------------------
def test_fetch_remote_into_fetch_head(prremote: Dict[str, str]) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    ecode = b4.pr.fetch_remote(None, lmsg, check_sig=False)
    assert ecode == 0
    fetched = b4.git_get_command_lines(None, ['rev-parse', 'FETCH_HEAD'])[0]
    assert fetched == prremote['tip']
    # The fetch also records a ty tracking file for the tip.
    prfile = os.path.join(b4.get_data_dir(), f'{prremote["tip"]}.pr')
    assert os.path.exists(prfile)
    with open(prfile, encoding='utf-8') as fh:
        data = json.load(fh)
    assert data['msgid'] == 'pull-1@example.com'
    assert data['remote'] == prremote['path']
    assert data['ref'] == 'for-pull'


def test_fetch_remote_into_branch(prremote: Dict[str, str]) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    ecode = b4.pr.fetch_remote(None, lmsg, branch='pulled', check_sig=False)
    assert ecode == 0
    assert b4.git_branch_exists(None, 'pulled')
    head = b4.git_get_command_lines(None, ['rev-parse', 'pulled'])[0]
    assert head == prremote['tip']


@pytest.mark.parametrize(
    'attr,value',
    [
        pytest.param('pr_base_commit', '0' * 40, id='unknown-base'),
        pytest.param('pr_remote_tip_commit', 'f' * 40, id='tip-mismatch'),
        pytest.param('pr_repo', None, id='missing-repo'),
    ],
)
def test_fetch_remote_rejects_bad_pr_data(
    prremote: Dict[str, str], attr: str, value: Optional[str]
) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    setattr(lmsg, attr, value)
    ecode = b4.pr.fetch_remote(None, lmsg, check_sig=False)
    assert ecode == 1


def test_fetch_remote_skip_ty(prremote: Dict[str, str]) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    ecode = b4.pr.fetch_remote(None, lmsg, check_sig=False, ty_track=False)
    assert ecode == 0
    prfile = os.path.join(b4.get_data_dir(), f'{prremote["tip"]}.pr')
    assert not os.path.exists(prfile)


# ---------------------------------------------------------------------------
# thanks_record_pr: tracking-record creation and de-duplication
# ---------------------------------------------------------------------------
def test_thanks_record_pr_dedups(prremote: Dict[str, str]) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    b4.pr.thanks_record_pr(lmsg)
    b4.pr.thanks_record_pr(lmsg)
    datadir = b4.get_data_dir()
    prfiles = [f for f in os.listdir(datadir) if f.endswith('.pr')]
    assert prfiles == [f'{prremote["tip"]}.pr']


# ---------------------------------------------------------------------------
# main(): the "already have it" decision (regression coverage for the bug
# where b4 pr refused to fetch and skipped ty tracking)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    'tip_is_head',
    [
        pytest.param(True, id='already-present'),
        pytest.param(False, id='not-in-tree'),
    ],
)
def test_main_check_is_readonly(
    prremote: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    pw_calls: List[Tuple[List[str], str]],
    tip_is_head: bool,
) -> None:
    head = b4.git_get_command_lines(None, ['rev-parse', 'HEAD'])[0]
    tip = head if tip_is_head else None
    msg, lmsg = _make_lmsg(prremote, tip=tip)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    cmdargs = _parse_main_args(['--check'])
    with pytest.raises(SystemExit) as e:
        b4.pr.main(cmdargs)
    assert e.value.code == 0
    # --check is a read-only probe: it must not write a ty record
    # or move the pull request in Patchwork.
    assert not os.path.exists(
        os.path.join(b4.get_data_dir(), f'{lmsg.pr_tip_commit}.pr')
    )
    assert pw_calls == []


def test_main_present_only_in_unrelated_branch_still_fetches(
    prremote: Dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Make the tip exist locally, but only on an unrelated branch -- the
    # current branch (master) does not contain it. b4 must NOT refuse.
    b4.git_run_command(None, ['fetch', prremote['path'], prremote['ref']])
    b4.git_run_command(None, ['branch', 'unrelated', 'FETCH_HEAD'])
    assert not b4.git_commit_is_ancestor(None, prremote['tip'], 'master')

    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    cmdargs = _parse_main_args([])
    # Should fall through to a successful fetch and return without sys.exit.
    b4.pr.main(cmdargs)
    assert os.path.exists(os.path.join(b4.get_data_dir(), f'{prremote["tip"]}.pr'))


def test_main_not_present_fetches(
    prremote: Dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    cmdargs = _parse_main_args([])
    b4.pr.main(cmdargs)
    fetched = b4.git_get_command_lines(None, ['rev-parse', 'FETCH_HEAD'])[0]
    assert fetched == prremote['tip']
    assert os.path.exists(os.path.join(b4.get_data_dir(), f'{prremote["tip"]}.pr'))


def test_main_fetch_into_branch(
    prremote: Dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    cmdargs = _parse_main_args(['--branch', 'mybranch'])
    b4.pr.main(cmdargs)
    assert b4.git_branch_exists(None, 'mybranch')
    head = b4.git_get_command_lines(None, ['rev-parse', 'mybranch'])[0]
    assert head == prremote['tip']


def test_main_no_pr_info_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    msg = _make_msg()
    monkeypatch.setattr(b4, 'get_pi_thread_by_msgid', lambda m, **k: [msg])
    monkeypatch.setattr(b4.pr, 'parse_pr_data', lambda m: None)
    cmdargs = _parse_main_args([])
    with pytest.raises(SystemExit) as e:
        b4.pr.main(cmdargs)
    assert e.value.code == 1


# ---------------------------------------------------------------------------
# explode: turning a pull request into a patch series
# ---------------------------------------------------------------------------
def test_explode_generates_patches(prremote: Dict[str, str]) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    msgs = b4.pr.explode(None, lmsg)
    assert len(msgs) >= 1
    subjects = ' '.join((m.get('Subject') or '') for m in msgs)
    assert 'pull-file' in subjects.lower()


# ---------------------------------------------------------------------------
# get_pr_from_github: building an lmsg from the GitHub API
# ---------------------------------------------------------------------------
class _FakeResp:
    def __init__(self, status: int, data: Dict[str, Any]) -> None:
        self.status_code = status
        self._data = data

    def json(self) -> Dict[str, Any]:
        return self._data


class _FakeSession:
    def __init__(self, responses: List[_FakeResp]) -> None:
        self._responses = list(responses)
        self.headers: Dict[str, str] = {}

    def get(self, url: str) -> _FakeResp:
        return self._responses.pop(0)


def test_get_pr_from_github(monkeypatch: pytest.MonkeyPatch) -> None:
    prdata = {
        'head': {
            'sha': 'tip123',
            'ref': 'feature',
            'repo': {'clone_url': 'https://github.com/u/r.git'},
        },
        'base': {'sha': 'base123'},
        'user': {'login': 'octocat'},
        'title': 'My PR',
        'body': 'Do the thing',
        'created_at': '2026-01-02T03:04:05Z',
    }
    userdata = {'name': 'Octo Cat', 'email': 'octo@example.com'}
    sess = _FakeSession([_FakeResp(200, prdata), _FakeResp(200, userdata)])
    monkeypatch.setattr(requests, 'session', lambda: sess)
    lmsg = b4.pr.get_pr_from_github('https://github.com/u/r/pull/42')
    assert lmsg is not None
    assert lmsg.pr_tip_commit == 'tip123'
    assert lmsg.pr_remote_tip_commit == 'tip123'
    assert lmsg.pr_base_commit == 'base123'
    assert lmsg.pr_repo == 'https://github.com/u/r.git'
    assert lmsg.pr_ref == 'feature'
    assert lmsg.full_subject.endswith('My PR')


def test_get_pr_from_github_error(monkeypatch: pytest.MonkeyPatch) -> None:
    sess = _FakeSession([_FakeResp(404, {})])
    monkeypatch.setattr(requests, 'session', lambda: sess)
    lmsg = b4.pr.get_pr_from_github('https://github.com/u/r/pull/42')
    assert lmsg is None


# ---------------------------------------------------------------------------
# b4.thanks-record / --thanks-record / --no-thanks-record and Patchwork state
# ---------------------------------------------------------------------------
@pytest.fixture
def pw_calls(monkeypatch: pytest.MonkeyPatch) -> List[Tuple[List[str], str]]:
    """Turn on pw-review-state and record Patchwork updates instead of sending."""
    b4.MAIN_CONFIG['pw-review-state'] = 'under-review'
    calls: List[Tuple[List[str], str]] = []
    monkeypatch.setattr(
        b4, 'patchwork_set_state', lambda msgids, state: calls.append((msgids, state))
    )
    return calls


@pytest.mark.parametrize(
    'cfg_val,cli_flags,expect_record',
    [
        pytest.param('yes', [], True, id='default'),
        pytest.param('yes', ['--no-thanks-record'], False, id='cli-no'),
        pytest.param('no', [], False, id='config-no'),
        pytest.param('no', ['--thanks-record'], True, id='cli-yes-overrides-no'),
    ],
)
@pytest.mark.parametrize('already_present', [False, True])
def test_main_thanks_record_and_pw_review_state(
    prremote: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    pw_calls: List[Tuple[List[str], str]],
    cfg_val: str,
    cli_flags: List[str],
    expect_record: bool,
    already_present: bool,
) -> None:
    """The .pr record follows the knob; the Patchwork update never does.

    already_present covers the early exit for a pull request that is
    already in the tree, which records state without fetching.
    """
    b4.MAIN_CONFIG['thanks-record'] = cfg_val
    tip = (
        b4.git_get_command_lines(None, ['rev-parse', 'HEAD'])[0]
        if already_present
        else None
    )
    msg, lmsg = _make_lmsg(prremote, tip=tip)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    cmdargs = _parse_main_args(cli_flags)
    if already_present:
        with pytest.raises(SystemExit) as e:
            b4.pr.main(cmdargs)
        assert e.value.code == 1
    else:
        b4.pr.main(cmdargs)

    prfile = os.path.join(b4.get_data_dir(), f'{lmsg.pr_tip_commit}.pr')
    assert os.path.exists(prfile) is expect_record
    assert pw_calls == [([lmsg.msgid], 'under-review')]


def test_main_explode_does_not_update_pw_or_thanks(
    prremote: Dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    pw_calls: List[Tuple[List[str], str]],
    tmp_path: Any,
) -> None:
    """Exploding only reads the pull request, even with --thanks-record."""
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    outmbox = os.path.join(str(tmp_path), 'exploded.mbx')
    cmdargs = _parse_main_args(['--explode', '--thanks-record', '-o', outmbox])
    with pytest.raises(SystemExit) as e:
        b4.pr.main(cmdargs)
    assert e.value.code == 0
    assert os.path.exists(outmbox)
    assert pw_calls == []
    assert [f for f in os.listdir(b4.get_data_dir()) if f.endswith('.pr')] == []


@pytest.fixture
def kernelci_client(monkeypatch: pytest.MonkeyPatch) -> mock.Mock:
    monkeypatch.setattr(b4, 'can_network', True)
    client = mock.Mock()
    client.dashboard_api = 'https://ci.example.org/api'
    client.get_summary.return_value = {
        'summary': {
            kind: {'status': {'PASS': 1}} for kind in ('builds', 'boots', 'tests')
        }
    }
    client.factory = mock.Mock(return_value=client)
    api = SimpleNamespace(KernelCIClient=client.factory, KciDevError=RuntimeError)
    monkeypatch.setattr(kernelci, 'import_module', mock.Mock(return_value=api))
    return client


@pytest.mark.parametrize('ref', ['for-pull', 'refs/heads/for-pull', 'heads/for-pull'])
def test_kernelci_queries_pr_tip_without_fetching(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    pw_calls: List[Tuple[List[str], str]],
    caplog: pytest.LogCaptureFixture,
    ref: str,
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    lmsg.pr_ref = ref
    _patch_main_lookups(monkeypatch, msg, lmsg)
    original_head = b4.git_get_command_lines(None, ['rev-parse', 'HEAD'])[0]
    assert original_head != prremote['tip']
    fetch = mock.Mock(side_effect=AssertionError('must not fetch'))
    monkeypatch.setattr(b4.pr, 'fetch_remote', fetch)
    with pytest.raises(SystemExit) as e:
        b4.pr.main(_parse_main_args(['--check-kernelci', '--thanks-record']))
    assert e.value.code == 0
    kernelci_client.get_summary.assert_called_once_with(
        'maestro', prremote['path'], 'for-pull', prremote['tip']
    )
    assert 'KernelCI PASS: Reported results: 3 passed' in caplog.text
    assert f'Commit: {prremote["tip"]}' in caplog.text
    assert f'https://ci.example.org/api/tree/{prremote["tip"]}/summary?' in caplog.text
    assert b4.git_get_command_lines(None, ['rev-parse', 'HEAD']) == [original_head]
    assert not b4.git_commit_exists(None, prremote['tip'])
    assert not os.path.exists('.git/FETCH_HEAD')
    assert not os.path.exists(os.path.join(b4.get_data_dir(), f'{prremote["tip"]}.pr'))
    assert pw_calls == []
    fetch.assert_not_called()


@pytest.mark.parametrize(
    'payload,exitcode,label',
    [
        ({'summary': {'builds': {'status': {'FAIL': 1}}}}, 1, 'FAIL'),
        ({'summary': {'builds': {'status': {'PASS': 1}}}}, 2, 'WARN'),
        ({'error': 'No results'}, 2, 'WARN'),
        (None, 2, 'WARN'),
    ],
)
def test_kernelci_exit_status(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    payload: Any,
    exitcode: int,
    label: str,
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    kernelci_client.get_summary.return_value = payload
    with pytest.raises(SystemExit) as e:
        b4.pr.main(_parse_main_args(['--check-kernelci']))
    assert e.value.code == exitcode
    assert f'KernelCI {label}:' in caplog.text


@pytest.mark.parametrize('ref', ['pull-tag', 'tags/pull-tag', 'refs/tags/pull-tag'])
def test_kernelci_tags_require_tested_branch(
    prremote: Dict[str, str], kernelci_client: mock.Mock, ref: str
) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    lmsg.pr_ref = ref
    result = kernelci.run_pr_check(lmsg, os.getcwd())[0]
    assert result['status'] == 'warn'
    assert 'b4.kernelci-git-branch' in result['summary']
    kernelci_client.get_summary.assert_not_called()


def test_kernelci_tag_uses_commit_and_explicit_coordinates(
    prremote: Dict[str, str], kernelci_client: mock.Mock, tmp_path: Any
) -> None:
    ecode, _ = b4.git_run_command(
        None, ['-C', prremote['path'], 'tag', '-a', 'signed-style-tag', '-m', 'Pull']
    )
    assert ecode == 0
    tag_object = b4.git_get_command_lines(
        None, ['-C', prremote['path'], 'rev-parse', 'signed-style-tag']
    )[0]
    assert tag_object != prremote['tip']
    _msg, lmsg = _make_lmsg(prremote)
    lmsg.pr_ref = 'refs/tags/signed-style-tag'
    path = tmp_path / 'kernelci.toml'
    path.write_text('[staging]\ndashboard_api = "https://staging.example/api"\n')
    b4.MAIN_CONFIG.update(
        {
            'kernelci-settings': str(path),
            'kernelci-instance': 'staging',
            'kernelci-git-url': 'https://example.org/linux.git',
            'kernelci-git-branch': 'for-next',
            'kernelci-origin': 'test-lab',
        }
    )
    assert kernelci.run_pr_check(lmsg, os.getcwd())[0]['status'] == 'pass'
    kernelci_client.factory.assert_called_once_with(
        cfg={'staging': {'dashboard_api': 'https://staging.example/api'}},
        instance='staging',
    )
    kernelci_client.get_summary.assert_called_once_with(
        'test-lab', 'https://example.org/linux.git', 'for-next', prremote['tip']
    )


@pytest.mark.parametrize(
    'field,value',
    [
        ('pr_tip_commit', 'f' * 40),
        ('pr_tip_commit', 'HEAD'),
        ('pr_remote_tip_commit', None),
        ('pr_repo', None),
        ('pr_ref', None),
        ('pr_ref', 'refs/pull/42/head'),
    ],
)
def test_kernelci_invalid_pr_never_queries(
    prremote: Dict[str, str], kernelci_client: mock.Mock, field: str, value: Any
) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    setattr(lmsg, field, value)
    assert kernelci.run_pr_check(lmsg, os.getcwd())[0]['status'] == 'warn'
    kernelci_client.get_summary.assert_not_called()


def test_kernelci_short_branch_move_is_warning(
    prremote: Dict[str, str], kernelci_client: mock.Mock
) -> None:
    _msg, lmsg = _make_lmsg(prremote)
    ecode, _ = b4.git_run_command(
        None, ['-C', prremote['path'], 'commit', '--allow-empty', '-m', 'Advance']
    )
    assert ecode == 0
    result = kernelci.run_pr_check(lmsg, os.getcwd())[0]
    assert result['status'] == 'warn'
    assert 'moved' in result['summary']
    kernelci_client.get_summary.assert_not_called()


def test_kernelci_accepts_pr_email_on_stdin(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    pw_calls: List[Tuple[List[str], str]],
) -> None:
    msg = _make_msg(
        body=(
            f'The following changes since commit {prremote["base"]}:\n\n'
            '  https://example.org/linux.git refs/heads/for-pull\n\n'
            f'for you to fetch changes up to {prremote["tip"]}:\n'
        )
    )
    monkeypatch.setattr(sys, 'stdin', io.TextIOWrapper(io.BytesIO(msg.as_bytes())))
    monkeypatch.setattr(
        b4.pr, 'git_get_commit_id_from_repo_ref', lambda repo, ref: prremote['tip']
    )
    cmdargs = b4.command.setup_parser().parse_args(['pr', '--check-kernelci'])
    with pytest.raises(SystemExit) as e:
        b4.pr.main(cmdargs)
    assert e.value.code == 0
    kernelci_client.get_summary.assert_called_once_with(
        'maestro', 'https://example.org/linux.git', 'for-pull', prremote['tip']
    )
    assert pw_calls == []
    assert not b4.git_commit_exists(None, prremote['tip'])


@pytest.mark.parametrize('problem', ['offline', 'missing-thread', 'missing-pr'])
def test_kernelci_unavailable_input_is_inconclusive(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    if problem == 'offline':
        monkeypatch.setattr(b4, 'can_network', False)
        lookup = mock.Mock(side_effect=AssertionError('offline lookup'))
        monkeypatch.setattr(b4, 'get_pi_thread_by_msgid', lookup)
    elif problem == 'missing-thread':
        monkeypatch.setattr(b4, 'get_pi_thread_by_msgid', lambda m, **k: None)
    else:
        monkeypatch.setattr(b4.pr, 'parse_pr_data', lambda msg: None)
    with pytest.raises(SystemExit) as e:
        b4.pr.main(_parse_main_args(['--check-kernelci']))
    assert e.value.code == 2
    kernelci_client.get_summary.assert_not_called()


@pytest.mark.parametrize('problem', ['missing-library', 'api-error', 'bad-instance'])
def test_kernelci_service_problems_are_inconclusive(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
    problem: str,
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    if problem == 'missing-library':
        monkeypatch.setattr(
            kernelci, 'import_module', mock.Mock(side_effect=ImportError('kcidev'))
        )
    elif problem == 'bad-instance':
        b4.MAIN_CONFIG['kernelci-instance'] = 'unknown'
    else:
        kernelci_client.get_summary.side_effect = requests.ConnectionError('offline')
    with pytest.raises(SystemExit) as e:
        b4.pr.main(_parse_main_args(['--check-kernelci']))
    assert e.value.code == 2


@pytest.mark.parametrize(
    'options', [['--check'], ['--explode'], ['--branch', 'unwanted'], ['-s', 'test']]
)
def test_kernelci_rejects_conflicting_actions(
    monkeypatch: pytest.MonkeyPatch, options: List[str]
) -> None:
    lookup = mock.Mock(side_effect=AssertionError('must reject before lookup'))
    monkeypatch.setattr(b4, 'get_pi_thread_by_msgid', lookup)
    with pytest.raises(SystemExit) as e:
        b4.pr.main(_parse_main_args(['--check-kernelci', *options]))
    assert e.value.code == 2
    lookup.assert_not_called()


def test_normal_pr_does_not_query_kernelci(
    prremote: Dict[str, str],
    kernelci_client: mock.Mock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    msg, lmsg = _make_lmsg(prremote)
    _patch_main_lookups(monkeypatch, msg, lmsg)
    b4.MAIN_CONFIG['kernelci-git-url'] = 'https://example.org/linux.git'
    b4.pr.main(_parse_main_args([]))
    kernelci_client.factory.assert_not_called()
