#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 by the Linux Foundation
"""Tests for composing and sending pull requests (b4 pr --send)."""

import os
import pathlib
import shutil
import subprocess
from email.message import EmailMessage
from typing import Any, Dict, Generator, List, Optional, Tuple

import pytest

import b4
import b4.command
import b4.pr
import b4.pr_send

from .helpers.mail import make_msg

PUBLIC_URL = 'https://git.example.org/pub/scm/test/tree.git'


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture(scope='module')
def gpgkey(
    tmp_path_factory: pytest.TempPathFactory,
) -> Generator[Tuple[str, str], None, None]:
    """A throwaway passphrase-less signing key, made once per module.

    Pre-flight must tell a good signature from a missing or bad one, and
    only a real key exercises git verify-tag the way users hit it.
    """
    if not shutil.which('gpg'):
        pytest.skip('gpg not installed')
    home = tmp_path_factory.mktemp('gnupg')
    os.chmod(home, 0o700)
    gpg = ['gpg', '--batch', '--homedir', str(home)]
    subprocess.run(
        [
            *gpg,
            '--passphrase',
            '',
            '--pinentry-mode',
            'loopback',
            '--quick-gen-key',
            'Test Override <test-override@example.com>',
            'ed25519',
            'sign',
            'never',
        ],
        check=True,
        capture_output=True,
    )
    out = subprocess.run(
        [*gpg, '--with-colons', '--list-secret-keys'],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    fpr = next(x.split(':')[9] for x in out.splitlines() if x.startswith('fpr:'))
    yield str(home), fpr
    subprocess.run(
        ['gpgconf', '--homedir', str(home), '--kill', 'all'], capture_output=True
    )


def git_ok(gitdir: str, args: List[str], stdin: Optional[bytes] = None) -> str:
    ecode, out = b4.git_run_command(gitdir, args, stdin=stdin)
    assert ecode == 0, f'git {args} failed: {out}'
    return out.strip()


@pytest.fixture(scope='function')
def prtree(
    gitdir: str,
    tmp_path: pathlib.Path,
    gpgkey: Tuple[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> Dict[str, str]:
    """A maintainer tree with one commit on top of master and a bare
    "public" repository it publishes to as remote "pub".

    Nothing is tagged or pushed yet: each test sets up the state it is
    about, using tag_head() and push() below.
    """
    home, fpr = gpgkey
    monkeypatch.setenv('GNUPGHOME', home)
    b4.git_set_config(gitdir, 'user.signingkey', fpr)

    public = str(tmp_path / 'public.git')
    git_ok(gitdir, ['clone', '--bare', '-q', gitdir, public])
    git_ok(gitdir, ['remote', 'add', 'pub', public])

    base = git_ok(gitdir, ['rev-parse', 'master'])
    git_ok(gitdir, ['checkout', '-q', '-b', 'for-linus'])
    pathlib.Path(gitdir, 'pull-file.txt').write_text('pull change\n')
    git_ok(gitdir, ['add', 'pull-file.txt'])
    git_ok(
        gitdir,
        [
            'commit',
            '-q',
            '--author',
            'Contrib Author <contrib@example.com>',
            '-m',
            'Add pull-file',
        ],
    )
    head = git_ok(gitdir, ['rev-parse', 'HEAD'])
    return {'gitdir': gitdir, 'public': public, 'base': base, 'head': head}


def tag_head(
    gitdir: str,
    name: str = 'for-linus-1',
    how: str = '-s',
    text: str = 'These fix the test tree.',
) -> str:
    """Tag HEAD; how is -s (signed), -a (unsigned annotated) or '' (lightweight)."""
    args = ['tag', '-f']
    if how:
        args += [how, '-m', f'Test fixes for 1.0\n\n{text}']
    git_ok(gitdir, [*args, name])
    return git_ok(gitdir, ['rev-parse', f'refs/tags/{name}'])


def push(gitdir: str, name: str = 'for-linus-1') -> None:
    git_ok(gitdir, ['push', '-q', '-f', 'pub', f'refs/tags/{name}'])


def collect(prtree: Dict[str, str], name: str = 'for-linus-1') -> Any:
    return b4.pr_send.collect(prtree['gitdir'], name, prtree['base'], prtree['public'])


# ---------------------------------------------------------------------------
# Which remote, and which URL to advertise
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    'config,expected',
    [
        # Where we push is where others fetch from, so push config wins
        ({'branch.for-linus.pushRemote': 'pub', 'remote.pushDefault': 'other'}, 'pub'),
        ({'remote.pushDefault': 'pub', 'branch.for-linus.remote': 'other'}, 'pub'),
        ({'branch.for-linus.remote': 'pub'}, 'pub'),
        # A local upstream ('.') is no remote at all
        ({'branch.for-linus.remote': '.'}, None),
        # Two remotes and nothing to choose between them
        ({}, None),
    ],
)
def test_get_push_remote(
    gitdir: str, config: Dict[str, str], expected: Optional[str]
) -> None:
    git_ok(gitdir, ['checkout', '-q', '-b', 'for-linus'])
    git_ok(gitdir, ['remote', 'add', 'pub', 'https://example.org/pub.git'])
    for key, val in config.items():
        b4.git_set_config(gitdir, key, val)
    assert b4.pr_send.get_push_remote(gitdir) == expected


def test_get_push_remote_sole_remote(gitdir: str) -> None:
    """With a single remote there is nothing to choose."""
    assert b4.pr_send.get_push_remote(gitdir) == 'origin'


@pytest.mark.parametrize(
    'config,expected',
    [
        # Explicit settings win over the remote URL
        (
            {
                'remote.pub.b4-public-url': 'https://a.example.org/x.git',
                'remote.pub.b4-check-repo': 'https://b.example.org/x.git',
            },
            'https://a.example.org/x.git',
        ),
        # The thanks queue already knows this tree's public URL
        (
            {'remote.pub.b4-check-repo': 'https://b.example.org/x.git'},
            'https://b.example.org/x.git',
        ),
        # It may name the push host, which has new commits sooner
        (
            {'remote.pub.b4-check-repo': 'git@gitolite.kernel.org:pub/scm/x.git'},
            'https://git.kernel.org/pub/scm/x.git',
        ),
        # An explicit public URL is advertised as written
        (
            {'remote.pub.b4-public-url': 'git@gitolite.kernel.org:pub/scm/x.git'},
            'git@gitolite.kernel.org:pub/scm/x.git',
        ),
        # Push hosts are mapped to the host others fetch from
        (
            {'remote.pub.url': 'git@gitolite.kernel.org:pub/scm/linux/x.git'},
            'https://git.kernel.org/pub/scm/linux/x.git',
        ),
        (
            {'remote.pub.url': 'ssh://git@gitolite.kernel.org/pub/scm/linux/x.git'},
            'https://git.kernel.org/pub/scm/linux/x.git',
        ),
        (
            {'remote.pub.url': 'git@github.com:user/repo.git'},
            'https://github.com/user/repo.git',
        ),
        # There is no public counterpart we know of for other hosts
        (
            {'remote.pub.url': 'git@example.org:repo.git'},
            'git@example.org:repo.git',
        ),
        (
            {'remote.pub.url': 'git://example.org/repo.git'},
            'git://example.org/repo.git',
        ),
    ],
)
def test_get_public_url(gitdir: str, config: Dict[str, str], expected: str) -> None:
    git_ok(gitdir, ['remote', 'add', 'pub', 'https://example.org/unused.git'])
    for key, val in config.items():
        b4.git_set_config(gitdir, key, val)
    assert b4.git_get_public_url(gitdir, 'pub') == expected


def test_get_public_url_ignores_insteadof(gitdir: str) -> None:
    """Fetching over ssh through insteadOf must not leak the ssh URL.

    This is what git request-pull gets wrong: it prints the rewritten
    URL, which nobody but the maintainer can fetch from.
    """
    url = 'https://git.kernel.org/pub/scm/linux/x.git'
    git_ok(gitdir, ['remote', 'add', 'pub', url])
    b4.git_set_config(
        gitdir, 'url.git@gitolite.kernel.org:.insteadOf', 'https://git.kernel.org/'
    )
    # Make sure the rewrite is in effect, or this test proves nothing
    assert git_ok(gitdir, ['remote', 'get-url', 'pub']).startswith('git@gitolite')
    assert b4.git_get_public_url(gitdir, 'pub') == url


@pytest.mark.parametrize(
    'url,expected',
    [
        ('git@example.org:repo.git', True),
        ('ssh://git@example.org/repo.git', True),
        ('git+ssh://example.org/repo.git', True),
        ('https://example.org/repo.git', False),
        ('git://example.org/repo.git', False),
        ('/srv/git/repo.git', False),
    ],
)
def test_is_ssh_url(url: str, expected: bool) -> None:
    """Others can't fetch over ssh, so b4 warns before advertising it."""
    assert b4.is_ssh_url(url) is expected


def test_get_public_url_unknown_remote(gitdir: str) -> None:
    assert b4.git_get_public_url(gitdir, 'nosuchremote') is None


# ---------------------------------------------------------------------------
# Collecting and composing
# ---------------------------------------------------------------------------
def test_collect_refuses_empty_range(prtree: Dict[str, str]) -> None:
    """Nothing to pull is a mistake, never something to send."""
    tag_head(prtree['gitdir'])
    with pytest.raises(ValueError, match='nothing to pull'):
        b4.pr_send.collect(
            prtree['gitdir'], 'for-linus-1', prtree['head'], prtree['public']
        )


def test_collect_refuses_missing_tag(prtree: Dict[str, str]) -> None:
    with pytest.raises(ValueError, match='nosuchtag'):
        b4.pr_send.collect(
            prtree['gitdir'], 'nosuchtag', prtree['base'], prtree['public']
        )


@pytest.mark.parametrize(
    'given,expected',
    [
        # The request itself says tags/<name>, so people type that too
        ('tags/for-linus-1', 'for-linus-1'),
        ('refs/tags/for-linus-1', 'for-linus-1'),
        # A tag may really be called tags/<name>
        ('tags/nested', 'tags/nested'),
    ],
)
def test_collect_accepts_tag_ref_spellings(
    prtree: Dict[str, str], given: str, expected: str
) -> None:
    tag_head(prtree['gitdir'])
    tag_head(prtree['gitdir'], name='tags/nested')
    pr = b4.pr_send.collect(prtree['gitdir'], given, prtree['base'], PUBLIC_URL)
    assert pr.tag == expected
    assert pr.tag_object == git_ok(
        prtree['gitdir'], ['rev-parse', f'refs/tags/{expected}']
    )


def test_compose_round_trips_through_parse_pr_data(
    prtree: Dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Our own consumer, and pr-tracker-bot with it, must parse what we send."""
    tag_head(prtree['gitdir'])
    pr = b4.pr_send.collect(prtree['gitdir'], 'for-linus-1', prtree['base'], PUBLIC_URL)
    body = b4.pr_send.compose_request(prtree['gitdir'], pr)
    monkeypatch.setattr(b4.pr, 'git_get_commit_id_from_repo_ref', lambda r, f: None)
    lmsg = b4.pr.parse_pr_data(make_msg('pr@example.com', 'x', body=body))
    assert lmsg is not None
    assert lmsg.pr_repo == PUBLIC_URL
    assert lmsg.pr_ref == 'tags/for-linus-1'
    assert lmsg.pr_base_commit == prtree['base']
    assert lmsg.pr_tip_commit == prtree['head']


def crisscross(prtree: Dict[str, str]) -> None:
    """Give master and for-linus two merge bases.

    This is what a maintainer tree looks like when upstream pulled its
    fixes after a commit the tree had already merged back: neither the
    fixes nor that commit is an ancestor of the other. The fixes are
    upstream, so they are not part of the next pull request.
    """
    gitdir = prtree['gitdir']
    git_ok(gitdir, ['checkout', '-q', 'master'])
    git_ok(
        gitdir,
        [
            'commit',
            '-q',
            '--allow-empty',
            '--author',
            'Upstream Author <upstream@example.com>',
            '-m',
            'Upstream moves on',
        ],
    )
    git_ok(gitdir, ['checkout', '-q', 'for-linus'])
    git_ok(gitdir, ['merge', '-q', '--no-edit', 'master'])
    pathlib.Path(gitdir, 'next-file.txt').write_text('next change\n')
    git_ok(gitdir, ['add', 'next-file.txt'])
    git_ok(
        gitdir,
        ['commit', '-q', '--author', 'Next Author <next@example.com>', '-m', 'Next'],
    )
    git_ok(gitdir, ['checkout', '-q', 'master'])
    git_ok(gitdir, ['merge', '-q', '--no-edit', prtree['head']])
    git_ok(gitdir, ['checkout', '-q', 'for-linus'])


@pytest.mark.parametrize('patch', [False, True])
@pytest.mark.parametrize('history', ['linear', 'crisscross'])
def test_compose_matches_git_request_pull(
    prtree: Dict[str, str], history: str, patch: bool
) -> None:
    """The request is what git request-pull writes, to the letter.

    People and tools read pull requests in that layout, and maintainers
    must be able to switch to b4 without their requests changing.
    """
    gitdir = prtree['gitdir']
    if history == 'crisscross':
        crisscross(prtree)
    tag_head(gitdir)
    push(gitdir)
    args = ['request-pull', 'master', prtree['public'], 'for-linus-1']
    if patch:
        args.insert(1, '-p')
    expected = git_ok(gitdir, args)
    pr = b4.pr_send.collect(gitdir, 'for-linus-1', 'master', prtree['public'])
    body = b4.pr_send.compose_request(gitdir, pr, patch=patch)
    assert body.strip() == expected


# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    'how,pushed,match',
    [
        pytest.param('-s', True, None, id='signed-and-pushed'),
        # The classic: tagged but forgot to push
        pytest.param('-s', False, 'not found', id='not-pushed'),
        pytest.param('-a', True, 'not signed', id='unsigned'),
        pytest.param('', True, 'not an annotated tag', id='lightweight'),
    ],
)
def test_preflight_problems(
    prtree: Dict[str, str], how: str, pushed: bool, match: Optional[str]
) -> None:
    """Pre-flight passes only a signed, annotated tag that the public tree
    has, and names the one thing that is wrong otherwise."""
    tag_head(prtree['gitdir'], how=how)
    if pushed:
        push(prtree['gitdir'])
    problems = b4.pr_send.preflight(prtree['gitdir'], collect(prtree))
    if match is None:
        assert problems == []
    else:
        assert len(problems) == 1
        assert match in problems[0]


@pytest.mark.skipif(not shutil.which('ssh-keygen'), reason='ssh-keygen not installed')
@pytest.mark.parametrize('allowed,problem', [(True, None), (False, 'does not verify')])
def test_preflight_ssh_signed_tag(
    prtree: Dict[str, str],
    tmp_path: pathlib.Path,
    allowed: bool,
    problem: Optional[str],
) -> None:
    """git signs tags with ssh keys too (gpg.format=ssh), and gpg never
    sees those: a good ssh signature must pass, a bad one must not."""
    gitdir = prtree['gitdir']
    key = tmp_path / 'sshkey'
    subprocess.run(
        ['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True
    )
    signers = tmp_path / 'allowed_signers'
    pubkey = pathlib.Path(f'{key}.pub').read_text()
    signers.write_text(f'test@example.com {pubkey}' if allowed else '')
    b4.git_set_config(gitdir, 'gpg.format', 'ssh')
    b4.git_set_config(gitdir, 'user.signingkey', f'{key}.pub')
    b4.git_set_config(gitdir, 'gpg.ssh.allowedSignersFile', str(signers))
    tag_head(gitdir)
    push(gitdir)
    problems = b4.pr_send.preflight(gitdir, collect(prtree))
    if problem is None:
        assert problems == []
    else:
        assert len(problems) == 1
        assert problem in problems[0]
        # Only git's own words tell what to fix: here, the signers file
        assert 'No principal matched' in problems[0]


def test_preflight_retagged_after_push(prtree: Dict[str, str]) -> None:
    """Re-tagging the same commit makes a new tag object: what we would
    advertise is no longer what the public tree has."""
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    # Signatures are deterministic, so an unchanged re-tag within the same
    # second would give the very same object
    tag_head(prtree['gitdir'], text='Reworded after pushing.')
    problems = b4.pr_send.preflight(prtree['gitdir'], collect(prtree))
    assert len(problems) == 1
    assert 'different' in problems[0]


def _set_config(
    gitdir: str, monkeypatch: pytest.MonkeyPatch, where: str, key: str, val: str
) -> None:
    """Set config in the repository, an included file or the environment."""
    if where == 'env':
        count = int(os.environ.get('GIT_CONFIG_COUNT', '0'))
        monkeypatch.setenv('GIT_CONFIG_COUNT', str(count + 1))
        monkeypatch.setenv(f'GIT_CONFIG_KEY_{count}', key)
        monkeypatch.setenv(f'GIT_CONFIG_VALUE_{count}', val)
    elif where == 'include':
        incfile = os.path.join(gitdir, 'included.cfg')
        git_ok(gitdir, ['config', '--file', incfile, key, val])
        # Relative, which git only allows in files
        b4.git_set_config(gitdir, 'include.path', '../included.cfg')
    else:
        b4.git_set_config(gitdir, key, val)


@pytest.mark.parametrize('exact', [False, True])
@pytest.mark.parametrize('where', ['repo', 'include', 'env'])
@pytest.mark.parametrize('on_mirror', [False, True])
def test_preflight_ignores_insteadof(
    prtree: Dict[str, str],
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    exact: bool,
    where: str,
    on_mirror: bool,
) -> None:
    """The tag must be where the person pulling will fetch it from.

    Maintainers often fetch the public URL from their push host through
    an insteadOf rewrite, which has a tag the public mirror may not have
    yet. No such rule counts, wherever it comes from: a rule for a URL
    prefix or for the exact URL, in a file or in the environment.
    """
    gitdir = prtree['gitdir']
    mirror = str(tmp_path / 'mirror' / 'public.git')
    git_ok(gitdir, ['clone', '--bare', '-q', prtree['public'], mirror])
    tag_head(gitdir)
    push(gitdir)
    if on_mirror:
        git_ok(gitdir, ['push', '-q', mirror, 'refs/tags/for-linus-1'])
    if exact:
        key, val = f'url.{prtree["public"]}.insteadOf', mirror
    else:
        key, val = f'url.{tmp_path}/public.insteadOf', f'{tmp_path}/mirror/public'
    _set_config(gitdir, monkeypatch, where, key, val)
    # Make sure the rewrite is in effect, or this test proves nothing
    assert git_ok(gitdir, ['ls-remote', '--get-url', mirror]) == prtree['public']
    pr = b4.pr_send.collect(gitdir, 'for-linus-1', prtree['base'], mirror)
    problems = b4.pr_send.preflight(gitdir, pr)
    if on_mirror:
        assert problems == []
    else:
        assert len(problems) == 1
        assert 'not found' in problems[0]


@pytest.mark.parametrize('where', ['repo', 'include', 'env'])
def test_preflight_keeps_other_config(
    prtree: Dict[str, str], monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Only insteadOf rules are left out of the check.

    Corporate networks may need http.* settings (proxies, certificates)
    to reach the public URL at all. Forbidding the file protocol stands
    in for those here: if it still applies, the check cannot get to the
    test repository.
    """
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _set_config(prtree['gitdir'], monkeypatch, where, 'protocol.file.allow', 'never')
    problems = b4.pr_send.preflight(prtree['gitdir'], collect(prtree))
    assert len(problems) == 1
    assert 'could not' in problems[0]
    # A wrong URL, a proxy and a typo all fail here, and only git's
    # error tells them apart
    assert "transport 'file' not allowed" in problems[0]


@pytest.mark.parametrize(
    'key',
    [
        # Mail and API passwords have no part in reaching a repository,
        # and ssh and helper programs inherit the environment
        pytest.param('sendemail.smtpPass', id='secret-sendemail'),
        pytest.param('sendemail.work.smtpPass', id='secret-sendemail-identity'),
        pytest.param('imap.pass', id='secret-imap'),
        pytest.param('b4.pw-key', id='secret-b4'),
        # Our remotes and branches are no part of what the person pulling
        # has, and git before 2.54 crashes on a fetch refspec outside of a
        # repository, which is where the check runs
        pytest.param('remote.pub.fetch', id='repo-remote'),
        pytest.param('branch.for-linus.merge', id='repo-branch'),
    ],
)
def test_preflight_leaves_config_behind(gitdir: str, key: str) -> None:
    """The check hands our configuration to git in its environment.

    Only what helps to reach the URL goes along, such as a proxy.
    """
    b4.git_set_config(gitdir, key, 'hunter2')
    b4.git_set_config(gitdir, 'http.proxy', 'http://proxy.example.org:3128')
    entries = b4.pr_send._config_without_insteadof(gitdir)
    assert ('http.proxy', 'http://proxy.example.org:3128') in entries
    assert 'hunter2' not in [val for _key, val in entries]


def test_preflight_unreachable_url(prtree: Dict[str, str], tmp_path: Any) -> None:
    tag_head(prtree['gitdir'])
    pr = b4.pr_send.collect(
        prtree['gitdir'], 'for-linus-1', prtree['base'], str(tmp_path / 'nope.git')
    )
    problems = b4.pr_send.preflight(prtree['gitdir'], pr)
    assert len(problems) == 1
    assert 'could not' in problems[0]


# ---------------------------------------------------------------------------
# b4 pr --send end to end
# ---------------------------------------------------------------------------
@pytest.fixture(scope='function')
def sent(monkeypatch: pytest.MonkeyPatch) -> List[EmailMessage]:
    """Capture what b4 pr --send hands over for delivery."""
    msgs: List[EmailMessage] = []

    def _send_mail(smtp: Any, smsgs: List[EmailMessage], *a: Any, **k: Any) -> int:
        for smsg in smsgs:
            smsg['X-Test-Patatt-Sign'] = str(k.get('patatt_sign'))
            smsg['X-Test-Dry-Run'] = str(k.get('dryrun'))
        msgs.extend(smsgs)
        return len(smsgs)

    monkeypatch.setattr(b4, 'get_smtp', lambda **k: (None, 'me@example.com'))
    monkeypatch.setattr(b4, 'send_mail', _send_mail)
    monkeypatch.setattr('builtins.input', lambda *a: '')
    return msgs


def _run_send(prtree: Dict[str, str], extra: List[str], edit: bool = False) -> None:
    if not edit:
        extra = ['--no-edit', *extra]
    b4.git_set_config(prtree['gitdir'], 'branch.for-linus.pushRemote', 'pub')
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        [
            '--no-stdin',
            'pr',
            '--send',
            'for-linus-1',
            '--base',
            prtree['base'],
            '--to',
            'Linus <linus@example.org>',
            *extra,
        ]
    )
    b4.pr_send.main(cmdargs)


def test_main_refuses_on_failed_preflight(
    prtree: Dict[str, str], sent: List[EmailMessage]
) -> None:
    tag_head(prtree['gitdir'])
    with pytest.raises(SystemExit) as exc:
        _run_send(prtree, [])
    assert exc.value.code == 1
    assert sent == []


def test_main_no_verify_sends_anyway(
    prtree: Dict[str, str], sent: List[EmailMessage]
) -> None:
    """People may shoot themselves in the foot if they ask for it."""
    tag_head(prtree['gitdir'])
    _run_send(prtree, ['--no-verify'])
    assert len(sent) == 1


def test_main_message(prtree: Dict[str, str], sent: List[EmailMessage]) -> None:
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    b4.git_set_config(prtree['gitdir'], 'remote.pub.b4-pr-cc', 'list@example.org')
    _run_send(prtree, [])
    msg = sent[0]
    assert msg['Subject'] == '[GIT PULL] Test fixes for 1.0'
    assert 'linus@example.org' in msg['To']
    assert 'list@example.org' in msg['Cc']
    # Contributors are only copied when asked for
    assert 'contrib@example.com' not in str(msg['Cc'])
    assert prtree['public'] in msg.get_content()
    # A proper signature separator, so mail clients can trim it in replies
    assert '\n-- \n' in msg.get_content()


def test_main_cc_contributors(prtree: Dict[str, str], sent: List[EmailMessage]) -> None:
    # Our own commits must not copy ourselves
    pathlib.Path(prtree['gitdir'], 'own.txt').write_text('own\n')
    git_ok(prtree['gitdir'], ['add', 'own.txt'])
    git_ok(prtree['gitdir'], ['commit', '-q', '-m', 'Own change'])
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, ['--cc-contributors'])
    cc = str(sent[0]['Cc'])
    assert 'contrib@example.com' in cc
    assert str(b4.USER_CONFIG['email']) not in cc


def test_main_cc_contributors_ignores_case(
    prtree: Dict[str, str], sent: List[EmailMessage]
) -> None:
    """The domain part of an address is case-insensitive and nobody uses
    case to tell local parts apart, so an author spelling an address
    differently is still us, or someone the message already goes to."""
    gitdir = prtree['gitdir']
    myemail = str(b4.USER_CONFIG['email'])
    for author, fname in (
        (f'Me <{myemail.upper()}>', 'mine.txt'),
        ('Linus <LINUS@example.org>', 'linus.txt'),
    ):
        pathlib.Path(gitdir, fname).write_text('change\n')
        git_ok(gitdir, ['add', fname])
        git_ok(gitdir, ['commit', '-q', '--author', author, '-m', f'Add {fname}'])
    tag_head(gitdir)
    push(gitdir)
    _run_send(prtree, ['--cc-contributors'])
    cc = str(sent[0]['Cc']).lower()
    assert 'contrib@example.com' in cc
    assert myemail.lower() not in cc
    assert 'linus@example.org' not in cc


def test_main_cc_contributors_skips_what_upstream_has(
    prtree: Dict[str, str], sent: List[EmailMessage]
) -> None:
    """Authors of commits that upstream already has are not part of this
    pull request, even when their commits come after one merge base."""
    crisscross(prtree)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, ['--cc-contributors', '--base', 'master'])
    cc = str(sent[0]['Cc'])
    assert 'next@example.com' in cc
    # Each of these is past one of the two merge bases
    assert 'contrib@example.com' not in cc
    assert 'upstream@example.com' not in cc


def _refuse_input(*args: Any) -> str:
    raise KeyboardInterrupt


def test_main_asks_before_sending(
    prtree: Dict[str, str],
    sent: List[EmailMessage],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A pull request goes to the upstream maintainer and public lists,
    and cannot be taken back, so the last word is the maintainer's: they
    see who gets what, and Ctrl-C sends nothing."""
    monkeypatch.setattr('builtins.input', _refuse_input)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    with caplog.at_level('INFO'), pytest.raises(SystemExit) as exc:
        _run_send(prtree, [])
    assert exc.value.code == 130
    assert sent == []
    assert 'linus@example.org' in caplog.text
    assert '[GIT PULL] Test fixes for 1.0' in caplog.text
    assert prtree['public'] in caplog.text


def test_main_yes_sends_without_asking(
    prtree: Dict[str, str], sent: List[EmailMessage], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scripts that used git request-pull have nobody to press Enter."""
    monkeypatch.setattr('builtins.input', _refuse_input)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, ['--yes'])
    assert len(sent) == 1


@pytest.mark.parametrize('how', ['-o', '--dry-run'])
def test_main_does_not_ask_when_nothing_is_sent(
    prtree: Dict[str, str],
    sent: List[EmailMessage],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    how: str,
) -> None:
    """Writing to a file or a dry run sends nothing, so there is nothing
    to confirm: scripts use them without anyone at the keyboard."""
    monkeypatch.setattr('builtins.input', _refuse_input)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    outfile = tmp_path / 'pull-request.eml'
    _run_send(prtree, ['-o', str(outfile)] if how == '-o' else [how])
    if how == '-o':
        assert b'[GIT PULL] Test fixes for 1.0' in outfile.read_bytes()
        assert sent == []
    else:
        # A dry run hands the message over for display, never for delivery
        assert [msg['X-Test-Dry-Run'] for msg in sent] == ['True']


@pytest.mark.parametrize(
    'failure,edit',
    [
        ('delivery', True),
        ('no-recipient', True),
        ('abort', True),
        # An unedited message is made again by running the same command
        ('delivery', False),
    ],
)
def test_main_keeps_edited_message_when_not_sent(
    prtree: Dict[str, str],
    sent: List[EmailMessage],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    failure: str,
    edit: bool,
) -> None:
    """What the maintainer wrote in the editor must not be lost when the
    message does not go out, whatever the reason."""

    def _edit(bdata: bytes, *a: Any, **k: Any) -> bytes:
        if failure == 'no-recipient':
            bdata = bdata.replace(b'To: Linus <linus@example.org>\n', b'')
        return bdata.replace(b'The following', 'Grüße,\n\nThe following'.encode())

    def _fail(*a: Any, **k: Any) -> int:
        raise RuntimeError('mail server is away')

    monkeypatch.setattr(b4, 'edit_in_editor', _edit)
    if failure == 'delivery':
        monkeypatch.setattr(b4, 'send_mail', _fail)
    elif failure == 'abort':
        monkeypatch.setattr('builtins.input', _refuse_input)
    savedir = tmp_path / 'saved'
    savedir.mkdir()
    monkeypatch.setattr('tempfile.tempdir', str(savedir))
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    with pytest.raises(SystemExit):
        _run_send(prtree, [], edit=edit)
    assert sent == []
    saved = list(savedir.glob('b4-pull-request-*.eml'))
    if not edit:
        assert saved == []
        return
    assert len(saved) == 1
    assert 'Grüße,' in saved[0].read_text()


def test_main_rejects_msgid_with_send(prtree: Dict[str, str]) -> None:
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        ['--no-stdin', 'pr', '--send', 'for-linus-1', 'some@msgid']
    )
    with pytest.raises(SystemExit) as exc:
        b4.pr.main(cmdargs)
    assert exc.value.code == 1


@pytest.mark.parametrize(
    'args',
    [
        ['--no-verify'],
        ['--yes'],
        ['--to', 'someone@example.org'],
        ['--base', 'master', '--patch'],
    ],
)
def test_send_options_need_send(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    args: List[str],
) -> None:
    """An option that quietly does nothing hides a forgotten --send."""

    def _went_on(*a: Any, **k: Any) -> None:
        raise AssertionError('went on to retrieve the pull request')

    monkeypatch.setattr(b4, 'get_thanks_record', _went_on)
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(['--no-stdin', 'pr', *args, 'some@msgid'])
    with pytest.raises(SystemExit) as exc:
        b4.pr.main(cmdargs)
    assert exc.value.code == 1
    for arg in args:
        if arg.startswith('--'):
            assert arg in caplog.text


def test_main_edit(
    prtree: Dict[str, str], sent: List[EmailMessage], monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the maintainer writes in the editor is what goes out, even
    when it adds text the original 7bit encoding cannot carry."""

    def _edit(bdata: bytes, *a: Any, **k: Any) -> bytes:
        bdata = bdata.replace(b'Subject: [GIT PULL]', b'Subject: [GIT PULL v2]')
        return bdata.replace(b'The following', 'Grüße,\n\nThe following'.encode())

    monkeypatch.setattr(b4, 'edit_in_editor', _edit)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, [], edit=True)
    msg = sent[0]
    assert msg['Subject'] == '[GIT PULL v2] Test fixes for 1.0'
    assert msg.get_content().startswith('Grüße,\n')
    # 8-bit text labelled 7bit is invalid mail that strict MTAs bounce
    assert msg['Content-Transfer-Encoding'] != '7bit'


@pytest.mark.parametrize(
    'extra,config,expected',
    [
        # Signed like everything b4 send sends
        ([], 'no', 'True'),
        ([], None, 'True'),
        (['--no-sign'], 'no', 'False'),
        ([], 'yes', 'False'),
    ],
)
def test_main_patatt_sign(
    prtree: Dict[str, str],
    sent: List[EmailMessage],
    monkeypatch: pytest.MonkeyPatch,
    extra: List[str],
    config: Optional[str],
    expected: str,
) -> None:
    monkeypatch.setitem(b4.MAIN_CONFIG, 'send-no-patatt-sign', config)
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, extra)
    assert sent[0]['X-Test-Patatt-Sign'] == expected


def test_main_example_template(
    prtree: Dict[str, str],
    sent: List[EmailMessage],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The shipped example must work as is, as people copy it unchanged.

    It must leave no placeholders or comments behind, and the request in
    it must stay readable by b4 pr and pr-tracker-bot.
    """
    example = (
        pathlib.Path(b4.__file__).parent / 'templates' / 'pr-send-template.example'
    )
    monkeypatch.setitem(b4.MAIN_CONFIG, 'pr-send-template', str(example))
    tag_head(prtree['gitdir'])
    push(prtree['gitdir'])
    _run_send(prtree, [])
    body = sent[0].get_content()
    assert body.startswith('Hi Linus,\n')
    assert '${' not in body
    assert not [line for line in body.splitlines() if line.startswith('#')]
    assert body.count('\n-- \n') == 1
    monkeypatch.setattr(b4.pr, 'git_get_commit_id_from_repo_ref', lambda r, f: None)
    lmsg = b4.pr.parse_pr_data(make_msg('pr@example.com', 'x', body=body))
    assert lmsg is not None
    assert lmsg.pr_base_commit == prtree['base']
    assert lmsg.pr_tip_commit == prtree['head']
