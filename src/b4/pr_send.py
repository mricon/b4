#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 by the Linux Foundation
#
"""Compose and send pull requests (b4 pr --send).

This is the producer side of b4 pr. The message follows the git
request-pull layout to the letter, because pr-tracker-bot and b4 pr itself
parse it, but the URL in it is the public one: git request-pull prints
the URL after url.*.insteadOf rewrites, which is often an ssh URL that
only the maintainer can fetch from.
"""

import argparse
import dataclasses
import email.parser
import email.utils
import os
import re
import sys
import tempfile
from email.message import EmailMessage
from string import Template
from typing import List, Optional, Set, Tuple

import b4

logger = b4.logger

DASHES = '-' * 64

DEFAULT_TEMPLATE = '${request_pull}'


@dataclasses.dataclass
class PullRequest:
    tag: str
    # What refs/tags/<tag> points to: the tag object for annotated tags.
    # Comparing this, not the commit, catches a re-tag after pushing.
    tag_object: str
    head: str
    # The last commit the two sides share, where the request starts
    base: str
    # What the request is against. With more than one merge base, only
    # this tells which commits upstream already has.
    upstream: str
    url: str
    subject: str
    tag_message: str
    # None for a lightweight tag, which has no place to keep one
    signature: Optional[str]


def get_push_remote(gitdir: Optional[str]) -> Optional[str]:
    """Return the remote the current branch publishes to.

    Push settings come first, the same way git push picks a remote: the
    place we push to is the place others fetch from. The upstream remote
    is only a guess, as it is often the tree we send the request to.
    """
    branch = b4.git_get_current_branch(gitdir)
    keys = ['remote.pushDefault']
    if branch:
        keys = [f'branch.{branch}.pushRemote', *keys, f'branch.{branch}.remote']
    for key in keys:
        ecode, out = b4.git_run_command(gitdir, ['config', '--get', key])
        if ecode == 0 and out.strip():
            # A local upstream ('.') publishes nowhere
            return out.strip() if out.strip() != '.' else None
    remotes = b4.git_get_command_lines(gitdir, ['remote'])
    if len(remotes) == 1:
        return remotes[0]
    return None


def _git_out(gitdir: Optional[str], args: List[str]) -> Optional[str]:
    ecode, out = b4.git_run_command(gitdir, args)
    if ecode > 0:
        return None
    return out


# What git puts in front of an OpenPGP, ssh and x509 tag signature
SIGNATURE_STARTS = ('-----BEGIN PGP ', '-----BEGIN SSH ', '-----BEGIN SIGNED ')


def _split_tag(gitdir: Optional[str], tag_object: str) -> Tuple[str, str]:
    """Return the tag text, without headers, and its signature."""
    out = _git_out(gitdir, ['cat-file', 'tag', tag_object]) or ''
    _headers, _sep, text = out.partition('\n\n')
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith(SIGNATURE_STARTS):
            return '\n'.join(lines[:idx]).strip(), '\n'.join(lines[idx:])
    return text.strip(), ''


def collect(gitdir: Optional[str], tag: str, base: str, url: str) -> PullRequest:
    """Gather what a pull request for *tag* is made of.

    Raises ValueError when there is no request to make at all; problems
    a maintainer may choose to ignore are left to preflight().
    """
    # The name as given comes first: a tag may be called tags/<name>.
    # Then what the request prints, and the full ref.
    names = [tag]
    for prefix in ('refs/tags/', 'tags/'):
        if tag.startswith(prefix):
            names.append(tag[len(prefix) :])
    for name in names:
        tag_object = _git_out(
            gitdir, ['rev-parse', '--verify', '-q', f'refs/tags/{name}']
        )
        if tag_object:
            break
    else:
        raise ValueError(f'No such tag: {tag}')
    tag = name
    tag_object = tag_object.strip()
    head = (_git_out(gitdir, ['rev-parse', f'{tag_object}^{{commit}}']) or '').strip()
    baserev = _git_out(gitdir, ['rev-parse', '--verify', '-q', f'{base}^{{commit}}'])
    if not baserev:
        raise ValueError(f'No such commit: {base}')
    baserev = baserev.strip()
    # Like git request-pull: the base may be a branch that moved on since
    mbase = _git_out(gitdir, ['merge-base', baserev, head])
    if not mbase:
        raise ValueError(f'{tag} and {base} have no history in common')
    mbase = mbase.strip()
    if mbase == head:
        raise ValueError(f'{tag} has nothing to pull since {base}')

    message = ''
    signature = None
    if _git_out(gitdir, ['cat-file', '-t', tag_object]) == 'tag\n':
        message, signature = _split_tag(gitdir, tag_object)
    subject = message.split('\n', 1)[0].strip() or tag
    return PullRequest(
        tag=tag,
        tag_object=tag_object,
        head=head,
        base=mbase,
        upstream=baserev,
        url=url,
        subject=subject,
        tag_message=message,
        signature=signature,
    )


# Sections that hold passwords and API keys, and nothing git needs to
# reach a repository
PRIVATE_CONFIG_SECTIONS = ('sendemail.', 'imap.', 'b4.')

# Sections that describe our repository, which the person pulling does
# not have. Git before 2.54 also crashes when it finds a fetch refspec
# outside of a repository, where the check runs.
REPOSITORY_CONFIG_SECTIONS = ('remote.', 'branch.')


def _config_without_insteadof(gitdir: Optional[str]) -> List[Tuple[str, str]]:
    """Return our effective git configuration minus url.*.insteadOf rules.

    The result is for the environment of another git, which every
    program that git starts inherits, so sections that are private or
    about our own repository are left out too.
    """
    _ecode, out = b4.git_run_command(gitdir, ['config', '--list', '-z'])
    entries: List[Tuple[str, str]] = []
    for entry in str(out).split('\0'):
        if not entry:
            continue
        # A key without a value is a boolean that is set
        key, _sep, val = entry.partition('\n')
        if not _sep:
            val = 'true'
        if key.startswith('url.') and key.endswith('.insteadof'):
            continue
        # The list already holds what includes pull in, and git refuses
        # relative includes outside of files
        if key.startswith(('include.', 'includeif.')):
            continue
        if key.startswith(PRIVATE_CONFIG_SECTIONS + REPOSITORY_CONFIG_SECTIONS):
            continue
        entries.append((key, val))
    return entries


def ls_remote_as_puller(gitdir: Optional[str], url: str, ref: str) -> Tuple[int, str]:
    """Run git ls-remote against url the way the person pulling would.

    Our url.*.insteadOf rules may send us to the push host, which has
    tags the public mirror may not have yet. Git cannot unset a setting
    for one command, so pass the rest of our configuration on its own,
    in the environment: http.* settings may be needed to reach the URL
    at all, for example on corporate networks.
    """
    env = {
        key: val
        for key, val in os.environ.items()
        if not key.startswith('GIT_CONFIG')
        and key not in ('GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE')
    }
    entries = _config_without_insteadof(gitdir)
    for idx, (key, val) in enumerate(entries):
        env[f'GIT_CONFIG_KEY_{idx}'] = key
        env[f'GIT_CONFIG_VALUE_{idx}'] = val
    env['GIT_CONFIG_COUNT'] = str(len(entries))
    env['GIT_CONFIG_GLOBAL'] = os.devnull
    env['GIT_CONFIG_NOSYSTEM'] = '1'
    # Running at the filesystem root keeps the repository config out
    ecode, out = b4.git_run_command(
        None,
        [*b4._REMOTE_TIMEOUT_OPTS, 'ls-remote', url, ref],
        logstderr=True,
        rundir=os.path.abspath(os.sep),
        env=env,
    )
    return ecode, str(out)


def _git_said(out: str) -> str:
    """Quote git's output for a problem report.

    We only know that a command failed. Why it failed, and so what to
    fix, is in what git printed.
    """
    lines = [f'    {line}' for line in out.strip().splitlines() if line.strip()]
    if not lines:
        return ''
    return '\n' + '\n'.join(lines)


def preflight(gitdir: Optional[str], pr: PullRequest) -> List[str]:
    """Return the reasons not to send this pull request, if any."""
    problems: List[str] = []
    if pr.signature is None:
        problems.append(f'{pr.tag} is not an annotated tag, so it cannot be signed')
    elif not pr.signature:
        problems.append(f'{pr.tag} is not signed')
    else:
        # Only git knows how to check each signature format it can make
        ecode, out = b4.git_run_command(
            gitdir, ['verify-tag', pr.tag_object], logstderr=True
        )
        if ecode > 0:
            problems.append(
                f'{pr.tag} is signed, but the signature does not verify'
                + _git_said(out)
            )

    ref = f'refs/tags/{pr.tag}'
    ecode, out = ls_remote_as_puller(gitdir, pr.url, ref)
    if ecode > 0:
        problems.append(f'{pr.tag}: could not query {pr.url}' + _git_said(out))
        return problems
    remote_object = None
    for line in out.splitlines():
        chunks = line.split()
        if len(chunks) == 2 and chunks[1] == ref:
            remote_object = chunks[0]
    if remote_object is None:
        # Mirrors such as git.kernel.org lag behind the push host
        problems.append(
            f'{pr.tag} not found at {pr.url}: did you push it? '
            '(mirrors may take a few minutes to catch up)'
        )
    elif remote_object != pr.tag_object:
        problems.append(
            f'{pr.tag} at {pr.url} is a different object than the local tag: '
            're-tagged after pushing?'
        )
    return problems


def _commit_line(gitdir: Optional[str], rev: str) -> str:
    return (_git_out(gitdir, ['log', '-1', '--format=%s (%ci)', rev]) or '').strip()


def compose_request(gitdir: Optional[str], pr: PullRequest, patch: bool = False) -> str:
    """Return the request text in git request-pull's layout."""
    parts = [
        f'The following changes since commit {pr.base}:\n\n',
        f'  {_commit_line(gitdir, pr.base)}\n\n',
        'are available in the Git repository at:\n\n',
        f'  {pr.url} tags/{pr.tag}\n\n',
        f'for you to fetch changes up to {pr.head}:\n\n',
        f'  {_commit_line(gitdir, pr.head)}\n\n',
        f'{DASHES}\n',
    ]
    if pr.tag_message:
        parts.append(f'{pr.tag_message}\n\n{DASHES}\n')
    parts.append(_git_out(gitdir, ['shortlog', f'{pr.upstream}..{pr.head}']) or '')
    diffargs = ['diff', '-M', '--stat', '--summary']
    if patch:
        diffargs.append('--patch')
    parts.append(_git_out(gitdir, [*diffargs, f'{pr.base}..{pr.head}']) or '')
    return ''.join(parts)


def get_contributors(gitdir: Optional[str], pr: PullRequest) -> List[Tuple[str, str]]:
    """Return the authors of the commits being pulled."""
    lines = b4.git_get_command_lines(
        gitdir,
        ['log', '--no-merges', '--format=%aN%x00%aE', f'{pr.upstream}..{pr.head}'],
    )
    seen: Set[str] = set()
    authors: List[Tuple[str, str]] = []
    for line in lines:
        name, _sep, addr = line.partition('\0')
        if addr.lower() not in seen:
            seen.add(addr.lower())
            authors.append((name, addr))
    return authors


def _config_bool(key: str) -> bool:
    # Unset, empty and unknown values all mean the default: off
    val = b4.get_main_config().get(key)
    return isinstance(val, str) and val.lower() in ('true', 'yes', '1', 'on', 'y')


def _config_addrs(remotecfg: b4.ConfigDictT, remotekey: str, key: str) -> List[str]:
    """Return addresses set for the remote, or else globally."""
    val = remotecfg.get(remotekey)
    if not val:
        val = b4.get_main_config().get(key)
    return [val] if isinstance(val, str) and val else []


def make_message(
    gitdir: Optional[str],
    pr: PullRequest,
    body: str,
    tos: List[str],
    ccs: List[str],
    contributors: bool,
) -> EmailMessage:
    usercfg = b4.get_user_config()
    myname = str(usercfg['name'])
    myemail = str(usercfg['email'])
    excludes = b4.get_excluded_addrs()
    allto = b4.cleanup_email_addrs(email.utils.getaddresses(tos), excludes, gitdir)
    allcc = b4.cleanup_email_addrs(email.utils.getaddresses(ccs), excludes, gitdir)
    if contributors:
        # We know what is in our own pull request. Compare without case,
        # which the exclude globs cannot do: authors are not consistent.
        known = {addr.lower() for _name, addr in [(myname, myemail), *allto, *allcc]}
        authors = b4.cleanup_email_addrs(get_contributors(gitdir, pr), excludes, gitdir)
        allcc += [entry for entry in authors if entry[1].lower() not in known]

    msg = EmailMessage()
    msg['From'] = b4.format_addrs([(myname, myemail)])
    if allto:
        msg['To'] = b4.format_addrs(allto)
    if allcc:
        msg['Cc'] = b4.format_addrs(allcc)
    msg['Subject'] = f'[GIT PULL] {pr.subject}'
    msg['Message-Id'] = b4.make_msgid(idstring='b4-pr', allow_custom_msgid_cmd=True)
    msg['Date'] = email.utils.formatdate(localtime=True)
    msg.set_payload(body, charset='utf-8')
    msg.set_charset('utf-8')
    return msg


def _get_template(gitdir: Optional[str]) -> str:
    tptfile = b4.get_main_config().get('pr-send-template')
    if not isinstance(tptfile, str) or not tptfile:
        return DEFAULT_TEMPLATE
    try:
        return b4.read_template(tptfile, b4.git_get_toplevel(gitdir))
    except OSError as ex:
        logger.critical(
            'ERROR: pr-send-template says to use %s, but it cannot be read: %s',
            tptfile,
            ex,
        )
        sys.exit(1)


def _edit_message(gitdir: Optional[str], msg: EmailMessage) -> EmailMessage:
    edited = b4.edit_in_editor(
        msg.as_bytes(policy=b4.emlpolicy),
        filehint='pull-request.eml',
        topdir=b4.git_get_toplevel(gitdir),
    )
    newmsg = email.parser.BytesParser(
        policy=b4.emlpolicy, _class=EmailMessage
    ).parsebytes(edited)
    body = str(newmsg.get_content())
    if not body.strip():
        logger.critical('Empty message, not sending.')
        sys.exit(1)
    # The editor may have added text the old encoding headers cannot carry
    for header in ('MIME-Version', 'Content-Type', 'Content-Transfer-Encoding'):
        del newmsg[header]
    newmsg.set_payload(body, charset='utf-8')
    newmsg.set_charset('utf-8')
    return newmsg


def _keep_message(msg: EmailMessage) -> None:
    """Save a message that was edited but did not go out.

    The text is the maintainer's own work, and no other copy of it
    exists once we exit.
    """
    with tempfile.NamedTemporaryFile(
        mode='wb', prefix='b4-pull-request-', suffix='.eml', delete=False
    ) as fh:
        fh.write(msg.as_bytes(policy=b4.emlpolicy))
    logger.critical('Your message was saved in %s', fh.name)


def _confirm(pr: PullRequest, msg: EmailMessage) -> None:
    """Show where the pull request is about to go, and ask to send it.

    Nothing can take a sent pull request back, and closing the editor is
    not a decision to send: editors offer no reliable way to say no.
    """
    logger.info('---')
    for header in ('To', 'Cc'):
        addrs = email.utils.getaddresses([str(x) for x in msg.get_all(header, [])])
        b4.print_pretty_addrs(addrs, header)
    logger.info('---')
    logger.info('  %s', msg['Subject'])
    logger.info('  %s tags/%s', pr.url, pr.tag)
    logger.info('---')
    try:
        input('Press Enter to send or Ctrl-C to abort')
    except KeyboardInterrupt:
        logger.info('')
        sys.exit(130)


# What b4 pr only takes together with --send, by argparse dest
SEND_ONLY_OPTIONS = {
    'base': '--base',
    'remote': '--remote',
    'url': '--url',
    'to': '--to',
    'cc': '--cc',
    'cc_contributors': '--cc-contributors',
    'patch': '--patch',
    'no_verify': '--no-verify',
    'no_sign': '--no-sign',
    'yes': '--yes',
    'no_edit': '--no-edit',
}


def get_send_only_options(cmdargs: argparse.Namespace) -> List[str]:
    """Return the --send options that are set on the command line."""
    return [opt for dest, opt in SEND_ONLY_OPTIONS.items() if getattr(cmdargs, dest)]


def _deliver(cmdargs: argparse.Namespace, pr: PullRequest, msg: EmailMessage) -> None:
    """Send the message, or exit if it cannot or should not be sent."""
    if not msg['To']:
        logger.critical('No one to send this to.')
        logger.critical('Use --to, or set b4.pr-send-to.')
        sys.exit(1)

    if not (cmdargs.dryrun or cmdargs.yes):
        _confirm(pr, msg)

    sign = not (cmdargs.no_sign or _config_bool('send-no-patatt-sign'))
    try:
        smtp, fromaddr = b4.get_smtp(dryrun=cmdargs.dryrun)
    except Exception as ex:
        logger.critical('Failed to configure the smtp connection:')
        logger.critical(ex)
        sys.exit(1)
    try:
        sent = b4.send_mail(
            smtp, [msg], fromaddr, patatt_sign=sign, dryrun=cmdargs.dryrun
        )
    except RuntimeError as ex:
        logger.critical('Failed to send the pull request:')
        logger.critical(ex)
        sys.exit(1)
    if sent and not cmdargs.dryrun:
        logger.info('Sent: %s', msg['Subject'])


def main(cmdargs: argparse.Namespace) -> None:
    gitdir = cmdargs.gitdir
    config = b4.get_main_config()

    remote = cmdargs.remote or get_push_remote(gitdir)
    url = cmdargs.url
    if not url:
        if not remote:
            logger.critical('Not sure which remote you publish to.')
            logger.critical('Use --remote, or set branch.<name>.pushRemote.')
            sys.exit(1)
        url = b4.git_get_public_url(gitdir, remote)
        if not url:
            logger.critical('Remote %s has no URL.', remote)
            sys.exit(1)
        if b4.is_ssh_url(url):
            logger.warning(
                'Advertising %s, which others may not be able to fetch.', url
            )
            logger.warning('Set remote.%s.b4-public-url to the public URL.', remote)

    base = cmdargs.base or config.get('pr-send-base')
    if not isinstance(base, str) or not base:
        logger.critical('Not sure where the pull request starts.')
        logger.critical(
            'Use --base, or set b4.pr-send-base (for example, origin/master).'
        )
        sys.exit(1)

    try:
        pr = collect(gitdir, cmdargs.send, base, url)
    except ValueError as ex:
        logger.critical('ERROR: %s', ex)
        sys.exit(1)

    if cmdargs.no_verify:
        logger.warning('Not checking that %s is signed and published.', pr.tag)
    else:
        problems = preflight(gitdir, pr)
        if problems:
            for problem in problems:
                logger.critical('ERROR: %s', problem)
            logger.critical('Not sending. Use --no-verify to send anyway.')
            sys.exit(1)

    remotecfg: b4.ConfigDictT = dict()
    if remote:
        remotecfg = b4.get_config_from_git(
            r'^remote\.%s\.' % re.escape(remote), gitdir=gitdir
        )
    tos = list(cmdargs.to or []) + _config_addrs(remotecfg, 'b4-pr-to', 'pr-send-to')
    ccs = list(cmdargs.cc or []) + _config_addrs(remotecfg, 'b4-pr-cc', 'pr-send-cc')
    contributors = cmdargs.cc_contributors or _config_bool('pr-send-cc-contributors')

    tvars = {
        'request_pull': compose_request(gitdir, pr, patch=cmdargs.patch),
        'signature': b4.get_email_signature(),
        'tag': pr.tag,
        'url': pr.url,
        'subject': pr.subject,
    }
    body = Template(_get_template(gitdir)).safe_substitute(tvars)
    body = b4.append_email_signature(body)
    msg = make_message(gitdir, pr, body, tos, ccs, contributors)
    if not cmdargs.no_edit:
        msg = _edit_message(gitdir, msg)

    if cmdargs.outmbox:
        with open(cmdargs.outmbox, 'wb') as fh:
            fh.write(msg.as_bytes(policy=b4.emlpolicy))
        logger.info('Wrote %s', cmdargs.outmbox)
        return

    try:
        _deliver(cmdargs, pr, msg)
    except BaseException:
        # Whatever stopped us, including Ctrl-C while signing
        if not cmdargs.no_edit:
            _keep_message(msg)
        raise
