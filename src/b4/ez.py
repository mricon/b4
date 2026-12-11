#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2020 by the Linux Foundation
#
__author__ = 'Konstantin Ryabitsev <konstantin@linuxfoundation.org>'

import argparse
import base64
import copy
import datetime
import email
import email.policy
import email.utils
import fnmatch
import gzip
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import sys
import tarfile
import textwrap
import time
import urllib.parse
import uuid
from collections import defaultdict
from email.message import EmailMessage
from string import Template
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple, Union

import b4
import patatt
from b4._rewrite import ThirdpartyCommitterError, rewrite_commits
from b4._send import (
    RetryableSendError,
    SendSession,
    State,
    pending_session,
    series_directory,
)

can_codespell = importlib.util.find_spec('codespell_lib') is not None

logger = b4.logger

# Trailers that live in the basement (the section below the patch '---') and
# must always be relocated to the very bottom of a patch, regardless of where
# a custom prep-cover-template happens to place them.
BASEMENT_TRAILER_RE = re.compile(
    r'^(?:base-commit|base-tree|change-id|prerequisite-[a-z-]+):',
    flags=re.I | re.M,
)

MAGIC_MARKER = '--- b4-submit-tracking ---'
# Make this configurable?
SENT_TAG_PREFIX = 'sent/'

DEFAULT_ENDPOINT = 'https://lkml.kernel.org/_b4_submit'

DEFAULT_COVER_TEMPLATE = (
    """
${cover}

---
${shortlog}

${diffstat}
---
base-commit: ${base_commit}
${base_tree}change-id: ${change_id}
${prerequisites}
Best regards,
-- """
    + ' '
    + """
${signature}
"""
)

DEFAULT_CHANGELOG_TEMPLATE = """
Changes in v${newrev}:
- EDITME: describe what is new in this series revision.
- EDITME: use bulletpoints and terse descriptions.
- Link to v${oldrev}: ${oldrev_link}

"""

DEFAULT_RANGEDIFF_TEMPLATE = """
Range-diff versus v${oldrev}:

"""

DEPS_HELP = """
# All lines starting with # will be removed
#
# You can define series prerequisites using the following formats:
#
# patch-id: [patch-id as returned by git-patch-id --stable]
# change-id: [the change-id of a series, followed by a colon and series version]
# message-id: <[the message-id of a series]>
# base-commit: [commit-ish where to apply all prerequisites and your series]
#
# IMPORTANT: specify all dependencies in the order they must be applied
#
# You can also set the tree that holds the base commit. It is not a
# dependency. When it is not set here or in b4.prep-base-tree, b4 only
# names a tree that MAINTAINERS lists:
#
# base-tree: [https:// or git:// URL of the tree, optionally followed by a branch]
# base-tree: none  (to leave the base-tree: footer out)
#
# For example:
# ------------
# patch-id: 7709c0eec24c2c0c973d6af92c7915b8d0a2e52c
# change-id: 20240320-example-change-id:v1
# change-id: 20240320-some-other-example-change-id:v5
# message-id: <20240320-some-prereq-series-v1-0@example.com>
# base-commit: v6.9-rc1
# base-tree: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git master
#
# All dependencies will be checked and converted into prerequisite-patch-id: entries
# during "b4 send".
"""

# Cache of preflight hashes, used to avoid recalculating them
PFHASH_CACHE: Dict[str, str] = dict()


def run_rewrite_hook(stage: str) -> None:
    """Run a pre-rewrite or post-rewrite hook if configured.

    Looks up ``b4.prep-{stage}-rewrite-hook`` in the main config and
    runs it.  For the *pre* stage, a non-zero exit raises
    ``RuntimeError`` so callers can abort.  For the *post* stage, a
    non-zero exit is logged as a warning but does not raise.
    """
    config = b4.get_main_config()
    hook_cmd = config.get(f'prep-{stage}-rewrite-hook')
    if not hook_cmd or not isinstance(hook_cmd, str):
        return

    topdir = b4.git_get_toplevel()
    logger.info('Running %s-rewrite hook: %s', stage, hook_cmd)
    ecode, _out, err = b4._run_command(shlex.split(hook_cmd), rundir=topdir)
    if ecode != 0:
        errmsg = err.decode(errors='replace').strip() if err else ''
        if stage == 'pre':
            logger.critical('Pre-rewrite hook failed (exit code %d)', ecode)
            if errmsg:
                logger.critical(errmsg)
            raise RuntimeError(f'Pre-rewrite hook "{hook_cmd}" failed')
        logger.warning('Post-rewrite hook exited with code %d', ecode)
        if errmsg:
            logger.warning(errmsg)


def get_auth_configs() -> Tuple[str, str, str, str, str, str]:
    config = b4.get_main_config()
    endpoint = config.get('send-endpoint-web', '')
    if not isinstance(endpoint, str):
        logger.debug(
            'Web submission endpoint (b4.send-endpoint-web) is not defined, or is not a string.'
        )
        endpoint = None
    elif not re.search(r'^https?://', endpoint):
        logger.debug('Web submission endpoint (b4.send-endpoint-web) is not a web URL.')
        endpoint = None

    if not endpoint:
        # Use the default endpoint if we are in the kernel repo
        topdir = b4.git_get_toplevel()
        if topdir and os.path.exists(os.path.join(topdir, 'Kconfig')):
            logger.debug(
                'No web endpoint configured, will use the default web endpoint'
            )
            endpoint = DEFAULT_ENDPOINT
        else:
            raise RuntimeError(
                'Web submission endpoint (b4.send-endpoint-web) is not defined, or is not valid.'
            )

    usercfg = b4.get_user_config()
    myemail = str(usercfg.get('email', ''))
    if not myemail:
        raise RuntimeError('No email configured, set user.email')
    myname = str(usercfg.get('name', ''))
    pconfig = patatt.get_main_config()
    selector = str(pconfig.get('selector', 'default'))
    algo, keydata = patatt.get_algo_keydata(pconfig)
    return endpoint, myname, myemail, selector, algo, keydata


def auth_new() -> None:
    try:
        endpoint, myname, myemail, selector, algo, keydata = get_auth_configs()
    except patatt.NoKeyError as ex:
        logger.critical('CRITICAL: no usable signing key configured')
        logger.critical('          %s', ex)
        sys.exit(1)
    except RuntimeError as ex:
        logger.critical('CRITICAL: unable to set up web authentication')
        logger.critical('          %s', ex)
        sys.exit(1)

    if algo == 'openpgp':
        gpgargs = ['--export', '--export-options', 'export-minimal', '-a', keydata]
        ecode, out, _err = b4.gpg_run_command(gpgargs)
        if ecode > 0:
            logger.critical(
                'CRITICAL: unable to get PGP public key for %s:%s', algo, keydata
            )
            sys.exit(1)
        pubkey = out.decode()
    elif algo == 'ed25519':
        from nacl.encoding import Base64Encoder
        from nacl.signing import SigningKey

        sk = SigningKey(keydata.encode(), encoder=Base64Encoder)
        pubkey = base64.b64encode(sk.verify_key.encode()).decode()
    else:
        logger.critical(
            'CRITICAL: algorithm %s not currently supported for web endpoint submission',
            algo,
        )
        sys.exit(1)

    logger.info('Will submit a new email authorization request to:')
    logger.info('  Endpoint: %s', endpoint)
    logger.info('      Name: %s', myname)
    logger.info('  Identity: %s', myemail)
    logger.info('  Selector: %s', selector)
    if algo == 'openpgp':
        logger.info('    Pubkey: %s:%s', algo, keydata)
    else:
        logger.info('    Pubkey: %s:%s', algo, pubkey)
    logger.info('---')
    try:
        input('Press Enter to confirm or Ctrl-C to abort')
    except KeyboardInterrupt:
        logger.info('')
        sys.exit(130)

    req = {
        'action': 'auth-new',
        'name': myname,
        'identity': myemail,
        'selector': selector,
        'pubkey': pubkey,
    }
    logger.info('Submitting new auth request to %s', endpoint)
    ses = b4.get_requests_session()
    res = ses.post(endpoint, json=req)
    logger.info('---')
    if res.status_code == 200:
        try:
            rdata = res.json()
            if rdata.get('result') == 'success':
                logger.info('Challenge generated and sent to %s', myemail)
                logger.info(
                    'Once you receive it, run b4 send --web-auth-verify [challenge-string]'
                )
            sys.exit(0)

        except Exception:
            logger.critical('Odd response from the endpoint: %s', res.text)
            sys.exit(1)

    logger.critical('500 response from the endpoint: %s', res.text)
    sys.exit(1)


def auth_verify(cmdargs: argparse.Namespace) -> None:
    vstr = cmdargs.auth_verify
    endpoint, _, myemail, _, _, _ = get_auth_configs()
    logger.info('Signing challenge')
    # Create a minimal message
    cmsg = EmailMessage()
    cmsg.add_header('From', myemail)
    cmsg.add_header('Subject', 'b4-send-verify')
    cmsg.add_header('Message-ID', b4.make_msgid())
    cmsg.set_charset('utf-8')
    cmsg.set_payload(f'verify:{vstr}\n', charset='utf-8')
    bdata = cmsg.as_bytes(policy=b4.emlpolicy)
    try:
        sdata = patatt.rfc2822_sign(bdata).decode()
    except patatt.SigningError as ex:
        logger.critical('CRITICAL: Unable to sign verification message')
        logger.critical('          %s', ex)
        sys.exit(1)

    req = {
        'action': 'auth-verify',
        'msg': sdata,
    }
    logger.info('Submitting verification to %s', endpoint)
    ses = b4.get_requests_session()
    res = ses.post(endpoint, json=req)
    logger.info('---')
    if res.status_code == 200:
        try:
            rdata = res.json()
            if rdata.get('result') == 'success':
                logger.info('Challenge successfully verified for %s', myemail)
                logger.info('You may now use this endpoint for submitting patches.')
            sys.exit(0)

        except Exception:
            logger.critical('Odd response from the endpoint: %s', res.text)
            sys.exit(1)

    logger.critical('500 response from the endpoint: %s', res.text)
    sys.exit(1)


def get_rev_count(revrange: str, maxrevs: Optional[int] = 500) -> int:
    # Check how many revisions there are between the fork-point and the current HEAD
    gitargs = ['rev-list', revrange]
    lines = b4.git_get_command_lines(None, gitargs)
    # Check if this range is too large, if requested
    if maxrevs and len(lines) > maxrevs:
        raise RuntimeError('Too many commits in the range provided: %s' % len(lines))
    return len(lines)


def get_base_forkpoint(basebranch: str, mybranch: Optional[str] = None) -> str:
    if mybranch is None:
        mybranch = b4.git_get_current_branch()
        if not mybranch:
            raise RuntimeError(
                'Not currently on a branch, please checkout a b4-tracked branch'
            )
    logger.debug('Finding the fork-point with %s', basebranch)
    gitargs = ['merge-base', '--fork-point', basebranch]
    lines = b4.git_get_command_lines(None, gitargs)
    if not lines:
        gitargs = ['merge-base', mybranch, basebranch]
        lines = b4.git_get_command_lines(None, gitargs)
        if not lines:
            logger.critical(
                'CRITICAL: Could not find common ancestor with %s', basebranch
            )
            raise RuntimeError(
                'Branches %s and %s have no common ancestors' % (basebranch, mybranch)
            )
    forkpoint = lines[0]
    logger.debug('Fork-point between %s and %s is %s', mybranch, basebranch, forkpoint)

    return forkpoint


def start_new_series(cmdargs: argparse.Namespace) -> None:
    usercfg = b4.get_user_config()
    if 'name' not in usercfg or 'email' not in usercfg:
        logger.critical(
            'CRITICAL: Unable to add your Signed-off-by: git returned no user.name or user.email'
        )
        sys.exit(1)

    cover = tracking = patches = thread_msgid = revision = None
    if cmdargs.msgid:
        msgid = b4.get_msgid(cmdargs)
        if not msgid:
            raise RuntimeError('No message-id provided, cannot start a new series')
        list_msgs = b4.get_pi_thread_by_msgid(msgid)
        if not list_msgs:
            logger.critical('CRITICAL: no messages in the thread')
            sys.exit(1)
        lmbx = b4.LoreMailbox()
        for msg in list_msgs:
            lmbx.add_message(msg)
        lser = lmbx.get_series()
        if not lser:
            raise RuntimeError('No series found for message-id %s' % msgid)
        if lser.has_cover:
            cmsg = lser.patches[0]
            assert cmsg is not None  # should never happen if has_cover is True
            b4tracking = cmsg.msg.get('x-b4-tracking')
            if b4tracking:
                logger.debug('Found x-b4-tracking header, attempting to restore')
                try:
                    # If we have b=, strip that out (we only support a single format,
                    # so there is currently no need to check what it's set to)
                    if b4tracking.find('v=1; b=') >= 0:
                        chunks = b4tracking.split('b=', maxsplit=1)
                        b4tracking = chunks[1].strip()
                    ztracking = base64.b64decode(b4tracking)
                    btracking = gzip.decompress(ztracking)
                    tracking = json.loads(btracking.decode())
                    logger.debug('tracking: %s', tracking)
                    cover_sections = list()
                    for section in re.split(r'^---\n', cmsg.body, flags=re.M):
                        # we stop caring once we see a diffstat
                        if b4.DIFFSTAT_RE.search(section):
                            break
                        cover_sections.append(section)
                    cover = '\n---\n'.join(cover_sections).strip()
                except Exception as ex:
                    logger.critical(
                        'CRITICAL: unable to restore tracking information, ignoring'
                    )
                    logger.critical('          %s', ex)

            else:
                thread_msgid = msgid

            if not cover:
                logger.debug('Unrecognized cover letter format, will use as-is')
                cover = cmsg.body

            # Escape lines starting with "#" so they don't get lost
            cover = re.sub(r'^(#.*)$', r'>\1', cover, flags=re.M)

            cover = (
                f'{cmsg.subject}\n\n'
                f'EDITME: Imported from f{msgid}\n'
                f'        Please review before sending.\n\n'
            ) + cover

            change_id = lser.change_id
            if not cmdargs.new_series_name:
                if change_id:
                    cchunks = change_id.split('-')
                    if len(cchunks) > 2:
                        cmdargs.new_series_name = '-'.join(cchunks[1:-1])
                else:
                    slug = cmsg.lsubject.get_slug(with_counter=False)
                    # If it's longer than 30 chars, use first 3 words
                    if len(slug) > 30:
                        slug = '_'.join(slug.split('_')[:3])
                    cmdargs.new_series_name = slug

            base_commit = lser.base_commit
            if base_commit and not cmdargs.fork_point:
                logger.debug('Using %s as fork-point', base_commit)
                cmdargs.fork_point = base_commit
        else:
            # Use the first patch as our thread_msgid
            fpmsg = lser.patches[1]
            assert fpmsg is not None  # should in theory never happen
            thread_msgid = fpmsg.msgid

        # We start with next revision
        revision = lser.revision + 1
        # Do or don't add follow-up trailers? Don't add for now, let them run b4 trailers -u.
        patches = lser.get_am_ready(noaddtrailers=True)
        logger.info('---')

    mybranch = b4.git_get_current_branch()
    strategy = get_cover_strategy()
    cherry_range = None
    depends_on = None
    if cmdargs.new_series_name:
        basebranch = None
        if not cmdargs.fork_point:
            if is_prep_branch():
                logger.debug('Will use current branch as dependency.')
                _pcover, ptracking = load_cover(strip_comments=True)
                depends_on = f'change-id: {ptracking["series"]["change-id"]}:v{ptracking["series"]["revision"]}'

            cmdargs.fork_point = 'HEAD'
            if mybranch:
                basebranch = mybranch
            else:
                basebranch = 'HEAD'
        else:
            # if our strategy is not "commit", then we need to know which branch we're using as base
            if strategy != 'commit':
                gitargs = ['branch', '-v', '--contains', cmdargs.fork_point]
                lines = b4.git_get_command_lines(None, gitargs)
                if not lines:
                    logger.critical(
                        'CRITICAL: no branch contains fork-point %s', cmdargs.fork_point
                    )
                    sys.exit(1)
                for line in lines:
                    chunks = line.split(maxsplit=2)
                    # There's got to be a better way than checking for '*'
                    if chunks[0] != '*':
                        continue
                    if chunks[1] == mybranch:
                        logger.debug(
                            'branch %s does contain fork-point %s',
                            mybranch,
                            cmdargs.fork_point,
                        )
                        basebranch = mybranch
                        break
            else:
                basebranch = mybranch

            if basebranch is None:
                logger.critical(
                    'CRITICAL: fork-point %s is not on the current branch.',
                    cmdargs.fork_point,
                )
                logger.critical(
                    '          Switch to the branch you want to use as base and try again.'
                )
                sys.exit(1)

        slug = re.sub(r'\W+', '-', cmdargs.new_series_name).strip('-').lower()
        branchname = 'b4/%s' % slug
        args = ['checkout', '-b', branchname, cmdargs.fork_point]
        ecode, out = b4.git_run_command(None, args, logstderr=True)
        if ecode > 0:
            logger.critical('CRITICAL: Failed to create a new branch %s', branchname)
            logger.critical(out)
            sys.exit(ecode)
        logger.info('Created new branch %s', branchname)
        seriesname = cmdargs.new_series_name

    elif cmdargs.enroll_base:
        basebranch = None
        _cb = b4.git_get_current_branch()
        if _cb is None:
            logger.critical(
                'CRITICAL: not currently on a branch, unable to enroll with a base'
            )
            sys.exit(1)
        seriesname = branchname = _cb
        slug = re.sub(r'\W+', '-', branchname).strip('-').lower()
        enroll_base = cmdargs.enroll_base
        # Convert @{upstream}, @{push} to an abbreviated ref
        gitargs = ['rev-parse', '--abbrev-ref', '--verify', enroll_base]
        ecode, out = b4.git_run_command(None, gitargs)
        if ecode > 0:
            if enroll_base == '@{upstream}' or enroll_base == '@{u}':
                logger.critical('CRITICAL: current branch has no configured upstream')
                sys.exit(1)
        elif out:
            enroll_base = out.strip()
        # Is it a branch?
        gitargs = [
            'show-ref',
            f'refs/heads/{enroll_base}',
            f'refs/remotes/{enroll_base}',
        ]
        lines = b4.git_get_command_lines(None, gitargs)
        if lines:
            try:
                forkpoint = get_base_forkpoint(enroll_base, mybranch)
            except RuntimeError as ex:
                logger.critical(
                    'CRITICAL: could not use %s as enrollment base:', enroll_base
                )
                logger.critical('          %s', ex)
                sys.exit(1)
            basebranch = enroll_base
        else:
            # Check that that object exists
            gitargs = ['rev-parse', '--verify', enroll_base]
            ecode, out = b4.git_run_command(None, gitargs)
            if ecode > 0:
                logger.critical('CRITICAL: Could not find object: %s', enroll_base)
                raise RuntimeError('Object %s not found' % enroll_base)
            forkpoint = out.strip()
            # check branches where this object lives
            heads = b4.git_branch_contains(None, forkpoint, checkall=True)
            if mybranch not in heads:
                logger.critical(
                    'CRITICAL: object %s does not exist on current branch', enroll_base
                )
                sys.exit(1)
            if strategy != 'commit':
                # Remove any branches starting with b4/
                heads.remove(mybranch)
                for head in list(heads):
                    if head.startswith('b4/'):
                        heads.remove(head)
                if len(heads) > 1:
                    logger.critical(
                        'CRITICAL: Multiple branches contain object %s, please pass a branch name as base',
                        enroll_base,
                    )
                    logger.critical('          %s', ', '.join(heads))
                    sys.exit(1)
                if len(heads) < 1:
                    logger.critical(
                        'CRITICAL: No other branch contains %s: cannot use as fork base',
                        enroll_base,
                    )
                    sys.exit(1)
                basebranch = heads.pop()

        try:
            commitcount = get_rev_count(f'{forkpoint}..')
        except RuntimeError as ex:
            logger.critical('CRITICAL: could not use %s as fork point:', enroll_base)
            logger.critical('          %s', ex)
            sys.exit(1)

        if commitcount:
            logger.info('Will track %s commits', commitcount)
        else:
            logger.info('NOTE: No new commits since fork-point "%s"', enroll_base)

        if commitcount and strategy == 'commit':
            gitargs = ['rev-parse', 'HEAD']
            lines = b4.git_get_command_lines(None, gitargs)
            if not lines:
                logger.critical('CRITICAL: Could not rev-parse current HEAD')
                sys.exit(1)
            endpoint = lines[0].strip()
            cherry_range = f'{forkpoint}..{endpoint}'
            # Reset current branch to the forkpoint
            gitargs = ['reset', '--hard', forkpoint]
            ecode, out = b4.git_run_command(None, gitargs, logstderr=True)
            if ecode > 0:
                logger.critical(
                    'CRITICAL: not able to reset current branch to %s', forkpoint
                )
                logger.critical(out)
                sys.exit(1)

        # Try loading existing cover info
        cover, _jdata = load_cover()

    else:
        logger.critical('CRITICAL: unknown operation requested')
        sys.exit(1)

    # Store our cover letter strategy in the branch config
    b4.git_set_config(None, f'branch.{branchname}.b4-prep-cover-strategy', strategy)

    if not cover:
        # create a default cover letter and store it where the strategy indicates
        uname = str(usercfg.get('name', ''))
        uemail = str(usercfg.get('email', ''))
        carry = (
            f'EDITME: cover title for {seriesname}',
            '',
            '# Describe the purpose of this series. The information you put here',
            '# will be used by the project maintainer to make a decision whether',
            '# your patches should be reviewed, and in what priority order. Please be',
            '# very detailed and link to any relevant discussions or sites that the',
            '# maintainer can review to better understand your proposed changes. If you',
            '# only have a single patch in your series, the contents of the cover',
            '# letter will be appended to the "under-the-cut" portion of the patch.',
            '',
            '# Lines starting with # will be removed from the cover letter. You can',
            '# use them to add notes or reminders to yourself. If you want to use',
            '# markdown headers in your cover letter, start the line with ">#".',
            '',
            '# You can add trailers to the cover letter. Any email addresses found in',
            '# these trailers will be added to the addresses specified/generated',
            '# during the b4 send stage. You can also run "b4 prep --auto-to-cc" to',
            '# auto-populate the To: and Cc: trailers based on the code being',
            '# modified.',
            '',
            f'Signed-off-by: {uname} <{uemail}>',
            '',
            '',
        )
        cover = '\n'.join(carry)
        logger.info('Created the default cover letter, you can edit with --edit-cover.')

    if not tracking:
        # We don't need all the entropy of uuid, just some of it
        changeid = (
            '%s-%s-%s'
            % (
                datetime.date.today().strftime('%Y%m%d'),  # noqa: DTZ011
                slug,
                uuid.uuid4().hex[:12],
            )
        )
        if revision is None:
            revision = 1
        prefixes = list()

        config = b4.get_main_config()

        if cmdargs.set_prefixes:
            prefixes = list(cmdargs.set_prefixes)
        else:
            _sp = config.get('send-prefixes')
            if _sp and isinstance(_sp, str):
                prefixes = _sp.split()

        presubject = ''
        if cmdargs.set_presubject:
            presubject = cmdargs.set_presubject
        else:
            _presubject = config.get('send-presubject', '')
            if _presubject and isinstance(_presubject, str):
                _check_presubject(_presubject)
                presubject = _presubject

        tracking = {
            'series': {
                'revision': revision,
                'change-id': changeid,
                'prefixes': prefixes,
                'presubject': presubject,
            },
        }
        if thread_msgid:
            tracking['series']['from-thread'] = thread_msgid
        if depends_on:
            logger.info('Marking series as depending on %s', depends_on)
            tracking['series']['prerequisites'] = [depends_on]
        if strategy != 'commit':
            # We only need the base-branch info when using strategies other than 'commit'
            tracking['series']['base-branch'] = basebranch

    store_cover(cover, tracking, new=True)
    if cherry_range:
        gitargs = ['cherry-pick', cherry_range]
        ecode, out = b4.git_run_command(None, gitargs)
        if ecode > 0:
            # Woops, this is bad! At least tell them where the commit range is.
            logger.critical('Could not cherry-pick commits from range %s', cherry_range)
            sys.exit(1)

    if patches:
        logger.info('Applying %s patches', len(patches))
        logger.info('---')
        ifh = io.BytesIO()
        b4.save_git_am_mbox(patches, ifh)
        ambytes = ifh.getvalue()
        ecode, out = b4.git_run_command(None, ['am'], stdin=ambytes, logstderr=True)
        logger.info(out.strip())
        if ecode > 0:
            logger.critical('Could not apply patches from thread: %s', out)
            sys.exit(ecode)
        logger.info('---')
        logger.info(
            'NOTE: any follow-up trailers were ignored; apply them with b4 trailers -u'
        )


def make_magic_json(data: Dict[str, Any]) -> str:
    mj = (
        f'{MAGIC_MARKER}\n'
        '# This section is used internally by b4 prep for tracking purposes.\n'
    )
    return mj + json.dumps(data, indent=2)


def load_cover(
    strip_comments: bool = False, usebranch: Optional[str] = None
) -> Tuple[str, Dict[str, Any]]:
    strategy = get_cover_strategy(usebranch)
    if strategy in {'commit', 'tip-commit'}:
        cover_commit = find_cover_commit(usebranch=usebranch)
        if not cover_commit:
            cover = ''
            tracking = dict()
        else:
            gitargs = ['show', '-s', '--format=%B', cover_commit, '--']
            ecode, out = b4.git_run_command(None, gitargs)
            if ecode > 0:
                logger.critical('CRITICAL: unable to load cover letter')
                sys.exit(1)
            contents = out
            # Split on MAGIC_MARKER
            cover, magic_json = contents.split(MAGIC_MARKER)
            # drop everything until the first {
            _junk, mdata = magic_json.split('{', maxsplit=1)
            tracking = json.loads('{' + mdata)

    elif strategy == 'branch-description':
        mybranch = _branch_or_current()
        bcfg = b4.get_config_from_git(rf'^branch\.{re.escape(mybranch)}\..*')
        cover = bcfg.get('description', '')
        tracking = json.loads(bcfg.get('b4-tracking', '{}'))

    else:
        logger.critical('Not yet supported for %s cover strategy', strategy)
        sys.exit(0)

    logger.debug('tracking data: %s', tracking)
    if strip_comments:
        cover = re.sub(r'^#.*$', '', cover, flags=re.M)
        # Unescape markdown headers
        cover = re.sub(r'^>(#.*)$', r'\1', cover, flags=re.M)
        while '\n\n\n' in cover:
            cover = cover.replace('\n\n\n', '\n\n')

    return cover.strip(), tracking


def store_cover(content: str, tracking: Dict[str, Any], new: bool = False) -> None:
    strategy = get_cover_strategy()
    if strategy in {'commit', 'tip-commit'}:
        cover_message = content + '\n\n' + make_magic_json(tracking)
        if new:
            args = ['commit', '--allow-empty', '-F', '-']
            ecode, out = b4.git_run_command(
                None, args, stdin=cover_message.encode(), logstderr=True
            )
            if ecode > 0:
                logger.critical('CRITICAL: Generating cover letter commit failed:')
                logger.critical(out)
                raise RuntimeError('Error saving cover letter')
        else:
            commit = find_cover_commit()
            if not commit:
                logger.critical('CRITICAL: Could not find the cover letter commit.')
                raise RuntimeError('Error saving cover letter (commit not found)')
            logger.info('Updating cover letter commit.')
            _rewrite_series_commits(
                edit_map={commit: cover_message},
                start=f'{commit}~1',
                end='HEAD',
                reflog_msg='b4: update cover letter',
            )

    if strategy == 'branch-description':
        mybranch = b4.git_get_current_branch(None)
        b4.git_set_config(None, f'branch.{mybranch}.description', content)
        trackstr = json.dumps(tracking)
        b4.git_set_config(None, f'branch.{mybranch}.b4-tracking', trackstr)
        logger.info('Updated branch description and tracking info.')


# Valid cover letter strategies:
# 'commit': in an empty commit at the start of the series        : implemented
# 'branch-description': in the branch description                : implemented
# 'tip-commit': in an empty commit at the tip of the branch      : implemented
# 'tag': in an annotated tag at the tip of the branch            : TODO
# 'tip-merge': in an empty merge commit at the tip of the branch : TODO
#              (once/if git upstream properly supports it)


def _branch_or_current(usebranch: Optional[str] = None) -> str:
    if usebranch:
        return usebranch
    _cb = b4.git_get_current_branch()
    if _cb is None:
        logger.critical(
            'CRITICAL: not currently on a branch, unable to determine cover strategy'
        )
        sys.exit(1)
    return _cb


def get_cover_strategy(usebranch: Optional[str] = None) -> str:
    branch = _branch_or_current(usebranch)
    # Check local branch config for the strategy
    bconfig = b4.get_config_from_git(rf'^branch\.{re.escape(branch)}\..*')
    if 'b4-prep-cover-strategy' in bconfig:
        strategy = str(bconfig.get('b4-prep-cover-strategy'))
        logger.debug('Got strategy=%s from branch-config', strategy)
    else:
        config = b4.get_main_config()
        strategy = str(config.get('prep-cover-strategy', 'commit'))

    if strategy in {'commit', 'branch-description', 'tip-commit'}:
        return strategy

    logger.critical('CRITICAL: unknown prep-cover-strategy: %s', strategy)
    sys.exit(1)


def is_prep_branch(mustbe: bool = False, usebranch: Optional[str] = None) -> bool:
    mustmsg = (
        'CRITICAL: This is not a prep-managed branch or it was created by someone else.'
    )
    mybranch: Optional[str] = None
    if usebranch:
        mybranch = usebranch
    else:
        mybranch = b4.git_get_current_branch()
    if mybranch is None:
        # Not on any branch?
        if mustbe:
            logger.critical(mustmsg)
            sys.exit(1)
        return False

    strategy = get_cover_strategy(mybranch)
    if strategy in {'commit', 'tip-commit'}:
        if find_cover_commit(usebranch=mybranch) is None:
            if mustbe:
                _explain_not_prep_branch(mybranch, mustmsg)
                sys.exit(1)
            return False
        return True
    if strategy == 'branch-description':
        # See if we have b4-tracking set for this branch
        bcfg = b4.get_config_from_git(rf'^branch\.{re.escape(mybranch)}\..*')
        if bcfg.get('b4-tracking'):
            return True
        if mustbe:
            logger.critical(mustmsg)
            sys.exit(1)
        return False

    logger.critical('CRITICAL: unknown cover strategy: %s', strategy)
    sys.exit(1)


def find_cover_commit(usebranch: Optional[str] = None) -> Optional[str]:
    # Walk back commits until we find the cover letter
    # Our covers always contain the MAGIC_MARKER line
    logger.debug(
        'Looking for the cover letter commit with magic marker "%s"', MAGIC_MARKER
    )
    if not usebranch:
        usebranch = b4.git_get_current_branch()
    if usebranch is None:
        logger.critical(
            'The current repository is not tracking a branch. To use b4, please checkout a branch.'
        )
        logger.critical('Maybe a rebase is running?')
        raise RuntimeError(
            'Not currently on a branch, please checkout a b4-tracked branch'
        )

    # Restrict to committer being the current person, in case an errant cover letter
    # got added into the shared tree, as in:
    # https://lore.kernel.org/c52b7bf6-734b-49fd-96e3-e4cde406f4e0@linaro.org/
    # TODO: make it possible to ignore it, to make it possible to work on deliberately shared trees?
    usercfg = b4.get_user_config()
    limit_committer = usercfg['email']
    gitargs = [
        'log',
        '--grep',
        MAGIC_MARKER,
        '-F',
        '--pretty=oneline',
        '--max-count=1',
        '--since=1.year',
        '--no-mailmap',
        f'--committer={limit_committer}',
        usebranch,
        '--',
    ]
    lines = b4.git_get_command_lines(None, gitargs)
    if not lines:
        return None
    found = lines[0].split()[0]
    logger.debug('Cover commit found in %s', found)
    return found


def find_cover_commits(usebranch: Optional[str] = None) -> List[Tuple[str, str]]:
    """Return ``[(sha, committer_email), ...]`` for every cover commit found.

    Unlike :func:`find_cover_commit`, this does *not* restrict the search to
    the current user's committer email, so it can surface a cover-letter
    commit that was committed under a different identity -- e.g. after the
    user changed their ``user.email``. Newest first; empty when none exist.
    """
    if not usebranch:
        usebranch = b4.git_get_current_branch()
    if usebranch is None:
        return []
    gitargs = [
        'log',
        '--grep',
        MAGIC_MARKER,
        '-F',
        '--pretty=format:%H %ce',
        '--since=1.year',
        '--no-mailmap',
        usebranch,
        '--',
    ]
    found: List[Tuple[str, str]] = []
    for line in b4.git_get_command_lines(None, gitargs):
        parts = line.split(maxsplit=1)
        if len(parts) == 2:
            found.append((parts[0], parts[1]))
    return found


def _explain_not_prep_branch(mybranch: str, fallbackmsg: str) -> None:
    """Log a helpful reason why *mybranch* failed the prep-branch check.

    The restricted :func:`find_cover_commit` lookup just came up empty. If a
    cover-letter commit nonetheless exists under a *different* committer, this
    is almost always the "I changed my git email" gotcha rather than a
    genuinely unmanaged branch -- so say so and point at the recovery paths.
    Falls back to *fallbackmsg* when no cover commit exists at all.
    """
    covers = find_cover_commits(usebranch=mybranch)
    if not covers:
        logger.critical(fallbackmsg)
        return
    if len(covers) > 1:
        logger.critical(
            'CRITICAL: Found %d b4 cover-letter commits on this', len(covers)
        )
        logger.critical('          branch, committed under different identities:')
        for sha, email in covers:
            logger.critical('            %s  by %s', sha[:12], email)
        logger.critical('          Something is wrong here that b4 should not try to')
        logger.critical('          untangle automatically. Please sort it out by hand.')
        return
    sha, email = covers[0]
    usercfg = b4.get_user_config()
    myemail = usercfg.get('email')
    logger.critical("CRITICAL: This branch's b4 cover-letter commit (%s)", sha[:12])
    logger.critical('          was committed by %s, but your current git', email)
    logger.critical('          identity is %s.', myemail)
    logger.critical('          This usually happens after changing your user.email.')
    logger.critical('          To continue, either:')
    logger.critical('            - set user.email back to %s, or', email)
    logger.critical('            - claim this branch under your current identity:')
    logger.critical('                b4 prep --claim')


def _rewrite_series_commits(
    edit_map: Dict[str, str], start: str, end: str = 'HEAD', *, reflog_msg: str
) -> Dict[str, str]:
    """Wrap rewrite_commits(), turning a third-party-committer refusal into advice.

    The engine refuses to rewrite commits committed by someone else (doing so
    would falsely record us as their committer). For b4's own prep workflows
    that almost always means the branch carries a stale identity, so steer the
    user to ``prep --claim`` instead of dumping a traceback.
    """
    try:
        return rewrite_commits(edit_map, start, end, reflog_msg=reflog_msg)
    except ThirdpartyCommitterError as ex:
        logger.critical(
            'CRITICAL: refusing to rewrite commit(s) committed by someone else:'
        )
        for sha, email in ex.commits:
            logger.critical('            %s  by %s', sha[:12], email)
        logger.critical(
            '          Rewriting them would falsely record you as their committer.'
        )
        logger.critical(
            '          If this is your own branch under a stale git identity, run:'
        )
        logger.critical('                b4 prep --claim')
        sys.exit(1)


def _claim_range_start(mybranch: str, cover_sha: str) -> str:
    """Return the rewrite-range start (exclusive) for claiming *mybranch*.

    For the ``commit`` strategy the cover letter is the first commit of the
    series, so its parent is the fork-point. For ``tip-commit`` the cover is
    at the tip, so we resolve the series base from the cover commit's own
    tracking metadata (we can't use find_cover_commit() here -- its committer
    restriction is exactly what is broken).
    """
    strategy = get_cover_strategy(usebranch=mybranch)
    if strategy == 'commit':
        return f'{cover_sha}~1'
    # tip-commit: read base-branch out of the known cover commit and fork off it
    ecode, out = b4.git_run_command(
        None, ['show', '-s', '--format=%B', cover_sha, '--']
    )
    if ecode > 0:
        logger.critical('CRITICAL: unable to read cover letter at %s', cover_sha)
        sys.exit(1)
    _cover, magic_json = out.split(MAGIC_MARKER)
    _junk, mdata = magic_json.split('{', maxsplit=1)
    tracking = json.loads('{' + mdata)
    basebranch = tracking['series']['base-branch']
    try:
        return get_base_forkpoint(basebranch, mybranch)
    except RuntimeError:
        sys.exit(1)


def claim_prep_branch(branch: Optional[str], no_interactive: bool = False) -> None:
    """Re-stamp a prep branch's commits under the current identity.

    Rewrites every commit in the series with the current user as committer
    (authorship preserved), which is honest -- you are re-creating these
    objects now. Two motivations, depending on cover strategy:

    - commit / tip-commit: recovers the "not a prep-managed branch" gotcha,
      where the cover commit was committed under a now-stale identity (e.g.
      after a user.email change) so b4 no longer recognizes the branch.
    - branch-description: detection is config-based and unaffected, but the
      series patches may still be committed by someone else (an enrolled or
      pulled series); claiming makes them yours so the trailer/cover-update
      rewrite is permitted instead of refused.
    """
    mybranch = b4.git_get_current_branch()
    if branch and branch != mybranch:
        if not b4.git_branch_exists(None, branch):
            logger.critical('CRITICAL: branch %s does not exist', branch)
            sys.exit(1)
        # The dirty-tree guard in cmd_prep already ran, so this is safe.
        logger.info('Switching to %s', branch)
        ecode, out = b4.git_run_command(None, ['checkout', branch])
        if ecode > 0:
            logger.critical('CRITICAL: could not check out %s:\n%s', branch, out)
            sys.exit(1)
        mybranch = branch
    if not mybranch:
        logger.critical('CRITICAL: not currently on a branch')
        sys.exit(1)

    usercfg = b4.get_user_config()
    myemail = usercfg.get('email')
    if not isinstance(myemail, str):
        logger.critical(
            'CRITICAL: could not determine your git user.email to claim as.'
        )
        sys.exit(1)

    covers = find_cover_commits(usebranch=mybranch)
    if len(covers) > 1:
        logger.critical(
            'CRITICAL: Found %d b4 cover-letter commits on %s,', len(covers), mybranch
        )
        logger.critical('          committed under different identities:')
        for sha, email in covers:
            logger.critical('            %s  by %s', sha[:12], email)
        logger.critical('          b4 will not try to untangle this automatically.')
        sys.exit(1)

    if covers:
        # commit / tip-commit strategy: derive the range from the cover commit.
        cover_sha, _cover_email = covers[0]
        start = _claim_range_start(mybranch, cover_sha)
    else:
        # branch-description keeps no cover commit; the branch is still
        # prep-managed (via config), so claim the whole series fork-point..HEAD.
        if not is_prep_branch(usebranch=mybranch):
            logger.critical(
                'CRITICAL: %s is not a prep-managed branch; nothing to claim.',
                mybranch,
            )
            sys.exit(1)
        series_start = get_series_start(usebranch=mybranch)
        if not series_start:
            logger.critical(
                'CRITICAL: could not determine the series start for %s; '
                'is its tracking intact?',
                mybranch,
            )
            sys.exit(1)
        start = series_start

    lines = b4.git_get_command_lines(
        None, ['log', '--format=%h %ce %s', f'{start}..HEAD']
    )
    if not lines:
        logger.critical('CRITICAL: no commits found between %s and %s', start, mybranch)
        sys.exit(1)
    committers: Set[str] = set()
    for ln in lines:
        parts = ln.split(maxsplit=2)
        if len(parts) > 1:
            committers.add(parts[1])
    if committers == {myemail}:
        logger.info(
            'All commits on %s are already committed by you (%s); nothing to claim.',
            mybranch,
            myemail,
        )
        return

    logger.info('Will re-commit the following %d commit(s) as %s:', len(lines), myemail)
    for line in lines:
        logger.info('  %s', line)
    logger.info('Authorship is preserved; only the committer identity changes.')
    if not no_interactive:
        prompt = f'Claim these commits on {mybranch} under {myemail}? [y/N] '
        try:
            resp = input(prompt)
        except EOFError:
            resp = ''
        if resp.strip().lower() not in {'y', 'yes'}:
            logger.info('Not claiming; exiting.')
            sys.exit(130)

    rewrite_commits(
        edit_map={},
        start=start,
        end='HEAD',
        reflog_msg='b4: claim prep branch',
        force=True,
        allow_thirdparty_committer=True,
    )
    logger.info('Claimed %s. The series is now committed by %s.', mybranch, myemail)


def is_base_tree_entry(entry: str) -> bool:
    return entry.split(':', 1)[0].strip().lower() == 'base-tree'


def get_dependencies(prereqs: List[str]) -> List[str]:
    """Return the entries that are actual dependencies of the series.

    base-tree: shares the --edit-deps list with the dependencies, but
    only says where the base commit lives.
    """
    return [x for x in prereqs if not is_base_tree_entry(x)]


def get_stated_base_commit(usebranch: Optional[str] = None) -> str:
    """Return the commit that base-commit: names when the series is sent."""
    base_commit, _start, _end = get_series_range(usebranch=usebranch)
    _cover, tracking = load_cover(usebranch=usebranch)
    for prereq in get_dependencies(tracking['series'].get('prerequisites', list())):
        if not prereq.startswith('base-commit:'):
            continue
        override = prereq.split(':', 1)[1].strip()
        # Peel to the commit: an annotated tag's own id is not a base-commit
        ecode, out = b4.git_run_command(
            None, ['rev-parse', '--verify', '-q', f'{override}^{{commit}}']
        )
        if ecode > 0:
            logger.warning(
                'WARNING: unable to resolve base-commit override %s', override
            )
            base_commit = override
        else:
            base_commit = out.strip()
            logger.debug('Overriding base-commit with: %s', base_commit)
    return base_commit


def check_base_tree(
    usebranch: Optional[str] = None,
) -> Optional[Tuple[bool, str, str]]:
    """Check that base-commit: is in the tree that base-tree: names.

    Returns (found, what was checked, explanation), or None when there is
    no answer: the remote can't be asked or doesn't reply, or base-tree:
    none turned the footer off. Without a known tree to ask, fall back
    to the local remote-tracking branches.
    """
    _cover, tracking = load_cover(usebranch=usebranch)
    chosen, chosen_tree = _get_chosen_base_tree(tracking)
    if chosen and chosen_tree is None:
        # Turned off, or a URL we can't use, which was warned about
        return None
    base_commit = get_stated_base_commit(usebranch=usebranch)
    if not b4.git_commit_exists(None, base_commit):
        # An unresolvable base-commit override; get_stated_base_commit()
        # warned about it, and --check-deps reports it as a failed dep
        return None
    tree = get_base_tree(base_commit, usebranch=usebranch)
    if tree is None:
        if not b4.git_get_command_lines(None, ['remote']):
            return None
        label = 'base-tree: (no known tree)'
        found = b4.git_get_command_lines(
            None,
            ['for-each-ref', '--count=1', '--contains', base_commit, 'refs/remotes/'],
        )
        if found:
            return True, label, 'base-commit is on a remote branch'
        return (
            False,
            label,
            f'base-commit {base_commit} is not on any remote branch. '
            'Is it on a local topic branch?',
        )

    if not b4.can_network:
        return None
    url, branch = tree
    label = ' '.join(['base-tree:', url, branch]).rstrip()
    try:
        found_in_tree = b4.base_commit_in_remote_tree(base_commit, url, branch=branch)
    except b4.RemoteBranchMissingError:
        # Rebasing won't help here; the tree has no such branch
        return (
            False,
            label,
            f'{url} has no branch {branch}. Was it renamed or deleted?',
        )
    if found_in_tree is None:
        return None
    if found_in_tree:
        return True, label, 'base-commit found in this tree'
    where = f'{url} {branch}'.rstrip()
    return (
        False,
        label,
        f'base-commit {base_commit} is not in {where}. Rebase onto it?',
    )


class BaseTree(NamedTuple):
    url: str
    # Empty when not known
    branch: str


def _parse_base_tree(words: List[str], where: str) -> Optional[BaseTree]:
    """Turn the words "URL [branch]" into a BaseTree, or None for "none"."""
    if not words or words[0].lower() == 'none':
        return None
    # b4 am suggests fetching from it, so no ext::, ssh or local paths
    if not re.match(r'^(?:https|git)://', words[0]):
        logger.warning(
            'WARNING: %s is not an https:// or git:// URL: %s', where, words[0]
        )
        return None
    return BaseTree(words[0], words[1] if len(words) > 1 else '')


def _get_base_tree_entry(tracking: Dict[str, Any]) -> Optional[List[str]]:
    """Return the words of the base-tree: entry in --edit-deps, if any."""
    prereqs: List[str] = tracking['series'].get('prerequisites', list())
    for entry in prereqs:
        if is_base_tree_entry(entry):
            return entry.split(':', 1)[1].split()
    return None


def _get_chosen_base_tree(tracking: Dict[str, Any]) -> Tuple[bool, Optional[BaseTree]]:
    """Return (chosen, tree) for a tree that the developer named.

    The base-tree: entry in --edit-deps wins over the prep-base-tree
    setting. When one of them is set but says "none", or holds a URL
    that can't be used, the tree is None and there is no footer.
    """
    entry = _get_base_tree_entry(tracking)
    if entry is not None:
        return True, _parse_base_tree(entry, 'base-tree')
    setting = b4.get_main_config().get('prep-base-tree')
    if isinstance(setting, str) and setting.strip():
        return True, _parse_base_tree(setting.split(), 'prep-base-tree')
    return False, None


def get_base_tree(
    base_commit: str, usebranch: Optional[str] = None
) -> Optional[BaseTree]:
    """Return the tree for the base-tree: footer, or None to leave it out.

    A tree the developer named wins. Otherwise b4 only names a tree that
    MAINTAINERS lists, because those are public already: a remote can be
    a private repository or a personal fork, even on a public host, and
    the footer must not be what makes it known. Among the remote-tracking
    branches of those trees, pick one that contains *base_commit*.
    Starting from the base itself, and not from the base branch recorded
    at enrollment, matters: the default commit strategy records no base
    branch, and a rebase leaves it stale.
    """
    _cover, tracking = load_cover(usebranch=usebranch)
    chosen, tree = _get_chosen_base_tree(tracking)
    if chosen:
        return tree

    known = _get_maintainers_trees()
    if not known:
        logger.debug('No trees in MAINTAINERS, not naming a base tree')
        return None
    candidates = _known_branches_containing(
        base_commit, _get_series_commits(usebranch=usebranch), known
    )
    if not candidates:
        logger.debug('No MAINTAINERS tree we track contains %s', base_commit)
        return None
    # Every candidate holds the base, so any of them is a correct answer.
    # The recorded base branch says what the author meant, if it still
    # holds the base after a rebase.
    basebranch = tracking['series'].get('base-branch')
    if basebranch:
        intended = b4.git_get_branch_remote(None, basebranch)
        for cand in candidates:
            if (cand.remote, cand.branch) == intended:
                return BaseTree(cand.url, cand.branch)
    # Otherwise each tree offers its main line when that holds the base:
    # a side branch started at a tag is nearly always nearer to it. Only
    # within a tree, though. Across trees the nearest wins, or an
    # integration tree like linux-next, whose main line merges the
    # subsystem branch the series is based on, would beat that subsystem
    # tree. The ref name breaks ties so the footer doesn't change from one
    # run to the next.
    per_tree: Dict[str, _TreeCandidate] = dict()
    for cand in sorted(candidates, key=lambda c: (c.rank, c.distance, c.ref)):
        # Keyed by URL: two remotes for one tree are one tree
        per_tree.setdefault(cand.url, cand)
    best = min(per_tree.values(), key=lambda c: (c.distance, c.ref))
    return BaseTree(best.url, best.branch)


class _TreeCandidate(NamedTuple):
    ref: str
    remote: str
    # As MAINTAINERS spells it
    url: str
    branch: str
    # Commits on the branch that are not in the base
    distance: int
    # How much the branch is the tree's main line: 0 when MAINTAINERS
    # names it, 1 when the remote's HEAD points at it (or it is master or
    # main when the remote has no HEAD), 2 for any other branch
    rank: int


def _get_series_commits(usebranch: Optional[str] = None) -> List[str]:
    """Return the commits of the series itself, cover commit included."""
    range_base, _start, end = get_series_range(usebranch=usebranch)
    return b4.git_get_command_lines(None, ['rev-list', f'{range_base}..{end}'])


def _get_maintainers_trees() -> Dict[str, Tuple[str, Set[str]]]:
    """Return {repo_url_key: (url, branches)} for the git trees in MAINTAINERS.

    The branches are the ones MAINTAINERS names for the tree, if any.
    """
    topdir = b4.git_get_toplevel()
    if not topdir:
        return dict()
    try:
        with open(
            os.path.join(topdir, 'MAINTAINERS'), encoding='utf-8', errors='replace'
        ) as fh:
            lines = fh.read().splitlines()
    except OSError:
        return dict()
    trees: Dict[str, Tuple[str, Set[str]]] = dict()
    for line in lines:
        # Same URL rule as for a tree the developer names
        m = re.match(r'^T:\s*git\s+((?:https|git)://\S+)(?:\s+(\S+))?', line)
        if not m:
            continue
        url = m.group(1).rstrip('/')
        key = b4.repo_url_key(url)
        if key is None:
            continue
        known_url, branches = trees.get(key, (url, set()))
        # One tree may be listed both ways; https:// gets through more
        # firewalls than git:// does
        if url.startswith('https://'):
            known_url = url
        if m.group(2):
            branches.add(m.group(2))
        trees[key] = (known_url, branches)
    return trees


def _known_branches_containing(
    commit: str,
    series_commits: List[str],
    known: Dict[str, Tuple[str, Set[str]]],
) -> List[_TreeCandidate]:
    """Return the remote-tracking branches that contain *commit*, belong
    to a tree in *known* and don't hold any of *series_commits*.

    A branch that holds the series is a copy of it, e.g. a maintainer's
    WIP branch pushed for CI. Its tip is always nearer to the base than
    any upstream that has moved on, so it would win the footer and also
    pass the base-tree check while naming a branch nobody else bases on.
    """
    # %(ahead-behind) ranks every branch in this one call; older git needs
    # a rev-list per tip, and many remote branches share one
    ranked = b4.git_check_minimal_version('2.41')
    fmt = '%(refname) %(objectname)'
    if ranked:
        fmt += f' %(ahead-behind:{commit})'
    gitargs = ['for-each-ref', '--contains', commit]
    gitargs += [f'--no-contains={x}' for x in series_commits]
    gitargs += [f'--format={fmt}', 'refs/remotes/']
    remotes = b4.git_get_command_lines(None, ['remote'])
    defaults = _remote_default_branches(remotes)
    trees: Dict[str, Optional[Tuple[str, Set[str]]]] = dict()
    counts: Dict[str, int] = dict()
    found: List[_TreeCandidate] = list()
    for line in b4.git_get_command_lines(None, gitargs):
        ref, tip, *aheadbehind = line.split()
        if ref.endswith('/HEAD'):
            continue
        located = b4.git_split_remote_ref(ref, remotes)
        if located is None:
            continue
        remote, branch = located
        if remote not in trees:
            # get-url applies url.<base>.insteadOf, like a fetch would
            ecode, out = b4.git_run_command(None, ['remote', 'get-url', remote])
            key = b4.repo_url_key(out.strip()) if ecode == 0 else None
            trees[remote] = known.get(key) if key else None
        if (tree := trees[remote]) is None:
            continue
        url, listed = tree
        if aheadbehind:
            distance = int(aheadbehind[0])
        else:
            if tip not in counts:
                ecode, out = b4.git_run_command(
                    None, ['rev-list', '--count', f'{commit}..{tip}']
                )
                counts[tip] = int(out.strip()) if ecode == 0 else sys.maxsize
            distance = counts[tip]
        if branch in listed:
            rank = 0
        elif remote in defaults:
            rank = 1 if branch == defaults[remote] else 2
        else:
            # Remotes added before git 2.48 often have no HEAD
            rank = 1 if branch in ('master', 'main') else 2
        found.append(_TreeCandidate(ref, remote, url, branch, distance, rank))
    return found


def _remote_default_branches(remotes: List[str]) -> Dict[str, str]:
    """Return {remote: branch} for each remote whose HEAD names a branch."""
    defaults: Dict[str, str] = dict()
    lines = b4.git_get_command_lines(
        None, ['for-each-ref', '--format=%(refname) %(symref)', 'refs/remotes/']
    )
    for line in lines:
        ref, _, target = line.partition(' ')
        if not target or not ref.endswith('/HEAD'):
            continue
        head = b4.git_split_remote_ref(ref, remotes)
        branch = b4.git_split_remote_ref(target, remotes)
        if head and branch and head[0] == branch[0]:
            defaults[head[0]] = branch[1]
    return defaults


def parse_deps(data: str) -> List[str]:
    """Turn prerequisite text into a list of prerequisite entries.

    Blank lines and comments are dropped, and anything that doesn't start
    with a prefix we know about earns a warning -- but is still kept, since
    it's the user's data and they may know something we don't.
    """
    prereqs: List[str] = list()
    recognized = {'patch-id', 'change-id', 'message-id', 'base-commit', 'base-tree'}
    for line in data.split('\n'):
        entry = line.strip()
        if not entry or entry.startswith('#'):
            logger.debug('Ignoring: %s', entry)
            continue
        chunks = [x.strip() for x in entry.split(':')]
        if chunks[0] not in recognized:
            logger.warning('WARNING: Unrecognized entry: %s', entry)
        elif is_base_tree_entry(entry) and any(is_base_tree_entry(x) for x in prereqs):
            logger.warning('WARNING: More than one base-tree, using the first one')
        prereqs.append(entry)

    return prereqs


def read_replacement(fpath: str, what: str, allow_blank: bool = False) -> str:
    """Read replacement content from a file, or from stdin when fpath is '-'.

    Unlike the editor paths, there is nobody here to notice that something
    went wrong upstream of us, so an unreadable file is fatal, and so is
    blank input unless the caller says that clearing the value is a
    meaningful operation.
    """
    if fpath == '-':
        bdata = sys.stdin.buffer.read()
    else:
        try:
            with open(fpath, 'rb') as fh:
                bdata = fh.read()
        except OSError as ex:
            logger.critical('CRITICAL: Could not read %s: %s', fpath, ex)
            sys.exit(1)

    # Match the editor path: mail-oriented content may arrive with CRLF
    # endings, and everything downstream expects unix endings.
    data = bdata.decode(errors='replace').replace('\r\n', '\n').strip()
    if not data and not allow_blank:
        logger.critical('CRITICAL: Refusing to set a blank %s.', what)
        sys.exit(1)

    return data


def show_cover() -> None:
    is_prep_branch(mustbe=True)
    cover, _tracking = load_cover()
    print(cover)


def cover_from_file(fpath: str) -> None:
    is_prep_branch(mustbe=True)
    cover, tracking = load_cover()
    new_cover = read_replacement(fpath, 'cover letter')
    if new_cover == cover:
        logger.info('Cover letter unchanged.')
        return

    store_cover(new_cover, tracking)
    logger.info('Cover letter updated.')


def show_deps() -> None:
    is_prep_branch(mustbe=True)
    _cover, tracking = load_cover()
    for prereq in tracking['series'].get('prerequisites', list()):
        print(prereq)


def deps_from_file(fpath: str) -> None:
    is_prep_branch(mustbe=True)
    cover, tracking = load_cover()
    # A blank file clears the dependencies, same as emptying the buffer in
    # --edit-deps, and it's the only way to express that non-interactively.
    new_data = read_replacement(fpath, 'dependency list', allow_blank=True)
    prereqs = parse_deps(new_data)
    if prereqs == tracking['series'].get('prerequisites', list()):
        logger.info('Dependencies unchanged.')
        return

    tracking['series']['prerequisites'] = prereqs
    logger.info('---')
    if prereqs:
        logger.info('Recorded %s dependencies.', len(prereqs))
    else:
        logger.info('Cleared all dependencies.')
    store_cover(cover, tracking)


def edit_cover() -> None:
    is_prep_branch(mustbe=True)
    cover, tracking = load_cover()
    bcover = cover.encode()
    # store_cover() writes to whatever branch is current, so refuse the edit
    # rather than overwrite another series' cover letter.
    new_bcover = b4.edit_in_editor(bcover, filehint='COMMIT_EDITMSG', guard_branch=True)
    if new_bcover == bcover:
        logger.info('Cover letter unchanged.')
        return
    new_cover = new_bcover.decode(errors='replace').strip()
    if not len(new_cover):
        logger.info('New cover letter blank, leaving current one unchanged.')
        return

    store_cover(new_cover, tracking)
    logger.info('Cover letter updated.')


def edit_deps() -> None:
    is_prep_branch(mustbe=True)
    cover, tracking = load_cover()
    prereqs = tracking['series'].get('prerequisites', list())
    deps = '\n'.join(prereqs)
    toedit = f'{deps}\n{DEPS_HELP}'
    bdata = toedit.encode()
    # Same as edit_cover(): the prerequisites land in the current branch's
    # tracking commit.
    new_bdata = b4.edit_in_editor(bdata, filehint='prereqs.yaml', guard_branch=True)
    if new_bdata == bdata:
        logger.info('Dependencies unchanged.')
        return
    new_data = new_bdata.decode(errors='replace').strip()
    prereqs = parse_deps(new_data)

    tracking['series']['prerequisites'] = prereqs
    logger.info('---')
    store_cover(cover, tracking)


def check_deps(cmdargs: argparse.Namespace) -> None:
    is_prep_branch(mustbe=True)
    _cover, tracking = load_cover()
    prereqs = get_dependencies(tracking['series'].get('prerequisites', list()))
    res: Dict[str, Tuple[bool, str]] = dict()
    if not prereqs:
        logger.info('This series has no defined dependencies.')
        logger.info('To add dependencies, use --edit-deps.')
        _add_base_tree_result(res)
        _print_check_results(res)
        return
    prereq_patches = list()
    known_patches = dict()
    base_commit = None
    for prereq in prereqs:
        logger.info('Checking %s', prereq)
        chunks = prereq.split(':')
        parts = [x.strip() for x in chunks]

        if parts[0] == 'change-id':
            change_id = parts[1]
            lmbx = b4.get_series_by_change_id(change_id, nocache=cmdargs.nocache)
            if not lmbx:
                logger.debug('FAIL: No such change-id found: %s', change_id)
                res[prereq] = (False, 'No matching change-id found on the server')
                continue
            if len(parts) > 2:
                logger.debug('Checking if %s is the latest series', parts[2])
                matches = re.search(r'^v?(\d+)', parts[2])
                if matches:
                    wantser = int(matches.groups()[0])
                    if wantser not in lmbx.series:
                        logger.debug(
                            'FAIL: No matching series %s for change-id %s',
                            wantser,
                            change_id,
                        )
                        res[prereq] = (
                            False,
                            f'No version {wantser} found for change-id {change_id}',
                        )
                        continue
                    # Is it the latest version?
                    maxser = max(lmbx.series.keys())
                    if wantser < maxser:
                        logger.debug(
                            'Fail: Newer version v%s available for change-id %s',
                            maxser,
                            change_id,
                        )
                        res[prereq] = (
                            False,
                            f'v{maxser} available for change-id {change_id} (you have: v{wantser})',
                        )
                        continue
                    logger.debug(
                        'Pass: change-id %s found and is the latest posted series',
                        change_id,
                    )
                    res[prereq] = (
                        True,
                        f'Change-id {change_id} found and is the latest available version',
                    )
                    lser = lmbx.get_series(wantser, codereview_trailers=False)
                    assert (
                        lser is not None
                    )  # should never happen if we found the series
                    for lmsg in lser.patches[1:]:
                        if not lmsg:
                            # Should also never happen, but just in case
                            raise RuntimeError('Found a None message in the series')
                        prereq_patches.append(lmsg.get_am_message(add_trailers=False))
                        known_patches[lmsg.git_patch_id] = lmsg
            else:
                maxser = max(lmbx.series.keys())
                res[prereq] = (
                    False,
                    f'change-id should include the revision, e.g.: {change_id}:v{maxser}',
                )
                continue

        elif parts[0] == 'patch-id':
            patch_id = parts[1]
            if patch_id not in known_patches:
                lmbx = b4.get_series_by_patch_id(patch_id, nocache=cmdargs.nocache)
                if lmbx:
                    for lser in lmbx.series.values():
                        for lmsg in lser.patches[1:]:
                            if not lmsg:
                                continue
                            ppid = lmsg.git_patch_id
                            if ppid:
                                known_patches[ppid] = lmsg
            if patch_id not in known_patches:
                logger.debug('FAIL: No such patch-id found: %s', patch_id)
                res[prereq] = (False, 'No matching patch-id found on the server')
                continue
            lmsg = known_patches[patch_id]
            prereq_patches.append(lmsg.get_am_message(add_trailers=False))
            logger.debug('PASS: patch-id found: %s', patch_id)
            res[prereq] = (True, 'Matching patch-id found on the server')

        elif parts[0] == 'message-id':
            msgid = parts[1].strip('<>')
            q_msgs = b4.get_pi_thread_by_msgid(msgid, nocache=cmdargs.nocache)
            if not q_msgs:
                logger.debug('FAIL: No such message-id found: %s', msgid)
                res[prereq] = (False, 'No matching message-id found on the server')
                continue
            # Always do no-parent for these
            s_msgs = b4.get_strict_thread(q_msgs, msgid, noparent=True)
            if not s_msgs:
                res[prereq] = (
                    False,
                    'No matching message-id found on the server after strict thread check',
                )
                continue
            lmbx = b4.LoreMailbox()
            for s_msg in s_msgs:
                lmbx.add_message(s_msg)
            if len(lmbx.series) > 1:
                logger.debug('FAIL: msgid=%s is a thread with multiple series', msgid)
                res[prereq] = (
                    False,
                    f'Message-id <{msgid}> has multiple posted series',
                )
                continue

            maxser = max(lmbx.series.keys())
            lser = lmbx.get_series(maxser, codereview_trailers=False)
            if not lser:
                logger.debug('FAIL: msgid=%s is not a series', msgid)
                res[prereq] = (False, f'Message-id <{msgid}> is not a series')
                continue
            for lmsg in lser.patches[1:]:
                if lmsg is None:
                    # For now, throw an error on incomplete series
                    raise RuntimeError('Found a None message in the series')
                prereq_patches.append(lmsg.get_am_message(add_trailers=False))
                known_patches[lmsg.git_patch_id] = lmsg
            logger.debug('PASS: message-id found: %s', msgid)
            res[prereq] = (True, 'Matching message-id found on the server')

        if parts[0] == 'base-commit':
            base_commit = parts[1]

    allgood = all([x[0] for x in res.values()])
    if not base_commit:
        logger.debug('FAIL: base-commit not specified')
        res['base-commit: MISSING'] = (
            False,
            'Series with dependencies require a base-commit',
        )
    elif allgood:
        logger.info('Testing if all patches can be applied to %s', base_commit)
        _, _, _, mypatches = get_prep_branch_as_patches(
            thread=False, movefrom=False, addtracking=False
        )
        if get_cover_strategy() == 'commit':
            # If the cover letter is stored as a commit, skip it to avoid empty patches
            prereq_patches += [x[1] for x in mypatches[1:]]
        else:
            prereq_patches += [x[1] for x in mypatches]
        gitdir = os.getcwd()
        topdir = b4.git_get_toplevel(gitdir)
        if b4.git_commit_exists(topdir, base_commit):
            for ppatch in prereq_patches:
                logger.info('  %s', ppatch.get('subject', ''))
            ifh = io.BytesIO()
            b4.save_git_am_mbox(prereq_patches, ifh)
            ambytes = ifh.getvalue()
            try:
                b4.git_fetch_am_into_repo(
                    topdir, ambytes, at_base=base_commit, check_only=True
                )
                logger.debug('PASS: Prereqs cleanly apply to %s', base_commit)
                res[f'base-commit: {base_commit}'] = (True, 'All patches cleanly apply')
            except RuntimeError:
                logger.debug('FAIL: Could not cleanly apply patches to %s', base_commit)
                res[f'base-commit: {base_commit}'] = (
                    False,
                    'Could not cleanly apply patches',
                )
        else:
            logger.debug('FAIL: %s does not exist in current tree', base_commit)
            res[f'base-commit: {base_commit}'] = (
                False,
                'Base commit not found in the current tree',
            )
    else:
        logger.info('Not checking applicability of the series due to other errors')

    _add_base_tree_result(res)
    _print_check_results(res)
    store_preflight_check('check-deps')


def _add_base_tree_result(res: Dict[str, Tuple[bool, str]]) -> None:
    if (checked := check_base_tree()) is not None:
        found, label, explanation = checked
        res[label] = (found, explanation)


def _print_check_results(res: Dict[str, Tuple[bool, str]]) -> None:
    if not res:
        return
    logger.info('---')
    for prereq, info in res.items():
        if info[0]:
            logger.info('%s %s', b4.CI_FLAGS_FANCY['success'], prereq)
        else:
            logger.info('%s %s', b4.CI_FLAGS_FANCY['fail'], prereq)
            logger.info('   - %s', info[1])


def get_series_start(usebranch: Optional[str] = None) -> Optional[str]:
    mybranch = _branch_or_current(usebranch)
    strategy = get_cover_strategy(usebranch=mybranch)
    forkpoint = None
    if strategy == 'commit':
        # Start at the cover letter commit
        return find_cover_commit(usebranch=mybranch)
    if strategy == 'branch-description':
        bcfg = b4.get_config_from_git(rf'^branch\.{re.escape(mybranch)}\..*')
        tracking = bcfg.get('b4-tracking')
        if not tracking:
            logger.critical('CRITICAL: Could not find tracking info for %s', mybranch)
            sys.exit(1)
        jdata = json.loads(tracking)
        basebranch = jdata['series']['base-branch']
        try:
            forkpoint = get_base_forkpoint(basebranch)
            commitcount = get_rev_count(f'{forkpoint}..')
        except RuntimeError:
            sys.exit(1)
        logger.debug('series_start: %s, commitcount=%s', forkpoint, commitcount)
    if strategy == 'tip-commit':
        _cover, tracking = load_cover(usebranch=mybranch)
        basebranch = tracking['series']['base-branch']
        try:
            forkpoint = get_base_forkpoint(basebranch)
            commitcount = get_rev_count(f'{forkpoint}..HEAD~1')
        except RuntimeError:
            sys.exit(1)
        logger.debug('series_start: %s, commitcount=%s', forkpoint, commitcount)

    return forkpoint


def _trailer_ignore_path() -> Optional[str]:
    """Return the path to the per-repo trailer-ignore file, or None."""
    gitdir = b4.git_get_common_dir()
    if not gitdir:
        return None
    return os.path.join(gitdir, 'b4-trailers-ignore.json')


def _trailer_ignore_key(trailer_str: str, via_msgid: Optional[str]) -> Tuple[str, str]:
    """Build the stable identity for a trailer we may ignore.

    Keyed by the rendered trailer and the msgid it came from -- its
    provenance. We deliberately do NOT key on the patch-id: a rejection means
    "I don't want the trailer from this particular message", so it survives
    patch-id churn (rebase/reword), and an identical trailer that later
    arrives from a *different* message (e.g. the reviewer re-sends it directly
    for the current series) has a different provenance and is offered afresh.
    """
    return (trailer_str, via_msgid or '')


def load_trailer_ignores() -> Set[Tuple[str, str]]:
    """Load the set of trailer keys the user has chosen to ignore."""
    path = _trailer_ignore_path()
    if not path or not os.path.exists(path):
        return set()
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
        ignores: Set[Tuple[str, str]] = set()
        for item in data['ignored']:
            ignores.add((item['trailer'], item.get('via', '')))
        return ignores
    except (json.JSONDecodeError, OSError, KeyError, TypeError) as ex:
        logger.warning('Could not parse %s, ignoring it: %s', path, ex)
        return set()


def save_trailer_ignores(keys: Set[Tuple[str, str]]) -> None:
    """Persist the set of ignored trailer keys to the per-repo file."""
    path = _trailer_ignore_path()
    if not path:
        logger.debug('Not in a git repository, cannot save trailer ignores')
        return
    ignored = [{'trailer': key[0], 'via': key[1]} for key in sorted(keys)]
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump({'ignored': ignored}, fh, indent=2)
        fh.write('\n')


# A patch header line ("- <subject>") names the patch a trailer belongs to.
_REVIEW_HEADER_RE = re.compile(r'^-\s+(\S.*?)\s*$')
# A trailer line, marked '+' (keep) or 'x' (reject).
_REVIEW_TRAILER_RE = re.compile(r'^\s*([+xX])\s+(\S.*?)\s*$')


def render_trailer_review(
    sections: List[Tuple[str, List[Tuple[str, str]]]],
) -> bytes:
    """Render the interactive review buffer.

    `sections` is an ordered list of (subject, [(trailer_str, via_url), ...]).
    Each patch is introduced by a "- <subject>" header that scopes the trailers
    beneath it (the same trailer can be kept on one patch and rejected on
    another), followed by its trailers, each marked '+'.
    """
    lines = [
        '# b4 trailers -u: review the trailers about to be applied.',
        '#',
        "# To REJECT a trailer, change its leading '+' to 'x'. Rejected",
        '# trailers are remembered and will not be offered again on future',
        '# updates. The "- <patch>" lines say which patch each trailer belongs',
        '# to. Lines beginning with "#" are comments. Do not edit, add, remove,',
        '# or reorder the "- <patch>" or trailer lines themselves.',
        '#',
    ]
    for subject, trailers in sections:
        lines.append(f'- {subject}')
        for trailer_str, via_url in trailers:
            lines.append(f'  + {trailer_str}')
            if via_url:
                lines.append(f'    # via: {via_url}')
        lines.append('')
    return ('\n'.join(lines) + '\n').encode('utf-8')


def parse_trailer_review(
    data: bytes, sections: List[Tuple[str, List[Tuple[str, str]]]]
) -> Set[int]:
    """Parse the edited review buffer and return the trailer indices rejected.

    The index is into the flat, in-order sequence of trailers across all
    sections. Parsing verifies the full interleaved structure -- the patch
    headers AND the trailer text, in order -- against what was rendered. The
    headers are load-bearing: they scope which patch each trailer belongs to,
    so a reorder that moved a trailer across a patch boundary is caught even
    when the trailer text is identical. Any structural divergence raises
    ValueError so we never act on the wrong patch's trailer; only the leading
    '+'/'x' marker is allowed to change.
    """
    # The expected interleaved token stream: ('H', subject) | ('T', trailer).
    expected: List[Tuple[str, str]] = []
    for subject, trailers in sections:
        expected.append(('H', subject))
        for trailer_str, _via in trailers:
            expected.append(('T', trailer_str))

    # The parsed token stream; trailer tokens carry their marker too.
    parsed: List[Tuple[str, ...]] = []
    for line in data.decode('utf-8', errors='replace').splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith('#'):
            continue
        hmatch = _REVIEW_HEADER_RE.match(line)
        if hmatch:
            parsed.append(('H', hmatch.group(1)))
            continue
        tmatch = _REVIEW_TRAILER_RE.match(line)
        if tmatch:
            parsed.append(('T', tmatch.group(1).lower(), tmatch.group(2)))
            continue
        raise ValueError('unexpected line in review: %r' % line)

    if len(parsed) != len(expected):
        raise ValueError(
            'expected %d patch/trailer line(s), found %d -- did you add or '
            'remove lines?' % (len(expected), len(parsed))
        )

    rejected: Set[int] = set()
    tidx = 0
    for ptoken, etoken in zip(parsed, expected):
        kind = etoken[0]
        if ptoken[0] != kind:
            raise ValueError(
                'patch/trailer order changed: expected %s, got %s' % (kind, ptoken[0])
            )
        if kind == 'H':
            if ptoken[1] != etoken[1]:
                raise ValueError(
                    'patch header changed: expected %r, got %r' % (etoken[1], ptoken[1])
                )
        else:
            marker, trailer_str = ptoken[1], ptoken[2]
            if trailer_str != etoken[1]:
                raise ValueError(
                    'trailer text changed: expected %r, got %r'
                    % (etoken[1], trailer_str)
                )
            if marker == 'x':
                rejected.add(tidx)
            tidx += 1
    return rejected


def interactive_trailer_review(
    updates: Dict[str, List['b4.LoreTrailer']],
    commit_map: Dict[str, 'b4.LoreMessage'],
    config: Dict[str, Any],
    ignored_keys: Set[Tuple[str, str]],
) -> Dict[str, List['b4.LoreTrailer']]:
    """Open an editor letting the user reject trailers before they are applied.

    Returns a (possibly shrunk) updates map with the kept trailers. Rejected
    trailers are added to `ignored_keys` and persisted.
    """
    midmask = str(config['midmask'])
    sections: List[Tuple[str, List[Tuple[str, str]]]] = []
    flat: List[Tuple[str, 'b4.LoreTrailer', Tuple[str, str]]] = []
    for commit, fltrs in updates.items():
        clmsg = commit_map[commit]
        disp: List[Tuple[str, str]] = []
        for fltr in fltrs:
            tstr = fltr.as_string(omit_extinfo=True)
            via_msgid = fltr.lmsg.msgid if fltr.lmsg else ''
            via_url = ''
            if via_msgid:
                via_url = midmask % urllib.parse.quote_plus(via_msgid, safe='@')
            disp.append((tstr, via_url))
            flat.append((commit, fltr, _trailer_ignore_key(tstr, via_msgid)))
        sections.append((clmsg.subject, disp))

    buf = render_trailer_review(sections)
    # The kept trailers are applied by rewriting the current branch's commits,
    # so a branch switch while the editor is open would target the wrong series.
    edited = b4.edit_in_editor(
        buf, filehint='b4-trailers.COMMIT_EDITMSG', guard_branch=True
    )
    try:
        rejected_idx = parse_trailer_review(edited, sections)
    except ValueError as ex:
        logger.critical('CRITICAL: could not parse the trailer review: %s', ex)
        logger.critical('No changes were made.')
        sys.exit(1)

    if not rejected_idx:
        return updates

    new_ignores: Set[Tuple[str, str]] = set()
    new_updates: Dict[str, List['b4.LoreTrailer']] = dict()
    for idx, (commit, fltr, key) in enumerate(flat):
        if idx in rejected_idx:
            new_ignores.add(key)
            continue
        new_updates.setdefault(commit, list()).append(fltr)

    ignored_keys |= new_ignores
    save_trailer_ignores(ignored_keys)
    logger.info(
        'Ignoring %d trailer(s); recorded so they will not return.',
        len(new_ignores),
    )
    return new_updates


def update_trailers(cmdargs: argparse.Namespace) -> None:
    if not b4.can_network and not cmdargs.localmbox:
        logger.critical(
            'CRITICAL: To work in offline mode you have to pass a local mailbox.'
        )
        sys.exit(1)

    usercfg = b4.get_user_config()
    if 'name' not in usercfg or 'email' not in usercfg:
        logger.critical('CRITICAL: Please set your user.name and user.email')
        sys.exit(1)

    ignore_commits = None
    tracking = None
    cover = None
    msgid = None
    end = b4.git_revparse_obj('HEAD')
    limit_committer: Optional[str] = str(usercfg['email'])
    # If we are in an b4-prep branch, we start from the beginning of the series
    in_prep_branch = is_prep_branch()
    if in_prep_branch:
        # Don't limit by committer in a prep branch
        limit_committer = None
        start = get_series_start()
        if start is None:
            logger.critical('CRITICAL: Could not find the start of the series')
            sys.exit(1)
        cover, tracking = load_cover(strip_comments=True)
        if cmdargs.trailers_from:
            msgid = cmdargs.trailers_from
        else:
            msgid = tracking['series'].get('from-thread')
        strategy = get_cover_strategy()
        if strategy in {'commit', 'tip-commit'}:
            # We need to me sure we ignore the cover commit
            cover_commit = find_cover_commit()
            if cover_commit:
                ignore_commits = {cover_commit}

    elif cmdargs.since_commit:
        since_commit = b4.git_revparse_obj(cmdargs.since_commit)
        if since_commit:
            start = f'{since_commit}~1'
        else:
            logger.critical(
                'CRITICAL: Could not resolve %s to a git commit', cmdargs.since_commit
            )
            sys.exit(1)

    else:
        # Find the most recent commit where we're not the committer
        gitargs = [
            'log',
            '--perl-regexp',
            '--no-mailmap',
            f'--committer=^(?!.*<{limit_committer}>)',
            '--max-count=1',
            '--format=%H',
            '--since',
            cmdargs.since,
        ]

        lines = b4.git_get_command_lines(None, gitargs)
        if not lines:
            logger.critical(
                'CRITICAL: could not find any commits, try changing --since'
            )
            sys.exit(1)
        # Iterate through the commits we will consider and do some sanity checking
        first_considered = lines[0]
        logger.debug('First commit to consider: %s', first_considered)
        # Make sure this commit isn't HEAD
        if first_considered == end:
            logger.critical(
                'CRITICAL: the tip commit was not committed by you, refusing to continue'
            )
            sys.exit(1)
        start = first_considered

    # Do some sanity checking to makes sure that all commits between the start and the HEAD are:
    # 1. Single-parent commits
    # 2. Committed by the limit_committer
    gitargs = ['log', '--format=%H %ce %p', f'{start}..']
    lines = b4.git_get_command_lines(None, gitargs)
    if not lines:
        # Should never happen?
        logger.critical(
            'CRITICAL: could not find any commits between %s and HEAD.', start
        )
        sys.exit(1)
    first_to_update = end
    for line in lines:
        logger.debug('Considering commit line: %s', line)
        cparts = line.split()
        # If we have more than 3 parts, that means we found a commit with multiple parents
        commit, committer_email, parents = cparts[0], cparts[1], cparts[2:]
        if len(parents) != 1:
            logger.debug(
                'Commit %s has non-single parent, stopping: %s', commit, parents
            )
            break
        if committer_email != limit_committer and not in_prep_branch:
            logger.debug('Commit %s is not by %s, stopping', commit, committer_email)
            break
        first_to_update = commit
    logger.debug('Will use %s as the start of the range', first_to_update)
    start = b4.git_revparse_obj(f'{first_to_update}~1')

    if cmdargs.msgid or cmdargs.trailers_from:
        if cmdargs.trailers_from:
            # Compatibility with b4 overall retrieval tools
            cmdargs.msgid = cmdargs.trailers_from
        msgid = b4.get_msgid(cmdargs)

    logger.debug('Start of the range: %s', start)
    logger.debug('End of the range: %s', end)

    try:
        patches = b4.git_range_to_patches(
            None,
            start,
            end,
            ignore_commits=ignore_commits,
            limit_committer=limit_committer,
        )
        if cover:
            cmsg = EmailMessage()
            cmsg['Subject'] = f'[PATCH 0/{len(patches)}] cover'
            cmsg['Message-Id'] = b4.make_msgid()
            cmsg.set_payload('cover', 'us-ascii')
            patches.insert(0, ('', cmsg))
            rethread(patches)
    except RuntimeError as ex:
        logger.critical('CRITICAL: Failed to convert range to patches: %s', ex)
        sys.exit(1)

    logger.info('Finding code-review trailers for %s commits...', len(patches))
    bbox = b4.LoreMailbox()
    for commit, msg in patches:
        if commit:
            msg['Message-Id'] = f'<{commit}>'
            logger.debug('  %s', msg.get('Subject', '(no subject)'))
        bbox.add_message(msg)

    commit_map: Dict[str, b4.LoreMessage] = dict()
    by_patchid: Dict[str, str] = dict()
    for lmsg in bbox.series[1].patches:
        if lmsg is None or lmsg.git_patch_id is None:
            logger.debug(
                'Skipping None or empty patch-id in %s',
                lmsg.subject if lmsg else 'unknown message',
            )
            continue
        by_patchid[lmsg.git_patch_id] = lmsg.msgid
        commit_map[lmsg.msgid] = lmsg

    list_msgs = list()
    if tracking and b4.can_network:
        changeid = tracking['series'].get('change-id')
        logger.info('Checking change-id "%s"', changeid)
        query = f'"change-id: {changeid}"'
        smsgs = b4.get_pi_search_results(query, nocache=True)
        if smsgs is not None:
            list_msgs += smsgs

    if msgid or cmdargs.localmbox:
        if msgid:
            cmdargs.msgid = msgid
        try:
            msgid, tmsgs = b4.retrieve_messages(cmdargs)
        except LookupError as ex:
            logger.critical('CRITICAL: %s', ex)
            sys.exit(1)
        if tmsgs is not None:
            list_msgs += tmsgs

    if (
        cmdargs.fuzzy
        and not list_msgs
        and not msgid
        and not tracking
        and b4.can_network
    ):
        # We have no explicit thread to consult (e.g. running on a maintainer
        # tree branch without --trailers-from). Harvest any Link: trailers from
        # the commits and fetch those threads, so the matching below can find
        # the postings deterministically by message-id.
        harvest_msgids: Set[str] = set()
        for clmsg in commit_map.values():
            harvest_msgids.update(b4.get_link_msgids_from_lmsg(clmsg))
        if harvest_msgids:
            logger.info(
                'Fuzzy: harvesting %s Link: trailer(s) from the commits',
                len(harvest_msgids),
            )
            for hmsgid in harvest_msgids:
                hmsgs = b4.get_pi_thread_by_msgid(hmsgid)
                if hmsgs:
                    list_msgs += hmsgs

    mismatches: Set[Tuple[str, str, str, str]] = set()

    def _apply_followups(
        _llmsgs: List[b4.LoreMessage], _commit_lmsg: b4.LoreMessage
    ) -> None:
        for _llmsg in _llmsgs:
            _ltrailers, _lmismatches = _llmsg.get_trailers(
                sloppy=cmdargs.sloppytrailers
            )
            for _ltr in _lmismatches:
                mismatches.add(
                    (_ltr.name, _ltr.value, _llmsg.fromname, _llmsg.fromemail)
                )
            logger.debug(
                'Adding %s to %s',
                [x.as_string() for x in _ltrailers],
                _commit_lmsg.msgid,
            )
            _commit_lmsg.followup_trailers += _ltrailers

    parent_patches: Dict[str, b4.LoreMessage] = dict()
    patchid_map = b4.map_codereview_trailers(list_msgs, parent_patches=parent_patches)
    matched_patchids: Set[str] = set()
    # First pass: match by exact patch-id (the common, unambiguous case)
    for patchid, llmsgs in patchid_map.items():
        if patchid not in by_patchid:
            if not cmdargs.fuzzy:
                logger.debug(
                    'Skipping patch-id %s: not found in the current series', patchid
                )
                logger.debug('Ignoring follow-ups: %s', [x.subject for x in llmsgs])
            continue
        matched_patchids.add(patchid)
        _apply_followups(llmsgs, commit_map[by_patchid[patchid]])

    # Second pass (opt-in): for postings whose patch-id no longer matches a
    # local commit (e.g. the commit was edited since posting), fall back to
    # matching the parent patch by Link: message-id, then by subject.
    if cmdargs.fuzzy:
        by_link: Dict[str, str] = dict()
        by_subject: Dict[str, Optional[str]] = dict()
        for cmsgid, clmsg in commit_map.items():
            for link_msgid in b4.get_link_msgids_from_lmsg(clmsg):
                by_link[link_msgid] = cmsgid
            if clmsg.subject in by_subject:
                # Two local commits share a subject; refuse to guess.
                by_subject[clmsg.subject] = None
            else:
                by_subject[clmsg.subject] = cmsgid

        for patchid, llmsgs in patchid_map.items():
            if patchid in matched_patchids:
                continue
            parent = parent_patches.get(patchid)
            if parent is None:
                continue
            fcommit: Optional[str] = None
            method: Optional[str] = None
            if parent.msgid in by_link:
                fcommit = by_link[parent.msgid]
                method = 'Link: %s' % parent.msgid
            elif parent.subject in by_subject:
                sub_commit = by_subject[parent.subject]
                if sub_commit is None:
                    logger.debug(
                        'Not fuzzy-matching ambiguous subject: %s', parent.subject
                    )
                else:
                    fcommit = sub_commit
                    method = 'subject match'
            if not fcommit:
                logger.debug('No fuzzy match for: %s', parent.full_subject)
                continue
            matched_patchids.add(patchid)
            lmsg = commit_map[fcommit]
            logger.info('NOTE: fuzzy-matched trailers via %s', method)
            logger.info('      %s', lmsg.subject)
            _apply_followups(llmsgs, lmsg)

    if msgid or tracking:
        logger.debug('Will query by change-id')
        codereview_trailers = False
    else:
        codereview_trailers = True

    lser = bbox.get_series(
        sloppytrailers=cmdargs.sloppytrailers, codereview_trailers=codereview_trailers
    )
    if lser is None:
        logger.critical('CRITICAL: Unable to find series for %s', msgid)
        sys.exit(1)

    mismatches.update(lser.trailer_mismatches)
    config = b4.get_main_config()
    seen_froms = set()
    logger.info('---')

    # Trailers the user has previously chosen to reject; honoured on every
    # run, with or without -i, so a rejection sticks across rerolls.
    ignored_keys = load_trailer_ignores()

    updates: Dict[str, List[b4.LoreTrailer]] = dict()
    for lmsg in lser.patches[1:]:
        if not lmsg:
            continue
        if not lmsg.followup_trailers:
            logger.debug('No new follow-up trailers in: %s', lmsg.subject)
            continue
        logger.info('%s', lmsg.subject)

        commit = lmsg.msgid
        parts = b4.LoreMessage.get_body_parts(lmsg.body)
        midmask = str(config['midmask'])
        for fltr in lmsg.followup_trailers:
            if fltr not in parts[2]:
                rendered = fltr.as_string(omit_extinfo=True)
                via_msgid = fltr.lmsg.msgid if fltr.lmsg else ''
                if _trailer_ignore_key(rendered, via_msgid) in ignored_keys:
                    logger.debug('  - %s (previously ignored)', rendered)
                    continue
                if commit not in updates:
                    updates[commit] = list()
                updates[commit].append(fltr)
                if rendered in seen_froms:
                    continue
                seen_froms.add(rendered)
                if fltr.lmsg is not None:
                    source = midmask % urllib.parse.quote_plus(
                        fltr.lmsg.msgid, safe='@'
                    )
                logger.info('  + %s', rendered)
                logger.info('    via: %s', source)  # pyright: ignore[reportPossiblyUnboundVariable] # ty:ignore[possibly-unresolved-reference] # broken since 742e017c1b5b91d0e6fd6fca7decf73956b31487
            else:
                logger.debug('  . %s', fltr.as_string(omit_extinfo=True))

        # Check if we've applied mismatched trailers already
        if not cmdargs.sloppytrailers and mismatches:
            for mismatch in list(mismatches):
                if b4.LoreTrailer(name=mismatch[0], value=mismatch[1]) in parts[2]:
                    logger.debug('Removing already-applied mismatch %s', mismatch[0])
                    mismatches.remove(mismatch)

    if len(mismatches):
        logger.critical('---')
        logger.critical('NOTE: some trailers ignored due to from/email mismatches:')
        for tname, tvalue, fname, femail in mismatches:
            logger.critical('    ! Trailer: %s: %s', tname, tvalue)
            logger.critical('     Msg From: %s <%s>', fname, femail)
        logger.critical('NOTE: Rerun with -S to apply them anyway')

    if not updates:
        logger.info('No trailer updates found.')
        return

    if getattr(cmdargs, 'interactive', False):
        updates = interactive_trailer_review(updates, commit_map, config, ignored_keys)
        if not updates:
            logger.info('No trailer updates to apply.')
            return

    # Shrink the update range to start with the first commit we're actually modifying
    commits = [x[0] for x in patches]
    for commit in list(commits):
        if commit in updates:
            start = b4.git_revparse_obj(f'{commit}~1')
            logger.debug('Will update trailers starting from %s', start)
            break
        commits.pop(0)

    logger.critical('---')
    if not cmdargs.no_interactive and not getattr(cmdargs, 'interactive', False):
        resp = input(
            'Rewrite %d commit(s) to add these trailers? [y/N] ' % len(commits)
        )
        if resp.lower() not in {'y', 'yes'}:
            logger.info('Exiting without changes.')
            sys.exit(130)

    # Create the map of new messages
    edit_map: Dict[str, str] = {}
    for commit, newtrailers in updates.items():
        clmsg = commit_map[commit]
        logger.info('  %s', clmsg.subject)
        logger.debug('  commit: %s', commit)
        if len(newtrailers):
            clmsg.followup_trailers = newtrailers
        clmsg.fix_trailers()
        logger.debug('commit=%s, message=%s', commit, clmsg.message)
        edit_map[commit] = clmsg.message
    logger.info('---')
    logger.info('Updating trailers on %d commit(s).', len(edit_map))
    _rewrite_series_commits(
        edit_map=edit_map,
        start=start,
        end='HEAD',
        reflog_msg='b4: update trailers',
    )
    logger.info('Trailers updated.')


def get_addresses_from_cmd(
    cmdargs: List[str], msgbytes: bytes
) -> List[Tuple[str, str]]:
    if not cmdargs:
        return list()
    # Run this command from git toplevel
    topdir = b4.git_get_toplevel()
    ecode, out, err = b4._run_command(cmdargs, stdin=msgbytes, rundir=topdir)
    if ecode > 0:
        logger.critical('CRITICAL: Running %s failed:', ' '.join(cmdargs))
        logger.critical(err.decode(errors='ignore'))
        raise RuntimeError('Running command failed: %s' % ' '.join(cmdargs))
    addrs = out.strip().decode(errors='ignore')
    if not addrs:
        return list()
    return email.utils.getaddresses(addrs.split('\n'))


def get_series_range(
    start_commit: Optional[str] = None, usebranch: Optional[str] = None
) -> Tuple[str, str, str]:
    mybranch: Optional[str] = None
    if usebranch:
        mybranch = usebranch
    else:
        mybranch = b4.git_get_current_branch()
    if not start_commit:
        start_commit = get_series_start(usebranch=mybranch)
        if start_commit is None:
            logger.critical('CRITICAL: Could not find the start of the series')
            sys.exit(1)
    strategy = get_cover_strategy(usebranch=mybranch)
    if strategy == 'commit':
        gitargs = ['rev-parse', f'{start_commit}~1']
        lines = b4.git_get_command_lines(None, gitargs)
        base_commit = lines[0]
    else:
        base_commit = start_commit
    if strategy == 'tip-commit':
        cover_commit = find_cover_commit(usebranch=mybranch)
        end_commit = b4.git_revparse_obj(f'{cover_commit}~1')
    elif mybranch:
        end_commit = b4.git_revparse_obj(mybranch)
    else:
        logger.critical(
            'CRITICAL: Not currently on a branch, unable to determine end commit'
        )
        sys.exit(1)

    return base_commit, start_commit, end_commit


def get_series_details(
    start_commit: Optional[str] = None, usebranch: Optional[str] = None
) -> Tuple[str, str, str, List[str], str, str]:
    base_commit, start_commit, end_commit = get_series_range(start_commit, usebranch)
    gitargs = ['shortlog', f'{start_commit}..{end_commit}']
    _, shortlog = b4.git_run_command(None, gitargs)
    gitargs = ['diff', '--stat', f'{start_commit}..{end_commit}']
    _, diffstat = b4.git_run_command(None, gitargs)
    gitargs = ['log', '--oneline', f'{start_commit}..{end_commit}']
    _, _olout = b4.git_run_command(None, gitargs)
    oneline = _olout.rstrip().splitlines()
    return (
        base_commit,
        start_commit,
        end_commit,
        oneline,
        shortlog.rstrip(),
        diffstat.rstrip(),
    )


def get_base_changeid_from_tag(tagname: str) -> Tuple[str, str, str]:
    gitargs = ['cat-file', '-p', tagname]
    ecode, tagmsg = b4.git_run_command(None, gitargs)
    if ecode > 0:
        raise RuntimeError('No such tag: %s' % tagname)
    # junk the headers
    _junk, cover = tagmsg.split('\n\n', maxsplit=1)
    # Check that we have base-commit: in the body
    matches = re.search(r'^base-commit:\s*(.*)$', cover, flags=re.I | re.M)
    if not matches:
        raise RuntimeError('Tag %s does not contain base-commit info' % tagname)
    base_commit = matches.groups()[0]
    matches = re.search(r'^change-id:\s*(.*)$', cover, flags=re.I | re.M)
    if not matches:
        raise RuntimeError('Tag %s does not contain change-id info' % tagname)
    change_id = matches.groups()[0]
    return cover, base_commit, change_id


def make_msgid_tpt(change_id: str, revision: int, domain: Optional[str] = None) -> str:
    if not domain:
        usercfg = b4.get_user_config()
        myemail = usercfg.get('email')
        if isinstance(myemail, str):
            domain = re.sub(r'^[^@]*@', '', myemail)
        else:
            # Just use "b4" for the domain name (it doesn't need to be anything real)
            domain = 'b4'

    chunks = change_id.rsplit('-', maxsplit=1)
    stablepart = chunks[0]
    # Replace the change-id origin date with current date
    chunks = stablepart.split('-', maxsplit=1)
    if len(chunks) == 2 and len(chunks[0]) == 8:
        # If someone uses b4 in year 10000, look me up.
        stablepart = '%s-%s' % (datetime.date.today().strftime('%Y%m%d'), chunks[1])  # noqa: DTZ011

    # Message-IDs must not be predictable to avoid stuffing attacks
    randompart = uuid.uuid4().hex[:12]
    msgid_tpt = f'<{stablepart}-v{revision}-%s-{randompart}@{domain}>'
    return msgid_tpt


def _is_recipient_text(text: str) -> bool:
    # Parse with find_trailers(), as get_cover_dests() does for the whole
    # cover, so text is dropped only if its address is also sent to. Any
    # line left over is not part of the recipient and must not go with it.
    ltrs, others = b4.LoreMessage.find_trailers(text)
    # find_trailers() always reports the empty end of the text as a line
    if any(others) or len(ltrs) != 1:
        return False
    return ltrs[0].lname in ('to', 'cc') and ltrs[0].addr is not None


def get_cover_dests(
    cbody: str,
) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]], str]:
    htrs, cmsg, main_trailers, basement, sig = b4.LoreMessage.get_body_parts(
        cbody, force_patch_separator=True
    )
    # Earlier b4 versions could put recipients below the changelog. Find
    # those addresses too.
    all_trailers, _others = b4.LoreMessage.find_trailers(cbody)
    tos = list()
    ccs = list()
    seen = set()
    for trailer in all_trailers:
        # A Bcc trailer stays in the body, where b4 send finds and refuses
        # it; everything else that formats the series keeps working
        if trailer.lname not in ('to', 'cc') or trailer.addr is None:
            continue
        _realname, addr = trailer.addr
        if addr in seen:
            continue
        seen.add(addr)
        if trailer.lname == 'to':
            tos.append(trailer.addr)
        else:
            ccs.append(trailer.addr)
    main_trailers = [
        trailer
        for trailer in main_trailers
        if trailer.lname not in ('to', 'cc') or trailer.addr is None
    ]
    # Drop the To/Cc lines below the changelog as well, or they are sent
    # as text in the cover letter. Leave the rest of the notes intact.
    paras = list()
    for para in basement.split('\n\n'):
        plines = para.split('\n')
        lines = list()
        at = 0
        while at < len(plines):
            line = plines[at]
            if _is_recipient_text(line):
                at += 1
                continue
            # find_trailers() joins a name and an address wrapped onto the
            # next line, so the series is sent to that address: drop both
            # A blank line cannot be the name, so it is never part of one
            if (
                line.strip()
                and at + 1 < len(plines)
                and _is_recipient_text(f'{line}\n{plines[at + 1]}')
            ):
                at += 2
                continue
            lines.append(line)
            at += 1
        # Drop a paragraph that held only recipients
        if para.strip() and not any(line.strip() for line in lines):
            continue
        paras.append('\n'.join(lines))
    basement = '\n\n'.join(paras)
    cbody = b4.LoreMessage.rebuild_message(htrs, cmsg, main_trailers, basement, sig)
    return tos, ccs, cbody


def add_cover(
    csubject: b4.LoreSubject,
    msgid_tpt: str,
    patches: List[Tuple[str, EmailMessage]],
    cbody: str,
    datets: int,
    thread: bool = True,
    presubject: Optional[str] = None,
) -> None:
    fp = patches[0][1]
    cmsg = EmailMessage()
    cmsg.add_header('From', fp['From'])
    fpls = b4.LoreSubject(fp['Subject'], presubject=presubject)

    csubject.expected = fpls.expected
    csubject.counter = 0
    csubject.revision = fpls.revision
    cmsg.add_header(
        'Subject',
        csubject.get_rebuilt_subject(
            eprefixes=fpls.get_extra_prefixes(), presubject=presubject
        ),
    )
    cmsg.add_header('Date', email.utils.formatdate(datets, localtime=True))
    cmsg.add_header('Message-Id', msgid_tpt % str(0))

    cmsg.set_payload(cbody, charset='utf-8')
    cmsg.set_charset('utf-8')

    patches.insert(0, ('', cmsg))
    if thread:
        rethread(patches)


def mixin_cover(cbody: str, patches: List[Tuple[str, EmailMessage]]) -> None:
    msg = patches[0][1]
    pbody, _pcharset = b4.LoreMessage.get_payload(msg)
    pheaders, pmessage, ptrailers, pbasement, _psignature = (
        b4.LoreMessage.get_body_parts(pbody)
    )
    _cheaders, cmessage, ctrailers, cbasement, csignature = (
        b4.LoreMessage.get_body_parts(cbody, force_patch_separator=True)
    )
    nbparts = list()
    nmessage = cmessage.rstrip('\r\n') + '\n'

    for ctr in list(ctrailers):
        # We hide any trailers already present in the patch itself,
        # or To:/Cc: trailers, which we parse elsewhere
        if ctr in ptrailers or ctr.lname in ('to', 'cc'):
            ctrailers.remove(ctr)
    if ctrailers:
        if nmessage:
            nmessage += '\n'
        for ctr in ctrailers:
            nmessage += ctr.as_string() + '\n'

    if len(nmessage.strip()):
        nbparts.append(nmessage)

    # Sort the cover's basement sections into "notes" (changelogs and the
    # like, which stay above the diff) and the "utility" basement (base-commit,
    # change-id, prerequisites), which belongs at the very bottom. We can't key
    # off a single trailer: a custom prep-cover-template may drop or reorder any
    # of them (e.g. omit change-id but keep base-commit), so match the whole
    # family. But prose may also *mention* a trailer (e.g. a changelog noting
    # that prerequisite-change-id: entries were dropped), which matches too. The
    # genuine basement is always the LAST such section, so when several match we
    # keep only the last and leave the earlier ones in place as notes.
    sections = re.split(r'^---\n', cbasement, flags=re.M)
    basement_idx = None
    for idx, section in enumerate(sections):
        if re.search(b4.DIFFSTAT_RE, section):
            continue
        if BASEMENT_TRAILER_RE.search(section):
            basement_idx = idx

    utility = None
    for idx, section in enumerate(sections):
        if re.search(b4.DIFFSTAT_RE, section):
            # Skip this section (the cover's own shortlog/diffstat)
            continue
        if idx == basement_idx:
            # The genuine basement -- move it to the bottom
            utility = section
            continue
        nbparts.append(section.strip('\r\n') + '\n')

    nbparts.append(pbasement.rstrip('\r\n') + '\n\n')
    if utility is not None:
        nbparts.append(utility)

    newbasement = '---\n'.join(nbparts)

    pbody = b4.LoreMessage.rebuild_message(
        pheaders, pmessage, ptrailers, newbasement, csignature
    )
    msg.set_payload(pbody, charset='utf-8')
    # Check if the new body now has 8bit content and fix CTR
    if msg.get('Content-Transfer-Encoding') != '8bit' and not pbody.isascii():
        msg.replace_header('Content-Transfer-Encoding', '8bit')


def patch_body_is_misplaced(msg: EmailMessage) -> bool:
    """Detect a patch whose commit message body is empty but which carries prose
    below the '---' cutline.

    This is almost always a mistake: the author wrote the description into the
    cover letter (or as notes), and on a single-patch series mixin_cover() folds
    that text below the cut, where `git am` throws it away -- leaving a commit
    with nothing but a subject line. We treat the empty body *plus* leftover
    prose as the high-confidence signal; an empty body on its own (a trivial
    one-line patch) is a legitimate workflow we don't flag.
    """
    pbody, _pcharset = b4.LoreMessage.get_payload(msg)
    _gh, message, _tr, basement, _sig = b4.LoreMessage.get_body_parts(pbody)
    if message.strip():
        # The commit has a real message body, nothing to warn about.
        return False
    # No commit body. Sift the basement sections the same way mixin_cover() does:
    # skip the auto-generated diffstat/diff and the base-commit/change-id utility,
    # and see whether any genuine prose is left stranded below the cut.
    for section in re.split(r'^---\s*\n', basement, flags=re.M):
        if not section.strip():
            continue
        if re.search(b4.DIFFSTAT_RE, section) or re.search(b4.DIFF_RE, section):
            continue
        if BASEMENT_TRAILER_RE.search(section):
            continue
        # A bare trailer (e.g. a lone Signed-off-by) is not a misplaced
        # description, so only flag the section if it carries non-trailer prose.
        _trailers, others = b4.LoreMessage.find_trailers(section)
        if any(line.strip() for line in others):
            return True
    return False


def get_cover_subject_body(cover: str) -> Tuple[b4.LoreSubject, str]:
    clines = cover.splitlines()
    if len(clines) < 2 or len(clines[1].strip()) or not len(clines[0].strip()):
        csubject = '(no cover subject)'
        cbody = cover.strip()
    else:
        csubject = clines[0]
        cbody = '\n'.join(clines[2:]).strip()

    lsubject = b4.LoreSubject(csubject)
    return lsubject, cbody


def rethread(patches: List[Tuple[str, EmailMessage]]) -> None:
    refto = patches[0][1].get('message-id')
    if refto is not None:
        for _commit, msg in patches[1:]:
            msg.add_header('References', refto)
            msg.add_header('In-Reply-To', refto)


def get_prep_branch_as_patches(
    movefrom: bool = True,
    thread: bool = True,
    addtracking: bool = True,
    prefixes: Optional[List[str]] = None,
    usebranch: Optional[str] = None,
    expandprereqs: bool = True,
    force_cover: bool = False,
) -> Tuple[
    List[Tuple[str, str]], List[Tuple[str, str]], str, List[Tuple[str, EmailMessage]]
]:
    cover, tracking = load_cover(strip_comments=True, usebranch=usebranch)

    if prefixes is None:
        prefixes = list()
    prefixes.extend(tracking['series'].get('prefixes', list()))
    base_commit, start_commit, end_commit = get_series_range(usebranch=usebranch)
    change_id = tracking['series'].get('change-id')
    revision = tracking['series'].get('revision')
    assert isinstance(revision, int), (
        f'tracking series revision must be an int, got {type(revision).__name__}'
    )
    msgid_tpt = make_msgid_tpt(change_id, revision)
    seriests = int(time.time())

    mailfrom = None
    if movefrom:
        mailfrom = b4.get_mailfrom()

    strategy = get_cover_strategy()
    ignore_commits = None
    if strategy in {'commit', 'tip-commit'}:
        cover_commit = find_cover_commit(usebranch=usebranch)
        if cover_commit:
            ignore_commits = {cover_commit}

    csubject, cbody = get_cover_subject_body(cover)
    for cprefix in csubject.get_extra_prefixes(exclude=prefixes):
        prefixes.append(cprefix)

    presubject = tracking['series'].get('presubject', list())

    patches = b4.git_range_to_patches(
        None,
        start_commit,
        end_commit,
        revision=revision,
        prefixes=prefixes,
        msgid_tpt=msgid_tpt,
        seriests=seriests,
        mailfrom=mailfrom,
        ignore_commits=ignore_commits,
        presubject=presubject,
    )

    base_commit, _, _, _, shortlog, diffstat = get_series_details(
        start_commit=start_commit, usebranch=usebranch
    )

    config = b4.get_main_config()
    cover_template = DEFAULT_COVER_TEMPLATE
    if config.get('prep-cover-template'):
        # Try to load this template instead
        try:
            ctf = config['prep-cover-template']
            if not isinstance(ctf, str):
                logger.critical(
                    'ERROR: prep-cover-template must be a string, got %s',
                    type(ctf).__name__,
                )
                sys.exit(1)
            cover_template = b4.read_template(ctf)
        except OSError as ex:
            logger.critical(
                'ERROR: prep-cover-template says to use %s, but it cannot be read: %s',
                config['prep-cover-template'],
                ex,
            )
            sys.exit(2)
    prereqs = get_dependencies(tracking['series'].get('prerequisites', list()))
    prerequisites = ''
    seen_patch_ids = set()
    for prereq in prereqs:
        if prereq.startswith('patch-id:'):
            prerequisites += f'prerequisite-{prereq}\n'
            continue

        chunks = [x.strip() for x in prereq.split(':')]
        if prereq.startswith('base-commit:'):
            # Resolved by get_stated_base_commit() below
            continue

        spatches = list()
        if prereq.startswith('message-id'):
            prerequisites += f'prerequisite-{prereq}\n'
            if expandprereqs:
                msgid = chunks[1].strip('<>')
                lmbx = b4.get_series_by_msgid(msgid)
                if not lmbx:
                    logger.info('Nothing known about message-id: %s', msgid)
                    logger.info('Consider running --check-deps')
                    continue
                wantver = max(lmbx.series.keys())
                for lmsg in lmbx.series[wantver].patches:
                    if not lmsg:
                        continue
                    spatches.append(lmsg.get_am_message(add_trailers=False))

        if prereq.startswith('change-id:'):
            prerequisites += f'prerequisite-{prereq}\n'
            pcid = None
            if len(chunks) > 1:
                pcid = chunks[1]
            pver = chunks[-1]
            if expandprereqs and pcid and pver:
                tagname, prereq_revision = get_sent_tagname(pcid, SENT_TAG_PREFIX, pver)
                if prereq_revision is None:
                    logger.debug('No revision found for change-id %s, skipping', pcid)
                    continue
                logger.debug('Checking if we have a sent version')
                try:
                    _, _, ppatches = get_sent_tag_as_patches(
                        tagname, revision=prereq_revision, presubject=presubject
                    )
                    for _psha, ppatch in ppatches:
                        spatches.append(ppatch)
                except RuntimeError:
                    logger.debug(
                        'Nothing matched tagname=%s, checking remotely', tagname
                    )
                    lmbx = b4.get_series_by_change_id(pcid)
                    if not lmbx:
                        logger.info('Nothing known about change-id: %s', pcid)
                        logger.info('Consider running --check-deps')
                        continue
                    matches = re.search(r'^v?(\d+)', pver)
                    if matches:
                        wantver = int(matches.groups()[0])
                    else:
                        wantver = max(lmbx.series.keys())
                    for lmsg in lmbx.series[wantver].patches:
                        if not lmsg:
                            continue
                        spatches.append(lmsg.get_am_message(add_trailers=False))

        for spatch in spatches:
            diff = spatch.as_string(policy=b4.emlpolicy)
            ppid = b4.LoreMessage.get_patch_id(diff)
            if ppid:
                if ppid in seen_patch_ids:
                    logger.debug('Already included patchid: %s', ppid)
                logger.debug('Adding prerequisite-patch-id %s from %s', ppid, prereq)
                prerequisites += f'prerequisite-patch-id: {ppid}\n'
                seen_patch_ids.add(ppid)

    base_commit = get_stated_base_commit(usebranch=usebranch)

    # Like ${prerequisites}, ${base_tree} is a whole line or nothing, so a
    # series without a known tree doesn't get an empty footer
    base_tree = ''
    if (found_tree := get_base_tree(base_commit, usebranch=usebranch)) is not None:
        base_tree = ' '.join(['base-tree:', *filter(None, found_tree)]) + '\n'

    # Put together the cover letter
    tptvals = {
        'cover': cbody,
        'shortlog': shortlog,
        'diffstat': diffstat,
        'change_id': change_id,
        'base_commit': base_commit,
        'base_tree': base_tree,
        'prerequisites': prerequisites,
        'signature': b4.get_email_signature(),
    }
    if cover_template.find('${range_diff}') >= 0:
        if revision > 1:
            oldrev = revision - 1
            rangediff_template = DEFAULT_RANGEDIFF_TEMPLATE
            rd_tptvals = {
                'oldrev': oldrev,
            }
            range_diff = Template(rangediff_template.lstrip()).safe_substitute(
                rd_tptvals
            )
            _rdcmp = range_diff_compare(oldrev, execvp=False)
            if _rdcmp:
                range_diff += _rdcmp
            tptvals['range_diff'] = range_diff
        else:
            tptvals['range_diff'] = ''
    cover_letter = Template(cover_template.lstrip()).safe_substitute(tptvals)
    # Store tracking info in the header in a safe format, which should allow us to
    # fully restore our work from the already sent series.
    ztracking = gzip.compress(bytes(json.dumps(tracking), 'utf-8'))
    b4tracking = base64.b64encode(ztracking).decode()
    # A little trick for pretty wrapping
    wrapped = textwrap.wrap(
        'X-B4-Tracking: v=1; b=' + b4tracking, subsequent_indent=' ', width=75
    )
    thdata = ''.join(wrapped).replace('X-B4-Tracking: ', '')

    alltos, allccs, cbody = get_cover_dests(cover_letter)
    if len(patches) == 1 and not force_cover:
        mixin_cover(cbody, patches)
    else:
        add_cover(
            csubject,
            msgid_tpt,
            patches,
            cbody,
            seriests,
            thread=thread,
            presubject=presubject,
        )

    if addtracking:
        patches[0][1].add_header('X-B4-Tracking', thdata)

    # Add X-Change-ID header
    patches[0][1].add_header('X-Change-ID', change_id)

    samethread = str(config.get('send-same-thread', '')).lower()
    if samethread in {'yes', 'true', 'y', 'shallow'} and revision > 1:
        oldrev = revision - 1
        if samethread == 'shallow':
            oldrev = 1

        voldrev = f'v{oldrev}'
        try:
            oldmsgid = tracking['series']['history'][voldrev][-1]
            patches[0][1].add_header('In-Reply-To', f'<{oldmsgid}>')
            patches[0][1].add_header('References', f'<{oldmsgid}>')
        except (KeyError, IndexError):
            logger.debug('Could not find previous series msgid, skipping %s', voldrev)

    header = csubject.full_subject
    if prefixes:
        header = '[' + ', '.join(prefixes) + f'] {header}'
    tag_msg = f'{header}\n\n{cover_letter}'
    return alltos, allccs, tag_msg, patches


def get_sent_tag_as_patches(
    tagname: str,
    revision: int,
    presubject: Optional[str] = None,
    force_cover: bool = False,
) -> Tuple[
    List[Tuple[str, str]], List[Tuple[str, str]], List[Tuple[str, EmailMessage]]
]:
    cover, base_commit, change_id = get_base_changeid_from_tag(tagname)

    csubject, cbody = get_cover_subject_body(cover)
    cbody = cbody.strip() + '\n-- \n' + b4.get_email_signature()
    prefixes = ['RESEND'] + csubject.get_extra_prefixes(exclude=['RESEND'])
    msgid_tpt = make_msgid_tpt(change_id, revision)
    seriests = int(time.time())
    mailfrom = b4.get_mailfrom()

    patches = b4.git_range_to_patches(
        None,
        base_commit,
        tagname,
        revision=revision,
        prefixes=prefixes,
        msgid_tpt=msgid_tpt,
        seriests=seriests,
        mailfrom=mailfrom,
        presubject=presubject,
    )

    alltos, allccs, cbody = get_cover_dests(cbody)
    if len(patches) == 1 and not force_cover:
        mixin_cover(cbody, patches)
    else:
        add_cover(csubject, msgid_tpt, patches, cbody, seriests)

    return alltos, allccs, patches


def format_patch(output_dir: str) -> None:
    is_prep_branch(mustbe=True)
    try:
        _, _, _, patches = get_prep_branch_as_patches(
            thread=False, movefrom=False, addtracking=False
        )
    except RuntimeError as ex:
        logger.critical('CRITICAL: Failed to convert range to patches: %s', ex)
        sys.exit(1)

    logger.info('Writing %s messages into %s', len(patches), output_dir)
    pathlib.Path(output_dir).mkdir(parents=True, exist_ok=True)
    for _commit, msg in patches:
        if not msg:
            continue
        msg.policy = email.policy.EmailPolicy(utf8=True, cte_type='8bit')
        subject = msg.get('Subject', '')
        ls = b4.LoreSubject(subject)
        filen = '%s.patch' % ls.get_slug(sep='-', with_revision=True)
        with open(os.path.join(output_dir, filen), 'wb') as fh:
            fh.write(msg.as_bytes(unixfrom=True, policy=b4.emlpolicy))
            logger.info('  %s', filen)


def get_check_cmds() -> Tuple[List[str], List[str]]:
    config = b4.get_main_config()
    ppcmds: List[str] = list()
    scmds: List[str] = list()

    _cppcc = config.get('prep-perpatch-check-cmd')
    if isinstance(_cppcc, str):
        ppcmds.append(_cppcc)
    elif isinstance(_cppcc, list):
        ppcmds.extend(_cppcc)
    else:
        # Use recommended checkpatch defaults if we find checkpatch
        topdir = b4.git_get_toplevel()
        if topdir:
            checkpatch = os.path.join(topdir, 'scripts', 'checkpatch.pl')
            if os.access(checkpatch, os.X_OK):
                spell = '--codespell' if can_codespell else ''
                ppcmds = [
                    f'{checkpatch} -q --terse --no-summary --mailback --showfile {spell}'
                ]

    # TODO: support for a whole-series check command, (pytest, etc)
    return ppcmds, scmds


def check(cmdargs: argparse.Namespace) -> None:
    is_prep_branch(mustbe=True)
    ppcmds, _scmds = get_check_cmds()

    if not ppcmds:
        logger.critical('Not able to find checkpatch and no custom command defined.')
        sys.exit(1)

    try:
        _, _, _, patches = get_prep_branch_as_patches(expandprereqs=False)
    except RuntimeError as ex:
        logger.critical('CRITICAL: Failed to convert range to patches: %s', ex)
        sys.exit(1)

    logger.info('Checking patches using:')
    local_check_cmds = list()
    for ppcmdstr in ppcmds:
        logger.info('  %s', ppcmdstr)
        sp = shlex.shlex(ppcmdstr, posix=True)
        sp.whitespace_split = True
        local_check_cmds.append(list(sp))

    summary = {
        'success': 0,
        'warning': 0,
        'fail': 0,
    }
    logger.info('---')
    for commit, msg in patches:
        if not msg or not commit:
            continue
        report = list()
        for ppcmdargs in local_check_cmds:
            ckrep = b4.LoreMessage.run_local_check(
                ppcmdargs, commit, msg, nocache=cmdargs.nocache
            )
            if ckrep:
                report.extend(ckrep)

        if patch_body_is_misplaced(msg):
            report.append(
                (
                    'warning',
                    'Commit message body is empty, but there is text below the '
                    '"---" cutline; the description may belong in the commit message',
                )
            )

        lsubject = b4.LoreSubject(msg.get('Subject', ''))
        csubject = f'{commit[:12]}: {lsubject.subject}'
        worst = 'success'
        for flag, _status in report:
            if flag == 'warning':
                worst = 'warning'
                continue
            if flag == 'fail':
                worst = 'fail'
                break
        if worst == 'success':
            logger.info('%s %s', b4.CI_FLAGS_FANCY['success'], csubject)
            summary['success'] += 1
            continue
        logger.info('%s %s', b4.CI_FLAGS_FANCY[worst], csubject)
        for flag, status in report:
            summary[flag] += 1
            logger.info('  %s %s', b4.CI_FLAGS_FANCY[flag], status)
    logger.info('---')
    logger.info(
        'Success: %s, Warning: %s, Error: %s',
        summary['success'],
        summary['warning'],
        summary['fail'],
    )
    store_preflight_check('check')


def cmd_send(cmdargs: argparse.Namespace) -> None:
    if cmdargs.resume and (cmdargs.auth_new or cmdargs.auth_verify):
        logger.critical('--resume cannot be combined with web authentication')
        sys.exit(1)
    if cmdargs.auth_new:
        auth_new()
        return
    if cmdargs.auth_verify:
        auth_verify(cmdargs)
        return

    if cmdargs.resolve_uncertain and not cmdargs.resume:
        logger.critical('--resolve-uncertain requires --resume')
        sys.exit(1)
    if cmdargs.resume and any(
        (
            cmdargs.to,
            cmdargs.cc,
            cmdargs.bcc,
            cmdargs.resend,
            cmdargs.preview_to,
            cmdargs.reflect,
            cmdargs.send_web,
            cmdargs.no_sign,
            cmdargs.no_trailer_to_cc,
            cmdargs.not_me_too,
            cmdargs.force_cover_letter,
        )
    ):
        logger.critical(
            '--resume uses saved messages; recipient, signing and transport-mode options cannot be changed'
        )
        sys.exit(1)
    if cmdargs.resolve_uncertain and (cmdargs.dryrun or cmdargs.output_dir):
        logger.critical('Cannot resolve delivery status in a dry run')
        sys.exit(1)

    is_prep_branch(mustbe=True)
    _cover, tracking = load_cover(strip_comments=False)
    directory = series_directory(tracking['series']['change-id'])
    try:
        if cmdargs.resume:
            if not directory.exists():
                logger.info('No interrupted SMTP submission to resume for this series.')
                return
            with b4.lockfile_nb(str(directory / 'send.lock')):
                session = pending_session(directory)
                if session is None:
                    logger.info(
                        'No interrupted SMTP submission to resume for this series.'
                    )
                    return
                _resume_send(cmdargs, session)
            return
        # These deliver nothing that a saved submission could duplicate, so
        # they must not depend on it, or on it being readable at all.
        unrecorded = (
            cmdargs.dryrun
            or cmdargs.output_dir
            or cmdargs.reflect
            or cmdargs.preview_to
            or cmdargs.resend
        )
        if unrecorded:
            _cmd_send(cmdargs)
            return
        directory.parent.mkdir(mode=0o700, exist_ok=True)
        directory.mkdir(mode=0o700, exist_ok=True)
        with b4.lockfile_nb(str(directory / 'send.lock')):
            previous = pending_session(directory)
            if previous and not previous.untouched():
                raise RuntimeError(
                    'An unfinished submission exists; use b4 send --resume'
                )
            _cmd_send(cmdargs, directory, previous)
    except (RuntimeError, OSError, ValueError) as exc:
        logger.critical('CRITICAL: %s', exc)
        if _has_pending_send(directory):
            logger.critical('Send state: %s', directory)
            logger.critical(
                'To continue an interrupted SMTP submission, run: b4 send --resume'
            )
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info('Interrupted.')
        if _has_pending_send(directory):
            logger.info('Saved SMTP progress can be continued with b4 send --resume.')
        sys.exit(130)


def _has_pending_send(directory: pathlib.Path) -> bool:
    try:
        return pending_session(directory) is not None
    except RuntimeError:
        # Unreadable state is still something --resume will report on.
        return True


def _cover_hash(cover: str, tracking: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps([cover, tracking], sort_keys=True).encode()
    ).hexdigest()


def _send_source() -> Tuple[str, str, str, str]:
    branch = b4.git_get_current_branch()
    if branch is None:
        raise RuntimeError('Not currently on a branch, unable to send')
    cover, tracking = load_cover(strip_comments=False)
    fingerprint = _cover_hash(cover, tracking)
    head = b4.git_revparse_obj('HEAD')
    tree = b4.git_revparse_obj('HEAD^{tree}')
    if not head or not tree:
        raise RuntimeError('Cannot identify the submission commits')
    return branch, head, tree, fingerprint


def _check_send_source(state: State, finishing: bool = False) -> None:
    branch, head, tree, fingerprint = _send_source()
    allowed = {state.cover_hash}
    # Branch-description storage writes the cover and tracking separately.
    # Accept only the exact intermediate state of our saved reroll.
    if (
        finishing
        and state.partial_reroll_hash is not None
        and get_cover_strategy() == 'branch-description'
    ):
        allowed.add(state.partial_reroll_hash)
    if (
        b4.git_get_repo_status()
        or (branch, head, tree) != (state.branch, state.head, state.tree)
        or fingerprint not in allowed
    ):
        if finishing:
            raise RuntimeError(
                'All messages were accepted, but the branch or cover/tracking changed. '
                'Restore it and run b4 send --resume to complete bookkeeping without repeating delivery.'
            )
        raise RuntimeError(
            'The branch or cover/tracking changed since this submission was saved'
        )


def _finish_send(session: SendSession) -> None:
    state = session.state
    if not session.delivered() or state.in_flight is not None:
        raise RuntimeError('Cannot reroll an unfinished submission')
    if b4.git_get_current_branch() != state.branch:
        raise RuntimeError(
            f'All messages were accepted. Check out {state.branch} and run '
            'b4 send --resume to complete bookkeeping without repeating delivery.'
        )
    cover, tracking = load_cover(strip_comments=False)
    series = tracking['series']
    revision = f'v{state.revision}'
    recorded = series.get('history', {}).get(revision, [])
    if state.cover_message_id not in recorded:
        _check_send_source(state, finishing=True)
        if state.next_cover is None:
            state.next_cover, state.next_tracking = _reroll_cover(
                cover, tracking, state.cover_message_id
            )
            state.partial_reroll_hash = _cover_hash(state.next_cover.strip(), tracking)
            session.save()
        assert state.next_tracking is not None
        reroll(
            state.branch,
            state.tag_message,
            state.cover_message_id,
            cover_update=(state.next_cover, state.next_tracking),
        )
        _cover, tracking = load_cover(strip_comments=False)
        series = tracking['series']
    # The sent tag is not checked: it only serves --resend, and an older
    # send of this revision may have left one that we do not replace.
    if (
        series['change-id'] != state.change_id
        or state.cover_message_id not in series.get('history', {}).get(revision, [])
        or series['revision'] <= state.revision
    ):
        raise RuntimeError(
            'Delivery is complete, but sent-series bookkeeping is incomplete; no messages will be repeated on --resume'
        )
    state.finished = True
    session.save()
    # Reported before the record goes, as nothing else remembers them.
    refused = sorted({addr for message in state.messages for addr in message.refused})
    if refused:
        logger.warning(
            'WARNING: SMTP permanently refused these recipients, so they did not get the series:'
        )
        for addr in refused:
            logger.warning('         %s', addr)
    session.discard()
    logger.info(
        'All %d messages sent; sent-series bookkeeping completed.',
        len(state.messages),
    )


def _matching_excludes(addr: str, excludes: Set[str]) -> Set[str]:
    return {
        pattern.lower()
        for pattern in excludes
        if fnmatch.fnmatchcase(addr.lower(), pattern.lower())
    }


def _get_resume_smtp(
    session: SendSession, *, resolved_sent: bool = False
) -> b4.SMTPConnector:
    state = session.state
    excludes = b4.get_excluded_addrs()
    for index, message in enumerate(state.messages):
        if not message.pending() or (index == state.in_flight and resolved_sent):
            continue
        if any(
            _matching_excludes(addr, excludes).difference(
                state.bcc_overrides.get(addr.lower(), [])
            )
            for addr in message.recipients
        ):
            raise RuntimeError(
                'Saved recipients include an address now excluded by email-exclude; refusing to send'
            )
    smtp, _fromaddr = b4.get_smtp()
    if not isinstance(smtp, b4.SMTPConnector):
        raise RuntimeError(
            'Resuming requires an SMTP server, not a local sendmail command'
        )
    return smtp


def _send_with_retry(
    session: SendSession, smtp: b4.SMTPConnector, *, no_interactive: bool
) -> None:
    while True:
        try:
            session.send(smtp)
            return
        except RetryableSendError as exc:
            if no_interactive or not sys.stdin.isatty():
                raise
            logger.error('%s', exc)
            try:
                answer = input('Retry sending to the remaining recipients now? [y/N] ')
            except EOFError:
                answer = ''
            if answer.strip().lower() not in {'y', 'yes'}:
                raise
            smtp = _get_resume_smtp(session)


def _resume_send(cmdargs: argparse.Namespace, session: SendSession) -> None:
    state = session.state
    logger.info('Saved submission: <%s>', state.cover_message_id)
    pending = [index for index, msg in enumerate(state.messages) if msg.pending()]
    for index in pending:
        message = state.messages[index]
        logger.info('  %s', message.subject)
        b4.print_pretty_addrs([('', addr) for addr in message.pending()], '    Pending')
    if state.in_flight is not None:
        logger.warning(
            'Delivery is uncertain for <%s>', state.messages[state.in_flight].message_id
        )
    if cmdargs.dryrun or cmdargs.output_dir:
        for index in pending:
            # For reading, so not with the CRLF that goes on the wire
            data = session.message_bytes(index).replace(b'\r\n', b'\n')
            if cmdargs.output_dir:
                dest = pathlib.Path(cmdargs.output_dir)
                dest.mkdir(parents=True, exist_ok=True)
                slug = b4.LoreSubject(state.messages[index].subject).get_slug(
                    sep='-', with_revision=True
                )
                (dest / f'{slug}.eml').write_bytes(data)
            else:
                logger.info(
                    '    | %s', data.decode().rstrip().replace('\n', '\n    | ')
                )
        logger.info(
            'DRYRUN: %d messages have pending recipients; send state unchanged.',
            len(pending),
        )
        return
    if state.in_flight is not None and not cmdargs.resolve_uncertain:
        raise RuntimeError(
            'Verify the uncertain delivery before using --resume --resolve-uncertain=sent or =unsent'
        )
    if cmdargs.resolve_uncertain and state.in_flight is None:
        raise RuntimeError('There is no uncertain delivery to resolve')
    if session.delivered():
        _finish_send(session)
        return
    smtp = _get_resume_smtp(session, resolved_sent=cmdargs.resolve_uncertain == 'sent')
    if cmdargs.resolve_uncertain:
        logger.warning(
            'Recording the uncertain transaction as %s after confirmation.',
            cmdargs.resolve_uncertain,
        )
    logger.info('Only pending recipients will receive the original saved messages.')
    input('Press Enter to resume or Ctrl-C to abort')
    if cmdargs.resolve_uncertain:
        session.resolve(cmdargs.resolve_uncertain)
    _send_with_retry(session, smtp, no_interactive=cmdargs.no_interactive)
    _finish_send(session)


def _cmd_send(
    cmdargs: argparse.Namespace,
    directory: Optional[pathlib.Path] = None,
    previous: Optional[SendSession] = None,
) -> None:
    mybranch = b4.git_get_current_branch()
    if mybranch is None:
        logger.critical('CRITICAL: Not currently on a branch, unable to send')
        sys.exit(1)

    is_prep_branch(mustbe=True)

    config = b4.get_main_config()

    tag_msg = None
    cl_msgid = None
    _, tracking = load_cover(strip_comments=True)
    source = _send_source()
    if cmdargs.resend:
        if cmdargs.resend == 'latest':
            revstr = tracking['series']['revision'] - 1
        else:
            revstr = cmdargs.resend

        # Start with full change-id based tag name
        tagname, revision = get_sent_tagname(
            tracking['series']['change-id'], SENT_TAG_PREFIX, revstr
        )

        if revision is None:
            logger.critical('Could not figure out revision from %s', revstr)
            sys.exit(1)

        if not b4.git_revparse_tag(None, tagname):
            # Try initial branch-name only based version
            tagname, revision = get_sent_tagname(mybranch, SENT_TAG_PREFIX, revstr)
            if revision is None:
                logger.critical('Could not figure out revision from %s', revstr)
                sys.exit(1)

        presubject = tracking['series'].get('presubject', None)

        try:
            todests, ccdests, patches = get_sent_tag_as_patches(
                tagname,
                revision=revision,
                presubject=presubject,
                force_cover=cmdargs.force_cover_letter,
            )
        except RuntimeError as ex:
            logger.critical('CRITICAL: Failed to convert tag to patches: %s', ex)
            sys.exit(1)

        logger.info('Converted the tag to %s messages', len(patches))

    else:
        status = b4.git_get_repo_status()
        if len(status):
            logger.critical('CRITICAL: Repository contains uncommitted changes.')
            logger.critical('          Stash or commit them first.')
            sys.exit(1)

        if cmdargs.preview_to:
            prefixes = ['PREVIEW']
        else:
            prefixes = None

        try:
            todests, ccdests, tag_msg, patches = get_prep_branch_as_patches(
                prefixes=prefixes, force_cover=cmdargs.force_cover_letter
            )
        except RuntimeError as ex:
            logger.critical('CRITICAL: Failed to convert range to patches: %s', ex)
            sys.exit(1)

        logger.info('Converted the branch to %s messages', len(patches))

    usercfg = b4.get_user_config()
    myemail = str(usercfg.get('email', ''))

    seen: Set[str] = set()
    excludes: Set[str] = set()
    pccs: defaultdict[str, List[Tuple[str, str]]] = defaultdict(list)

    bccdests = list()

    if cmdargs.preview_to or cmdargs.no_trailer_to_cc:
        todests = list()
        ccdests = list()
    else:
        seen.update([x[1] for x in todests])
        seen.update([x[1] for x in ccdests])

    # Go through the messages to make to/cc headers
    for commit, msg in patches:
        if not msg:
            continue
        body, _ = b4.LoreMessage.get_payload(msg)
        btrs, _ = b4.LoreMessage.find_trailers(b4.DIFF_RE.split(body, maxsplit=1)[0])
        for btr in btrs:
            if btr.type != 'person':
                continue
            # Checked before the filters below, because any trailer we let
            # through would become a public Cc
            if btr.lname == 'bcc':
                logger.critical('CRITICAL: Bcc trailers are not supported.')
                logger.critical(
                    '          Please remove them and use --bcc or send-series-bcc configuration.'
                )
                sys.exit(1)
            if cmdargs.preview_to or cmdargs.no_trailer_to_cc:
                continue
            if btr.addr is None:
                logger.debug('Skipping trailer %s with no address', btr.lname)
                continue
            if btr.addr[1] in seen:
                continue
            if commit:
                cpccs = pccs[commit]
                if btr.addr not in cpccs:
                    cpccs.append(btr.addr)
                continue
            seen.add(btr.addr[1])
            if btr.lname == 'to':
                todests.append(btr.addr)
                continue
            ccdests.append(btr.addr)

    if not (cmdargs.preview_to or cmdargs.no_trailer_to_cc):
        excludes = b4.get_excluded_addrs()
        if cmdargs.not_me_too or b4.get_me_too_mode('send-me-too') != 'yes':
            excludes.add(myemail)

    tos: Set[str] = set()
    ccs: Set[str] = set()
    bccs: Set[str] = set()
    if cmdargs.preview_to:
        tos.update(cmdargs.preview_to)
    else:
        if cmdargs.to:
            tos.update(cmdargs.to)
        sto = config.get('send-series-to')
        if isinstance(sto, str) and sto:
            tos.add(sto)
        if cmdargs.cc:
            ccs.update(cmdargs.cc)
        scc = config.get('send-series-cc')
        if isinstance(scc, str) and scc:
            ccs.add(scc)
        if cmdargs.bcc:
            bccs.update(cmdargs.bcc)
        sbcc = config.get('send-series-bcc')
        if isinstance(sbcc, str) and sbcc:
            bccs.add(sbcc)
    if bccs:
        seen_bcc: Set[str] = set()
        for pair in email.utils.getaddresses(list(bccs)):
            if pair[1] in seen_bcc:
                continue
            seen_bcc.add(pair[1])
            bccdests.append(pair)
    if ccs:
        for pair in email.utils.getaddresses(list(ccs)):
            if pair[1] in seen:
                continue
            seen.add(pair[1])
            ccdests.append(pair)
    if tos:
        for pair in email.utils.getaddresses(list(tos)):
            if pair[1] in seen:
                continue
            seen.add(pair[1])
            todests.append(pair)

    allto = list()
    allcc = list()
    allbcc = list()

    if todests:
        allto = b4.cleanup_email_addrs(todests, excludes, None)
        logger.debug('allto: %s', allto)
    if ccdests:
        allcc = b4.cleanup_email_addrs(ccdests, excludes, None)
        logger.debug('allcc: %s', allcc)
    if bccdests:
        allbcc = b4.cleanup_email_addrs(bccdests, set(), None)
        logger.debug('allbcc: %s', allbcc)

    if not len(allto):
        # Move all cc's into the To field if there's nothing in "To"
        allto = list(allcc)
        allcc = list()

    if cmdargs.output_dir:
        cmdargs.dryrun = True
        logger.info('Will write out messages into %s', cmdargs.output_dir)
        pathlib.Path(cmdargs.output_dir).mkdir(parents=True, exist_ok=True)

    sconfig = b4.get_sendemail_config()
    endpoint = None
    if (
        not (sconfig.get('smtpserver') or sconfig.get('sendmailcmd'))
        or cmdargs.send_web
    ):
        endpoint = str(config.get('send-endpoint-web', ''))
        if not re.search(r'^https?://', endpoint):
            logger.debug('Endpoint does not start with https, ignoring: %s', endpoint)
            endpoint = None
        if not endpoint:
            # Use the default endpoint if we are in the kernel repo
            topdir = b4.git_get_toplevel()
            if topdir and os.path.exists(os.path.join(topdir, 'Kconfig')):
                logger.debug(
                    'No mail transport configured, will use the default web endpoint'
                )
                endpoint = DEFAULT_ENDPOINT

    # Cannot currently use endpoint with --preview-to
    if endpoint and cmdargs.preview_to:
        logger.critical('CRITICAL: cannot use the web endpoint with --preview-to')
        sys.exit(1)

    # Give the user the last opportunity to bail out
    if not cmdargs.dryrun:
        # Cc has been moved into To by now, and Bcc alone doesn't count:
        # a series must show who it was sent to
        if not len(allto):
            logger.critical('CRITICAL: Could not find any destination addresses')
            logger.critical('          try b4 prep --auto-to-cc or b4 send --to addr')
            sys.exit(1)

        if not cmdargs.resend:
            logger.debug('Running pre-flight checks')
            sinfo = get_info(usebranch=mybranch)
            pfchecks = {
                'needs-editing': True,
                'needs-checking': True,
                'needs-checking-deps': True,
                'needs-auto-to-cc': True,
                'misplaced-body': True,
                'base-not-in-tree': True,
            }
            _cppfc = config.get('prep-pre-flight-checks', 'enable-all')
            if not isinstance(_cppfc, str):
                logger.critical(
                    'CRITICAL: prep-pre-flight-checks must be a str, got %s',
                    type(_cppfc).__name__,
                )
                sys.exit(1)
            cfg_checks = [x.strip() for x in _cppfc.split(',')]
            if 'disable-all' in cfg_checks:
                logger.debug('Disabling all preflight checks')
                pfchecks = dict()
            else:
                for pfcheck in list(pfchecks.keys()):
                    if f'disable-{pfcheck}' in cfg_checks:
                        logger.debug('Disabling pre-flight check %s', pfcheck)
                        del pfchecks[pfcheck]
            base_tree_problem = ''
            if 'base-not-in-tree' in pfchecks:
                # Asks the remote, so it runs here and not in show-info.
                # No answer means no warning.
                checked = check_base_tree(usebranch=mybranch)
                if checked is not None and not checked[0]:
                    base_tree_problem = checked[2]
                sinfo['base-not-in-tree'] = bool(base_tree_problem)
            failing = False
            for pfcheck in pfchecks:
                pfdata = sinfo[pfcheck]
                if not isinstance(pfdata, bool):
                    logger.debug(
                        'Pre-flight check %s is not a boolean, got %s',
                        pfcheck,
                        type(pfdata).__name__,
                    )
                    continue
                pfchecks[pfcheck] = pfdata
                if pfdata and not failing:
                    failing = True
            if failing:
                logger.critical('---')
                logger.critical('Some pre-flight checks are failing:')
                for pfcheck, pffailing in pfchecks.items():
                    if not pffailing:
                        continue
                    if pfcheck == 'needs-editing':
                        logger.critical('  - Edit the cover   : b4 prep --edit-cover')
                    elif pfcheck == 'needs-checking':
                        logger.critical('  - Run local checks : b4 prep --check')
                    elif pfcheck == 'needs-checking-deps':
                        logger.critical('  - Run deps checks  : b4 prep --check-deps')
                    elif pfcheck == 'needs-auto-to-cc':
                        logger.critical('  - Run auto-to-cc   : b4 prep --auto-to-cc')
                    elif pfcheck == 'misplaced-body':
                        logger.critical(
                            '  - Empty commit body: text below "---" looks misplaced'
                        )
                    elif pfcheck == 'base-not-in-tree':
                        logger.critical('  - Base not in tree : %s', base_tree_problem)
                try:
                    logger.critical('---')
                    input(
                        'Press Enter to ignore and send anyway or Ctrl-C to abort and fix'
                    )
                except KeyboardInterrupt:
                    logger.info('')
                    sys.exit(130)

        logger.info('---')
        b4.print_pretty_addrs(allto, 'To')
        b4.print_pretty_addrs(allcc, 'Cc')
        b4.print_pretty_addrs(allbcc, 'Bcc')
        logger.info('---')
        for commit, msg in patches:
            if not msg:
                continue
            logger.info(
                '  %s',
                re.sub(r'\s+', ' ', b4.LoreMessage.clean_header(msg.get('Subject'))),
            )
            if commit in pccs:
                extracc = list()
                for pair in pccs[commit]:
                    if pair[1] not in seen:
                        extracc.append(pair)
                if extracc:
                    extracc = b4.cleanup_email_addrs(extracc, excludes, None)
                    if extracc:
                        b4.print_pretty_addrs(extracc, '    +Cc')

        logger.info('---')
        usercfg = b4.get_user_config()
        fromaddr = usercfg['email']
        logger.info('Ready to:')
        if endpoint:
            if cmdargs.reflect:
                logger.info(
                    '  - send the above messages to just %s (REFLECT MODE)', fromaddr
                )
            else:
                logger.info('  - send the above messages to actual recipients')
            logger.info('  - via web endpoint: %s', endpoint)
            if allbcc and not cmdargs.reflect:
                # A tree can name the endpoint in its .b4-config, and the
                # Bcc list is the one thing we post that is not public
                logger.info('  - the Bcc list is shared with this endpoint')
        else:
            if sconfig.get('from'):
                fromaddr = sconfig.get('from')
            if cmdargs.reflect:
                logger.info(
                    '  - send the above messages to just %s (REFLECT MODE)', fromaddr
                )
            elif cmdargs.preview_to:
                logger.info(
                    '  - send the above messages to the recipients listed (PREVIEW MODE)'
                )
            else:
                logger.info('  - send the above messages to actual listed recipients')
            logger.info('  - with envelope-from: %s', fromaddr)

            localcmd = b4.get_sendemail_localcmd()
            if localcmd:
                logger.info('  - via local command %s', localcmd)
                if cmdargs.reflect and sconfig.get('b4-really-reflect-via') != localcmd:
                    logger.critical('---')
                    logger.critical(
                        'CRITICAL: Cowardly refusing to reflect via %s.', localcmd
                    )
                    logger.critical(
                        '          There is no guarantee that this command will do the right thing'
                    )
                    logger.critical(
                        '          and will not send mail to actual addressees.'
                    )
                    logger.critical('---')
                    logger.critical(
                        'If you are ABSOLUTELY SURE that this command will do the right thing,'
                    )
                    logger.critical('add the following to the [sendemail] section:')
                    logger.critical('b4-really-reflect-via = %s', localcmd)
                    sys.exit(1)

            else:
                logger.info(
                    '  - via SMTP server %s',
                    str(sconfig.get('smtpserver', 'localhost')),
                )

        if not (cmdargs.reflect or cmdargs.resend or cmdargs.preview_to):
            logger.info('  - tag and reroll the series to the next revision')
        logger.info('')
        if cmdargs.reflect:
            logger.info('REFLECT MODE:')
            logger.info(
                '    The To: and Cc: headers will be fully populated, but the only'
            )
            logger.info(
                '    address given to the mail server for actual delivery will be'
            )
            logger.info('    %s', fromaddr)
            logger.info('')
            logger.info(
                '    Addresses in To: and Cc: headers will NOT receive this series.'
            )
            logger.info('')
        try:
            input('Press Enter to proceed or Ctrl-C to abort')
        except KeyboardInterrupt:
            logger.info('')
            sys.exit(130)

    # And now we go through each message to set addressees and send them off
    sign = True
    _csnps = str(config.get('send-no-patatt-sign', ''))
    if cmdargs.no_sign or _csnps.lower() in {'yes', 'true', 'y'}:
        sign = False

    send_msgs = list()
    for commit, msg in patches:
        if not msg:
            continue
        if not cl_msgid:
            cl_msgid = b4.LoreMessage.get_clean_msgid(msg)

        myto = list(allto)
        mycc = list(allcc)
        if msg['To']:
            myto += email.utils.getaddresses([msg['To']])
        if msg['Cc']:
            mycc += email.utils.getaddresses([msg['Cc']])

        # extend the global cc's with per-patch cc's, if any
        if commit and commit in pccs:
            # Remove any addresses already in seen
            for pair in pccs[commit]:
                if pair[1] not in seen:
                    mycc.append(pair)
        elif not commit and len(pccs):
            # the cover letter gets sent to folks with individual patch cc's
            _seen = set(seen)
            for _ccs in pccs.values():
                for pair in _ccs:
                    if pair[1] not in _seen:
                        mycc.append(pair)
                        _seen.add(pair[1])
        if mycc and not myto:
            # Move all Cc's into To when there's no To:
            myto = mycc
            mycc = list()
        if myto:
            logger.debug('myto: %s', myto)
            pto = b4.cleanup_email_addrs(myto, excludes, None)
            logger.debug('pto: %s', pto)
            if msg['To']:
                msg.replace_header('To', b4.format_addrs(pto))
            else:
                msg.add_header('To', b4.format_addrs(pto))
        if mycc:
            pcc = b4.cleanup_email_addrs(mycc, excludes, None)
            logger.debug('pcc: %s', pcc)
            if msg['Cc']:
                msg.replace_header('Cc', b4.format_addrs(pcc))
            else:
                msg.add_header('Cc', b4.format_addrs(pcc))

        send_msgs.append(msg)

    if cl_msgid is None:
        logger.critical(
            'CRITICAL: Unable to get a clean message-id for the cover letter'
        )
        sys.exit(1)

    send_bcc = [x[1] for x in allbcc]

    if endpoint:
        # Web endpoint always requires signing
        if not sign:
            logger.critical(
                'CRITICAL: Web endpoint will be used for sending, but signing is turned off'
            )
            logger.critical('          Please re-enable signing or use SMTP')
            sys.exit(1)

        smtp, sender = None, None
    else:
        try:
            smtp, sender = b4.get_smtp(dryrun=cmdargs.dryrun)
        except Exception as ex:
            logger.critical('Failed to configure the smtp connection:')
            logger.critical(ex)
            sys.exit(1)

    # Once the replacement can send, the old messages must not be resumable.
    if previous is not None:
        logger.info('Replacing a saved submission that reached nobody')
        previous.discard()
    if directory is not None and isinstance(smtp, b4.SMTPConnector):
        if tag_msg is None:
            raise RuntimeError(
                'Cannot save submission bookkeeping without a cover/tag message'
            )
        assert sender is not None
        branch, head, tree, cover_hash = source
        series = tracking['series']
        explicit_excludes = b4.get_excluded_addrs()
        state = State(
            change_id=series['change-id'],
            revision=series['revision'],
            branch=branch,
            head=head,
            tree=tree,
            cover_hash=cover_hash,
            tag_message=tag_msg,
            cover_message_id=cl_msgid,
            fromaddr=sender,
            messages=[],
            bcc_overrides={
                addr.lower(): sorted(matches)
                for addr in send_bcc
                if (matches := _matching_excludes(addr, explicit_excludes))
            },
        )
        # Before saving: --resume sends what was saved without this check.
        _check_send_source(state)
        prepared = b4.prepare_mail(send_msgs, bccaddrs=send_bcc, patatt_sign=sign)
        session = SendSession.prepare(directory / f'v{state.revision}', state, prepared)
        logger.info('Saved SMTP submission in %s', session.directory)
        _send_with_retry(session, smtp, no_interactive=cmdargs.no_interactive)
        _finish_send(session)
        return

    sent = b4.send_mail(
        smtp,
        send_msgs,
        fromaddr=sender,
        bccaddrs=send_bcc,
        patatt_sign=sign,
        dryrun=cmdargs.dryrun,
        output_dir=cmdargs.output_dir,
        web_endpoint=endpoint,
        reflect=cmdargs.reflect,
    )

    logger.info('---')
    if cmdargs.dryrun:
        logger.info('DRYRUN: Would have sent %s messages', len(send_msgs))
        return
    if not sent:
        logger.critical('CRITICAL: Was not able to send messages.')
        sys.exit(1)

    if cmdargs.reflect:
        logger.info('Reflected %s messages', sent)
        logger.debug('Not updating cover/tracking on reflect')
        return

    logger.info('Sent %s messages', sent)

    if cmdargs.resend:
        logger.debug('Not updating cover/tracking on resend')
        return
    if cmdargs.preview_to:
        logger.debug('Not updating cover/tracking on --preview-to')
        return

    if tag_msg is None:
        logger.critical(
            'CRITICAL: unable to get tag_msg from %s, not rerolling', mybranch
        )
        return

    reroll(mybranch, tag_msg, cl_msgid)


def get_sent_tagname(
    tagbase: str, tagprefix: str, revstr: Union[str, int]
) -> Tuple[str, Optional[int]]:
    revision = None
    match revstr:
        case int():
            revision = revstr
        case str():
            try:
                revision = int(revstr)
            except ValueError:
                matches = re.search(r'^v(\d+)$', revstr)
                if not matches:
                    # assume we got a full tag name, so try to find the revision there
                    matches = re.search(r'v(\d+)$', revstr)
                    if matches:
                        revision = int(matches.groups()[0])
                    return revstr.replace('refs/tags/', ''), revision
                revision = int(matches.groups()[0])

    if tagbase.startswith('b4/'):
        return f'{tagprefix}{tagbase[3:]}-v{revision}', revision
    return f'{tagprefix}{tagbase}-v{revision}', revision


def reroll(
    mybranch: str,
    tag_msg: str,
    msgid: str,
    tagprefix: str = SENT_TAG_PREFIX,
    *,
    cover_update: Optional[Tuple[str, Dict[str, Any]]] = None,
) -> None:
    # Remove signature
    chunks = tag_msg.rsplit('\n-- \n')
    if len(chunks) > 1:
        tag_msg = chunks[0] + '\n'

    cover, tracking = load_cover(strip_comments=True)
    revision = tracking['series']['revision']
    change_id = tracking['series']['change-id']

    tagname, revision = get_sent_tagname(change_id, tagprefix, revision)
    logger.debug('checking if we already have %s', tagname)
    topdir = b4.git_get_toplevel()
    if not b4.git_revparse_tag(None, tagname):
        strategy = get_cover_strategy()
        tagcommit = 'HEAD'
        try:
            if strategy == 'commit':
                base_commit, start_commit, end_commit = get_series_range(
                    usebranch=mybranch
                )
                with b4.git_temp_worktree(topdir, base_commit) as gwt:
                    logger.debug('Preparing a sparse worktree')
                    ecode, out = b4.git_run_command(
                        gwt,
                        [*b4.SCRATCH_GIT_OPTS, 'sparse-checkout', 'set'],
                        logstderr=True,
                    )
                    if ecode > 0:
                        logger.critical('Error running sparse-checkout set')
                        logger.critical(out)
                        raise RuntimeError
                    ecode, out = b4.git_run_command(
                        gwt, [*b4.SCRATCH_GIT_OPTS, 'checkout', '-f'], logstderr=True
                    )
                    if ecode > 0:
                        logger.critical('Error running checkout into sparse workdir')
                        logger.critical(out)
                        raise RuntimeError
                    # No SCRATCH_GIT_OPTS: the sent tag points at these commits,
                    # so the user's signing config stays in force.
                    gitargs = ['cherry-pick', f'{start_commit}..{end_commit}']
                    ecode, out = b4.git_run_command(gwt, gitargs, logstderr=True)
                    if ecode > 0:
                        # In theory, this shouldn't happen
                        logger.critical(
                            'Unable to cleanly apply series, see failure log below'
                        )
                        logger.critical('---')
                        logger.critical(out.strip())
                        logger.critical('---')
                        logger.critical('Not fetching into FETCH_HEAD')
                        raise RuntimeError
                    gitargs = ['rev-parse', 'HEAD']
                    ecode, out = b4.git_run_command(gwt, gitargs, logstderr=True)
                    if ecode > 0:
                        logger.critical('Unable to resolve FETCH_HEAD')
                        logger.critical(out.strip())
                        raise RuntimeError
                    tagcommit = out.strip()
                    gitargs = ['fetch', gwt]
                    ecode, out = b4.git_run_command(topdir, gitargs, logstderr=True)
                    if ecode > 0:
                        logger.critical('Unable to fetch from the worktree')
                        logger.critical(out.strip())
                        raise RuntimeError
            elif strategy == 'tip-commit':
                cover_commit = find_cover_commit()
                tagcommit = f'{cover_commit}~1'

            logger.info('Tagging %s', tagname)
            gitargs = ['tag', '-a', '-F', '-', tagname, tagcommit]
            ecode, out = b4.git_run_command(topdir, gitargs, stdin=tag_msg.encode())
            if ecode > 0:
                # Not a fatal error, complain about it and move on
                logger.info('Could not tag %s as %s:', tagcommit, tagname)
                logger.info(out)

        except RuntimeError as ex:
            logger.critical('Error tagging the revision: %s', ex)

    else:
        logger.info('NOTE: Tagname %s already exists', tagname)

    logger.info('Recording series message-id in cover letter tracking')
    if cover_update is None:
        cover, tracking = load_cover(strip_comments=False)
        cover_update = _reroll_cover(cover, tracking, msgid)
    new_cover, tracking = cover_update
    logger.info('Created new revision v%s', tracking['series']['revision'])
    logger.info('Updating cover letter with templated changelog entries.')
    store_cover(new_cover, tracking)


def _reroll_cover(
    cover: str, tracking: Dict[str, Any], msgid: str
) -> Tuple[str, Dict[str, Any]]:
    tracking = copy.deepcopy(tracking)
    revision = tracking['series']['revision']
    vrev = f'v{revision}'
    if 'history' not in tracking['series']:
        tracking['series']['history'] = dict()
    if vrev not in tracking['series']['history']:
        tracking['series']['history'][vrev] = list()
    tracking['series']['history'][vrev].append(msgid)

    oldrev = tracking['series']['revision']
    newrev = oldrev + 1
    tracking['series']['revision'] = newrev
    sections = cover.split('---\n')
    vrev = f'v{oldrev}'
    if 'history' in tracking['series'] and vrev in tracking['series']['history']:
        # Use the latest link we have
        config = b4.get_main_config()
        oldrev_link = config.get('linkmask') % tracking['series']['history'][vrev][-1]
    else:
        oldrev_link = 'EDITME (not found in tracking)'
    tptvals = {
        'oldrev': oldrev,
        'newrev': newrev,
        'oldrev_link': oldrev_link,
    }
    prepend = Template(DEFAULT_CHANGELOG_TEMPLATE.lstrip()).safe_substitute(tptvals)
    found = False
    new_sections = list()
    for section in sections:
        if re.search(r'^changes in v\d+', section, flags=re.I | re.M):
            # This is our section
            new_sections.append(prepend + section)
            found = True
        else:
            new_sections.append(section)
    if found:
        new_cover = '---\n'.join(new_sections)
    else:
        new_cover = cover + '\n\n---\n' + prepend

    return new_cover, tracking


def show_revision() -> None:
    is_prep_branch(mustbe=True)
    _cover, tracking = load_cover()
    ts = tracking['series']
    logger.info('v%s', ts.get('revision'))
    if 'history' in ts:
        config = b4.get_main_config()
        logger.info('---')
        for rn, links in ts['history'].items():
            for link in links:
                logger.info('  %s: %s', rn, config['linkmask'] % link)


def write_to_tar(
    bio_tar: tarfile.TarFile, name: str, mtime: int, bio_file: io.BytesIO
) -> None:
    tifo = tarfile.TarInfo(name)
    tuser = os.environ.get('USERNAME', 'user')
    tuid = os.getuid()
    tgid = os.getgid()
    tifo.uid = tuid
    tifo.gid = tgid
    tifo.uname = tuser
    tifo.gname = tuser
    tifo.mtime = mtime
    tifo.size = bio_file.tell()
    bio_file.seek(0)
    bio_tar.addfile(tifo, bio_file)


def get_prep_managed_branches(gitdir: Optional[str] = None) -> List[str]:
    lines = b4.git_get_command_lines(gitdir, ['show-ref', '--heads'])
    mybranches: List[str] = list()
    if not lines:
        logger.debug('Git show-ref returned no heads')
        return mybranches
    for line in lines:
        parts = line.split(maxsplit=1)
        if parts[1].startswith('refs/heads/b4/'):
            mybranches.append(parts[1].replace('refs/heads/', ''))
    return mybranches


def _cleanup_branch(branch: str) -> None:

    if not b4.git_branch_exists(None, branch):
        logger.error('ERROR: Not a known branch: %s', branch)
        return

    if not is_prep_branch(usebranch=branch):
        logger.error('ERROR: %s is not a prep-managed branch', branch)
        return

    base_commit, start_commit, end_commit = get_series_range(usebranch=branch)
    # start commit and end commit can't be the same
    if start_commit == end_commit:
        logger.error('ERROR: %s appears to be an empty branch', branch)
        return

    # Refuse to clean up the currently checked out branch
    curbranch = b4.git_get_current_branch()
    if curbranch == branch:
        logger.error('ERROR: %s is currently checked out, cannot cleanup', branch)
        return

    cover, tracking = load_cover(usebranch=branch)
    # Find all tags
    ts = tracking['series']
    tags = list()
    logger.info('\nWill archive and delete all of the following:')
    logger.info('---')
    logger.info('branch: %s', branch)
    if 'history' in ts:
        for rn in ts['history']:
            tagname, revision = get_sent_tagname(
                ts.get('change-id'), SENT_TAG_PREFIX, rn
            )
            tag_commit = b4.git_revparse_tag(None, tagname)
            if not tag_commit:
                tagname, revision = get_sent_tagname(branch, SENT_TAG_PREFIX, rn)
                tag_commit = b4.git_revparse_tag(None, tagname)
            if not tag_commit:
                logger.debug('No tag matching revision %s', revision)
                continue
            try:
                cover, base_commit, change_id = get_base_changeid_from_tag(tagname)
            except RuntimeError as ex:
                logger.debug('Could not get base-commit info from %s: %s', tagname, ex)
                continue

            logger.info(' tag: %s', tagname)
            tags.append((tagname, base_commit, tag_commit, revision, cover))
    logger.info('---')
    try:
        resp = None
        while resp is None:
            resp = input('Proceed? [y/s/q/N/?] ')
            if resp == '?':
                logger.info(
                    textwrap.dedent(
                        """
                    Possible answers:
                    y: cleanup the branch
                    s: show branch log
                    q or Ctrl-C: abort cleanup
                    n (default): do not cleanup this branch
                    ?: show this help message
                    """
                    )
                )
                resp = None
            elif resp in ('show', 's'):
                ecode, out = b4.git_run_command(
                    None,
                    [
                        'log',
                        '--patch',
                        '--color=always',
                        f'{start_commit}~..{end_commit}',
                    ],
                )
                if ecode > 0:
                    logger.critical(
                        'ERROR: unable to show git log between %s and %s',
                        start_commit,
                        end_commit,
                    )
                    sys.exit(130)
                logger.info(out)
                logger.info('')
                resp = None
            elif resp == 'q':
                sys.exit(130)
            elif resp != 'y':
                return

    except KeyboardInterrupt:
        logger.info('')
        sys.exit(130)

    tio = io.BytesIO()
    change_id = ts.get('change-id')
    deletes = list()

    with tarfile.open(fileobj=tio, mode='w:gz') as tfh:
        mnow = int(time.time())
        # Add cover
        ifh = io.BytesIO()
        ifh.write(cover.encode())
        write_to_tar(tfh, f'{change_id}/cover.txt', mnow, ifh)
        ifh.close()
        # Add tracking
        ifh = io.BytesIO()
        ifh.write(make_magic_json(tracking).encode())
        write_to_tar(tfh, f'{change_id}/tracking.js', mnow, ifh)
        ifh.close()
        # Add the current series
        logger.info('Archiving branch %s', branch)
        patches = b4.git_range_to_patches(None, start_commit, end_commit)
        ifh = io.BytesIO()
        b4.save_git_am_mbox([patch[1] for patch in patches], ifh)
        write_to_tar(tfh, f'{change_id}/patches.mbx', mnow, ifh)
        ifh.close()
        deletes.append(['branch', '--delete', '--force', branch])

        for tagname, base_commit, tag_commit, revision, cover in tags:
            logger.info('Archiving %s', tagname)
            # use tag date as mtime
            lines = b4.git_get_command_lines(
                None, ['log', '-1', '--format=%ct', tagname]
            )
            if not lines:
                logger.critical('Could not get tag date for %s', tagname)
                sys.exit(1)
            mtime = int(lines[0])
            ifh = io.BytesIO()
            ifh.write(cover.encode())
            write_to_tar(
                tfh,
                f'{change_id}/{SENT_TAG_PREFIX}patches-v{revision}.cover',
                mtime,
                ifh,
            )
            ifh.close()
            patches = b4.git_range_to_patches(None, base_commit, tag_commit)
            ifh = io.BytesIO()
            b4.save_git_am_mbox([patch[1] for patch in patches], ifh)
            write_to_tar(
                tfh, f'{change_id}/{SENT_TAG_PREFIX}patches-v{revision}.mbx', mtime, ifh
            )
            deletes.append(['tag', '--delete', tagname])

    # Write in data_dir
    datadir = b4.get_data_dir()
    archpath = os.path.join(datadir, 'prep-archived')
    pathlib.Path(archpath).mkdir(parents=True, exist_ok=True)
    tarpath = os.path.join(archpath, f'{change_id}.tar.gz')
    logger.info('Writing %s', tarpath)
    with open(tarpath, mode='wb') as tout:
        tout.write(tio.getvalue())
    logger.info('Cleaning up git refs')
    for gitargs in deletes:
        b4.git_run_command(None, gitargs)
    logger.info('---')
    logger.info('Wrote: %s', tarpath)


def _get_branch_latest_commit_age_days(branch: str) -> Optional[float]:
    """Return the age in days of the latest commit on *branch*, or None on error."""
    lines = b4.git_get_command_lines(None, ['log', '-1', '--format=%ct', branch])
    if not lines:
        return None
    try:
        commit_ts = int(lines[0])
    except ValueError:
        return None
    return (time.time() - commit_ts) / 86400


def cleanup_older_than(older_than_days: int) -> None:
    """Find prep-tracked branches whose latest commit exceeds *older_than_days* and clean them up.

    The currently checked-out branch is always skipped.  Each matching
    branch is passed to ``_cleanup_branch``, which prompts the user for
    confirmation before archiving and deleting it.
    """
    mybranches = get_prep_managed_branches(None)
    if not mybranches:
        logger.info('No b4-tracked branches found')
        sys.exit(0)

    curbranch = b4.git_get_current_branch()
    old_branches = []
    for branch in mybranches:
        if branch == curbranch:
            logger.debug('Skipping currently checked out branch: %s', branch)
            continue
        age = _get_branch_latest_commit_age_days(branch)
        if age is not None and age > older_than_days:
            old_branches.append(branch)
    if not old_branches:
        logger.info('No branches older than %d days found', older_than_days)
        return
    for branch in old_branches:
        _cleanup_branch(branch)


def cleanup(branches: List[str]) -> None:
    if not branches:
        # Show all b4-tracked branches
        mybranches = get_prep_managed_branches(None)
        if not len(mybranches):
            logger.info('No b4-tracked branches found')
            sys.exit(0)

        logger.info('Please specify branch:')
        for branch in mybranches:
            logger.info(' %s', branch)
        return

    for branch in branches:
        _cleanup_branch(branch)


def show_info(param: str) -> None:
    # is param a name of the branch?
    mybranch: Optional[str] = None
    if ':' in param:
        chunks = param.split(':')
        if len(chunks[0]):
            if b4.git_branch_exists(None, chunks[0]):
                mybranch = chunks[0]
            elif b4.git_branch_exists(None, f'b4/{chunks[0]}'):
                mybranch = f'b4/{chunks[0]}'
            else:
                logger.critical('No such branch: %s', chunks[0])
                sys.exit(1)
        else:
            mybranch = b4.git_get_current_branch()
        if not len(chunks[1]):
            getval = '_all'
        else:
            getval = chunks[1]
    elif b4.git_branch_exists(None, param):
        mybranch = param
        getval = '_all'
    else:
        mybranch = b4.git_get_current_branch()
        getval = param

    if mybranch is None:
        logger.critical('No branch specified and no current branch found')
        sys.exit(1)

    prep_info = get_info(usebranch=mybranch)
    if getval == '_all':
        for key, val in prep_info.items():
            if val is not None:
                print('%s: %s' % (key, val))
    elif getval in prep_info:
        print(prep_info[getval])
    else:
        logger.critical('No info about %s', getval)
        sys.exit(1)


def get_info(usebranch: str) -> Dict[str, Union[str, bool, None]]:
    is_prep_branch(mustbe=True, usebranch=usebranch)
    cover, tracking = load_cover(usebranch=usebranch)
    csubject, _ = get_cover_subject_body(cover)
    ts = tracking['series']
    base_commit, start_commit, end_commit, oneline, _shortlog, _diffstat = (
        get_series_details(usebranch=usebranch)
    )
    todests, ccdests, _, patches = get_prep_branch_as_patches(
        usebranch=usebranch, expandprereqs=False
    )
    prereqs = get_dependencies(tracking['series'].get('prerequisites', list()))
    tocmd, cccmd = get_auto_to_cc_cmds()
    ppcmds, scmds = get_check_cmds()
    pf_checks = get_preflight_checks(usebranch=usebranch)

    info = {
        # General information about this branch
        'branch': usebranch,
        'cover-subject': csubject.full_subject,
        'base-branch': ts.get('base-branch'),
        'base-commit': base_commit,
        'start-commit': start_commit,
        'end-commit': end_commit,
        'series-range': f'{start_commit}..{end_commit}',
        # General information about this branch status
        'prefixes': ' '.join(ts.get('prefixes', [])) or None,
        'change-id': ts.get('change-id'),
        'revision': ts.get('revision'),
        'cover-strategy': get_cover_strategy(usebranch=usebranch),
        # General information about this branch checks
        'needs-editing': b'EDITME' in b4.LoreMessage.get_msg_as_bytes(patches[0][1]),
        'needs-recipients': bool(not todests and not ccdests),
        'has-prerequisites': len(prereqs) > 0,
        'needs-auto-to-cc': None,
        'needs-checking': bool(ppcmds or scmds) and 'check' not in pf_checks,
        'needs-checking-deps': len(prereqs) > 0 and 'check-deps' not in pf_checks,
        'misplaced-body': any(
            patch_body_is_misplaced(msg) for _commit, msg in patches if msg
        ),
        'preflight-checks-failing': None,
    }
    info['needs-auto-to-cc'] = info['needs-recipients'] or (
        bool(tocmd or cccmd) and 'auto-to-cc' not in pf_checks
    )
    info['preflight-checks-failing'] = bool(
        info['needs-editing']
        or info['needs-auto-to-cc']
        or info['needs-checking']
        or info['needs-checking-deps']
        or info['misplaced-body']
    )

    # Add informations about the commits in this series
    #   `commit-<hash>`: stores the subject of each commit
    #   `series-<rev>`: stores the commit range for a particular revision
    for line in oneline:
        short, subject = line.split(maxsplit=1)
        info[f'commit-{short}'] = subject
    if 'history' in ts:
        for rn, links in reversed(ts['history'].items()):
            tagname, revision = get_sent_tagname(
                ts.get('change-id'), SENT_TAG_PREFIX, rn
            )
            tag_commit = b4.git_revparse_tag(None, tagname)
            if not tag_commit:
                logger.debug(
                    'No tag %s, trying with base branch name %s', tagname, usebranch
                )
                tagname, revision = get_sent_tagname(usebranch, SENT_TAG_PREFIX, rn)
                tag_commit = b4.git_revparse_tag(None, tagname)
            if not tag_commit:
                logger.debug('No tag matching revision %s', revision)
                continue
            try:
                cover, base_commit, _change_id = get_base_changeid_from_tag(tagname)
                info[f'series-{rn}'] = '%s..%s %s' % (
                    base_commit[:12],
                    tag_commit[:12],
                    links[0],
                )
            except RuntimeError as ex:
                logger.debug('Could not get base-commit info from %s: %s', tagname, ex)
    return info


def force_revision(forceto: int) -> None:
    cover, tracking = load_cover()
    tracking['series']['revision'] = forceto
    logger.info('Forced revision to v%s', forceto)
    store_cover(cover, tracking)


def range_diff_compare(
    compareto: int, execvp: bool = True, range_diff_opts: Optional[str] = None
) -> Union[str, None]:
    _, tracking = load_cover()
    # Try the new format first
    tagname, _ = get_sent_tagname(
        tracking['series']['change-id'], SENT_TAG_PREFIX, compareto
    )
    prev_end = b4.git_revparse_tag(None, tagname)
    if not prev_end:
        mybranch = b4.git_get_current_branch(None)
        if mybranch is None:
            logger.critical('CRITICAL: No current branch found')
            sys.exit(1)
        tagname, _ = get_sent_tagname(mybranch, SENT_TAG_PREFIX, compareto)
        prev_end = b4.git_revparse_tag(None, tagname)
    if not prev_end:
        logger.critical('CRITICAL: Could not rev-parse %s', tagname)
        sys.exit(1)
    try:
        _, base_commit, _ = get_base_changeid_from_tag(tagname)
    except RuntimeError as ex:
        logger.critical('CRITICAL: %s', str(ex))
        sys.exit(1)
    prev_start = base_commit
    curr_start = get_series_start()
    strategy = get_cover_strategy()
    if strategy == 'tip-commit':
        cover_commit = find_cover_commit()
        series_end = f'{cover_commit}~1'
    else:
        series_end = 'HEAD'

    gitargs = ['rev-parse', series_end]
    lines = b4.git_get_command_lines(None, gitargs)
    curr_end = lines[0]
    grdcmd = [
        'git',
        'range-diff',
        '%.12s..%.12s' % (prev_start, prev_end),
        '%.12s..%.12s' % (curr_start, curr_end),
    ]
    if range_diff_opts:
        sp = shlex.shlex(range_diff_opts, posix=True)
        sp.whitespace_split = True
        rd_opts = list(sp)
        grdcmd = grdcmd + rd_opts
    logger.debug('Running %s', ' '.join(grdcmd))
    if execvp:
        # We exec range-diff and let it take over
        os.execvp(grdcmd[0], grdcmd)
    else:
        ecode, out = b4.git_run_command(None, grdcmd[1:])
        if ecode:
            logger.critical('CRITICAL: Could not execute range-diff')
            sys.exit(1)
        else:
            return out


def get_auto_to_cc_cmds() -> Tuple[List[str], List[str]]:
    tocmdstr = None
    cccmdstr = None
    topdir = b4.git_get_toplevel()
    if not topdir:
        logger.debug('Not in a git repository, cannot get auto to/cc commands')
        return list(), list()
    # Use recommended tocmd and cccmd defaults if we find a get_maintainer.pl
    getm = os.path.join(topdir, 'scripts', 'get_maintainer.pl')
    config = b4.get_main_config()
    if config.get('send-auto-to-cmd'):
        tocmdstr = str(config.get('send-auto-to-cmd'))
    elif os.access(getm, os.X_OK):
        tocmdstr = f'{getm} --nogit --nogit-fallback --nogit-chief-penguins --norolestats --nol'
    if config.get('send-auto-cc-cmd'):
        cccmdstr = str(config.get('send-auto-cc-cmd'))
    elif os.access(getm, os.X_OK):
        cccmdstr = f'{getm} --nogit --nogit-fallback --nogit-chief-penguins --norolestats --nom'

    tocmd = list()
    cccmd = list()
    if tocmdstr:
        sp = shlex.shlex(tocmdstr, posix=True)
        sp.whitespace_split = True
        tocmd = list(sp)
    if cccmdstr:
        sp = shlex.shlex(cccmdstr, posix=True)
        sp.whitespace_split = True
        cccmd = list(sp)

    return tocmd, cccmd


def auto_to_cc() -> None:
    is_prep_branch(mustbe=True)
    config = b4.get_main_config()
    tocmd, cccmd = get_auto_to_cc_cmds()
    if tocmd:
        logger.info('Will collect To: addresses using %s', os.path.basename(tocmd[0]))
    if cccmd:
        logger.info('Will collect Cc: addresses using %s', os.path.basename(cccmd[0]))

    logger.debug('Getting addresses from cover letter')
    cover, tracking = load_cover(strip_comments=False)
    trailers, _others = b4.LoreMessage.find_trailers(cover)
    seen = set()
    for ltr in trailers:
        if not ltr.addr:
            continue
        seen.add(ltr.addr[1])
        logger.debug('added %s to seen', ltr.addr[1])

    extras = list()
    for tname, addrs in (
        ('To', config.get('send-series-to')),
        ('Cc', config.get('send-series-cc')),
    ):
        if not addrs or not isinstance(addrs, str):
            continue
        for pair in email.utils.getaddresses([addrs]):
            if pair[1] in seen:
                continue
            seen.add(pair[1])
            ltr = b4.LoreTrailer(name=tname, value=b4.format_addrs([pair]))
            if ltr.addr:
                logger.debug('added %s to seen', ltr.addr[1])
                extras.append(ltr)

    try:
        _, _, _, patches = get_prep_branch_as_patches()
    except RuntimeError:
        logger.info('No commits in branch')
        return

    logger.info('Collecting To/Cc addresses')
    # Go through the messages to make to/cc headers
    for commit, msg in patches:
        if not msg or not commit:
            continue

        logger.debug('Collecting from: %s', msg.get('subject'))
        msgbytes = msg.as_bytes(unixfrom=True)
        for tname, pairs in (
            ('To', get_addresses_from_cmd(tocmd, msgbytes)),
            ('Cc', get_addresses_from_cmd(cccmd, msgbytes)),
        ):
            for pair in pairs:
                if pair[1] not in seen:
                    seen.add(pair[1])
                    ltr = b4.LoreTrailer(name=tname, value=b4.format_addrs([pair]))
                    logger.debug('  => %s', ltr.as_string())
                    extras.append(ltr)

    if extras:
        # Make it a LoreMessage, so we can run a fix_trailers on it
        cmsg = EmailMessage()
        cmsg['Message-ID'] = b4.make_msgid()
        cmsg['Subject'] = 'Cover letter'
        cmsg.set_payload(cover, charset='utf-8')
        clm = b4.LoreMessage(cmsg)
        fallback_order = str(config.get('send-trailer-order', 'To,Cc,*'))
        clm.fix_trailers(
            force_patch_separator=True, extras=extras, fallback_order=fallback_order
        )
        logger.info('---')
        logger.info('You can trim/expand this list with: b4 prep --edit-cover')
        store_cover(clm.body, tracking)
    else:
        logger.info('No new addresses to add.')

    store_preflight_check('auto-to-cc')


def get_preflight_hash(usebranch: Optional[str] = None) -> str:
    global PFHASH_CACHE
    cachebranch = usebranch if usebranch is not None else '_current_'
    if cachebranch not in PFHASH_CACHE:
        _tos, _ccs, _tstr, patches = get_prep_branch_as_patches(
            movefrom=False,
            thread=False,
            addtracking=False,
            usebranch=usebranch,
            expandprereqs=False,
        )
        hashed = hashlib.sha1()
        for _commit, msg in patches:
            body, _charset = b4.LoreMessage.get_payload(msg)
            patchid = b4.LoreMessage.get_patch_id(body)
            hashed.update(f'{patchid}\n'.encode('utf-8'))

        PFHASH_CACHE[cachebranch] = hashed.hexdigest()

    return PFHASH_CACHE[cachebranch]


def get_preflight_checks(usebranch: Optional[str] = None) -> Dict[str, str]:
    pfhash = get_preflight_hash(usebranch=usebranch)
    cacheid = f'{pfhash}-pre-flight-checks'
    pf_checks = b4.get_cache(cacheid, suffix='checks', as_json=True)
    if pf_checks is None:
        pf_checks = dict()
    return pf_checks


def store_preflight_check(identity: str) -> None:
    pf_checks = get_preflight_checks()
    pf_checks[identity] = datetime.date.today().isoformat()  # noqa: DTZ011
    pfhash = get_preflight_hash()
    cacheid = f'{pfhash}-pre-flight-checks'
    b4.save_cache(pf_checks, cacheid, suffix='checks', is_json=True)


def set_prefixes(prefixes: List[str], additive: bool = False) -> None:
    cover, tracking = load_cover()
    old_prefixes = tracking['series'].get('prefixes', list())
    if len(prefixes) == 1 and not prefixes[0].strip():
        prefixes = list()
    if additive:
        new_prefixes = list(old_prefixes)
        for prefix in prefixes:
            if prefix.lower() not in [x.lower() for x in new_prefixes]:
                new_prefixes.append(prefix)
        tracking['series']['prefixes'] = new_prefixes
    else:
        new_prefixes = list(prefixes)

    tracking['series']['prefixes'] = new_prefixes
    if tracking['series']['prefixes'] != old_prefixes:
        store_cover(cover, tracking)
        if tracking['series']['prefixes']:
            logger.info('Updated extra prefixes to: %s', ' '.join(new_prefixes))
        else:
            logger.info('Removed all extra prefixes.')
    else:
        logger.info('No changes to extra prefixes.')


def _check_presubject(presubject: str) -> None:
    if presubject == '':
        return

    if presubject.startswith('[') and presubject.endswith(']'):
        return

    raise RuntimeError('The presubject must be enclosed with brackets. E.g: [mylist]')


def set_presubject(presubject: str) -> None:
    cover, tracking = load_cover()
    old_presubject = tracking['series'].get('presubject', None)
    tracking['series']['presubject'] = presubject
    if tracking['series']['presubject'] != old_presubject:
        store_cover(cover, tracking)
        if tracking['series']['presubject'] != '':
            logger.info('Updated pre-subject to: %s', presubject)
        else:
            logger.info('Removed pre-subject.')
    else:
        logger.info('No changes to the pre-subject.')


def cmd_prep(cmdargs: argparse.Namespace) -> None:
    status = b4.git_get_repo_status()
    if len(status):
        logger.critical('CRITICAL: Repository contains uncommitted changes.')
        logger.critical('          Stash or commit them first.')
        sys.exit(1)

    if cmdargs.claim is not None:
        return claim_prep_branch(
            cmdargs.claim or None, no_interactive=cmdargs.no_interactive
        )

    if cmdargs.reroll:
        msgid = cmdargs.reroll
        msgs = b4.get_pi_thread_by_msgid(msgid, onlymsgids={msgid}, nocache=True)
        mybranch = b4.git_get_current_branch(None)
        if not mybranch:
            logger.critical('CRITICAL: No current branch found')
            sys.exit(1)
        if msgs:
            for msg in msgs:
                if b4.LoreMessage.get_clean_msgid(msg) == msgid:
                    # Prepare annotated tag body from the cover letter
                    lsubject = b4.LoreSubject(str(msg.get('subject', '(no subject)')))
                    cbody, _ = b4.LoreMessage.get_payload(msg)
                    prefixes = lsubject.get_extra_prefixes()
                    if prefixes:
                        subject = '[%s] %s' % (' '.join(prefixes), lsubject.subject)
                    else:
                        subject = lsubject.subject
                    tag_msg = subject + '\n\n' + cbody
                    return reroll(mybranch, tag_msg, msgid)
        logger.critical('CRITICAL: could not retrieve %s', msgid)
        sys.exit(1)

    if cmdargs.show_revision:
        return show_revision()

    if cmdargs.show_info:
        return show_info(cmdargs.show_info)

    if cmdargs.cleanup_older_than is not None:
        return cleanup_older_than(cmdargs.cleanup_older_than)

    if cmdargs.cleanup is not None:
        return cleanup(cmdargs.cleanup)

    if cmdargs.format_patch:
        return format_patch(cmdargs.format_patch)

    if cmdargs.compare_to:
        range_diff_compare(cmdargs.compare_to, range_diff_opts=cmdargs.range_diff_opts)
        return

    if cmdargs.enroll_base and cmdargs.new_series_name:
        logger.critical(
            'CRITICAL: -n NEW_SERIES_NAME and -e [ENROLL_BASE] can not be used together.'
        )
        sys.exit(1)

    if cmdargs.enroll_base or cmdargs.new_series_name:
        if is_prep_branch() and not cmdargs.fork_point:
            # We only support this with the commit strategy
            strategy = get_cover_strategy()
            if strategy != 'commit':
                logger.critical(
                    'CRITICAL: This appears to already be a b4-prep managed branch.'
                )
                logger.critical(
                    '          Chaining series is only supported with the "commit" strategy.'
                )
                logger.critical(
                    '          Switch to a different branch or use the -f flag to continue.'
                )
                sys.exit(1)

            logger.critical(
                'IMPORTANT: This appears to already be a b4-prep managed branch.'
            )
            logger.critical(
                '           The new branch will be marked as depending on this series.'
            )
            logger.critical(
                '           Alternatively, switch to a different branch or use the -f flag.'
            )
            try:
                input('Press Enter to confirm or Ctrl-C to abort')
                logger.info('---')
            except KeyboardInterrupt:
                logger.info('')
                sys.exit(130)

        start_new_series(cmdargs)

    if cmdargs.force_revision:
        force_revision(cmdargs.force_revision)

    if cmdargs.set_prefixes:
        set_prefixes(cmdargs.set_prefixes)

    if cmdargs.add_prefixes:
        set_prefixes(cmdargs.add_prefixes, additive=True)

    if cmdargs.set_presubject is not None:
        _check_presubject(cmdargs.set_presubject)
        set_presubject(cmdargs.set_presubject)

    if cmdargs.auto_to_cc:
        auto_to_cc()

    if cmdargs.edit_cover:
        return edit_cover()

    if cmdargs.edit_deps:
        return edit_deps()

    if cmdargs.show_cover:
        return show_cover()

    if cmdargs.cover_from_file:
        return cover_from_file(cmdargs.cover_from_file)

    if cmdargs.show_deps:
        return show_deps()

    if cmdargs.deps_from_file:
        return deps_from_file(cmdargs.deps_from_file)

    if cmdargs.check_deps:
        return check_deps(cmdargs)

    if cmdargs.check:
        return check(cmdargs)


def cmd_trailers(cmdargs: argparse.Namespace) -> None:
    status = b4.git_get_repo_status()
    if len(status):
        logger.critical('CRITICAL: Repository contains uncommitted changes.')
        logger.critical('          Stash or commit them first.')
        sys.exit(1)

    if cmdargs.update or getattr(cmdargs, 'interactive', False):
        update_trailers(cmdargs)
