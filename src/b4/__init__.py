# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2020 by the Linux Foundation
import argparse
import copy
import datetime
import email.generator
import email.header
import email.parser
import email.policy
import email.quoprimime
import email.utils
import fcntl
import fnmatch
import hashlib
import io
import json
import logging
import mailbox
import os
import pathlib
import pwd
import random
import re
import shlex
import shutil
import smtplib
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import urllib.parse
from collections import defaultdict
from contextlib import contextmanager
from email import charset
from email.message import EmailMessage
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Callable,
    Collection,
    Dict,
    Generator,
    Iterable,
    Iterator,
    List,
    Literal,
    NoReturn,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypeVar,
    Union,
    overload,
)

import dkim  # pyright: ignore[reportMissingTypeStubs]
import dns.exception
import dns.resolver
import liblore.utils
import requests

import liblore
import patatt

ConfigDictT = Dict[str, Union[str, List[str], None]]
# One signature as patatt.validate_message() reports it:
# (result, identity, signtime, keysrc, keyalgo, errors)
PatattResult = Tuple[
    int, Optional[str], Optional[str], Optional[str], Optional[str], List[str]
]


charset.add_charset('utf-8', None)
# Policy we use for saving mail locally
# Quoted because email.policy.EmailPolicy is generic in typeshed stubs but not
# subscriptable at runtime on any current CPython.
emlpolicy: 'email.policy.EmailPolicy[EmailMessage]' = email.policy.EmailPolicy(
    utf8=True, cte_type='8bit', max_line_length=None, message_factory=EmailMessage
)

# Presence of these characters requires quoting of the name in the header
# adapted from email._parseaddr
qspecials = re.compile(r'[()<>@,:;.\"\[\]]')

# global setting allowing us to turn off networking
can_network: bool = True

__VERSION__: str = '0.17-dev'
PW_REST_API_VERSION = '1.2'


class AmConflictError(RuntimeError):
    def __init__(
        self,
        worktree_path: str,
        output: str,
        base_sha: str = '',
        extra_env: Optional[Dict[str, str]] = None,
    ):
        self.worktree_path = worktree_path
        self.output = output
        self.base_sha = base_sha
        # What the parked am ran with, so whoever finishes it runs the
        # remaining patches' hooks with the same variables.
        self.extra_env = extra_env
        super().__init__(output)


class LockHeldError(RuntimeError):
    """Raised when a non-blocking lock file is already held elsewhere."""


class LoreConfigError(RuntimeError):
    """Raised when git config has a liblore setting that liblore rejects.

    For example an ``allowupstream`` value that is not ``scheme://host``.
    Nothing can talk to lore until the user fixes it, so command-line
    tools print the message and exit.
    """


class RemoteBranchMissingError(LookupError):
    """A remote does not advertise the branch it was asked about."""


class BadCharsError(RuntimeError):
    """Raised when a message body contains suspicious unicode control chars.

    Callers decide how to react: command-line tools print :meth:`details`
    and exit, while interactive front-ends can show the same information
    and offer to continue.
    """

    def __init__(self, subject: str, line: str, at: int, char: str) -> None:
        self.subject = subject
        self.line = line
        self.at = at
        self.char = char
        import unicodedata

        self.charname = unicodedata.name(char, 'UNNAMED CHARACTER')
        super().__init__(
            'Suspicious unicode control character in "%s": %s (%s)'
            % (subject, self.charname, hex(ord(char)))
        )

    def details(self) -> List[str]:
        """Return the finding as a list of display lines."""
        return [
            'WARNING: Message contains suspicious unicode control characters!',
            '         Subject: %s' % self.subject,
            '            Line: %s' % self.line,
            '            ------%s^' % ('-' * self.at),
            '            Char: %s (%s)' % (self.charname, hex(ord(self.char))),
        ]


@contextmanager
def lockfile_nb(path: str) -> Generator[None, None, None]:
    """Hold an exclusive flock on *path* for the duration of the context.

    The lock is non-blocking: if another process (or another thread in
    this process) already holds it, LockHeldError is raised immediately.
    The kernel releases the lock when the holding process dies, so no
    stale-lock cleanup is ever needed. The lock file itself is left in
    place after use.
    """
    lockdir = os.path.dirname(path)
    if lockdir:
        os.makedirs(lockdir, exist_ok=True)
    fh = open(path, 'w')
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as ex:
            raise LockHeldError(f'Lock is held elsewhere: {path}') from ex
        yield
    finally:
        fh.close()


def _dkim_log_filter(record: logging.LogRecord) -> bool:
    # Hide all dkim logging output in normal operation by setting the level to
    # DEBUG. If debugging output has been enabled then prefix dkim logging
    # output to make its origin clear.
    record.levelno = logging.DEBUG
    record.levelname = 'DEBUG'
    record.msg = 'DKIM: ' + record.msg
    return True


logger: logging.Logger = logging.getLogger('b4')
dkimlogger = logger.getChild('dkim')
dkimlogger.addFilter(_dkim_log_filter)
# Route liblore logging through b4's logger so debug mode covers it
logging.getLogger('liblore').parent = logger


def fail_precondition(
    cmdargs: Optional[argparse.Namespace], reason: str, *details: str
) -> NoReturn:
    """Report an unmet precondition and exit non-zero.

    *reason* is a stable machine-readable slug, *details* are the
    human-readable lines.  In JSON mode the caller is a script, so emit the
    same information as a JSON object on stdout instead of log lines --
    otherwise the script sees an empty stdout and cannot tell a failure
    apart from "nothing matched".

    Shared between the machine-facing commands on purpose: a caller that
    drives more than one of them should not have to parse each one's
    failures differently.
    """
    if cmdargs is not None and getattr(cmdargs, 'json_output', False):
        print(json.dumps({'error': reason, 'message': ' '.join(details)}, indent=2))
    else:
        for line in details:
            logger.critical('%s', line)
    sys.exit(1)


def is_missing_thirdparty_module(ex: ImportError) -> bool:
    """Tell a missing optional dependency apart from a broken b4 import.

    Guards around optional extras catch ImportError so they can print an
    install hint, but that also catches b4's own import bugs (a stale
    ``from b4.x import name``), and an install hint for those hides the
    traceback that would point at the real problem.
    """
    if not isinstance(ex, ModuleNotFoundError) or not ex.name:
        return False
    return ex.name.split('.')[0] != 'b4'


HUNK_RE = re.compile(r'^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@')
FILENAME_RE = re.compile(r'^(---|\+\+\+) (\S+)')
DIFF_RE = re.compile(
    r'^(---.*\n\+\+\+|GIT binary patch|diff --git \w/\S+ \w/\S+)', flags=re.M | re.I
)
# Only a hash counts: a ref name such as 'next-20260101' means nothing in
# the recipient's tree, and matching loosely would pull an 'e' out of it.
BASE_COMMIT_RE = re.compile(r'^base-commit:\s*([\da-f]{7,64})\b', flags=re.M | re.I)
# Remote-tracking refs and tags that find_base() may search. git-bug keeps its
# database in commits under refs/bugs and refs/identities, and a fetch lands
# copies under refs/remotes/<remote>/; they carry fresh dates and never hold
# source. --exclude patterns are matched with the refs/remotes/ prefix already
# stripped, and only apply to the scope option that follows them.
BASE_SEARCH_REMOTES_AND_TAGS = [
    '--exclude=*/bugs/*',
    '--exclude=*/identities/*',
    '--remotes',
    '--tags',
]
# Symbolic bases for merging a series. They start with '_' so they read as
# markers rather than refs; a branch by one of these names would be shadowed.
MERGE_BASE_TAG = '_tag'
MERGE_BASE_SPECIFIED = '_specified'
MERGE_BASE_GUESS = '_guess'
MERGE_BASE_MARKERS = (MERGE_BASE_TAG, MERGE_BASE_SPECIFIED, MERGE_BASE_GUESS)
DIFFSTAT_RE = re.compile(r'^\s*\d+ file.*\d+ (insertion|deletion)', flags=re.M | re.I)
# Body lines that mboxrd escapes by adding one more '>'
MBOXRD_FROM_RE = re.compile(rb'^(>*From )', flags=re.M)

# Every status a tracked series can hold or be shown with.  All but the last
# are the ones the tracking TUI draws a symbol for; 'queued' and 'landed' are
# derived for display and never stored.  'archived' is set when a series is
# filed away and has no symbol because it is never shown.  ('taken' is absent
# on purpose -- schema v3 migrated it to 'accepted'.)
REVIEW_SERIES_STATUSES: Tuple[str, ...] = (
    'new',
    'reviewing',
    'replied',
    'waiting',
    'accepted',
    'partial',
    'queued',
    'snoozed',
    'thanked',
    'landed',
    'gone',
    'archived',
)

# What --status accepts.  Validating against this matters more than it looks:
# the listing is meant to be subtracted from a set of candidates, so a typo
# that quietly yielded an empty result would re-propose everything.
REVIEW_STATUS_CHOICES: Tuple[str, ...] = REVIEW_SERIES_STATUSES + ('all',)

ATT_PASS_SIMPLE = 'v'
ATT_FAIL_SIMPLE = 'x'
ATT_PASS_FANCY = '\033[32m\u2713\033[0m'
ATT_FAIL_FANCY = '\033[31m\u2717\033[0m'
# Valid with the key the message carries, but we have never seen it before
ATT_NEW_SIMPLE = '?'
ATT_NEW_FANCY = '\033[33m?\033[0m'

CI_FLAGS_SIMPLE = {
    'pending': '<?>',
    'success': '<S>',
    'warning': '<W>',
    'failure': '<F>',
}
CI_FLAGS_FANCY = {
    'pending': '\033[90m\u25cf\033[0m',
    'success': '\033[32m\u25cf\033[0m',
    'warning': '\033[31m\u25cf\033[0m',
    'fail': '\033[31;5m\u25cf\033[0m',
}

DEVSIG_HDR = 'X-Developer-Signature'
LOREADDR = 'https://lore.kernel.org'
LINKADDR = 'https://patch.msgid.link'

# Overrides for git commands b4 runs inside its own scratch worktrees. A fresh
# linked worktree has no per-worktree submodule clones, so a checkout or reset
# obeying submodule.recurse=true dies with "fatal: not a git repository:
# .../worktrees/<wt>/modules/<name>"; and unattended commit-creating commands
# must never gpg-sign -- signing hangs on a pinentry prompt no terminal will
# answer. Each override is inert where the other matters, so the one list
# serves every scratch-worktree git command. Commits that outlive the worktree
# are the exception and keep the user's signing config: the real apply in
# git_fetch_am_into_repo, the cherry-pick in ez.reroll(). Fetching *out of* a
# worktree takes nothing -- that one runs in the user's repo, not in the
# scratch, so the user's config still governs it.
SCRATCH_GIT_OPTS: List[str] = [
    '-c',
    'submodule.recurse=false',
    '-c',
    'commit.gpgsign=false',
]

DEFAULT_CONFIG: ConfigDictT = {
    'midmask': LOREADDR + '/all/%s',
    'linkmask': LINKADDR + '/%s',
    # You can override the format for the Link: trailer, e.g.
    # if you would rather use the Message-Id trailer. It takes the
    # message-id as the expansion for %s
    # linktrailermask = Message-ID: <%s>
    'listid-preference': '*.feeds.kernel.org,*.linux.dev,*.kernel.org,*',
    'save-maildirs': 'no',
    # off: do not bother checking attestation
    # check: print an attaboy when attestation is found
    # softfail: print a warning when no attestation found
    # hardfail: exit with an error when no attestation found
    'attestation-policy': 'softfail',
    # How many days before we consider attestation too old?
    'attestation-staleness-days': '30',
    # Should we check DKIM signatures if we don't find any other attestation?
    'attestation-check-dkim': 'yes',
    # Trust ed25519 keys on first use when no keyring has a key for the signer
    'attestation-tofu': 'yes',
    # You can specify your own resolvers instead of using the ones provided by your OS
    # This can be handy if you're on an internal network that interferes with DNS lookups
    'attestation-dns-resolvers': None,
    # We'll use the default gnupg homedir, unless you set it here
    'attestation-gnupghome': None,
    # Do you like simple or fancy checkmarks?
    'attestation-checkmarks': 'fancy',
    # How long to keep things in cache before expiring (minutes)?
    'cache-expire': '10',
    # Used when creating summaries for b4 ty
    'thanks-commit-url-mask': None,
    # Our own address on thank-you notes: yes adds it (same as
    # b4 ty --me-too), no keeps it if already there, never removes it
    'ty-me-too': 'never',
    # Git URL of the public repo used to verify that queued thank-yous
    # reference published (pushed and replicated) commits
    'thanks-check-repo': None,
    # Override the tree name used in thank-you messages
    'thanks-treename': None,
    # See thanks-pr-template.example
    'thanks-pr-template': None,
    # See thanks-am-template.example
    'thanks-am-template': None,
    # Do we record thanks for b4 am, shazam, and pr?
    'thanks-record': 'yes',
    # If this is not set, we'll use what we find in
    # git-config for gpg.program, and if that's not set,
    # we'll use "gpg" and hope for the better
    'gpgbin': None,
    # When sending mail, use this sendemail identity configuration
    'sendemail-identity': None,
    # How long to wait, in seconds, on an unresponsive SMTP server. Python's
    # smtplib blocks forever by default; 120 is what git-send-email ends up
    # with, since Net::SMTP applies that when git doesn't ask for anything.
    'smtp-timeout': '120',
    # Default target branch for review take flow
    'review-target-branch': None,
    # Default base commit pre-filled in the review take dialog
    'review-apply-base': None,
    # Remotes whose remote-tracking branches show which patches have landed
    'review-check-landed': None,
    # See review-reply-template.example
    'review-reply-template': None,
    # Do not patatt-sign outgoing review emails
    'review-no-patatt-sign': None,
    # Send to myself
    'send-me-too': 'yes',
    # Command whose stdout is used as the Message-Id for replies and notifications
    # (review replies, follow-up replies, and thank-you notes). Series patches sent
    # with "b4 prep/send" keep their templated message-ids and are not affected.
    'custom-msgid-cmd': None,
}

# Settings b4 no longer honours, mapped to what to do instead. Keys here must
# not appear in DEFAULT_CONFIG, or every run would warn about them.
DEPRECATED_CONFIG: Dict[str, str] = {
    'searchmask': (
        'searches now go to the configured public-inbox server directly, '
        'with automatic failover to its mirrors'
    ),
}

# This is where we store actual config
MAIN_CONFIG: ConfigDictT = dict()
# This is git-config user.*
USER_CONFIG: ConfigDictT = dict()
# This is git-config sendemail.*
SENDEMAIL_CONFIG: ConfigDictT = dict()

# Used for storing our requests session
REQSESSION: Optional[requests.Session] = None
LORENODE: Optional[liblore.LoreNode] = None
# Archive URLs that pasted message-ids came from, as msgid -> (midmask,
# switch).  See parse_msgid() and _try_url_server().
URL_SERVERS: Dict[str, Tuple[str, bool]] = dict()
# Indicates that we've cleaned cache already
_CACHE_CLEANED = False
# Patchwork API keys returned by git credential helpers, keyed by (url, user)
_PW_KEY_CACHE: Dict[Tuple[str, str], str] = dict()
# DNS answers for the life of the process (see _setup_dns_resolver)
_DNS_CACHE = dns.resolver.LRUCache()
# Used to track send-email alias replacements
ALIAS_INFO: Dict[str, Optional[Tuple[str, str]]] = dict()
# Used to track mailmap replacements
MAILMAP_INFO: Dict[str, Optional[Tuple[str, str]]] = dict()


def get_closest_known_reference(
    missing: str, references: Sequence[str], *known: Collection[str]
) -> Optional[str]:
    """Return the nearest References entry above *missing* found in *known*.

    A message that never reached the archive breaks the In-Reply-To chain,
    but the References header of a reply below it still lists the
    ancestors above the gap. When *missing* is not listed (mailers trim
    long References headers), we cannot tell where the gap is, so we
    return None rather than guess.
    """
    try:
        ancestors = references[: references.index(missing)]
    except ValueError:
        return None
    for refid in reversed(ancestors):
        if any(refid in msgids for msgids in known):
            return refid
    return None


class LoreMailbox:
    msgid_map: Dict[str, 'LoreMessage']
    series: Dict[int, 'LoreSeries']
    covers: Dict[int, 'LoreMessage']
    trailer_map: defaultdict[str, List['LoreMessage']]
    followups: List['LoreMessage']
    unknowns: List['LoreMessage']

    def __init__(self) -> None:
        self.msgid_map = dict()
        self.series = dict()
        self.covers = dict()
        self.trailer_map = defaultdict(list)
        self.followups = list()
        self.unknowns = list()

    def __repr__(self) -> str:
        out = list()
        for lser in self.series.values():
            out.append(str(lser))
        out.append('--- Followups ---')
        for lmsg in self.followups:
            out.append('  %s' % lmsg.full_subject)
        out.append('--- Unknowns ---')
        for lmsg in self.unknowns:
            out.append('  %s' % lmsg.full_subject)

        return '\n'.join(out)

    def partial_reroll(self, revision: int, sloppytrailers: bool) -> None:
        # Is it a partial reroll?
        # To qualify for a partial reroll:
        # 1. Needs to be version > 1
        # 2. Replies need to be to the exact X/N of the previous revision
        if revision <= 1:
            return
        pser = self.get_series(revision - 1, sloppytrailers=sloppytrailers)
        if pser is None:
            return
        # Are existing patches replies to previous revisions with the same counter?
        lser = self.series[revision]
        sane = True
        # TODO(https://github.com/astral-sh/ruff/pull/24458): remove this when ty understands conditional walrus.
        ppatch = None
        for patch in lser.patches:
            if patch is None:
                continue
            if (
                patch.in_reply_to is None
                or (ppatch := self.msgid_map.get(patch.in_reply_to)) is None
            ):
                logger.debug('Patch not sent as a reply-to')
                sane = False
                break
            found = False
            while True:
                if (
                    patch.counter == ppatch.counter
                    and patch.expected == ppatch.expected
                ):
                    logger.debug(
                        'Found a previous matching patch in v%s', ppatch.revision
                    )
                    found = True
                    break
                # Do we have another level up?
                # TODO(https://github.com/astral-sh/ruff/pull/24458): remove this when ty understands conditional walrus.
                npatch = None
                if (
                    ppatch.in_reply_to is None
                    or (npatch := self.msgid_map.get(ppatch.in_reply_to)) is None
                ):
                    break
                ppatch = npatch

            if not found:
                sane = False
                logger.debug(
                    'Patch not a reply to a patch with the same counter/expected (%s/%s != %s/%s)',
                    patch.counter,
                    patch.expected,
                    ppatch.counter,
                    ppatch.expected,
                )
                break

        if not sane:
            logger.debug('Not a sane partial reroll')
            return
        logger.info('Partial reroll detected, reconstituting from v%s', pser.revision)
        logger.debug('Reconstituting a partial reroll')
        at = 0
        for patch in lser.patches:
            pserpatch = pser.patches[at]
            if pserpatch is None:
                at += 1
                continue
            if patch is None:
                ppatch = copy.deepcopy(pserpatch)
                ppatch.revision = lser.revision
                ppatch.reroll_from_revision = pser.revision
                lser.patches[at] = ppatch
            else:
                patch.reroll_from_revision = lser.revision
            at += 1
        if None not in lser.patches[1:]:
            lser.complete = True
            lser.partial_reroll = True
            if lser.patches[0] is not None:
                lser.has_cover = True
            lser.subject = pser.subject
            logger.debug('Reconstituted successfully')

    def load_codereview_trailers(self, local_sufficient: bool = False) -> None:
        q = list()
        for lser in self.series.values():
            for lmsg in lser.patches:
                if lmsg is None:
                    continue
                if lmsg.git_patch_id:
                    q.append(f'patchid:{lmsg.git_patch_id}')

        if not q:
            return
        query = ' OR '.join(q)
        qmsgs = get_pi_search_results(
            query,
            message='Looking for additional code-review trailers on %s',
            local_sufficient=local_sufficient,
        )
        if not qmsgs:
            logger.debug('No matching code-review messages')
            return

        logger.debug('Retrieved %s matching code-review messages', len(qmsgs))
        patchid_map = map_codereview_trailers(
            qmsgs, ignore_msgids=set(self.msgid_map.keys())
        )
        for patchid, fmsgs in patchid_map.items():
            self.trailer_map[patchid].extend(fmsgs)

    def get_latest_revision(self) -> Optional[int]:
        if not len(self.series):
            return None
        # Use the latest revision
        revs = list(self.series.keys())
        # sort by date of each series.submission_date
        revs.sort(key=lambda r: self.series[r].submission_date or 0)
        return revs[-1]

    def _get_known_parent(
        self, lmsg: 'LoreMessage', references: Sequence[str]
    ) -> Optional['LoreMessage']:
        """Return the message *lmsg* replies to, stepping over a gap.

        *references* belongs to the follow-up whose trailers we collect.
        It lists the whole chain above that follow-up, so it can bridge
        any message in the chain that is missing from the archive, not
        only the follow-up's own parent.
        """
        if lmsg.in_reply_to is None:
            return None
        parent = self.msgid_map.get(lmsg.in_reply_to)
        if parent is not None:
            return parent
        refid = get_closest_known_reference(
            lmsg.in_reply_to, references, self.msgid_map
        )
        if refid is None:
            return None
        logger.debug('%s is not in the thread, using %s', lmsg.in_reply_to, refid)
        return self.msgid_map[refid]

    def get_series(
        self,
        revision: Optional[int] = None,
        sloppytrailers: bool = False,
        reroll: bool = True,
        codereview_trailers: bool = True,
        local_sufficient: bool = False,
    ) -> Optional['LoreSeries']:
        if revision is None:
            if not len(self.series):
                return None
            revision = self.get_latest_revision()
            if revision is None:
                return None

        lser = self.series.get(revision)
        if lser is None:
            return None

        # Is it empty?
        empty = True
        for lmsg in lser.patches:
            if lmsg is not None:
                empty = False
                break
        if empty:
            logger.critical('All patches in series v%s are missing.', lser.revision)
            return None

        if not lser.complete and reroll:
            self.partial_reroll(revision, sloppytrailers)

        # Grab our cover letter if we have one
        if (cover := self.covers.get(revision)) is not None:
            lser.add_patch(cover)
            lser.has_cover = True
        else:
            # Let's find the first patch with an in-reply-to and see if that
            # is our cover letter
            for member in lser.patches:
                if member is not None and member.in_reply_to is not None:
                    potential = self.msgid_map.get(member.in_reply_to)
                    if potential is None or potential.has_diff:
                        continue
                    # A diffstat marks the classic cover letter; a naked cover
                    # (no [PATCH 0/N], no diffstat) is only trusted when it's a
                    # same-author thread root.
                    if potential.has_diffstat or (
                        potential.in_reply_to is None
                        and not potential.reply
                        and potential.fromemail == member.fromemail
                    ):
                        # This is *probably* the cover letter
                        lser.patches[0] = potential
                        lser.has_cover = True
                        break

        if codereview_trailers and can_network:
            self.load_codereview_trailers(local_sufficient=local_sufficient)

        # Do we have any follow-ups?
        for fmsg in self.followups:
            logger.debug(
                'Analyzing follow-up: %s (%s)', fmsg.full_subject, fmsg.fromemail
            )
            # If there are no trailers in this one, ignore it
            if not len(fmsg.trailers):
                logger.debug('  no trailers found, skipping')
                continue
            # Go up through the follow-ups and tally up trailers until
            # we either run out of in-reply-tos, or we find a patch in
            # one of our series
            logger.debug('fmsg.in_reply_to=%s', fmsg.in_reply_to)
            pmsg: Optional['LoreMessage'] = None
            if fmsg.in_reply_to is None:
                # Check if there's something matching in References
                for refid in fmsg.references:
                    if (
                        refid != fmsg.msgid
                        and (pmsg := self.msgid_map.get(refid)) is not None
                    ):
                        logger.debug('Found a references entry %s in msgid_map', refid)
                        break
            else:
                pmsg = self._get_known_parent(fmsg, fmsg.references)
            if pmsg is None:
                # Can't find the message we're replying to here
                continue
            walked = {fmsg.msgid, pmsg.msgid}

            trailers, mismatches = fmsg.get_trailers(sloppy=sloppytrailers)
            own_trailers: List[LoreTrailer] = list()
            if pmsg.has_diff:
                _, _, own_trailers, _, _ = LoreMessage.get_body_parts(pmsg.body)
            for ltr in mismatches:
                if ltr in own_trailers:
                    # Already on the patch itself, so it's not new
                    # information from fmsg -- not a real mismatch.
                    logger.debug('  mismatch already exists on the patch, ignoring')
                    continue
                lser.trailer_mismatches.add(
                    (ltr.name, ltr.value, fmsg.fromname, fmsg.fromemail)
                )
            lvl = 1
            while True:
                logger.debug('%sParent: %s', ' ' * lvl, pmsg.full_subject)
                logger.debug('%sTrailers:', ' ' * lvl)
                for ltr in trailers:
                    logger.debug('%s%s: %s', ' ' * (lvl + 1), ltr.name, ltr.value)
                if pmsg.has_diff and not pmsg.reply:
                    # We found the patch for these trailers
                    if pmsg.revision != revision:
                        # add this into our trailer map to carry over trailers from
                        # previous revisions to current revision if patch id did
                        # not change
                        if pmsg.git_patch_id:
                            self.trailer_map[pmsg.git_patch_id].append(fmsg)
                    pmsg.add_followup_trailers(trailers)
                    break
                if not pmsg.reply:
                    # Could be a cover letter
                    pmsg.add_followup_trailers(trailers)
                    break
                nmsg = self._get_known_parent(pmsg, fmsg.references)
                if nmsg is not None:
                    # Bad message ids or a mangled References header can
                    # lead back to a message we have already walked
                    if nmsg.msgid in walked:
                        break
                    walked.add(nmsg.msgid)
                    lvl += 1
                    for pltr in pmsg.trailers:
                        pltr.lmsg = pmsg
                        trailers.append(pltr)
                    pmsg = nmsg
                    continue
                break

        # Carry over trailers from previous series if patch/metadata did not change
        logger.debug('Analyzing trailer_map (%s entries)', len(self.trailer_map))
        for lmsg in lser.patches:
            if lmsg is None or lmsg.git_patch_id is None:
                continue
            logger.debug(
                '  matching patch_id %s from: %s', lmsg.git_patch_id, lmsg.full_subject
            )
            _, _, own_trailers, _, _ = LoreMessage.get_body_parts(lmsg.body)
            for fmsg in self.trailer_map.get(lmsg.git_patch_id, ()):
                logger.debug('  matched: %s', fmsg.msgid)
                fltrs, fmis = fmsg.get_trailers(sloppy=sloppytrailers)
                for fltr in fltrs:
                    if fltr in lmsg.trailers:
                        logger.debug('  trailer already exists')
                        continue
                    if fltr in lmsg.followup_trailers:
                        logger.debug('  identical trailer received for this series')
                        continue
                    logger.debug(
                        '  carrying over the trailer to this series (may be duplicate)'
                    )
                    logger.debug('  %s', lmsg.full_subject)
                    logger.debug('    + %s', fltr.as_string())
                    if fltr.lmsg:
                        logger.debug('      via: %s', fltr.lmsg.msgid)
                    lmsg.followup_trailers.append(fltr)
                for fltr in fmis:
                    if fltr in own_trailers:
                        logger.debug('  mismatch already exists on the patch, ignoring')
                        continue
                    lser.trailer_mismatches.add(
                        (fltr.name, fltr.value, fmsg.fromname, fmsg.fromemail)
                    )

        return lser

    def add_message(self, msg: EmailMessage) -> None:
        msgid = LoreMessage.get_clean_msgid(msg)
        if msgid and msgid in self.msgid_map:
            logger.debug('Already have a message with this msgid, skipping %s', msgid)
            return

        lmsg = LoreMessage(msg)
        logger.debug('Looking at: %s', lmsg.full_subject)

        if msgid:
            self.msgid_map[lmsg.msgid] = lmsg
        logger.debug('            msgid: %s', lmsg.msgid)

        if (
            not lmsg.reply
            and lmsg.has_diff
            and not lmsg.lsubject.patch
            and lmsg.counters_inferred
            and lmsg.in_reply_to
            and (parent := self.msgid_map.get(lmsg.in_reply_to)) is not None
            and parent.has_diff
            and LoreMessage.get_diff_hash(lmsg.body)
            == LoreMessage.get_diff_hash(parent.body)
        ):
            # A maintainer's "applied" notice (e.g. akpm's mm-commits) quotes
            # the patch it replies to. Requiring an identical diff keeps any
            # reply that carries different code visible as a patch. Its trailer
            # block belongs to the quoted patch, so collect none from it.
            logger.debug('  quotes the parent patch verbatim, treating as reply')
            lmsg.reply = True

        if lmsg.reply:
            # We'll figure out where this belongs later
            logger.debug('  adding to followups')
            self.followups.append(lmsg)
            return

        if lmsg.counter == 0 and (not lmsg.counters_inferred or lmsg.has_diffstat):
            # Cover letter
            # Add it to covers -- we'll deal with them later
            logger.debug('  adding as v%s cover letter', lmsg.revision)
            self.covers[lmsg.revision] = lmsg
            return

        if lmsg.has_diff:
            if lmsg.revision not in self.series:
                if lmsg.revision_inferred and lmsg.in_reply_to:
                    # We have an inferred revision here.
                    # Do we have an upthread cover letter that specifies a revision?
                    irt = self.msgid_map.get(lmsg.in_reply_to)
                    if irt is not None and irt.has_diffstat and not irt.has_diff:
                        # Yes, this is very likely our cover letter
                        logger.debug('  fixed revision to v%s', irt.revision)
                        lmsg.revision = irt.revision
                    # alternatively, see if upthread is patch 1
                    elif (
                        lmsg.counter > 0
                        and irt is not None
                        and irt.has_diff
                        and irt.counter == 1
                    ):
                        logger.debug('  fixed revision to v%s', irt.revision)
                        lmsg.revision = irt.revision

            # Run our check again
            if lmsg.revision not in self.series:
                self.series[lmsg.revision] = LoreSeries(lmsg.revision, lmsg.expected)
                if len(self.series) > 1:
                    logger.debug('Found new series v%s', lmsg.revision)

            # Attempt to auto-number series from the same author who did not bother
            # to set v2, v3, etc. in the patch revision
            if (
                lmsg.counter == 1
                and lmsg.counters_inferred
                and not lmsg.reply
                and lmsg.lsubject.patch
                and not lmsg.lsubject.resend
            ):
                omsg = self.series[lmsg.revision].patches[lmsg.counter]
                if (
                    omsg is not None
                    and omsg.counters_inferred
                    and lmsg.fromemail == omsg.fromemail
                    and omsg.date < lmsg.date
                ):
                    lmsg.revision = len(self.series) + 1
                    self.series[lmsg.revision] = LoreSeries(
                        lmsg.revision, lmsg.expected
                    )
                    logger.info(
                        'Assuming new revision: v%s (%s)',
                        lmsg.revision,
                        lmsg.full_subject,
                    )
            logger.debug('  adding as patch')
            self.series[lmsg.revision].add_patch(lmsg)
            return

        logger.debug('  adding to unknowns')
        self.unknowns.append(lmsg)


class LoreSeries:
    revision: int
    expected: int
    patches: List[Optional['LoreMessage']]
    followups: List['LoreMessage']
    trailer_mismatches: Set[Tuple[str, str, str, str]]
    complete: bool = False
    has_cover: bool = False
    partial_reroll: bool = False
    subject: Optional[str] = None
    fromname: Optional[str] = None
    fromemail: Optional[str] = None
    _indexes: Optional[List[Tuple[str, str]]] = None
    base_commit: Optional[str] = None
    change_id: Optional[str] = None
    prereq_patch_ids: Optional[List[str]] = None
    # (https:// URL, branch or ''), from a base-tree: footer
    base_tree: Optional[Tuple[str, str]] = None
    _submission_date: Optional[datetime.datetime] = None

    def __init__(self, revision: int, expected: int) -> None:
        self.revision = revision
        self.expected = expected
        self.patches = [None] * (expected + 1)
        self.followups = list()
        self.trailer_mismatches = set()
        self.subject = '(untitled)'

    def __repr__(self) -> str:
        out = list()
        out.append('- Series: [v%s] %s' % (self.revision, self.subject))
        out.append('  author: %s <%s>' % (self.fromname, self.fromemail))
        out.append('  revision: %s' % self.revision)
        out.append('  expected: %s' % self.expected)
        out.append('  complete: %s' % self.complete)
        out.append('  has_cover: %s' % self.has_cover)
        out.append('  base_commit: %s' % self.base_commit)
        out.append('  change_id: %s' % self.change_id)
        out.append('  partial_reroll: %s' % self.partial_reroll)
        out.append('  patches:')
        for at, member in enumerate(self.patches):
            if member is not None:
                out.append('    [%s/%s] %s' % (at, self.expected, member.subject))
            else:
                out.append('    [%s/%s] MISSING' % (at, self.expected))

        return '\n'.join(out)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, LoreSeries):
            return NotImplemented
        # We are the same series if all patch-id's are exactly the same
        my_patchids: List[Optional[str]] = list()
        for patch in self.patches[1:]:
            if patch is not None:
                my_patchids.append(patch.git_patch_id)
        other_patchids: List[Optional[str]] = list()
        for patch in other.patches[1:]:
            if patch is not None:
                other_patchids.append(patch.git_patch_id)
        return my_patchids == other_patchids

    @property
    def fingerprint(self) -> str:
        parts: list[str] = [self.fromemail or '', str(self.revision)]
        for patch in self.patches[1:]:
            if patch is None:
                continue
            if patch.git_patch_id:
                parts.append(patch.git_patch_id)
            elif patch.has_diff:
                # Plain diffs without a "diff --git" header (e.g. `diff -u`
                # output from some senders) yield no git patch-id. Fall back to
                # a content hash of the diff so distinct series do not collapse
                # to sha256(fromemail:revision) and get mistaken for one another
                # (see bug 78c0fa1).
                parts.append(LoreMessage.get_patchwork_hash(patch.body))
        return hashlib.sha256(':'.join(parts).encode()).hexdigest()

    def get_patch_by_msgid(self, msgid: str) -> Optional['LoreMessage']:
        for lmsg in self.patches:
            if lmsg is not None and lmsg.msgid == msgid:
                return lmsg
        raise IndexError('No such patch in series')

    def add_patch(self, lmsg: 'LoreMessage') -> None:
        while len(self.patches) < lmsg.expected + 1:
            self.patches.append(None)
        self.expected = lmsg.expected
        omsg = self.patches[lmsg.counter]
        if omsg is not None and omsg.msgid == lmsg.msgid:
            # The same message again: LoreMailbox.get_series() adds the
            # cover letter every time it runs. Treating it as a second
            # message would push it over the patch in the next slot.
            return
        if omsg is not None:
            # Okay, strange, is the one in there a reply?
            logger.warning(
                'WARNING: duplicate messages found at index %s', lmsg.counter
            )
            logger.warning('   Subject 1: %s', lmsg.subject)
            logger.warning('   Subject 2: %s', omsg.subject)
            if omsg.reply or (omsg.counters_inferred and not lmsg.counters_inferred):
                # Replace that one with this one
                logger.warning('  2 is a reply... replacing existing: %s', omsg.subject)
                self.patches[lmsg.counter] = lmsg
            else:
                logger.warning('  2 is not a reply... assume additional patch')
                self.patches.append(None)
                self.expected = self.expected + 1
                self.patches[lmsg.counter] = lmsg
                self.patches[lmsg.counter + 1] = omsg
        else:
            self.patches[lmsg.counter] = lmsg
        self.complete = None not in self.patches[1:]

        if lmsg.counter < 2:
            # Cover letter or first patch
            if not self.base_commit and '\nbase-commit:' in lmsg.body:
                matches = BASE_COMMIT_RE.search(lmsg.body)
                if matches:
                    self.base_commit = matches.groups()[0]
            if not self.change_id and '\nchange-id:' in lmsg.body:
                matches = re.search(
                    r'^change-id:\s+(\S+)', lmsg.body, flags=re.I | re.M
                )
                if matches:
                    self.change_id = matches.groups()[0]
            if not self.base_tree and '\nbase-tree:' in lmsg.body:
                # Only https:// and git://: the URL may end up in a command
                # we suggest, so no ext::, ssh or local paths
                matches = re.search(
                    r'^base-tree:[ \t]+((?:https|git)://\S+)(?:[ \t]+(\S+))?[ \t]*$',
                    lmsg.body,
                    flags=re.I | re.M,
                )
                if matches:
                    self.base_tree = (matches.group(1), matches.group(2) or '')
            if not self.prereq_patch_ids and '\nprerequisite-patch-id:' in lmsg.body:
                self.prereq_patch_ids = re.findall(
                    r'^prerequisite-patch-id:\s+(\S+)', lmsg.body, flags=re.I | re.M
                )

            if self.patches[0] is not None:
                self.subject = self.patches[0].subject
                self.fromname = self.patches[0].fromname
                self.fromemail = self.patches[0].fromemail
            elif self.patches[1] is not None:
                self.subject = self.patches[1].subject
                self.fromname = self.patches[1].fromname
                self.fromemail = self.patches[1].fromemail

    @staticmethod
    def rewrite_subject_counter(msg: EmailMessage, counter: int, expected: int) -> None:
        """Rewrite the [PATCH n/m] in a message's subject, preserving extra prefixes."""
        lsubj = LoreSubject(msg.get('Subject', ''))
        extra_pfx = lsubj.get_extra_prefixes(exclude=['patch'])
        parts = ['PATCH'] + extra_pfx
        if lsubj.revision > 1:
            parts.append(f'v{lsubj.revision}')
        cstr = str(counter).zfill(len(str(expected)))
        parts.append(f'{cstr}/{expected}')
        new_subject = f'[{" ".join(parts)}] {lsubj.subject}'
        del msg['Subject']
        msg['Subject'] = new_subject

    @staticmethod
    def identify_cover_letter(
        all_msgs: List[EmailMessage], msgids: List[str]
    ) -> Tuple[Optional[str], List[EmailMessage]]:
        """Identify the cover letter and patch messages among the user-specified msgids.

        Scans the messages matching the given msgids for one with an explicit
        [PATCH 0/N] subject (the cover letter). All other matching messages
        are returned as patches, in the order they appear in msgids.

        Returns (cover_msgid_or_None, ordered_patch_messages).
        """
        msg_by_id: Dict[str, EmailMessage] = {}
        for msg in all_msgs:
            c_msgid = LoreMessage.get_clean_msgid(msg)
            if c_msgid:
                msg_by_id[c_msgid] = msg

        cover_msgid: Optional[str] = None
        patch_msgs: List[EmailMessage] = []

        for msgid in msgids:
            found_msg = msg_by_id.get(msgid)
            if found_msg is None:
                continue
            lsubj = LoreSubject(found_msg.get('Subject', ''))
            if lsubj.counter == 0 and not lsubj.counters_inferred:
                cover_msgid = msgid
            else:
                patch_msgs.append(found_msg)

        return cover_msgid, patch_msgs

    @staticmethod
    def renumber_patches(patch_msgs: List[EmailMessage]) -> None:
        """Renumber patches so the series has consistent [PATCH n/m] subjects.

        If all patches have explicit counters, only the expected total is
        fixed (in case individual patches claimed the wrong total). If any
        patches have inferred counters, all patches are renumbered based on
        list order.
        """
        num_patches = len(patch_msgs)
        if not num_patches:
            return

        parsed = [(msg, LoreSubject(msg.get('Subject', ''))) for msg in patch_msgs]
        all_explicit = all(not lsubj.counters_inferred for _, lsubj in parsed)

        if all_explicit:
            for msg, lsubj in parsed:
                if lsubj.expected != num_patches:
                    LoreSeries.rewrite_subject_counter(msg, lsubj.counter, num_patches)
        else:
            logger.info('Renumbering patches based on command-line order')
            for i, (msg, _lsubj) in enumerate(parsed, 1):
                LoreSeries.rewrite_subject_counter(msg, i, num_patches)

    @staticmethod
    def rethread_messages(
        all_msgs: List[EmailMessage], cover_msgid: str, patch_msgids: Set[str]
    ) -> None:
        """Rewrite threading headers so all top-level patches are children of the cover.

        The cover letter has its In-Reply-To and References stripped (it
        becomes the thread root). Each patch in patch_msgids gets In-Reply-To
        and References pointing at the cover. Child messages (reviews, acks)
        are left untouched.
        """
        for msg in all_msgs:
            c_msgid = LoreMessage.get_clean_msgid(msg)
            if c_msgid == cover_msgid:
                if msg.get('In-Reply-To'):
                    del msg['In-Reply-To']
                if msg.get('References'):
                    del msg['References']
                continue

            if c_msgid in patch_msgids:
                if msg.get('In-Reply-To'):
                    del msg['In-Reply-To']
                msg['In-Reply-To'] = f'<{cover_msgid}>'
                if msg.get('References'):
                    del msg['References']
                msg['References'] = f'<{cover_msgid}>'

    @staticmethod
    def rethread_series(
        msgids: List[str], all_msgs: List[EmailMessage]
    ) -> Tuple[str, List[EmailMessage]]:
        """Reconstitute a properly threaded series from unthreaded messages.

        Runs the full rethread pipeline: identify a cover letter (or use
        the first patch as thread root), renumber patches, and rewrite
        threading headers. Returns (root_msgid, all_msgs).
        """
        cover_msgid, patch_msgs = LoreSeries.identify_cover_letter(all_msgs, msgids)

        if not patch_msgs:
            raise LookupError('No patch messages found in the provided message IDs')

        num_patches = len(patch_msgs)

        # Use the cover letter as thread root, or fall back to the
        # first patch — just like a normal coverless series on lore.
        if cover_msgid is None:
            root_msgid = LoreMessage.get_clean_msgid(patch_msgs[0])
            if not root_msgid:
                raise LookupError('Could not determine message-id for first patch')
            logger.info('No cover letter found, threading under first patch')
        else:
            root_msgid = cover_msgid

        LoreSeries.renumber_patches(patch_msgs)

        # Fix the cover/root expected count if it doesn't match
        for msg in all_msgs:
            if LoreMessage.get_clean_msgid(msg) == root_msgid:
                lsubj = LoreSubject(msg.get('Subject', ''))
                if lsubj.expected != num_patches:
                    counter = 0 if root_msgid == cover_msgid else lsubj.counter
                    LoreSeries.rewrite_subject_counter(msg, counter, num_patches)
                break

        # Build the set of msgids to rethread (exclude the root itself)
        patch_msgids: Set[str] = set()
        for m in patch_msgs:
            mid = LoreMessage.get_clean_msgid(m)
            if mid and mid != root_msgid:
                patch_msgids.add(mid)
        LoreSeries.rethread_messages(all_msgs, root_msgid, patch_msgids)

        logger.info('Rethreaded %d patches under %s', num_patches, root_msgid)
        return root_msgid, all_msgs

    def get_slug(self, extended: bool = False) -> str:
        # Find the first non-None entry
        lmsg = None
        for lmsg in self.patches:
            if lmsg is not None:
                break

        if lmsg is None:
            return 'undefined'

        prefix = lmsg.date.strftime('%Y%m%d')
        authorline = email.utils.getaddresses(
            [str(x) for x in lmsg.msg.get_all('from', [])]
        )[0]
        if extended:
            local = authorline[1].split('@')[0]
            unsafe = '%s_%s_%s' % (prefix, local, lmsg.subject)
            slug = re.sub(r'\W+', '_', unsafe).strip('_').lower()
        else:
            author = re.sub(r'\W+', '_', authorline[1]).strip('_').lower()
            slug = '%s_%s' % (prefix, author)

        if self.revision != 1:
            slug = 'v%s_%s' % (self.revision, slug)

        return slug[:100]

    def add_extra_trailers(self, trailers: List['LoreTrailer']) -> None:
        for lmsg in self.patches[1:]:
            if lmsg is None:
                continue
            lmsg.followup_trailers += trailers

    def add_cover_trailers(self) -> None:
        if self.patches[0] and self.patches[0].followup_trailers:
            self.add_extra_trailers(self.patches[0].followup_trailers)

    def get_am_ready(
        self,
        noaddtrailers: bool = False,
        addmysob: bool = False,
        addlink: bool = False,
        cherrypick: Optional[List[int]] = None,
        copyccs: bool = False,
        allowbadchars: bool = False,
        showchecks: bool = False,
    ) -> List[EmailMessage]:

        usercfg = get_user_config()
        config = get_main_config()

        if addmysob:
            if 'name' not in usercfg or 'email' not in usercfg:
                logger.critical(
                    'WARNING: Unable to add your Signed-off-by: git returned no user.name or user.email'
                )
                addmysob = False

        attpolicy = str(config.get('attestation-policy', 'softfail'))
        try:
            maxdays = int(str(config.get('attestation-staleness-days', '0')))
        except ValueError:
            logger.info('WARNING: attestation-staleness-days must be an int')
            maxdays = 0

        # Loop through all patches and see if attestation is the same for all of them,
        # since it usually is
        attref = None
        attsame = True
        attmark = None
        attcrit = False
        if attpolicy != 'off':
            logger.info('Checking attestation on all messages, may take a moment...')
            from b4 import tofu

            # Record the keys first, so a key pinned by this series shows
            # as first seen, and not as "no key"
            tofu.record_series(self)
            tofu.print_warnings([lmsg for lmsg in self.patches if lmsg is not None])
            for lmsg in self.patches[1:]:
                if lmsg is None:
                    attsame = False
                    break

                checkmark, trailers, attcrit = lmsg.get_attestation_trailers(
                    attpolicy, maxdays
                )
                if attref is None:
                    attref = trailers
                    attmark = checkmark
                    continue
                if set(trailers) == set(attref):
                    continue
                attsame = False
                logger.debug('Attestation info is not the same')
                break

        local_check_cmds = list()
        if showchecks:
            # Local checks
            checkcmds = config.get('am-perpatch-check-cmd', list())
            if isinstance(checkcmds, str):
                checkcmds = [checkcmds]
            if not checkcmds:
                # Use recommended checkpatch defaults if we find checkpatch
                topdir = git_get_toplevel()
                if topdir:
                    checkpatch = os.path.join(topdir, 'scripts', 'checkpatch.pl')
                    if os.access(checkpatch, os.X_OK):
                        checkcmds = [f'{checkpatch} -q --terse --no-summary --mailback']
            if checkcmds:
                for cmdstr in checkcmds:
                    sp = shlex.shlex(cmdstr, posix=True)
                    sp.whitespace_split = True
                    local_check_cmds.append(list(sp))

            # Patchwork CI status
            if can_network and config.get('pw-url') and config.get('pw-project'):
                # Use this to pre-load the CI status of each patch
                logger.info('Retrieving patchwork CI status, may take a moment...')
                # Go in reverse order and skip the rest if any patch still shows "pending"
                for lmsg in reversed(self.patches[1:]):
                    if lmsg is None:
                        continue
                    # TODO: Progress bar?
                    lmsg.load_pw_ci_status()
                    if not lmsg.pw_ci_status or lmsg.pw_ci_status == 'pending':
                        logger.debug(
                            'No CI on patch %s, skipping the rest of the checks',
                            lmsg.counter,
                        )
                        lmsg.pw_ci_status = None

        self.add_cover_trailers()

        at = 1
        msgs = list()
        logger.info('---')
        for lmsg in self.patches[1:]:
            if cherrypick is not None:
                if at not in cherrypick:
                    at += 1
                    logger.debug(
                        '  skipped: [%s/%s] (not in cherrypick)', at, self.expected
                    )
                    continue
                if lmsg is None:
                    logger.critical(
                        'CRITICAL: [%s/%s] is missing, cannot cherrypick',
                        at,
                        self.expected,
                    )
                    raise KeyError('Cherrypick not in series')

            if lmsg is not None:
                extras = list()
                if addlink:
                    linktrailer = None
                    ltrmask = config.get('linktrailermask')
                    if ltrmask and isinstance(ltrmask, str):
                        if ltrmask.find(':'):
                            lparts = ltrmask.split(':', maxsplit=1)
                            llname = lparts[0].strip()
                            llval = lparts[1].strip() % lmsg.msgid
                            linktrailer = LoreTrailer(name=llname, value=llval)
                        else:
                            logger.critical(
                                'linktrailermask does not look like a valid trailer, using defaults'
                            )

                    if not linktrailer:
                        defmask = LOREADDR + '/r/%s'
                        cfg_llval = config.get('linkmask', defmask)
                        if isinstance(cfg_llval, str) and '%s' in cfg_llval:
                            linktrailer = LoreTrailer(
                                name='Link', value=cfg_llval % lmsg.msgid
                            )
                        else:
                            logger.critical(
                                'linkmask does not look like a valid mask, using defaults'
                            )
                            linktrailer = LoreTrailer(
                                name='Link', value=defmask % lmsg.msgid
                            )

                    extras.append(linktrailer)

                if attsame and not attcrit:
                    if attmark:
                        logger.info('  %s %s', attmark, lmsg.get_am_subject())
                    else:
                        logger.info('  %s', lmsg.get_am_subject())

                else:
                    checkmark, trailers, critical = lmsg.get_attestation_trailers(
                        attpolicy, maxdays
                    )
                    if checkmark:
                        logger.info('  %s %s', checkmark, lmsg.get_am_subject())
                    else:
                        logger.info('  %s', lmsg.get_am_subject())

                    for trailer in trailers:
                        logger.info('    %s', trailer)

                    if critical:
                        import sys

                        logger.critical('---')
                        logger.critical('Exiting due to attestation-policy: hardfail')
                        sys.exit(128)

                add_trailers = True
                if noaddtrailers:
                    add_trailers = False
                msg = lmsg.get_am_message(
                    add_trailers=add_trailers,
                    extras=extras,
                    copyccs=copyccs,
                    addmysob=addmysob,
                    allowbadchars=allowbadchars,
                )
                if local_check_cmds:
                    lmsg.load_local_ci_status(local_check_cmds)
                if lmsg.local_ci_status or lmsg.pw_ci_status in {
                    'success',
                    'fail',
                    'warning',
                }:
                    if lmsg.local_ci_status:
                        for flag, status in lmsg.local_ci_status:
                            logger.info('    %s %s', CI_FLAGS_FANCY[flag], status)
                    pwurl = config.get('pw-url')
                    pwproj = config.get('pw-project')
                    if lmsg.pw_ci_status in {'fail', 'warning'}:
                        pwlink = f'{pwurl}/project/{pwproj}/patch/{lmsg.msgid}'
                        logger.info(
                            '    %s patchwork: %s: %s',
                            CI_FLAGS_FANCY[lmsg.pw_ci_status],
                            str(lmsg.pw_ci_status).upper(),
                            pwlink,
                        )
                msgs.append(msg)
            else:
                logger.error('  ERROR: missing [%s/%s]!', at, self.expected)
            at += 1

        if attpolicy == 'off':
            return msgs

        if attsame and attref:
            logger.info('  ---')
            for trailer in attref:
                logger.info('  %s', trailer)

        return msgs

    @property
    def submission_date(self) -> Optional[datetime.datetime]:
        # Find the date of the first patch we have
        if self._submission_date is not None:
            return self._submission_date
        for lmsg in self.patches:
            if lmsg is None:
                continue
            self._submission_date = lmsg.date
            break
        return self._submission_date

    @property
    def indexes(self) -> List[Tuple[str, str]]:
        if self._indexes is not None:
            return self._indexes
        self._indexes = list()
        seenfiles = set()
        for lmsg in self.patches[1:]:
            if lmsg is None or not lmsg.blob_indexes:
                continue
            for ofn, obh, nfn, fmod in lmsg.blob_indexes:
                logger.debug(
                    '%s/%s: ofn=%s, obh=%s, nfn=%s, fmod=%s',
                    lmsg.counter,
                    lmsg.expected,
                    ofn,
                    obh,
                    nfn,
                    fmod,
                )
                if ofn in seenfiles:
                    # if we have seen this file once already, then it's a repeat patch
                    # it's no longer going to match current hash
                    continue
                seenfiles.add(ofn)
                if set(obh) == {'0'}:
                    # New file, will for sure apply clean
                    continue
                self._indexes.append((ofn, obh))
        return self._indexes

    def _mismatches_at(
        self, gitdir: Optional[str], ats: List[str]
    ) -> List[List[Tuple[str, str]]]:
        """Return, for each commit-ish in *ats*, the indexes it does not match.

        Every lookup for every commit goes to a single git process: starting
        one per file is about 25 times slower on a large series, and
        find_base() has dozens of candidate commits to look at.
        """
        stdin = ''.join(
            f'{at}:{fn}\n' for at in ats for fn, _bh in self.indexes
        ).encode()
        ecode, out = git_run_command(gitdir, ['cat-file', '--batch-check'], stdin=stdin)
        lines = out.splitlines() if ecode == 0 else list()
        results: List[List[Tuple[str, str]]] = list()
        pos = 0
        for at in ats:
            mismatches: List[Tuple[str, str]] = list()
            for fn, bh in self.indexes:
                # batch-check answers our queries in order, one line each, so
                # line N belongs to query N. A line we did not get back (git
                # bailed out early) counts as a file we could not look up.
                chunks = lines[pos].split() if pos < len(lines) else list()
                pos += 1
                if len(chunks) == 3 and chunks[1] == 'blob':
                    if chunks[0].startswith(bh):
                        continue
                    logger.debug('%s:%s hash: %s (expected: %s)', at, fn, chunks[0], bh)
                else:
                    logger.debug('Could not look up %s:%s', at, fn)
                mismatches.append((fn, bh))
            results.append(mismatches)
        return results

    def check_applies_clean(
        self, gitdir: Optional[str] = None, at: Optional[str] = None
    ) -> Tuple[int, List[Tuple[str, str]]]:
        if not self.indexes:
            return 0, list()
        if at is None:
            at = 'HEAD'
        return len(self.indexes), self._mismatches_at(gitdir, [at])[0]

    def find_base(
        self,
        gitdir: Optional[str],
        branches: Optional[List[str]] = None,
        maxdays: int = 30,
    ) -> Tuple[str, int, int]:
        if not self.indexes:
            raise IndexError('No indexes to check against')

        pdate = self.submission_date
        if not pdate:
            pdate = datetime.datetime.now(tz=datetime.timezone.utc)

        # git reads a bare YYYY-MM-DD as that day at the *current* wall-clock
        # time, so passing whole days made the answer depend on when b4 ran.
        guntil = '@%d' % pdate.timestamp()
        if branches:
            where = branches
        else:
            # Not --all: that also walks git-bug, notes and stash refs, whose
            # commits carry fresh dates and never hold the tree we want.
            where = ['HEAD', '--branches'] + BASE_SEARCH_REMOTES_AND_TAGS

        gitargs = [
            'log',
            '--pretty=oneline',
            '--until',
            guntil,
            '--max-count=1',
        ] + where
        lines = git_get_command_lines(gitdir, gitargs)
        if not lines:
            raise IndexError('No commits found before %s' % pdate)
        best = lines[0].split()[0]
        _checked, mismatches = self.check_applies_clean(gitdir, best)
        fewest = len(mismatches)
        if fewest > 0:
            since = pdate - datetime.timedelta(days=maxdays)
            gsince = '@%d' % since.timestamp()
            logger.debug('Mapping blobs from %s to %s', since, pdate)
            blobmap = git_map_blobs_to_commits(
                gitdir,
                {bi for _fn, bi in mismatches},
                gsince,
                guntil,
                where,
                paths=[fn for fn, _bi in mismatches],
            )
            # A commit touching a blob either added it, so the commit itself
            # holds it, or replaced it, so its parent does; try both.
            candidates: List[str] = list()
            seen: Set[str] = set()
            for _fn, bi in mismatches:
                for commit in blobmap.get(bi, list()):
                    for tc in (commit, f'{commit}~1'):
                        if tc not in seen:
                            seen.add(tc)
                            candidates.append(tc)
            logger.debug('Checking %d candidate commits', len(candidates))
            if candidates:
                results = self._mismatches_at(gitdir, candidates)
                for tc, sm in zip(candidates, results):
                    # A candidate matching nothing is no better than none.
                    if len(sm) < fewest and len(sm) != len(self.indexes):
                        fewest = len(sm)
                        best = tc
                        if fewest == 0:
                            break
        if fewest == len(self.indexes):
            # None of the blobs matched
            raise IndexError('None of the %d blob(s) matched' % len(self.indexes))

        lines = git_get_command_lines(gitdir, ['describe', '--all', best])
        if len(lines):
            return lines[0], len(self.indexes), fewest

        raise IndexError('Could not describe commit %s' % best)

    def make_fake_am_range(
        self,
        gitdir: Optional[str],
        at_base: Optional[str] = None,
        allowbadchars: bool = False,
    ) -> Tuple[Optional[str], Optional[str]]:
        start_commit = end_commit = None
        # Use the msgid of the first non-None patch in the series
        msgid = None
        for lmsg in self.patches:
            if lmsg is not None:
                msgid = lmsg.msgid
                break
        if msgid is None:
            logger.critical('Cannot operate on an empty series')
            return None, None
        cachedata = get_cache(msgid, suffix='fakeam')
        if cachedata and not self.partial_reroll:
            stalecache = False
            chunks = cachedata.strip().split()
            if len(chunks) == 2:
                start_commit, end_commit = chunks
            else:
                stalecache = True
            if start_commit is not None and end_commit is not None:
                # Make sure they are still there
                if git_commit_exists(gitdir, start_commit) and git_commit_exists(
                    gitdir, end_commit
                ):
                    logger.debug('Using previously generated range')
                    return start_commit, end_commit
                stalecache = True

            if stalecache:
                logger.debug('Stale cache for [v%s] %s', self.revision, self.subject)
                clear_cache(msgid, suffix='fakeam')

        logger.info('Preparing fake-am for v%s: %s', self.revision, self.subject)
        if not at_base:
            if self.base_commit and git_commit_exists(gitdir, self.base_commit):
                at_base = self.base_commit
            else:
                try:
                    at_base = self.find_base(gitdir)[0]
                except IndexError:
                    pass

        topdir = git_get_toplevel(gitdir)
        with git_temp_worktree(topdir, at_base) as dfn:
            # Logic largely borrowed from gj_tools
            msgs = list()
            seenfiles = set()
            for lmsg in self.patches[1:]:
                if lmsg is None:
                    logger.critical(
                        'ERROR: v%s series incomplete; unable to create a fake-am range',
                        self.revision,
                    )
                    return None, None

                logger.debug('Looking at %s', lmsg.full_subject)
                if not lmsg.blob_indexes:
                    logger.critical('ERROR: some patches do not have indexes')
                    logger.critical('       unable to create a fake-am range')
                    return None, None

                for ofn, ofi, nfn, fmod in lmsg.blob_indexes:
                    logger.debug('ofn=%s, ofi=%s, nfn=%s, fmod=%s', ofn, ofi, nfn, fmod)
                    if ofn in seenfiles:
                        logger.debug('ofn=%s already seen, skipping', ofn)
                        # We already processed this file, so this blob won't match
                        continue
                    seenfiles.add(ofn)
                    if set(ofi) == {'0'}:
                        # New file creation, nothing to do here
                        logger.debug('  New file: %s', ofn)
                        continue
                    if ofn != nfn:
                        # renamed file, make sure to not add the new name later on
                        logger.debug('  Renamed file: %s -> %s', ofn, nfn)
                        seenfiles.add(nfn)
                    if fmod == '160000':
                        # A gitlink's preimage lives in the submodule's object
                        # store, not ours; --cacheinfo binds it without the object.
                        section = re.search(
                            r'^diff --git \w/'
                            + re.escape(ofn)
                            + r'\s.*?(?=^diff --git |\Z)',
                            lmsg.body,
                            flags=re.M | re.S,
                        )
                        glink = (
                            re.search(
                                r'^-Subproject commit ([0-9a-f]{40,64})$',
                                section.group(0),
                                flags=re.M,
                            )
                            if section
                            else None
                        )
                        if glink:
                            bound_hash = glink.group(1)
                            logger.debug('  Gitlink preimage for: %s', ofn)
                            gitargs = [
                                'update-index',
                                '--add',
                                '--cacheinfo',
                                f'{fmod},{bound_hash},{ofn}',
                            ]
                            ecode, out = git_run_command(dfn, gitargs)
                            if ecode > 0:
                                logger.critical(
                                    '  ERROR: Could not run update-index for %s (%s)',
                                    ofn,
                                    bound_hash,
                                )
                                return None, None
                            continue
                        logger.debug('  No gitlink preimage for %s', ofn)
                    # Try to grab full ref_id of this hash
                    try:
                        bound_hash = git_revparse_obj(ofi, dfn)
                        logger.debug('  Found matching blob for: %s', ofn)
                        gitargs = [
                            'update-index',
                            '--add',
                            '--cacheinfo',
                            f'{fmod},{bound_hash},{ofn}',
                        ]
                    except RuntimeError:
                        logger.debug(
                            'Could not find matching blob for %s (%s)', ofn, ofi
                        )
                        try:
                            bound_hash = git_revparse_obj(f':{ofn}', topdir)
                            gitargs = [
                                'update-index',
                                '--add',
                                '--cacheinfo',
                                f'{fmod},{bound_hash},{ofn}',
                            ]
                        except RuntimeError:
                            logger.critical(
                                '  ERROR: Could not find anything matching %s', ofn
                            )
                            return None, None

                    ecode, out = git_run_command(dfn, gitargs)
                    if ecode > 0:
                        logger.critical(
                            '  ERROR: Could not run update-index for %s (%s)',
                            ofn,
                            bound_hash,
                        )
                        return None, None

                msgs.append(
                    lmsg.get_am_message(add_trailers=False, allowbadchars=allowbadchars)
                )

            ecode, out = git_run_command(dfn, ['write-tree'])
            if ecode > 0:
                logger.critical('ERROR: Could not write fake-am tree')
                return None, None
            treeid = out.strip()
            # At this point we have a worktree with files that should (hopefully) cleanly receive a git am
            gitargs = ['commit-tree', treeid + '^{tree}', '-F', '-']
            ecode, out = git_run_command(
                dfn, gitargs, stdin='Initial fake commit'.encode('utf-8')
            )
            if ecode > 0:
                logger.critical('ERROR: Could not commit-tree')
                return None, None
            start_commit = out.strip()
            logger.debug('start_commit=%s', start_commit)
            git_run_command(dfn, [*SCRATCH_GIT_OPTS, 'reset', '--hard', start_commit])

            ifh = io.BytesIO()
            save_git_am_mbox(msgs, ifh)
            ambytes = ifh.getvalue()

            ecode, out = git_run_command(
                dfn, [*SCRATCH_GIT_OPTS, 'am'], stdin=ambytes, logstderr=True
            )
            if ecode > 0:
                logger.critical('ERROR: Could not fake-am version v%s', self.revision)
                return None, None
            ecode, out = git_run_command(dfn, ['rev-parse', 'HEAD'])
            end_commit = out.strip()
            logger.info('  range: %.12s..%.12s', start_commit, end_commit)

        logger.debug('Saving into cache:')
        logger.debug('    %s..%s', start_commit, end_commit)
        save_cache(f'{start_commit} {end_commit}\n', msgid, suffix='fakeam')

        return start_commit, end_commit

    def save_cover(self, outfile: str) -> None:
        if self.patches[0] is None:
            return
        cover_msg = self.patches[0].get_am_message(add_trailers=False)
        with open(outfile, 'wb') as fh:
            fh.write(LoreMessage.get_msg_as_bytes(cover_msg, headers='decode'))
        logger.critical('Cover: %s', outfile)


class LoreTrailer:
    type: str
    name: str
    lname: str
    value: str
    extinfo: Optional[str] = None
    addr: Optional[Tuple[str, str]] = None
    lmsg: Optional['LoreMessage'] = None
    # Small list of recognized utility trailers
    _utility: Set[str] = {
        'fixes',
        'link',
        'buglink',
        'closes',
        'obsoleted-by',
        'message-id',
        'change-id',
        'base-commit',
        'based-on',
    }

    def __init__(
        self,
        name: Optional[str] = None,
        value: Optional[str] = None,
        extinfo: Optional[str] = None,
        msg: Optional[EmailMessage] = None,
    ):
        if name is None or value is None:
            self.name = 'Signed-off-by'
            self.type = 'person'
            ucfg = get_user_config()
            try:
                self.value = '%s <%s>' % (ucfg['name'], ucfg['email'])
                self.addr = (str(ucfg['name']), str(ucfg['email']))
            except KeyError:
                self.value = 'User Not Set <email@not.set>'
                self.addr = ('User Not Set', 'email@not.set')
        else:
            self.name = name
            self.value = value
            if name.lower() in self._utility or '://' in value:
                self.type = 'utility'
            elif re.search(r'\S+@\S+\.\S+', value):
                self.type = 'person'
                if '<mailto:' in value:
                    # This was inserted by a mail client that back-converted from html mail
                    # Remove the <mailto:...> part
                    self.value = re.sub(r'<mailto:[^>]+>', '', value)
                # Trailers are plain text, not email headers, so we
                # extract name and email ourselves.  parseaddr
                # applies RFC 2822 semantics that mangle display
                # names containing quotes, commas, or parentheses.
                am = re.match(r'^(.*?)\s*<([^>]+)>\s*$', self.value)
                if am:
                    self.addr = (am.group(1).strip(), am.group(2).strip())
                else:
                    self.addr = email.utils.parseaddr(self.value)
                # Normalize the value with parsed data
                if self.addr[0] or self.addr[1]:
                    self.value = format_addrs([self.addr], header_safe=False)
                else:
                    self.type = 'unknown'
            else:
                self.type = 'unknown'
        self.lname = self.name.lower()
        self.extinfo = extinfo
        self.msg = msg

    def as_string(self, omit_extinfo: bool = False) -> str:
        ret = f'{self.name}: {self.value}'
        if not self.extinfo or omit_extinfo:
            return ret
        # extinfo can be either be [on the next line], or  # at the end
        if self.extinfo.lstrip()[0] == '#':
            ret += self.extinfo
        else:
            ret += f'\n{self.extinfo}'

        return ret

    @property
    def origin(self) -> str:
        """Return the origin of this trailer, if it has one."""
        if self.lmsg is None:
            return '(origin unknown)'
        return self.lmsg.msgid

    def email_eq(self, cmp_email: str, fuzzy: bool = True) -> bool:
        if not self.addr:
            return False
        our = self.addr[1].lower()
        their = cmp_email.lower()
        if our == their:
            return True
        if not fuzzy:
            return False

        if '@' not in our or '@' not in their:
            return False

        # Strip extended local parts often added by people, e.g.:
        # comparing foo@example.com and foo+kernel@example.com should match
        our = re.sub(r'\+[^@]+@', '@', our)
        their = re.sub(r'\+[^@]+@', '@', their)
        if our == their:
            return True

        # See if domain part of one of the addresses is a subset of the other one,
        # which should match cases like foo@linux.intel.com and foo@intel.com
        olocal, odomain = our.split('@', maxsplit=1)
        tlocal, tdomain = their.split('@', maxsplit=1)
        if olocal != tlocal:
            return False

        return abs(odomain.count('.') - tdomain.count('.')) == 1 and (
            odomain.endswith(f'.{tdomain}') or tdomain.endswith(f'.{odomain}')
        )

    @staticmethod
    def _extract_link_msgid(url: str) -> Optional[str]:
        """Extract a message-id from a Link: URL, if present.

        Handles common public-inbox and patch.msgid.link URLs by
        looking for a path component that contains '@', which is the
        standard message-id format.  Returns the URL-decoded,
        lowercased message-id, or None if no message-id is found.
        """
        decoded = urllib.parse.unquote(url)
        match = re.search(r'^https?://[^@]+/([^/]+@[^/]+)', decoded, re.IGNORECASE)
        if match:
            return match.group(1).lower()
        return None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, LoreTrailer):
            return NotImplemented
        if self.lname != other.lname:
            return False
        # We never compare extinfo, we just tack it if we find a match
        if self.value.lower() == other.value.lower():
            return True
        # For Link: trailers, compare by extracted message-id so that
        # e.g. lore.kernel.org/r/msgid and patch.msgid.link/msgid
        # are treated as duplicates.
        if self.lname == 'link':
            our_msgid = self._extract_link_msgid(self.value)
            their_msgid = self._extract_link_msgid(other.value)
            if our_msgid and their_msgid:
                return our_msgid == their_msgid
        return False

    def __hash__(self) -> int:
        if self.lname == 'link':
            msgid = self._extract_link_msgid(self.value)
            if msgid:
                return hash(f'link: {msgid}')
        return hash(f'{self.lname}: {self.value}')

    def __repr__(self) -> str:
        out = list()
        out.append('  type: %s' % self.type)
        out.append('  name: %s' % self.name)
        out.append('  value: %s' % self.value)
        out.append('  extinfo: %s' % self.extinfo)
        if self.lmsg:
            out.append('  lmsg.subject: %s' % self.lmsg.subject)
            out.append('  lmsg.msgid: %s' % self.lmsg.msgid)

        return '\n'.join(out)


def _raw_headers(msg: EmailMessage) -> List[Tuple[str, str]]:
    """The live list of the headers of *msg*, exactly as they were parsed.

    DKIM verification needs the headers byte for byte, and the public API
    passes every header it sets through the policy, which can refold it.
    """
    return msg._headers  # ty: ignore[missing-attribute]  # pyright: ignore[reportAttributeAccessIssue]


class LoreMessage:
    msg: EmailMessage
    msgid: str

    # Subject-based info
    lsubject: 'LoreSubject'
    full_subject: str
    subject: str
    reply: bool
    revision: int
    reroll_from_revision: Optional[int]
    counter: int
    expected: int
    revision_inferred: bool
    counters_inferred: bool

    # header-based info
    in_reply_to: Optional[str]
    references: List[str]
    fromname: str
    fromemail: str
    date: datetime.datetime

    # body-based info
    body: str
    message: str
    charset: str
    has_diff: bool
    has_diffstat: bool
    trailers: List['LoreTrailer']
    followup_trailers: List['LoreTrailer']

    # populated by pr
    pr_base_commit: Optional[str]
    pr_repo: Optional[str]
    pr_ref: Optional[str]
    pr_tip_commit: Optional[str]
    pr_remote_tip_commit: Optional[str]

    # patch CI info
    pw_ci_status: Optional[str]
    local_ci_status: Optional[List[Tuple[str, str]]]

    def __init__(self, msg: EmailMessage) -> None:
        self.msg = msg

        # set some defaults
        self.revision = 1
        self.reroll_from_revision = None
        self.counter = 1
        self.expected = 1
        self.revision_inferred = True
        self.counters_inferred = True
        self.charset = 'utf-8'
        self.has_diff = False
        self.has_diffstat = False
        self.trailers = list()
        self.followup_trailers = list()
        self.pr_base_commit = None
        self.pr_repo = None
        self.pr_ref = None
        self.pr_tip_commit = None
        self.pr_remote_tip_commit = None
        self.pw_ci_status = None
        self.local_ci_status = None

        msgid = LoreMessage.get_clean_msgid(self.msg)
        if not msgid:
            # We don't really deal with messages that don't have a valid Message-ID
            logger.error('Message without a valid Message-ID, cannot process')
            raise ValueError('Message without a valid Message-ID')
        self.msgid = msgid
        self.lsubject = LoreSubject(msg['Subject'])
        # Copy them into this object for convenience
        self.full_subject = self.lsubject.full_subject
        self.subject = self.lsubject.subject
        self.reply = self.lsubject.reply
        self.revision = self.lsubject.revision
        self.counter = self.lsubject.counter
        self.expected = self.lsubject.expected
        self.revision_inferred = self.lsubject.revision_inferred
        self.counters_inferred = self.lsubject.counters_inferred

        # Loaded when properties are called
        self._attestors: Optional[List['LoreAttestor']] = None
        self._git_patch_id: Optional[str] = None
        self._pwhash: Optional[str] = None
        self._blob_indexes: Optional[Set[Tuple[str, str, str, str]]] = None

        # Handle [PATCH 6/5]
        if self.counter > self.expected:
            self.expected = self.counter

        self.in_reply_to = LoreMessage.get_clean_msgid(self.msg, header='In-Reply-To')
        self.references = list()

        if self.msg.get('References'):
            for rbunch in self.msg.get_all('references', list()):
                for rchunk in LoreMessage.clean_header(rbunch).split():
                    rmsgid = rchunk.strip('<>')
                    if rmsgid not in self.references:
                        self.references.append(rmsgid)

        if self.in_reply_to and self.in_reply_to not in self.references:
            self.references.append(self.in_reply_to)

        try:
            fromdata = email.utils.getaddresses(
                [LoreMessage.clean_header(str(x)) for x in self.msg.get_all('from', [])]
            )[0]
            self.fromname = fromdata[0]
            self.fromemail = fromdata[1]
            if not len(self.fromname.strip()):
                self.fromname = self.fromemail
        except IndexError:
            self.fromname = ''
            self.fromemail = ''

        msgdate = self.msg.get('Date')
        if msgdate:
            dtuple = email.utils.parsedate_tz(str(msgdate))
            if dtuple is None:
                # If we can't parse the date, use the current time
                logger.warning('Could not parse Date: %s', msgdate)
                self.date = datetime.datetime.now(tz=datetime.timezone.utc)
            # Invalid timezone (e.g. -9900)
            elif dtuple[-1] is not None and abs(dtuple[-1]) > 86400:
                self.date = datetime.datetime(*dtuple[:6], tzinfo=datetime.timezone.utc)
            else:
                self.date = email.utils.parsedate_to_datetime(str(msgdate))
        else:
            # An email without a Date: field?
            self.date = datetime.datetime.now(tz=datetime.timezone.utc)
        # Force it to UTC if it's naive
        if self.date.tzinfo is None:
            self.date = self.date.replace(tzinfo=datetime.timezone.utc)

        # walk until we find the first text/plain part
        self.body, self.charset = LoreMessage.get_payload(self.msg)

        if not self.body:
            # Woah, we didn't find any usable parts
            logger.debug('  No plain or patch parts found in message')
            logger.info('  Not plaintext: %s', self.full_subject)
            return

        if DIFFSTAT_RE.search(self.body):
            self.has_diffstat = True
        if DIFF_RE.search(self.body):
            self.has_diff = True

        trailers, _others = LoreMessage.find_trailers(self.body, followup=True)
        # We only pay attention to trailers that are sent in reply
        if trailers and self.references and not self.has_diff and not self.reply:
            logger.debug(
                'A follow-up missing a Re: but containing a trailer with no patch diff'
            )
            self.reply = True
        if self.reply:
            for trailer in trailers:
                # These are commonly part of patch/commit metadata
                badtrailers = {
                    'from',
                    'author',
                    'cc',
                    'to',
                    'date',
                    'subject',
                    'subscribe',
                    'unsubscribe',
                    'base-commit',
                    'change-id',
                    'message-id',
                    'signed-off-by',
                }
                if trailer.lname not in badtrailers:
                    trailer.lmsg = self
                    self.trailers.append(trailer)

    def add_followup_trailers(self, trailers: List['LoreTrailer']) -> None:
        """Add follow-up trailers, skipping any this message already has.

        A trailer counts as already there only if it came from the same
        follow-up message: the same trailer in a second reply is kept.
        This lets LoreMailbox.get_series() run more than once on the
        same mailbox without adding every follow-up trailer again.
        """
        seen = {
            (t.lname, t.value.lower(), t.lmsg.msgid if t.lmsg else None)
            for t in self.followup_trailers
        }
        for ltr in trailers:
            key = (ltr.lname, ltr.value.lower(), ltr.lmsg.msgid if ltr.lmsg else None)
            if key not in seen:
                seen.add(key)
                self.followup_trailers.append(ltr)

    def get_trailers(
        self, sloppy: bool = False
    ) -> Tuple[List[LoreTrailer], Set[LoreTrailer]]:
        trailers = list()
        mismatches = set()

        for ltr in self.trailers:
            logger.debug('Examining: %s', ltr.as_string())
            ltr.lmsg = self
            if sloppy or ltr.type != 'person' or ltr.addr is None:
                trailers.append(ltr)
                continue

            if ltr.email_eq(self.fromemail):
                logger.debug('  trailer email match with %s', self.fromemail)
                trailers.append(ltr)
                continue

            # Does the name match, at least?
            nmatch = False
            tlname = ltr.addr[0].lower()
            hlname = self.fromname.lower()

            if tlname == hlname:
                logger.debug('  trailer exact name match with %s', self.fromname)
                nmatch = True
            # Finally, see if the header From has a comma in it and try to find all
            # parts in the trailer name
            elif hlname.find(',') > 0:
                nmatch = True
                for nchunk in hlname.split(','):
                    if hlname.find(nchunk.strip()) < 0:
                        nmatch = False
                        break
                if nmatch:
                    logger.debug('  trailer fuzzy name match with %s', self.fromname)

            if nmatch:
                trailers.append(ltr)
                continue

            logger.debug('  trailer did not match: %s: %s', ltr.name, ltr.value)
            mismatches.add(ltr)

        return trailers, mismatches

    @property
    def git_patch_id(self) -> Optional[str]:
        if self._git_patch_id is None and self.has_diff:
            self._git_patch_id = LoreMessage.get_patch_id(self.body)
        return self._git_patch_id

    @property
    def pwhash(self) -> Optional[str]:
        if self._pwhash is None and self.has_diff:
            self._pwhash = LoreMessage.get_patchwork_hash(self.body)
        return self._pwhash

    @property
    def blob_indexes(self) -> Set[Tuple[str, str, str, str]]:
        if self._blob_indexes is None:
            if self.has_diff:
                self._blob_indexes = LoreMessage.get_indexes(self.body)
            else:
                self._blob_indexes = set()
        return self._blob_indexes

    @property
    def has_attestation_headers(self) -> bool:
        """Tell whether :attr:`attestors` would have anything to check.

        This looks at the headers only and verifies nothing, so it is
        cheap.  Callers use it to skip a slow check that would find
        nothing.  It must follow the same rules as :attr:`attestors`.
        """
        config = get_main_config()
        if config['attestation-policy'] == 'off':
            return False
        if self.msg.get(DEVSIG_HDR):
            return True
        return bool(
            self.msg.get('dkim-signature') and config['attestation-check-dkim'] == 'yes'
        )

    @property
    def attestors(self) -> List['LoreAttestor']:
        if self._attestors is not None:
            return self._attestors

        self._attestors = list()

        config = get_main_config()
        if config['attestation-policy'] == 'off':
            return self._attestors

        logger.debug('Loading attestation: %s', self.full_subject)
        if self.msg.get(DEVSIG_HDR):
            self._load_patatt_attestors()
        if self.msg.get('dkim-signature') and config['attestation-check-dkim'] == 'yes':
            self._load_dkim_attestors()

        logger.debug('Attestors: %s', len(self._attestors))
        return self._attestors

    def _load_dkim_attestors(self) -> None:
        # This should be always the case, but assert it anyway
        assert isinstance(self._attestors, list)

        # Identify all DKIM-Signature headers and try them in reverse order
        # until we come to a passing one
        dkhdrs = list()
        for header in list(_raw_headers(self.msg)):
            if header[0].lower() == 'dkim-signature':
                dkhdrs.append(header)
                _raw_headers(self.msg).remove(header)
        dkhdrs.reverse()

        seenatts = list()
        for hn, hval in dkhdrs:
            # Handle MIME encoded-word syntax or other types of header encoding if
            # present.
            if '?q?' in hval.lower():
                hval = str(email.header.make_header(email.header.decode_header(hval)))
            errors: List[str] = list()
            hdata = LoreMessage.get_parts_from_header(hval)
            logger.debug(
                'Loading DKIM attestation for d=%s, s=%s',
                hdata.get('d'),
                hdata.get('s'),
            )

            identity = hdata.get('i')
            if not identity:
                identity = hdata.get('d')
            if not identity:
                # This forces it to fail on check
                identity = ''

            ts = hdata.get('t')
            signtime = None
            if ts:
                signtime = LoreAttestor.parse_ts(ts)
            else:
                # See if date is included in the h: field
                sh = hdata.get('h')
                if isinstance(sh, str) and 'date' in sh.lower().split(':'):
                    signtime = self.date

            _raw_headers(self.msg).append((hn, hval))
            res = _dkim_verify(self.msg.as_bytes(policy=emlpolicy), errors)
            if res is None:
                # Offline, and not verified before: nothing to report
                _raw_headers(self.msg).pop(-1)
                continue
            logger.debug('DKIM verify results: %s=%s', identity, res)

            attestor = LoreAttestorDKIM(res, identity, signtime, errors)
            if attestor.check_identity(self.fromemail):
                # use this one, regardless of any other DKIM signatures
                self._attestors.append(attestor)
                return

            _raw_headers(self.msg).pop(-1)
            seenatts.append(attestor)

        # No exact domain matches, so return everything we have
        self._attestors += seenatts

    def _trim_body(self) -> None:
        # Get the length specified in the X-Developer-Signature header
        xdsh = self.msg.get('X-Developer-Signature')
        if not xdsh:
            return
        matches = re.search(r'\s+l=(\d+)', xdsh)
        if not matches:
            return
        bl = int(matches.groups()[0])
        i, m, p = get_mailinfo(self.msg.as_bytes(policy=emlpolicy), scissors=False)
        bb = b''
        for line in re.sub(rb'[\r\n]*$', b'', m + p).split(b'\n'):
            bb += re.sub(rb'[\r\n]*$', b'', line) + b'\r\n'
        if len(bb) > bl:
            self.body = bb[:bl].decode()
            # This may have potentially resulted in in-body From/Subject being removed,
            # so make sure we put them back into the body if they are different
            ibh = list()
            if i.get('Subject') != self.subject:
                ibh.append('Subject: %s' % str(i.get('Subject')))
            if i.get('Email') != self.fromemail or i.get('Author') != self.fromname:
                ibh.append(
                    'From: '
                    + format_addrs([(str(i.get('Author')), str(i.get('Email')))])
                )
            if len(ibh):
                self.body = '\n'.join(ibh) + '\n\n' + self.body

    @staticmethod
    def _validate_patatt(
        msgbytes: bytes, sources: List[str]
    ) -> Tuple[bool, List[PatattResult]]:
        """Run patatt on *msgbytes* and return (trimmed, results).

        *trimmed* is True if a signature passed only on the body cut to
        its l= length.  The identity of a signature checked with the
        default GnuPG keyring is replaced with the matching key uid.
        """
        trimmed = False
        attestations = patatt.validate_message(msgbytes, sources)
        if not any(a[0] == patatt.RES_VALID for a in attestations) and any(
            a[0] == patatt.RES_BADSIG for a in attestations
        ):
            # Content after the l= length breaks the signature, so try
            # again on the trimmed body. Only a bad signature can turn
            # good this way: a missing key stays missing.
            retry = patatt.validate_message(msgbytes, sources, trim_body=True)
            if any(a[0] == patatt.RES_VALID for a in retry):
                trimmed = True
                attestations = retry

        results: List[PatattResult] = list()
        for result, identity, signtime, keysrc, keyalgo, errors in attestations:
            if keysrc and keysrc.startswith('(default keyring)/'):
                fpr = keysrc.split('/', 1)[1]
                uids = get_gpg_uids(fpr)
                idmatch = False
                for uid in uids:
                    if identity and uid.find(identity) >= 0:
                        idmatch = True
                        break
                if not idmatch:
                    # Take the first identity in the list and use that instead
                    parts = email.utils.parseaddr(uids[0])
                    identity = parts[1]
            results.append((result, identity, signtime, keysrc, keyalgo, errors))
        return trimmed, results

    def _load_patatt_attestors(self) -> None:
        # This should be always the case, but assert it anyway
        assert isinstance(self._attestors, list)

        config = get_main_config()
        sources = get_keyring_sources()

        # Push our logger and GPGBIN into patatt
        patatt.logger = logger
        assert isinstance(config['gpgbin'], str), (
            'gpgbin config value is not a string: %s' % str(config['gpgbin'])
        )
        patatt.GPGBIN = config['gpgbin']

        logger.debug('Loading patatt attestations with sources=%s', str(sources))

        msgbytes = self.msg.as_bytes(policy=emlpolicy)
        digest = _patatt_digest(msgbytes, sources, patatt.GPGBIN)
        recalled = _patatt_recall(digest)
        if recalled is not None:
            trimmed, attestations = recalled
        else:
            trimmed, attestations = self._validate_patatt(msgbytes, sources)
            if attestations and all(
                a[0] in (patatt.RES_VALID, patatt.RES_BADSIG) for a in attestations
            ):
                _patatt_remember(digest, trimmed, attestations)

        attestors: List[LoreAttestor] = list()
        for result, identity, signtime, keysrc, keyalgo, errors in attestations:
            if signtime:
                signdt = LoreAttestor.parse_ts(signtime)
            else:
                signdt = None
            attestor = LoreAttestorPatatt(
                result, identity, signdt, keysrc, keyalgo, errors
            )
            if (
                result == patatt.RES_NOKEY
                and keyalgo == 'ed25519'
                and identity
                and self._check_embedded_key(attestor, msgbytes, identity, sources)
            ):
                trimmed = True
            attestors.append(attestor)

        if trimmed:
            # If we only succeeded after trimming the body, then we MUST set the body
            # to that value, otherwise someone can append arbitrary content after the l= value
            # limit message.
            self._trim_body()

        self._attestors += attestors

    def _check_embedded_key(
        self,
        attestor: 'LoreAttestor',
        msgbytes: bytes,
        identity: str,
        sources: List[str],
    ) -> bool:
        """Check a "no key" ed25519 signature against the key in the message.

        This is the first step of trust on first use (see :mod:`b4.tofu`).
        A signature that fails with its own key is a bad signature.  A
        valid one gets ``tofu_pk`` set, and stays non-passing until the
        TOFU layer decides what it means.  If a keyring has the same key
        under a different selector, the signature is simply valid.

        Returns True if the signature only passed on the trimmed body.
        """
        from b4 import tofu

        if not tofu.enabled():
            return False
        checked = tofu.verify_embedded(self, msgbytes, identity)
        if checked is None:
            return False
        pk, valid, trimmed = checked
        if not valid:
            attestor.have_key = True
            attestor.errors.append(
                '%s failed to validate with the key in the message' % identity
            )
            return False
        keyring = tofu.keyring_keys(identity, sources)
        if pk in keyring:
            logger.debug('Keyring has %s under another selector', identity)
            attestor.passing = True
            attestor.have_key = True
            attestor.keysrc = '(keyring, other selector)'
            return trimmed
        attestor.tofu_pk = pk
        attestor.tofu_keyring = keyring
        return trimmed

    def get_tofu_status(self, attestor: 'LoreAttestor') -> Optional[Dict[str, Any]]:
        """Return the live TOFU status of *attestor* (see :func:`b4.tofu.evaluate`)."""
        if not attestor.tofu_pk:
            return None
        from b4 import tofu

        return tofu.evaluate(attestor, self)

    @staticmethod
    def run_local_check(
        cmdargs: List[str], ident: str, msg: EmailMessage, nocache: bool = False
    ) -> List[Tuple[str, str]]:
        cacheid = ' '.join(cmdargs) + ident
        if not nocache:
            cachedata = get_cache(cacheid, suffix='checks', as_json=True)
            if cachedata is not None:
                assert isinstance(cachedata, list), (
                    'Cache data for %s is not a list: %s' % (cacheid, str(cachedata))
                )
                return cachedata

        logger.debug('Checking ident=%s using %s', ident, cmdargs[0])
        bdata = LoreMessage.get_msg_as_bytes(msg)
        topdir = git_get_toplevel()
        mycmd = os.path.basename(cmdargs[0])
        ecode, out, err = _run_command(cmdargs, stdin=bdata, rundir=topdir)
        report = list()

        out = out.strip()
        out_lines = out.decode(errors='replace').split('\n') if out else list()
        for line in out_lines:
            flag = 'fail' if 'ERROR:' in line else 'warning'
            # Remove '-:' from the start of the line, because it's never useful
            if line.startswith('-:'):
                line = line[2:]
            report.append((flag, f'{mycmd}: {line}'))

        err = err.strip()
        err_lines = err.decode(errors='replace').split('\n') if err else list()
        for line in err_lines:
            if line.startswith('-:'):
                line = line[2:]
            report.append(('fail', f'{mycmd}: {line}'))

        if (not out_lines) and (not err_lines):
            if ecode:
                report.append(('fail', f'{mycmd}: Exited with error code {ecode}'))
            else:
                report.append(('success', f'{mycmd}: passed all checks'))

        save_cache(report, cacheid, suffix='checks', is_json=True)
        return report

    def load_local_ci_status(self, checkcmds: List[List[str]]) -> None:
        # TODO: currently ignoring --no-cache
        if self.local_ci_status is None:
            self.local_ci_status = list()
            for cmdargs in checkcmds:
                status = LoreMessage.run_local_check(cmdargs, self.msgid, self.msg)
                if status:
                    self.local_ci_status.extend(status)

    @staticmethod
    def get_patchwork_data_by_msgid(msgid: str) -> Dict[str, str]:
        config = get_main_config()
        pwkey = get_pw_key(config)
        pwurl = str(config.get('pw-url', ''))
        pwproj = str(config.get('pw-project', ''))
        if not (pwkey and pwurl and pwproj):
            logger.debug(
                'Patchwork support requires pw-url, pw-project, and pw-key or pw-user'
            )
            raise LookupError('Error looking up %s in patchwork' % msgid)

        cachedata = get_cache(pwurl + pwproj + msgid, suffix='lookup', as_json=True)
        if cachedata is not None:
            assert isinstance(cachedata, dict), (
                'Cache data for %s is not a dict: %s' % (msgid, str(cachedata))
            )
            return cachedata

        pses, url = get_patchwork_session(pwkey, pwurl)
        patches_url = '/'.join((url, 'patches'))
        params = [
            ('project', pwproj),
            ('archived', 'false'),
            ('msgid', msgid),
        ]
        pwdata: Optional[Dict[str, str]] = None
        try:
            logger.debug('looking up patch_id of msgid=%s', msgid)
            rsp = pses.get(patches_url, params=params, stream=False)
            rsp.raise_for_status()
            pdata = rsp.json()
            for entry in pdata:
                patch_id = entry.get('id')
                if patch_id:
                    # cache this one
                    pwdata = entry
                    break
            rsp.close()
        except requests.exceptions.RequestException as ex:
            logger.debug('Patchwork REST error: %s', ex)
            raise LookupError('Error looking up %s in patchwork' % msgid) from ex
        if not pwdata:
            logger.debug('Not able to look up patchwork data for %s', msgid)
            raise LookupError('Error looking up %s in patchwork' % msgid)
        save_cache(pwdata, pwurl + pwproj + msgid, suffix='lookup', is_json=True)
        return pwdata

    def get_patchwork_info(self) -> Optional[Dict[str, str]]:
        if not self.pwhash:
            return None
        try:
            return LoreMessage.get_patchwork_data_by_msgid(self.msgid)
        except LookupError:
            return None

    def load_pw_ci_status(self) -> None:
        logger.debug('Loading CI status for %s', self.msgid)
        pwdata = self.get_patchwork_info()
        if not pwdata:
            return
        ci_status = pwdata.get('check', 'pending')
        if ci_status not in CI_FLAGS_FANCY:
            logger.debug('  unknown CI status: ci_status')
        logger.debug('ci_state for %s: %s', self.msgid, ci_status)
        self.pw_ci_status = ci_status

    def get_attestation_status(
        self, attpolicy: str, maxdays: int = 0, tofu: bool = False
    ) -> Tuple[List[Dict[str, Any]], bool, bool]:
        """Get attestation status for this message.

        Args:
            attpolicy: Attestation policy ('off', 'softfail', 'hardfail')
            maxdays: Maximum allowed time drift in days (0 to disable)
            tofu: Report the trust-on-first-use status of signatures that
                no keyring has a key for.  Without it, they show as 'nokey'.

        Returns:
            Tuple of (attestations, overall_passing, critical) where:
            - attestations: List of dicts with keys:
                - status: 'signed', 'badsig', 'nokey', or with *tofu* also
                  'tofu', 'tofu-new', 'tofu-changed', 'tofu-retired',
                  'tofu-rejected'
                - identity: The attestor identity (e.g., 'ed25519/user@example.com')
                - mismatch: From address if identity doesn't match (optional)
                - passing: Boolean for this specific attestor
                - tofu: the dict from :func:`b4.tofu.evaluate` (tofu statuses only)
            - overall_passing: True if no failures (including when no attestation info)
            - critical: True if hardfail policy triggered
        """
        attestations: List[Dict[str, Any]] = []
        has_passing = False
        has_failing = False
        critical = False

        for attestor in self.attestors:
            tofu_info = self.get_tofu_status(attestor) if tofu else None
            if tofu_info is not None:
                att_tofu = self._tofu_attestation(attestor, tofu_info, maxdays)
                attestations.append(att_tofu)
                if att_tofu['passing']:
                    has_passing = True
                    continue
                # Like "nokey", a key seen for the first time proves
                # nothing yet, so it is never passing and never critical
                has_failing = True
                if attpolicy == 'hardfail' and att_tofu['status'] in (
                    'badsig',
                    'tofu-changed',
                    'tofu-rejected',
                ):
                    critical = True
                continue

            if (
                attestor.passing
                and maxdays
                and not attestor.check_time_drift(self.date, maxdays)
            ):
                logger.debug('The time drift is too much, marking as non-passing')
                attestor.passing = False

            if not attestor.passing:
                # Is it a person-trailer for which we have a key?
                if attestor.level == 'person':
                    if attestor.have_key:
                        # This was signed, and we have a key, but it's failing
                        has_failing = True
                        attestations.append(
                            {
                                'status': 'badsig',
                                'identity': attestor.trailer,
                                'passing': False,
                            }
                        )
                    elif attpolicy in ('softfail', 'hardfail'):
                        has_failing = True
                        attestations.append(
                            {
                                'status': 'nokey',
                                'identity': attestor.trailer,
                                'passing': False,
                            }
                        )
                        # This is not critical even in hardfail
                        continue
                elif attpolicy in ('softfail', 'hardfail'):
                    has_failing = True
                    attestations.append(
                        {
                            'status': 'badsig',
                            'identity': attestor.trailer,
                            'passing': False,
                        }
                    )

                if attpolicy == 'hardfail':
                    critical = True
            else:
                identity_passing = False
                if attestor.check_identity(self.fromemail):
                    identity_passing = True
                else:
                    # Do we have an x-original-from?
                    xofh = self.msg.get('X-Original-From')
                    if xofh:
                        logger.debug('Using X-Original-From for identity check')
                        xpair = email.utils.getaddresses([xofh])[0]
                        if attestor.check_identity(xpair[1]):
                            identity_passing = True
                            # Fix our fromname and fromemail, mostly for thanks-tracking
                            self.fromname = xpair[0]
                            self.fromemail = xpair[1]
                            # Drop the reply-to header if it's exactly the same
                            for header in list(_raw_headers(self.msg)):
                                if (
                                    header[0].lower() == 'reply-to'
                                    and header[1].find(xpair[1]) > 0
                                ):
                                    _raw_headers(self.msg).remove(header)

                has_passing = True
                att_info: Dict[str, Any] = {
                    'status': 'signed',
                    'identity': attestor.trailer,
                    'passing': True,
                }
                if not identity_passing:
                    att_info['mismatch'] = self.fromemail
                attestations.append(att_info)

        # No attestation info or has at least one passing = overall passing
        # Only fail if we have failures and no passing attestors
        overall_passing = not has_failing or has_passing
        return attestations, overall_passing, critical

    def _tofu_attestation(
        self, attestor: 'LoreAttestor', tofu_info: Dict[str, Any], maxdays: int
    ) -> Dict[str, Any]:
        """Turn a TOFU decision into one entry of get_attestation_status()."""
        from b4 import tofu

        status = tofu_info['status']
        passing = status in tofu.PASSING_STATUSES
        # The signature is valid with its own key for "tofu" and
        # "tofu-new", so a stale signature is suspicious for both
        valid = status in ('tofu', 'tofu-new')
        if valid and maxdays and attestor.signtime is not None:
            # Same rule as LoreAttestor.check_time_drift()
            sdrift = attestor.signtime - self.date
            if sdrift > datetime.timedelta(days=maxdays):
                attestor.errors.append(
                    'Time drift between Date and t too great (%s)' % sdrift
                )
                logger.debug('The time drift is too much, marking as badsig')
                return {
                    'status': 'badsig',
                    'identity': attestor.trailer,
                    'passing': False,
                }
        att: Dict[str, Any] = {
            'status': status,
            'identity': attestor.trailer,
            'passing': passing,
            'tofu': tofu_info,
        }
        if attestor.identity is not None and not tofu.sender_matches(
            self, attestor.identity
        ):
            att['mismatch'] = self.fromemail
        return att

    def get_attestation_trailers(
        self, attpolicy: str, maxdays: int = 0
    ) -> Tuple[Optional[str], List[str], bool]:
        """Get formatted attestation trailers with checkmarks for display.

        Args:
            attpolicy: Attestation policy ('off', 'softfail', 'hardfail')
            maxdays: Maximum allowed time drift in days (0 to disable)

        Returns:
            Tuple of (checkmark, trailers, critical) where:
            - checkmark: Overall pass/fail checkmark character (with ANSI codes if configured)
            - trailers: List of formatted trailer strings with checkmarks
            - critical: True if hardfail policy triggered
        """
        attestations, _overall_passing, critical = self.get_attestation_status(
            attpolicy, maxdays, tofu=True
        )

        config = get_main_config()
        if config['attestation-checkmarks'] == 'fancy':
            pass_mark = ATT_PASS_FANCY
            fail_mark = ATT_FAIL_FANCY
            new_mark = ATT_NEW_FANCY
        else:
            pass_mark = ATT_PASS_SIMPLE
            fail_mark = ATT_FAIL_SIMPLE
            new_mark = ATT_NEW_SIMPLE

        trailers = []
        checkmark = None

        for att in attestations:
            if 'tofu' in att:
                mark, trailer = self._tofu_trailer(att, pass_mark, fail_mark, new_mark)
                if checkmark is None:
                    checkmark = mark
                trailers.append(trailer)
            elif att['passing']:
                mark = pass_mark
                if checkmark is None:
                    checkmark = mark
                if 'mismatch' in att:
                    trailers.append(
                        f'{mark} Signed: {att["identity"]} (From: {att["mismatch"]})'
                    )
                else:
                    trailers.append(f'{mark} Signed: {att["identity"]}')
            else:
                mark = fail_mark
                if checkmark is None:
                    checkmark = mark
                if att['status'] == 'badsig':
                    trailers.append(f'{mark} BADSIG: {att["identity"]}')
                elif att['status'] == 'nokey':
                    trailers.append(f'{mark} No key: {att["identity"]}')

        return checkmark, trailers, critical

    @staticmethod
    def _tofu_trailer(
        att: Dict[str, Any], pass_mark: str, fail_mark: str, new_mark: str
    ) -> Tuple[str, str]:
        """Format one TOFU attestation as (checkmark, trailer)."""
        info = att['tofu']
        status = att['status']
        identity = att['identity']
        if status == 'tofu':
            mark = pass_mark
            notes = f'TOFU: {info["count"]} series'
            if info['retired']:
                notes += ', retired'
            trailer = f'{mark} Signed: {identity} ({notes})'
        elif status == 'tofu-new':
            mark = new_mark
            trailer = f'{mark} Signed: {identity} (TOFU: new key)'
        else:
            mark = fail_mark
            label = {
                'tofu-changed': 'KEY CHANGED',
                'tofu-rejected': 'REJECTED KEY',
                'tofu-retired': 'RETIRED KEY',
            }.get(status, status)
            trailer = f'{mark} {label}: {identity}'
        if 'mismatch' in att:
            trailer += f' (From: {att["mismatch"]})'
        return mark, trailer

    def __repr__(self) -> str:
        out = list()
        out.append('msgid: %s' % self.msgid)
        out.append(str(self.lsubject))

        out.append('  fromname: %s' % self.fromname)
        out.append('  fromemail: %s' % self.fromemail)
        out.append('  date: %s' % str(self.date))
        out.append('  in_reply_to: %s' % self.in_reply_to)

        # Header-based info
        out.append('  --- begin body ---')
        for line in self.body.split('\n'):
            out.append('  |%s' % line)
        out.append('  --- end body ---')

        # Body and body-based info
        out.append('  has_diff: %s' % self.has_diff)
        out.append('  has_diffstat: %s' % self.has_diffstat)
        out.append('  --- begin my trailers ---')
        for trailer in self.trailers:
            out.append('  |%s' % str(trailer))
        out.append('  --- begin followup trailers ---')
        for trailer in self.followup_trailers:
            out.append('  |%s' % str(trailer))
        out.append('  --- end trailers ---')
        out.append('  --- begin attestors ---')
        for attestor in self.attestors:
            out.append('  |%s' % str(attestor))
        out.append('  --- end attestors ---')

        return '\n'.join(out)

    @staticmethod
    def get_payload(msg: EmailMessage, use_patch: bool = True) -> Tuple[str, str]:
        """
        :returns: Tuple[decoded body, original charset]
        """
        # walk until we find the first text/plain part
        mcharset = msg.get_content_charset()
        if not mcharset:
            mcharset = 'utf-8'

        mbody = None
        for part in msg.walk():
            cte = part.get_content_type()
            if cte.find('/plain') < 0 and cte.find('/x-patch') < 0:
                continue
            bpayload = part.get_payload(decode=True)
            if bpayload is None or not isinstance(bpayload, bytes):
                continue
            pcharset = part.get_content_charset()
            if not pcharset:
                pcharset = mcharset
            try:
                payload = bpayload.decode(pcharset, errors='replace')
                mcharset = pcharset
            except LookupError:
                # what kind of encoding is that?
                # Whatever, we'll use utf-8 and hope for the best
                payload = bpayload.decode('utf-8', errors='replace')
                part.set_param('charset', 'utf-8')
                mcharset = 'utf-8'
            if mbody is None:
                mbody = payload
                continue
            # If we already found a body, but we now find something that contains a diff,
            # then we prefer this part
            if use_patch and DIFF_RE.search(payload):
                mbody = payload
        if mbody is None:
            # No usable parts found
            logger.debug('  No plain or patch parts found in message')
            # We need to return something, so let's just return an empty string
            mbody = ''

        return mbody, mcharset

    @staticmethod
    def clean_header(hdrval: Optional[str]) -> str:
        if hdrval is None:
            return ''

        if hdrval.find('=?') >= 0:
            # Do we have any email addresses in there?
            if re.search(r'<\S+@\S+>', hdrval, flags=re.I | re.M):
                newaddrs = list()
                for addr in email.utils.getaddresses([hdrval]):
                    if addr[0].find('=?') >= 0:
                        # Nothing wrong with nested calls, right?
                        addr = (LoreMessage.clean_header(addr[0]), addr[1])
                    # Work around https://github.com/python/cpython/issues/100900
                    if re.search(r'[^\w\s]', addr[0]):
                        quoted = email.utils.quote(addr[0])
                        newaddrs.append(f'"{quoted}" <{addr[1]}>')
                    else:
                        newaddrs.append(email.utils.formataddr(addr))
                return ', '.join(newaddrs)

            decoded = ''
            for hstr, hcs in email.header.decode_header(hdrval):
                if hcs is None:
                    hcs = 'utf-8'
                try:
                    decoded += hstr.decode(hcs, errors='replace')
                except LookupError:
                    # Try as utf-8
                    decoded += hstr.decode('utf-8', errors='replace')
                except (UnicodeDecodeError, AttributeError):
                    decoded += hstr
        else:
            decoded = hdrval

        new_hdrval = re.sub(r'\n?\s+', ' ', decoded)
        return new_hdrval.strip()

    @staticmethod
    def make_reply_addrs(
        to_addrs: List[Tuple[str, str]],
        cc_addrs: List[Tuple[str, str]],
    ) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
        """Deduplicate To and Cc address lists for a reply.

        Removes duplicates within To, then removes any Cc entries that
        already appear in To.  Comparison is case-insensitive on the
        email address part.  Order is preserved.
        """
        seen: Set[str] = set()
        deduped_to: List[Tuple[str, str]] = []
        for name, addr in to_addrs:
            laddr = addr.lower()
            if laddr not in seen:
                seen.add(laddr)
                deduped_to.append((name, addr))
        deduped_cc: List[Tuple[str, str]] = []
        for name, addr in cc_addrs:
            laddr = addr.lower()
            if laddr not in seen:
                seen.add(laddr)
                deduped_cc.append((name, addr))
        return deduped_to, deduped_cc

    def make_reply(
        self, body: str, mailfrom: Optional[Tuple[str, str]] = None
    ) -> EmailMessage:
        """Build a reply EmailMessage addressing this message.

        Handles Reply-To → To promotion, folds the original To into Cc,
        deduplicates via make_reply_addrs(), and sets In-Reply-To, References,
        Date and Message-Id correctly.  Pass *mailfrom* as a (name, email)
        tuple to override the value from get_mailfrom().
        """
        if mailfrom is None:
            mailfrom = get_mailfrom()
        user_name, user_email = mailfrom

        subject = self.full_subject
        if not self.reply:
            subject = f'Re: {subject}'

        try:
            reply_to = email.utils.getaddresses(
                [str(x) for x in self.msg.get_all('reply-to', [])]
            )
        except Exception:
            reply_to = []
        if reply_to:
            to_addrs = reply_to
        else:
            to_addrs = [(self.fromname, self.fromemail)]

        try:
            orig_to = email.utils.getaddresses(
                [str(x) for x in self.msg.get_all('to', [])]
            )
        except Exception:
            orig_to = []
        try:
            orig_cc = email.utils.getaddresses(
                [str(x) for x in self.msg.get_all('cc', [])]
            )
        except Exception:
            orig_cc = []

        deduped_to, deduped_cc = LoreMessage.make_reply_addrs(
            to_addrs, orig_to + orig_cc
        )
        deduped_to, deduped_cc = apply_me_too(
            deduped_to, deduped_cc, mailfrom, get_me_too_mode('send-me-too')
        )

        msg = EmailMessage()
        msg.set_payload(body, charset='utf-8')
        msg['Subject'] = subject
        msg['From'] = format_addrs([(user_name, user_email)], clean=False)
        msg['To'] = format_addrs(deduped_to, clean=False)
        if deduped_cc:
            msg['Cc'] = format_addrs(deduped_cc, clean=False)
        msg['In-Reply-To'] = f'<{self.msgid}>'
        references = LoreMessage.clean_header(self.msg.get('References', '') or '')
        msg['References'] = f'{references} <{self.msgid}>'.strip()
        msg['Date'] = email.utils.formatdate(localtime=True)
        msg['Message-Id'] = make_msgid(idstring='b4-reply', allow_custom_msgid_cmd=True)
        return msg

    @staticmethod
    def wrap_header(
        hdr: Tuple[str, str],
        width: int = 75,
        nl: str = '\n',
        transform: Literal['encode', 'decode', 'preserve'] = 'preserve',
    ) -> bytes:
        hname, hval = hdr
        if hname.lower() in ('to', 'cc', 'from', 'x-original-from'):
            _parts = [f'{hname}: ']
            first = True
            for addr in email.utils.getaddresses([hval]):
                if transform == 'encode' and not addr[0].isascii():
                    addr = (
                        email.quoprimime.header_encode(
                            addr[0].encode(), charset='utf-8'
                        ),
                        addr[1],
                    )
                    qp = format_addrs([addr], clean=False)
                elif transform == 'decode':
                    qp = format_addrs([addr], clean=True)
                else:
                    qp = format_addrs([addr], clean=False)
                # See if there is enough room on the existing line
                if first:
                    _parts[-1] += qp
                    first = False
                    continue
                if len(_parts[-1] + ', ' + qp) > width:
                    _parts[-1] += ', '
                    _parts.append(qp)
                    continue
                _parts[-1] += ', ' + qp
        else:
            if transform == 'decode' and hval.find('?=') >= 0:
                hdata = f'{hname}: ' + LoreMessage.clean_header(hval)
            else:
                hdata = f'{hname}: {hval}'
            if transform != 'encode' or hval.isascii():
                if len(hdata) <= width:
                    return hdata.encode()
                # Use simple textwrap, with a small trick that ensures that long non-breakable
                # strings don't show up on the next line from the bare header
                hdata = hdata.replace(': ', ':_', 1)
                wrapped = textwrap.wrap(
                    hdata,
                    break_long_words=False,
                    break_on_hyphens=False,
                    subsequent_indent=' ',
                    width=width,
                )
                return nl.join(wrapped).replace(':_', ': ', 1).encode()

            qp = f'{hname}: ' + email.quoprimime.header_encode(
                hval.encode(), charset='utf-8'
            )
            # is it longer than width?
            if len(qp) <= width:
                return qp.encode()

            _parts = list()
            while len(qp) > width:
                wrapat = width - 2
                if len(_parts):
                    # Also allow for the ' ' at the front on continuation lines
                    wrapat -= 1
                # Make sure we don't break on a =XX escape sequence
                while '=' in qp[wrapat - 2 : wrapat]:
                    wrapat -= 1
                _parts.append(qp[:wrapat] + '?=')
                qp = '=?utf-8?q?' + qp[wrapat:]
            _parts.append(qp)
        return f'{nl} '.join(_parts).encode()

    @staticmethod
    def get_msg_as_bytes(
        msg: EmailMessage,
        nl: str = '\n',
        headers: Literal['encode', 'decode', 'preserve'] = 'preserve',
    ) -> bytes:
        bdata = b''
        for hname, hval in msg.items():
            bdata += (
                LoreMessage.wrap_header((hname, str(hval)), nl=nl, transform=headers)
                + nl.encode()
            )
        bdata += nl.encode()
        payload = msg.get_payload(decode=True)
        if not isinstance(payload, bytes):
            # Ensure per-patch checkers always receive usable input even if from a local mbox
            body_text, _charset = LoreMessage.get_payload(msg, use_patch=True)
            payload = body_text.encode('utf-8', errors='replace')
        for bline in payload.split(b'\n'):
            bdata += re.sub(rb'[\r\n]*$', b'', bline) + nl.encode()
        return bdata

    @staticmethod
    def get_parts_from_header(hstr: str) -> Dict[str, str]:
        hstr = re.sub(r'\s*', '', hstr)
        hdata = dict()
        for chunk in hstr.split(';'):
            parts = chunk.split('=', 1)
            if len(parts) < 2:
                continue
            hdata[parts[0]] = parts[1]
        return hdata

    @staticmethod
    def get_clean_msgid(msg: EmailMessage, header: str = 'Message-Id') -> Optional[str]:
        return liblore.utils.get_clean_msgid(msg, header)

    @staticmethod
    def get_preferred_duplicate(msg1: EmailMessage, msg2: EmailMessage) -> EmailMessage:
        config = get_main_config()
        listidpref = config['listid-preference']
        if not isinstance(listidpref, list):
            listidpref = [str(listidpref)]
        return liblore.utils.get_preferred_duplicate(
            msg1, msg2, listid_preference=listidpref
        )

    @staticmethod
    def get_patch_id(diff: str) -> Optional[str]:
        gitargs = ['patch-id', '--stable']
        ecode, out = git_run_command(None, gitargs, stdin=diff.encode())
        if ecode > 0 or not len(out.strip()):
            return None
        return out.split(maxsplit=1)[0]

    @staticmethod
    def get_diff_hash(body: str) -> Optional[str]:
        """Hash only the diff in a message body, ignoring how it was made.

        Unlike git patch-id, this also works for diffs that lack "diff --git"
        headers, such as the quilt output in akpm's mm-commits notices, so a
        quilt copy of a patch hashes the same as the git original.
        """
        start = DIFF_RE.search(body)
        if not start:
            return None
        diff = body[start.start() :].rsplit('\n-- \n', 1)[0]
        # quilt writes "--- a/file~patchname" for the old side
        diff = re.sub(r'^(---\s+\S+?)~\S*$', r'\1', diff, flags=re.M)
        return LoreMessage.get_patchwork_hash(diff)

    @staticmethod
    def get_patchwork_hash(diff: str) -> str:
        """Generate a hash from a diff. Lifted verbatim from patchwork."""

        prefixes = ['-', '+', ' ']
        hashed = hashlib.sha1()

        for line in diff.split('\n'):
            if len(line) <= 0:
                continue

            hunk_match = HUNK_RE.match(line)
            filename_match = FILENAME_RE.match(line)

            if filename_match:
                # normalize -p1 top-directories
                if filename_match.group(1) == '---':
                    filename = 'a/'
                else:
                    filename = 'b/'
                filename += '/'.join(filename_match.group(2).split('/')[1:])

                line = filename_match.group(1) + ' ' + filename
            elif hunk_match:
                # remove line numbers, but leave line counts
                def fn(x: Optional[str]) -> int:
                    if not x:
                        return 1
                    return int(x)

                line_nos = list(map(fn, hunk_match.groups()))
                line = '@@ -%d +%d @@' % tuple(line_nos)
            elif line[0] in prefixes:
                # if we have a +, - or context line, leave as-is
                pass
            else:
                # other lines are ignored
                continue

            hashed.update((line + '\n').encode('utf-8'))

        return hashed.hexdigest()

    @staticmethod
    def get_indexes(diff: str) -> Set[Tuple[str, str, str, str]]:
        indexes = set()
        oldfile = None
        newfile = None
        fmod = None
        for line in diff.split('\n'):
            if not (
                line.startswith(
                    (
                        'diff ',
                        'index ',
                        'new file mode ',
                        'deleted file mode ',
                        'old mode ',
                    )
                )
            ):
                continue
            matches = re.search(r'^diff\s+--git\s+\w/(.*)\s+\w/(.*)$', line)
            if matches:
                oldfile = matches.groups()[0]
                newfile = matches.groups()[1]
                # mode is per-file state; a value left over from the
                # previous file must not leak onto this one
                fmod = None
                continue
            matches = re.search(
                r'^(?:new file mode|deleted file mode|old mode) (\d+)$', line
            )
            if matches:
                fmod = matches.groups()[0]
            matches = re.search(r'^index\s+([\da-f]+)\.\.[\da-f]+.*$', line)
            if matches and oldfile is not None and newfile is not None:
                ohash = matches.groups()[0]
                if not fmod:
                    matches = re.search(r'^index\s+[\da-f]+\.\.[\da-f]+\s+(\d+)$', line)
                    if matches:
                        fmod = matches.groups()[0]
                if not fmod:
                    # fall back if we can't figure it out
                    fmod = '100644'
                indexes.add((oldfile, ohash, newfile, fmod))
        return indexes

    @staticmethod
    def _find_comment_end(lines: List[str], start: int) -> Optional[int]:
        """Find the line that closes the [ ... ] comment opened on lines[start].

        Brackets can nest, as in arr[0], so the comment ends where its
        opening bracket closes. To keep regular text such as "[1] https://..."
        out, that has to be at the end of a line, with no blank line before it.
        """
        depth = 0
        for pos in range(start, len(lines)):
            text = lines[pos].strip()
            if not text:
                return None
            for chpos, char in enumerate(text):
                if char == '[':
                    depth += 1
                elif char == ']':
                    depth -= 1
                    if depth == 0:
                        return pos if chpos == len(text) - 1 else None
        return None

    @staticmethod
    def find_trailers(
        body: str, followup: bool = False
    ) -> Tuple[List[LoreTrailer], List[str]]:
        """Find trailers before the email signature, ignoring '---' boundaries."""
        ignores = {'phone', 'mail', 'email', 'e-mail', 'prerequisite-message-id'}
        headers = {'subject', 'date', 'from'}
        links = {'link', 'buglink', 'closes'}
        nonperson = links | {
            'fixes',
            'subject',
            'date',
            'obsoleted-by',
            'change-id',
            'base-commit',
        }
        # Ignore everything below standard email signature marker
        body = body.split('\n-- \n', 1)[0].strip() + '\n'
        # Fix some more common copypasta trailer wrapping
        # Fixes: abcd0123 (foo bar
        # baz quux)
        body = re.sub(
            r'^(\S+:\s+[\da-f]+\s+\([^)]+)\n([^\n]+\))',
            lambda m: f'{m[1].rstrip()} {m[2].lstrip()}',
            body,
            flags=re.M,
        )
        # Signed-off-by: Long Name
        # <email.here@example.com>
        body = re.sub(r'^(\S+:\s+[^<]+)\n(<[^>]+>)$', r'\1 \2', body, flags=re.M)
        # Signed-off-by: Foo foo <foo@foo.com>
        # [for the thing that the thing is too long the thing that is
        # thing but thing]
        # (too false-positivey, commented out)
        # body = re.sub(r'^(\[[^]]+)\n([^]]+]$)', r'\1 \2', body, flags=re.M)
        trailers: List[LoreTrailer] = list()
        others: List[str] = list()
        was_trailer = False
        was_comment = False
        lines = [x.strip('\r') for x in body.split('\n')]
        at = 0
        while at < len(lines):
            line = lines[at]
            at += 1
            matches = re.search(r'^\s*(\w\S+):\s+(\S.*)', line, flags=re.I)
            if matches:
                oname, ovalue = list(matches.groups())
                # We only accept headers if we haven't seen any non-trailer lines
                lname = oname.lower()
                if lname in ignores:
                    logger.debug('Ignoring %d: %s (known non-trailer)', at, line)
                    continue
                if len(others) and lname in headers:
                    logger.debug(
                        'Ignoring %d: %s (header after other content)', at, line
                    )
                    continue
                if followup:
                    if not lname.isascii():
                        logger.debug(
                            'Ignoring %d: %s (known non-ascii follow-up trailer)',
                            at,
                            lname,
                        )
                        continue
                    mperson = re.search(r'\S+@\S+\.\S+', ovalue)
                    if not mperson and lname not in nonperson:
                        logger.debug(
                            'Ignoring %d: %s (not a recognized non-person trailer)',
                            at,
                            line,
                        )
                        continue
                    mlink = re.search(r'https?://', ovalue)
                    if mlink and lname not in links:
                        logger.debug(
                            'Ignoring %d: %s (not a recognized link trailer)', at, line
                        )
                        continue

                if lname == 'fixes' and not re.search(r'^[0-9a-f]{6,}', ovalue):
                    logger.debug(
                        'Ignoring %d: %s (Fixes: value does not match expected hash format)',
                        at,
                        line,
                    )
                    continue

                extinfo = None
                mextinfo = re.search(r'(.*\S+)(\s+#[^#]+)$', ovalue)
                if mextinfo:
                    logger.debug('Trailer contains hashtag extinfo: %d: %s', at, line)
                    # Found extinfo of the hashtag genre
                    egr = mextinfo.groups()
                    ovalue = egr[0]
                    extinfo = egr[1]

                was_trailer = True
                was_comment = False
                ltrailer = LoreTrailer(name=oname, value=ovalue, extinfo=extinfo)
                trailers.append(ltrailer)
                continue
            # Is it an extended info comment, e.g.:
            # Signed-off-by: Foo Foo <foo@foo.com>
            # [for the foo bits]
            # Each person changing a patch may add one, so several can follow
            if (was_trailer or was_comment) and line.lstrip().startswith('['):
                end = LoreMessage._find_comment_end(lines, at - 1)
                if end is not None:
                    comment = '\n'.join(lines[at - 1 : end + 1])
                    if was_comment:
                        comment = f'{trailers[-1].extinfo}\n{comment}'
                    trailers[-1].extinfo = comment
                    logger.debug('Extinfo %d-%d: %s', at, end + 1, trailers[-1])
                    at = end + 1
                    was_trailer = False
                    was_comment = True
                    continue
            was_comment = False
            was_trailer = False
            others.append(line)

        return trailers, others

    @staticmethod
    def rebuild_message(
        headers: List[LoreTrailer],
        message: str,
        trailers: List[LoreTrailer],
        basement: str,
        signature: str,
    ) -> str:
        body = ''
        if headers:
            for ltr in headers:
                # There is no [extdata] in git headers, so we omit it
                body += ltr.as_string(omit_extinfo=True) + '\n'
            body += '\n'

        if len(message):
            body += message.rstrip('\r\n') + '\n'
            if len(trailers):
                body += '\n'

        for ltr in trailers:
            body += ltr.as_string() + '\n'

        if len(basement):
            if not len(trailers):
                body += '\n'
            if DIFFSTAT_RE.search(basement) or not (
                basement.strip().startswith('diff --git')
                or basement.lstrip().startswith('--- ')
            ):
                body += '---\n'
            else:
                # We don't need to add a ---
                body += '\n'
            body += basement.lstrip('\r\n') + '\n'

        if len(signature):
            body += '-- \n'
            body += signature.rstrip('\r\n') + '\n'

        return body

    @staticmethod
    def get_body_parts(
        body: str,
        *,
        force_patch_separator: bool = False,
    ) -> Tuple[List[LoreTrailer], str, List[LoreTrailer], str, str]:
        """Split sections and find trailers in the main body's last paragraph."""
        # remove any starting/trailing blank lines
        body = body.replace('\r', '')
        body = body.strip('\n')
        # Extra git-relevant headers, like From:, Subject:, Date:, etc
        githeaders = list()
        # commit message
        message = ''
        # everything below the ---
        basement = ''
        # conformant signature --\s\n
        signature = ''
        sparts = body.rsplit('\n-- \n', 1)
        if len(sparts) > 1:
            signature = sparts[1]
            body = sparts[0]

        # Covers can have a changelog separator before a diffstat is generated.
        # Their callers must request splitting explicitly. For other messages,
        # require diff content so visual separators in replies remain prose.
        parts = [body]
        if force_patch_separator or DIFF_RE.search(body) or DIFFSTAT_RE.search(body):
            parts = re.split(r'^---\s*\n', body, maxsplit=1, flags=re.M)
            if len(parts) == 2:
                basement = parts[1]
            elif body.find('\ndiff ') >= 0:
                parts = body.split('\ndiff ', 1)
                if len(parts) == 2:
                    parts[1] = 'diff ' + parts[1]
                basement = parts[1]
            elif body.find('\n--- a/') >= 0:
                # patches generated by some really peculiar tools
                parts = body.split('\n--- a/', 1)
                if len(parts) == 2:
                    parts[1] = '--- a/' + parts[1]
                basement = parts[1]

        mbody = parts[0].strip('\n')

        # Split into paragraphs
        bpara = mbody.split('\n\n')

        # Is every line of the first part in a header format?
        mparts = list()
        h, o = LoreMessage.find_trailers(bpara[0])
        if len(o):
            # Not everything was a header, so we don't treat it as headers
            mparts.append(bpara[0])
        else:
            githeaders = h

        # Any lines of the last part match the header format?
        trailers, nlines = LoreMessage.find_trailers(bpara[-1])

        if len(bpara) == 1:
            if githeaders == trailers:
                # This is a message that consists of just trailers?
                githeaders = list()
            if nlines:
                message = '\n'.join(nlines)
            return githeaders, message, trailers, basement, signature

        # Add all parts between first and last to mparts
        if len(bpara) > 2:
            mparts += bpara[1:-1]

        if len(nlines):
            # Add them as the last part
            mparts.append('\n'.join(nlines))

        message = '\n\n'.join(mparts)

        return githeaders, message, trailers, basement, signature

    def fix_trailers(
        self,
        extras: Optional[List[LoreTrailer]] = None,
        copyccs: bool = False,
        addmysob: bool = False,
        fallback_order: str = '*',
        omit_trailers: Optional[List[str]] = None,
        *,
        force_patch_separator: bool = False,
    ) -> None:

        config = get_main_config()

        bheaders, message, btrailers, basement, signature = LoreMessage.get_body_parts(
            self.body, force_patch_separator=force_patch_separator
        )

        sobtr = LoreTrailer()
        hasmysob = False
        if sobtr in btrailers:
            # Only our last signoff matters: earlier ones are links in the
            # chain of custody and stay where they are
            at = len(btrailers) - 1 - btrailers[::-1].index(sobtr)
            mysob = btrailers[at]
            # A [ ... ] comment between our signoff and the next signer's
            # describes that signer's changes, so moving our signoff would
            # misattribute it. A # comment is on our own line, so it is ours.
            # Otherwise our signoff moves to the bottom, with its comment.
            nextcomment = bool(
                mysob.extinfo and not mysob.extinfo.lstrip().startswith('#')
            )
            nextsigner = any(x.lname == 'signed-off-by' for x in btrailers[at + 1 :])
            if not (nextcomment and nextsigner):
                hasmysob = True
                del btrailers[at]
                sobtr.extinfo = mysob.extinfo

        new_trailers = self.followup_trailers
        if extras:
            new_trailers += extras

        if sobtr in new_trailers:
            # Our own signoff always moves to the bottom of all trailers
            new_trailers.remove(sobtr)
            addmysob = True

        if copyccs:
            alldests = email.utils.getaddresses(
                [str(x) for x in self.msg.get_all('to', [])]
            )
            alldests += email.utils.getaddresses(
                [str(x) for x in self.msg.get_all('cc', [])]
            )
            # Sort by domain name, then local
            alldests.sort(
                key=lambda x: (
                    x[1].find('@') > 0
                    and x[1].split('@')[1] + x[1].split('@')[0]
                    or x[1]
                )
            )
            for pair in alldests:
                found = False
                for fltr in btrailers + new_trailers:
                    if fltr.email_eq(pair[1]):
                        # already present
                        found = True
                        break

                if not found:
                    if len(pair[0]):
                        altr = LoreTrailer(name='Cc', value=f'{pair[0]} <{pair[1]}>')
                    else:
                        altr = LoreTrailer(name='Cc', value=pair[1])
                    new_trailers.append(altr)

        torder = config.get('trailer-order', fallback_order)
        if not isinstance(torder, str):
            logger.critical(
                'b4.trailer-order must be a string, falling back to default'
            )
            torder = fallback_order

        if torder and torder != '*':
            # this only applies to trailers within our chain of custody, so walk existing
            # body trailers backwards and stop at the outermost Signed-off-by we find (if any)
            for bltr in reversed(btrailers):
                if bltr.lname == 'signed-off-by':
                    break
                btrailers.remove(bltr)
                new_trailers.insert(0, bltr)

            ordered_trailers = list()
            for glob in [x.strip().lower() for x in torder.split(',')]:
                if not len(new_trailers):
                    break
                for ltr in list(new_trailers):
                    if fnmatch.fnmatch(ltr.lname, glob):
                        ordered_trailers.append(ltr)
                        new_trailers.remove(ltr)
            if len(new_trailers):
                # Tack them to the bottom
                ordered_trailers += new_trailers
            new_trailers = ordered_trailers

        attpolicy = config['attestation-policy']
        fixtrailers = btrailers

        # load trailers we should ignore
        ignore_from = config.get('trailers-ignore-from')
        if isinstance(ignore_from, str):
            ignores = [x[1].lower() for x in email.utils.getaddresses([ignore_from])]
        else:
            ignores = list()

        ignored = set()
        for ltr in new_trailers:
            if ltr in fixtrailers or ltr in ignored:
                continue

            if (ltr.addr and ltr.addr[1].lower() in ignores) or (
                ltr.lmsg and ltr.lmsg.fromemail.lower() in ignores
            ):
                logger.info('    x %s', ltr.as_string(omit_extinfo=True))
                ignored.add(ltr)
                continue

            fixtrailers.append(ltr)
            extra = ''
            if ltr.lmsg is not None:
                for attestor in ltr.lmsg.attestors:
                    tofu_info = ltr.lmsg.get_tofu_status(attestor)
                    if tofu_info is not None:
                        # Follow-ups never pin a key, but are checked against
                        # the pins: only a changed or rejected key is critical
                        att = ltr.lmsg._tofu_attestation(attestor, tofu_info, 0)
                        mark, _trailer = ltr.lmsg._tofu_trailer(
                            att,
                            LoreAttestor.mark(True),
                            LoreAttestor.mark(False),
                            LoreAttestor.mark(None),
                        )
                        extra = ' (%s %s)' % (mark, attestor.trailer)
                        if att['status'] in ('tofu-changed', 'tofu-rejected'):
                            from b4 import tofu

                            tofu.print_warnings([ltr.lmsg])
                        if attpolicy == 'hardfail' and att['status'] in (
                            'tofu-changed',
                            'tofu-rejected',
                        ):
                            import sys

                            logger.critical('---')
                            logger.critical(
                                'Exiting due to attestation-policy: hardfail'
                            )
                            sys.exit(1)
                    elif attestor.passing:
                        extra = ' (%s %s)' % (attestor.checkmark, attestor.trailer)
                    elif attpolicy in ('hardfail', 'softfail'):
                        extra = ' (%s %s)' % (attestor.checkmark, attestor.trailer)
                        if attpolicy == 'hardfail':
                            import sys

                            logger.critical('---')
                            logger.critical(
                                'Exiting due to attestation-policy: hardfail'
                            )
                            sys.exit(1)

                logger.info('    + %s%s', ltr.as_string(omit_extinfo=True), extra)
                logger.debug('      origin: %s', ltr.origin)

            elif extras is not None and ltr in extras:
                logger.info('    + %s%s', ltr.as_string(omit_extinfo=True), extra)
                logger.debug('      origin: %s', ltr.origin)

        if addmysob or hasmysob:
            # Tack on our signoff at the bottom
            fixtrailers.append(sobtr)
            if not hasmysob:
                logger.info('    + %s', sobtr.as_string(omit_extinfo=True))

        if omit_trailers and fixtrailers:
            for ltr in fixtrailers:
                if ltr.lname in omit_trailers:
                    fixtrailers.remove(ltr)

        # Build the new commit message in case we're working directly
        # on the tree.
        self.message = self.subject + '\n\n'
        if len(message):
            self.message += message.rstrip('\r\n') + '\n'
            if len(fixtrailers):
                self.message += '\n'
        if len(fixtrailers):
            for ltr in fixtrailers:
                self.message += ltr.as_string() + '\n'
        # Split the basement along '---', in case there is extra info in the
        # message of the commit (used by devs to keep extra info about the patch)
        bparts = re.split(r'^---\n', basement, flags=re.M)
        for bpart in list(bparts):
            # If it's a diff or diffstat, we don't care to keep it
            if DIFF_RE.search(bpart) or DIFFSTAT_RE.search(bpart):
                bparts.remove(bpart)
        if bparts:
            self.message += '---\n' + '---\n'.join(bparts)

        self.body = LoreMessage.rebuild_message(
            bheaders, message, fixtrailers, basement, signature
        )

    def get_am_subject(
        self, indicate_reroll: bool = True, use_subject: Optional[str] = None
    ) -> str:
        # Return a clean patch subject
        parts = ['PATCH']
        if self.lsubject.rfc:
            parts.append('RFC')
        if self.reroll_from_revision:
            if indicate_reroll:
                if self.reroll_from_revision != self.revision:
                    parts.append(
                        'v%d->v%d' % (self.reroll_from_revision, self.revision)
                    )
                else:
                    parts.append(
                        ' %s  v%d'
                        % (' ' * len(str(self.reroll_from_revision)), self.revision)
                    )
            else:
                parts.append('v%d' % self.revision)
        elif not self.revision_inferred:
            parts.append('v%d' % self.revision)
        if not self.lsubject.counters_inferred:
            parts.append('%d/%d' % (self.lsubject.counter, self.lsubject.expected))

        if not use_subject:
            use_subject = self.lsubject.subject

        return '[%s] %s' % (' '.join(parts), use_subject)

    def get_am_message(
        self,
        add_trailers: bool = True,
        addmysob: bool = False,
        extras: Optional[List['LoreTrailer']] = None,
        copyccs: bool = False,
        allowbadchars: bool = False,
    ) -> EmailMessage:
        # Look through the body to make sure there aren't any suspicious unicode control flow chars
        # First, encode into ascii and compare for a quick utf8 presence test
        if (
            not allowbadchars
            and self.body.encode('ascii', errors='replace') != self.body.encode()
        ):
            import unicodedata

            logger.debug(
                'Body contains non-ascii characters. Running Unicode Cf char tests.'
            )
            for line in self.body.split('\n'):
                # Does this line have any unicode?
                if line.encode() == line.encode('ascii', errors='replace'):
                    continue
                ucats = {unicodedata.category(ch) for ch in line.rstrip('\r')}
                # If we have Cf (control flow characters) but not Lo ("letter other") characters,
                # indicating a language other than latin, then there's likely something funky going on
                if 'Cf' in ucats and 'Lo' not in ucats:
                    # find the offending char
                    for at, c in enumerate(line.rstrip('\r')):
                        if unicodedata.category(c) == 'Cf':
                            raise BadCharsError(
                                self.full_subject, line.rstrip('\r'), at, c
                            )

        # Remove anything cut off by scissors
        mi_msg = EmailMessage()
        mi_msg['From'] = LoreMessage.clean_header(self.msg['From'])
        mi_msg['Date'] = LoreMessage.clean_header(self.msg['Date'])
        mi_msg['Subject'] = LoreMessage.clean_header(self.msg['Subject'])
        mi_msg.set_payload(self.body, charset='utf-8')
        mi_msg.set_charset('utf-8')

        # mailinfo reads a single message and never undoes ">From " escaping,
        # so hand it the message as-is rather than as an escaped mbox.
        i, m, p = get_mailinfo(mi_msg.as_bytes(policy=emlpolicy), scissors=True)
        self.body = m.decode() + p.decode()
        if add_trailers:
            self.fix_trailers(copyccs=copyccs, addmysob=addmysob, extras=extras)

        am_msg = EmailMessage()
        hfrom = format_addrs([(str(i.get('Author', '')), str(i.get('Email')))])
        am_msg.add_header(
            'Subject',
            self.get_am_subject(indicate_reroll=False, use_subject=i.get('Subject')),
        )
        am_msg.add_header('From', hfrom)
        am_msg.add_header('Date', str(i.get('Date')))
        am_msg.add_header('Message-Id', f'<{self.msgid}>')
        am_msg.set_payload(self.body, charset='utf-8')
        return am_msg


class LoreSubject:
    full_subject: str
    subject: str
    reply: bool
    resend: bool
    patch: bool
    rfc: bool
    revision: int
    counter: int
    expected: int
    revision_inferred: bool
    counters_inferred: bool
    prefixes: List[str]

    def __init__(self, subject: str, presubject: Optional[str] = None) -> None:
        # Subject-based info
        self.reply = False
        self.resend = False
        self.patch = False
        self.rfc = False
        self.revision = 1
        self.counter = 1
        self.expected = 1
        self.revision_inferred = True
        self.counters_inferred = True
        self.prefixes = list()

        subject = re.sub(r'\s+', ' ', LoreMessage.clean_header(subject)).strip()
        self.full_subject = subject

        # Is it a reply?
        if re.search(r'^(Re|Aw|Fwd):', subject, re.I) or re.search(
            r'^\w{2,3}:\s*\[', subject
        ):
            subject = re.sub(r'^\w{2,3}:\s*\[', '[', subject)
            self.reply = True

        # Remove any brackets inside brackets
        while True:
            oldsubj = subject
            subject = re.sub(r'\[([^]]*)\[([^\[\]]*)]', r'[\1\2]', subject)
            subject = re.sub(r'\[([^]]*)]([^\[\]]*)]', r'[\1\2]', subject)
            if oldsubj == subject:
                break

        # Find all [foo] in the title
        while subject.find('[') == 0:
            matches = re.search(r'^\[([^]]*)]', subject)
            if not matches:
                break

            bracketed = matches.groups()[0].strip()
            # Fix [PATCHv3] to be properly [PATCH v3]
            bracketed = re.sub(r'(patch)(v\d+)', r'\1 \2', bracketed, flags=re.I)

            for chunk in bracketed.split():
                if presubject is not None and chunk in presubject:
                    continue

                # Remove any trailing commas or semicolons
                chunk = chunk.strip(',;')
                if re.search(r'^\d{1,4}/\d{1,4}$', chunk):
                    counters = chunk.split('/')
                    self.counter = int(counters[0])
                    self.expected = int(counters[1])
                    self.counters_inferred = False
                elif re.search(r'^v\d+$', chunk, re.IGNORECASE):
                    self.revision = int(chunk[1:])
                    self.revision_inferred = False
                elif chunk.lower().find('rfc') == 0:
                    self.rfc = True
                elif chunk.lower().find('resend') == 0:
                    self.resend = True
                elif chunk.lower().find('patch') == 0:
                    self.patch = True
                self.prefixes.append(chunk)
            subject = re.sub(r'^\s*\[[^]]*]\s*', '', subject)
        self.subject = subject

    def get_extra_prefixes(self, exclude: Optional[List[str]] = None) -> List[str]:
        ret = list()
        if exclude:
            _exclude = set([x.lower() for x in exclude])
        else:
            _exclude = set()
        for _prf in self.prefixes:
            if _exclude and _prf.lower() in _exclude:
                continue
            if re.search(r'^v\d+$', _prf, flags=re.I):
                continue
            if re.search(r'^\d+/\d+$', _prf):
                continue
            ret.append(_prf)

        return ret

    def get_rebuilt_subject(
        self, eprefixes: Optional[List[str]] = None, presubject: Optional[str] = None
    ) -> str:

        exclude = None
        if eprefixes and 'PATCH' in eprefixes:
            exclude = ['patch']
        _pfx = self.get_extra_prefixes(exclude=exclude)
        if eprefixes:
            for _epfx in eprefixes:
                if _epfx.lower() not in [x.lower() for x in _pfx]:
                    _pfx.append(_epfx)
        if 'patch' not in [x.lower() for x in _pfx]:
            _pfx.insert(0, 'PATCH')
        if self.revision > 1:
            _pfx.append(f'v{self.revision}')
        if self.expected > 1:
            _pfx.append(
                '%s/%s'
                % (str(self.counter).zfill(len(str(self.expected))), self.expected)
            )

        subject = ''
        if len(_pfx):
            subject = '[' + ' '.join(_pfx) + '] ' + self.subject
        else:
            subject = f'[PATCH] {self.subject}'

        if presubject:
            subject = f'{presubject}{subject}'

        return subject

    def get_slug(
        self, sep: str = '_', with_counter: bool = True, with_revision: bool = False
    ) -> str:
        unsafe = self.subject
        if with_counter:
            unsafe = '%04d%s%s' % (self.counter, sep, unsafe)
        if with_revision and self.revision > 1:
            unsafe = f'v{self.revision}{sep}{unsafe}'
        return re.sub(r'\W+', sep, unsafe).strip(sep).lower()

    def __repr__(self) -> str:
        out = list()
        out.append('  full_subject: %s' % self.full_subject)
        out.append('  subject: %s' % self.subject)
        out.append('  reply: %s' % self.reply)
        out.append('  resend: %s' % self.resend)
        out.append('  patch: %s' % self.patch)
        out.append('  rfc: %s' % self.rfc)
        out.append('  revision: %s' % self.revision)
        out.append('  revision_inferred: %s' % self.revision_inferred)
        out.append('  counter: %s' % self.counter)
        out.append('  expected: %s' % self.expected)
        out.append('  counters_inferred: %s' % self.counters_inferred)
        out.append('  prefixes: %s' % ', '.join(self.prefixes))

        return '\n'.join(out)


class LoreAttestor:
    mode: Optional[str]
    level: Optional[str]
    identity: Optional[str]
    signtime: Optional[datetime.datetime]
    keysrc: Optional[str]
    keyalgo: Optional[str]
    passing: bool
    have_key: bool
    errors: List[str]
    # Set when no keyring had a key, but the signature is valid with the
    # ed25519 key the message carries.  passing stays False, so code that
    # does not know about TOFU treats it as "no key".
    tofu_pk: Optional[str]
    # Different keys the keyrings have for this identity under other
    # selectors.  If any, tofu_pk is a key change, not a first sighting.
    tofu_keyring: List[str]

    def __init__(self) -> None:
        self.mode = None
        self.level = None
        self.identity = None
        self.signtime = None
        self.keysrc = None
        self.keyalgo = None
        self.passing = False
        self.have_key = False
        self.errors = list()
        self.tofu_pk = None
        self.tofu_keyring = list()

    @staticmethod
    def mark(passing: Optional[bool]) -> str:
        """Return the configured mark for pass (True), fail (False) or new (None)."""
        config = get_main_config()
        fancy = config['attestation-checkmarks'] == 'fancy'
        if passing is None:
            return ATT_NEW_FANCY if fancy else ATT_NEW_SIMPLE
        if passing:
            return ATT_PASS_FANCY if fancy else ATT_PASS_SIMPLE
        return ATT_FAIL_FANCY if fancy else ATT_FAIL_SIMPLE

    @property
    def checkmark(self) -> str:
        return self.mark(self.passing)

    @property
    def trailer(self) -> str:
        if self.keyalgo:
            mode = self.keyalgo
        elif self.mode is not None:
            mode = self.mode
        else:
            mode = 'unknown'
        if self.identity is None:
            identity = 'unknown'
        else:
            identity = self.identity.lower()

        return f'{mode}/{identity}'

    def check_time_drift(self, emldate: datetime.datetime, maxdays: int = 30) -> bool:
        if not self.passing or self.signtime is None:
            return False

        maxdrift = datetime.timedelta(days=maxdays)

        sdrift = self.signtime - emldate
        if sdrift > maxdrift:
            self.errors.append('Time drift between Date and t too great (%s)' % sdrift)
            return False

        logger.debug('PASS : time drift between Date and t (%s)', sdrift)
        return True

    def check_identity(self, emlfrom: str) -> bool:
        if not self.passing or not emlfrom or self.identity is None:
            return False

        if self.level == 'domain':
            if emlfrom.lower().endswith('@' + self.identity.lower()):
                logger.debug(
                    'PASS : sig domain %s matches from identity %s',
                    self.identity,
                    emlfrom,
                )
                return True
            self.errors.append(
                'signing domain %s does not match From: %s' % (self.identity, emlfrom)
            )
            return False

        if emlfrom.lower() == self.identity.lower():
            logger.debug(
                'PASS : sig identity %s matches from identity %s',
                self.identity,
                emlfrom,
            )
            return True
        self.errors.append(
            'signing identity %s does not match From: %s' % (self.identity, emlfrom)
        )
        return False

    @staticmethod
    def parse_ts(ts: Optional[str]) -> Optional[datetime.datetime]:
        if not ts:
            return None
        try:
            return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc)
        except Exception:
            logger.debug('Failed parsing t=%s', ts)
        return None

    def __repr__(self) -> str:
        out = list()
        out.append('    mode: %s' % self.mode)
        out.append('   level: %s' % self.level)
        out.append('identity: %s' % self.identity)
        out.append('signtime: %s' % self.signtime)
        out.append('  keysrc: %s' % self.keysrc)
        out.append(' keyalgo: %s' % self.keyalgo)
        out.append(' passing: %s' % self.passing)
        out.append('have_key: %s' % self.have_key)
        out.append('  errors: %s' % ','.join(self.errors))
        return '\n'.join(out)


def _dkim_store_path() -> str:
    return os.path.join(get_data_dir(), 'dkim-verified.sqlite3')


def _dkim_store() -> sqlite3.Connection:
    conn = sqlite3.connect(_dkim_store_path())
    try:
        # The TUI and a cron sweep may both be checking messages
        conn.execute('PRAGMA busy_timeout = 15000')
        conn.execute(
            'CREATE TABLE IF NOT EXISTS dkim_passed ('
            'digest TEXT PRIMARY KEY, verified_at INTEGER NOT NULL)'
        )
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def _dkim_passed_before(digest: str) -> bool:
    try:
        conn = _dkim_store()
        try:
            row = conn.execute(
                'SELECT 1 FROM dkim_passed WHERE digest = ?', (digest,)
            ).fetchone()
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as ex:
        logger.debug('Unable to read the DKIM store: %s', ex)
        return False
    return row is not None


def _dkim_remember_pass(digest: str) -> None:
    try:
        conn = _dkim_store()
        try:
            with conn:
                conn.execute(
                    'INSERT OR IGNORE INTO dkim_passed (digest, verified_at) '
                    'VALUES (?, ?)',
                    (digest, int(time.time())),
                )
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as ex:
        logger.debug('Unable to write the DKIM store: %s', ex)


# How long a patatt result is remembered.  Unlike a DKIM pass, it does
# expire: the key comes from a keyring the user controls, and a key that
# was revoked or removed there must stop showing a pass.  Each entry
# expires at a random point in the last sixth of this window, so the
# results of one big sweep are not all checked again in the same sweep.
PATATT_RECHECK_SECS = 86400


def get_keyring_sources() -> List[str]:
    """Return the patatt keyring sources b4 uses, in lookup order."""
    config = get_main_config()
    sources = config.get('keyringsrc')
    if not sources:
        # fallback to patatt's keyring if none is specified for b4
        patatt_config = patatt.get_config_from_git(
            r'patatt\..*', multivals=['keyringsrc']
        )
        sources = patatt_config.get('keyringsrc')
        if not sources:
            sources = [
                'ref:::.keys',
                'ref:::.local-keys',
                'ref::refs/meta/keyring:',
            ]
    if isinstance(sources, list):
        # Do not change the list stored in the config
        sources = list(sources)
    else:
        sources = [sources]
    pdir = os.path.join(get_data_dir(), 'keyring')
    if pdir not in sources:
        sources.append(pdir)
    return sources


def _patatt_store_path() -> str:
    return os.path.join(get_data_dir(), 'patatt-checked.sqlite3')


def _patatt_store() -> sqlite3.Connection:
    conn = sqlite3.connect(_patatt_store_path())
    try:
        # The TUI and a cron sweep may both be checking messages
        conn.execute('PRAGMA busy_timeout = 15000')
        conn.execute(
            'CREATE TABLE IF NOT EXISTS patatt_checked ('
            'digest TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, '
            'trimmed INTEGER NOT NULL, results TEXT NOT NULL)'
        )
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def _patatt_digest(msgbytes: bytes, sources: List[str], gpgbin: str) -> str:
    """Key a patatt result on the message and on where its keys come from.

    A different keyring setting can give a different result for the
    same message, so it is part of the key.  A ``ref::`` source with no
    repository uses the repository b4 runs in, so then the working
    directory is part of the key too.
    """
    context: Dict[str, Any] = {'sources': sources, 'gpgbin': gpgbin}
    if any(src.startswith('ref::') for src in sources):
        context['cwd'] = os.getcwd()
    hasher = hashlib.sha256(msgbytes)
    hasher.update(b'\0')
    hasher.update(json.dumps(context, sort_keys=True).encode())
    return hasher.hexdigest()


def _patatt_recall(digest: str) -> Optional[Tuple[bool, List[PatattResult]]]:
    """Return (trimmed, results) remembered for *digest*, if not expired."""
    try:
        conn = _patatt_store()
        try:
            row = conn.execute(
                'SELECT trimmed, results FROM patatt_checked '
                'WHERE digest = ? AND expires_at > ?',
                (digest, int(time.time())),
            ).fetchone()
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as ex:
        logger.debug('Unable to read the patatt store: %s', ex)
        return None
    if row is None:
        return None
    try:
        results: List[PatattResult] = [
            (int(r), i, t, k, a, list(e)) for r, i, t, k, a, e in json.loads(row[1])
        ]
    except (ValueError, TypeError) as ex:
        logger.debug('Ignoring a damaged patatt store entry: %s', ex)
        return None
    return bool(row[0]), results


def _patatt_remember(digest: str, trimmed: bool, results: List[PatattResult]) -> None:
    """Remember a patatt result, and forget the ones that expired."""
    now = int(time.time())
    expires_at = now + random.randint(PATATT_RECHECK_SECS * 5 // 6, PATATT_RECHECK_SECS)
    try:
        conn = _patatt_store()
        try:
            with conn:
                conn.execute('DELETE FROM patatt_checked WHERE expires_at <= ?', (now,))
                conn.execute(
                    'INSERT OR REPLACE INTO patatt_checked '
                    '(digest, expires_at, trimmed, results) VALUES (?, ?, ?, ?)',
                    (digest, expires_at, int(trimmed), json.dumps(results)),
                )
        finally:
            conn.close()
    except (OSError, sqlite3.Error) as ex:
        logger.debug('Unable to write the patatt store: %s', ex)


def _dkim_verify(msgbytes: bytes, errors: List[str]) -> Optional[bool]:
    """Verify a DKIM signature, or recall that it passed before.

    *msgbytes* is the message with only the DKIM-Signature header to
    check.  A pass is remembered, keyed on the hash of these exact
    bytes, so any change to the message makes b4 check it again.  This
    matters because a signature that passes today can fail later
    without anything wrong with the message: Gmail, for example, signs
    with an expiry time (``x=``) only a few days ahead, and senders
    rotate their keys out of DNS.  Failures are not remembered, so a
    DNS hiccup does not stick.

    Returns ``None`` when the message was not verified before and
    ``can_network`` is off.  Errors from the check are added to
    *errors*.
    """
    digest = hashlib.sha256(msgbytes).hexdigest()
    if _dkim_passed_before(digest):
        logger.debug('DKIM signature passed before, not checking again')
        return True
    if not can_network:
        logger.debug('Message has DKIM signatures, but can_network is off')
        return None
    try:
        res = bool(dkim.verify(msgbytes, logger=dkimlogger))
    except Exception as ex:
        # Usually, this is due to some DNS resolver failure, which we can't
        # possibly cleanly try/catch. Just mark it as failed and move on.
        logger.debug('DKIM attestation failed: %s', ex)
        errors.append(str(ex))
        return False
    if res:
        _dkim_remember_pass(digest)
    return res


class LoreAttestorDKIM(LoreAttestor):
    def __init__(
        self,
        passing: bool,
        identity: str,
        signtime: Optional[datetime.datetime],
        errors: List[str],
    ) -> None:
        super().__init__()
        self.mode = 'DKIM'
        self.level = 'domain'
        self.keysrc = 'DNS'
        self.signtime = signtime
        self.passing = passing
        self.errors = errors
        if identity.find('@') >= 0:
            self.identity = identity.split('@')[1]
        else:
            self.identity = identity


class LoreAttestorPatatt(LoreAttestor):
    def __init__(
        self,
        result: int,
        identity: Optional[str],
        signtime: Optional[datetime.datetime],
        keysrc: Optional[str],
        keyalgo: Optional[str],
        errors: List[str],
    ) -> None:
        super().__init__()
        self.mode = 'patatt'
        self.level = 'person'
        self.identity = identity
        self.signtime = signtime
        self.keysrc = keysrc
        self.keyalgo = keyalgo
        self.errors = errors
        if result == patatt.RES_VALID:
            self.passing = True
            self.have_key = True
        elif result >= patatt.RES_BADSIG:
            self.have_key = True


def _run_command(
    cmdargs: List[str],
    stdin: Optional[bytes] = None,
    rundir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, bytes, bytes]:
    if rundir:
        logger.debug('Running in %s', rundir)

    logger.debug('Running %s', ' '.join(cmdargs))
    # Pass cwd to the child process rather than os.chdir()-ing the whole
    # process. Process cwd is global state; mutating it is not thread-safe and
    # has crashed the (threaded) review TUI when a worker's chdir raced another
    # operation. Popen(cwd=...) sets only the child's directory.
    sp = subprocess.Popen(
        cmdargs,
        stdout=subprocess.PIPE,
        stdin=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=rundir,
        env=env,
    )
    (output, error) = sp.communicate(input=stdin)

    return sp.returncode, output, error


def gpg_run_command(
    args: List[str], stdin: Optional[bytes] = None
) -> Tuple[int, bytes, bytes]:
    config = get_main_config()
    gpgbin = config.get('gpgbin', 'gpg')
    if not isinstance(gpgbin, str):
        logger.critical('gpgbin must be a string, falling back to default')
        gpgbin = 'gpg'
    cmdargs = [gpgbin, '--batch', '--no-auto-key-retrieve', '--no-auto-check-trustdb']
    if config['attestation-gnupghome'] is not None:
        cmdargs += ['--homedir', str(config['attestation-gnupghome'])]
    cmdargs += args

    return _run_command(cmdargs, stdin=stdin)


@overload
def git_run_command(
    gitdir: Optional[Union[str, Path]],
    args: List[str],
    stdin: Optional[bytes] = ...,
    *,
    logstderr: bool = ...,
    decode: Literal[False],
    rundir: Optional[str] = ...,
    env: Optional[Dict[str, str]] = ...,
) -> Tuple[int, bytes]: ...


@overload
def git_run_command(
    gitdir: Optional[Union[str, Path]],
    args: List[str],
    stdin: Optional[bytes] = ...,
    *,
    logstderr: bool = ...,
    decode: Literal[True] = ...,
    rundir: Optional[str] = ...,
    env: Optional[Dict[str, str]] = ...,
) -> Tuple[int, str]: ...


def git_run_command(
    gitdir: Optional[Union[str, Path]],
    args: List[str],
    stdin: Optional[bytes] = None,
    *,
    logstderr: bool = False,
    decode: bool = True,
    rundir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, Union[str, bytes]]:
    cmdargs = ['git', '--no-pager']
    if gitdir:
        dotgit = os.path.join(gitdir, '.git')
        if os.path.isfile(dotgit):
            # A linked worktree's .git is a gitfile, not a directory. Use -C so
            # git discovers the per-worktree gitdir, index, and HEAD from the
            # worktree path itself. This is correct regardless of the process
            # cwd, so callers never need to chdir into the worktree.
            cmdargs += ['-C', str(gitdir)]
        else:
            if os.path.isdir(dotgit):
                gitdir = dotgit
            cmdargs += ['--git-dir', str(gitdir)]

    # counteract some potential local settings; the subcommand is not
    # necessarily args[0] because callers may prefix -c overrides
    subcmd = 0
    while subcmd + 1 < len(args) and args[subcmd] == '-c':
        subcmd += 2
    if subcmd < len(args) and args[subcmd] == 'log':
        args = args[: subcmd + 1] + ['--no-abbrev-commit'] + args[subcmd + 1 :]

    cmdargs += args

    ecode, out, err = _run_command(cmdargs, stdin=stdin, rundir=rundir, env=env)

    U = TypeVar('U', str, bytes)

    def _handle(_out: U, _err: U) -> Tuple[int, U]:
        if logstderr and len(_err.strip()):
            logger.debug('Stderr: %s', _err)
            _out += _err

        return ecode, _out

    if decode:
        return _handle(out.decode(errors='replace'), err.decode(errors='replace'))
    return _handle(out, err)


def git_check_minimal_version(min_version: str) -> bool:
    _ecode, out = git_run_command(None, ['version'])
    current_version = re.sub(r'git version (\d+\.\d+)\..*', r'\1', out)
    return tuple(map(int, current_version.split('.')[:2])) >= tuple(
        map(int, min_version.split('.')[:2])
    )


def git_credential_fill(
    gitdir: Optional[str],
    protocol: str,
    host: str,
    username: str,
    terminal_prompt: bool = True,
) -> Optional[str]:
    """Ask the git credential helpers for a password.

    When no helper answers, git asks the user on the terminal. Turn
    *terminal_prompt* off where that prompt would do harm, such as in a
    lookup that can run while a TUI owns the terminal.
    """
    stdin = f'protocol={protocol}\nhost={host}\nusername={username}\n'.encode()
    env: Optional[Dict[str, str]] = None
    if not terminal_prompt:
        env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0'}
    ecode, out = git_run_command(
        gitdir, args=['credential', 'fill'], stdin=stdin, env=env
    )
    if ecode == 0:
        for line in out.splitlines():
            if not line.startswith('password='):
                continue
            chunks = line.split('=', maxsplit=1)
            return chunks[1]
    return None


def git_get_command_lines(gitdir: Optional[str], args: List[str]) -> List[str]:
    _ecode, out = git_run_command(gitdir, args)
    lines = list()
    if out:
        for line in out.split('\n'):
            if line == '':
                continue
            lines.append(line)

    return lines


def git_map_blobs_to_commits(
    gitdir: Optional[str],
    blobs: Set[str],
    gsince: str,
    guntil: str,
    where: List[str],
    paths: Optional[List[str]] = None,
) -> Dict[str, List[str]]:
    """Find which commits in a date range touch any of *blobs*.

    Returns a dict mapping each blob hash in *blobs* that we found to the
    commits touching it, newest first -- the same thing you would get by
    running ``git log --find-object`` once per blob, but from a single walk of
    the history. The hashes in *blobs* may be abbreviated, as they come
    straight out of the ``index`` lines of a patch. With *paths*, only
    changes to those paths are considered.
    """
    # Group the hashes we are looking for by length, so we can compare each
    # hash git gives us against the right-sized prefix.
    bylen: Dict[int, Set[str]] = dict()
    for blob in blobs:
        bylen.setdefault(len(blob), set()).add(blob)
    lengths = sorted(bylen.keys())

    gitargs = [
        'log',
        '--pretty=format:%H',
        '--raw',
        '--no-abbrev',
        '--since',
        gsince,
        '--until',
        guntil,
    ] + where
    if paths:
        # Limiting the walk to the files we ask about lets git skip diffing
        # everything else, which is 3-5x faster on a kernel tree. Without
        # --full-history, git would hide side-branch commits whose changes
        # did not survive a merge, and those can be the base we are after.
        # Paths come out of a diff, so '[' or '*' in one is a character, not
        # a glob.
        gitargs += ['--full-history', '--'] + [f':(literal){p}' for p in paths]
    _ecode, out = git_run_command(gitdir, gitargs)

    found: Dict[str, List[str]] = dict()
    commit = None
    for line in out.splitlines():
        if not line:
            continue
        if line[0] != ':':
            # --pretty=format:%H, so any non-raw line is the commit we are in
            commit = line
            continue
        if commit is None:
            continue
        # :<srcmode> <dstmode> <srcsha> <dstsha> <status>\t<path>
        chunks = line[1:].split()
        if len(chunks) < 5:
            continue
        for sha in chunks[2:4]:
            if set(sha) == {'0'}:
                # The all-zero placeholder for the missing side of an
                # addition or a deletion, not a blob anyone can ask about.
                continue
            for length in lengths:
                blob = sha[:length]
                if blob in bylen[length]:
                    commits = found.setdefault(blob, list())
                    # A commit can touch the same blob on both sides, or in
                    # more than one path; we only want to try it once.
                    if not commits or commits[-1] != commit:
                        commits.append(commit)

    return found


def git_get_repo_status(
    gitdir: Optional[str] = None, untracked: bool = False
) -> List[str]:
    args = ['status', '--porcelain=v1']
    if not untracked:
        args.append('--untracked-files=no')
    return git_get_command_lines(gitdir, args)


# Public hosts whose repository URLs b4 knows how to turn into public
# links, keyed by every host name their repositories are reached through.
# Remotes are often push URLs, so map those to the web host.
FORGE_WEB_HOSTS = {
    'git.kernel.org': 'git.kernel.org',
    'gitolite.kernel.org': 'git.kernel.org',
    'github.com': 'github.com',
    'gitlab.com': 'gitlab.com',
}


def parse_repo_location(repo_url: str) -> Optional[Tuple[str, str]]:
    """Return (lowercase host, path) for a remote repository URL.

    Accepts every URL form git does, including the scp-like ssh syntax
    that push remotes typically use. Local paths give None.
    """
    if '://' in repo_url:
        try:
            parsed = urllib.parse.urlsplit(repo_url)
            host = parsed.hostname
        except ValueError:
            return None
        if parsed.scheme not in ('http', 'https', 'git', 'ssh', 'git+ssh'):
            return None
        path = parsed.path
    else:
        # [user@]host:path, where a slash before the colon means a local path
        m = re.match(r'^(?:[^@/]+@)?(?P<host>[^/:]+):(?P<path>.+)$', repo_url)
        if not m:
            return None
        host = m.group('host')
        path = '/' + m.group('path').lstrip('/')
    if not host:
        return None
    return host.lower(), path


def forge_repo_location(repo_url: str) -> Optional[Tuple[str, str]]:
    """Return (web host, path) for a repository on a known public host."""
    location = parse_repo_location(repo_url)
    if location is None:
        return None
    host, path = location
    webhost = FORGE_WEB_HOSTS.get(host)
    if webhost is None:
        return None
    return webhost, path


def repo_url_key(repo_url: str) -> Optional[str]:
    """Return host and path of a repository, for telling if two URLs match.

    A remote is often a push URL, while MAINTAINERS lists the same tree
    as git:// or https://, so the scheme, user, trailing slash and .git
    suffix don't count, and push hosts map to the host they publish to.
    """
    location = parse_repo_location(repo_url)
    if location is None:
        return None
    host, path = location
    path = path.rstrip('/').removesuffix('.git')
    if not path.strip('/'):
        return None
    return FORGE_WEB_HOSTS.get(host, host) + path


def is_ssh_url(repo_url: str) -> bool:
    """Tell if git would reach a remote repository over ssh."""
    if parse_repo_location(repo_url) is None:
        return False
    return '://' not in repo_url or repo_url.startswith(('ssh://', 'git+ssh://'))


def git_get_public_url(gitdir: Optional[str], remote: str) -> Optional[str]:
    """Return the URL others fetch this remote's tree from.

    This is not always the URL we fetch from ourselves: maintainers often
    fetch and push over ssh, which nobody else can use. An explicit
    b4-public-url wins and is returned as written. Next comes the
    b4-check-repo the thanks queue already uses, and then the remote
    URL, read raw because url.*.insteadOf rewrites are the maintainer's
    private plumbing. Neither of these two was written with others in
    mind, so push URLs on known forges are mapped to the https URL of
    the same repository.
    """
    for key in ('b4-public-url', 'b4-check-repo', 'url'):
        ecode, out = git_run_command(
            gitdir, ['config', '--get', f'remote.{remote}.{key}']
        )
        if ecode == 0 and out.strip():
            url = out.strip()
            break
    else:
        return None
    if key == 'b4-public-url':
        return url
    location = forge_repo_location(url)
    if location is not None and is_ssh_url(url):
        webhost, path = location
        return f'https://{webhost}{path}'
    return url


def git_get_branch_remote(
    gitdir: Optional[str], branch: str
) -> Optional[Tuple[str, str]]:
    """Return (remote, branch on that remote) behind a branch.

    A remote-tracking branch names its remote directly. A local branch
    is followed through its upstream, including local upstreams (remote
    ".") such as a fix branched off a topic branch, until a remote is
    reached. Returns None when there is no remote at the end.
    """
    ecode, out = git_run_command(
        gitdir, ['rev-parse', '--symbolic-full-name', '--verify', '-q', branch]
    )
    ref = out.strip()
    seen: Set[str] = set()
    while ecode == 0 and ref.startswith('refs/heads/') and ref not in seen:
        seen.add(ref)
        ecode, out = git_run_command(
            gitdir,
            [
                'for-each-ref',
                '--format=%(upstream:remotename)%00%(upstream:remoteref)',
                ref,
            ],
        )
        remote, _, remoteref = out.strip().partition('\0')
        if not remote or not remoteref:
            return None
        if remote != '.':
            return remote, remoteref.removeprefix('refs/heads/')
        ref = remoteref
    if ecode > 0:
        return None
    return git_split_remote_ref(ref, git_get_command_lines(gitdir, ['remote']))


def git_split_remote_ref(ref: str, remotes: List[str]) -> Optional[Tuple[str, str]]:
    """Return (remote, branch) for a refs/remotes/ ref, given the remote names.

    Taking the remote names from the caller lets a loop over many refs
    list the remotes once.
    """
    if not ref.startswith('refs/remotes/'):
        return None
    rest = ref.removeprefix('refs/remotes/')
    # Remote names can contain slashes, so take the longest one that fits
    for remote in sorted(remotes, key=len, reverse=True):
        if rest.startswith(f'{remote}/'):
            return remote, rest[len(remote) + 1 :]
    return None


def commit_reachable_on_remote(
    commit: str, repo_url: str, branch: str = '', gitdir: Optional[str] = None
) -> Optional[bool]:
    """Check if a commit is reachable from a branch advertised by repo_url.

    A commit only counts as published once a ref on the public repo
    contains it. Merely existing in the remote odb is not enough: hosts
    with shared object storage (grokmirror objstore repos, github fork
    networks) will happily serve commit pages for objects that were
    pushed to a sibling repo but never published in this one.

    With *branch*, only that branch counts when the remote advertises
    it — the thanks message claims the commit went into that specific
    branch. If the remote does not advertise it (renamed, merged and
    deleted), any advertised branch is accepted as before.

    Ancestry is computed locally against the advertised tips, so tips we
    do not have objects for are ignored.  That happens in *gitdir* — the
    repository the commit was applied in.  It defaults to the process
    cwd, which is only right for callers that operate on it; a queue
    sweep covering several projects must name the tree each message
    belongs to.

    Returns True/False, or None if the state could not be determined
    (e.g. the remote is unreachable, or none of the advertised tips are
    in the local repository).
    """
    tips = _ls_remote_tips(repo_url, gitdir)
    if tips is None:
        return None
    heads = _branch_tips(tips, repo_url, branch)
    if not heads:
        return False
    # Filter out tips we don't have locally -- we can't compute ancestry
    # for them, so treat them as not containing the commit
    known = _local_commits(gitdir, heads)
    if not known:
        # Undetermined, not unpublished: without the objects we cannot
        # say anything about the commit, and reporting "not yet visible"
        # would hide a stale (or simply wrong) local repository behind
        # what looks like normal waiting.  Warn rather than debug: a cron
        # sweep silences narration but keeps warnings, and this one is a
        # standing misconfiguration that would otherwise wait forever.
        logger.warning(
            'None of the heads advertised by %s exist in %s; cannot tell '
            'whether the commit is published',
            repo_url,
            gitdir or os.getcwd(),
        )
        return None
    return _reachable_from(gitdir, commit, known)


# Give up on a remote that stalls, instead of hanging the caller
_REMOTE_TIMEOUT_OPTS = [
    '-c',
    'http.lowSpeedLimit=1000',
    '-c',
    'http.lowSpeedTime=15',
]


def _ls_remote_tips(
    repo_url: str, gitdir: Optional[str], tags: bool = False
) -> Optional[Dict[str, str]]:
    """Return {refname: commit} advertised by a remote, or None on failure.

    Annotated tags map to the commit they point at, not the tag object.
    """
    gitargs = [*_REMOTE_TIMEOUT_OPTS, 'ls-remote', '--heads']
    if tags:
        gitargs.append('--tags')
    ecode, out = git_run_command(gitdir, [*gitargs, repo_url])
    if ecode > 0:
        logger.debug('ls-remote failed for %s (exit code %s)', repo_url, ecode)
        return None
    tips: Dict[str, str] = dict()
    for line in out.splitlines():
        chunks = line.split(None, 1)
        if len(chunks) == 2:
            # A peeled ^{} line comes after its tag and replaces it
            tips[chunks[1].removesuffix('^{}')] = chunks[0]
    return tips


def _branch_tips(tips: Dict[str, str], repo_url: str, branch: str) -> Set[str]:
    """Return the tip of *branch*, or of every head when it isn't advertised."""
    heads = {ref: sha for ref, sha in tips.items() if ref.startswith('refs/heads/')}
    if branch:
        if f'refs/heads/{branch}' in heads:
            return {heads[f'refs/heads/{branch}']}
        logger.debug(
            '%s does not advertise refs/heads/%s, checking all heads',
            repo_url,
            branch,
        )
    return set(heads.values())


def _local_commits(gitdir: Optional[str], shas: Set[str]) -> List[str]:
    """Return the commits among *shas* that exist in the local repository."""
    stdin = ('\n'.join(sorted(shas)) + '\n').encode()
    _ecode, out = git_run_command(
        gitdir, ['cat-file', '--batch-check=%(objectname) %(objecttype)'], stdin=stdin
    )
    known: List[str] = []
    for line in out.splitlines():
        chunks = line.split()
        if len(chunks) == 2 and chunks[1] == 'commit':
            known.append(chunks[0])
    return known


def _reachable_from(
    gitdir: Optional[str], commit: str, tips: List[str]
) -> Optional[bool]:
    # Empty output means every commit reachable from ours is also
    # reachable from one of the tips, i.e. ours is an ancestor of one
    ecode, out = git_run_command(gitdir, ['rev-list', '-1', commit, '--not', *tips])
    if ecode > 0:
        logger.debug('rev-list failed for %s (exit code %s)', commit, ecode)
        return None
    return not out.strip()


def base_commit_in_remote_tree(
    commit: str, repo_url: str, branch: str = '', gitdir: Optional[str] = None
) -> Optional[bool]:
    """Check if a base commit is published in the tree at repo_url.

    The base counts as published when it is the tip of a branch or tag,
    or an ancestor of *branch*. With no branch, any head counts.

    Only the tip of *branch* is ever fetched, objects only: the check
    must not touch the user's refs or tags, and fetching every head of a
    tree we don't track could pull in the whole tree. So without a
    branch, the heads we already have can prove that the base is there,
    but never that it isn't. A base that is only an ancestor of a tag is
    not looked for either.

    Returns True/False, or None when the remote gave no answer. Callers
    stay quiet on None: no answer is not a verdict. Raises
    RemoteBranchMissingError when the remote has no *branch*: unlike a
    merged-away branch in a thanks check, that is a mistake in the
    stated tree, and widening the search to every head would hide it.
    """
    ecode, out = git_run_command(
        gitdir, ['rev-parse', '--verify', '-q', f'{commit}^{{commit}}']
    )
    if ecode > 0:
        return None
    commit = out.strip()
    tips = _ls_remote_tips(repo_url, gitdir, tags=True)
    if tips is None:
        return None
    if commit in tips.values():
        return True
    if branch:
        tip = tips.get(f'refs/heads/{branch}')
        if tip is None:
            raise RemoteBranchMissingError(f'{repo_url} has no branch {branch}')
        heads = {tip}
    else:
        heads = {sha for ref, sha in tips.items() if ref.startswith('refs/heads/')}
    if not heads:
        return False
    missing = heads - set(_local_commits(gitdir, heads))
    if missing and not branch:
        known = sorted(heads - missing)
        if known and _reachable_from(gitdir, commit, known):
            return True
        logger.debug(
            'Not fetching %s heads from %s without a branch to go by',
            len(missing),
            repo_url,
        )
        return None
    if missing:
        gitargs = [
            *_REMOTE_TIMEOUT_OPTS,
            'fetch',
            '--quiet',
            '--no-tags',
            '--no-write-fetch-head',
            '--no-recurse-submodules',
            '--no-auto-maintenance',
            repo_url,
            *sorted(missing),
        ]
        ecode, out = git_run_command(gitdir, gitargs)
        if ecode > 0:
            logger.debug('Fetching tips from %s failed: %s', repo_url, out.strip())
            return None
    return _reachable_from(gitdir, commit, sorted(heads))


@contextmanager
def git_temp_worktree(
    gitdir: Optional[str] = None, commitish: Optional[str] = None
) -> Generator[str, None, None]:
    """Context manager that creates a temporary work tree and yields its path.
    The worktree is deleted when the context manager is closed. Adapted from
    gj_tools.

    The process working directory is intentionally NOT changed: callers must
    address the worktree explicitly by passing the yielded path as ``gitdir``
    (git_run_command routes linked worktrees through ``git -C``). This keeps
    worktree operations safe to run from concurrent threads."""
    dfn = None
    try:
        with tempfile.TemporaryDirectory() as dfn:
            gitargs = ['worktree', 'add', '--detach', '--no-checkout', dfn]
            if commitish:
                gitargs.append(commitish)
            git_run_command(gitdir, gitargs)
            yield dfn
    finally:
        if dfn is not None:
            git_run_command(gitdir, ['worktree', 'remove', '--force', dfn])


@contextmanager
def git_temp_clone(gitdir: Optional[str] = None) -> Generator[str, None, None]:
    """Context manager that creates a temporary shared clone."""
    if gitdir is None:
        topdir = git_get_toplevel()
        if topdir and os.path.isdir(os.path.join(topdir, '.git')):
            gitdir = os.path.join(topdir, '.git')

    if not gitdir:
        logger.critical('Current directory is not a git checkout. Try using -g.')
        return None

    with tempfile.TemporaryDirectory() as dfn:
        gitargs = ['clone', '--mirror', '--shared', gitdir, dfn]
        git_run_command(None, gitargs)
        yield dfn


def setup_config(cmdargs: argparse.Namespace, topdir: Optional[str] = None) -> None:
    """Setup configuration options. Needs to be called before accessing any of
    the config options.

    *topdir* selects which repository's local git configuration applies
    (default: the one containing the current directory).  Callers that
    operate on several repositories in one run (``b4 review cron -i
    __all__``) call this again per repository.
    """
    _setup_main_config(cmdargs, topdir=topdir)
    _setup_user_config(cmdargs, gitdir=topdir)

    # Depends on main config!
    _setup_sendemail_config(cmdargs, gitdir=topdir)


def _cmdline_config_override(
    cmdargs: argparse.Namespace, config: Dict[str, Any], section: str
) -> None:
    """Use cmdline.config to set and override config values for section."""
    if not cmdargs.config:
        return

    section += '.'

    config_override = {
        key[len(section) :]: val
        for key, val in cmdargs.config.items()
        if key.startswith(section)
    }

    config.update(config_override)


def git_set_config(
    fullpath: Optional[str], param: str, value: str, operation: str = '--replace-all'
) -> int:
    args = ['config', operation, param, value]
    ecode, _out = git_run_command(fullpath, args)
    return ecode


def get_config_from_git(
    regexp: str,
    defaults: Optional[Dict[str, Any]] = None,
    multivals: Optional[List[str]] = None,
    source: Optional[str] = None,
    gitdir: Optional[str] = None,
) -> Dict[str, Any]:
    if multivals is None:
        multivals = list()
    args = ['config']
    if source:
        args += ['--file', source]
    args += ['-z', '--get-regexp', regexp]
    _ecode, out = git_run_command(gitdir, args)
    gitconfig = defaults
    if not gitconfig:
        gitconfig = dict()
    if not out:
        return gitconfig

    for line in out.split('\x00'):
        if not line:
            continue
        if '\n' in line:
            key, value = line.split('\n', 1)
        else:
            key, value = line, 'true'
        try:
            chunks = key.split('.')
            cfgkey = chunks[-1].lower()
            if cfgkey in multivals:
                mval = gitconfig.get(cfgkey)
                if not isinstance(mval, list):
                    mval = list()
                    gitconfig[cfgkey] = mval
                mval.append(value)
            else:
                gitconfig[cfgkey] = value
        except ValueError:
            logger.debug('Ignoring git config entry %s', line)

    return gitconfig


def _val_to_path(topdir: str, val: str) -> str:
    if val.startswith('./'):
        # replace it with full topdir path
        return os.path.abspath(os.path.join(topdir, val))
    return val


def _setup_main_config(
    cmdargs: Optional[argparse.Namespace] = None, topdir: Optional[str] = None
) -> None:
    global MAIN_CONFIG

    defcfg = copy.deepcopy(DEFAULT_CONFIG)
    # some options can be provided via the toplevel .b4-config file,
    # so load them up and use as defaults
    if topdir is None:
        topdir = git_get_toplevel()
    wtglobs = [
        'prep-*-check-cmd',
        'prep-pre-flight-checks',
        'send-*',
        '*mask',
        '*template*',
        'trailer*',
        'pw-*',
    ]
    # Never take these from an in-tree .b4-config. pw-user is personal and
    # makes b4 ask git credential helpers for a secret. send-series-bcc
    # adds recipients that no header shows, so a tree could get a copy of
    # the developer's mail without anyone noticing.
    wtdeny = [
        'pw-user',
        'send-series-bcc',
    ]
    multivals = [
        'keyringsrc',
        'am-perpatch-check-cmd',
        'prep-perpatch-check-cmd',
        'pw-show-states',
        'review-perpatch-check-cmd',
        'review-series-check-cmd',
        'review-target-branch',
        'review-check-landed',
    ]
    if topdir:
        wtcfg = os.path.join(topdir, '.b4-config')
        if os.access(wtcfg, os.R_OK):
            logger.debug('Loading worktree configs from %s', wtcfg)
            wtconfig = get_config_from_git(r'b4\..*', multivals=multivals, source=wtcfg)
            logger.debug('wtcfg=%s', wtconfig)
            for key, val in wtconfig.items():
                if key in wtdeny:
                    logger.debug('wtcfg: ignoring %s', key)
                    continue
                if key in multivals:
                    val = [_val_to_path(topdir, x) for x in val]
                else:
                    val = _val_to_path(topdir, val)
                for wtglob in wtglobs:
                    if fnmatch.fnmatch(key, wtglob):
                        logger.debug('wtcfg: %s=%s', key, val)
                        defcfg[key] = val
                        break
    config = get_config_from_git(
        r'b4\..*', defaults=defcfg, multivals=multivals, gitdir=topdir
    )
    config['listid-preference'] = config['listid-preference'].split(',')
    config['listid-preference'].remove('*')
    config['listid-preference'].append('*')
    if config['gpgbin'] is None:
        gpgcfg = get_config_from_git(r'gpg\..*', {'program': 'gpg'}, gitdir=topdir)
        config['gpgbin'] = gpgcfg['program']

    _setup_dns_resolver(config)

    if cmdargs:
        _cmdline_config_override(cmdargs, config, 'b4')

    _warn_deprecated_config(topdir)

    MAIN_CONFIG = config


def _setup_dns_resolver(config: ConfigDictT) -> None:
    """Use the configured DNS resolvers, and cache what they answer.

    DKIM checks look up the signing key in DNS for every message, and
    the patches of a series are nearly always signed with the same few
    keys.  Without a cache, every patch of every series asks the same
    question again, which is very slow on a bad network.  The cache
    keeps each answer for its TTL, so it never serves a stale key.

    The cache is kept across calls, because this runs again each time
    the config is reloaded (for example, once per project in
    ``b4 review cron``).
    """
    servers = config.get('attestation-dns-resolvers')
    if isinstance(servers, str):
        resolvers = [x.strip() for x in servers.split(',') if x.strip()]
        if resolvers:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = resolvers
            dns.resolver.default_resolver = resolver
    try:
        resolver = dns.resolver.get_default_resolver()
    except dns.exception.DNSException as ex:
        # No usable system resolver config. DKIM checks will fail the
        # same way, and report it there.
        logger.debug('Unable to set up the DNS resolver: %s', ex)
        return
    resolver.cache = _DNS_CACHE


def _warn_deprecated_config(gitdir: Optional[str] = None) -> None:
    """Tell the user about their own settings that b4 no longer honours."""
    for key, advice in DEPRECATED_CONFIG.items():
        # Read git-config directly instead of looking at the merged config:
        # most deprecated settings match one of the wtglobs above, so they can
        # arrive from a series' own .b4-config, and nagging someone about a
        # setting they never wrote is just noise they cannot act on.
        if not get_config_from_git(rf'b4\.{key}', gitdir=gitdir):
            continue
        logger.warning('WARNING: b4.%s is deprecated and ignored', key)
        logger.warning('         %s', advice)


def get_main_config() -> ConfigDictT:
    return MAIN_CONFIG


def get_thanks_record(cmdargs: argparse.Namespace) -> bool:
    """Return whether am/shazam/pr should write a record for ``b4 ty``.

    The --thanks-record/--no-thanks-record flag wins over b4.thanks-record.
    """
    if cmdargs.thanks_record is not None:
        return bool(cmdargs.thanks_record)
    cfg_val = get_main_config().get('thanks-record')
    try:
        return get_git_bool(str(cfg_val))
    except ValueError:
        logger.warning(
            'WARNING: invalid b4.thanks-record value %r, using default (yes)',
            cfg_val,
        )
        return True


def get_data_dir(appname: str = 'b4') -> str:
    if 'XDG_DATA_HOME' in os.environ:
        datahome = os.environ['XDG_DATA_HOME']
    else:
        datahome = os.path.join(str(pathlib.Path.home()), '.local', 'share')
    datadir = os.path.join(datahome, appname)
    pathlib.Path(datadir).mkdir(parents=True, exist_ok=True)
    return datadir


def get_cache_dir(appname: str = 'b4') -> str:
    global _CACHE_CLEANED
    if 'XDG_CACHE_HOME' in os.environ:
        cachehome = os.environ['XDG_CACHE_HOME']
    else:
        cachehome = os.path.join(str(pathlib.Path.home()), '.cache')
    cachedir = os.path.join(cachehome, appname)
    pathlib.Path(cachedir).mkdir(parents=True, exist_ok=True)
    if _CACHE_CLEANED:
        return cachedir

    # Delete all .mbx and .lookup files older than cache-expire
    config = get_main_config()
    try:
        expmin = int(str(config['cache-expire'])) * 60
    except ValueError:
        logger.critical(
            'ERROR: cache-expire must be an integer (minutes): %s',
            config['cache-expire'],
        )
        expmin = 600
    expage = time.time() - expmin
    # Expire anything else that is older than 30 days
    expall = time.time() - 2592000
    for entry in os.listdir(cachedir):
        suffix = entry.split('.')[-1]
        if suffix in {'mbx', 'lookup', 'msgs'}:
            explim = expage
        else:
            explim = expall
        fullpath = os.path.join(cachedir, entry)
        st = os.stat(fullpath)
        if st.st_mtime < explim:
            logger.debug('Cleaning up cache: %s', entry)
            if os.path.isdir(fullpath):
                shutil.rmtree(fullpath)
            else:
                os.unlink(os.path.join(cachedir, entry))
    _CACHE_CLEANED = True
    return cachedir


def get_cache_file(identifier: str, suffix: Optional[str] = None) -> str:
    cachedir = get_cache_dir()
    cachefile = hashlib.sha1(identifier.encode()).hexdigest()
    if suffix:
        cachefile = f'{cachefile}.{suffix}'
    return os.path.join(cachedir, cachefile)


def get_cache(
    identifier: str, suffix: Optional[str] = None, as_json: bool = False
) -> Optional[Any]:
    fullpath = get_cache_file(identifier, suffix=suffix)
    cachedata = None
    try:
        with open(fullpath) as fh:
            logger.debug('Using cache %s for %s', fullpath, identifier)
            cachedata = fh.read()
    except FileNotFoundError:
        logger.debug('Cache miss for %s', identifier)

    if cachedata and as_json:
        try:
            return json.loads(cachedata)
        except json.JSONDecodeError:
            logger.debug('Error decoding cache data in %s', fullpath)
            return None

    return cachedata


def clear_cache(identifier: str, suffix: Optional[str] = None) -> None:
    fullpath = get_cache_file(identifier, suffix=suffix)
    if os.path.exists(fullpath):
        os.unlink(fullpath)
        logger.debug('Removed cache %s for %s', fullpath, identifier)


def save_cache(
    contents: Any, identifier: str, suffix: Optional[str] = None, is_json: bool = False
) -> None:
    fullpath = get_cache_file(identifier, suffix=suffix)
    try:
        with open(fullpath, 'w') as fh:
            if is_json:
                fh.write(json.dumps(contents))
            else:
                fh.write(contents)
            logger.debug('Saved cache %s for %s', fullpath, identifier)
    except FileNotFoundError:
        logger.debug('Could not write cache %s for %s', fullpath, identifier)


def _setup_user_config(
    cmdargs: argparse.Namespace, gitdir: Optional[str] = None
) -> None:
    global USER_CONFIG

    USER_CONFIG = get_config_from_git(r'user\..*', gitdir=gitdir)
    if 'name' not in USER_CONFIG:
        if 'GIT_COMMITTER_NAME' in os.environ:
            USER_CONFIG['name'] = os.environ['GIT_COMMITTER_NAME']
        elif 'GIT_AUTHOR_NAME' in os.environ:
            USER_CONFIG['name'] = os.environ['GIT_AUTHOR_NAME']
        else:
            udata = pwd.getpwuid(os.getuid())
            USER_CONFIG['name'] = udata.pw_gecos.strip(',')
    if 'email' not in USER_CONFIG:
        if 'GIT_COMMITTER_EMAIL' in os.environ:
            USER_CONFIG['email'] = os.environ['GIT_COMMITTER_EMAIL']
        elif 'GIT_AUTHOR_EMAIL' in os.environ:
            USER_CONFIG['email'] = os.environ['GIT_AUTHOR_EMAIL']
        elif 'EMAIL' in os.environ:
            USER_CONFIG['email'] = os.environ['EMAIL']

    if 'email' in USER_CONFIG and isinstance(USER_CONFIG['email'], str):
        USER_CONFIG['email'] = USER_CONFIG['email'].strip('<>')

    _cmdline_config_override(cmdargs, USER_CONFIG, 'user')


def get_user_config() -> ConfigDictT:
    return USER_CONFIG


def get_requests_session() -> requests.Session:
    global REQSESSION
    if REQSESSION is None:
        REQSESSION = requests.session()
        REQSESSION.headers.update({'User-Agent': 'b4/%s' % __VERSION__})
    return REQSESSION


def _new_lore_node(midmask: str) -> liblore.LoreNode:
    """Return a LoreNode for *midmask*, configured from git config."""
    config = get_main_config()
    # Extract base URL from midmask (e.g. 'https://lore.kernel.org/all/%s' -> 'https://lore.kernel.org/all')
    base_url = midmask.replace('/%s', '').rstrip('/')
    # If midmask had no list path (e.g. 'https://lore.kernel.org/%s'), the base_url
    # is just a bare origin. Append '/all' so liblore can construct valid URLs —
    # the old code relied on HEAD+redirect to discover the list path, but liblore
    # builds URLs directly.
    parsed = urllib.parse.urlparse(base_url)
    if not parsed.path or parsed.path == '/':
        base_url += '/all'
    cache_dir = str(pathlib.Path(get_cache_dir()) / 'lore')
    try:
        cache_expire = int(str(config['cache-expire']))
    except (ValueError, KeyError):
        cache_expire = int(str(DEFAULT_CONFIG['cache-expire']))
    try:
        node = liblore.LoreNode.from_git_config(
            base_url,
            cache_dir=cache_dir,
            cache_ttl=cache_expire * 60,
        )
    except liblore.LibloreError as ex:
        origin = f'{parsed.scheme}://{parsed.netloc}'
        raise LoreConfigError(
            f'Bad liblore setting in git config: {ex}\n'
            f'Fix it in the [liblore "{origin}"] section'
            + (' (or [lore])' if parsed.netloc == 'lore.kernel.org' else '')
            + ' of your git config.'
        ) from ex
    node.set_user_agent('b4', __VERSION__)
    return node


def get_lore_node() -> liblore.LoreNode:
    """Return a LoreNode configured from git config with b4's URL and cache."""
    global LORENODE
    if LORENODE is not None and LORENODE.is_shutdown:
        # shutdown() is terminal for a node, and LoreNodeShutdownMixin
        # calls it whenever a TUI app exits. When the process keeps going
        # (a sibling app is starting), replace the dead node.
        LORENODE = None
    if LORENODE is None:
        config = get_main_config()
        midmask = config.get('midmask', DEFAULT_CONFIG['midmask'])
        assert isinstance(midmask, str), 'b4.midmask must be a string'
        LORENODE = _new_lore_node(midmask)
    return LORENODE


def get_msgid_from_stdin() -> Optional[str]:
    if not sys.stdin.isatty():
        message = email.parser.BytesParser(
            policy=emlpolicy, _class=EmailMessage
        ).parsebytes(sys.stdin.buffer.read(), headersonly=True)
        msgid = message.get('Message-ID', None)
        if msgid:
            return str(msgid)
    return None


def parse_msgid(msgid: str, switch_server: bool = False) -> str:
    """Parse a clean message-id from a string that may be a URL, angle-bracketed, or bare msgid.

    A public-inbox URL on a server other than the b4.midmask one is
    remembered in URL_SERVERS.  The thread is still looked up on the
    b4.midmask server first, and the URL's server is only asked when
    that one doesn't have it.  With *switch_server*, a thread found
    that way makes the URL's server the b4.midmask one for the rest of
    the run, so that follow-up lookups go there, too.
    """
    msgid = msgid.strip().strip('<>')
    # Handle the case when someone pastes a full URL to the message
    # Is this a patchwork URL?
    matches = re.search(
        r'^https?://.*/project/.*/patch/([^/]+@[^/]+)', msgid, re.IGNORECASE
    )
    if matches:
        logger.debug('Looks like a patchwork URL')
        chunks = matches.groups()
        msgid = urllib.parse.unquote(chunks[0])
        return msgid

    # Does it look like a public-inbox URL?
    matches = re.search(r'^https?://[^/]+/([^/]+)/([^/]+@[^/]+)', msgid, re.IGNORECASE)
    if matches:
        chunks = matches.groups()
        config = get_main_config()
        myloc = urllib.parse.urlparse(str(config['midmask']))
        wantloc = urllib.parse.urlparse(msgid)
        msgid = urllib.parse.unquote(chunks[1])
        if myloc.netloc != wantloc.netloc:
            url_midmask = f'{wantloc.scheme}://{wantloc.netloc}/{chunks[0]}/%s'
            logger.debug('Remembering %s for %s', url_midmask, msgid)
            URL_SERVERS[msgid] = (url_midmask, switch_server)
    elif msgid.startswith('http'):
        # Finally, try finding something that looks like msgid in that URL
        matches = re.search(r'^https?://[^@]+/([^/]+@[^/]+)', msgid, re.IGNORECASE)
        if matches:
            chunks = matches.groups()
            msgid = urllib.parse.unquote(chunks[0])

    # Handle special case when msgid is prepended by id: or rfc822msgid:
    if msgid.find('id:') >= 0:
        msgid = re.sub(r'^\w*id:', '', msgid)

    return msgid


def get_msgid(cmdargs: argparse.Namespace) -> Optional[str]:
    if not cmdargs.msgid and not cmdargs.no_stdin:
        logger.debug('Getting Message-ID from stdin')
        msgid = get_msgid_from_stdin()
    else:
        msgid = cmdargs.msgid

    if msgid is None:
        return None

    return parse_msgid(msgid, switch_server=True)


def _map_msgids(msgs: List[EmailMessage]) -> Dict[str, EmailMessage]:
    msgid_map: Dict[str, EmailMessage] = dict()
    for msg in msgs:
        c_msgid = LoreMessage.get_clean_msgid(msg)
        if c_msgid is not None:
            msgid_map[c_msgid] = msg
    return msgid_map


def _is_standalone_patch(msg: EmailMessage, msgid_map: Dict[str, EmailMessage]) -> bool:
    """Whether *msg* is a single new patch posted as a reply in a thread."""
    subj = LoreSubject(msg.get('subject', ''))
    if subj.reply or subj.revision != 1 or not msg.get('References'):
        return False
    if subj.counter != 1 or subj.expected != 1:
        return False
    # The patch of a 0/1 cover letter is part of that series. It is always
    # numbered 1/1, which a bare [PATCH] posted under that cover is not.
    irt_msgid = LoreMessage.get_clean_msgid(msg, 'In-Reply-To')
    if not subj.counters_inferred and irt_msgid in msgid_map:
        irt_subj = LoreSubject(msgid_map[irt_msgid].get('subject', ''))
        if not irt_subj.reply and irt_subj.counter == 0 and irt_subj.expected == 1:
            return False
    lmsg = LoreMessage(msg)
    return lmsg.has_diff or lmsg.has_diffstat


def _get_ancestors(msg: EmailMessage, msgid_map: Dict[str, EmailMessage]) -> Set[str]:
    """The message-ids *msg* was sent in reply to, directly or not."""
    own_msgid = LoreMessage.get_clean_msgid(msg)
    ancestors: Set[str] = set()
    todo = [msg]
    while todo:
        cur = todo.pop()
        refs = set(re.findall(r'<([^>]+)>', cur.get('References', '')))
        irt_msgid = LoreMessage.get_clean_msgid(cur, 'In-Reply-To')
        if irt_msgid:
            refs.add(irt_msgid)
        # Mail clients cut long References headers short, so the header of
        # one message is not enough: follow the chain through the thread.
        for ref in refs - ancestors - {own_msgid}:
            ancestors.add(ref)
            if ref in msgid_map:
                todo.append(msgid_map[ref])
    return ancestors


def _is_series_message(msg: EmailMessage) -> bool:
    """Whether *msg* is a cover letter or a patch, as opposed to a report or
    a discussion that someone answered with a patch."""
    subj = LoreSubject(msg.get('subject', ''))
    if subj.reply:
        return False
    return not subj.counters_inferred or LoreMessage(msg).has_diff


def _subject_owners(msgs: List[EmailMessage]) -> Dict[str, Set[str]]:
    """The message-ids of the patches and cover letters in *msgs*, by
    subject."""
    owners: Dict[str, Set[str]] = dict()
    for msg in msgs:
        subj = LoreSubject(msg.get('subject', ''))
        if not subj.reply:
            owners.setdefault(subj.subject.lower(), set()).add(
                LoreMessage.get_clean_msgid(msg) or ''
            )
    return owners


def _starts_separate_series(
    msg: EmailMessage,
    msgid_map: Dict[str, EmailMessage],
    owners: Dict[str, Set[str]],
) -> bool:
    """Whether *msg* is a new patch or cover letter sent in reply to another
    series, which makes it the start of a series of its own.

    It is not, when it was sent in reply to something that is not a series
    (a bug report, a discussion), because the thread holds no other series
    to confuse it with.  Nor is it when another patch in the thread has its
    subject, because then it is a resend, or a new version that was sent
    without a version tag.
    """
    subj = LoreSubject(msg.get('subject', ''))
    is_cover = (
        not subj.reply
        and subj.revision == 1
        and subj.counter == 0
        and not subj.counters_inferred
        and bool(msg.get('References'))
    )
    if not is_cover and not _is_standalone_patch(msg, msgid_map):
        return False
    if owners.get(subj.subject.lower()) != {LoreMessage.get_clean_msgid(msg)}:
        return False
    return any(
        ref in msgid_map and _is_series_message(msgid_map[ref])
        for ref in _get_ancestors(msg, msgid_map)
    )


def _separate_series_root(
    msgid: str, msgid_map: Dict[str, EmailMessage], owners: Dict[str, Set[str]]
) -> Optional[str]:
    """The message that starts the series of *msgid*, when that series was
    sent in reply to another series."""
    seen: Set[str] = set()
    cur: Optional[str] = msgid
    while cur is not None and cur in msgid_map and cur not in seen:
        seen.add(cur)
        if _starts_separate_series(msgid_map[cur], msgid_map, owners):
            return cur
        cur = LoreMessage.get_clean_msgid(msgid_map[cur], 'In-Reply-To')
    return None


def drop_separate_series(msgs: List[EmailMessage], msgid: str) -> List[EmailMessage]:
    """Leave out the new patches and series that were sent in reply to
    another series in the thread of *msgid*, along with their replies,
    because they are series of their own (see _starts_separate_series()).

    *msgid* and everything it was sent in reply to always stay, because
    the caller asked for that conversation.
    """
    msgid_map = _map_msgids(msgs)
    keep = {msgid}
    if msgid in msgid_map:
        keep |= _get_ancestors(msgid_map[msgid], msgid_map)
    owners = _subject_owners(msgs)
    dropped: Set[str] = set()
    for msg in msgs:
        c_msgid = LoreMessage.get_clean_msgid(msg)
        if c_msgid is None or c_msgid in keep:
            continue
        if not _starts_separate_series(msg, msgid_map, owners):
            continue
        logger.debug('Leaving out a separate series: %s', msg.get('subject', ''))
        dropped.add(c_msgid)
    if not dropped:
        return msgs
    return [
        msg
        for msg in msgs
        if LoreMessage.get_clean_msgid(msg) not in dropped
        and not _get_ancestors(msg, msgid_map) & dropped
    ]


def get_strict_thread(
    msgs: List[EmailMessage],
    msgid: str,
    noparent: bool = False,
    with_strays: bool = False,
) -> Optional[List[EmailMessage]]:
    """Reduce *msgs* to the thread of *msgid*.

    The result is meant for finding a series, so the series that others
    sent into the thread are left out, and a series that was itself sent
    into another series' thread is cut out of it.  Pass *with_strays* to
    keep the series that others sent into the thread.
    """
    # We recommend --no-parent for a series posted in the middle of a
    # discussion for another series, but the common cases are caught here.
    root = msgid
    if not noparent:
        msgid_map = _map_msgids(msgs)
        if msgid in msgid_map:
            my_msg = msgid_map[msgid]
            my_subj = LoreSubject(my_msg.get('subject', ''))
            sep_root = _separate_series_root(msgid, msgid_map, _subject_owners(msgs))
            if sep_root is not None:
                logger.debug('Cutting the series out of the thread at %s', sep_root)
                root = sep_root
                noparent = True
            elif (
                not my_subj.reply and my_subj.revision == 1 and my_msg.get('References')
            ):
                if _is_standalone_patch(my_msg, msgid_map):
                    logger.debug('Auto-noparenting the standalone patch')
                    noparent = True
                else:
                    # Look at the in-reply-to message and see if it's the cover letter
                    irt_msgid = LoreMessage.get_clean_msgid(my_msg, 'In-Reply-To')
                    if irt_msgid and irt_msgid in msgid_map:
                        irt_msg = msgid_map[irt_msgid]
                        irt_subj = LoreSubject(irt_msg.get('subject', ''))
                        if irt_subj.counter == 0:
                            root = irt_msgid
                            noparent = True

    strict = liblore.utils.get_strict_thread(msgs, root, noparent=noparent)
    if strict is None or with_strays:
        return strict
    return drop_separate_series(strict, msgid)


def mailsplit_bytes(bmbox: bytes, pipesep: Optional[str] = None) -> List[EmailMessage]:
    if pipesep:
        logger.debug('Mailsplitting using pipesep=%s', pipesep)
        if '\\' in pipesep:
            import codecs

            pipesep = codecs.decode(pipesep.encode(), 'unicode_escape')
        msgs: List[EmailMessage] = []
        for chunk in bmbox.split(pipesep.encode()):
            if chunk.strip():
                msgs.append(
                    email.parser.BytesParser(
                        policy=emlpolicy, _class=EmailMessage
                    ).parsebytes(chunk)
                )
        return msgs

    return liblore.utils.split_mbox(bmbox)


def get_pi_search_results(
    query: str,
    nocache: bool = False,
    message: Optional[str] = None,
    full_threads: bool = True,
    local_sufficient: bool = False,
) -> Optional[List[EmailMessage]]:
    node = get_lore_node()
    if message is not None and len(message):
        logger.info(message, node.hostname)
    else:
        logger.info('Grabbing search results from %s', node.hostname)
    try:
        t_mbox = node.get_mbox_by_query(
            query,
            full_threads=full_threads,
            nocache=nocache,
            local_sufficient=local_sufficient,
        )
    except liblore.NotOnMirrorError as ex:
        logger.info('%s', ex)
        return None
    except liblore.RemoteError as ex:
        # Lore answers a search that matches nothing with a 404.
        if ex.status_code == 404:
            logger.info('No messages found for that query')
        else:
            logger.info('Could not search %s: %s', node.hostname, ex)
        return None
    if not t_mbox:
        logger.info('No messages found for that query')
        return None
    _log_lore_source(node, logging.DEBUG)

    return split_and_dedupe_pi_results(t_mbox)


_lore_sources = threading.local()


@contextmanager
def track_lore_sources() -> Generator[Set[liblore.Source], None, None]:
    """Collect where lore answers came from while the block runs.

    Yields a set that fills with the :class:`liblore.Source` of every
    thread or search fetched in this thread during the block.  Callers
    use it to tell, for example, that a series was not on the local
    partial mirror.  A nested block also adds its sources to the outer
    one.  Failed fetches add nothing, because liblore only reports a
    source for an answer.
    """
    seen: Set[liblore.Source] = set()
    outer: Optional[Set[liblore.Source]] = getattr(_lore_sources, 'seen', None)
    _lore_sources.seen = seen
    try:
        yield seen
    finally:
        _lore_sources.seen = outer
        if outer is not None:
            outer.update(seen)


def _log_lore_source(node: liblore.LoreNode, level: int) -> None:
    """Say so when a partial mirror's upstream archive answered instead.

    That happens when the mirror didn't have it, or could not be
    reached.  liblore already warns about an unreachable mirror and
    about a degraded answer, so this only says where the answer came
    from.  It also records the source for :func:`track_lore_sources`.
    """
    seen: Optional[Set[liblore.Source]] = getattr(_lore_sources, 'seen', None)
    if seen is not None and node.last_source is not None:
        seen.add(node.last_source)
    if node.last_source != liblore.Source.UPSTREAM:
        return
    logger.log(
        level,
        'Fetched from %s instead of %s',
        lore_upstream_host(node),
        node.hostname,
    )


def lore_upstream_host(node: liblore.LoreNode) -> str:
    """Return the host name of a partial mirror's upstream archive.

    Returns ``'upstream'`` when the node does not say which archive
    that is.
    """
    upstream = node.upstream_url
    return urllib.parse.urlsplit(upstream).netloc if upstream else 'upstream'


def split_and_dedupe_pi_results(t_mbox: bytes) -> List[EmailMessage]:
    config = get_main_config()
    listid_pref_str = config.get('listid-preference', '')
    listid_pref: Optional[List[str]] = None
    if isinstance(listid_pref_str, str) and listid_pref_str:
        listid_pref = [x.strip() for x in listid_pref_str.split(',')]

    return liblore.utils.split_and_dedupe(t_mbox, listid_preference=listid_pref)


def get_series_by_msgid(msgid: str, nocache: bool = False) -> Optional['LoreMailbox']:
    lmbx = LoreMailbox()
    t_msgs = get_pi_thread_by_msgid(msgid, nocache=nocache)
    if t_msgs:
        for t_msg in t_msgs:
            lmbx.add_message(t_msg)

    return lmbx


def get_series_by_change_id(
    change_id: str, nocache: bool = False
) -> Optional['LoreMailbox']:
    q = f'nq:"change-id:{change_id}"'
    q_msgs = get_pi_search_results(q, nocache=nocache, full_threads=False)
    if not q_msgs:
        return None
    lmbx = LoreMailbox()
    for q_msg in q_msgs:
        body, _bcharset = LoreMessage.get_payload(q_msg)
        if not re.search(rf'^\s*change-id:\s*{change_id}$', body, flags=re.M | re.I):
            logger.debug(
                'No change-id match for %s', q_msg.get('Subject', '(no subject)')
            )
            continue
        q_msgid = LoreMessage.get_clean_msgid(q_msg)
        if q_msgid is None:
            logger.debug(
                'No message-id found, ignoring %s', q_msg.get('Subject', '(no subject)')
            )
            continue
        t_msgs = get_pi_thread_by_msgid(q_msgid, nocache=nocache)
        if t_msgs:
            for t_msg in t_msgs:
                lmbx.add_message(t_msg)

    return lmbx


def get_msgs_by_patch_id(
    patch_id: str,
    extra_query: Optional[str] = None,
    nocache: bool = False,
    full_threads: bool = False,
) -> Optional[List[EmailMessage]]:
    q = f'patchid:{patch_id}'
    if extra_query:
        q = f'{q} {extra_query}'
    logger.debug('Full query: %s (nocache=%s)', q, nocache)
    q_msgs = get_pi_search_results(q, nocache=nocache, full_threads=full_threads)
    if not q_msgs:
        return None

    return q_msgs


def get_series_by_patch_id(
    patch_id: str, nocache: bool = False
) -> Optional['LoreMailbox']:
    q_msgs = get_msgs_by_patch_id(patch_id, full_threads=True, nocache=nocache)
    if not q_msgs:
        return None
    lmbx = LoreMailbox()
    for q_msg in q_msgs:
        lmbx.add_message(q_msg)

    return lmbx


def _log_thread_error(
    node: liblore.LoreNode, msgid: str, ex: liblore.RemoteError
) -> None:
    if isinstance(ex, liblore.NotOnMirrorError):
        logger.critical('%s', ex)
    elif ex.status_code == 404:
        logger.critical('Thread not found on %s: %s', node.hostname, msgid)
    else:
        logger.critical('Could not retrieve thread: %s', ex)


def _archive_of(url: str) -> str:
    """Return the host of *url*, with all lore.kernel.org hosts as one.

    Hosts under lore.kernel.org (such as its failover mirrors) all serve
    the lore.kernel.org archive, so a thread missing from one of them is
    missing from lore.kernel.org, too.
    """
    host = urllib.parse.urlsplit(url).netloc.lower()
    if host.endswith('.lore.kernel.org'):
        return 'lore.kernel.org'
    return host


def _try_url_server(
    node: liblore.LoreNode,
    msgid: str,
    ex: liblore.RemoteError,
    nocache: bool,
    quiet: bool,
) -> Optional[Tuple[liblore.LoreNode, bytes]]:
    """Look for *msgid* on the server of the URL it was pasted as.

    Called when *node* (the b4.midmask server, and the upstream archive
    of a partial mirror) could not give the thread and failed with *ex*.
    The URL's server is asked only when it is not one of those, and only
    when they don't have the thread or could not be reached.  Any other
    answer, such as a 403 for a missing useragentplus, is a setup problem
    to show, not a reason to quietly ask another server.  Returns
    the node that has the thread, and its mbox, or None after logging
    why there is no thread (unless *quiet*).
    """
    global LORENODE
    url_midmask, switch_server = URL_SERVERS.get(msgid, (None, False))
    asked = {_archive_of(origin) for origin in node.origins}
    if node.upstream_url:
        asked.add(_archive_of(node.upstream_url))
    try_url = (
        url_midmask is not None
        and _archive_of(url_midmask) not in asked
        and (ex.status_code == 404 or isinstance(ex, liblore.NotOnMirrorError))
    )
    if not try_url:
        if not quiet:
            _log_thread_error(node, msgid, ex)
        return None
    assert url_midmask is not None
    logger.debug('Not on %s, trying %s', node.hostname, url_midmask)
    try:
        url_node = _new_lore_node(url_midmask)
    except LoreConfigError as cex:
        if not quiet:
            _log_thread_error(node, msgid, ex)
            logger.critical('%s', cex)
        return None
    try:
        t_mbox = url_node.get_mbox_by_msgid(msgid, nocache=nocache)
    except liblore.RemoteError as uex:
        if not quiet:
            _log_thread_error(node, msgid, ex)
            _log_thread_error(url_node, msgid, uex)
        url_node.close()
        return None
    if not quiet:
        logger.info('Fetched from %s instead of %s', url_node.hostname, node.hostname)
    if switch_server:
        logger.debug('Using %s for the rest of this run', url_midmask)
        get_main_config()['midmask'] = url_midmask
        if node is LORENODE:
            node.close()
            LORENODE = url_node
    else:
        # The fetch is done, nothing else uses this node
        url_node.close()
    return url_node, t_mbox


def get_pi_thread_by_msgid(
    msgid: str,
    nocache: bool = False,
    onlymsgids: Optional[Set[str]] = None,
    with_thread: bool = True,
    quiet: bool = False,
    with_strays: bool = False,
) -> Optional[List[EmailMessage]]:
    if not quiet:
        logger.info('Looking up %s', msgid)
    node = get_lore_node()
    try:
        t_mbox = node.get_mbox_by_msgid(msgid, nocache=nocache)
    except liblore.RemoteError as ex:
        found = _try_url_server(node, msgid, ex, nocache, quiet)
        if found is None:
            return None
        node, t_mbox = found
    if not t_mbox:
        if not quiet:
            logger.critical('No messages found for that query')
        return None
    _log_lore_source(node, logging.DEBUG if quiet else logging.INFO)
    msgs = split_and_dedupe_pi_results(t_mbox)

    if not msgs:
        return None

    strict: Optional[List[EmailMessage]] = None
    if onlymsgids:
        strict = list()
        for msg in msgs:
            if LoreMessage.get_clean_msgid(msg) in onlymsgids:
                strict.append(msg)
            if with_thread:
                for onlymsgid in onlymsgids:
                    if msg.get('references', '').find(onlymsgid) >= 0:
                        strict.append(msg)
    else:
        strict = get_strict_thread(msgs, msgid, with_strays=with_strays)

    return strict


def git_range_to_patches(
    gitdir: Optional[str],
    start: str,
    end: str,
    prefixes: Optional[List[str]] = None,
    revision: Optional[int] = 1,
    msgid_tpt: Optional[str] = None,
    seriests: Optional[int] = None,
    mailfrom: Optional[Tuple[str, str]] = None,
    extrahdrs: Optional[List[Tuple[str, str]]] = None,
    ignore_commits: Optional[Set[str]] = None,
    limit_committer: Optional[str] = None,
    presubject: Optional[str] = None,
) -> List[Tuple[str, EmailMessage]]:
    gitargs = ['rev-list', '--no-merges', '--reverse']
    if limit_committer:
        gitargs += ['-F', f'--committer={limit_committer}']
    gitargs.append(f'{start}..{end}')
    commits = git_get_command_lines(gitdir, gitargs)
    if not commits:
        raise RuntimeError(f'Could not run rev-list {start}..{end}')
    if ignore_commits is None:
        ignore_commits = set()

    # Go through them once to drop ignored commits and get bodies
    patches = list()
    for commit in commits:
        if commit in ignore_commits:
            logger.debug('Ignoring commit %s', commit)
            continue
        showargs = [
            '--format=email',
            '--binary',
            '--patch-with-stat',
            '--encoding=utf-8',
            '--find-renames',
        ]

        if git_check_minimal_version('2.40'):
            showargs.append('--default-prefix')

        smcfg = get_sendemail_config()
        if not get_git_bool(str(smcfg.get('mailmap', 'false'))):
            showargs.append('--no-mailmap')
        logger.debug('showargs=%s', showargs)
        ecode, out = git_run_command(
            gitdir,
            ['show'] + showargs + [commit, '--'],
            decode=False,
        )
        if ecode > 0:
            raise RuntimeError(f'Could not get a patch out of {commit}')
        msg = email.parser.BytesParser(
            policy=emlpolicy, _class=EmailMessage
        ).parsebytes(out)
        patches.append((commit, msg))

    fullcount = len(patches)
    if fullcount == 0:
        raise RuntimeError(f'Could not run rev-list {start}..{end}')

    vlines = git_get_command_lines(None, ['--version'])
    if len(vlines) == 1:
        gitver = vlines[0].split()[-1]
    else:
        gitver = None

    expected = len(patches)
    for counter, (_commit, msg) in enumerate(patches):
        msg.set_charset('utf-8')
        # Clean From to remove any 7bit-safe encoding
        origfrom = LoreMessage.clean_header(msg.get('From'))
        lsubject = LoreSubject(
            LoreMessage.clean_header(msg.get('Subject')), presubject=presubject
        )
        lsubject.counter = counter + 1
        lsubject.expected = expected
        if revision is not None:
            lsubject.revision = revision
        subject = lsubject.get_rebuilt_subject(
            eprefixes=prefixes, presubject=presubject
        )

        logger.debug('  %s', subject)
        msg.replace_header('Subject', subject)

        inbodyhdrs = list()
        setfrom = origfrom
        if mailfrom:
            # Move the original From and Date into the body
            origpair = email.utils.parseaddr(origfrom)
            if origpair[1] != mailfrom[1]:
                setfrom = format_addrs([mailfrom])
                inbodyhdrs.append(f'From: {origfrom}')
        msg.replace_header('From', setfrom)

        if seriests:
            patchts = seriests + counter + 1
            origdate = msg.get('Date')
            if origdate:
                msg.replace_header(
                    'Date', email.utils.formatdate(patchts, localtime=True)
                )
            else:
                msg.add_header('Date', email.utils.formatdate(patchts, localtime=True))

        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            payload = payload.decode()
            if inbodyhdrs:
                payload = '\n'.join(inbodyhdrs) + '\n\n' + payload
            if gitver and not payload.find('\n-- \n') > 0:
                payload += f'\n-- \n{gitver}\n'
            msg.set_payload(payload, charset='utf-8')

        if extrahdrs is None:
            extrahdrs = list()
        for hdrname, hdrval in extrahdrs:
            try:
                msg.replace_header(hdrname, hdrval)
            except KeyError:
                msg.add_header(hdrname, hdrval)

        if msgid_tpt:
            msg.add_header('Message-Id', msgid_tpt % str(lsubject.counter))

    return patches


def git_commit_exists(gitdir: Optional[str], commit_id: str) -> bool:
    gitargs = ['cat-file', '-e', commit_id]
    ecode, _out = git_run_command(gitdir, gitargs)
    return ecode == 0


def git_nearest_tag(gitdir: Optional[str], ref: str = 'HEAD') -> Optional[str]:
    """Return the nearest annotated tag in the history of *ref*.

    Projects name their releases in all sorts of ways, so the name is not
    looked at. Lightweight tags are skipped: they are usually personal
    bookmarks, while releases are annotated and shared by every tree.
    """
    gitargs = ['describe', '--abbrev=0', ref]
    ecode, out = git_run_command(gitdir, gitargs)
    if ecode != 0:
        return None
    return out.strip() or None


def git_branch_exists(gitdir: Optional[str], branch_name: str) -> bool:
    gitargs = ['rev-parse', branch_name]
    ecode, _out = git_run_command(gitdir, gitargs)
    return ecode == 0


def git_branch_checked_out(gitdir: Optional[str], branch_name: str) -> bool:
    """Check if a branch is checked out in the main or any linked worktree.

    Background maintenance (e.g. a cron sweep rewriting a review
    branch's tracking commit) must leave a checked-out branch alone:
    the maintainer may be mid-rebase or otherwise working on it, and
    moving the ref under them risks corrupting their work.
    """
    gitargs = ['worktree', 'list', '--porcelain']
    ecode, out = git_run_command(gitdir, gitargs)
    if ecode != 0:
        logger.debug(
            'Could not list worktrees, assuming %s not checked out', branch_name
        )
        return False
    wantref = f'refs/heads/{branch_name.removeprefix("refs/heads/")}'
    for line in out.splitlines():
        if line.startswith('branch ') and line[7:].strip() == wantref:
            return True
    return False


def git_revparse_tag(gitdir: Optional[str], tagname: str) -> Optional[str]:
    if not tagname.startswith('refs/tags/'):
        fulltag = f'refs/tags/{tagname}'
    else:
        fulltag = tagname
    gitargs = ['rev-parse', fulltag]
    ecode, out = git_run_command(gitdir, gitargs)
    if ecode > 0:
        return None
    return out.strip()


def git_branch_contains(
    gitdir: Optional[str], commit_id: str, checkall: bool = False
) -> List[str]:
    gitargs = ['branch', '--format=%(refname:short)', '--contains', commit_id]
    if checkall:
        gitargs.append('--all')
    lines = git_get_command_lines(gitdir, gitargs)
    return lines


def git_commit_is_ancestor(gitdir: Optional[str], commit_id: str, ref: str) -> bool:
    # Returns True if commit_id is reachable from ref (or is ref itself),
    # i.e. ref already contains commit_id. Unlike git_branch_contains(),
    # this is scoped to a single ref instead of every branch in the tree.
    gitargs = ['merge-base', '--is-ancestor', commit_id, ref]
    ecode, _out = git_run_command(gitdir, gitargs)
    return ecode == 0


def git_get_toplevel(path: Optional[str] = None) -> Optional[str]:
    topdir = None
    # Are we in a git tree and if so, what is our toplevel?
    gitargs = ['rev-parse', '--show-toplevel']
    lines = git_get_command_lines(path, gitargs)
    if len(lines) == 1:
        topdir = lines[0]
    return topdir


def git_get_gitdir(path: Optional[str] = None) -> Optional[str]:
    gitargs = ['rev-parse', '--git-dir']
    lines = git_get_command_lines(path, gitargs)
    if len(lines) == 1:
        gitdir = lines[0]
        if not os.path.isabs(gitdir):
            gitdir = os.path.normpath(os.path.join(os.getcwd(), gitdir))
        return gitdir
    return None


def git_get_common_dir(path: Optional[str] = None) -> Optional[str]:
    gitargs = ['rev-parse', '--git-common-dir']
    lines = git_get_command_lines(path, gitargs)
    if len(lines) == 1:
        result = lines[0]
        if not os.path.isabs(result):
            # --git-common-dir returns a relative path from cwd
            topdir = git_get_toplevel(path)
            if topdir:
                result = os.path.normpath(os.path.join(topdir, result))
        return result
    return None


def format_addrs(
    pairs: List[Tuple[str, str]], clean: bool = True, header_safe: bool = True
) -> str:
    addrs = list()
    for pair in pairs:
        if not pair[0] or pair[0] == pair[1]:
            addrs.append(pair[1])
            continue
        if clean:
            # Remove any quoted-printable header junk from the name
            pair = (LoreMessage.clean_header(pair[0]), pair[1])
        if not header_safe:
            addrs.append(f'{pair[0]} <{pair[1]}>')
            continue
        # Strip RFC 2822 outer quotes from the display name to avoid
        # double-quoting when formataddr or our workaround re-quotes.
        name = pair[0]
        if len(name) > 1 and name.startswith('"') and name.endswith('"'):
            name = name[1:-1]
            pair = (name, pair[1])
        # Work around https://github.com/python/cpython/issues/100900
        if not pair[0].startswith('=?') and qspecials.search(pair[0]):
            quoted = email.utils.quote(pair[0])
            addrs.append(f'"{quoted}" <{pair[1]}>')
            continue
        addrs.append(email.utils.formataddr(pair))
    return ', '.join(addrs)


def print_pretty_addrs(addrs: List[Tuple[str, str]], hdrname: str) -> None:
    if len(addrs) < 1:
        return
    logger.info('%s: %s', hdrname, format_addrs([addrs[0]]))
    if len(addrs) > 1:
        for addr in addrs[1:]:
            logger.info('%s  %s', ' ' * len(hdrname), format_addrs([addr]))


def make_quote(body: str, maxlines: int = 5) -> str:
    _headers, message, _trailers, _basement, _signature = LoreMessage.get_body_parts(
        body
    )
    if not len(message):
        # Sometimes there is no message, just trailers
        return '> \n'
    # Remove common greetings
    message = re.sub(r'^(hi|hello|greetings|dear)\W.*\n+', '', message, flags=re.I)
    quotelines = list()
    for qcount, line in enumerate(message.split('\n')):
        # Quote the first paragraph only and then [snip] if we quoted more than maxlines
        if qcount > maxlines and not len(line.strip()):
            quotelines.append('> ')
            quotelines.append('> [...]')
            break
        quotelines.append('> %s' % line.rstrip())
    # Remove any trailing lines that are just '> '
    while len(quotelines) and quotelines[-1].strip() == '>':
        quotelines.pop()
    return '\n'.join(quotelines)


def parse_int_range(intrange: str, upper: int) -> Iterator[int]:
    # Remove all whitespace
    intrange = re.sub(r'\s', '', intrange)
    for n in intrange.split(','):
        # Allow single numbers to be negative
        try:
            i = int(n)
            if i < 0 and abs(i) <= upper:
                yield upper + i + 1
            elif 0 < i <= upper:
                yield i
            else:
                logger.critical('Unknown range value specified: %s', n)
            continue
        except ValueError:
            pass

        if n.find('<') == 0 and len(n) > 1 and n[1:].isdigit():
            yield from range(1, int(n[1:]))
        elif n.find('-') > 0:
            nr = n.split('-')
            if nr[0].isdigit() and nr[1].isdigit():
                rmax = int(nr[1])
                if rmax > upper:
                    logger.debug('Range %s is outside the upper value %s', rmax, upper)
                    rmax = upper
                yield from range(int(nr[0]), rmax + 1)
            elif not len(nr[1]) and nr[0].isdigit() and upper:
                yield from range(int(nr[0]), upper + 1)
        else:
            logger.critical('Unknown range value specified: %s', n)


def check_gpg_status(
    status: str,
) -> Tuple[bool, bool, bool, Optional[str], Optional[str]]:
    good = False
    valid = False
    trusted = False
    keyid = None
    signtime = None

    # Do we have a BADSIG?
    bs_matches = re.search(r'^\[GNUPG:] BADSIG ([\dA-F]+)\s+(.*)$', status, flags=re.M)
    if bs_matches:
        keyid = bs_matches.groups()[0]
        return good, valid, trusted, keyid, signtime

    gs_matches = re.search(r'^\[GNUPG:] GOODSIG ([\dA-F]+)\s+(.*)$', status, flags=re.M)
    if gs_matches:
        good = True
        keyid = gs_matches.groups()[0]
    vs_matches = re.search(
        r'^\[GNUPG:] VALIDSIG ([\dA-F]+) (\d{4}-\d{2}-\d{2}) (\d+)', status, flags=re.M
    )
    if vs_matches:
        valid = True
        signtime = vs_matches.groups()[2]
    ts_matches = re.search(r'^\[GNUPG:] TRUST_(FULLY|ULTIMATE)', status, flags=re.M)
    if ts_matches:
        trusted = True

    return good, valid, trusted, keyid, signtime


def get_gpg_uids(keyid: str) -> List[str]:
    gpgargs = ['--with-colons', '--list-keys', keyid]
    ecode, out, _err = gpg_run_command(gpgargs)
    if ecode > 0:
        raise KeyError('Unable to get UIDs list matching key %s' % keyid)

    keyinfo = out.decode()
    uids = list()
    for line in keyinfo.split('\n'):
        if line[:4] != 'uid:':
            continue
        chunks = line.split(':')
        if chunks[1] in ('r',):
            # Revoked UID, ignore
            continue
        uids.append(chunks[9])

    return uids


def save_git_am_mbox(msgs: List[EmailMessage], dest: BinaryIO) -> None:
    # Git-am has its own understanding of what "mbox" format is that differs from Python's
    # mboxo implementation. Specifically, it never escapes the ">From " lines found in bodies
    # unless invoked with --patch-format=mboxrd (this is wrong, because ">From " escapes are also
    # required in the original mbox "mboxo" format).
    # So, save in the format that git-am expects
    for msg in msgs:
        dest.write(b'From git@z Thu Jan  1 00:00:00 1970\n')
        dest.write(LoreMessage.get_msg_as_bytes(msg, headers='decode'))


def save_mboxrd_mbox(msgs: List[EmailMessage], dest: BinaryIO) -> None:
    # Python's mangle_from_ only implements mboxo, which escapes bare "From "
    # lines but leaves ">From " alone, so mboxrd readers (git mailsplit
    # --mboxrd, liblore, public-inbox) strip a ">" that was really there.
    # Do the mboxrd escaping ourselves: one more ">" on every body line
    # matching ^>*From.
    for msg in msgs:
        buf = io.BytesIO()
        email.generator.BytesGenerator(
            buf, mangle_from_=False, policy=emlpolicy
        ).flatten(msg)
        bmsg = buf.getvalue()
        if bmsg.startswith(b'\n'):
            hdrs, body = b'', bmsg
        else:
            hdrs, sep, body = bmsg.partition(b'\n\n')
            hdrs += sep
        dest.write(b'From mboxrd@z Thu Jan  1 00:00:00 1970\n')
        dest.write(hdrs)
        dest.write(MBOXRD_FROM_RE.sub(rb'>\1', body))
        if not bmsg.endswith(b'\n'):
            dest.write(b'\n')


def save_maildir(msgs: List[EmailMessage], dest: str) -> None:
    d_new = os.path.join(dest, 'new')
    pathlib.Path(d_new).mkdir(parents=True)
    d_cur = os.path.join(dest, 'cur')
    pathlib.Path(d_cur).mkdir(parents=True)
    d_tmp = os.path.join(dest, 'tmp')
    pathlib.Path(d_tmp).mkdir(parents=True)
    for msg in msgs:
        # make a slug out of it
        lsubj = LoreSubject(msg.get('subject', ''))
        slug = '%04d_%s' % (
            lsubj.counter,
            re.sub(r'\W+', '_', lsubj.subject).strip('_').lower(),
        )
        with open(os.path.join(d_tmp, f'{slug}.eml'), 'wb') as mfh:
            mfh.write(LoreMessage.get_msg_as_bytes(msg, headers='decode'))
        os.rename(
            os.path.join(d_tmp, f'{slug}.eml'), os.path.join(d_new, f'{slug}.eml')
        )


def get_mailinfo(
    bmsg: bytes, scissors: bool = False
) -> Tuple[Dict[str, str], bytes, bytes]:
    with tempfile.TemporaryDirectory() as tfd:
        m_out = os.path.join(tfd, 'm')
        p_out = os.path.join(tfd, 'p')
        if scissors:
            cmdargs = ['mailinfo', '--encoding=UTF-8', '--scissors', m_out, p_out]
        else:
            cmdargs = ['mailinfo', '--encoding=UTF-8', '--no-scissors', m_out, p_out]

        _ecode, info = git_run_command(None, cmdargs, bmsg)
        if not len(info.strip()):
            raise ValueError('Could not get mailinfo')

        i = dict()
        m = b''
        p = b''
        for line in info.split('\n'):
            line = line.strip()
            if not line:
                continue
            chunks = line.split(':', 1)
            i[chunks[0]] = chunks[1].strip()

            with open(m_out, 'rb') as mfh:
                m = mfh.read()
            with open(p_out, 'rb') as pfh:
                p = pfh.read()
    return i, m, p


def resolve_repo_path(path: str, topdir: Optional[str] = None) -> str:
    """Return where a file path from b4 config points for *topdir*.

    ``~`` and environment variables are expanded first.  A relative path
    whose first component is ``.git`` is resolved against the common git
    dir, so the same repository config works from linked worktrees, where
    ``.git`` is a file.  Other relative paths are taken from the top of
    the work tree, so they don't depend on the directory b4 runs from.
    Outside a repository they stay relative to the cwd.
    """
    path = os.path.expandvars(os.path.expanduser(path))
    if os.path.isabs(path):
        return path
    if topdir is None:
        topdir = git_get_toplevel()
        if not topdir:
            return path
    parts = os.path.normpath(path).split(os.sep, 1)
    if parts[0] == '.git' and len(parts) == 2:
        common_dir = git_get_common_dir(topdir)
        if common_dir:
            return os.path.join(common_dir, parts[1])
    return os.path.join(topdir, path)


def read_template(tptfile: str, topdir: Optional[str] = None) -> str:
    """Read a template, dropping lines that start with ``#``.

    Relative paths are resolved with :func:`resolve_repo_path` for the
    work tree at *topdir* (default: the one the cwd is in).  Raises
    OSError when the file can't be read.
    """
    tpt = ''
    tptfile = resolve_repo_path(tptfile, topdir)
    with open(tptfile, 'r', encoding='utf-8') as fh:
        for line in fh:
            if len(line) and line[0] == '#':
                continue
            tpt += line
    return tpt


def _setup_sendemail_config(
    cmdargs: argparse.Namespace, gitdir: Optional[str] = None
) -> None:
    global SENDEMAIL_CONFIG

    # Get the default settings first
    config = get_main_config()
    _basecfg = get_config_from_git(
        r'sendemail\.[^.]+$', multivals=['smtpserveroption'], gitdir=gitdir
    )
    identity = config.get('sendemail-identity') or _basecfg.get('identity')
    if identity:
        # Use this identity to override what we got from the default one
        sconfig = get_config_from_git(
            rf'sendemail\.{identity}\..*',
            multivals=['smtpserveroption'],
            defaults=_basecfg,
            gitdir=gitdir,
        )
        sectname = f'sendemail.{identity}'
        if not len(sconfig):
            raise smtplib.SMTPException(
                'Unable to find %s settings in any applicable git config' % sectname
            )
    else:
        sconfig = _basecfg
        sectname = 'sendemail'
    logger.debug('Using values from %s', sectname)

    # Note: This can't handle identity, need to use sendemail.key directly
    _cmdline_config_override(cmdargs, sconfig, 'sendemail')

    SENDEMAIL_CONFIG = sconfig


def get_sendemail_config() -> Dict[str, Optional[Union[str, List[str]]]]:
    return SENDEMAIL_CONFIG


def get_sendemail_localcmd() -> Optional[str]:
    # Returns the local sendmail-compliant command to use for mail
    # submission, if one is configured. Like git itself, we give
    # sendemail.sendmailCmd precedence over smtpserver; a path-like
    # smtpserver value is the older way of spelling the same thing.
    sconfig = get_sendemail_config()
    sendmailcmd = sconfig.get('sendmailcmd')
    if sendmailcmd:
        return str(sendmailcmd)
    server = str(sconfig.get('smtpserver', ''))
    if '/' in server:
        return server
    return None


class SMTPConnector:
    """A connection to an SMTP server that hasn't been made yet.

    get_smtp() hands one of these to send_mail(), which only dials out once
    every message has been signed.  Signing can block for a long time and may
    even need the user: patatt shells out to gpg, which can sit on a pinentry
    passphrase prompt.  Connecting first means holding an idle socket open for
    all of that, and it makes a stuck signature look like a stuck network
    connection, because "Connecting to ..." is the last thing printed.

    The connection is made at most once and reused afterwards, so callers that
    send messages one at a time in a loop still get a single session.
    """

    def __init__(
        self, connect: Callable[[], Union[smtplib.SMTP, smtplib.SMTP_SSL]]
    ) -> None:
        self._connect = connect
        self._smtp: Optional[Union[smtplib.SMTP, smtplib.SMTP_SSL]] = None

    def __call__(self) -> Union[smtplib.SMTP, smtplib.SMTP_SSL]:
        if self._smtp is None:
            self._smtp = self._connect()
        return self._smtp

    @property
    def connected(self) -> bool:
        """Whether the server was dialled, so messages may have gone out."""
        return self._smtp is not None


def get_smtp(
    dryrun: bool = False,
) -> Tuple[Union[SMTPConnector, List[str], None], str]:
    sconfig = get_sendemail_config()
    # Limited support for smtp settings to begin with, but should cover the vast majority of cases
    fromaddr = sconfig.get('from')
    if fromaddr:
        fromaddr = str(fromaddr)
    else:
        # We fall back to user.email
        usercfg = get_user_config()
        fromaddr = str(usercfg['email'])

    localcmd = get_sendemail_localcmd()
    if localcmd:
        server = os.path.expanduser(os.path.expandvars(localcmd))
        sp = shlex.shlex(server, posix=True)
        sp.whitespace_split = True
        smcmd = list(sp)
        if '-i' not in smcmd:
            smcmd.append('-i')
        # Do we have the envelopesender defined?
        env_sender = str(sconfig.get('envelopesender', ''))
        if env_sender:
            if env_sender == 'auto':
                envpair = email.utils.parseaddr(fromaddr)
            else:
                envpair = email.utils.parseaddr(env_sender)
            if envpair[1]:
                smcmd += ['-f', envpair[1]]
        server_option = sconfig.get('smtpserveroption')
        if server_option:
            smcmd += server_option
        logger.debug('sendmail command: %s', ' '.join(smcmd))
        return smcmd, fromaddr

    server = str(sconfig.get('smtpserver', 'localhost'))
    try:
        port = int(str(sconfig.get('smtpserverport', '0')))
    except ValueError as exc:
        raise smtplib.SMTPException(
            'Invalid smtpport entry in config: %s' % sconfig.get('smtpserverport')
        ) from exc

    # Validate this eagerly, alongside the port, so a typo is reported before
    # we go off and sign anything.
    mconfig = get_main_config()
    _rawtimeout = str(mconfig.get('smtp-timeout', '120'))
    try:
        timeout = float(_rawtimeout)
    except ValueError as exc:
        raise smtplib.SMTPException(
            'Invalid smtp-timeout entry in config: %s' % _rawtimeout
        ) from exc
    # Omitting the argument entirely is how you ask smtplib to block forever,
    # which is what smtp-timeout=0 means. Passing 0 through would put the
    # socket in non-blocking mode, which is never what anyone means here.
    smtpargs: Dict[str, Any] = dict()
    if timeout > 0:
        smtpargs['timeout'] = timeout
    smtpdomain = sconfig.get('smtpdomain')
    if smtpdomain:
        smtpargs['local_hostname'] = str(smtpdomain)

    encryption = sconfig.get('smtpencryption')
    if dryrun:
        return None, fromaddr

    def _connect() -> Union[smtplib.SMTP, smtplib.SMTP_SSL]:
        logger.info('Connecting to %s:%s', server, port)
        # We only authenticate if we have encryption
        if encryption:
            if encryption in ('tls', 'starttls'):
                # We do startssl
                smtp = smtplib.SMTP(server, port, **smtpargs)
                # Introduce ourselves
                smtp.ehlo()
                # Start encryption
                smtp.starttls()
                # Introduce ourselves again to get new criteria
                smtp.ehlo()
            elif encryption in ('ssl', 'smtps'):
                # We do TLS from the get-go
                smtp = smtplib.SMTP_SSL(server, port, **smtpargs)
            else:
                raise smtplib.SMTPException(
                    'Unclear what to do with smtpencryption=%s' % encryption
                )

            # If we got to this point, we should do authentication,
            # unless smtpauth is set to a special "none" value
            smtpauth = str(sconfig.get('smtpauth', '')).lower()
            if smtpauth == 'none':
                return smtp

            auser = str(sconfig.get('smtpuser', ''))
            apass = str(sconfig.get('smtppass', ''))
            if auser and not apass:
                # Try with git-credential-helper
                if port:
                    gchost = f'{server}:{port}'
                else:
                    gchost = server
                gc_pass = git_credential_fill(
                    None, protocol='smtp', host=gchost, username=auser
                )
                if gc_pass:
                    apass = gc_pass
                if not apass:
                    raise smtplib.SMTPException(
                        'No password specified for connecting to %s', server
                    )
            if auser and apass:
                # Let any exceptions bubble up
                if smtpauth in ('oauth', 'oauth2', 'xoauth2'):
                    auth_str = f'user={auser}\x01auth=Bearer {apass}\x01\x01'
                    smtp.auth('XOAUTH2', lambda x=None: auth_str if x is None else '')
                else:
                    smtp.login(auser, apass)
        else:
            # We assume you know what you're doing if you don't need encryption
            smtp = smtplib.SMTP(server, port, **smtpargs)

        return smtp

    # Nothing has been dialled yet; send_mail() connects once the messages
    # are signed and ready to go out.
    return SMTPConnector(_connect), fromaddr


def pw_key_needs_helper(config: Optional[ConfigDictT] = None) -> bool:
    """Tell if get_pw_key() is going to run the git credential helpers.

    A helper may need the terminal, for example to ask for a passphrase,
    so a TUI has to step aside before such a lookup.
    """
    if config is None:
        config = get_main_config()
    if config.get('pw-key'):
        return False
    pwuser = str(config.get('pw-user', '') or '')
    pwurl = str(config.get('pw-url', '') or '')
    return bool(pwuser and pwurl) and (pwurl, pwuser) not in _PW_KEY_CACHE


def get_pw_key(config: Optional[ConfigDictT] = None) -> str:
    """Return the Patchwork API key.

    Use b4.pw-key when it is set.  Otherwise, if b4.pw-user is set, ask the
    git credential helpers for the password of that user on the b4.pw-url
    host, so the key can live in a password manager instead of the git
    config.  The result is cached for the life of the process, so the
    helpers are asked at most once.  Returns an empty string when no key is
    configured or the lookup fails.

    Git never gets to prompt for the key on the terminal: an API key is not
    something to type on every run, and the lookup can happen while a TUI
    owns the terminal.
    """
    if config is None:
        config = get_main_config()
    pwkey = str(config.get('pw-key', '') or '')
    pwuser = str(config.get('pw-user', '') or '')
    pwurl = str(config.get('pw-url', '') or '')
    if pwkey or not (pwuser and pwurl):
        return pwkey

    cachekey = (pwurl, pwuser)
    if cachekey in _PW_KEY_CACHE:
        return _PW_KEY_CACHE[cachekey]

    parsed = urllib.parse.urlparse(pwurl)
    if parsed.scheme and parsed.netloc:
        logger.debug('Asking git credential helpers for the patchwork key')
        gc_pass = git_credential_fill(
            None,
            protocol=parsed.scheme,
            host=parsed.netloc,
            username=pwuser,
            terminal_prompt=False,
        )
        pwkey = gc_pass or ''
        if not pwkey:
            logger.critical(
                'No patchwork key for %s@%s from git credential helpers',
                pwuser,
                parsed.netloc,
            )
    else:
        logger.critical('Could not parse pw-url: %s', pwurl)

    _PW_KEY_CACHE[cachekey] = pwkey
    return pwkey


def get_patchwork_session(pwkey: str, pwurl: str) -> Tuple[requests.Session, str]:
    session = requests.session()
    session.headers.update(
        {
            'User-Agent': 'b4/%s' % __VERSION__,
            'Authorization': f'Token {pwkey}',
        }
    )
    url = '/'.join((pwurl.rstrip('/'), 'api', PW_REST_API_VERSION))
    logger.debug('pw url=%s', url)
    return session, url


def patchwork_set_state(msgids: List[str], state: str) -> None:
    # Do we have a pw-key defined in config?
    config = get_main_config()
    pwkey = get_pw_key(config)
    pwurl = str(config.get('pw-url', ''))
    pwproj = str(config.get('pw-project', ''))
    if not (pwkey and pwurl and pwproj):
        logger.debug(
            'Patchwork support requires pw-url, pw-project, and pw-key or pw-user'
        )
        return
    pses, url = get_patchwork_session(pwkey, pwurl)
    patches_url = '/'.join((url, 'patches'))
    tochange = list()
    seen = set()
    for msgid in msgids:
        if msgid in seen:
            continue
        try:
            pwdata = LoreMessage.get_patchwork_data_by_msgid(msgid)
            patch_id = pwdata.get('id')
            if patch_id:
                title = pwdata.get('name')
                if pwdata.get('state') != state:
                    seen.add(msgid)
                    tochange.append((patch_id, title))
                    # invalidate the cache
                    clear_cache(pwurl + pwproj + msgid, suffix='lookup')
        except LookupError as ex:
            logger.debug('Error retrieving patchwork data: %s', ex)

    if tochange:
        logger.info('---')
        loc = urllib.parse.urlparse(pwurl)
        logger.info('Patchwork: setting state on %s/%s', loc.netloc, pwproj)
        for patch_id, title in tochange:
            patchid_url = '/'.join((patches_url, str(patch_id), ''))
            logger.debug('patchid_url=%s', patchid_url)
            data = [
                ('state', state),
            ]
            try:
                rsp = pses.patch(patchid_url, data=data, stream=False)
                rsp.raise_for_status()
                newdata = rsp.json()
                if newdata.get('state') == state:
                    logger.info(' -> %s : %s', state, title)
            except requests.exceptions.RequestException as ex:
                logger.debug('Patchwork REST error: %s', ex)


def pw_config_state(key: str) -> Optional[str]:
    """Return the Patchwork state named by config *key*, or None if unset.

    *key* is one of ``pw-accept-state`` or ``pw-review-state``. As with
    ``b4 ty`` and ``b4 am``, an unset key means b4 leaves the Patchwork
    state alone.
    """
    state = get_main_config().get(key)
    return state if isinstance(state, str) and state else None


def patchwork_set_review_state(msgids: List[str]) -> None:
    """Move *msgids* to b4.pw-review-state, if that is set.

    This is separate from writing thanks records on purpose, so that
    --no-thanks-record does not also stop Patchwork updates.
    """
    state = pw_config_state('pw-review-state')
    if state and msgids:
        patchwork_set_state(msgids, state)


def prepare_mail(
    msgs: Sequence[EmailMessage],
    destaddrs: Optional[Union[Set[str], List[str]]] = None,
    bccaddrs: Optional[Union[Set[str], List[str]]] = None,
    patatt_sign: bool = False,
    dryrun: bool = False,
    output_dir: Optional[str] = None,
    web_endpoint: Optional[str] = None,
    reflect: bool = False,
) -> List[Tuple[Set[str], bytes, LoreSubject]]:
    """Render and sign the complete batch before opening a mail transport."""
    tosend: List[Tuple[Set[str], bytes, LoreSubject]] = list()
    if output_dir is not None:
        dryrun = True

    # Only what the caller passes: send-series-bcc is b4 send's setting,
    # and a hidden copy must never be added behind the caller's back.
    bcc_set: Set[str] = set(bccaddrs) if bccaddrs else set()
    # Everything else an endpoint is told becomes public anyway, but this
    # list must stay private. Checked up front, so a dry run fails too.
    if (
        bcc_set
        and web_endpoint
        and not reflect
        and not web_endpoint.lower().startswith('https://')
    ):
        raise RuntimeError(
            'Refusing to send the Bcc list to an endpoint that is not https: %s'
            % web_endpoint
        )

    if patatt_sign:
        # Signing is the one step here that can block indefinitely: with a PGP
        # key patatt shells out to gpg, which may be waiting on a pinentry
        # passphrase prompt the user cannot see, or on a hardware key that is
        # in another room.  Say so before we go quiet, and say how to give up:
        # we never time out, because only the user knows how long to wait.
        logger.info('Signing %s messages with patatt (Ctrl-C to cancel)', len(msgs))

    for msg in msgs:
        msg_bcc_hdrs = msg.get_all('bcc', [])
        msg_bcc: Set[str] = set()
        if msg_bcc_hdrs:
            if web_endpoint:
                raise RuntimeError(
                    'Per-patch Bcc headers are not supported with the web endpoint.'
                )
            msg_bcc = {
                x[1]
                for x in cleanup_email_addrs(
                    email.utils.getaddresses([str(x) for x in msg_bcc_hdrs]),
                    set(),
                    None,
                )
            }
            del msg['Bcc']

        if not destaddrs:
            alldests = email.utils.getaddresses([str(x) for x in msg.get_all('to', [])])
            alldests += email.utils.getaddresses(
                [str(x) for x in msg.get_all('cc', [])]
            )
            myaddrs = {x[1] for x in alldests}
        else:
            myaddrs = set(destaddrs)

        if bcc_set:
            myaddrs.update(bcc_set)
        if msg_bcc:
            myaddrs.update(msg_bcc)

        if not msg.get('X-Mailer'):
            msg.add_header('X-Mailer', f'b4 {__VERSION__}')
        msg.set_charset('utf-8')

        if dryrun or web_endpoint:
            nl = '\n'
        else:
            nl = '\r\n'

        bdata = LoreMessage.get_msg_as_bytes(msg, nl=nl, headers='encode')

        subject = msg.get('Subject', '')
        ls = LoreSubject(subject)
        if patatt_sign:
            import patatt

            # patatt.logger = logger
            try:
                bdata = patatt.rfc2822_sign(bdata)
            except patatt.NoKeyError as ex:
                logger.critical('CRITICAL: Error signing: no key configured')
                logger.critical(
                    '          Run "patatt genkey" or configure "user.signingKey" to use PGP'
                )
                logger.critical('          As a last resort, rerun with --no-sign')
                raise RuntimeError(str(ex)) from ex
            except patatt.SigningError as ex:
                raise RuntimeError(
                    'Failure trying to patatt-sign: %s' % str(ex)
                ) from ex
        if dryrun:
            if output_dir:
                filen = '%s.eml' % ls.get_slug(sep='-', with_revision=True)
                logger.info('  %s', filen)
                write_to = os.path.join(output_dir, filen)
                with open(write_to, 'wb') as fh:
                    fh.write(bdata)
                continue
            logger.info('    --- DRYRUN: message follows ---')
            envbcc = bcc_set | msg_bcc
            if envbcc:
                # Not in any header, so this is the only place to see them
                logger.info('    Bcc (envelope only): %s', ', '.join(sorted(envbcc)))
            logger.info('    | %s', bdata.decode().rstrip().replace('\n', '\n    | '))
            logger.info('    --- DRYRUN: message ends ---')
            continue

        tosend.append((myaddrs, bdata, ls))

    return tosend


def send_mail(
    smtp: Union[SMTPConnector, smtplib.SMTP, smtplib.SMTP_SSL, List[str], None],
    msgs: Sequence[EmailMessage],
    fromaddr: Optional[str],
    destaddrs: Optional[Union[Set[str], List[str]]] = None,
    bccaddrs: Optional[Union[Set[str], List[str]]] = None,
    patatt_sign: bool = False,
    dryrun: bool = False,
    output_dir: Optional[str] = None,
    web_endpoint: Optional[str] = None,
    reflect: bool = False,
) -> int:
    tosend = prepare_mail(
        msgs,
        destaddrs=destaddrs,
        bccaddrs=bccaddrs,
        patatt_sign=patatt_sign,
        dryrun=dryrun,
        output_dir=output_dir,
        web_endpoint=web_endpoint,
        reflect=reflect,
    )
    bcc_set: Set[str] = set(bccaddrs) if bccaddrs else set()
    if not len(tosend):
        return 0

    logger.info('---')
    if web_endpoint:
        if reflect:
            logger.info('Reflecting via web endpoint %s', web_endpoint)
            wpaction = 'reflect'
        else:
            logger.info('Sending via web endpoint %s', web_endpoint)
            wpaction = 'receive'
        req = {
            'action': wpaction,
            'messages': [x[1].decode() for x in tosend],
        }
        if bcc_set and not reflect:
            req['bcc'] = list(bcc_set)

        ses = get_requests_session()
        res = ses.post(web_endpoint, json=req)
        try:
            rdata = res.json()
            if rdata.get('result') == 'success':
                # An endpoint that predates the bcc list ignores it and
                # reports success all the same
                if 'bcc' in req and 'bcc' not in rdata:
                    logger.critical(
                        'CRITICAL: The endpoint did not confirm the Bcc recipients.'
                    )
                    logger.critical(
                        '          The series was sent, but most likely not to them.'
                    )
                return len(tosend)
        except Exception:
            logger.critical('Odd response from the endpoint: %s', res.text)
            return 0

        if rdata.get('result') == 'error':
            logger.critical('Error from endpoint: %s', rdata.get('message'))
            return 0

    sent = 0
    if fromaddr is not None:
        envpair = email.utils.parseaddr(fromaddr)
    else:
        envpair = get_mailfrom()
        fromaddr = format_addrs([envpair])

    if isinstance(smtp, list):
        # This is a local command

        smtps = ' '.join(smtp)
        if reflect:
            logger.info('Reflecting via "%s"', smtps)
        else:
            logger.info('Sending via "%s"', smtps)
        for destaddrs, bdata, lsubject in tosend:
            logger.info('  %s', lsubject.full_subject)
            if reflect:
                cmdargs = list(smtp) + [envpair[1]]
            else:
                cmdargs = list(smtp) + list(destaddrs)
            ecode, _out, err = _run_command(cmdargs, stdin=bdata)
            if ecode > 0:
                raise RuntimeError('Error running %s: %s' % (smtps, err.decode()))
            sent += 1

    elif smtp:
        if isinstance(smtp, SMTPConnector):
            # Everything is signed and ready to go, so it's time to dial out.
            # Callers report this as a configuration failure, same as they did
            # when get_smtp() connected eagerly.
            try:
                conn = smtp()
            except Exception as ex:
                raise RuntimeError(
                    'Failed to connect to the smtp server: %s' % ex
                ) from ex
        else:
            conn = smtp
        for destaddrs, bdata, lsubject in tosend:
            # Force compliant eols
            bdata = re.sub(rb'\r\n|\n|\r(?!\n)', b'\r\n', bdata)
            logger.info('  %s', lsubject.full_subject)
            if reflect:
                refused = conn.sendmail(fromaddr, [envpair[1]], bdata)
            else:
                refused = conn.sendmail(fromaddr, list(destaddrs), bdata)
            if refused:
                # The other recipients have the message, so stopping here
                # would make callers resend it to them as well.
                logger.warning(
                    'WARNING: %s: SMTP refused recipients: %s',
                    lsubject.full_subject,
                    ', '.join(sorted(refused)),
                )
            sent += 1

    return sent


def git_get_current_branch(
    gitdir: Optional[str] = None, short: bool = True
) -> Optional[str]:
    gitargs = ['symbolic-ref', '-q', 'HEAD']
    ecode, out = git_run_command(gitdir, gitargs)
    if ecode > 0:
        logger.debug('Not able to get current branch (git symbolic-ref HEAD)')
        return None
    mybranch = out.strip()
    if short:
        return re.sub(r'^refs/heads/', '', mybranch)
    return mybranch


def git_head_restore_args(gitdir: Optional[str] = None) -> List[str]:
    """git-checkout args that put HEAD back where it is standing right now.

    The branch name when HEAD is on one, the bare commit when it is not, so
    that a caller which moves HEAD can undo that from a detached start too --
    a branch name is not the only starting point worth going back to.  Empty
    when HEAD cannot be read at all, e.g. on an unborn branch.
    """
    ecode, out = git_run_command(gitdir, ['symbolic-ref', '--short', 'HEAD'])
    if ecode == 0:
        return ['checkout', out.strip()]
    ecode, out = git_run_command(gitdir, ['rev-parse', 'HEAD'])
    if ecode == 0:
        return ['checkout', '--detach', out.strip()]
    return []


def get_excluded_addrs() -> Set[str]:
    config = get_main_config()
    excludes = set()
    c_excludes = str(config.get('email-exclude', ''))
    if c_excludes:
        for entry in c_excludes.split(','):
            excludes.add(entry.strip())

    return excludes


def get_me_too_mode(key: str) -> str:
    """Return 'yes', 'no' or 'never' for a me-too setting like send-me-too.

    A value we do not recognize counts as the default for that setting.
    """
    value = str(get_main_config().get(key, '')).lower()
    if value == 'never':
        return 'never'
    if value in {'no', 'n', 'false', '0'}:
        return 'no'
    if value in {'yes', 'y', 'true', '1'}:
        return 'yes'
    return str(DEFAULT_CONFIG[key])


def apply_me_too(
    to_addrs: List[Tuple[str, str]],
    cc_addrs: List[Tuple[str, str]],
    me: Tuple[str, str],
    mode: str,
) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    """Add, keep or drop our own address in the To and Cc lists of a reply.

    *me* is our own (name, email) tuple and *mode* is a get_me_too_mode()
    value. With 'yes' we are added to Cc unless already a recipient, with
    'no' the lists stay as they are, and with 'never' we are removed from
    both.
    """
    myemail = me[1].lower()
    if not myemail or mode == 'no':
        return to_addrs, cc_addrs
    if mode == 'yes':
        if myemail not in {addr.lower() for _, addr in to_addrs + cc_addrs}:
            cc_addrs = cc_addrs + [me]
        return to_addrs, cc_addrs

    new_to = [entry for entry in to_addrs if entry[1].lower() != myemail]
    new_cc = [entry for entry in cc_addrs if entry[1].lower() != myemail]
    if not new_to:
        # A reply to our own message needs somebody in To
        new_to, new_cc = new_cc, []
    if not new_to:
        # We are the only recipient, and a mail to nobody cannot be sent
        return to_addrs, cc_addrs
    return new_to, new_cc


def cleanup_email_addrs(
    addresses: List[Tuple[str, str]], excludes: Set[str], gitdir: Optional[str]
) -> List[Tuple[str, str]]:
    global ALIAS_INFO
    global MAILMAP_INFO

    # Translate aliases if support is available
    if git_check_minimal_version('2.47'):
        logger.debug('Translating aliases via git send-email')

        unqual_addrs: Set[str] = set()

        # Assume aliases won't have '@' and are always unqualified
        for entry in addresses:
            if entry[1] not in ALIAS_INFO and '@' not in entry[1]:
                unqual_addrs.add(entry[1])

        if unqual_addrs:
            tocheck = list(unqual_addrs)
            data = '\n'.join(tocheck).encode('utf-8')
            args = ['send-email', '--translate-aliases']
            ecode, out = git_run_command(
                gitdir, ['send-email', '--translate-aliases'], stdin=data
            )
            if ecode == 0:
                translated_addrs = email.utils.getaddresses(out.strip().splitlines())

                for alias, entry in zip(tocheck, translated_addrs):
                    if alias != entry[1]:
                        logger.debug(
                            'Translated alias %s to qualified address %s',
                            alias,
                            entry[1],
                        )
                        ALIAS_INFO[alias] = entry
                    else:
                        logger.debug('"%s" is not a known alias', alias)
                        ALIAS_INFO[alias] = None
            else:
                logger.debug(
                    'git send-email --translate-aliases failed with exit code %s', ecode
                )

        def _replace_aliases(entry: Tuple[str, str]) -> Tuple[str, str]:
            if entry[1] in ALIAS_INFO:
                replacement = ALIAS_INFO[entry[1]]
                if replacement is not None:
                    return replacement

            return entry

        addresses = list(map(_replace_aliases, addresses))

    for entry in list(addresses):
        # Only qualified addresses, please
        if not len(entry[1].strip()) or '@' not in entry[1]:
            addresses.remove(entry)
            continue
        # Check if it's in excludes
        removed = False
        for exclude in excludes:
            if fnmatch.fnmatch(entry[1], exclude):
                logger.debug('Removed %s due to matching %s', entry[1], exclude)
                addresses.remove(entry)
                removed = True
                break
        if removed:
            continue
        # Check if it's mailmap-replaced
        if entry[1] in MAILMAP_INFO:
            replacement = MAILMAP_INFO[entry[1]]
            # If it's None, we don't want to replace it
            if replacement is not None:
                logger.debug(
                    'Replaced %s with mailmap-updated %s', entry[1], replacement[1]
                )
                addresses.remove(entry)
                addresses.append(replacement)
            continue
        logger.debug('Checking if %s is mailmap-replaced', entry[1])
        args = ['check-mailmap', f'<{entry[1]}>']
        ecode, out = git_run_command(gitdir, args)
        if ecode != 0:
            MAILMAP_INFO[entry[1]] = None
            continue
        cm_data: List[Tuple[str, str]] = email.utils.getaddresses([out.strip()])
        if len(cm_data) == 1:
            if entry[1] == cm_data[0][1]:
                MAILMAP_INFO[entry[1]] = None
                continue
            logger.debug('Replaced %s with mailmap-updated %s', entry[1], cm_data[0][1])
            MAILMAP_INFO[entry[1]] = cm_data[0]
            addresses.remove(entry)
            addresses.append(cm_data[0])

    return addresses


def get_email_signature() -> str:
    usercfg = get_user_config()
    # Do we have a .signature file?
    sigfile = os.path.join(str(Path.home()), '.signature')
    if os.path.exists(sigfile):
        with open(sigfile, 'r', encoding='utf-8') as fh:
            signature = fh.read()
    else:
        signature = '%s <%s>' % (usercfg['name'], usercfg['email'])

    return signature


def append_email_signature(body: str) -> str:
    """Appends the user's email signature to the end of body.

    Does nothing if body already contains a "-- " delimiter, so a signature
    inherited from an editor buffer or a quoted reply is not duplicated.
    """
    if '\n-- \n' in body:
        return body

    return body.rstrip('\n') + '\n\n-- \n' + get_email_signature()


def discover_rethread_series(msgid: str, nocache: bool = False) -> List[str]:
    """Auto-discover sibling patches for a single msgid by querying lore.

    Fetches the seed message, determines the author and date, then
    searches lore for other patches from the same author within a
    1-hour window. Filters results by matching patch counters and
    revision to identify the series.

    Returns an ordered list of msgids (cover first if found, then
    patches sorted by counter).
    """
    seed_msgs = get_pi_thread_by_msgid(msgid, nocache=nocache)
    if not seed_msgs:
        raise LookupError(f'Could not retrieve seed message: {msgid}')

    # Find the seed message itself among the thread results
    seed_msg = None
    for msg in seed_msgs:
        if LoreMessage.get_clean_msgid(msg) == msgid:
            seed_msg = msg
            break
    if seed_msg is None:
        seed_msg = seed_msgs[0]

    seed = LoreMessage(seed_msg)
    logger.info(
        'Seed: [%d/%d] %s (from %s)',
        seed.counter,
        seed.expected,
        seed.subject,
        seed.fromemail,
    )

    # Build a 1-hour date window around the seed (30 min each way)
    # Convert to UTC since public-inbox dt: expects UTC timestamps
    seed_utc = seed.date.astimezone(datetime.timezone.utc)
    dt_start = seed_utc - datetime.timedelta(minutes=30)
    dt_end = seed_utc + datetime.timedelta(minutes=30)
    d_start = dt_start.strftime('%Y%m%d%H%M%S')
    d_end = dt_end.strftime('%Y%m%d%H%M%S')

    q = f'f:"{seed.fromemail}" AND dt:{d_start}..{d_end}'
    logger.info('Searching lore for related patches: %s', q)
    results = get_pi_search_results(q, nocache=nocache, full_threads=False)
    if not results:
        logger.warning('No search results found, using seed message only')
        return [msgid]

    # Filter candidates by matching counters/revision
    found: Dict[int, str] = {}
    found_bare: List[str] = []
    seen_msgids: Set[str] = set()
    for msg in results:
        lmsg = LoreMessage(msg)
        if lmsg.reply:
            continue
        if not lmsg.lsubject.patch:
            continue
        if lmsg.msgid in seen_msgids:
            continue
        seen_msgids.add(lmsg.msgid)

        if not seed.counters_inferred:
            # Seed has explicit [n/m] counters — match expected and revision
            if lmsg.counters_inferred:
                continue
            if lmsg.expected != seed.expected:
                continue
            if lmsg.revision != seed.revision:
                continue
            if lmsg.counter not in found:
                found[lmsg.counter] = lmsg.msgid
        else:
            # Seed is bare [PATCH] — match other bare [PATCH] messages
            if not lmsg.counters_inferred:
                continue
            found_bare.append(lmsg.msgid)

    if seed.counters_inferred:
        if not found_bare:
            logger.warning(
                'Could not find any matching patches, using seed message only'
            )
            return [msgid]
        logger.info('Discovered %d bare patches from the same author', len(found_bare))
        return found_bare

    if not found:
        logger.warning('Could not find any matching patches, using seed message only')
        return [msgid]

    # Sort by counter: cover (0) first, then patches 1..N
    msgids = [found[c] for c in sorted(found.keys())]

    expected = seed.expected
    # Count patches only (exclude cover at counter 0)
    n_patches = sum(1 for c in found if c > 0)
    if n_patches < expected:
        missing = [str(i) for i in range(1, expected + 1) if i not in found]
        logger.warning(
            'Found %d/%d patches (missing: %s)', n_patches, expected, ', '.join(missing)
        )
    else:
        logger.info('Discovered %d/%d patches for the series', n_patches, expected)

    return msgids


def fetch_rethread_messages(
    msgids: List[str],
    nocache: bool = False,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> Tuple[List[str], List[EmailMessage]]:
    """Fetch messages for multiple msgids, deduplicating across threads.

    Returns (msgids, all_msgs) where msgids is the input list (for
    pipeline use) and all_msgs contains all fetched messages with
    duplicates removed.  *progress_cb*, when provided, is called as
    ``progress_cb(completed, total)`` before the first request and after
    every message-id has been attempted.
    """
    all_msgs: List[EmailMessage] = []
    seen: Set[str] = set()
    total = len(msgids)

    if progress_cb is not None:
        progress_cb(0, total)

    for completed, msgid in enumerate(msgids, 1):
        logger.info('Retrieving series: %s', msgid)
        thread_msgs = get_pi_thread_by_msgid(msgid, nocache=nocache)
        if not thread_msgs:
            logger.warning('Could not retrieve %s, skipping', msgid)
        else:
            for msg in thread_msgs:
                c_msgid = LoreMessage.get_clean_msgid(msg)
                if c_msgid and c_msgid not in seen:
                    all_msgs.append(msg)
                    seen.add(c_msgid)
        if progress_cb is not None:
            progress_cb(completed, total)

    if not all_msgs:
        raise LookupError('Could not retrieve any of the specified messages')

    return msgids, all_msgs


def _thread_is_complete(msgs: List[EmailMessage], revision: int, expected: int) -> bool:
    """True if *msgs* alone form a complete series at *revision*.

    "Complete" means every numbered patch 1..expected is present and the
    expected count matches — i.e. fetching this thread by a single msgid
    would reconstitute the whole series without any cross-thread stitching.
    """
    lmbx = LoreMailbox()
    for msg in msgs:
        lmbx.add_message(msg)
    if revision not in lmbx.series:
        return False
    lser = lmbx.series[revision]
    return bool(lser.complete and lser.expected == expected)


def find_threaded_copy(
    all_msgs: List[EmailMessage],
    nocache: bool = False,
    revision: Optional[int] = None,
) -> Optional[Tuple[str, List[EmailMessage]]]:
    """Find a properly-threaded copy of the same series version in lore.

    The rethread machinery stitches together patches that were posted without
    proper threading.  Authors frequently *also* post a correctly-threaded
    resend of the very same version; when such a copy exists, fetching any of
    its message-ids returns the whole series as one thread, which is far more
    robust to track than a synthetic stitch.

    By default the highest revision present in *all_msgs* is targeted; pass
    *revision* to target a specific version (e.g. an incomplete newly-discovered
    one during a routine update).

    Returns ``(root_msgid, messages)`` for a self-contained, properly-threaded
    copy of the target revision (preferring one already present in *all_msgs*,
    then searching the list archive for a resend), or ``None`` when no such
    copy can be found.
    """
    lmbx = LoreMailbox()
    for msg in all_msgs:
        lmbx.add_message(msg)
    if not lmbx.series:
        return None
    if revision is None:
        revision = max(lmbx.series.keys())
    elif revision not in lmbx.series:
        return None
    lser = lmbx.series[revision]
    expected = lser.expected
    if expected < 2:
        # A single-patch series can't be improperly threaded in a way a
        # resend would fix; there is nothing to prefer.
        return None

    base_lmsg = None
    for patch in lser.patches:
        if patch is not None:
            base_lmsg = patch
            break
    if base_lmsg is None:
        return None

    def _root_of(msgs: List[EmailMessage]) -> Optional[str]:
        sub = LoreMailbox()
        for msg in msgs:
            sub.add_message(msg)
        if revision not in sub.series:
            return None
        # Covers stay out of the series until get_series() files them,
        # which this check does not need.
        if (cover := sub.covers.get(revision)) is not None:
            return str(cover.msgid)
        for patch in sub.series[revision].patches:
            if patch is not None:
                return str(patch.msgid)
        return None

    # 1. The fetched messages may already contain a properly-threaded complete
    #    copy (e.g. the seed itself was the resend).  Test each candidate root.
    for patch in lser.patches:
        if patch is None:
            continue
        thread = get_strict_thread(all_msgs, patch.msgid) or []
        if _thread_is_complete(thread, revision, expected):
            root = _root_of(thread)
            if root:
                return root, thread

    # 2. Search the archive for a same-version resend, then verify each
    #    candidate's own thread reconstitutes the series on its own.
    queries: Set[str] = set()
    payload, _ = LoreMessage.get_payload(base_lmsg.msg)
    cid = None
    if payload:
        matches = re.search(r'^change-id:\s+(\S+)', payload, flags=re.I | re.M)
        if matches:
            cid = matches.groups()[0]
    if cid:
        queries.add('nq:"change-id: %s"' % cid)
    else:
        fromeml = base_lmsg.fromemail or ''
        subj = base_lmsg.lsubject.subject.replace('"', '')
        if subj and fromeml:
            queries.add('(s:"%s" AND f:"%s")' % (subj, fromeml))
    if not queries:
        return None

    have = {LoreMessage.get_clean_msgid(m) for m in all_msgs}
    seen: Set[str] = set()
    for q in queries:
        for result in get_pi_search_results(q, nocache=nocache) or []:
            rmid = LoreMessage.get_clean_msgid(result)
            if rmid is None or rmid in have or rmid in seen:
                continue
            seen.add(rmid)
            rlsub = LoreSubject(result.get('Subject', ''))
            if rlsub.reply or rlsub.revision != revision:
                continue
            thread = get_pi_thread_by_msgid(rmid, nocache=nocache) or []
            if _thread_is_complete(thread, revision, expected):
                root = _root_of(thread)
                if root:
                    return root, thread
    return None


def retrieve_rethreaded_messages(
    cmdargs: argparse.Namespace,
) -> Tuple[str, List[EmailMessage], bool]:
    """Retrieve messages from multiple unthreaded msgids and rethread them.

    Returns ``(root_msgid, messages, was_rethreaded)``.  When a properly
    threaded copy of the same version already exists in lore it is preferred
    and returned as-is with ``was_rethreaded=False``; otherwise the patches
    are stitched into a synthetic thread and ``was_rethreaded`` is True.

    Raises LookupError in offline mode: every message this stitches together
    has to come from the list archive.
    """
    # Checked here so every caller sees it, and before stdin is read.
    if not can_network:
        raise LookupError('Cannot retrieve threads from remote in offline mode')

    raw_ids: List[str] = cmdargs.rethread

    # Support reading from stdin with --rethread -
    if len(raw_ids) == 1 and raw_ids[0] == '-':
        if sys.stdin.isatty():
            raise LookupError('--rethread - requires message IDs piped via stdin')
        raw_ids = []
        for line in sys.stdin:
            line = line.strip()
            if line and not line.startswith('#'):
                raw_ids.append(line)
        if not raw_ids:
            raise LookupError('No message IDs found on stdin')

    if not raw_ids:
        raise LookupError('--rethread requires at least one message ID')

    # Parse each entry to a clean msgid
    msgids: List[str] = []
    for raw_id in raw_ids:
        msgid = parse_msgid(raw_id)
        msgids.append(msgid)
        logger.debug('Parsed rethread msgid: %s', msgid)

    nocache = getattr(cmdargs, 'nocache', False)

    # Auto-discover the rest of the series from a single seed message
    if len(msgids) == 1:
        msgids = discover_rethread_series(msgids[0], nocache=nocache)
        if len(msgids) < 2:
            raise LookupError('Could not discover additional patches for the series')

    _msgids, all_msgs = fetch_rethread_messages(msgids, nocache=nocache)

    # Prefer a properly-threaded copy (e.g. a resend) over stitching.
    threaded = find_threaded_copy(all_msgs, nocache=nocache)
    if threaded is not None:
        root_msgid, msgs = threaded
        logger.info('Found a properly threaded copy of the series; using it as-is')
        return root_msgid, msgs, False

    cover_msgid, msgs = LoreSeries.rethread_series(msgids, all_msgs)
    return cover_msgid, msgs, True


def retrieve_messages(
    cmdargs: argparse.Namespace,
) -> Tuple[Optional[str], Optional[List[EmailMessage]]]:
    # Handle --rethread mode: fetch multiple unrelated messages and stitch them together
    if getattr(cmdargs, 'rethread', None):
        if cmdargs.localmbox:
            raise LookupError('--rethread cannot be used with --use-local-mbox')
        cover_msgid, msgs, _was_rethreaded = retrieve_rethreaded_messages(cmdargs)
        return cover_msgid, msgs

    msgid = None
    with_thread = True
    pickings = set()
    # "b4 mbox" saves the conversation for reading, so it gets all of it.
    # The other commands look for a series.
    with_strays = getattr(cmdargs, 'subcmd', None) == 'mbox'
    if 'singlemsg' in cmdargs and cmdargs.singlemsg:
        logger.info('Single-message mode, ignoring any follow-ups')
        with_thread = False

    if not cmdargs.localmbox:
        if not can_network:
            raise LookupError('Cannot retrieve threads from remote in offline mode')
        msgid = get_msgid(cmdargs)
        if not msgid:
            raise LookupError('Pipe a message or pass msgid as parameter')

        if ('cherrypick' in cmdargs and cmdargs.cherrypick == '_') or not with_thread:
            # Just that msgid, please
            pickings.add(msgid)
        msgs = (
            get_pi_thread_by_msgid(
                msgid,
                nocache=cmdargs.nocache,
                onlymsgids=pickings,
                with_thread=with_thread,
                with_strays=with_strays,
            )
            or []
        )
        if not msgs:
            logger.debug('No messages from the query')
            return None, msgs
    else:
        if cmdargs.localmbox == '-':
            # The entire mbox is passed via stdin, so mailsplit it and use the first message for our msgid
            msgs = mailsplit_bytes(
                sys.stdin.buffer.read(), pipesep=cmdargs.stdin_pipe_sep
            )
            if not len(msgs):
                raise LookupError('Stdin did not contain any messages')

        elif os.path.exists(cmdargs.localmbox):
            msgid = get_msgid(cmdargs)
            # We ignore arg-types here because we are pretty sure we get EmailMessage back in each case
            mb_msgs = get_msgs_from_mailbox_or_maildir(cmdargs.localmbox)

            if msgid:
                if with_thread:
                    msgs = (
                        get_strict_thread(mb_msgs, msgid, with_strays=with_strays) or []
                    )
                    if not msgs:
                        raise LookupError(
                            'Could not find %s in %s' % (msgid, cmdargs.localmbox)
                        )
                else:
                    msgs = list()
                    for msg in mb_msgs:
                        if LoreMessage.get_clean_msgid(msg) == msgid:
                            msgs = [msg]
                            break
            else:
                msgs = mb_msgs
        else:
            raise LookupError('Mailbox %s does not exist' % cmdargs.localmbox)

    if msgid and 'noparent' in cmdargs and cmdargs.noparent:
        msgs = (
            get_strict_thread(msgs, msgid, noparent=True, with_strays=with_strays) or []
        )

    if not msgid and msgs:
        for msg in msgs:
            msgid = msg.get('Message-ID', None)
            if msgid:
                msgid = msgid.strip('<>')
                break

    return msgid, msgs


def git_revparse_obj(gitobj: str, gitdir: Optional[str] = None) -> str:
    ecode, out = git_run_command(gitdir, ['rev-parse', gitobj])
    if ecode > 0:
        raise RuntimeError('No such object: %s' % gitobj)
    return out.strip()


def _rewrite_fetch_head_origin(topdir: str, old_origin: str, new_origin: str) -> None:
    """Rewrite FETCH_HEAD to replace old_origin with a descriptive message."""
    ecode, fhf = git_run_command(
        topdir, ['rev-parse', '--git-path', 'FETCH_HEAD'], logstderr=True
    )
    if ecode > 0:
        return
    fhf = fhf.rstrip()
    with open(fhf, 'r') as fhh:
        contents = fhh.read()
    mmsg = 'patches from %s' % new_origin
    new_contents = contents.replace(old_origin, mmsg)
    if new_contents != contents:
        with open(fhf, 'w') as fhh:
            fhh.write(new_contents)


def _worktree_rebase_apply_dir(worktree: str) -> Optional[str]:
    """Return *worktree*'s in-progress ``git am`` state dir, or ``None``.

    ``rebase-apply`` lives under the per-worktree git dir, not the shared
    ``.git``, so resolve it via ``--absolute-git-dir`` to handle linked and
    throwaway worktrees too.
    """
    ecode, gitdir = git_run_command(worktree, ['rev-parse', '--absolute-git-dir'])
    if ecode != 0:
        return None
    rebase_apply = os.path.join(gitdir.strip(), 'rebase-apply')
    return rebase_apply if os.path.isdir(rebase_apply) else None


def _worktree_merge_in_progress(worktree: str) -> bool:
    """Return whether *worktree* has a conflicted ``git merge`` in progress.

    ``MERGE_HEAD`` lives under the per-worktree git dir, not the shared
    ``.git``, so resolve it via ``--absolute-git-dir`` to handle linked and
    throwaway worktrees too.
    """
    ecode, gitdir = git_run_command(worktree, ['rev-parse', '--absolute-git-dir'])
    if ecode != 0:
        return False
    return os.path.exists(os.path.join(gitdir.strip(), 'MERGE_HEAD'))


def _worktree_inprogress_op(worktree: str) -> Optional[str]:
    """Return the git operation mid-flight in *worktree*, or ``None``.

    One of ``'am'``, ``'rebase'``, ``'merge'``, ``'cherry-pick'`` or
    ``'revert'`` -- mirroring how git-status decides which "in the middle of"
    banner to show. State lives under the per-worktree git dir (resolved via
    ``--absolute-git-dir`` so linked and throwaway worktrees work too):
    ``rebase-apply/`` is shared by ``git am`` and ``git rebase --apply``, told
    apart by the ``applying`` marker; ``rebase-merge/`` is the rebase merge
    backend; the rest are recorded as pseudo-ref files.
    """
    ecode, gitdir = git_run_command(worktree, ['rev-parse', '--absolute-git-dir'])
    if ecode != 0:
        return None
    gd = gitdir.strip()
    if os.path.isdir(os.path.join(gd, 'rebase-apply')):
        applying = os.path.exists(os.path.join(gd, 'rebase-apply', 'applying'))
        return 'am' if applying else 'rebase'
    if os.path.isdir(os.path.join(gd, 'rebase-merge')):
        return 'rebase'
    for marker, op in (
        ('MERGE_HEAD', 'merge'),
        ('CHERRY_PICK_HEAD', 'cherry-pick'),
        ('REVERT_HEAD', 'revert'),
    ):
        if os.path.exists(os.path.join(gd, marker)):
            return op
    return None


def _worktree_has_unmerged(worktree: str) -> bool:
    """Return whether *worktree*'s index carries unmerged (conflict) entries.

    This is the state git leaves when it refuses to *start* an operation on top
    of a conflicted index (e.g. ``git merge`` reporting "you have unmerged
    files"): there is no in-progress op to ``--abort``, only stage>0 entries.
    """
    ecode, out = git_run_command(worktree, ['ls-files', '--unmerged'])
    return ecode == 0 and bool(out.strip())


def _abort_worktree_op(worktree: str) -> Optional[str]:
    """Abort whatever git operation is mid-flight in *worktree*, restoring it.

    Detects the in-progress op (see :func:`_worktree_inprogress_op`) and runs
    the matching ``--abort``. When nothing is in progress but the index still
    carries unmerged entries -- which no ``--abort`` can clear -- falls back to
    ``git reset --merge`` to drop them. Returns what it did: the op aborted
    ('am'/'rebase'/'merge'/'cherry-pick'/'revert'), ``'reset'`` for the
    unmerged-index fallback, or ``None`` if there was nothing to clean up.

    WARNING: this discards the in-progress operation and any half-done conflict
    resolution in it. Only call it on a worktree whose state is b4's to throw
    away -- its own incomplete take, or a throwaway worktree -- never on
    pre-existing state a user may own.
    """
    op = _worktree_inprogress_op(worktree)
    if op is not None:
        git_run_command(worktree, [op, '--abort'], logstderr=True, rundir=worktree)
        return op
    if _worktree_has_unmerged(worktree):
        git_run_command(worktree, ['reset', '--merge'], logstderr=True, rundir=worktree)
        return 'reset'
    return None


def _fetch_and_drop_am_worktree(
    dest: str, gwt: str, origin: Optional[str] = None
) -> bool:
    """Fetch *gwt*'s HEAD into *dest*'s FETCH_HEAD, then remove the worktree.

    Shared by the conflict-resolution paths in ``b4 shazam`` and the review
    TUI: once the user has finished the ``git am`` in the throwaway worktree
    *gwt*, pull the result into *dest*'s FETCH_HEAD so it can be merged, then
    tear the worktree down. The fetch is anchored to *dest* via ``rundir`` so
    FETCH_HEAD lands in the worktree the caller merges in (see
    git_fetch_am_into_repo). When *origin* is given, rewrite FETCH_HEAD so the
    merge message names the series origin instead of the worktree path. On fetch
    failure the worktree is left in place (so the resolved git-am can be retried)
    and False is returned.
    """
    ecode, out = git_run_command(dest, ['fetch', gwt], logstderr=True, rundir=dest)
    if ecode > 0:
        # Leave the worktree in place so the resolved git-am can be retried.
        logger.critical('Unable to fetch from the worktree')
        logger.critical(out.strip())
        return False
    if origin:
        _rewrite_fetch_head_origin(dest, gwt, origin)
    git_run_command(dest, ['worktree', 'remove', '--force', gwt])
    return True


def resolve_am_conflict_in_shell(
    topdir: str,
    cex: 'AmConflictError',
    *,
    origin: Optional[str] = None,
) -> bool:
    """Drop the user into a subshell to finish a conflicted ``git am`` inline.

    Shared by ``b4 shazam --resolve`` and the review TUI: the throwaway worktree
    *cex.worktree_path* already holds the parked, full-checkout ``git am`` (rebuilt
    by git_fetch_am_into_repo on conflict). Suspend into a shell there so the user
    drives the am to completion natively, then act on the outcome:

    - finished (``git am --continue``): fetch the result into *topdir*'s
      FETCH_HEAD, drop the worktree, return True.
    - aborted (``git am --abort``) or left unfinished: drop the worktree, return
      False.

    b4 stays the parent for the whole call (blocking subshell, no exec); the
    caller must not exit or execvp until this returns -- and only then, once the
    worktree is gone, hand off to git-merge.

    The am's starting commit is pinned on *cex* (``cex.base_sha``) when the
    conflict is raised; an am that ends back there (everything aborted or skipped)
    counts as "nothing applied" and returns False rather than merging a no-op that
    would silently drop the series. *origin* annotates FETCH_HEAD with the series
    origin instead of the worktree path (see _fetch_and_drop_am_worktree).
    The subshell gets ``cex.extra_env``, so the hooks of the patches that
    ``git am --continue`` applies see what the first ``git am`` saw.
    """
    gwt = cex.worktree_path
    logger.critical('---')
    logger.critical(cex.output)
    logger.critical('---')
    logger.critical('Patch series did not apply cleanly.')

    _suspend_to_shell(
        hint='b4 conflict',
        cwd=gwt,
        guidance=[
            'You are now in a shell in the conflict worktree.',
            'Resolve the conflict, then run "git am --continue"'
            ' (or "git am --skip" to drop a patch).',
            'Run "git am --abort" to give up on the whole series.',
            'When done, Ctrl-d returns to b4.',
        ],
        extra_env=cex.extra_env,
    )

    # The am must be finished before we can fetch and merge the series.
    if _worktree_rebase_apply_dir(gwt):
        logger.warning('git-am is still in progress; conflict resolution incomplete.')
        git_run_command(topdir, ['worktree', 'remove', '--force', gwt])
        return False

    # The am is finished -- but did it apply anything? If the user ran
    # "git am --abort" (or "--skip"ped every patch) the worktree is back at the
    # am's starting point (cex.base_sha, pinned when the conflict was raised);
    # fetching+merging that is a no-op that silently drops the whole series.
    _e1, wt_head_after = git_run_command(gwt, ['rev-parse', 'HEAD'], rundir=gwt)
    wt_head_after = wt_head_after.strip()
    if not wt_head_after or wt_head_after == cex.base_sha:
        logger.warning('No patches are applied; conflict resolution aborted.')
        git_run_command(topdir, ['worktree', 'remove', '--force', gwt])
        return False

    # am completed: fetch the fully-applied series into FETCH_HEAD and drop the
    # worktree so the caller can merge it exactly like a clean apply would.
    logger.info('Conflict resolved, fetching result...')
    return _fetch_and_drop_am_worktree(topdir, gwt, origin=origin)


AM_DIFF_GIT_RE = re.compile(rb'^diff --git (\S.*)$', flags=re.M)
AM_DIFF_FILE_RE = re.compile(rb'^(?:---|\+\+\+) (\S.*)$', flags=re.M)
# Characters that gitignore-style (non-cone) sparse patterns treat as wildcards.
SPARSE_PATTERN_SPECIALS = str.maketrans({c: '\\' + c for c in '*?[]\\'})


def _unprefix_patch_path(path: str) -> Optional[str]:
    """Turn one ``a/foo/bar`` patch path into the repo-relative ``foo/bar``.

    Returns None for anything we cannot map with confidence: /dev/null (the
    placeholder for a file being created or deleted, not a real path), a
    C-quoted name, or a name whose whitespace would not survive a
    sparse-checkout pattern file.
    """
    if path.startswith('"'):
        # C-style quoted (non-ASCII or unusual bytes); not worth decoding here.
        return None
    # git writes a tab before any trailing timestamp on ---/+++ lines.
    path = path.split('\t', 1)[0]
    if path == '/dev/null':
        return None
    if path != path.strip() or '\n' in path:
        return None
    # git-am runs with -p1, so drop the leading a/ or b/ component.
    parts = path.split('/', 1)
    if len(parts) != 2 or not parts[1]:
        return None
    return parts[1]


def _split_diff_git_paths(rest: str) -> Optional[List[str]]:
    """Split the tail of a ``diff --git`` line into its two prefixed paths."""
    if rest.startswith('"') or rest.endswith('"'):
        return None
    # A name containing a space makes the split ambiguous, so try every space
    # as the boundary and keep the first one that yields two prefixed paths
    # naming the same file -- the unambiguous reading.
    positions = [i for i, ch in enumerate(rest) if ch == ' ']
    for pos in positions:
        left, right = rest[:pos], rest[pos + 1 :]
        if left[1:2] != '/' or right[1:2] != '/':
            continue
        if left[2:] == right[2:]:
            return [left, right]
    # No same-name split means a rename, where the two halves differ. Fall back
    # to the default prefixes and take the boundary only if it is unique.
    candidates = [
        [rest[:pos], rest[pos + 1 :]]
        for pos in positions
        if rest[:pos].startswith('a/') and rest[pos + 1 :].startswith('b/')
    ]
    if len(candidates) == 1:
        return candidates[0]
    if len(positions) == 1:
        return [rest[: positions[0]], rest[positions[0] + 1 :]]
    return None


def _touched_paths_from_am(ambytes: bytes) -> Set[str]:
    """Collect every repo path the patches in *ambytes* touch.

    git-am's 3-way fallback only ever needs the blobs named in the patch
    itself, so this set is what the scratch worktree has to materialize. Both
    sides of every ``diff --git`` are taken, which covers renames as well as
    plain modifications, and the ``---``/``+++`` lines are read too so that
    patches from senders who use a bare ``diff -u`` are not missed.

    Neither over- nor under-collecting breaks anything, so the parsing stays
    deliberately loose: lines are matched without tracking whether we are
    inside a diff, and anything unmappable is skipped. A stray extra path
    materializes one more file; a missing one falls back to the full-tree
    replay, which is exactly what the old empty sparse set did for every path.
    """
    paths: Set[str] = set()
    for regex in (AM_DIFF_GIT_RE, AM_DIFF_FILE_RE):
        for match in regex.finditer(ambytes):
            raw = match.group(1).decode('utf-8', errors='replace').rstrip('\r')
            sides = _split_diff_git_paths(raw) if regex is AM_DIFF_GIT_RE else [raw]
            for side in sides or []:
                rel = _unprefix_patch_path(side)
                if rel is not None:
                    paths.add(rel)
    return paths


def _sparse_patterns_for_paths(paths: Set[str]) -> bytes:
    """Render *paths* as non-cone sparse-checkout patterns, one per line."""
    lines = [
        '/.gitattributes',
        '/.gitmodules',
    ]
    for path in sorted(paths):
        lines.append('/' + path.translate(SPARSE_PATTERN_SPECIALS))
    return ('\n'.join(lines) + '\n').encode()


def _retry_am_on_full_worktree(
    gwt: str,
    ambytes: bytes,
    amargs: List[str],
    stopped: Tuple[int, str],
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, str]:
    """Give a stopped sparse ``git am`` a full (non-sparse) checkout to finish on.

    git_fetch_am_into_repo applies into a sparse worktree that has only the
    paths the patches touch, as far as we could work them out. git's 3-way
    merge will not write ``skip-worktree`` paths, so a path we missed makes
    the ``git am`` stop even when the 3-way is clean -- and a real conflict
    there is recorded with an empty index (no markers to resolve). Drop the
    sparse restriction so every path is present, and apply the stopped patch
    again. *stopped* is the (exit code, output) of the sparse attempt, and
    *env* is the environment it ran with.

    Returns the (exit code, output) to go on with: non-zero is a genuine
    conflict the user resolves; zero means only sparseness had blocked the am
    and the series actually applies cleanly.

    The patches before the stopped one stay applied. Their git am hooks have
    already run, and hooks have side effects outside the worktree (git notes,
    notifications), so applying those patches again would repeat them.
    """
    logger.info('Magic: Materializing the full tree to retry the merge')
    if not git_check_minimal_version('2.46'):
        # No "git am --retry" here, so all we can do is start over, hooks
        # and all.
        git_run_command(gwt, ['am', '--abort'], logstderr=True, rundir=gwt)
        git_run_command(gwt, ['sparse-checkout', 'disable'], logstderr=True, rundir=gwt)
        return git_run_command(
            gwt, amargs, stdin=ambytes, logstderr=True, rundir=gwt, env=env
        )

    git_run_command(gwt, ['sparse-checkout', 'disable'], logstderr=True, rundir=gwt)
    ecode, unmerged = git_run_command(gwt, ['ls-files', '--unmerged'], rundir=gwt)
    if ecode == 0 and unmerged.strip():
        # The conflict is already recorded, so there is nothing to apply
        # again: git am refuses to retry on an index with unmerged paths.
        return stopped
    return git_run_command(
        gwt, [*amargs, '--retry'], logstderr=True, rundir=gwt, env=env
    )


def git_fetch_am_into_repo(
    gitdir: Optional[str],
    ambytes: bytes,
    at_base: str = 'HEAD',
    origin: Optional[str] = None,
    check_only: bool = False,
    am_flags: Optional[List[str]] = None,
    resolve: bool = False,
    extra_env: Optional[Dict[str, str]] = None,
) -> None:
    """Apply *ambytes* in a scratch worktree and fetch the result.

    *extra_env* adds variables to the environment of the ``git am`` run,
    which is how its hooks learn about the series. A conflict carries them
    in AmConflictError for resolve_am_conflict_in_shell.
    """
    if gitdir is None:
        gitdir = os.getcwd()
    topdir = git_get_toplevel(gitdir)

    common_dir = git_get_common_dir(topdir)
    if not common_dir:
        raise RuntimeError('Unable to determine git common dir')
    gwt = os.path.join(common_dir, 'b4-shazam-worktree')

    # Clean up any stale worktree from a previous run
    if os.path.exists(gwt):
        git_run_command(topdir, ['worktree', 'remove', '--force', gwt])

    gitargs = ['worktree', 'add', '--detach', '--no-checkout', gwt]
    if at_base:
        gitargs.append(at_base)
    ecode, out = git_run_command(topdir, gitargs, logstderr=True)
    if ecode > 0:
        raise RuntimeError('Failed to create worktree: %s' % out.strip())

    # Pin the commit the worktree (hence the am) starts on, while HEAD still
    # points at it. A symbolic base like 'HEAD' re-resolved later would follow
    # the worktree's own HEAD as git-am advances it past base.
    ecode, base_sha = git_run_command(gwt, ['rev-parse', 'HEAD'], rundir=gwt)
    base_sha = base_sha.strip()
    if ecode > 0 or not base_sha:
        git_run_command(topdir, ['worktree', 'remove', '--force', gwt])
        raise RuntimeError('Unable to determine worktree base commit')

    cleanup = True
    try:
        logger.info('Magic: Preparing a sparse worktree')
        # Materialize only the paths the patches touch. git-apply is
        # sparse-aware and needs nothing on disk, but git-am's 3-way fallback
        # refuses to write skip-worktree paths, so an empty sparse set sends
        # every series that needs a 3-way through the full-tree replay below --
        # 20+ seconds on a tree the size of the kernel. Naming the touched
        # paths keeps the checkout small and still lets the 3-way run.
        touched = _touched_paths_from_am(ambytes)
        sparse_args = [*SCRATCH_GIT_OPTS, 'sparse-checkout', 'set']
        sparse_stdin: Optional[bytes] = None
        if touched:
            # --no-cone so we get the paths themselves instead of their whole
            # parent directories, and --stdin so a large series does not run
            # into the argv length limit.
            sparse_args += ['--no-cone', '--stdin']
            sparse_stdin = _sparse_patterns_for_paths(touched)
        ecode, out = git_run_command(
            gwt,
            sparse_args,
            stdin=sparse_stdin,
            logstderr=True,
            rundir=gwt,
        )
        if ecode > 0:
            logger.critical('Error running sparse-checkout set')
            logger.critical(out)
            raise RuntimeError
        ecode, out = git_run_command(
            gwt, [*SCRATCH_GIT_OPTS, 'checkout', '-f'], logstderr=True, rundir=gwt
        )
        if ecode > 0:
            logger.critical('Error running checkout into sparse workdir')
            logger.critical(out)
            raise RuntimeError
        if check_only:
            # A check keeps none of its commits, so nothing may outlive it:
            # hooks act outside the worktree (git notes, notifications).
            amargs = [*SCRATCH_GIT_OPTS, '-c', f'core.hooksPath={os.devnull}', 'am']
        else:
            # No SCRATCH_GIT_OPTS on the apply: its commits are the real
            # series, not scratch throwaways, so the user's signing config
            # stays in force.
            amargs = ['am']
        if am_flags:
            amargs.extend(am_flags)
        am_env = {**os.environ, **extra_env} if extra_env else None
        ecode, out = git_run_command(
            gwt, amargs, stdin=ambytes, logstderr=True, rundir=gwt, env=am_env
        )
        if ecode > 0:
            if resolve:
                # The sparse worktree can't write skip-worktree paths, so git-am
                # stops on a path we did not check out -- a real conflict
                # (recorded with an empty index, no markers) or even a clean
                # 3-way. Retry on a full worktree to tell them apart.
                ecode, out = _retry_am_on_full_worktree(
                    gwt, ambytes, amargs, (ecode, out), env=am_env
                )
            if ecode > 0:
                # Genuine conflict: park the am for the user to resolve.
                cleanup = False
                raise AmConflictError(gwt, out.strip(), base_sha, extra_env)
            # else: only sparseness blocked it; the series applied cleanly --
            # fall through to the normal fetch-into-FETCH_HEAD path.
        if check_only:
            return
        logger.info('---')
        logger.info(out.strip())
        logger.info('---')
        logger.info('Fetching into FETCH_HEAD')
        # FETCH_HEAD is per-worktree, and which worktree git writes it into is
        # decided by the process cwd for a primary worktree (git_run_command
        # uses --git-dir there, not -C, so the cwd leaks in). The caller may be
        # driving this from a different worktree than `gitdir` -- e.g. the
        # review TUI merging into a branch checked out elsewhere -- so anchor
        # the fetch to `gitdir` via rundir. Otherwise the commits land in the
        # caller's FETCH_HEAD and its later `git -C gitdir merge FETCH_HEAD`
        # reads a stale or missing one, silently merging the wrong commits.
        gitargs = ['fetch', gwt]
        ecode, out = git_run_command(gitdir, gitargs, logstderr=True, rundir=gitdir)
        if ecode > 0:
            logger.critical('Unable to fetch from the worktree')
            logger.critical(out.strip())
            raise RuntimeError
    finally:
        if cleanup:
            git_run_command(topdir, ['worktree', 'remove', '--force', gwt])

    if origin and gitdir:
        # Rewrite the same FETCH_HEAD the fetch above wrote (gitdir's), not the
        # cwd worktree's.
        _rewrite_fetch_head_origin(gitdir, gwt, origin)


def _suspend_to_shell(
    hint: str = 'b4',
    cwd: Optional[str] = None,
    guidance: Optional[List[str]] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> None:
    """Spawn an interactive sub-shell with a PS1 hint.

    For bash and zsh, a temporary rc file is used so the user's normal
    configuration is loaded first and then the prompt is prefixed with
    a short marker.  For other shells the B4_REVIEW environment variable
    is set so the user can incorporate it into their own prompt.

    *guidance* overrides the default banner lines (the review-oriented "do not
    rewrite commits" advice) with caller-specific instructions -- e.g. the
    git-am conflict flow, where finishing the am does add a commit.
    *extra_env* adds variables to the sub-shell's environment only.
    """
    logger.info('---')
    if guidance is None:
        logger.info(
            'You are now in shell mode. You can execute git commands or run checks.'
        )
        logger.info('Cosmetic commit edits (reword subjects, fix trailers) are fine;')
        logger.info('b4 will reconcile tracking data when you return.')
        logger.info('Do NOT add, remove, squash, or reorder commits.')
        logger.info('When done, Ctrl-d to return to review UI.')
    else:
        for line in guidance:
            logger.info(line)
    logger.info('---')

    shell = os.environ.get('SHELL', '/bin/sh')
    shellname = os.path.basename(shell)
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    env['B4_REVIEW'] = hint

    if shellname == 'bash':
        bashrc = os.path.expanduser('~/.bashrc')
        source = f'[ -f "{bashrc}" ] && . "{bashrc}"\n'
        source += f'PS1="({hint}) $PS1"\n'
        with tempfile.NamedTemporaryFile(
            mode='w', prefix='b4-shell-', suffix='.sh', delete=False
        ) as rcf:
            rcf.write(source)
            rcfile = rcf.name
        try:
            subprocess.run([shell, '--rcfile', rcfile], env=env, cwd=cwd)
        finally:
            os.unlink(rcfile)
    elif shellname == 'zsh':
        # zsh has no --rcfile, so b4 points ZDOTDIR at its own .zshenv,
        # the first file zsh reads.  That file hands ZDOTDIR straight
        # back: zsh looks ZDOTDIR up again before each later file, so the
        # user's .zshenv, .zshrc and the rest load exactly as usual, even
        # when their .zshenv moves ZDOTDIR somewhere else.
        real_zdotdir = os.environ.get('ZDOTDIR')
        if real_zdotdir is None:
            restore = 'unset ZDOTDIR\n'
            zshenv = os.path.join(os.path.expanduser('~'), '.zshenv')
        else:
            restore = f'ZDOTDIR={shlex.quote(real_zdotdir)}\n'
            zshenv = os.path.join(real_zdotdir, '.zshenv')
        qzshenv = shlex.quote(zshenv)
        # precmd hooks run just before a prompt is shown, so this is the
        # first point after the user's .zshrc has set up their own prompt.
        # It removes itself so that only the hint is left behind.  The
        # hook array is edited directly because add-zsh-hook is autoloaded
        # from fpath, which the user's .zshenv may have replaced.
        prompt_hook = (
            '_b4_prompt_hint() {\n'
            f'  PS1={shlex.quote(f"({hint}) ")}"$PS1"\n'
            '  precmd_functions=(${precmd_functions:#_b4_prompt_hint})\n'
            '  unfunction _b4_prompt_hint\n'
            '}\n'
            'precmd_functions+=(_b4_prompt_hint)\n'
        )
        with tempfile.TemporaryDirectory(prefix='b4-shell-') as tmpdir:
            with open(os.path.join(tmpdir, '.zshenv'), 'w') as f:
                f.write(restore)
                f.write(f'[ -f {qzshenv} ] && . {qzshenv}\n')
                f.write(prompt_hook)
            env['ZDOTDIR'] = tmpdir
            subprocess.run([shell], env=env, cwd=cwd)
    else:
        subprocess.run([shell], env=env, cwd=cwd)


def edit_in_editor(
    bdata: bytes,
    filehint: str = 'COMMIT_EDITMSG',
    *,
    topdir: Optional[str] = None,
    guard_branch: bool = False,
) -> bytes:
    """Open the user's editor on bdata and return what they saved.

    topdir is the working tree the edit belongs to: the scratch file is
    created there, and it is the tree HEAD is read from.  It defaults to the
    working tree of the current directory, which is only right for callers
    that operate on the process cwd -- anything driving a specific worktree
    (the TUIs) must pass it explicitly.

    guard_branch opts into a collision check, and only callers that store
    the result into whatever branch HEAD happens to point at may set it
    (b4 prep keeps the cover letter in the current branch's tracking commit,
    so a branch switch mid-edit would clobber an unrelated series).  HEAD is
    read before and after the editor runs; if it moved, the text is saved to
    a temporary file and RuntimeError is raised.

    Callers that write to an explicit ref must leave it unset: HEAD is not
    where their data lands, so refusing the edit would throw away the user's
    work to prevent a collision that cannot happen.
    """
    if topdir is None:
        topdir = git_get_toplevel()
    # Read before the edit and compare after, both in topdir, so this can
    # never end up comparing two different repositories' HEADs.  A detached
    # HEAD reads as None and still guards: None is not a branch we started
    # on, so checking one out mid-edit is caught like any other switch.
    read_branch = git_get_current_branch(topdir) if guard_branch else None
    # core.editor comes from the same tree as everything else here, so a
    # repository-local setting is the one belonging to the edited branch.
    corecfg = get_config_from_git(r'core\..*', gitdir=topdir)
    editor = (
        os.environ.get('GIT_EDITOR')
        or corecfg.get('editor')
        or os.environ.get('VISUAL')
        or os.environ.get('EDITOR')
        or 'vi'
    )
    logger.debug('editor=%s', editor)

    if topdir is not None:
        p = Path(topdir)
    else:
        p = None
    # Use filehint name in hopes that editors autoload necessary highlight rules
    with tempfile.TemporaryDirectory(prefix='.b4-editor', dir=p) as temp_dir:
        temp_fpath = os.path.join(temp_dir, filehint)
        with open(temp_fpath, 'xb') as edit_file:
            edit_file.write(bdata)

        sp = shlex.shlex(editor, posix=True)
        sp.whitespace_split = True
        cmdargs = list(sp) + [temp_fpath]
        logger.debug('Running %s', ' '.join(cmdargs))
        spop = subprocess.Popen(cmdargs)
        spop.wait()

        with open(temp_fpath, 'rb') as edited_file:
            bdata = edited_file.read()

    # Mail-oriented editor configs may save the buffer with CRLF line
    # endings (e.g. fileformat=dos forced on *.eml files); every consumer
    # of the edited text expects unix endings, so canonicalize here.
    bdata = bdata.replace(b'\r\n', b'\n').replace(b'\r', b'\n')

    if guard_branch:
        write_branch = git_get_current_branch(topdir)
        if write_branch != read_branch:
            with tempfile.NamedTemporaryFile(
                mode='wb',
                prefix=f'old-{read_branch}'.replace('/', '-'),
                delete=False,
            ) as save_file:
                save_file.write(bdata)
                logger.critical(
                    'Editing started on branch %s, but current branch is %s.',
                    read_branch,
                    write_branch,
                )
                logger.critical(
                    'To avoid a collision, your text was saved in %s', save_file.name
                )
            raise RuntimeError(
                f'Branch changed during file editing, the temporary file was saved at {save_file.name}'
            )
    return bdata


def view_in_pager(bdata: bytes, filehint: str = 'b4-view.txt') -> None:
    corecfg = get_config_from_git(r'core\..*')
    pager = (
        os.environ.get('GIT_PAGER')
        or corecfg.get('pager')
        or os.environ.get('PAGER')
        or 'less'
    )
    logger.debug('pager=%s', pager)

    topdir = git_get_toplevel()
    if topdir is not None:
        p = Path(topdir)
    else:
        p = None
    with tempfile.TemporaryDirectory(prefix='.b4-pager', dir=p) as temp_dir:
        temp_fpath = os.path.join(temp_dir, filehint)
        with open(temp_fpath, 'xb') as view_file:
            view_file.write(bdata)

        # Strip -F (quit-if-one-screen) from LESS so the pager always
        # stays open, even when the output fits on a single screen.
        env = dict(os.environ)
        env['LESS'] = env.get('LESS', 'FRX').replace('F', '')
        if '|' in pager:
            # Pager uses a pipeline (e.g. "diff-highlight | less -RFX"),
            # so we must use the shell to interpret it.  Feed data on
            # stdin since piped pagers read from the pipe, not from a
            # file argument.
            logger.debug('Running (shell): %s < %s', pager, temp_fpath)
            with open(temp_fpath, 'rb') as fh:
                spop = subprocess.Popen(pager, shell=True, stdin=fh, env=env)
        else:
            sp = shlex.shlex(pager, posix=True)
            sp.whitespace_split = True
            cmdargs = list(sp) + [temp_fpath]
            logger.debug('Running %s', ' '.join(cmdargs))
            spop = subprocess.Popen(cmdargs, env=env)
        spop.wait()


def get_all_msgids_from_urls(urls: Set[str]) -> Set[str]:
    msgids: Set[str] = set()
    for url in urls:
        # Unquote first, so percent-encoded message-ids (e.g. %40 for @) match.
        url = urllib.parse.unquote(url)
        matches = re.search(r'^https?://[^@]+/([^/]+@[^/]+)', url, re.IGNORECASE)
        if matches:
            msgids.add(matches.groups()[0])
    return msgids


def get_link_msgids_from_lmsg(lmsg: 'LoreMessage') -> Set[str]:
    """Extract message-ids from any Link:-type trailers in a message body."""
    if not lmsg.body:
        return set()
    trailers, _ = LoreMessage.find_trailers(lmsg.body)
    urls = {
        t.value for t in trailers if t.name.lower() in {'link', 'buglink', 'closes'}
    }
    return get_all_msgids_from_urls(urls)


#: A patch-id depends on the diff algorithm, so matching a commit to a posted
#: patch has to try every algorithm the patch's author may have used.
DIFF_ALGORITHMS: Tuple[str, ...] = ('myers', 'histogram', 'patience', 'minimal')


def get_trailer_msgids(trailers: Iterable['LoreTrailer']) -> Set[str]:
    """Return the message-ids named by Link: and Message-ID: trailers.

    Unlike get_link_msgids_from_lmsg, BugLink: and Closes: are left out:
    they name the report a commit fixes, not the patch it came from.
    """
    urls = {t.value for t in trailers if t.lname == 'link'}
    msgids = get_all_msgids_from_urls(urls)
    msgids.update(t.value.strip('<>') for t in trailers if t.lname == 'message-id')
    return msgids


def git_commit_patch_ids(
    gitdir: Optional[str], commit: str
) -> Iterator[Tuple[str, str]]:
    """Yield (diff algorithm, patch-id) for a commit, one per distinct patch-id.

    Lazy, because every algorithm costs a git show and callers usually stop
    at the first patch-id that matches.
    """
    seen_patches: Set[bytes] = set()
    seen_ids: Set[str] = set()
    for algo in DIFF_ALGORITHMS:
        ecode, bpatch = git_run_command(
            gitdir,
            [
                'show',
                '--format=email',
                '--binary',
                '--encoding=utf-8',
                '--find-renames',
                f'--diff-algorithm={algo}',
                commit,
                '--',
            ],
            decode=False,
        )
        if ecode > 0:
            raise RuntimeError(f'Could not get a patch out of {commit}')
        if bpatch in seen_patches:
            continue
        seen_patches.add(bpatch)
        ecode, out = git_run_command(gitdir, ['patch-id', '--stable'], stdin=bpatch)
        if ecode > 0 or not out.strip():
            raise RuntimeError(f'Could not compute patch-id for commit {commit}')
        patch_id = out.split(maxsplit=1)[0]
        if patch_id in seen_ids:
            continue
        seen_ids.add(patch_id)
        yield algo, patch_id


def match_posted_patch(
    candidates: Iterable[Optional['LoreMessage']],
    msgids: Collection[str],
    patch_ids: Collection[str],
    subject: Optional[str] = None,
) -> Optional[Tuple['LoreMessage', str]]:
    """Find the posted patch a commit came from among *candidates*.

    Tries the message-ids the commit names, then its patch-ids, then the
    subject, and returns the first candidate that matches with how it
    matched: 'msgid', 'patch-id' or 'subject'. The subject is a guess, so
    callers that act on a match without a human looking at it pass none.
    """
    patches = [lmsg for lmsg in candidates if lmsg is not None]
    for lmsg in patches:
        if lmsg.msgid in msgids:
            return lmsg, 'msgid'
    for lmsg in patches:
        if lmsg.git_patch_id and lmsg.git_patch_id in patch_ids:
            return lmsg, 'patch-id'
    if subject is not None:
        for lmsg in patches:
            if lmsg.subject == subject:
                return lmsg, 'subject'
    return None


def map_codereview_trailers(
    qmsgs: List[EmailMessage],
    ignore_msgids: Optional[Set[str]] = None,
    parent_patches: Optional[Dict[str, 'LoreMessage']] = None,
) -> Dict[str, List['LoreMessage']]:
    """
    Map messages containing code-review trailers to patch-ids they were sent for.
    :param qmsgs: list of messages to process
    :param ignore_msgids: list of message-id's to ignore
    :param parent_patches: if provided, populated with patch-id -> parent patch
        LoreMessage, so callers can fall back to subject/Link matching when the
        patch-id of a posted patch no longer matches a local commit
    :return: mapping of patch-ids to LoreMessage objects containing follow-up trailers
    """
    qmid_map: Dict[str, LoreMessage] = dict()
    ref_map: Dict[str, List[str]] = dict()
    patchid_map: Dict[str, List[LoreMessage]] = dict()
    seen_msgids = set()
    if ignore_msgids is not None:
        seen_msgids.update(ignore_msgids)
    for qmsg in qmsgs:
        qmsgid = LoreMessage.get_clean_msgid(qmsg)
        if not qmsgid:
            continue
        if qmsgid in seen_msgids:
            continue
        seen_msgids.add(qmsgid)
        qlmsg = LoreMessage(qmsg)
        qmid_map[qlmsg.msgid] = qlmsg
        for qref in qlmsg.references:
            if qref not in ref_map:
                ref_map[qref] = list()
            ref_map[qref].append(qlmsg.msgid)

    logger.info('Analyzing %s code-review messages', len(qmid_map))
    covers: Dict[str, Set[str]] = dict()
    for qmid, qlmsg in qmid_map.items():
        logger.debug('  new message: %s', qmid)
        if not qlmsg.reply:
            logger.debug('  skipping non-reply: %s', qmid)
            continue
        if not qlmsg.trailers:
            logger.debug('  skipping reply without trailers: %s', qmid)
            continue
        # Find the patch-id to which this belongs
        pfound = False
        logger.debug('references: %s', qlmsg.references)
        _qmsg = qlmsg
        while _qmsg.in_reply_to:
            # There is no guarantee that the list of references is going to be in
            # the order we need to traverse it, so we're going to look at each
            # message and go stricly by the message-id listed in in-reply-to.
            refmid = _qmsg.in_reply_to
            if refmid not in qmid_map:
                logger.debug('in-reply-to msgid not known: %s', refmid)
                break
            logger.debug('  looking at parent ref: %s', refmid)
            _qmsg = qmid_map[refmid]
            # Is it a patch?
            logger.debug('  subj: %s', _qmsg.full_subject)
            # Is it the cover letter?
            if (
                _qmsg.counter == 0
                and (not _qmsg.counters_inferred or _qmsg.has_diffstat)
                and _qmsg.msgid in ref_map
            ):
                logger.debug(
                    '  stopping: found the cover letter for %s', qlmsg.full_subject
                )
                if _qmsg.msgid not in covers:
                    covers[_qmsg.msgid] = set()
                covers[_qmsg.msgid].add(qlmsg.msgid)
                break
            if _qmsg.has_diff:
                pqpid = _qmsg.git_patch_id
                if pqpid:
                    logger.debug('  pqpid: %s', pqpid)
                    # Found our parent patch
                    if parent_patches is not None and pqpid not in parent_patches:
                        parent_patches[pqpid] = _qmsg
                    if pqpid not in patchid_map:
                        patchid_map[pqpid] = list()
                    if qlmsg not in patchid_map[pqpid]:
                        patchid_map[pqpid].append(qlmsg)
                        logger.debug(
                            '  matched patch-id %s to %s', pqpid, qlmsg.full_subject
                        )
                    pfound = True
                    break
            else:
                logger.debug('  skipping parent without a diff or diffstat')

        if not pfound:
            logger.debug('  no matching parents for %s', qlmsg.subject)
            # Does it have 'patch-id: ' in the body?
            # TODO: once we have that functionality in b4 cr

    if not covers:
        return patchid_map

    # find all patches directly below these covers
    for cmsgid, fwmsgids in covers.items():
        logger.debug('Looking at cover: %s', cmsgid)
        for qlmsg in qmid_map.values():
            if qlmsg.in_reply_to == cmsgid and qlmsg.git_patch_id:
                pqpid = qlmsg.git_patch_id
                if parent_patches is not None and pqpid not in parent_patches:
                    parent_patches[pqpid] = qlmsg
                for fwmsgid in fwmsgids:
                    logger.debug(
                        'Adding cover follow-up %s to patch-id %s', fwmsgid, pqpid
                    )
                    if pqpid not in patchid_map:
                        patchid_map[pqpid] = list()
                    patchid_map[pqpid].append(qmid_map[fwmsgid])

    return patchid_map


def get_git_bool(gitbool: str) -> bool:
    if gitbool.lower() in ('true', 'yes', '1', 'on', 'y'):
        return True
    if gitbool.lower() in ('false', 'no', '0', 'off', 'n'):
        return False
    raise ValueError('Invalid git boolean value: %s' % gitbool)


def get_mailbox_message(
    box: Union[mailbox.Maildir, mailbox.mbox], key: str
) -> EmailMessage:
    """Parse the message stored under *key* in *box* with our policy.

    The mailbox classes build their own compat32 message classes, so the
    message is parsed from its bytes instead.
    """
    return email.parser.BytesParser(policy=emlpolicy, _class=EmailMessage).parsebytes(
        box.get_bytes(key)
    )


def get_msgs_from_mailbox_or_maildir(mbmd: str) -> List[EmailMessage]:
    box: Union[mailbox.Maildir, mailbox.mbox]
    box = mailbox.Maildir(mbmd) if is_maildir(mbmd) else mailbox.mbox(mbmd)
    return [get_mailbox_message(box, key) for key in box.iterkeys()]


def get_mailfrom() -> Tuple[str, str]:
    sconfig = get_sendemail_config()
    fromaddr = str(sconfig.get('from', ''))
    if fromaddr:
        return email.utils.parseaddr(fromaddr)

    usercfg = get_user_config()
    return str(usercfg.get('name', '')), str(usercfg.get('email', ''))


def make_msgid(
    idstring: Optional[str] = None,
    domain: str = 'b4',
    allow_custom_msgid_cmd: bool = False,
) -> str:
    """Wraps email.utils.make_msgid() to avoid hostname-derived message-ids.

    When allow_custom_msgid_cmd is set and b4.custom-msgid-cmd is configured,
    run that command and use its stdout as the Message-Id (angle brackets
    optional), falling back to the built-in id when the command is unset,
    produces no output, or fails.
    """
    if allow_custom_msgid_cmd:
        config = get_main_config()
        cmdstr = config.get('custom-msgid-cmd')
        if isinstance(cmdstr, (list, tuple)):
            cmdstr = cmdstr[0] if cmdstr else None
        if cmdstr:
            sp = shlex.shlex(str(cmdstr), posix=True)
            sp.whitespace_split = True
            args = [os.path.expanduser(os.path.expandvars(a)) for a in sp]
            try:
                out = subprocess.check_output(args, text=True).strip()
                if out:
                    if not out.startswith('<'):
                        out = f'<{out}>'
                    return out
                logger.warning('custom-msgid-cmd %s produced no output', args)
            except (OSError, subprocess.SubprocessError) as ex:
                logger.warning(
                    'custom-msgid-cmd failed (%s); using built-in message-id', ex
                )
    return email.utils.make_msgid(idstring=idstring, domain=domain)


def is_maildir(dest: str) -> bool:
    return (
        os.path.isdir(os.path.join(dest, 'new'))
        and os.path.isdir(os.path.join(dest, 'cur'))
        and os.path.isdir(os.path.join(dest, 'tmp'))
    )
