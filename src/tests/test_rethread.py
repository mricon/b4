# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2020 by the Linux Foundation
import argparse
import email.message
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import pytest

import b4
import liblore

from .helpers.mail import make_msg, pos_diff


# ---------------------------------------------------------------------------
# Helpers for building synthetic EmailMessage objects
# ---------------------------------------------------------------------------
def _make_msg(msgid: str, subject: str, **kwargs: Any) -> email.message.EmailMessage:
    """``make_msg`` with a utf-8 charset, so bodies go through the decoder."""
    return make_msg(msgid, subject, charset='utf-8', **kwargs)


# ===========================================================================
# parse_msgid tests
# ===========================================================================
MSGID = '20260323041505.2088-1-user@example.com'


class TestParseMsgid:
    @pytest.mark.parametrize(
        'raw,expected',
        [
            pytest.param(MSGID, MSGID, id='bare'),
            pytest.param(f'<{MSGID}>', MSGID, id='angle-brackets'),
            pytest.param('  <foo@bar.com>  ', 'foo@bar.com', id='whitespace-stripped'),
            pytest.param('simple-msgid@host', 'simple-msgid@host', id='no-prefix'),
            pytest.param(f'id:{MSGID}', MSGID, id='id-prefix'),
            pytest.param(f'rfc822msgid:{MSGID}', MSGID, id='rfc822msgid-prefix'),
            pytest.param(f'https://lore.kernel.org/all/{MSGID}/', MSGID, id='lore-url'),
            pytest.param(f'https://lore.kernel.org/r/{MSGID}', MSGID, id='lore-r-url'),
            pytest.param(
                'https://lore.kernel.org/all/abc%2Bdef@example.com/',
                'abc+def@example.com',
                id='percent-encoded',
            ),
            pytest.param(
                f'https://patchwork.kernel.org/project/linux-mm/patch/{MSGID}/',
                MSGID,
                id='patchwork-url',
            ),
            pytest.param(
                'https://some.archive.org/msg/20260323.abc@example.com',
                '20260323.abc@example.com',
                id='generic-url',
            ),
            pytest.param(
                f'https://patch.msgid.link/{MSGID}', MSGID, id='patch-msgid-link'
            ),
            # Not a message-id at all: handed back as-is, for the lookup to
            # find nothing, rather than mangled into something that looks
            # like a message-id.
            pytest.param('not-a-msgid', 'not-a-msgid', id='not-a-msgid'),
        ],
    )
    def test_extracts_msgid(self, raw: str, expected: str) -> None:
        """Every form a user pastes (id, URL, search term) yields the bare id.

        This covers the CLI commands and the TUI import prompts alike, since
        they all go through parse_msgid().
        """
        assert b4.parse_msgid(raw) == expected

    def test_url_does_not_change_midmask(self) -> None:
        """A URL on another server is remembered, not made the midmask."""
        midmask = b4.MAIN_CONFIG['midmask']
        b4.parse_msgid('https://other.archive.org/linux-mm/foo@bar.com/')
        assert b4.MAIN_CONFIG['midmask'] == midmask
        assert b4.URL_SERVERS['foo@bar.com'] == (
            'https://other.archive.org/linux-mm/%s',
            False,
        )

    def test_url_on_midmask_server_not_remembered(self) -> None:
        b4.parse_msgid('https://lore.kernel.org/linux-mm/foo@bar.com/')
        assert 'foo@bar.com' not in b4.URL_SERVERS


# ===========================================================================
# Threads of pasted URLs: the b4.midmask server first, the URL's second
# ===========================================================================
def _thread_mbox(msgid: str) -> bytes:
    return (
        f'From mboxrd@z Thu Jan  1 00:00:00 1970\n'
        f'Message-ID: <{msgid}>\n'
        f'From: Test Author <test@example.com>\n'
        f'Subject: [PATCH] Fix the frobnicator\n'
        f'Date: Mon, 23 Mar 2026 12:00:00 +0000\n'
        f'\n'
        f'Hello\n'
    ).encode()


class _FakeNode:
    """Just enough of a LoreNode for get_pi_thread_by_msgid()."""

    def __init__(
        self,
        url: str,
        has: bool,
        upstream_url: Optional[str] = None,
        unreachable_upstream: bool = False,
        status_code: int = 404,
    ) -> None:
        self.url = url
        self.hostname = url.split('/')[2]
        self.origins = ['/'.join(url.split('/')[:3])]
        self.upstream_url = upstream_url
        self.has = has
        self.unreachable_upstream = unreachable_upstream
        self.status_code = status_code
        self.asked = 0
        self.closed = False
        self.is_shutdown = False
        self.last_source = None

    def get_mbox_by_msgid(self, msgid: str, nocache: bool = False) -> bytes:
        self.asked += 1
        if self.has:
            return _thread_mbox(msgid)
        if self.unreachable_upstream:
            raise liblore.NotOnMirrorError('not on the mirror, upstream down')
        raise liblore.RemoteError(
            f'HTTP {self.status_code}', status_code=self.status_code
        )

    def close(self) -> None:
        self.closed = True


def _current_node() -> object:
    """b4.LORENODE, typed loosely enough to compare with a _FakeNode."""
    return b4.LORENODE


class TestPastedUrlThread:
    MIRROR = 'http://localhost:11043/lore/all/%s'
    LORE_URL = (
        'https://lore.kernel.org/linux-doc/cover.1791035885.git.daniel@makrotopia.org'
    )
    THIRDPARTY_URL = (
        'https://inbox.example.org/devel/cover.1791035885.git.daniel@makrotopia.org'
    )
    MSGID = 'cover.1791035885.git.daniel@makrotopia.org'

    @pytest.fixture(autouse=True)
    def _mirror(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(b4.MAIN_CONFIG, 'midmask', self.MIRROR)
        self.url_nodes: Dict[str, _FakeNode] = dict()
        monkeypatch.setattr(b4, '_new_lore_node', self._new_node)

    def _new_node(self, midmask: str) -> _FakeNode:
        return self.url_nodes[midmask]

    def _use_mirror(self, monkeypatch: pytest.MonkeyPatch, node: _FakeNode) -> None:
        monkeypatch.setattr(b4, 'LORENODE', node)

    def _add_url_node(self, midmask: str, has: bool) -> _FakeNode:
        node = _FakeNode(midmask, has)
        self.url_nodes[midmask] = node
        return node

    def test_mirror_answers_lore_url(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mirror = _FakeNode(self.MIRROR, True, 'https://lore.kernel.org/all')
        self._use_mirror(monkeypatch, mirror)
        msgid = b4.parse_msgid(self.LORE_URL, switch_server=True)
        msgs = b4.get_pi_thread_by_msgid(msgid)
        assert msgs and len(msgs) == 1
        assert mirror.asked == 1
        assert b4.MAIN_CONFIG['midmask'] == self.MIRROR

    @pytest.mark.parametrize(
        'upstream',
        [
            pytest.param('https://lore.kernel.org/all', id='lore'),
            # Any *.lore.kernel.org host serves the same archive.
            pytest.param('https://sea.lore.kernel.org/all', id='lore-subdomain'),
        ],
    )
    def test_lore_not_asked_again_after_upstream_miss(
        self, monkeypatch: pytest.MonkeyPatch, upstream: str
    ) -> None:
        """The mirror already went upstream to lore, so lore isn't asked twice."""
        mirror = _FakeNode(self.MIRROR, False, upstream)
        self._use_mirror(monkeypatch, mirror)
        msgid = b4.parse_msgid(self.LORE_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid) is None
        assert self.url_nodes == {}

    def test_lore_url_asked_when_mirror_has_no_upstream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A full mirror without the thread falls back to the URL's server."""
        mirror = _FakeNode(self.MIRROR, False)
        self._use_mirror(monkeypatch, mirror)
        lore = self._add_url_node('https://lore.kernel.org/linux-doc/%s', True)
        msgid = b4.parse_msgid(self.LORE_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid)
        assert lore.asked == 1

    def test_thirdparty_url_after_miss_switches_server(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mirror = _FakeNode(self.MIRROR, False, 'https://lore.kernel.org/all')
        self._use_mirror(monkeypatch, mirror)
        other = self._add_url_node('https://inbox.example.org/devel/%s', True)
        msgid = b4.parse_msgid(self.THIRDPARTY_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid)
        assert (mirror.asked, other.asked) == (1, 1)
        # Follow-up lookups of this run go to the thirdparty server
        assert b4.MAIN_CONFIG['midmask'] == 'https://inbox.example.org/devel/%s'
        assert _current_node() is other
        assert mirror.closed

    def test_thirdparty_url_without_switch_is_one_off(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """As in the TUIs: the thread is fetched, the node stays the same."""
        mirror = _FakeNode(self.MIRROR, False, 'https://lore.kernel.org/all')
        self._use_mirror(monkeypatch, mirror)
        other = self._add_url_node('https://inbox.example.org/devel/%s', True)
        msgid = b4.parse_msgid(self.THIRDPARTY_URL)
        assert b4.get_pi_thread_by_msgid(msgid)
        assert b4.MAIN_CONFIG['midmask'] == self.MIRROR
        assert _current_node() is mirror
        assert not mirror.closed
        assert other.closed

    def test_thirdparty_url_tried_when_upstream_down(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mirror = _FakeNode(
            self.MIRROR, False, 'https://lore.kernel.org/all', unreachable_upstream=True
        )
        self._use_mirror(monkeypatch, mirror)
        other = self._add_url_node('https://inbox.example.org/devel/%s', True)
        msgid = b4.parse_msgid(self.THIRDPARTY_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid)
        assert other.asked == 1

    def test_upstream_refusal_is_not_hidden(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A 403 means a broken setup: say so, don't go to the URL's server."""
        mirror = _FakeNode(
            self.MIRROR, False, 'https://lore.kernel.org/all', status_code=403
        )
        self._use_mirror(monkeypatch, mirror)
        self._add_url_node('https://inbox.example.org/devel/%s', True)
        msgid = b4.parse_msgid(self.THIRDPARTY_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid) is None
        assert self.url_nodes['https://inbox.example.org/devel/%s'].asked == 0
        assert 'Could not retrieve thread: HTTP 403' in caplog.text
        assert b4.MAIN_CONFIG['midmask'] == self.MIRROR

    def test_thirdparty_miss_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        mirror = _FakeNode(self.MIRROR, False, 'https://lore.kernel.org/all')
        self._use_mirror(monkeypatch, mirror)
        other = self._add_url_node('https://inbox.example.org/devel/%s', False)
        msgid = b4.parse_msgid(self.THIRDPARTY_URL, switch_server=True)
        assert b4.get_pi_thread_by_msgid(msgid) is None
        assert other.closed
        assert _current_node() is mirror
        assert b4.MAIN_CONFIG['midmask'] == self.MIRROR

    def test_bare_msgid_never_leaves_midmask(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mirror = _FakeNode(self.MIRROR, False)
        self._use_mirror(monkeypatch, mirror)
        assert b4.get_pi_thread_by_msgid(self.MSGID) is None
        assert self.url_nodes == {}


# ===========================================================================
# LoreSeries.rewrite_subject_counter tests
# ===========================================================================
class TestRewriteSubjectCounter:
    @pytest.mark.parametrize(
        'subject,counter,expected,result',
        [
            pytest.param(
                '[PATCH 1/1] Fix the frobnicator',
                2,
                5,
                '[PATCH 2/5] Fix the frobnicator',
                id='basic',
            ),
            pytest.param(
                '[PATCH RFC 1/1] Add new feature',
                3,
                7,
                '[PATCH RFC 3/7] Add new feature',
                id='keeps-rfc',
            ),
            pytest.param(
                '[PATCH v3 1/2] Refactor widgets',
                1,
                4,
                '[PATCH v3 1/4] Refactor widgets',
                id='keeps-version',
            ),
            pytest.param(
                '[PATCH 1/1] Something',
                2,
                15,
                '[PATCH 02/15] Something',
                id='zero-pads',
            ),
            pytest.param(
                '[PATCH 0/3] Cover letter subject',
                0,
                5,
                '[PATCH 0/5] Cover letter subject',
                id='cover',
            ),
            pytest.param(
                'Fix the thing',
                1,
                3,
                '[PATCH 1/3] Fix the thing',
                id='bare-gets-prefix',
            ),
        ],
    )
    def test_rewrites_counter(
        self, subject: str, counter: int, expected: int, result: str
    ) -> None:
        msg = _make_msg('a@b', subject)
        b4.LoreSeries.rewrite_subject_counter(msg, counter, expected)
        assert msg['Subject'] == result


# ===========================================================================
# LoreSeries.identify_cover_letter tests
# ===========================================================================
class TestIdentifyCoverLetter:
    @pytest.mark.parametrize(
        'messages,msgids,cover,patches',
        [
            pytest.param(
                [
                    ('cover@x', '[PATCH 0/2] Series title'),
                    ('p1@x', '[PATCH 1/2] First'),
                    ('p2@x', '[PATCH 2/2] Second'),
                ],
                ['cover@x', 'p1@x', 'p2@x'],
                'cover@x',
                ['p1@x', 'p2@x'],
                id='cover-detected',
            ),
            pytest.param(
                [('p1@x', '[PATCH 1/2] First'), ('p2@x', '[PATCH 2/2] Second')],
                ['p1@x', 'p2@x'],
                None,
                ['p1@x', 'p2@x'],
                id='no-cover',
            ),
            # The order given on the command line wins over the counters.
            pytest.param(
                [
                    ('p1@x', '[PATCH 1/3] First'),
                    ('p2@x', '[PATCH 2/3] Second'),
                    ('p3@x', '[PATCH 3/3] Third'),
                ],
                ['p3@x', 'p1@x', 'p2@x'],
                None,
                ['p3@x', 'p1@x', 'p2@x'],
                id='preserves-cli-order',
            ),
            # Messages fetched along with the thread but not named are left out.
            pytest.param(
                [
                    ('p1@x', '[PATCH 1/2] First'),
                    ('reply@x', 'Re: [PATCH 1/2] First'),
                    ('p2@x', '[PATCH 2/2] Second'),
                ],
                ['p1@x', 'p2@x'],
                None,
                ['p1@x', 'p2@x'],
                id='child-messages-ignored',
            ),
            # Only an explicit 0/N counter marks a cover letter; subjects
            # without counters are all patches, however many there are.
            pytest.param(
                [('p1@x', '[PATCH] Single patch fix'), ('p2@x', '[PATCH] Another fix')],
                ['p1@x', 'p2@x'],
                None,
                ['p1@x', 'p2@x'],
                id='inferred-counters-never-make-a-cover',
            ),
        ],
    )
    def test_identify_cover_letter(
        self,
        messages: List[Tuple[str, str]],
        msgids: List[str],
        cover: Optional[str],
        patches: List[str],
    ) -> None:
        """The cover is split off and the patches come back in the order given.

        The rest of the rethread pipeline threads the patches under whatever
        this returns, so a wrong pick would scramble the series.
        """
        all_msgs = [_make_msg(msgid, subject) for msgid, subject in messages]
        cover_msgid, patch_msgs = b4.LoreSeries.identify_cover_letter(all_msgs, msgids)
        assert cover_msgid == cover
        assert [b4.LoreMessage.get_clean_msgid(m) for m in patch_msgs] == patches


# ===========================================================================
# LoreSeries.renumber_patches tests
# ===========================================================================
class TestRenumberPatches:
    @pytest.mark.parametrize(
        'subjects,expected',
        [
            pytest.param(
                ['[PATCH 1/2] First', '[PATCH 2/2] Second'],
                [(1, 2, 1), (2, 2, 1)],
                id='all-explicit-correct-expected-unchanged',
            ),
            # All counters explicit, but expected is wrong: fix expected only.
            pytest.param(
                ['[PATCH 1/1] First', '[PATCH 2/2] Second', '[PATCH 3/3] Third'],
                [(1, 3, 1), (2, 3, 1), (3, 3, 1)],
                id='all-explicit-wrong-expected',
            ),
            # Inferred counters are renumbered from the list order.
            pytest.param(
                ['[PATCH] Alpha fix', '[PATCH] Beta fix', '[PATCH] Gamma fix'],
                [(1, 3, 1), (2, 3, 1), (3, 3, 1)],
                id='inferred-counters-renumbered',
            ),
            # One inferred counter is enough to renumber everything by order.
            pytest.param(
                ['[PATCH 1/2] Has counter', '[PATCH] No counter'],
                [(1, 2, 1), (2, 2, 1)],
                id='mixed-explicit-and-inferred',
            ),
            pytest.param(
                ['[PATCH v2] First fix', '[PATCH v2] Second fix'],
                [(1, 2, 2), (2, 2, 2)],
                id='preserves-version',
            ),
            pytest.param([], [], id='empty-list'),
        ],
    )
    def test_renumber_patches(
        self, subjects: List[str], expected: List[Tuple[int, int, int]]
    ) -> None:
        """Counters end up as 1..N of N, keeping explicit ones when they fit.

        Patches pulled together by --rethread often each claim 1/1 or carry
        no counter at all, and LoreMailbox needs real counters to assemble a
        series.  Each expected entry is (counter, expected, revision).
        """
        msgs = [_make_msg(f'{i}@x', subject) for i, subject in enumerate(subjects)]
        b4.LoreSeries.renumber_patches(msgs)
        got = []
        for msg in msgs:
            lsubj = b4.LoreSubject(msg['Subject'])
            got.append((lsubj.counter, lsubj.expected, lsubj.revision))
        assert got == expected


# ===========================================================================
# LoreSeries.rethread_messages tests
# ===========================================================================
class TestRethreadMessages:
    @pytest.mark.parametrize(
        'stale',
        [
            pytest.param(False, id='unthreaded'),
            # Old threading is stripped from the cover and replaced on patches.
            pytest.param(True, id='replaces-stale-threading'),
        ],
    )
    def test_patches_threaded_to_cover(self, stale: bool) -> None:
        """The cover becomes the thread root and every patch replies to it.

        Whatever threading the messages arrived with is thrown away, since
        it is exactly what --rethread is there to fix.
        """
        old: Dict[str, Any] = {}
        if stale:
            old = {'in_reply_to': 'old-parent@x', 'references': '<old-parent@x>'}
        cover = _make_msg('cover@x', '[PATCH 0/2] Cover', **old)
        p1 = _make_msg('p1@x', '[PATCH 1/2] First')
        p2 = _make_msg(
            'p2@x',
            '[PATCH 2/2] Second',
            **(
                {'in_reply_to': 'unrelated@x', 'references': '<unrelated@x> <other@x>'}
                if stale
                else {}
            ),
        )
        all_msgs = [cover, p1, p2]

        b4.LoreSeries.rethread_messages(all_msgs, 'cover@x', {'p1@x', 'p2@x'})

        # Cover has no threading headers
        assert cover.get('In-Reply-To') is None
        assert cover.get('References') is None
        # Patches thread to cover
        assert p1['In-Reply-To'] == '<cover@x>'
        assert p1['References'] == '<cover@x>'
        assert p2['In-Reply-To'] == '<cover@x>'
        assert p2['References'] == '<cover@x>'

    def test_child_messages_untouched(self) -> None:
        cover = _make_msg('cover@x', '[PATCH 0/2] Cover')
        p1 = _make_msg('p1@x', '[PATCH 1/2] First')
        reply = _make_msg(
            'reply@x', 'Re: [PATCH 1/2] First', in_reply_to='p1@x', references='<p1@x>'
        )
        all_msgs = [cover, p1, reply]

        b4.LoreSeries.rethread_messages(all_msgs, 'cover@x', {'p1@x'})

        # Reply should keep its original threading
        assert reply['In-Reply-To'] == '<p1@x>'
        assert reply['References'] == '<p1@x>'

    def test_threads_under_first_patch_when_no_cover(self) -> None:
        """Without a cover, patches 2+ should thread under patch 1."""
        p1 = _make_msg('p1@x', '[PATCH 1/2] First')
        p2 = _make_msg('p2@x', '[PATCH 2/2] Second')
        all_msgs = [p1, p2]

        # p1 is the root, only p2 needs rethreading
        b4.LoreSeries.rethread_messages(all_msgs, 'p1@x', {'p2@x'})

        # p1 (root) has no threading headers
        assert p1.get('In-Reply-To') is None
        assert p1.get('References') is None
        # p2 threads to p1
        assert p2['In-Reply-To'] == '<p1@x>'
        assert p2['References'] == '<p1@x>'


# ===========================================================================
# Integration: full rethread pipeline with LoreMailbox
# ===========================================================================
class TestRethreadIntegration:
    @staticmethod
    def _run_pipeline(
        msgids: List[str], all_msgs: List[email.message.EmailMessage]
    ) -> Tuple[str, b4.LoreSeries]:
        """Run the rethread pipeline and feed into LoreMailbox."""
        cover_msgid, all_msgs = b4.LoreSeries.rethread_series(msgids, all_msgs)

        lmbx = b4.LoreMailbox()
        for msg in all_msgs:
            lmbx.add_message(msg)
        lser = lmbx.get_series(codereview_trailers=False)
        assert lser is not None
        return cover_msgid, lser

    def test_numbered_patches_with_cover(self) -> None:
        """Properly numbered patches with a cover letter should produce a complete series."""
        cover = _make_msg(
            'cover@x',
            '[PATCH 0/2] Widget overhaul',
            body='This series overhauls widgets.\n',
        )
        p1 = _make_msg(
            'p1@x',
            '[PATCH 1/2] Refactor widget core',
            body=pos_diff(1),
        )
        p2 = _make_msg(
            'p2@x',
            '[PATCH 2/2] Add widget tests',
            body=pos_diff(2),
        )
        all_msgs = [cover, p1, p2]
        msgids = ['cover@x', 'p1@x', 'p2@x']

        cover_msgid, lser = self._run_pipeline(msgids, all_msgs)
        assert cover_msgid == 'cover@x'
        assert lser.complete
        assert lser.has_cover
        assert lser.expected == 2

    def test_unnumbered_patches_no_cover(self) -> None:
        """Unnumbered patches without a cover should get renumbered and threaded under patch 1."""
        p1 = _make_msg(
            'p1@x',
            '[PATCH] Add alpha feature',
            body=pos_diff(1),
        )
        p2 = _make_msg(
            'p2@x',
            '[PATCH] Add beta feature',
            body=pos_diff(2),
        )
        all_msgs = [p1, p2]
        msgids = ['p1@x', 'p2@x']

        root_msgid, lser = self._run_pipeline(msgids, all_msgs)
        assert root_msgid == 'p1@x'
        assert lser.complete
        assert not lser.has_cover
        assert lser.expected == 2

    def test_followup_trailers_preserved(self) -> None:
        """Review replies should be associated with the correct patch after rethreading."""
        p1 = _make_msg(
            'p1@x',
            '[PATCH 1/2] First patch',
            body=pos_diff(1),
        )
        review = _make_msg(
            'rev@x',
            'Re: [PATCH 1/2] First patch',
            in_reply_to='p1@x',
            references='<p1@x>',
            from_addr='Reviewer <rev@example.com>',
            body='Looks good.\n\nReviewed-by: Reviewer <rev@example.com>\n',
        )
        p2 = _make_msg(
            'p2@x',
            '[PATCH 2/2] Second patch',
            body=pos_diff(2),
        )
        all_msgs = [p1, review, p2]
        msgids = ['p1@x', 'p2@x']

        _, lser = self._run_pipeline(msgids, all_msgs)
        assert lser.complete
        # The review trailer should have landed on patch 1
        assert lser.patches[1] is not None
        has_reviewed_by = any(
            t.name == 'Reviewed-by' for t in lser.patches[1].followup_trailers
        )
        assert has_reviewed_by


# ===========================================================================
# discover_rethread_series tests (mock network calls)
# ===========================================================================
class TestDiscoverRethreadSeries:
    @staticmethod
    def _mock_discover(
        seed_msg: email.message.EmailMessage,
        search_results: List[email.message.EmailMessage],
    ) -> List[str]:
        """Run discover_rethread_series with mocked network calls."""
        seed_msgid = b4.LoreMessage.get_clean_msgid(seed_msg)
        assert seed_msgid is not None
        with (
            mock.patch('b4.get_pi_thread_by_msgid', return_value=[seed_msg]),
            mock.patch('b4.get_pi_search_results', return_value=search_results),
        ):
            return b4.discover_rethread_series(seed_msgid)

    def test_discovers_numbered_series(self) -> None:
        """From a single [PATCH 1/3], discover the full series."""
        seed = _make_msg('p1@x', '[PATCH 1/3] First fix')
        p2 = _make_msg('p2@x', '[PATCH 2/3] Second fix')
        p3 = _make_msg('p3@x', '[PATCH 3/3] Third fix')

        result = self._mock_discover(seed, [seed, p2, p3])
        assert result == ['p1@x', 'p2@x', 'p3@x']

    def test_discovers_cover_letter(self) -> None:
        """If a cover letter exists, it should be found and listed first."""
        seed = _make_msg('p1@x', '[PATCH 1/2] First fix')
        cover = _make_msg('c@x', '[PATCH 0/2] Series title')
        p2 = _make_msg('p2@x', '[PATCH 2/2] Second fix')

        result = self._mock_discover(seed, [cover, seed, p2])
        assert result == ['c@x', 'p1@x', 'p2@x']

    def test_filters_different_expected(self) -> None:
        """Patches with a different expected count should be excluded."""
        seed = _make_msg('p1@x', '[PATCH 1/3] My fix')
        match = _make_msg('p2@x', '[PATCH 2/3] My fix part 2')
        other = _make_msg('o@x', '[PATCH 1/5] Unrelated series')

        result = self._mock_discover(seed, [seed, match, other])
        assert result == ['p1@x', 'p2@x']

    def test_filters_different_revision(self) -> None:
        """Patches with a different version should be excluded."""
        seed = _make_msg('p1@x', '[PATCH v2 1/2] Fix widget')
        match = _make_msg('p2@x', '[PATCH v2 2/2] Fix gadget')
        v1 = _make_msg('old@x', '[PATCH v1 1/2] Fix widget')

        result = self._mock_discover(seed, [seed, match, v1])
        assert result == ['p1@x', 'p2@x']

    def test_filters_replies(self) -> None:
        """Reply messages should be excluded."""
        seed = _make_msg('p1@x', '[PATCH 1/2] First fix')
        p2 = _make_msg('p2@x', '[PATCH 2/2] Second fix')
        reply = _make_msg('r@x', 'Re: [PATCH 1/2] First fix')

        result = self._mock_discover(seed, [seed, p2, reply])
        assert result == ['p1@x', 'p2@x']

    def test_bare_patch_discovery(self) -> None:
        """Bare [PATCH] messages should discover other bare [PATCH] messages."""
        seed = _make_msg('p1@x', '[PATCH] Alpha fix')
        p2 = _make_msg('p2@x', '[PATCH] Beta fix')
        numbered = _make_msg('n@x', '[PATCH 1/3] Numbered patch')

        result = self._mock_discover(seed, [seed, p2, numbered])
        assert result == ['p1@x', 'p2@x']

    def test_no_results_returns_seed_only(self) -> None:
        """If search returns nothing, return only the seed msgid."""
        seed = _make_msg('p1@x', '[PATCH 1/2] Fix')
        seed_msgid = b4.LoreMessage.get_clean_msgid(seed)
        assert seed_msgid is not None
        with (
            mock.patch('b4.get_pi_thread_by_msgid', return_value=[seed]),
            mock.patch('b4.get_pi_search_results', return_value=None),
        ):
            result = b4.discover_rethread_series(seed_msgid)
        assert result == ['p1@x']


# ===========================================================================
# fetch_rethread_messages progress tests
# ===========================================================================
class TestFetchRethreadMessagesProgress:
    def test_reports_every_attempted_thread(self) -> None:
        """Progress includes the initial state and failed thread fetches."""
        p1 = _make_msg('p1@x', '[PATCH 1/2] First fix')
        p3 = _make_msg('p3@x', '[PATCH 2/2] Second fix')
        threads = {
            'p1@x': [p1],
            'missing@x': [],
            'p3@x': [p3],
        }
        progress: List[Tuple[int, int]] = []

        with mock.patch(
            'b4.get_pi_thread_by_msgid',
            side_effect=lambda msgid, **_kwargs: threads[msgid],
        ):
            returned_ids, msgs = b4.fetch_rethread_messages(
                list(threads),
                nocache=True,
                progress_cb=lambda completed, total: progress.append(
                    (completed, total)
                ),
            )

        assert returned_ids == ['p1@x', 'missing@x', 'p3@x']
        assert [b4.LoreMessage.get_clean_msgid(msg) for msg in msgs] == [
            'p1@x',
            'p3@x',
        ]
        assert progress == [(0, 3), (1, 3), (2, 3), (3, 3)]


# ===========================================================================
# Prefer a properly-threaded resend over stitched patches
#
# When an author posts an improperly-threaded series *and* a correctly-
# threaded resend of the same version, rethreading detects the resend and
# uses it as-is instead of synthesising a stitch: b4.find_threaded_copy()
# and the third "was_rethreaded" return value of
# b4.retrieve_rethreaded_messages().
# ===========================================================================


def _make_patch(
    msgid: str,
    n: int,
    m: int,
    rev: int,
    in_reply_to: Optional[str] = None,
    references: Optional[str] = None,
) -> email.message.EmailMessage:
    """Build a cover (n==0) or numbered patch carrying a real diff body.

    The same position ``n`` always carries the same diff, so the broken send
    and its resend hash to identical patch-ids (and series fingerprints).
    """
    if n == 0:
        subj = f'[PATCH v{rev} 0/{m}] thing: cover'
        body = 'Cover letter blurb.\n'
    else:
        subj = f'[PATCH v{rev} {n}/{m}] thing: part {n}'
        body = pos_diff(n)
    return _make_msg(
        msgid,
        subj,
        from_addr='Ajay <ajay@oss.qualcomm.com>',
        in_reply_to=in_reply_to,
        references=references,
        body=body,
    )


def _broken_send() -> List[email.message.EmailMessage]:
    """A v6 cover + 3 patches with NO threading linking them (4 lone threads)."""
    return [
        _make_patch('c1@q', 0, 3, 6),
        _make_patch('c2@q', 1, 3, 6),
        _make_patch('c3@q', 2, 3, 6),
        _make_patch('c4@q', 3, 3, 6),
    ]


def _threaded_resend() -> List[email.message.EmailMessage]:
    """A properly-threaded v6 resend: every patch references the cover."""
    return [
        _make_patch('r1@q', 0, 3, 6),
        _make_patch('r2@q', 1, 3, 6, in_reply_to='r1@q', references='<r1@q>'),
        _make_patch('r3@q', 2, 3, 6, in_reply_to='r1@q', references='<r1@q>'),
        _make_patch('r4@q', 3, 3, 6, in_reply_to='r1@q', references='<r1@q>'),
    ]


def _fake_lore(
    threads: Dict[str, List[email.message.EmailMessage]],
    search_results: List[email.message.EmailMessage],
) -> Tuple[Any, Any]:
    """Patch the two lore entry points with a connected-component thread map.

    ``threads`` maps a msgid to the thread public-inbox would return for it
    (the broken send returns lone messages; the resend returns the whole set).
    """

    def _thread(
        msgid: str, *_a: object, **_k: object
    ) -> List[email.message.EmailMessage]:
        return list(threads.get(msgid, []))

    def _search(*_a: object, **_k: object) -> List[email.message.EmailMessage]:
        return list(search_results)

    return (
        mock.patch('b4.get_pi_thread_by_msgid', side_effect=_thread),
        mock.patch('b4.get_pi_search_results', side_effect=_search),
    )


def _threads(
    *groups: List[email.message.EmailMessage],
) -> Dict[str, List[email.message.EmailMessage]]:
    """The thread lore returns for each msgid, given each send's messages.

    A properly threaded send (every message after the first replies to it)
    comes back whole for any of its msgids; every message of a broken send
    is a thread of its own.
    """
    threads: Dict[str, List[email.message.EmailMessage]] = {}
    for group in groups:
        threaded = all(m.get('In-Reply-To') for m in group[1:])
        for m in group:
            threads[str(b4.LoreMessage.get_clean_msgid(m))] = group if threaded else [m]
    return threads


def _msgids(msgs: List[email.message.EmailMessage]) -> List[str]:
    return sorted(str(b4.LoreMessage.get_clean_msgid(m)) for m in msgs)


RESEND_IDS = ['r1@q', 'r2@q', 'r3@q', 'r4@q']


class TestFindThreadedCopy:
    """b4.find_threaded_copy() detects a self-contained properly-threaded copy."""

    def test_prefers_external_resend(self) -> None:
        """A correctly-threaded resend in lore is returned over the broken set."""
        broken = _broken_send()
        resend = _threaded_resend()
        threads = _threads(broken, resend)
        t_patch, s_patch = _fake_lore(threads, resend)
        with t_patch, s_patch:
            result = b4.find_threaded_copy(broken)
        assert result is not None
        root, msgs = result
        assert root == 'r1@q'
        # The full resend came back, not the broken stitch.
        assert _msgids(msgs) == RESEND_IDS

    def test_no_copy_returns_none(self) -> None:
        """With no properly-threaded resend, nothing is preferred."""
        broken = _broken_send()
        threads = _threads(broken)
        t_patch, s_patch = _fake_lore(threads, broken)
        with t_patch, s_patch:
            assert b4.find_threaded_copy(broken) is None

    @pytest.mark.parametrize(
        'with_cover,expected_root',
        [
            pytest.param(True, 'r1@q', id='cover-is-root'),
            pytest.param(False, 'r2@q', id='coverless-first-patch-is-root'),
        ],
    )
    def test_already_threaded_input_needs_no_network(
        self, with_cover: bool, expected_root: str
    ) -> None:
        """If the input is itself a complete thread, return it without
        searching, rooted where the thread starts."""
        resend = _threaded_resend()
        if not with_cover:
            # Patches 2..n reply to patch 1 instead of the cover.
            resend = [resend[1]] + [
                _make_patch(
                    f'r{n + 1}@q', n, 3, 6, in_reply_to='r2@q', references='<r2@q>'
                )
                for n in (2, 3)
            ]
        threads = _threads(resend)
        # Search returns nothing — proves we don't rely on it for this case.
        t_patch, s_patch = _fake_lore(threads, [])
        with t_patch, s_patch:
            result = b4.find_threaded_copy(resend)
        assert result is not None
        root, msgs = result
        assert root == expected_root
        assert _msgids(msgs) == _msgids(resend)

    def test_single_patch_series_returns_none(self) -> None:
        """A one-patch series has nothing a resend would fix."""
        one = [_make_patch('s1@q', 1, 1, 2)]
        threads = {'s1@q': one}
        t_patch, s_patch = _fake_lore(threads, one)
        with t_patch, s_patch:
            assert b4.find_threaded_copy(one) is None


class TestRetrieveRethreadedResendPreference:
    """retrieve_rethreaded_messages signals whether it stitched or found a copy."""

    @pytest.fixture(autouse=True)
    def _network_on(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The lore entry points are faked, but the retrieval refuses offline.

        conftest pins b4.can_network off for every test; these exercise what
        the retrieval does with messages it did get, so say the network is up.
        """
        monkeypatch.setattr(b4, 'can_network', True)

    @staticmethod
    def _cmdargs(msgids: List[str]) -> argparse.Namespace:
        return argparse.Namespace(rethread=msgids, nocache=True)

    def test_returns_resend_with_was_rethreaded_false(self) -> None:
        """A properly-threaded resend is used as-is (was_rethreaded == False)."""
        broken = _broken_send()
        resend = _threaded_resend()
        threads = _threads(broken, resend)
        t_patch, s_patch = _fake_lore(threads, resend)
        with t_patch, s_patch:
            cover, msgs, was_rethreaded = b4.retrieve_rethreaded_messages(
                self._cmdargs(['c1@q', 'c2@q', 'c3@q', 'c4@q'])
            )
        assert was_rethreaded is False
        assert cover == 'r1@q'
        assert _msgids(msgs) == RESEND_IDS

    def test_stitches_when_no_resend(self) -> None:
        """With no resend, the broken patches are stitched (was_rethreaded True)."""
        broken = _broken_send()
        threads = _threads(broken)
        t_patch, s_patch = _fake_lore(threads, broken)
        with t_patch, s_patch:
            _cover, msgs, was_rethreaded = b4.retrieve_rethreaded_messages(
                self._cmdargs(['c1@q', 'c2@q', 'c3@q', 'c4@q'])
            )
        assert was_rethreaded is True
        assert _msgids(msgs) == ['c1@q', 'c2@q', 'c3@q', 'c4@q']


class TestFindThreadedCopyTargetedRevision:
    """find_threaded_copy can target a specific (older) revision."""

    def test_targets_named_revision(self) -> None:
        """With a broken v6 and an unrelated v7 in hand, v6's resend is found."""
        broken_v6 = _broken_send()
        v7 = [
            _make_patch('s1@q', 0, 2, 7),
            _make_patch('s2@q', 1, 2, 7),
            _make_patch('s3@q', 2, 2, 7),
        ]
        resend_v6 = _threaded_resend()
        all_in = broken_v6 + v7
        threads = _threads(broken_v6, v7, resend_v6)
        t_patch, s_patch = _fake_lore(threads, resend_v6)
        with t_patch, s_patch:
            result = b4.find_threaded_copy(all_in, revision=6)
        assert result is not None
        root, msgs = result
        assert root == 'r1@q'
        assert _msgids(msgs) == RESEND_IDS

    def test_missing_revision_returns_none(self) -> None:
        """Asking for a revision that is not in the messages finds nothing."""
        broken_v6 = _broken_send()
        threads = _threads(broken_v6)
        t_patch, s_patch = _fake_lore(threads, broken_v6)
        with t_patch, s_patch:
            assert b4.find_threaded_copy(broken_v6, revision=99) is None


class TestRetrieveRethreadedOfflineMode:
    """--offline-mode is honoured by the rethread retrieval itself.

    Rethreading has nothing but the list archive to work with, so offline it
    can only refuse.  The refusal used to live in retrieve_messages(), which
    is not the only caller: "b4 review track --rethread" calls the retrieval
    directly and queried lore with --offline-mode in effect.  conftest pins
    b4.can_network off, which is exactly what --offline-mode does.
    """

    @staticmethod
    def _lore_mocks() -> Tuple[Any, Any]:
        return (
            mock.patch('b4.get_pi_thread_by_msgid'),
            mock.patch('b4.get_pi_search_results'),
        )

    def test_refuses_without_querying_lore(self) -> None:
        """No thread lookup and no search happen before the refusal."""
        t_patch, s_patch = self._lore_mocks()
        with t_patch as m_thread, s_patch as m_search:
            with pytest.raises(
                LookupError, match='Cannot retrieve threads from remote in offline mode'
            ):
                b4.retrieve_rethreaded_messages(
                    argparse.Namespace(rethread=['c1@q', 'c2@q'], nocache=True)
                )
        m_thread.assert_not_called()
        m_search.assert_not_called()

    def test_retrieve_messages_still_refuses(self) -> None:
        """The refusal reaches the --rethread callers going through retrieve_messages."""
        t_patch, s_patch = self._lore_mocks()
        with t_patch as m_thread, s_patch as m_search:
            with pytest.raises(
                LookupError, match='Cannot retrieve threads from remote in offline mode'
            ):
                b4.retrieve_messages(
                    argparse.Namespace(
                        rethread=['c1@q', 'c2@q'], localmbox=None, nocache=True
                    )
                )
        m_thread.assert_not_called()
        m_search.assert_not_called()
