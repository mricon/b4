import argparse
import contextlib
import io
import json
import logging
import mailbox
import os
import sys
from email.message import EmailMessage
from pathlib import Path
from typing import List, Optional
from unittest.mock import patch as mock_patch

import pytest

import b4
import b4.command
import b4.mbox

from .helpers.mail import MINIMAL_DIFF, make_msg
from .helpers.tracking import tag


def test_minimize_thread_preserves_reply_separator() -> None:
    body = 'First review comment.\n\n---\n\nSecond review comment.\n'
    msg = make_msg('reply@example.com', 'Re: [PATCH] A change', body=body)

    (minimized,) = b4.mbox.minimize_thread([msg])
    decoded_body, _ = b4.LoreMessage.get_payload(minimized)

    assert decoded_body.strip() == body.strip()


@pytest.mark.parametrize(
    'mboxf, shazamargs, compareargs, compareout',
    [
        (
            'shazam-git1-just-series',
            [],
            ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD~4..'],
            'shazam-git1-just-series-defaults',
        ),
        (
            'shazam-git1-just-series',
            ['-H'],
            ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD..FETCH_HEAD'],
            'shazam-git1-just-series-defaults',
        ),
        (
            'shazam-git1-just-series',
            ['-M'],
            ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD^..'],
            'shazam-git1-just-series-merged',
        ),
        # --add-link: Link: trailers are appended to each patch
        (
            'shazam-git1-just-series',
            ['--add-link'],
            ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD~4..'],
            'shazam-git1-just-series-addlink',
        ),
        # --add-link with pre-existing Link: in patch bodies: no duplicates
        (
            'shazam-git1-with-link',
            ['--add-link'],
            ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD~4..'],
            'shazam-git1-just-series-addlink',
        ),
    ],
)
def test_shazam(
    sampledir: str,
    gitdir: str,
    mboxf: str,
    shazamargs: List[str],
    compareargs: List[str],
    compareout: str,
) -> None:
    mfile = os.path.join(sampledir, f'{mboxf}.mbox')
    cfile = os.path.join(sampledir, f'{compareout}.verify')
    assert os.path.exists(mfile)
    assert os.path.exists(cfile)
    parser = b4.command.setup_parser()
    shazamargs = [
        '--no-stdin',
        '--no-interactive',
        '--offline-mode',
        'shazam',
        '-m',
        mfile,
    ] + shazamargs
    cmdargs = parser.parse_args(shazamargs)
    with pytest.raises(SystemExit) as e:
        b4.mbox.main(cmdargs)
    assert e.value.code == 0
    out, logstr = b4.git_run_command(None, compareargs)
    assert out == 0
    with open(cfile, 'r') as fh:
        cstr = fh.read()
    assert logstr == cstr


def test_shazam_merge_stdin_at_eof(
    sampledir: str, gitdir: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # bug bdb9c9b: with the mbox piped in, stdin is at EOF (and not a tty)
    # by the time the -M merge confirmation prompt runs; shazam must fall
    # back to non-interactive behaviour instead of dying with EOFError
    mfile = os.path.join(sampledir, 'shazam-git1-just-series.mbox')
    cfile = os.path.join(sampledir, 'shazam-git1-just-series-merged.verify')
    assert os.path.exists(mfile)
    assert os.path.exists(cfile)
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        ['--no-stdin', '--offline-mode', 'shazam', '-m', mfile, '-M']
    )
    monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
    with pytest.raises(SystemExit) as e:
        b4.mbox.main(cmdargs)
    assert e.value.code == 0
    out, logstr = b4.git_run_command(
        None, ['log', '--format=%ae%n%ce%n%s%n%b---', 'HEAD^..']
    )
    assert out == 0
    with open(cfile, 'r') as fh:
        cstr = fh.read()
    assert logstr == cstr


@pytest.mark.parametrize(
    'shazamargs',
    [
        pytest.param([], id='apply'),
        # -H and -M apply in a scratch worktree, a separate git am call.
        pytest.param(['-H'], id='fetch-head'),
        pytest.param(['-M'], id='merge'),
    ],
)
def test_shazam_passes_series_url_to_hooks(
    sampledir: str,
    gitdir: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    shazamargs: List[str],
) -> None:
    """Every shazam mode exposes the series URL to git am hooks.

    Projects that refuse Link: trailers record the URL from a hook (in a
    git note, for example), so a mode that drops it loses that record
    without telling anyone. The variable must stay out of b4's own
    environment, or later commands would see a stale series URL.
    """
    # The suite may itself be running from a shazam --resolve shell.
    monkeypatch.delenv('B4_SERIES_URL', raising=False)
    hooksdir = tmp_path / 'hooks'
    hooksdir.mkdir()
    record = tmp_path / 'urls.txt'
    hook = hooksdir / 'post-applypatch'
    hook.write_text(f'#!/bin/sh\necho "$B4_SERIES_URL" >> {record}\n')
    hook.chmod(0o755)
    b4.git_set_config(gitdir, 'core.hooksPath', str(hooksdir))

    mfile = os.path.join(sampledir, 'shazam-git1-just-series.mbox')
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        ['--no-stdin', '--no-interactive', '--offline-mode', 'shazam', '-m', mfile]
        + shazamargs
    )
    with pytest.raises(SystemExit) as e:
        b4.mbox.main(cmdargs)
    assert e.value.code == 0

    # The cover letter's message-id, through the default linkmask.
    cover_msgid = '20221025-test1-v1-0-e4f28f57990c@linuxfoundation.org'
    url = f'https://patch.msgid.link/{cover_msgid}'
    assert record.read_text().splitlines() == [url] * 4
    assert 'B4_SERIES_URL' not in os.environ


def _make_msg(
    subject: str, from_addr: str, date: str, body: str = '', msgid: str = ''
) -> EmailMessage:
    msgid = msgid.strip('<>') or f'{abs(hash(subject + date))}@example.com'
    return make_msg(msgid, subject, from_addr=from_addr, date=date, body=body)


def test_mbox_all_revisions_from_middle_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(b4, 'can_network', True)
    author = 'Author <author@example.com>'
    v1 = _make_msg(
        '[PATCH] foo: fix bar',
        author,
        'Mon, 21 Sep 2026 10:00:00 +0000',
        msgid='<v1@example.com>',
    )
    v1_reply = _make_msg(
        'Re: [PATCH] foo: fix bar',
        author,
        'Mon, 21 Sep 2026 11:00:00 +0000',
        msgid='<v1-reply@example.com>',
    )
    v2 = _make_msg(
        '[PATCH v2] foo: fix bar',
        author,
        'Tue, 22 Sep 2026 10:00:00 +0000',
        msgid='<v2@example.com>',
    )
    v3 = _make_msg(
        '[PATCH v3] foo: fix bar',
        author,
        'Wed, 23 Sep 2026 10:00:00 +0000',
        msgid='<v3@example.com>',
    )
    v3_reply = _make_msg(
        'Re: [PATCH v3] foo: fix bar',
        author,
        'Wed, 23 Sep 2026 11:00:00 +0000',
        msgid='<v3-reply@example.com>',
    )
    for reply, parent in ((v1_reply, v1), (v3_reply, v3)):
        reply['In-Reply-To'] = parent['Message-Id']
        reply['References'] = parent['Message-Id']

    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        [
            '--no-stdin',
            'mbox',
            '-a',
            '-o',
            str(tmp_path),
            '-n',
            'all.mbox',
            'v2@example.com',
        ]
    )
    with (
        mock_patch('b4.retrieve_messages', return_value=('v2@example.com', [v2])),
        mock_patch(
            'b4.get_pi_search_results',
            side_effect=[
                [v3_reply, v3],
                [v1_reply, v1],
            ],
        ),
    ):
        b4.mbox.main(cmdargs)

    output = mailbox.mbox(tmp_path / 'all.mbox')
    assert [msg['Message-Id'] for msg in output] == [
        '<v1@example.com>',
        '<v1-reply@example.com>',
        '<v2@example.com>',
        '<v3@example.com>',
        '<v3-reply@example.com>',
    ]


def test_get_extra_series_rejects_prerequisite_change_id() -> None:
    """Series listing a change-id as prerequisite must not be
    treated as newer revisions of that series."""
    change_id = '20251231-test-fix-abc123def456'

    # Original v1 patch with its own change-id
    original = _make_msg(
        '[PATCH] foo: fix bar syntax',
        'Author <author@example.com>',
        'Wed, 31 Dec 2025 10:00:00 +0000',
        body=(
            'Fix bar.\n\n'
            'Signed-off-by: Author <author@example.com>\n'
            f'change-id: {change_id}\n'
        ),
        msgid='<original-v1@example.com>',
    )

    # Unrelated v2 series that lists the change-id as a prerequisite
    unrelated_cover = _make_msg(
        '[PATCH v2 0/3] baz: add new feature',
        'Other <other@example.com>',
        'Mon, 05 Jan 2026 10:00:00 +0000',
        body=(
            'This series adds a new feature.\n\n'
            'change-id: 20260105-baz-feature-xyz789\n'
            f'prerequisite-change-id: {change_id}:v1\n'
        ),
        msgid='<unrelated-v2-cover@example.com>',
    )
    unrelated_patches = [
        _make_msg(
            f'[PATCH v2 {i}/3] baz: add feature part {i}',
            'Other <other@example.com>',
            'Mon, 05 Jan 2026 10:00:00 +0000',
            body=f'Part {i}.\n\nSigned-off-by: Other <other@example.com>\n',
            msgid=f'<unrelated-v2-{i}@example.com>',
        )
        for i in range(1, 4)
    ]

    search_results = [unrelated_cover] + unrelated_patches

    with mock_patch('b4.get_pi_search_results', return_value=search_results):
        result = b4.mbox.get_extra_series([original], direction=1)

    # Should only contain the original message
    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert 'original-v1@example.com' in result_msgids
    assert 'unrelated-v2-cover@example.com' not in result_msgids
    assert len(result) == 1


def test_get_extra_series_accepts_matching_change_id() -> None:
    """Legitimate newer revisions with the same change-id must be included."""
    change_id = '20251231-test-fix-abc123def456'

    # Original v1 patch
    original = _make_msg(
        '[PATCH] foo: fix bar syntax',
        'Author <author@example.com>',
        'Wed, 31 Dec 2025 10:00:00 +0000',
        body=(
            'Fix bar.\n\n'
            'Signed-off-by: Author <author@example.com>\n'
            f'change-id: {change_id}\n'
        ),
        msgid='<original-v1@example.com>',
    )

    # Legitimate v2 with the same change-id
    v2_cover = _make_msg(
        '[PATCH v2 0/2] foo: fix bar syntax',
        'Author <author@example.com>',
        'Fri, 03 Jan 2026 10:00:00 +0000',
        body=(f'v2: split into two patches.\n\nchange-id: {change_id}\n'),
        msgid='<v2-cover@example.com>',
    )
    v2_patches = [
        _make_msg(
            f'[PATCH v2 {i}/2] foo: fix bar part {i}',
            'Author <author@example.com>',
            'Fri, 03 Jan 2026 10:00:00 +0000',
            body=f'Part {i}.\n\nSigned-off-by: Author <author@example.com>\n',
            msgid=f'<v2-{i}@example.com>',
        )
        for i in range(1, 3)
    ]
    for v2_patch in v2_patches:
        v2_patch['In-Reply-To'] = '<v2-cover@example.com>'
        v2_patch['References'] = '<v2-cover@example.com>'

    search_results = [v2_cover] + v2_patches

    with mock_patch('b4.get_pi_search_results', return_value=search_results):
        result = b4.mbox.get_extra_series([original], direction=1)

    # Should contain the original plus the v2 series
    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert 'original-v1@example.com' in result_msgids
    assert 'v2-cover@example.com' in result_msgids
    assert 'v2-1@example.com' in result_msgids
    assert 'v2-2@example.com' in result_msgids
    assert len(result) == 4


@pytest.mark.parametrize(
    'v2_cover_subject,expect_v2',
    [
        # A real v2 repeats the subject of the original patch.
        ('[PATCH v2 0/2] foo: stop dma before disabling clk', True),
        # The original was sent in reply to this older, unrelated series, so
        # lore's full-thread search results drag it in alongside the match.
        ('[PATCH v2 0/2] foo: fix error handling', False),
    ],
)
def test_get_extra_series_subject_match(v2_cover_subject: str, expect_v2: bool) -> None:
    """Without a change-id, a revision found by subject+from search counts only
    if one of its own messages has that subject.

    Search results come back as whole threads, so they also carry every
    other series posted in the thread of the message that matched."""
    author = 'Author <author@example.com>'
    v2_cover = _make_msg(
        v2_cover_subject,
        author,
        'Tue, 08 Dec 2026 10:00:00 +0000',
        msgid='<v2-cover@example.com>',
    )
    # Patch subjects differ from the cover's, so only the cover can match.
    v2_patches = [
        _make_msg(
            f'[PATCH v2 {i}/2] foo: fix error path {i}',
            author,
            'Tue, 08 Dec 2026 10:00:00 +0000',
            body=MINIMAL_DIFF,
            msgid=f'<v2-{i}@example.com>',
        )
        for i in range(1, 3)
    ]
    for v2_patch in v2_patches:
        v2_patch['In-Reply-To'] = '<v2-cover@example.com>'
        v2_patch['References'] = '<v2-cover@example.com>'
    original = _make_msg(
        '[PATCH] foo: stop dma before disabling clk',
        author,
        'Tue, 08 Dec 2026 18:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<original@example.com>',
    )
    if not expect_v2:
        original['In-Reply-To'] = '<v2-cover@example.com>'
        original['References'] = '<v2-cover@example.com>'
    search_results = [v2_cover] + v2_patches + [original]

    with mock_patch('b4.get_pi_search_results', return_value=search_results):
        result = b4.mbox.get_extra_series([original], direction=1)

    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    v2_msgids = {'v2-cover@example.com', 'v2-1@example.com', 'v2-2@example.com'}
    if expect_v2:
        assert result_msgids == v2_msgids | {'original@example.com'}
    else:
        assert result_msgids == {'original@example.com'}


def test_get_extra_series_matches_series_not_revision_number() -> None:
    """A real v2 of a patch must not bring in an unrelated series that also
    happens to be a v2.

    The patch was sent in reply to that series, so the search results for
    the patch carry the series too. Both are "v2", but only one of them
    matched the search."""
    author = 'Author <author@example.com>'
    old_cover = _make_msg(
        '[PATCH v2 0/1] foo: fix error handling',
        author,
        'Mon, 07 Dec 2026 10:00:00 +0000',
        msgid='<old-cover@example.com>',
    )
    old_patch = _make_msg(
        '[PATCH v2 1/1] foo: fix error path',
        author,
        'Mon, 07 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<old-1@example.com>',
    )
    old_patch['In-Reply-To'] = '<old-cover@example.com>'
    old_patch['References'] = '<old-cover@example.com>'
    original = _make_msg(
        '[PATCH] foo: stop dma before disabling clk',
        author,
        'Tue, 08 Dec 2026 18:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<original@example.com>',
    )
    original['In-Reply-To'] = '<old-cover@example.com>'
    original['References'] = '<old-cover@example.com>'
    real_v2 = _make_msg(
        '[PATCH v2] foo: stop dma before disabling clk',
        author,
        'Wed, 09 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<real-v2@example.com>',
    )
    search_results = [old_cover, old_patch, original, real_v2]

    with mock_patch('b4.get_pi_search_results', return_value=search_results):
        result = b4.mbox.get_extra_series([original], direction=1)

    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert result_msgids == {'original@example.com', 'real-v2@example.com'}


@pytest.mark.parametrize(
    'search_from,direction',
    [
        # Newer revisions, from a copy of v1 that predates v2...
        ('v1@example.com', 1),
        # ...and older revisions, from v2 alone.
        ('v2@example.com', -1),
    ],
)
def test_get_extra_series_trusts_thread_of_own_series(
    search_from: str, direction: int
) -> None:
    """A v2 sent in reply to its v1 is a revision of it even when the
    subject was reworded, for example after a review comment.

    Neither revision matches a search for the other's subject. They come
    back because they share a thread with the series we search from, and a
    fetch of that thread by message-id would return both as well."""
    author = 'Author <author@example.com>'
    v1 = _make_msg(
        '[PATCH] foo: fix crash on resume',
        author,
        'Mon, 07 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<v1@example.com>',
    )
    v2 = _make_msg(
        '[PATCH v2] foo: reset state before resume',
        author,
        'Tue, 08 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<v2@example.com>',
    )
    v2['In-Reply-To'] = '<v1@example.com>'
    v2['References'] = '<v1@example.com>'
    base = v1 if search_from == 'v1@example.com' else v2

    with mock_patch('b4.get_pi_search_results', return_value=[v1, v2]):
        result = b4.mbox.get_extra_series([base], direction=direction)

    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert result_msgids == {'v1@example.com', 'v2@example.com'}


@pytest.mark.parametrize(
    'parent_subject',
    [
        # v1 answered a bug report...
        'foo crashes on resume',
        # ...or was sent into the thread of an unrelated series.
        '[PATCH 0/2] foo: fix error handling',
    ],
)
def test_get_extra_series_finds_v1_sent_as_a_reply(parent_subject: str) -> None:
    """The v1 of a patch stays findable when it was sent as a reply in some
    other thread, and the thread it was sent in does not come along.

    The search results need not hold the v2 we search from, so nothing in
    them shows that the v1 has a later revision."""
    author = 'Author <author@example.com>'
    parent = _make_msg(
        parent_subject,
        'Reporter <reporter@example.com>',
        'Mon, 07 Dec 2026 10:00:00 +0000',
        msgid='<parent@example.com>',
    )
    v1 = _make_msg(
        '[PATCH] foo: stop dma before disabling clk',
        author,
        'Tue, 08 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<v1@example.com>',
    )
    v1['In-Reply-To'] = '<parent@example.com>'
    v1['References'] = '<parent@example.com>'
    v2 = _make_msg(
        '[PATCH v2] foo: stop dma before disabling clk',
        author,
        'Wed, 09 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<v2@example.com>',
    )

    with mock_patch('b4.get_pi_search_results', return_value=[parent, v1]):
        result = b4.mbox.get_extra_series([v2], direction=-1)

    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert result_msgids == {'v2@example.com', 'v1@example.com'}


def test_get_extra_series_leaves_out_standalone_patch_in_thread() -> None:
    """A new patch posted in the thread of an older revision is not part of
    that revision, though the full-thread search results carry it."""
    author = 'Author <author@example.com>'
    v1_cover = _make_msg(
        '[PATCH 0/1] foo: fix error handling',
        author,
        'Mon, 07 Dec 2026 10:00:00 +0000',
        msgid='<v1-cover@example.com>',
    )
    v1_patch = _make_msg(
        '[PATCH 1/1] foo: fix error path',
        author,
        'Mon, 07 Dec 2026 10:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<v1-1@example.com>',
    )
    v1_patch['In-Reply-To'] = '<v1-cover@example.com>'
    v1_patch['References'] = '<v1-cover@example.com>'
    stray = _make_msg(
        '[PATCH] foo: stop dma before disabling clk',
        author,
        'Tue, 08 Dec 2026 18:00:00 +0000',
        body=MINIMAL_DIFF,
        msgid='<stray@example.com>',
    )
    stray['In-Reply-To'] = '<v1-cover@example.com>'
    stray['References'] = '<v1-cover@example.com>'
    v2_cover = _make_msg(
        '[PATCH v2 0/1] foo: fix error handling',
        author,
        'Tue, 08 Dec 2026 10:00:00 +0000',
        msgid='<v2-cover@example.com>',
    )

    with mock_patch(
        'b4.get_pi_search_results', return_value=[v1_cover, v1_patch, stray]
    ):
        result = b4.mbox.get_extra_series([v2_cover], direction=-1)

    result_msgids = {b4.LoreMessage.get_clean_msgid(m) for m in result}
    assert result_msgids == {
        'v2-cover@example.com',
        'v1-cover@example.com',
        'v1-1@example.com',
    }


@pytest.mark.parametrize(
    'tree,hint',
    [
        (
            'https://git.kernel.org/pub/scm/utils/b4/b4.git master',
            'git fetch https://git.kernel.org/pub/scm/utils/b4/b4.git ',
        ),
        (
            'git://git.kernel.org/pub/scm/utils/b4/b4.git master',
            'git fetch git://git.kernel.org/pub/scm/utils/b4/b4.git ',
        ),
        # Only https:// and git:// are ever suggested
        ('ssh://example.org/b4.git master', None),
        ('ext::sh%20-c%20touch%20pwned', None),
        ('git://example.org/b4.git; rm -rf ~', None),
    ],
)
def test_unknown_base_suggests_base_tree_fetch(
    gitdir: str, caplog: pytest.LogCaptureFixture, tree: str, hint: Optional[str]
) -> None:
    base = 'f' * 40
    body = f'Series\n\n---\nbase-commit: {base}\nbase-tree: {tree}\n'
    lmbx = b4.LoreMailbox()
    lmbx.add_message(make_msg('cover@example.com', '[PATCH 0/1] Series', body=body))
    lmbx.add_message(
        make_msg(
            'patch@example.com',
            '[PATCH 1/1] Patch',
            body=MINIMAL_DIFF,
            in_reply_to='cover@example.com',
        )
    )
    lser = lmbx.get_series(codereview_trailers=False)
    assert lser is not None
    cmdargs = argparse.Namespace(mergebase=False, guessbase=False)
    with caplog.at_level(logging.WARNING):
        assert b4.mbox.get_base_commit(gitdir, body, lser, cmdargs) == 'HEAD'
    assert f'base-commit {base} not known' in caplog.text
    if hint is None:
        assert lser.base_tree is None
        assert 'git fetch' not in caplog.text
    else:
        assert lser.base_tree == tuple(tree.split())
        assert f'{hint}{base}' in caplog.text


def _merge_base_series(sampledir: str) -> tuple[str, b4.LoreSeries]:
    """Cover body and series for shazam-git1-just-series (base-commit: HEAD)."""
    mfile = os.path.join(sampledir, 'shazam-git1-just-series.mbox')
    lmbx = b4.LoreMailbox()
    body = ''
    for msg in b4.get_msgs_from_mailbox_or_maildir(mfile):
        lmbx.add_message(msg)
        if not body:
            body, _ = b4.LoreMessage.get_payload(msg)
    lser = lmbx.get_series(codereview_trailers=False)
    assert lser is not None
    return body, lser


def _rev(gitdir: str, ref: str) -> str:
    ecode, out = b4.git_run_command(gitdir, ['rev-parse', ref + '^{commit}'])
    assert ecode == 0, ref
    return out.strip()


@pytest.mark.parametrize(
    'tag_at, bookmark_at, extra_commit, mergebase, expected',
    [
        # The default merges from the nearest annotated tag, whatever the
        # project names it, even past newer branch commits.
        pytest.param('HEAD', None, True, None, 'myproj-1.0', id='default-tag'),
        # Lightweight tags are personal bookmarks, never a shared point.
        pytest.param(
            'HEAD~1', 'HEAD', True, None, 'HEAD', id='default-skips-lightweight'
        ),
        pytest.param(None, 'HEAD', False, None, 'HEAD', id='default-only-lightweight'),
        # The series needs lipsum.txt, which the tag predates.
        pytest.param('HEAD~1', None, False, None, 'HEAD', id='default-tag-not-clean'),
        pytest.param(None, None, False, None, 'HEAD', id='default-no-tag'),
        pytest.param('HEAD', None, True, '_tag', 'myproj-1.0', id='tag'),
        pytest.param('HEAD', None, True, '_specified', 'HEAD~1', id='specified'),
        # The series' blobs match the fixture tip, not the newer empty commit.
        pytest.param('HEAD', None, True, '_guess', 'HEAD~1', id='guess'),
        pytest.param('HEAD', None, True, 'HEAD~1', 'HEAD~1', id='plain-ref'),
    ],
)
def test_merge_base(
    sampledir: str,
    gitdir: str,
    tag_at: Optional[str],
    bookmark_at: Optional[str],
    extra_commit: bool,
    mergebase: Optional[str],
    expected: str,
) -> None:
    if tag_at:
        tag(gitdir, 'myproj-1.0', tag_at)
    if bookmark_at:
        tag(gitdir, 'bookmark', bookmark_at, annotated=False)
    if extra_commit:
        args = ['commit', '--allow-empty', '-q', '-m', 'unrelated work']
        assert b4.git_run_command(gitdir, args)[0] == 0
    body, lser = _merge_base_series(sampledir)
    cmdargs = argparse.Namespace(
        mergebase=mergebase, guessbase=True, guessbranch=None, guessdays=21
    )
    base = b4.mbox.get_merge_base(gitdir, body, lser, cmdargs)
    assert _rev(gitdir, base) == _rev(gitdir, expected)


def test_shazam_merge_from_annotated_tag(sampledir: str, gitdir: str) -> None:
    """-M applies the series on the nearest annotated tag and merges it."""
    tag(gitdir, 'myproj-1.0')
    args = ['commit', '--allow-empty', '-q', '-m', 'unrelated work']
    assert b4.git_run_command(gitdir, args)[0] == 0
    mfile = os.path.join(sampledir, 'shazam-git1-just-series.mbox')
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        [
            '--no-stdin',
            '--no-interactive',
            '--offline-mode',
            'shazam',
            '-m',
            mfile,
            '-M',
        ]
    )
    with pytest.raises(SystemExit) as e:
        b4.mbox.main(cmdargs)
    assert e.value.code == 0
    # The merged side is the 4-patch series sitting directly on the tag.
    assert _rev(gitdir, 'HEAD^2~4') == _rev(gitdir, 'myproj-1.0')


def test_merge_base_default_hints_at_ignored_series_base(
    sampledir: str, gitdir: str, caplog: pytest.LogCaptureFixture
) -> None:
    body, lser = _merge_base_series(sampledir)
    cmdargs = argparse.Namespace(
        mergebase=None, guessbase=True, guessbranch=None, guessdays=21
    )
    with caplog.at_level(logging.INFO):
        b4.mbox.get_merge_base(gitdir, body, lser, cmdargs)
    assert 'ignoring series base-commit' in caplog.text
    assert '--merge-base _specified' in caplog.text


@pytest.mark.parametrize(
    'mergebase, body, guess',
    [
        pytest.param('_tag', None, None, id='tag-without-tags'),
        pytest.param(
            '_specified', 'No footer here.\n', None, id='specified-without-footer'
        ),
        # find_base() found commits but none of the series' blobs.
        pytest.param('_guess', None, ('HEAD', 4, 4), id='guess-no-blob-matches'),
    ],
)
def test_merge_base_marker_unavailable_is_fatal(
    sampledir: str,
    gitdir: str,
    mergebase: str,
    body: Optional[str],
    guess: Optional[tuple[str, int, int]],
) -> None:
    cover_body, lser = _merge_base_series(sampledir)
    cmdargs = argparse.Namespace(
        mergebase=mergebase, guessbase=True, guessbranch=None, guessdays=21
    )
    with (
        mock_patch.object(b4.LoreSeries, 'find_base', return_value=guess)
        if guess
        else contextlib.nullcontext(),
        pytest.raises(SystemExit) as e,
    ):
        b4.mbox.get_merge_base(gitdir, body or cover_body, lser, cmdargs)
    assert e.value.code == 1


@pytest.mark.parametrize(
    'subcmd,extra_args,expect_exit,expect_pw_msgids',
    [
        # Each case reaches a different _record_am_state() call site
        pytest.param('am', ['-o', '.'], None, 4, id='am'),
        pytest.param('am', ['-o', '.', '-P', '2'], None, 1, id='am-cherrypick'),
        pytest.param('shazam', [], 0, 4, id='shazam'),
        pytest.param('shazam', ['-H'], 0, 4, id='shazam-H'),
    ],
)
@pytest.mark.parametrize(
    'cfg_val,cli_flags,expect_record',
    [
        pytest.param('yes', [], True, id='default'),
        pytest.param('yes', ['--no-thanks-record'], False, id='cli-no'),
        pytest.param('no', [], False, id='config-no'),
        pytest.param('no', ['--thanks-record'], True, id='cli-yes-overrides-no'),
    ],
)
def test_thanks_record_and_pw_review_state(
    sampledir: str,
    gitdir: str,
    subcmd: str,
    extra_args: List[str],
    expect_exit: Optional[int],
    expect_pw_msgids: int,
    cfg_val: str,
    cli_flags: List[str],
    expect_record: bool,
) -> None:
    """The thanks record follows the knob; the Patchwork update never does."""
    mfile = os.path.join(sampledir, 'shazam-git1-just-series.mbox')
    b4.MAIN_CONFIG['thanks-record'] = cfg_val
    b4.MAIN_CONFIG['pw-review-state'] = 'under-review'
    parser = b4.command.setup_parser()
    cmdargs = parser.parse_args(
        ['--no-stdin', '--no-interactive', '--offline-mode', subcmd, '-m', mfile]
        + extra_args
        + cli_flags
    )
    with mock_patch('b4.patchwork_set_state') as mock_pw:
        if expect_exit is not None:
            with pytest.raises(SystemExit) as e:
                b4.mbox.main(cmdargs)
            assert e.value.code == expect_exit
        else:
            b4.mbox.main(cmdargs)

    amfiles = [f for f in os.listdir(b4.get_data_dir()) if f.endswith('.am')]
    assert len(amfiles) == (1 if expect_record else 0)
    mock_pw.assert_called_once()
    msgids, state = mock_pw.call_args[0]
    assert len(msgids) == expect_pw_msgids
    assert state == 'under-review'


def _make_three_patch_series() -> b4.LoreSeries:
    """Build a 3-patch series whose cover letter has an inline diff."""
    cover = make_msg(
        'cover@example.com',
        '[PATCH 0/3] Series',
        body='Range-diff:\n' + MINIMAL_DIFF,
    )
    lmbx = b4.LoreMailbox()
    lmbx.add_message(cover)
    for num, name in enumerate(('First', 'Second', 'Third'), 1):
        lmbx.add_message(
            make_msg(
                f'p{num}@example.com',
                f'[PATCH {num}/3] {name}',
                body=MINIMAL_DIFF,
                in_reply_to='cover@example.com',
            )
        )
    lser = lmbx.get_series(codereview_trailers=False)
    assert lser is not None
    assert lser.patches[0] is not None
    # A range-diff in the cover letter can look like a patch
    lser.patches[0].has_diff = True
    return lser


@pytest.mark.parametrize(
    'cherrypick,missing,expected',
    [
        pytest.param(None, None, ['p1', 'p2', 'p3'], id='all'),
        pytest.param([1, 3], None, ['p1', 'p3'], id='cherrypick'),
        pytest.param(None, 2, ['p1', 'p3'], id='missing-slot'),
        pytest.param([2], 2, [], id='cherrypick-missing-slot'),
    ],
)
def test_applied_patches(
    cherrypick: Optional[List[int]], missing: Optional[int], expected: List[str]
) -> None:
    """Only applied patches count, and never the cover letter in slot 0.

    The thanks record and the Patchwork update both use this list, so
    this pins the patch set for both of them.
    """
    lser = _make_three_patch_series()
    if missing is not None:
        lser.patches[missing] = None
    applied = b4.mbox._applied_patches(lser, cherrypick)
    assert [pmsg.msgid for pmsg in applied] == [f'{m}@example.com' for m in expected]


@pytest.mark.parametrize(
    'cherrypick,expected',
    [
        pytest.param(None, False, id='no-cherrypick'),
        pytest.param([1, 2, 3], False, id='cherrypick-all'),
        pytest.param([1, 3], True, id='cherrypick-some'),
    ],
)
def test_thanks_record_am_cherrypick(
    cherrypick: Optional[List[int]], expected: bool
) -> None:
    """The thanks record marks a subset only when patches were left out.

    "b4 ty" turns the flag into "(subset)" in the subject and a line in
    the body, which would be wrong after "-P 1-" picked every patch.
    """
    lser = _make_three_patch_series()
    applied = b4.mbox._applied_patches(lser, cherrypick)
    b4.mbox.thanks_record_am(lser, applied)
    datadir = b4.get_data_dir()
    (amfile,) = [f for f in os.listdir(datadir) if f.endswith('.am')]
    with open(os.path.join(datadir, amfile), encoding='utf-8') as fh:
        assert json.load(fh)['cherrypick'] is expected


def _write_box(path: Path, kind: str, msgs: List[EmailMessage]) -> str:
    """Save *msgs* to a new Maildir or mbox at *path*."""
    box = mailbox.Maildir(path) if kind == 'maildir' else mailbox.mbox(path)
    for msg in msgs:
        box.add(msg)
    box.close()
    return str(path)


def _box_bodies(path: str) -> dict[Optional[str], str]:
    return {
        b4.LoreMessage.get_clean_msgid(msg): b4.LoreMessage.get_payload(msg)[0]
        for msg in b4.get_msgs_from_mailbox_or_maildir(path)
    }


@pytest.mark.parametrize('kind', ['maildir', 'mbox'])
def test_get_msgs_from_mailbox_or_maildir(tmp_path: Path, kind: str) -> None:
    """Messages come back parsed with b4's policy from either kind of box,
    because the rest of b4 relies on the policy's header handling."""
    path = _write_box(
        tmp_path / 'box', kind, [make_msg('a@x', 'one'), make_msg('b@x', 'two')]
    )

    msgs = b4.get_msgs_from_mailbox_or_maildir(path)

    assert all(msg.policy is b4.emlpolicy for msg in msgs)
    assert _box_bodies(path) == {'a@x': 'Hello\n', 'b@x': 'Hello\n'}


def test_save_msgs_as_mbox_skips_msgids_already_in_maildir(tmp_path: Path) -> None:
    """With filterdupes, a message already in the Maildir is not saved twice."""
    path = _write_box(tmp_path / 'md', 'maildir', [make_msg('a@x', 'one')])

    added = b4.mbox.save_msgs_as_mbox(
        path, [make_msg('a@x', 'one'), make_msg('b@x', 'two')], filterdupes=True
    )

    assert added == 1
    assert set(_box_bodies(path)) == {'a@x', 'b@x'}


@pytest.mark.parametrize('kind', ['maildir', 'mbox'])
def test_refetch_replaces_messages_with_lore_copies(tmp_path: Path, kind: str) -> None:
    """refetch swaps each saved message for lore's copy of it, and keeps
    the ones lore does not know."""
    path = _write_box(
        tmp_path / 'box',
        kind,
        [
            make_msg('a@x', 'one', body='stale\n'),
            make_msg('gone@x', 'two', body='kept\n'),
        ],
    )
    fresh = make_msg('a@x', 'one', body='fresh\n')

    def _thread(msgid: str, **_kw: object) -> Optional[List[EmailMessage]]:
        return [fresh] if msgid == 'a@x' else None

    with mock_patch('b4.get_pi_thread_by_msgid', side_effect=_thread):
        b4.mbox.refetch(path)

    assert _box_bodies(path) == {'a@x': 'fresh\n', 'gone@x': 'kept\n'}
