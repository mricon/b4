#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2024 by the Linux Foundation
#
"""Tests for ``b4 review show-info``."""

import contextlib
import json
import logging
from typing import Any, Dict, Optional
from unittest.mock import patch as mock_patch

import pytest

from b4.review._review import (
    get_review_info,
    list_review_branches,
    show_review_info,
)

from .helpers.tracking import create_review_branch

# ---------------------------------------------------------------------------
# TestGetReviewInfo
# ---------------------------------------------------------------------------


class TestGetReviewInfo:
    def test_basic_info(self, gitdir: str) -> None:
        branch = create_review_branch(
            gitdir, 'basic-change-id', subject='Basic test series', status='reviewing'
        )
        info = get_review_info(gitdir, branch)

        assert info['branch'] == branch
        assert info['change-id'] == 'basic-change-id'
        assert info['status'] == 'reviewing'
        assert info['subject'] == 'Basic test series'
        assert info['revision'] == 1
        assert info['complete'] is True
        assert info['num-prereqs'] == 0
        assert info['base-commit'] is not None
        assert info['first-patch-commit'] is not None

    def test_sender_format(self, gitdir: str) -> None:
        branch = create_review_branch(
            gitdir,
            'sender-test',
            sender_name='Alice Author',
            sender_email='alice@example.com',
        )
        info = get_review_info(gitdir, branch)
        assert info['sender'] == 'Alice Author <alice@example.com>'

    def test_commit_keys(self, gitdir: str) -> None:
        """Scripts get the subject of every patch commit, keyed by commit."""
        branch = create_review_branch(gitdir, 'commit-keys-test', num_real_commits=3)
        info = get_review_info(gitdir, branch)

        assert info['num-patches'] == 3
        # One commit-<short sha> key per patch, in series order
        assert [v for k, v in info.items() if k.startswith('commit-')] == [
            f'patch {i}: do thing {i}' for i in (1, 2, 3)
        ]


# ---------------------------------------------------------------------------
# TestShowReviewInfo
# ---------------------------------------------------------------------------


class TestShowReviewInfo:
    @pytest.mark.parametrize(
        'spec',
        [
            pytest.param('b4/review/show-all-test:_all', id='explicit-all'),
            pytest.param('b4/review/show-all-test', id='branch-alone-means-all'),
        ],
    )
    def test_all_keys(
        self, gitdir: str, capsys: pytest.CaptureFixture[str], spec: str
    ) -> None:
        """Asking for _all, or naming just the branch, prints every key."""
        create_review_branch(gitdir, 'show-all-test', subject='All keys test')
        show_review_info(spec)
        lines = capsys.readouterr().out.splitlines()
        assert 'branch: b4/review/show-all-test' in lines
        assert 'change-id: show-all-test' in lines
        assert 'subject: All keys test' in lines

    @pytest.mark.parametrize(
        'spec',
        [
            pytest.param('b4/review/single-key-test:status', id='full-branch'),
            pytest.param('single-key-test:status', id='shorthand'),
        ],
    )
    def test_single_key(
        self, gitdir: str, capsys: pytest.CaptureFixture[str], spec: str
    ) -> None:
        """A single key prints only its value, and the b4/review/ prefix
        may be left out of the branch name."""
        create_review_branch(gitdir, 'single-key-test', status='applied')
        show_review_info(spec)
        assert capsys.readouterr().out == 'applied\n'

    @pytest.mark.parametrize(
        'spec',
        [
            pytest.param('nonexistent-branch:status', id='branch-not-found'),
            pytest.param('master:status', id='not-review-branch'),
        ],
    )
    def test_bad_branch_exits(self, gitdir: str, spec: str) -> None:
        """Only an existing review branch can be described."""
        with pytest.raises(SystemExit) as exc:
            show_review_info(spec)
        assert exc.value.code == 1

    def test_json_output(self, gitdir: str, capsys: pytest.CaptureFixture[str]) -> None:
        create_review_branch(gitdir, 'json-test', subject='JSON output test')
        show_review_info('b4/review/json-test:_all', as_json=True)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data['change-id'] == 'json-test'
        assert data['subject'] == 'JSON output test'


# ---------------------------------------------------------------------------
# TestListReviewBranches
# ---------------------------------------------------------------------------


class TestListReviewBranches:
    def test_list_multiple(
        self, gitdir: str, capsys: pytest.CaptureFixture[str]
    ) -> None:
        create_review_branch(gitdir, 'list-alpha', subject='Alpha series')
        create_review_branch(gitdir, 'list-bravo', subject='Bravo series')
        list_review_branches()
        out = capsys.readouterr().out
        assert 'list-alpha' in out
        assert 'list-bravo' in out

    def test_list_empty(
        self,
        gitdir: str,
        capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """With no review branches the user is told so on the log, and
        stdout stays empty for scripts."""
        with caplog.at_level(logging.INFO, logger='b4'):
            list_review_branches()
        assert capsys.readouterr().out == ''
        assert 'No review branches found' in caplog.messages

    def test_list_json(self, gitdir: str, capsys: pytest.CaptureFixture[str]) -> None:
        create_review_branch(gitdir, 'json-alpha', subject='Alpha JSON')
        create_review_branch(gitdir, 'json-bravo', subject='Bravo JSON')
        list_review_branches(as_json=True)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert isinstance(data, list)
        assert len(data) == 2
        change_ids = {d['change-id'] for d in data}
        assert 'json-alpha' in change_ids
        assert 'json-bravo' in change_ids


# ---------------------------------------------------------------------------
# TestTargetBranchInInfo
# ---------------------------------------------------------------------------


class TestTargetBranchInInfo:
    @pytest.mark.parametrize(
        'series_extra,default,expected',
        [
            # The per-series target wins
            pytest.param(
                {'target-branch': 'sound/for-next'},
                None,
                'sound/for-next',
                id='per-series',
            ),
            # No per-series target + single config value = fallback shown
            pytest.param(
                None, 'regulator/for-next', 'regulator/for-next', id='fallback'
            ),
            pytest.param(None, None, None, id='none'),
        ],
    )
    def test_target_branch_in_info(
        self,
        gitdir: str,
        series_extra: Optional[Dict[str, Any]],
        default: Optional[str],
        expected: Optional[str],
    ) -> None:
        """show-info reports where the series is meant to go."""
        branch = create_review_branch(
            gitdir,
            'target-info-test',
            subject='Target info test',
            series_extra=series_extra,
        )
        # Without a default the real config lookup runs, which has none
        fallback = (
            mock_patch(
                'b4.review.tracking.get_review_target_branch_default',
                return_value=default,
            )
            if default
            else contextlib.nullcontext()
        )
        with fallback:
            info = get_review_info(gitdir, branch)
        assert info['target-branch'] == expected
