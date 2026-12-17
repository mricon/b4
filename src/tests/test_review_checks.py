import datetime
import importlib.util
import json
import os
from email.message import EmailMessage
from typing import Any, Dict, List, Optional, Tuple, cast
from unittest import mock

import pytest
import requests

import liblore
from b4.review import checks

from .helpers.mail import make_msg

# TestCheckWorkerCancellation imports CheckRunnerMixin from the textual-backed
# review_tui._common; skip it when textual is absent (no-tui install) rather
# than error at call time.
requires_textual = pytest.mark.skipif(
    importlib.util.find_spec('textual') is None,
    reason='requires the [tui] extra (textual)',
)

# ---------------------------------------------------------------------------
# SQLite cache: store / retrieve / delete / cleanup
# ---------------------------------------------------------------------------


class TestCacheDb:
    """Tests for the CI check cache database."""

    def test_store_and_retrieve(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = checks.get_db()
        results = [
            {
                'tool': 'lint',
                'status': 'pass',
                'summary': 'ok',
                'url': '',
                'details': '',
            },
            {
                'tool': 'build',
                'status': 'fail',
                'summary': 'broken',
                'url': 'https://ci.example.com',
                'details': 'error on line 5',
            },
        ]
        checks.store_results(conn, 'msg1@example', results)
        cached = checks.get_cached_results(conn, ['msg1@example'])
        assert 'msg1@example' in cached
        assert len(cached['msg1@example']) == 2
        tools = {r['tool'] for r in cached['msg1@example']}
        assert tools == {'lint', 'build'}
        conn.close()

    @pytest.mark.parametrize(
        'msgids',
        [
            pytest.param(['nonexistent@example'], id='unknown-msgid'),
            pytest.param([], id='empty-list'),
        ],
    )
    def test_retrieve_empty(
        self, tmp_path: pytest.TempPathFactory, msgids: List[str]
    ) -> None:
        conn = checks.get_db()
        cached = checks.get_cached_results(conn, msgids)
        assert cached == {}
        conn.close()

    def test_store_replaces_existing(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = checks.get_db()
        checks.store_results(
            conn, 'msg@ex', [{'tool': 'lint', 'status': 'pass', 'summary': 'v1'}]
        )
        checks.store_results(
            conn, 'msg@ex', [{'tool': 'lint', 'status': 'fail', 'summary': 'v2'}]
        )
        cached = checks.get_cached_results(conn, ['msg@ex'])
        assert cached['msg@ex'][0]['status'] == 'fail'
        assert cached['msg@ex'][0]['summary'] == 'v2'
        conn.close()

    def test_delete_results(self, tmp_path: pytest.TempPathFactory) -> None:
        """Only the named message-ids lose their cached results, and an
        empty list deletes nothing rather than building bad SQL."""
        conn = checks.get_db()
        checks.store_results(conn, 'a@ex', [{'tool': 't1', 'status': 'pass'}])
        checks.store_results(conn, 'b@ex', [{'tool': 't1', 'status': 'pass'}])
        checks.delete_results(conn, [])
        assert set(checks.get_cached_results(conn, ['a@ex', 'b@ex'])) == {
            'a@ex',
            'b@ex',
        }
        checks.delete_results(conn, ['a@ex'])
        cached = checks.get_cached_results(conn, ['a@ex', 'b@ex'])
        assert set(cached) == {'b@ex'}
        conn.close()

    def test_cleanup_old(self, tmp_path: pytest.TempPathFactory) -> None:
        conn = checks.get_db()
        checks.store_results(conn, 'recent@ex', [{'tool': 't', 'status': 'pass'}])
        # Manually backdate one row
        old_date = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=200)
        ).isoformat()
        conn.execute(
            'INSERT OR REPLACE INTO check_results'
            ' (msgid, tool, status, checked_at)'
            ' VALUES (?, ?, ?, ?)',
            ('old@ex', 't', 'pass', old_date),
        )
        conn.commit()
        deleted = checks.cleanup_old(conn, max_days=180)
        assert deleted == 1
        cached = checks.get_cached_results(conn, ['recent@ex', 'old@ex'])
        assert 'recent@ex' in cached
        assert 'old@ex' not in cached
        conn.close()


# ---------------------------------------------------------------------------
# parse_cmd
# ---------------------------------------------------------------------------


class TestParseCmd:
    """Tests for parse_cmd shell splitting."""

    @pytest.mark.parametrize(
        'cmd,expected',
        [
            pytest.param('/usr/bin/check', ['/usr/bin/check'], id='simple'),
            pytest.param(
                'check --verbose -q', ['check', '--verbose', '-q'], id='with-args'
            ),
            pytest.param(
                'check "hello world"', ['check', 'hello world'], id='quoted-arg'
            ),
            pytest.param(
                "check 'hello world'", ['check', 'hello world'], id='single-quotes'
            ),
        ],
    )
    def test_parse_cmd(self, cmd: str, expected: List[str]) -> None:
        assert checks.parse_cmd(cmd) == expected


# ---------------------------------------------------------------------------
# _run_builtin_checkpatch output parsing
# ---------------------------------------------------------------------------


class TestBuiltinCheckpatch:
    """Tests for _run_builtin_checkpatch output parsing."""

    def _run(
        self,
        stdout: str,
        stderr: str = '',
        ecode: int = 0,
        topdir: str = '/fake',
        bdata: bytes = b'',
    ) -> List[Dict[str, str]]:
        msg = make_msg('abc@example.com', 'test patch')
        with (
            mock.patch('os.access', return_value=True),
            mock.patch(
                'b4._run_command',
                return_value=(
                    ecode,
                    stdout.encode() if stdout else b'',
                    stderr.encode() if stderr else b'',
                ),
            ),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=bdata),
        ):
            return checks._run_builtin_checkpatch(msg, topdir)

    @pytest.mark.parametrize(
        'stdout,ecode,status,summary',
        [
            pytest.param('', 0, 'pass', 'passed all checks', id='clean-pass'),
            pytest.param(
                'ERROR: trailing whitespace\n', 0, 'fail', '1 error', id='error-lines'
            ),
            pytest.param(
                'WARNING: missing Signed-off-by\n',
                0,
                'warn',
                '1 warning',
                id='warning-lines',
            ),
            pytest.param(
                'CHECK: braces not needed\n',
                0,
                'warn',
                '1 warning',
                id='check-is-a-warning',
            ),
            pytest.param(
                'ERROR: bad thing\nWARNING: mild thing\nWARNING: another\n',
                0,
                'fail',
                '1 error, 2 warnings',
                id='errors-outrank-warnings',
            ),
            pytest.param(
                '', 1, 'fail', 'exited with error code 1', id='nonzero-exit-no-output'
            ),
        ],
    )
    def test_status_and_summary(
        self,
        stdout: str,
        ecode: int,
        status: str,
        summary: str,
    ) -> None:
        """checkpatch output becomes one result whose status is the worst
        finding and whose summary counts errors and warnings."""
        results = self._run(stdout, ecode=ecode)
        assert len(results) == 1
        assert results[0]['tool'] == 'checkpatch'
        assert results[0]['status'] == status
        assert results[0]['summary'] == summary

    def test_continuation_lines(self) -> None:
        """A line without a severity tag belongs to the finding above it,
        joined as one sentence: its indentation is layout, not content."""
        output = 'WARNING: first part\n  continuation of warning\n'
        results = self._run(output)
        findings = json.loads(results[0]['details'])
        assert [f['description'] for f in findings] == [
            'WARNING: first part continuation of warning'
        ]

    def test_not_executable(self) -> None:
        msg = make_msg('abc@example.com', 'test patch')
        with mock.patch('os.access', return_value=False):
            results = checks._run_builtin_checkpatch(msg, '/fake')
        assert results[0]['status'] == 'fail'
        assert results[0]['summary'] == 'checkpatch.pl not found or not executable'

    def test_dash_prefix_stripped(self) -> None:
        results = self._run('-:42: WARNING: something bad\n')
        findings = json.loads(results[0]['details'])
        # The "-:" stdin marker is noise to a reviewer; the line number stays
        assert findings[0]['description'] == '42: WARNING: something bad'

    # A small patch email whose line numbers checkpatch would reference:
    #   1 From, 2 Subject, 3 blank, 4 long commit-log line, 5 blank,
    #   6 Signed-off-by, 7 "---", ... diff begins below.
    _SAMPLE_PATCH = (
        'From: Dev <dev@example.com>\n'
        'Subject: [PATCH] foo: do a thing\n'
        '\n'
        'This commit log line is intentionally quite long and well over limits.\n'
        '\n'
        'Signed-off-by: Dev <dev@example.com>\n'
        '---\n'
        ' foo/bar.c | 2 +-\n'
        ' 1 file changed, 1 insertion(+), 1 deletion(-)\n'
        '\n'
        'diff --git a/foo/bar.c b/foo/bar.c\n'
        'index 1111111..2222222 100644\n'
        '--- a/foo/bar.c\n'
        '+++ b/foo/bar.c\n'
        '@@ -1,3 +1,3 @@\n'
        '-old line\n'
        '+new line with trailing whitespace   \n'
    )

    def test_commit_log_finding_gets_srcline(self) -> None:
        out = '-:4: WARNING: Possible unwrapped commit description\n'
        results = self._run(out, bdata=self._SAMPLE_PATCH.encode())
        findings = json.loads(results[0]['details'])
        assert findings[0]['srcline'] == (
            'This commit log line is intentionally quite long and well over limits.'
        )

    @pytest.mark.parametrize(
        'out',
        [
            # A complaint pointing into the diff is left alone -- the reviewer
            # can already see that line in the patch view.
            pytest.param('-:17: ERROR: trailing whitespace\n', id='diff-finding'),
            # A finding with no "-:N:" prefix can't be located, so no srcline.
            pytest.param('WARNING: missing Signed-off-by\n', id='no-line-number'),
        ],
    )
    def test_no_srcline(self, out: str) -> None:
        results = self._run(out, bdata=self._SAMPLE_PATCH.encode())
        findings = json.loads(results[0]['details'])
        assert 'srcline' not in findings[0]


class TestFindCommitLogEnd:
    """Tests for the commit-log boundary helper."""

    @pytest.mark.parametrize(
        'lines',
        [
            pytest.param(
                ['From: x', '', 'body', '---', 'diff --git a b'], id='scissors-wins'
            ),
            pytest.param(
                ['From: x', '', 'body', 'diff --git a b'], id='diff-without-scissors'
            ),
            pytest.param(['just', 'commit', 'message'], id='no-diff-at-all'),
        ],
    )
    def test_commit_log_end(self, lines: List[str]) -> None:
        assert checks._find_commit_log_end(lines) == 4


# ---------------------------------------------------------------------------
# _run_external_cmd JSON protocol
# ---------------------------------------------------------------------------


class TestRunExternalCmd:
    """Tests for _run_external_cmd JSON parsing."""

    def _run(
        self, stdout: str, stderr: str = '', ecode: int = 0
    ) -> List[Dict[str, str]]:
        msg = make_msg('abc@example.com', 'test patch')
        with (
            mock.patch(
                'b4._run_command',
                return_value=(
                    ecode,
                    stdout.encode() if stdout else b'',
                    stderr.encode() if stderr else b'',
                ),
            ),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
        ):
            return checks._run_external_cmd(['mycheck'], msg, '/fake')

    @staticmethod
    def _result(
        tool: str = 'ci', status: str = 'pass', summary: str = ''
    ) -> Dict[str, str]:
        """A normalised result with the optional fields left empty."""
        return {
            'tool': tool,
            'status': status,
            'summary': summary,
            'url': '',
            'details': '',
        }

    @pytest.mark.parametrize(
        'data,expected',
        [
            pytest.param(
                [{'tool': 'ci', 'status': 'pass', 'summary': 'ok'}],
                [('ci', 'pass', 'ok')],
                id='array',
            ),
            pytest.param(
                {'tool': 'ci', 'status': 'warn', 'summary': 'hmm'},
                [('ci', 'warn', 'hmm')],
                id='single-object-is-wrapped',
            ),
            pytest.param(
                [{'tool': 'ci', 'status': 'banana'}],
                [('ci', 'fail', '')],
                id='unknown-status-is-fail',
            ),
            pytest.param(
                [{'status': 'pass'}],
                [('mycheck', 'pass', '')],
                id='missing-tool-uses-command-basename',
            ),
            pytest.param(
                [{'tool': 'ci', 'status': 'pass'}, 'garbage', 42],
                [('ci', 'pass', '')],
                id='non-dict-entries-skipped',
            ),
        ],
    )
    def test_json_is_normalised(
        self, data: Any, expected: List[Tuple[str, ...]]
    ) -> None:
        """Whatever shape of valid JSON a check prints, every result comes
        back with all five fields, a known status and a tool name."""
        results = self._run(json.dumps(data))
        assert results == [self._result(*row) for row in expected]

    def test_invalid_json(self) -> None:
        results = self._run('not json at all')
        assert len(results) == 1
        assert results[0]['status'] == 'fail'
        assert results[0]['summary'].startswith('invalid JSON output: ')
        assert results[0]['details'] == 'not json at all'

    def test_empty_output_zero_exit(self) -> None:
        results = self._run('')
        assert results == []

    def test_empty_output_nonzero_exit(self) -> None:
        results = self._run('', stderr='something broke', ecode=1)
        assert results == [
            {
                'tool': 'mycheck',
                'status': 'fail',
                'summary': 'exited with error code 1',
                'details': 'something broke',
            }
        ]

    def test_extra_env_set_during_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv('B4_TRACKING_FILE', raising=False)
        captured_env: Dict[str, str] = {}

        def fake_run(cmdargs: Any, stdin: Any = None, rundir: Any = None) -> Any:
            captured_env['B4_TRACKING_FILE'] = os.environ.get('B4_TRACKING_FILE', '')
            return (0, b'[]', b'')

        msg = make_msg('abc@example.com', 'test patch')
        with (
            mock.patch('b4._run_command', side_effect=fake_run),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
        ):
            checks._run_external_cmd(
                ['mycheck'],
                msg,
                '/fake',
                extra_env={'B4_TRACKING_FILE': '/tmp/test.json'},
            )
        assert captured_env['B4_TRACKING_FILE'] == '/tmp/test.json'
        # Env var should be cleaned up after the call
        assert 'B4_TRACKING_FILE' not in os.environ

    def test_extra_env_restored_on_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A check that blows up must not leave its environment behind."""
        msg = make_msg('abc@example.com', 'test patch')
        monkeypatch.setenv('B4_TRACKING_FILE', 'original')
        with (
            mock.patch('b4._run_command', side_effect=RuntimeError('boom')),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
            pytest.raises(RuntimeError, match='boom'),
        ):
            checks._run_external_cmd(
                ['mycheck'],
                msg,
                '/fake',
                extra_env={'B4_TRACKING_FILE': '/tmp/new.json'},
            )
        assert os.environ.get('B4_TRACKING_FILE') == 'original'


# ---------------------------------------------------------------------------
# _run_builtin_patchwork aggregation
# ---------------------------------------------------------------------------


class TestBuiltinPatchwork:
    """Tests for _run_builtin_patchwork status aggregation."""

    def _run(self, pw_checks: List[Dict[str, Any]]) -> List[Dict[str, str]]:
        msg = make_msg('test@example.com', 'test patch')
        with (
            mock.patch(
                'b4.LoreMessage.get_patchwork_data_by_msgid', return_value={'id': 42}
            ),
            mock.patch('b4.review.pw_fetch_checks', return_value=pw_checks),
        ):
            return checks._run_builtin_patchwork(msg, 'proj', 'https://pw.example.com')

    @pytest.mark.parametrize(
        'pw_states,expected_status',
        [
            pytest.param(['success', 'success'], 'pass', id='all-success'),
            pytest.param(['success', 'fail'], 'fail', id='worst-case-fail'),
            pytest.param(['pending'], 'warn', id='pending-is-warn'),
            pytest.param(['warning'], 'warn', id='warning-is-warn'),
        ],
    )
    def test_status_aggregation(
        self, pw_states: List[str], expected_status: str
    ) -> None:
        pw = [
            {'state': state, 'context': f'ctx{i}', 'description': 'd', 'url': ''}
            for i, state in enumerate(pw_states)
        ]
        results = self._run(pw)
        assert len(results) == 1
        assert results[0]['tool'] == 'patchwork'
        assert results[0]['status'] == expected_status

    def test_details_are_json(self) -> None:
        pw = [
            {
                'state': 'success',
                'context': 'build',
                'description': 'ok',
                'url': 'http://x',
            },
        ]
        results = self._run(pw)
        details = json.loads(results[0]['details'])
        assert isinstance(details, list)
        assert details[0]['context'] == 'build'

    def test_no_msgid_returns_empty(self) -> None:
        msg = make_msg(None, 'test')
        result = checks._run_builtin_patchwork(msg, 'proj', 'https://pw.example.com')
        assert result == []

    def test_lookup_failure_returns_empty(self) -> None:
        msg = make_msg('abc@example.com', 'test patch')
        with mock.patch(
            'b4.LoreMessage.get_patchwork_data_by_msgid',
            side_effect=LookupError('not found'),
        ):
            result = checks._run_builtin_patchwork(
                msg, 'proj', 'https://pw.example.com'
            )
        assert result == []


# ---------------------------------------------------------------------------
# High-level runners
# ---------------------------------------------------------------------------


class TestRunners:
    """Tests for run_perpatch_checks and run_series_checks."""

    def test_perpatch_dispatches_external(self) -> None:
        msg = make_msg('abc@example.com', 'test patch')
        data = json.dumps([{'tool': 'ci', 'status': 'pass', 'summary': 'ok'}])
        with (
            mock.patch('b4._run_command', return_value=(0, data.encode(), b'')),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
        ):
            results = checks.run_perpatch_checks([('m1@ex', msg)], ['mycheck'], '/fake')
        assert 'm1@ex' in results
        assert results['m1@ex'][0]['tool'] == 'ci'

    def test_series_dispatches_external(self) -> None:
        msg = make_msg('abc@example.com', 'test patch')
        data = json.dumps([{'tool': 'series-ci', 'status': 'warn'}])
        with (
            mock.patch('b4._run_command', return_value=(0, data.encode(), b'')),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
        ):
            results = checks.run_series_checks(('cover@ex', msg), ['mycheck'], '/fake')
        assert len(results) == 1
        assert results[0]['tool'] == 'series-ci'

    @staticmethod
    def _perpatch(msg: EmailMessage) -> List[Dict[str, str]]:
        return checks.run_perpatch_checks([('m1@ex', msg)], ['badcmd --flag'], '/fake')[
            'm1@ex'
        ]

    @staticmethod
    def _series(msg: EmailMessage) -> List[Dict[str, str]]:
        return checks.run_series_checks(('cover@ex', msg), ['badcmd --flag'], '/fake')

    @pytest.mark.parametrize('runner', ['_perpatch', '_series'])
    def test_exception_becomes_a_failed_result(self, runner: str) -> None:
        """One broken check command must show up as a failure of that
        command, not abort the whole run."""
        msg = make_msg('abc@example.com', 'test patch')
        with (
            mock.patch('b4._run_command', side_effect=RuntimeError('boom')),
            mock.patch('b4.LoreMessage.get_msg_as_bytes', return_value=b''),
        ):
            results = getattr(self, runner)(msg)
        assert results == [{'tool': 'badcmd', 'status': 'fail', 'summary': 'boom'}]

    @pytest.mark.parametrize(
        'cmd,config,pwkey,expected',
        [
            pytest.param(
                '_builtin_checkpatch', {}, '', ['checkpatch'], id='checkpatch'
            ),
            pytest.param(
                '_builtin_patchwork', {}, 'key', ['patchwork'], id='patchwork'
            ),
            pytest.param(
                '_builtin_patchwork', {}, '', [], id='patchwork-without-pw-config'
            ),
            pytest.param(
                '_builtin_sashiko',
                {'sashiko-url': 'https://sashiko.dev'},
                '',
                ['sashiko'],
                id='sashiko',
            ),
            pytest.param('_builtin_sashiko', {}, '', [], id='sashiko-without-url'),
        ],
    )
    def test_dispatch_routes_builtins(
        self, cmd: str, config: Dict[str, Any], pwkey: str, expected: List[str]
    ) -> None:
        """Each _builtin_ name reaches its own runner, and a builtin whose
        service is not configured is silently skipped instead of failing."""
        msg = make_msg('abc@example.com', 'test patch')
        with (
            mock.patch('b4.get_main_config', return_value=config),
            mock.patch.object(
                checks,
                '_run_builtin_checkpatch',
                return_value=[{'tool': 'checkpatch'}],
            ),
            mock.patch.object(
                checks, '_run_builtin_patchwork', return_value=[{'tool': 'patchwork'}]
            ),
            mock.patch.object(
                checks, '_run_builtin_sashiko', return_value=[{'tool': 'sashiko'}]
            ),
        ):
            results = checks._dispatch_cmd(
                cmd, msg, '/fake', pwkey=pwkey, pwurl='https://pw.example.com'
            )
        assert [r['tool'] for r in results] == expected


# ---------------------------------------------------------------------------
# Sashiko AI review integration
# ---------------------------------------------------------------------------

# Sample patchset response matching the real sashiko API format.
_SASHIKO_PATCHSET: Dict[str, Any] = {
    'id': 93,
    'message_id': 'cover@example.com',
    'subject': '[PATCH 0/3] Example series',
    'status': 'Reviewed',
    'author': 'Test Author <test@example.com>',
    'patches': [
        {
            'id': 1,
            'message_id': 'patch1@example.com',
            'part_index': 1,
            'subject': '[PATCH 1/3] First patch',
            'status': 'applied',
        },
        {
            'id': 2,
            'message_id': 'patch2@example.com',
            'part_index': 2,
            'subject': '[PATCH 2/3] Second patch',
            'status': 'applied',
        },
        {
            'id': 3,
            'message_id': 'patch3@example.com',
            'part_index': 3,
            'subject': '[PATCH 3/3] Third patch',
            'status': 'applied',
        },
    ],
    'reviews': [
        {
            'id': 100,
            'patch_id': 1,
            'status': 'Reviewed',
            'result': 'Review completed successfully.',
            'summary': '',
            'inline_review': 'looks good',
            'output': json.dumps(
                {
                    'findings': [
                        {'severity': 'Low', 'problem': 'Minor style issue'},
                    ],
                }
            ),
        },
        {
            'id': 101,
            'patch_id': 2,
            'status': 'Reviewed',
            'result': 'Review completed successfully.',
            'summary': '',
            'inline_review': 'has issues',
            'output': json.dumps(
                {
                    'findings': [
                        {
                            'severity': 'Critical',
                            'problem': 'Use-after-free',
                            'severity_explanation': 'Add proper locking',
                        },
                        {'severity': 'High', 'problem': 'Missing error check'},
                    ],
                }
            ),
        },
        {
            'id': 102,
            'patch_id': 3,
            'status': 'Skipped',
            'result': 'Skipped: touches only ignored files',
            'summary': '',
            'inline_review': '',
            'output': '',
        },
    ],
}


class TestSashikoCache:
    """Tests for sashiko in-process patchset cache."""

    def setup_method(self) -> None:
        checks.clear_sashiko_cache()

    def teardown_method(self) -> None:
        checks.clear_sashiko_cache()

    def test_fetch_caches_all_msgids(self) -> None:
        resp = mock.Mock()
        resp.status_code = 200
        resp.json.return_value = _SASHIKO_PATCHSET

        session = mock.Mock()
        session.get.return_value = resp

        with mock.patch('b4.get_requests_session', return_value=session):
            data = checks._fetch_sashiko_patchset(
                'cover@example.com', 'https://sashiko.dev'
            )

        assert data is not None
        assert data['id'] == 93
        # All msgids should be cached
        assert 'cover@example.com' in checks._sashiko_patchset_cache
        assert 'patch1@example.com' in checks._sashiko_patchset_cache
        assert 'patch2@example.com' in checks._sashiko_patchset_cache
        assert 'patch3@example.com' in checks._sashiko_patchset_cache
        # Second call should use cache, not network
        session.get.reset_mock()
        data2 = checks._fetch_sashiko_patchset(
            'patch2@example.com', 'https://sashiko.dev'
        )
        session.get.assert_not_called()
        assert data2 is not None
        assert data2['id'] == 93

    @pytest.mark.parametrize(
        'get_config',
        [
            pytest.param({'return_value': mock.Mock(status_code=404)}, id='404'),
            pytest.param(
                {'side_effect': requests.ConnectionError('offline')},
                id='network-error',
            ),
        ],
    )
    def test_fetch_failure_caches_none(self, get_config: Dict[str, Any]) -> None:
        session = mock.Mock()
        session.get.configure_mock(**get_config)

        with mock.patch('b4.get_requests_session', return_value=session):
            data = checks._fetch_sashiko_patchset(
                'unknown@example.com', 'https://sashiko.dev'
            )

        assert data is None
        assert checks._sashiko_patchset_cache['unknown@example.com'] is None


class TestParseSashikoFindings:
    """Tests for _parse_sashiko_findings."""

    @pytest.mark.parametrize(
        'review',
        [
            pytest.param({'output': ''}, id='empty-output'),
            pytest.param({'output': None}, id='null-output'),
            pytest.param({}, id='no-output-key'),
            pytest.param({'output': 'not json'}, id='invalid-json'),
            pytest.param({'output': json.dumps({'fixes': []})}, id='no-findings-key'),
        ],
    )
    def test_unusable_output_yields_no_findings(self, review: Dict[str, Any]) -> None:
        assert checks._parse_sashiko_findings(review) == []

    @pytest.mark.parametrize(
        'severity,problem,status,state',
        [
            pytest.param('Critical', 'UAF bug', 'fail', 'critical', id='critical'),
            pytest.param('High', 'Missing check', 'fail', 'high', id='high'),
            pytest.param('Medium', 'Questionable logic', 'warn', 'medium', id='medium'),
            pytest.param('Low', 'Style issue', 'pass', 'low', id='low'),
        ],
    )
    def test_severity_mapping(
        self, severity: str, problem: str, status: str, state: str
    ) -> None:
        review = {
            'output': json.dumps(
                {'findings': [{'severity': severity, 'problem': problem}]}
            )
        }
        findings = checks._parse_sashiko_findings(review)
        assert len(findings) == 1
        assert findings[0]['status'] == status
        assert findings[0]['state'] == state
        assert findings[0]['context'] == f'sashiko/{state}'
        assert problem in findings[0]['description']

    @pytest.mark.parametrize(
        'finding,description',
        [
            pytest.param(
                {
                    'severity': 'High',
                    'problem': 'Bug',
                    'severity_explanation': 'This is dangerous',
                },
                'Bug \u2014 This is dangerous',
                id='severity-explanation-appended',
            ),
            # The old 'suggestion' field is no longer part of the schema and
            # must not be mistaken for severity_explanation.
            pytest.param(
                {'severity': 'High', 'problem': 'Bug', 'suggestion': 'Fix it'},
                'Bug',
                id='legacy-suggestion-ignored',
            ),
            # Old sashiko data used 'message' instead of 'problem'.
            pytest.param(
                {'severity': 'High', 'message': 'Old style bug'},
                'Old style bug',
                id='legacy-message-field',
            ),
        ],
    )
    def test_description(self, finding: Dict[str, Any], description: str) -> None:
        """The description a reviewer sees is built from the current schema
        and still understands data stored by older sashiko versions."""
        review = {'output': json.dumps({'findings': [finding]})}
        findings = checks._parse_sashiko_findings(review)
        assert [f['description'] for f in findings] == [description]

    def test_preexisting_finding_is_pass(self) -> None:
        review = {
            'output': json.dumps(
                {
                    'findings': [
                        {
                            'severity': 'Critical',
                            'problem': 'Pre-existing UAF',
                            'preexisting': True,
                        }
                    ],
                }
            )
        }
        findings = checks._parse_sashiko_findings(review)
        assert len(findings) == 1
        assert findings[0]['status'] == 'pass'
        assert findings[0]['preexisting'] is True
        assert '(pre-existing)' in findings[0]['description']

    def test_multiple_findings(self) -> None:
        """Every finding is kept, in order, with its own status."""
        review = {
            'output': json.dumps(
                {
                    'findings': [
                        {'severity': 'Critical', 'problem': 'bad'},
                        {'severity': 'Low', 'problem': 'minor'},
                    ],
                }
            )
        }
        findings = checks._parse_sashiko_findings(review)
        assert [(f['status'], f['description']) for f in findings] == [
            ('fail', 'bad'),
            ('pass', 'minor'),
        ]


def _finding(state: str, preexisting: bool = False) -> Dict[str, Any]:
    """A parsed sashiko finding of severity *state*."""
    status = {'critical': 'fail', 'high': 'fail', 'medium': 'warn'}.get(state, 'pass')
    return {
        'status': 'pass' if preexisting else status,
        'state': state,
        'description': '',
        'preexisting': preexisting,
    }


class TestSashikoFindingsSummary:
    """Tests for _sashiko_findings_summary."""

    @pytest.mark.parametrize(
        'findings,worst,summary',
        [
            pytest.param([], 'pass', 'No findings', id='no-findings'),
            pytest.param(
                [_finding('critical')], 'fail', '1 critical', id='single-critical'
            ),
            pytest.param(
                [_finding(s) for s in ('critical', 'high', 'medium', 'low')],
                'fail',
                '1 critical, 1 high, 1 medium, 1 low',
                id='mixed-severities',
            ),
            pytest.param(
                [_finding('low'), _finding('low')],
                'pass',
                '2 low',
                id='only-low-is-pass',
            ),
            # A series whose findings were all there before it should pass
            pytest.param(
                [_finding('critical', True), _finding('high', True)],
                'pass',
                'No new findings',
                id='all-preexisting',
            ),
            # Pre-existing findings are left out of the count string
            pytest.param(
                [_finding('critical'), _finding('critical', True)],
                'fail',
                '1 critical',
                id='preexisting-not-counted',
            ),
        ],
    )
    def test_summary(
        self, findings: List[Dict[str, Any]], worst: str, summary: str
    ) -> None:
        """The worst status and the count string only reflect findings the
        series introduced, matching sashiko's own statistics."""
        assert checks._sashiko_findings_summary(findings) == (worst, summary)


def _sashiko_reviewed(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """A finished review of patch 1 holding *findings*."""
    return [
        {
            'id': 100,
            'patch_id': 1,
            'status': 'Reviewed',
            'result': 'Review completed successfully.',
            'output': json.dumps({'findings': findings}),
        }
    ]


class TestRunBuiltinSashiko:
    """Tests for _run_builtin_sashiko end-to-end."""

    def setup_method(self) -> None:
        checks.clear_sashiko_cache()

    def teardown_method(self) -> None:
        checks.clear_sashiko_cache()

    def _prefill_cache(self, patchset: Optional[Dict[str, Any]] = None) -> None:
        """Pre-fill the cache so no HTTP calls are made."""
        ps = patchset if patchset is not None else _SASHIKO_PATCHSET
        for key in [
            'cover@example.com',
            'patch1@example.com',
            'patch2@example.com',
            'patch3@example.com',
        ]:
            checks._sashiko_patchset_cache[key] = ps

    def test_no_msgid_returns_empty(self) -> None:
        msg = make_msg(None, 'test')
        assert checks._run_builtin_sashiko(msg, 'https://sashiko.dev') == []

    def test_not_found_returns_empty(self) -> None:
        checks._sashiko_patchset_cache['unknown@ex'] = None
        msg = make_msg('unknown@ex', 'test patch')
        assert checks._run_builtin_sashiko(msg, 'https://sashiko.dev') == []

    def test_cover_letter_aggregates_all_findings(self) -> None:
        """The cover letter row sums up the findings of every patch."""
        self._prefill_cache()
        msg = make_msg('cover@example.com', 'test patch')
        results = checks._run_builtin_sashiko(msg, 'https://sashiko.dev')
        assert len(results) == 1
        assert results[0]['tool'] == 'sashiko'
        assert results[0]['status'] == 'fail'  # critical finding in patch 2
        assert results[0]['summary'] == '1 critical, 1 high, 1 low'
        assert results[0]['url'] == 'https://sashiko.dev/#/patchset/93'
        details = json.loads(results[0]['details'])
        assert len(details) == 3  # 1 low + 1 critical + 1 high

    @pytest.mark.parametrize(
        'msgid,status,summary',
        [
            pytest.param(
                'patch2@example.com',
                'fail',
                '1 critical, 1 high',
                id='patch-with-critical-finding',
            ),
            pytest.param(
                'patch1@example.com', 'pass', '1 low', id='patch-with-low-finding'
            ),
            pytest.param(
                'patch3@example.com',
                'pass',
                'Skipped: touches only ignored files',
                id='skipped-patch',
            ),
        ],
    )
    def test_patch_findings(self, msgid: str, status: str, summary: str) -> None:
        """Each patch row reports only the review of that patch."""
        self._prefill_cache()
        msg = make_msg(msgid, 'test patch')
        results = checks._run_builtin_sashiko(msg, 'https://sashiko.dev')
        assert results[0]['status'] == status
        assert results[0]['summary'] == summary

    @pytest.mark.parametrize(
        'ps_status,msgid,status,summary',
        [
            pytest.param(
                'Pending', 'patch1@example.com', 'warn', 'Review pending', id='pending'
            ),
            pytest.param(
                'In Review',
                'cover@example.com',
                'warn',
                'Review in review',
                id='in-review',
            ),
            pytest.param('Failed', 'cover@example.com', 'fail', 'Failed', id='failed'),
            pytest.param(
                'Failed To Apply',
                'cover@example.com',
                'fail',
                'Failed To Apply',
                id='failed-to-apply',
            ),
            pytest.param(
                'Incomplete',
                'cover@example.com',
                'warn',
                'Series incomplete',
                id='incomplete',
            ),
        ],
    )
    def test_patchset_status(
        self, ps_status: str, msgid: str, status: str, summary: str
    ) -> None:
        """A patchset sashiko has not finished with reports that state on
        every row instead of per-patch findings."""
        ps = dict(_SASHIKO_PATCHSET, status=ps_status)
        self._prefill_cache(ps)
        msg = make_msg(msgid, 'test patch')
        results = checks._run_builtin_sashiko(msg, 'https://sashiko.dev')
        assert results[0]['status'] == status
        assert results[0]['summary'] == summary

    @pytest.mark.parametrize(
        'reviews,status,summary,num_details',
        [
            pytest.param(
                _sashiko_reviewed([]), 'pass', 'No findings', 0, id='no-findings-pass'
            ),
            pytest.param(
                [{'id': 100, 'patch_id': 1, 'status': 'Pending', 'output': ''}],
                'warn',
                'Review in progress',
                0,
                id='pending-review',
            ),
            pytest.param(
                [
                    {
                        'id': 100,
                        'patch_id': 1,
                        'status': 'Failed',
                        'result': 'Token limit exceeded',
                        'output': '',
                    }
                ],
                'fail',
                'Token limit exceeded',
                0,
                id='failed-review',
            ),
            # Patchset is reviewed but this specific patch has no review entry
            pytest.param([], 'pass', 'No review', 0, id='patch-without-review'),
            # Findings that were there before the series do not fail it
            pytest.param(
                _sashiko_reviewed(
                    [
                        {
                            'severity': 'Critical',
                            'problem': 'Pre-existing UAF',
                            'preexisting': True,
                        },
                        {
                            'severity': 'High',
                            'problem': 'Pre-existing race',
                            'preexisting': True,
                        },
                    ]
                ),
                'pass',
                'No new findings',
                2,
                id='all-preexisting',
            ),
            # Only fresh findings escalate, but all of them stay in details
            pytest.param(
                _sashiko_reviewed(
                    [
                        {
                            'severity': 'Critical',
                            'problem': 'Pre-existing UAF',
                            'preexisting': True,
                        },
                        {
                            'severity': 'Medium',
                            'problem': 'New style issue',
                            'preexisting': False,
                        },
                    ]
                ),
                'warn',
                '1 medium',
                2,
                id='mixed-preexisting-only-fresh-escalates',
            ),
        ],
    )
    def test_review_for_patch(
        self,
        reviews: List[Dict[str, Any]],
        status: str,
        summary: str,
        num_details: int,
    ) -> None:
        """A patch row follows the state of its own review."""
        ps = dict(_SASHIKO_PATCHSET, reviews=reviews)
        self._prefill_cache(ps)
        msg = make_msg('patch1@example.com', 'test patch')
        results = checks._run_builtin_sashiko(msg, 'https://sashiko.dev')
        assert results[0]['status'] == status
        assert results[0]['summary'] == summary
        assert len(json.loads(results[0].get('details', '[]'))) == num_details

    def test_url_constructed_correctly(self) -> None:
        self._prefill_cache()
        msg = make_msg('patch1@example.com', 'test patch')
        results = checks._run_builtin_sashiko(msg, 'https://sashiko.dev/')
        # Trailing slash should not cause double slash
        assert results[0]['url'] == 'https://sashiko.dev/#/patchset/93?part=1'


class TestSashikoAutoWire:
    """Tests for auto-wiring _builtin_sashiko in load_check_cmds."""

    @pytest.mark.parametrize(
        'config,present',
        [
            pytest.param(
                {'sashiko-url': 'https://sashiko.dev'}, True, id='added-when-url-set'
            ),
            pytest.param({}, False, id='not-added-without-url'),
        ],
    )
    def test_sashiko_wired_only_with_url(
        self, config: Dict[str, Any], present: bool
    ) -> None:
        with (
            mock.patch('b4.get_main_config', return_value=config),
            mock.patch('b4.git_get_toplevel', return_value=None),
        ):
            perpatch, series = checks.load_check_cmds()
        assert ('_builtin_sashiko' in perpatch) is present
        assert ('_builtin_sashiko' in series) is present

    def test_sashiko_not_duplicated(self) -> None:
        config = {
            'sashiko-url': 'https://sashiko.dev',
            'review-perpatch-check-cmd': ['_builtin_sashiko'],
            'review-series-check-cmd': ['_builtin_sashiko'],
        }
        with (
            mock.patch('b4.get_main_config', return_value=config),
            mock.patch('b4.git_get_toplevel', return_value=None),
        ):
            perpatch, series = checks.load_check_cmds()
        assert perpatch.count('_builtin_sashiko') == 1
        assert series.count('_builtin_sashiko') == 1


# ---------------------------------------------------------------------------
# Cooperative cancellation of the check worker (_fetch_and_check)
# ---------------------------------------------------------------------------


class _FakeWorker:
    """Minimal stand-in for textual.worker.Worker.

    Only exposes the ``is_cancelled`` attribute that ``_fetch_and_check``
    polls.  ``cancel()`` flips it, mimicking both an Esc/q press on the
    loading overlay and Textual's ``workers.cancel_all()`` on app exit.
    """

    def __init__(self) -> None:
        self.is_cancelled = False

    def cancel(self) -> None:
        self.is_cancelled = True


class _FakeCheckHost:
    """Bare host satisfying what ``_fetch_and_check`` touches on ``self``."""

    def __init__(self) -> None:
        self._check_loading = None
        self.loading_updates: List[str] = []
        self.dismissed: List[Tuple[str, str]] = []
        self.pushed_modal = False
        # call_from_thread runs its callback inline so the final modal-push
        # path is exercised when the run is *not* cancelled.
        self.app = mock.Mock()
        self.app.call_from_thread.side_effect = lambda cb, *a, **k: cb(*a, **k)

    def _update_loading(self, text: str) -> None:
        self.loading_updates.append(text)

    def _dismiss_loading(self, msg: str = '', severity: str = '') -> None:
        self.dismissed.append((msg, severity))

    def push_screen(self, screen: object, callback: object = None) -> None:
        self.pushed_modal = True


@requires_textual
class TestCheckWorkerCancellation:
    """The per-patch check loop must bail out when the worker is cancelled."""

    def _run(
        self, worker: _FakeWorker, cancel_after: Optional[int]
    ) -> Tuple[_FakeCheckHost, mock.Mock, mock.Mock]:
        from b4.review_tui._common import CheckRunnerMixin

        host = _FakeCheckHost()
        msgs = [
            make_msg(f'patch{i}@example.com', f'[PATCH {i}/3] change number {i}')
            for i in (1, 2, 3)
        ]

        call_count = {'n': 0}

        def _fake_perpatch(
            patches: List[Tuple[str, EmailMessage]], *a: Any, **k: Any
        ) -> Dict[str, List[Dict[str, str]]]:
            call_count['n'] += 1
            mid = patches[0][0]
            # Simulate the user cancelling mid-run (or the app exiting) once
            # the requested number of patches have been processed.
            if cancel_after is not None and call_count['n'] >= cancel_after:
                worker.cancel()
            return {mid: [{'tool': 'ci', 'status': 'pass', 'summary': 'ok'}]}

        perpatch = mock.Mock(side_effect=_fake_perpatch)
        store = mock.Mock()

        with (
            mock.patch(
                'b4.review_tui._common.worker_cancelled',
                side_effect=lambda: worker.is_cancelled,
            ),
            mock.patch('b4.review_tui._common.get_thread_msgs', return_value=msgs),
            mock.patch('b4.git_get_toplevel', return_value='/fake'),
            mock.patch('b4.get_main_config', return_value={}),
            mock.patch('b4.review.checks.clear_sashiko_cache'),
            mock.patch(
                'b4.review.checks.load_check_cmds', return_value=(['mycheck'], [])
            ),
            mock.patch('b4.review.checks.get_db', return_value=mock.Mock()),
            mock.patch('b4.review.checks.cleanup_old', return_value=0),
            mock.patch('b4.review.checks.get_cached_results', return_value={}),
            mock.patch('b4.review.checks.run_perpatch_checks', perpatch),
            mock.patch('b4.review.checks.store_results', store),
        ):
            # host is a structural stand-in implementing only the slice of
            # the protocol the worker touches; cast the unbound call past the
            # type checkers, which reject the partial self.
            cast(Any, CheckRunnerMixin)._fetch_and_check(
                host, 'patch1@example.com', 'a series', change_id='', force=False
            )
        return host, perpatch, store

    def test_cancel_stops_remaining_perpatch_checks(self) -> None:
        worker = _FakeWorker()
        host, perpatch, store = self._run(worker, cancel_after=1)
        # Only the first patch ran; the loop broke before patches 2 and 3.
        assert perpatch.call_count == 1
        # Partial results were still cached, so a re-run resumes where this
        # one left off.
        assert store.call_count == 1
        # The results modal must NOT be shown for a cancelled run.
        assert host.pushed_modal is False

    def test_no_cancel_runs_all_and_pushes_modal(self) -> None:
        worker = _FakeWorker()
        host, perpatch, store = self._run(worker, cancel_after=None)
        # All three patches checked, all cached, and the modal is shown.
        assert perpatch.call_count == 3
        assert store.call_count == 3
        assert host.pushed_modal is True


@requires_textual
class TestCheckLoadingScreenCancel:
    """The loading overlay's Esc/q action cancels the worker, not just hides."""

    @pytest.mark.parametrize('with_worker', [True, False], ids=['worker', 'no-worker'])
    def test_action_cancel_dismisses(self, with_worker: bool) -> None:
        """Cancelling the overlay stops its worker when there is one, and
        always dismisses the overlay."""
        from b4.review_tui._modals import CheckLoadingScreen

        screen = CheckLoadingScreen()
        worker = _FakeWorker()
        if with_worker:
            screen.worker = cast(Any, worker)
        with mock.patch.object(screen, 'dismiss') as dismiss:
            screen.action_cancel()
        assert worker.is_cancelled is with_worker
        dismiss.assert_called_once_with(None)


@requires_textual
class TestWorkerCancelledHelper:
    """The shared worker_cancelled() cooperative-cancellation predicate."""

    def test_returns_false_outside_worker(self) -> None:
        # No active worker (the normal case when called from the test
        # thread or the synchronous CLI) -> False, never raises.
        from b4.tui._common import worker_cancelled

        assert worker_cancelled() is False

    def test_reflects_active_worker_flag(self) -> None:
        from b4.tui import _common

        worker = _FakeWorker()
        with mock.patch.object(_common, 'get_current_worker', return_value=worker):
            assert _common.worker_cancelled() is False
            worker.cancel()
            assert _common.worker_cancelled() is True


@requires_textual
class TestLoreNodeShutdownMixin:
    """The mixin shuts the shared lore node down from its on_unmount hook.

    The shutdown itself is driven live in test_tui_common.py; this covers
    the failure paths, which must never raise out of on_unmount.
    """

    @pytest.mark.parametrize(
        'node_failure',
        [
            pytest.param({'side_effect': RuntimeError('boom')}, id='no-lore-node'),
            pytest.param(
                {
                    'return_value': mock.Mock(
                        shutdown=mock.Mock(side_effect=RuntimeError('boom'))
                    )
                },
                id='shutdown-raises',
            ),
        ],
    )
    def test_on_unmount_swallows_errors(self, node_failure: Dict[str, Any]) -> None:
        """App teardown must finish even when the lore node is unavailable
        or its shutdown blows up."""
        from b4.review_tui._common import LoreNodeShutdownMixin

        class _App(LoreNodeShutdownMixin):
            pass

        with mock.patch('b4.get_lore_node', **node_failure):
            _App().on_unmount()  # must not raise


@requires_textual
class TestCheckRunnerWorkerContract:
    """Running checks launches the fetch through run_lore_worker().

    Regression coverage for the TUI crash when a check-time fetch failed:
    without exit_on_error=False on the worker, an uncaught fetch error tore
    down the whole app via WorkerFailed.
    """

    def test_run_checks_launches_crash_safe_worker(self) -> None:
        from b4.review_tui._common import CheckRunnerMixin

        host = mock.Mock()
        host._get_check_context.return_value = ('cover@example.com', 'a series', '')

        cast(Any, CheckRunnerMixin)._run_checks(host, force=False)

        host.run_worker.assert_called_once()
        kwargs = host.run_worker.call_args.kwargs
        # In a thread, so the blocking fetch stays off the UI thread; and
        # the worker must not crash the app on a fetch failure.
        assert kwargs.get('thread') is True
        assert kwargs.get('exit_on_error') is False

    @pytest.mark.parametrize(
        'cmds,expect_fetch',
        [
            pytest.param((['_builtin_patchwork'], []), True, id='perpatch'),
            pytest.param((['mycheck'], ['_builtin_patchwork']), True, id='series'),
            pytest.param((['mycheck'], []), False, id='unused'),
        ],
    )
    def test_patchwork_key_is_fetched_before_the_worker_starts(
        self, cmds: Tuple[List[str], List[str]], expect_fetch: bool
    ) -> None:
        """The worker thread cannot hand the terminal to a credential helper,
        so the key must be in hand before it starts -- and must not be asked
        for when no check is going to use it."""
        from b4.review_tui._common import CheckRunnerMixin

        host = mock.Mock()
        host._get_check_context.return_value = ('cover@example.com', 'a series', '')
        order: List[str] = []
        host.run_worker.side_effect = lambda *a, **k: order.append('worker')

        with (
            mock.patch('b4.review.checks.load_check_cmds', return_value=cmds),
            mock.patch(
                'b4.review_tui._common.pw_key_suspended',
                side_effect=lambda app: order.append('key'),
            ),
        ):
            cast(Any, CheckRunnerMixin)._run_checks(host, force=False)

        assert order == (['key', 'worker'] if expect_fetch else ['worker'])

    def test_fetch_cancellation_dismisses_overlay_quietly(self) -> None:
        from b4.review_tui._common import CheckRunnerMixin

        host = _FakeCheckHost()

        with (
            mock.patch(
                'b4.review_tui._common.get_thread_msgs',
                side_effect=liblore.OperationCancelledError('Request cancelled'),
            ),
            mock.patch('b4.git_get_toplevel', return_value='/fake'),
            mock.patch('b4.get_main_config', return_value={}),
            mock.patch('b4.review.checks.clear_sashiko_cache'),
            mock.patch(
                'b4.review.checks.load_check_cmds', return_value=(['mycheck'], [])
            ),
        ):
            # Must unwind cleanly instead of letting the error escape the worker.
            cast(Any, CheckRunnerMixin)._fetch_and_check(
                host, 'cover@example.com', 'a series', change_id='', force=False
            )

        # Dismissed quietly (no error toast) and no results modal shown.
        assert host.dismissed == [('', '')]
        assert host.pushed_modal is False


@requires_textual
class TestFetchAndCheckTrackingBranch:
    """The optional tracking-data dump must not log-and-exit (which leaks a
    line onto the TUI as a flicker) when the review branch isn't checked out.

    Regression coverage for the screen flicker on 'c' in the tracking app:
    running checks on a tracked series with no local b4/review/<change_id>
    branch (one that isn't under review) called load_tracking(), whose
    `git log` failed and fired a critical log + sys.exit onto the terminal.
    """

    def _run(self, branch_exists: bool) -> Tuple[_FakeCheckHost, mock.Mock]:
        from b4.review_tui._common import CheckRunnerMixin

        host = _FakeCheckHost()
        load_tracking = mock.Mock(
            return_value=('cover', {'series': {'thread-blob': 'deadbeef'}})
        )

        with (
            # Short-circuit right after the tracking block so the test stays
            # focused on the guard: an empty fetch dismisses and returns.
            mock.patch('b4.review_tui._common.get_thread_msgs', return_value=[]),
            mock.patch('b4.git_get_toplevel', return_value='/fake'),
            mock.patch('b4.git_branch_exists', return_value=branch_exists),
            mock.patch('b4.get_main_config', return_value={}),
            mock.patch('b4.review.load_tracking', load_tracking),
            mock.patch('b4.review.checks.clear_sashiko_cache'),
            mock.patch(
                'b4.review.checks.load_check_cmds', return_value=(['mycheck'], [])
            ),
        ):
            cast(Any, CheckRunnerMixin)._fetch_and_check(
                host,
                'cover@example.com',
                'a series',
                change_id='20260609-some-series-deadbeef',
                force=False,
            )
        return host, load_tracking

    @pytest.mark.parametrize(
        'branch_exists,loads',
        [
            # Not present: load_tracking() (which would log+exit) is never
            # called, so nothing leaks onto the screen.
            pytest.param(False, 0, id='missing-branch-skips-load'),
            pytest.param(True, 1, id='existing-branch-loads'),
        ],
    )
    def test_tracking_is_read_only_from_an_existing_branch(
        self, branch_exists: bool, loads: int
    ) -> None:
        """Tracking data is dumped only when the review branch exists, and
        the run goes on to the fetch either way (which dismisses on the
        empty mock)."""
        host, load_tracking = self._run(branch_exists=branch_exists)
        assert load_tracking.call_count == loads
        assert host.dismissed == [('Could not fetch thread from lore', 'error')]
