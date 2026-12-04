# SPDX-License-Identifier: GPL-2.0-or-later
"""Native KernelCI checks use the recorded series and selected instance."""

import copy
import importlib
import json
import subprocess
import sys
import textwrap
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest

import b4
from b4 import kernelci
from b4.review import checks


class ClientError(RuntimeError):
    pass


def _summary(**statuses: Dict[str, int]) -> Dict[str, Any]:
    return {
        'summary': {
            kind: {'status': statuses.get(kind, {'PASS': 1})}
            for kind in ('builds', 'boots', 'tests')
        }
    }


@pytest.fixture
def context(gitdir: str, monkeypatch: pytest.MonkeyPatch) -> Dict[str, Any]:
    monkeypatch.setattr(b4, 'can_network', True)
    b4.MAIN_CONFIG['kernelci-git-url'] = 'https://example.org/linux.git'
    _, head = b4.git_run_command(gitdir, ['rev-parse', 'HEAD'])
    _, parent = b4.git_run_command(gitdir, ['rev-parse', 'HEAD~1'])
    msg = EmailMessage()
    msg['Message-Id'] = '<cover@example.org>'
    msg['Subject'] = '[PATCH v2 0/1] A series'
    tracking = {
        'series': {
            'revision': 2,
            'expected': 1,
            'complete': True,
            'header-info': {'msgid': 'cover@example.org'},
            'branch-tips': [
                {'branch': 'old', 'sha': parent.strip()},
                {'branch': 'for-next', 'sha': head.strip()},
            ],
        },
        'patches': [
            {
                'header-info': {'msgid': 'patch@example.org'},
                'taken': {'commit-id': head.strip()},
            }
        ],
    }
    return {'topdir': gitdir, 'msg': msg, 'tracking': tracking}


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> mock.Mock:
    client = mock.Mock()
    client.dashboard_api = 'https://ci.example.org/api'
    client.get_summary.return_value = _summary()
    client.factory = mock.Mock(return_value=client)
    api = SimpleNamespace(KernelCIClient=client.factory, KciDevError=ClientError)
    monkeypatch.setattr(kernelci, 'import_module', mock.Mock(return_value=api))
    return client


def test_queries_latest_recorded_commit(
    context: Dict[str, Any], client: mock.Mock
) -> None:
    result = kernelci.run_check(**context)[0]
    tip = context['tracking']['series']['branch-tips'][-1]
    client.get_summary.assert_called_once_with(
        'maestro', 'https://example.org/linux.git', 'for-next', tip['sha']
    )
    assert result['tool'] == 'kernelci'
    assert result['status'] == 'pass'
    assert '3 passed' in result['summary']
    assert tip['sha'] in result['details']
    link = urlparse(result['url'])
    assert link.netloc == 'ci.example.org'
    assert link.path == f'/api/tree/{tip["sha"]}/summary'
    assert parse_qs(link.query)['git_branch'] == ['for-next']


def test_first_patch_without_cover(context: Dict[str, Any], client: mock.Mock) -> None:
    context['msg'].replace_header('Message-Id', '<patch@example.org>')
    context['tracking']['series']['header-info'] = {}
    assert kernelci.run_check(**context)[0]['status'] == 'pass'


@pytest.mark.parametrize(
    'statuses,expected',
    [
        ({'tests': {'pass': 2}}, 'pass'),
        ({'builds': {'PASS': 4, 'FAIL': 1}}, 'fail'),
        ({'tests': {'ERROR': 1}}, 'fail'),
        ({'boots': {'PASS': 1, 'MISS': 1}}, 'warn'),
        ({'tests': {'PASS': 1, 'SKIP': 2}}, 'warn'),
        ({'tests': {'PASS': 1, 'PENDING': 1}}, 'warn'),
        ({'tests': {'PASS': 1, 'UNKNOWN': 1}}, 'warn'),
        ({'tests': {'PASS': 1, 'SKIP': 0}}, 'pass'),
        ({'tests': {}}, 'warn'),
        ({'builds': {}, 'boots': {}, 'tests': {}}, 'warn'),
        ({'builds': {'FAIL': 1}, 'tests': {}}, 'fail'),
    ],
)
def test_status_mapping(
    context: Dict[str, Any],
    client: mock.Mock,
    statuses: Dict[str, Dict[str, int]],
    expected: str,
) -> None:
    client.get_summary.return_value = _summary(**statuses)
    assert kernelci.run_check(**context)[0]['status'] == expected


@pytest.mark.parametrize(
    'payload', [None, [], {}, {'error': 'missing'}, {'summary': []}]
)
def test_missing_payload_is_warning(
    context: Dict[str, Any], client: mock.Mock, payload: Any
) -> None:
    client.get_summary.return_value = payload
    assert kernelci.run_check(**context)[0]['status'] == 'warn'


@pytest.mark.parametrize(
    'counts', [None, [], {'PASS': -1}, {'PASS': True}, {'PASS': '3'}]
)
def test_invalid_counts_are_warning(
    context: Dict[str, Any], client: mock.Mock, counts: Any
) -> None:
    payload = _summary()
    payload['summary']['tests']['status'] = counts
    client.get_summary.return_value = payload
    assert kernelci.run_check(**context)[0]['status'] == 'warn'


def test_missing_category_is_warning(
    context: Dict[str, Any], client: mock.Mock
) -> None:
    payload = _summary()
    del payload['summary']['boots']
    client.get_summary.return_value = payload
    assert kernelci.run_check(**context)[0]['status'] == 'warn'


@pytest.mark.parametrize(
    'problem',
    ['missing', 'other-series', 'partial', 'incomplete', 'bad-sha', 'old-tip'],
)
def test_unmatched_series_never_queries(
    context: Dict[str, Any], client: mock.Mock, problem: str
) -> None:
    tracking = context['tracking']
    if problem == 'missing':
        context['tracking'] = None
    elif problem == 'other-series':
        context['msg'].replace_header('Message-Id', '<v1@example.org>')
    elif problem == 'partial':
        tracking['patches'][0].pop('taken')
    elif problem == 'incomplete':
        tracking['series']['complete'] = False
    elif problem == 'bad-sha':
        tracking['series']['branch-tips'][-1]['sha'] = 'HEAD'
    elif problem == 'old-tip':
        tracking['series']['branch-tips'].pop()
    assert kernelci.run_check(**context)[0]['status'] == 'warn'
    client.get_summary.assert_not_called()


def test_no_tip_does_not_use_head(context: Dict[str, Any], client: mock.Mock) -> None:
    context['tracking']['series']['branch-tips'] = []
    assert kernelci.run_check(**context)[0]['status'] == 'warn'
    client.get_summary.assert_not_called()


@pytest.mark.parametrize(
    'field,value',
    [
        ('patches', [None]),
        ('series', []),
        ('branch-tips', {'sha': 'bad'}),
        ('branch-tips', [None]),
        ('header-info', None),
        ('taken', 'bad'),
    ],
)
def test_malformed_tracking_is_warning(
    context: Dict[str, Any], client: mock.Mock, field: str, value: Any
) -> None:
    if field in ('patches', 'series'):
        context['tracking'][field] = value
    elif field == 'taken':
        context['tracking']['patches'][0][field] = value
    else:
        context['tracking']['series'][field] = value
    assert kernelci.run_check(**context)[0]['status'] == 'warn'
    client.get_summary.assert_not_called()


def test_instance_without_dashboard_does_not_use_production(
    context: Dict[str, Any], client: mock.Mock
) -> None:
    path = Path(context['topdir']) / 'staging.toml'
    path.write_text(
        'default_instance = "staging"\n[staging]\napi = "https://staging.example/api"\n'
    )
    b4.MAIN_CONFIG['kernelci-settings'] = str(path)
    result = kernelci.run_check(**context)[0]
    assert result['status'] == 'warn'
    assert 'dashboard_api' in result['summary']
    client.get_summary.assert_not_called()


def test_does_not_fall_back_to_older_tip(
    context: Dict[str, Any], client: mock.Mock
) -> None:
    client.get_summary.side_effect = ClientError('Tree not found in the given interval')
    result = kernelci.run_check(**context)[0]
    assert result['status'] == 'warn'
    assert client.get_summary.call_count == 1


def test_offline_mode(
    context: Dict[str, Any], client: mock.Mock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(b4, 'can_network', False)
    assert kernelci.run_check(**context)[0]['status'] == 'warn'
    client.get_summary.assert_not_called()


def test_missing_dependency(
    context: Dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        kernelci, 'import_module', mock.Mock(side_effect=ImportError('kcidev'))
    )
    result = kernelci.run_check(**context)[0]
    assert result['status'] == 'warn'
    assert 'kernelci' in result['summary'].lower()
    assert 'b4[kernelci]' in result['details']


def test_settings_and_instance(context: Dict[str, Any], client: mock.Mock) -> None:
    config_file = Path(context['topdir']) / 'ci.toml'
    config_file.write_text(
        'default_instance = "production"\n[production]\n[staging]\ndashboard_api = "https://staging.example/api"\n'
    )
    b4.MAIN_CONFIG.update(
        {
            'kernelci-settings': 'ci.toml',
            'kernelci-instance': 'staging',
            'kernelci-git-branch': 'remote-next',
            'kernelci-origin': 'other-ci',
        }
    )
    kernelci.run_check(**context)
    kwargs = client.factory.call_args.kwargs
    assert kwargs['instance'] == 'staging'
    assert kwargs['cfg']['staging']['dashboard_api'] == 'https://staging.example/api'
    assert client.get_summary.call_args.args[:3] == (
        'other-ci',
        'https://example.org/linux.git',
        'remote-next',
    )


@pytest.mark.parametrize(
    'problem', ['missing-file', 'invalid-toml', 'unknown-instance', 'missing-url']
)
def test_invalid_config_is_warning(
    context: Dict[str, Any], client: mock.Mock, problem: str
) -> None:
    if problem == 'missing-file':
        b4.MAIN_CONFIG['kernelci-settings'] = '/nonexistent/b4-kernelci.toml'
    elif problem == 'invalid-toml':
        path = Path(context['topdir']) / 'invalid.toml'
        path.write_text('[')
        b4.MAIN_CONFIG['kernelci-settings'] = str(path)
    elif problem == 'unknown-instance':
        b4.MAIN_CONFIG['kernelci-instance'] = 'nonexistent'
    else:
        b4.MAIN_CONFIG.pop('kernelci-git-url')
    assert kernelci.run_check(**context)[0]['status'] == 'warn'
    client.get_summary.assert_not_called()


def test_native_dispatch(context: Dict[str, Any], client: mock.Mock) -> None:
    results = checks.run_series_checks(
        ('cover@example.org', context['msg']),
        ['_builtin_kernelci'],
        context['topdir'],
        tracking=context['tracking'],
    )
    assert results[0]['status'] == 'pass'
    client.get_summary.assert_called_once()


def test_config_enables_once(context: Dict[str, Any]) -> None:
    b4.MAIN_CONFIG['review-series-check-cmd'] = ['_builtin_kernelci']
    perpatch, series = checks.load_check_cmds()
    assert series.count('_builtin_kernelci') == 1
    assert '_builtin_kernelci' not in perpatch


def test_config_disabled_by_default() -> None:
    perpatch, series = checks.load_check_cmds()
    assert '_builtin_kernelci' not in perpatch + series


def test_auto_enable_does_not_modify_config(context: Dict[str, Any]) -> None:
    b4.MAIN_CONFIG['review-series-check-cmd'] = ['custom-check']
    assert '_builtin_kernelci' in checks.load_check_cmds()[1]
    assert b4.MAIN_CONFIG['review-series-check-cmd'] == ['custom-check']
    b4.MAIN_CONFIG.pop('kernelci-git-url')
    assert checks.load_check_cmds()[1] == ['custom-check']


def test_real_client_honors_instance(
    context: Dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Exercise the public library and its real URL construction, with no HTTP.
    pytest.importorskip('kcidev.api')
    dashboard = importlib.import_module('kcidev.libs.dashboard')
    path = Path(context['topdir']) / 'settings.toml'
    path.write_text('[staging]\ndashboard_api = "https://staging.example/api"\n')
    b4.MAIN_CONFIG.update(
        {'kernelci-settings': str(path), 'kernelci-instance': 'staging'}
    )
    response = mock.Mock()
    response.status_code = 200
    response.json.return_value = copy.deepcopy(_summary())
    request = mock.Mock(return_value=response)
    monkeypatch.setattr(dashboard.kcidev_session, 'get', request)
    result = kernelci.run_check(**context)[0]
    assert result['status'] == 'pass'
    assert request.call_count == 1
    parsed = urlparse(request.call_args.args[0])
    assert parsed.netloc == 'staging.example'
    assert parse_qs(parsed.query)['git_url'] == ['https://example.org/linux.git']
    assert parse_qs(parsed.query)['git_branch'] == ['for-next']


@pytest.mark.parametrize('missing', [False, True])
def test_real_client_does_not_reconfigure_logging(missing: bool) -> None:
    pytest.importorskip('kcidev.api')
    payload = {'error': 'missing'} if missing else _summary()
    script = textwrap.dedent("""\
        import json
        import logging
        import sys
        from unittest import mock

        import b4
        from b4 import kernelci

        root = logging.getLogger()
        assert root.handlers == []
        handler = logging.StreamHandler()
        b4.logger.addHandler(handler)
        b4.logger.setLevel(logging.INFO)
        response = mock.Mock(status_code=200)
        response.json.return_value = json.loads(sys.argv[1])
        with mock.patch('b4.get_main_config', return_value={}), \\
                mock.patch('requests.Session.get', return_value=response):
            result = kernelci._query('.', 'https://example.org/linux.git',
                                     'for-next', 'a' * 40)[0]
        assert result['status'] == sys.argv[2], result
        b4.logger.info('Lookup finished')
        assert root.handlers == []
        assert b4.logger.handlers == [handler]
    """)
    result = subprocess.run(
        [
            sys.executable,
            '-c',
            script,
            json.dumps(payload),
            'warn' if missing else 'pass',
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert result.stderr == 'Lookup finished\n'
