# SPDX-License-Identifier: GPL-2.0-or-later
"""Read KernelCI results for review series and pull-request commits."""

import logging
import re
import tomllib
from email.message import EmailMessage
from importlib import import_module
from typing import Any, Dict, List, Optional, Protocol, Tuple, cast
from urllib.parse import urlencode

import requests

import b4


class _Client(Protocol):
    dashboard_api: str

    def get_summary(
        self, origin: str, giturl: str, branch: str, commit: str
    ) -> Any: ...


def _result(
    status: str, summary: str, details: str = '', url: str = ''
) -> List[Dict[str, str]]:
    return [
        {
            'tool': 'kernelci',
            'status': status,
            'summary': summary,
            'details': details,
            'url': url,
        }
    ]


def _commit(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r'[0-9a-fA-F]{40}|[0-9a-fA-F]{64}', value
    ):
        raise ValueError('KernelCI lookup requires a recorded full commit ID')
    return value.lower()


def _target(
    msg: EmailMessage, topdir: str, tracking: Optional[Dict[str, Any]]
) -> Tuple[str, str]:
    if not tracking:
        raise ValueError(
            'No tested revision linked; use b4 review kernelci-link for existing '
            'results, or Ctrl-k to request tests'
        )
    series = tracking.get('series', {})
    patches = tracking.get('patches', [])
    if not isinstance(series, dict) or not isinstance(patches, list):
        raise ValueError('Invalid review tracking data')
    msgid = msg.get('message-id', '').strip('<> ')
    msgids = set()
    for item in [series, *patches]:
        if not isinstance(item, dict) or not isinstance(
            item.get('header-info', {}), dict
        ):
            raise ValueError('Invalid review tracking data')
        recorded = item.get('header-info', {}).get('msgid', '')
        if isinstance(recorded, str):
            msgids.add(recorded.strip('<> '))
    if not msgid or msgid not in msgids:
        raise ValueError('The tracking data belongs to another series or revision')
    if (
        not patches
        or series.get('complete') is not True
        or len(patches) != series.get('expected')
    ):
        raise ValueError('The full patch series is not available')
    tips = series.get('branch-tips', [])
    if not tips:
        raise ValueError(
            'No recorded target commit; take the complete series before checking KernelCI'
        )
    if not isinstance(tips, list) or not isinstance(tips[-1], dict):
        raise ValueError('Invalid recorded target commit')
    # Never fall back to an older take or to the current HEAD: either may
    # describe different patches, even when the message-id is unchanged.
    tip = tips[-1]
    sha = _commit(tip.get('sha'))
    branch = tip.get('branch')
    if not isinstance(branch, str) or not branch:
        raise ValueError('No branch recorded for the target commit')
    for patch in patches:
        take = patch.get('taken') or {}
        if not isinstance(take, dict):
            raise ValueError('Invalid recorded patch commit')
        taken = take.get('commit-id')
        if not taken:
            raise ValueError('The series has only been partially taken')
        taken = _commit(taken)
        ecode, _out = b4.git_run_command(
            topdir, ['merge-base', '--is-ancestor', taken, sha]
        )
        if ecode:
            raise ValueError(
                'The recorded target commit does not contain all taken patches'
            )
    return branch, sha


def _settings(
    config: b4.ConfigDictT, topdir: str, *, dashboard: bool = True
) -> Tuple[Dict[str, Any], Optional[str]]:
    cfg: Dict[str, Any] = {}
    path = config.get('kernelci-settings')
    if path:
        with open(b4.resolve_repo_path(str(path), topdir), 'rb') as fp:
            cfg = tomllib.load(fp)
    instance = config.get('kernelci-instance') or cfg.get('default_instance')
    if instance is not None:
        if not isinstance(instance, str) or not isinstance(cfg.get(instance), dict):
            raise ValueError(
                'The selected KernelCI instance is not defined in kernelci-settings'
            )
        if dashboard and not (
            cfg[instance].get('dashboard_api') or cfg.get('dashboard_api')
        ):
            raise ValueError(
                'Configure dashboard_api for the selected KernelCI instance'
            )
    return cfg, instance


def _summarize(payload: Any) -> Tuple[str, str, str]:
    if not isinstance(payload, dict) or not isinstance(payload.get('summary'), dict):
        raise ValueError('KernelCI returned no result summary')
    passed = failed = other = 0
    incomplete = False
    details: List[str] = []
    for kind in ('builds', 'boots', 'tests'):
        section = payload['summary'].get(kind)
        counts = section.get('status') if isinstance(section, dict) else None
        if not isinstance(counts, dict) or not counts:
            incomplete = True
            details.append(f'{kind}: no reported results')
            continue
        total = 0
        labels: List[str] = []
        for label, count in counts.items():
            if not isinstance(label, str) or type(count) is not int or count < 0:
                incomplete = True
                labels.append('invalid status count')
                continue
            total += count
            labels.append(f'{label}={count}')
            if label.lower() == 'pass':
                passed += count
            elif label.lower() in ('fail', 'error'):
                failed += count
            else:
                other += count
        if not total:
            incomplete = True
        details.append(f'{kind}: {", ".join(labels)}')
    status = (
        'fail' if failed else 'warn' if incomplete or other or not passed else 'pass'
    )
    summary = f'Reported results: {passed} passed, {failed} failed, {other} other'
    if incomplete:
        summary += ' (incomplete coverage)'
    details.append(
        'Snapshot of reported results; additional jobs may still be running.'
    )
    return status, summary, '\n'.join(details)


def run_check(
    msg: EmailMessage, topdir: str, tracking: Optional[Dict[str, Any]] = None
) -> List[Dict[str, str]]:
    """Return one series-level result, without submitting or retrying jobs."""
    if not b4.can_network:
        return _result('warn', 'KernelCI lookup disabled in offline mode')
    config = b4.get_main_config()
    if config.get('kernelci-settings'):
        from b4.kernelci_submit import check_submission

        try:
            result = check_submission(msg.get('message-id', '').strip('<> '), topdir)
        except (OSError, ValueError) as ex:
            return _result('warn', str(ex))
        if result is not None:
            return result
    from b4.kernelci_links import check_link

    try:
        result = check_link(msg.get('message-id', '').strip('<> '), topdir)
    except (OSError, ValueError) as ex:
        return _result('warn', str(ex))
    if result is not None:
        return result
    giturl = config.get('kernelci-git-url')
    if not isinstance(giturl, str) or not giturl:
        return _result(
            'warn', 'Set b4.kernelci-git-url to the repository tested by KernelCI'
        )
    try:
        branch, sha = _target(msg, topdir, tracking)
    except (OSError, ValueError) as ex:
        return _result('warn', str(ex))
    branch = str(config.get('kernelci-git-branch') or branch)
    return _query(topdir, giturl, branch, sha)


def _pr_target(lmsg: b4.LoreMessage, config: b4.ConfigDictT) -> Tuple[str, str, str]:
    """Resolve a PR's advertised commit and the branch used to test it."""
    sha = _commit(lmsg.pr_tip_commit or lmsg.pr_remote_tip_commit)
    if sha != _commit(lmsg.pr_remote_tip_commit):
        raise ValueError('Pull request commit does not match the remote tip')
    if not lmsg.pr_repo or not lmsg.pr_ref:
        raise ValueError('Pull request has no repository or ref')
    giturl = str(config.get('kernelci-git-url') or lmsg.pr_repo)
    branch = config.get('kernelci-git-branch')
    if branch:
        return giturl, str(branch), sha
    ref = lmsg.pr_ref
    if ref.startswith(('refs/heads/', 'heads/')):
        return giturl, ref.removeprefix('refs/').removeprefix('heads/'), sha
    if not ref.startswith(('refs/', 'tags/')):
        # A short ref can name either a branch or a tag. Confirm that it is
        # a branch instead of querying a tag name as a KernelCI branch.
        fullref = f'refs/heads/{ref}'
        lines = b4.git_get_command_lines(
            None, ['ls-remote', '--heads', lmsg.pr_repo, fullref]
        )
        for line in lines:
            fields = line.split()
            if len(fields) == 2 and fields[1] == fullref:
                if _commit(fields[0]) != sha:
                    raise ValueError('Pull request branch moved while checking its tip')
                return giturl, ref, sha
    raise ValueError(
        'Cannot determine the tested branch from the pull request ref; '
        'set b4.kernelci-git-branch to the branch indexed by KernelCI'
    )


def run_pr_check(lmsg: b4.LoreMessage, topdir: str) -> List[Dict[str, str]]:
    """Query the advertised PR tip without fetching or changing review state."""
    if not b4.can_network:
        return _result('warn', 'KernelCI lookup disabled in offline mode')
    try:
        giturl, branch, sha = _pr_target(lmsg, b4.get_main_config())
    except ValueError as ex:
        return _result('warn', str(ex))
    return _query(topdir, giturl, branch, sha)


def _query(
    topdir: str,
    giturl: str,
    branch: str,
    sha: str,
    *,
    dashboard_api: Optional[str] = None,
    origin: Optional[str] = None,
    require_results: bool = False,
) -> List[Dict[str, str]]:
    """Use the same client configuration and result semantics in both workflows."""
    config = b4.get_main_config()
    try:
        if dashboard_api:
            cfg, instance = {'dashboard_api': dashboard_api}, None
        else:
            cfg, instance = _settings(config, topdir)
    except (OSError, ValueError) as ex:
        if require_results:
            raise ValueError(str(ex)) from ex
        return _result('warn', str(ex))
    # kci-dev uses the root logging helpers, which otherwise install a
    # default stderr handler and duplicate b4 output after the lookup.
    # Preserve existing handlers and avoid configuring application logging.
    root_logger = logging.getLogger()
    quiet_handler = logging.NullHandler()
    root_logger.addHandler(quiet_handler)
    try:
        # Keep the optional library, including its CLI/plotting imports, out of
        # normal b4 startup. Importing the public API needs no subprocess or MCP.
        try:
            api = import_module('kcidev.api')
        except ImportError as ex:
            if require_results:
                raise ValueError('Install b4[kernelci] to look up results') from ex
            return _result(
                'warn',
                'KernelCI support is unavailable',
                f'Install b4[kernelci].\n{ex}',
            )
        origin = origin or str(config.get('kernelci-origin') or 'maestro')
        coordinates = (
            f'Repository: {giturl}\nBranch: {branch}\nCommit: {sha}\nOrigin: {origin}'
        )
        url = ''
        try:
            client = cast(_Client, api.KernelCIClient(cfg=cfg, instance=instance))
            # Link to the queried summary on the selected instance, including
            # all checkout coordinates rather than assuming the production UI.
            url = f'{client.dashboard_api.rstrip("/")}/tree/{sha}/summary?' + urlencode(
                {'origin': origin, 'git_url': giturl, 'git_branch': branch}
            )
            payload = client.get_summary(origin, giturl, branch, sha)
            status, summary, details = _summarize(payload)
            if require_results:
                _require_reported_results(payload)
        except (api.KciDevError, requests.RequestException, ValueError) as ex:
            if require_results:
                raise ValueError(f'Cannot link KernelCI results: {ex}') from ex
            return _result(
                'warn', 'KernelCI results unavailable', f'{coordinates}\n\n{ex}', url
            )
        return _result(status, summary, f'{coordinates}\n\n{details}', url)
    finally:
        root_logger.removeHandler(quiet_handler)


def _require_reported_results(payload: Dict[str, Any]) -> None:
    """Only link a revision after finding well-formed, nonempty results."""
    total = 0
    for kind in ('builds', 'boots', 'tests'):
        section = payload['summary'].get(kind)
        if section is None:
            continue
        counts = section.get('status') if isinstance(section, dict) else None
        if not isinstance(counts, dict):
            raise ValueError('KernelCI returned invalid result counts')
        for label, count in counts.items():
            if not isinstance(label, str) or type(count) is not int or count < 0:
                raise ValueError('KernelCI returned invalid result counts')
            total += count
    if not total:
        raise ValueError('KernelCI has no reported results for this commit')
