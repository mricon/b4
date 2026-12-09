# SPDX-License-Identifier: GPL-2.0-or-later
"""Local associations between exact email revisions and tested commits."""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlsplit

import b4


def _path() -> Path:
    return Path(b4.get_data_dir()) / 'review' / 'kernelci-links.sqlite3'


def _repo(topdir: str) -> str:
    common = b4.git_get_common_dir(topdir)
    if not common:
        raise ValueError('Not in a Git repository')
    return str(Path(common).resolve())


def _read() -> sqlite3.Connection:
    conn = sqlite3.connect(_path().as_uri() + '?mode=ro', uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def has_links(topdir: Optional[str]) -> bool:
    """Enable the native check without requiring repository-wide CI settings."""
    if not topdir or not _path().exists():
        return False
    try:
        with closing(_read()) as conn:
            return (
                conn.execute(
                    'SELECT 1 FROM links WHERE repo = ? LIMIT 1', (_repo(topdir),)
                ).fetchone()
                is not None
            )
    except sqlite3.Error:
        # Keep the check visible so it can report the unreadable local data.
        return True


def check_link(msgid: str, topdir: str) -> Optional[List[Dict[str, str]]]:
    """Refresh an explicitly linked commit, independently of a review branch."""
    if not _path().exists():
        return None
    try:
        with closing(_read()) as conn:
            row = conn.execute(
                'SELECT * FROM links WHERE repo = ? AND msgid = ?',
                (_repo(topdir), msgid),
            ).fetchone()
    except sqlite3.Error as ex:
        raise ValueError('Could not read the local KernelCI result links') from ex
    if row is None:
        return None
    from b4.kernelci import _query, _result

    if not b4.can_network:
        return _result('warn', 'KernelCI lookup disabled in offline mode')
    result = _query(
        topdir,
        row['git_url'],
        row['branch'],
        row['commit_id'],
        dashboard_api=row['dashboard_api'],
        origin=row['origin'],
    )
    result[0]['details'] = (
        'Commit explicitly linked to this email revision by the user.\n'
        'Results cover the entire commit; failures may predate this series.\n\n'
        + result[0]['details']
    )
    return result


def _message_ids(topdir: str, series_id: str) -> List[str]:
    """Resolve the supplied message, never the latest revision of its thread."""
    from b4.review import tracking

    identifier = tracking.get_repo_identifier(topdir)
    if not identifier or not tracking.db_exists(identifier):
        raise ValueError('Enroll this repository and track the series first')
    msgid = b4.parse_msgid(series_id)
    if not msgid:
        raise ValueError('Provide a tracked revision message-id or lore URL')
    tables = ('series', 'revisions', 'series_patches')
    with closing(tracking.get_db(identifier)) as conn:
        revisions = {
            (row['change_id'], row['revision'])
            for table in tables
            for row in conn.execute(
                f'SELECT change_id, revision FROM {table} WHERE message_id = ?',
                (msgid,),
            )
        }
        if len(revisions) != 1:
            raise ValueError(
                'Message does not identify one tracked revision; '
                'run b4 review track with its lore URL first'
            )
        change_id, revision = revisions.pop()
        ids = {
            str(row['message_id'])
            for table in tables
            for row in conn.execute(
                f'SELECT message_id FROM {table} WHERE change_id = ? AND revision = ?',
                (change_id, revision),
            )
            if row['message_id']
        }
    return sorted(ids)


def _endpoint(value: str) -> str:
    parsed = urlsplit(value)
    if (
        parsed.scheme not in ('http', 'https')
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or any(char.isspace() for char in value)
    ):
        raise ValueError(
            'Use a Dashboard API URL without credentials, query or fragment'
        )
    return value.rstrip('/')


def link(
    topdir: str,
    series_id: str,
    git_url: str,
    branch: str,
    commit: str,
    *,
    dashboard_api: Optional[str] = None,
    origin: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Verify existing results, then persist a revision-specific association."""
    from b4.kernelci import _commit, _query

    if not b4.can_network:
        raise ValueError('KernelCI lookup disabled in offline mode')
    if not git_url or not branch or not commit:
        raise ValueError('Provide --git-url, --branch and --commit, or use --remove')
    if any(char.isspace() for char in git_url + branch):
        raise ValueError('Repository URL and branch must not contain whitespace')
    sha = _commit(commit)
    message_ids = _message_ids(topdir, series_id)
    origin = origin or str(b4.get_main_config().get('kernelci-origin') or 'maestro')
    if dashboard_api:
        dashboard_api = _endpoint(dashboard_api)
    result = _query(
        topdir,
        git_url,
        branch,
        sha,
        dashboard_api=dashboard_api,
        origin=origin,
        require_results=True,
    )
    # Pin the actual endpoint used, including when it came from kci-dev settings.
    endpoint = _endpoint(result[0]['url'].rsplit('/tree/', 1)[0])
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS links (
                repo TEXT NOT NULL, msgid TEXT NOT NULL, git_url TEXT NOT NULL,
                branch TEXT NOT NULL, commit_id TEXT NOT NULL,
                dashboard_api TEXT NOT NULL, origin TEXT NOT NULL,
                PRIMARY KEY (repo, msgid)
            )
        """)
        conn.executemany(
            'INSERT OR REPLACE INTO links VALUES (?, ?, ?, ?, ?, ?, ?)',
            [
                (_repo(topdir), msgid, git_url, branch, sha, endpoint, origin)
                for msgid in message_ids
            ],
        )
    return result


def remove(topdir: str, series_id: str) -> None:
    message_ids = _message_ids(topdir, series_id)
    if not _path().exists():
        return
    with closing(sqlite3.connect(_path())) as conn, conn:
        conn.executemany(
            'DELETE FROM links WHERE repo = ? AND msgid = ?',
            [(_repo(topdir), msgid) for msgid in message_ids],
        )


def cmd_link(args: argparse.Namespace) -> None:
    topdir = b4.git_get_toplevel()
    try:
        if not topdir:
            raise ValueError('Run this command in the enrolled Git repository')
        if args.remove:
            if any(
                (
                    args.git_url,
                    args.branch,
                    args.commit,
                    args.dashboard_api,
                    args.origin,
                )
            ):
                raise ValueError('Use --remove without checkout coordinates')
            remove(topdir, args.series_id)
            b4.logger.info('Removed the KernelCI link for this email revision')
            return
        result = link(
            topdir,
            args.series_id,
            args.git_url,
            args.branch,
            args.commit,
            dashboard_api=args.dashboard_api,
            origin=args.origin,
        )[0]
    except (OSError, ValueError, sqlite3.Error) as ex:
        b4.logger.critical('%s', ex)
        raise SystemExit(1) from ex
    b4.logger.info('Linked KernelCI results for this email revision')
    b4.logger.info('%s: %s', result['status'].upper(), result['summary'])
    b4.logger.info('%s', result['url'])
    b4.logger.info('Press c in b4 review tui to refresh the linked results')
