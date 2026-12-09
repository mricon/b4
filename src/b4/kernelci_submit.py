# SPDX-License-Identifier: GPL-2.0-or-later
"""Authenticated patch submission and result tracking through kci-dev."""

import hashlib
import io
import json
import logging
import re
import sqlite3
import sys
import threading
import uuid
from contextlib import closing
from dataclasses import dataclass, field
from email.message import EmailMessage
from importlib import import_module
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO, cast
from urllib.parse import urlparse

import b4
from b4.kernelci import _result, _settings

MAX_PATCHES = 32
MAX_PATCH_BYTES = 10 * 1024 * 1024
_API_LOCK = threading.RLock()


class _ThreadSink:
    """Silence legacy kci-dev stderr output without swallowing TUI output."""

    def __init__(self, stream: TextIO, thread: int) -> None:
        self.stream = stream
        self.thread = thread

    def write(self, text: str) -> int:
        if threading.get_ident() == self.thread:
            return len(text)
        return self.stream.write(text)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.stream, name)


def _call(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    # Some kci-dev helpers still print CLI errors, including server response
    # bodies. Keep them out of the TUI and logs, without silencing other threads.
    with _API_LOCK:
        thread = threading.get_ident()

        class Quiet(logging.Filter):
            def filter(self, record: logging.LogRecord) -> bool:
                return record.thread != thread

        root = logging.getLogger()
        quiet = Quiet()
        null = logging.NullHandler()
        root.addHandler(null)
        handlers = list(root.handlers)
        for handler in handlers:
            handler.addFilter(quiet)
        stderr = sys.stderr
        sys.stderr = cast(TextIO, _ThreadSink(stderr, thread))
        try:
            return method(*args, **kwargs)
        finally:
            sys.stderr = stderr
            for handler in handlers:
                handler.removeFilter(quiet)
            root.removeHandler(null)


def _repo(topdir: str) -> str:
    common = b4.git_get_common_dir(topdir)
    if not common:
        raise ValueError('Not in a Git repository')
    return str(Path(common).resolve())


@dataclass
class Submission:
    topdir: str
    message_ids: List[str]
    subject: str
    revision: int
    patches: List[str] = field(repr=False)
    cfg: Dict[str, Any] = field(repr=False)
    instance: str
    base_commit: Optional[str] = None
    checkout: str = ''
    jobs: List[str] = field(default_factory=list)
    platforms: List[str] = field(default_factory=list)
    base: Dict[str, Any] = field(default_factory=dict)
    repeat: bool = False

    @property
    def endpoint(self) -> Dict[str, Any]:
        return dict(self.cfg[self.instance])


def settings(topdir: str) -> tuple[Dict[str, Any], str]:
    if not b4.can_network:
        raise ValueError('KernelCI requests are disabled in offline mode')
    cfg, instance = _settings(b4.get_main_config(), topdir, dashboard=False)
    if not instance:
        raise ValueError('Set b4.kernelci-settings and select a KernelCI instance')
    for key in ('api', 'pipeline'):
        value = cfg[instance].get(key)
        parsed = urlparse(value) if isinstance(value, str) else None
        if (
            not parsed
            or parsed.scheme not in ('http', 'https')
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(f'Configure a valid {key} URL in the kci-dev instance')
    return cfg, instance


def _client(cfg: Dict[str, Any], instance: str) -> Any:
    try:
        api = import_module('kcidev.api')
    except ImportError as ex:
        raise ValueError('Install b4[tui,kernelci] to request KernelCI tests') from ex
    return api.KernelCIClient(cfg=cfg, instance=instance)


def prepare(topdir: str, message_id: str, msgs: List[EmailMessage]) -> Submission:
    """Freeze the selected revision, without uploading or changing Git state."""
    cfg, instance = settings(topdir)
    token = cfg[instance].get('token')
    if not isinstance(token, str) or not token.strip():
        raise ValueError('Configure token in the selected kci-dev instance')
    mailbox = b4.LoreMailbox()
    for msg in msgs:
        mailbox.add_message(msg)
    selected = mailbox.msgid_map.get(message_id)
    if selected is None or selected.reply:
        raise ValueError('The selected series message is missing from the thread')
    series = mailbox.get_series(
        revision=selected.revision, reroll=False, codereview_trailers=False
    )
    if not series or not series.complete:
        raise ValueError('The complete selected revision is required for submission')
    members = [p for p in series.patches if p is not None]
    if message_id not in [p.msgid for p in members]:
        raise ValueError('The selected message does not belong to this revision')
    if not 1 <= series.expected <= MAX_PATCHES:
        raise ValueError(f'KernelCI accepts between 1 and {MAX_PATCHES} patches')
    patches = []
    for patch in series.patches[1:]:
        if patch is None or not patch.has_diff or patch.revision != selected.revision:
            raise ValueError(
                'The complete selected revision is required for submission'
            )
        # Decode MIME using b4, preserving authorship and patch order, without
        # adding review trailers or sending the cover letter as a patch.
        buf = io.BytesIO()
        b4.save_git_am_mbox([patch.get_am_message(add_trailers=False)], buf)
        data = buf.getvalue()
        if len(data) > MAX_PATCH_BYTES:
            raise ValueError('A patch exceeds the KernelCI 10 MiB limit')
        if (
            b'\x00' in data
            or b'GIT binary patch' in data
            or re.search(rb'^Binary files .* differ$', data, re.MULTILINE)
        ):
            raise ValueError('KernelCI does not accept binary patches')
        patches.append(data.decode('utf-8'))
    return Submission(
        str(Path(topdir).resolve()),
        [p.msgid for p in members],
        series.subject or selected.subject,
        series.revision,
        patches,
        cfg,
        instance,
        series.base_commit,
    )


def inspect_checkout(
    submission: Submission,
    checkout: str,
    jobs: List[str],
    platforms: List[str],
    repeat: bool = False,
) -> Submission:
    """Read the chosen base before the user submits the request."""
    if not b4.can_network:
        raise ValueError('KernelCI requests are disabled in offline mode')
    if not re.fullmatch(r'[0-9a-f]{24}', checkout):
        raise ValueError('Enter a 24-character checkout node ID')
    client = _client(submission.cfg, submission.instance)
    try:
        node = _call(client.get_node, checkout)
    except Exception as ex:
        raise ValueError(
            'Could not read the checkout from the selected instance'
        ) from ex
    if (
        not isinstance(node, dict)
        or node.get('id') != checkout
        or node.get('name') != 'checkout'
    ):
        raise ValueError('The node is not a KernelCI checkout')
    if node.get('result') != 'pass' or node.get('state') not in (
        'available',
        'closing',
        'done',
    ):
        raise ValueError('The checkout is not ready; wait for a successful checkout')
    artifacts = node.get('artifacts') or {}
    if not isinstance(artifacts, dict) or not artifacts.get('tarball'):
        raise ValueError(
            'The checkout has no source tarball; choose a checkout with a tarball artifact'
        )
    data = node.get('data') or {}
    revision = data.get('kernel_revision', {}) if isinstance(data, dict) else {}
    if not isinstance(revision, dict):
        raise ValueError('The checkout has no complete kernel revision')
    if not all(revision.get(k) for k in ('url', 'branch', 'commit')):
        raise ValueError('The checkout has no complete kernel revision')
    submission.checkout = checkout
    submission.jobs = list(jobs)
    submission.platforms = list(platforms)
    submission.base = dict(revision)
    submission.repeat = repeat
    return submission


def _db() -> sqlite3.Connection:
    path = Path(b4.get_data_dir()) / 'review' / 'kernelci.sqlite3'
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL,
            repo TEXT NOT NULL, api TEXT NOT NULL, pipeline TEXT NOT NULL,
            checkout TEXT NOT NULL, state TEXT NOT NULL,
            node_id TEXT NOT NULL DEFAULT '', tree_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS messages (
            request_id INTEGER NOT NULL, msgid TEXT NOT NULL,
            PRIMARY KEY (request_id, msgid)
        );
    """)
    return conn


def submit(submission: Submission) -> Dict[str, str]:
    """Submit once; retain an intent record if the remote outcome is unknown."""
    if not b4.can_network:
        raise ValueError('KernelCI requests are disabled in offline mode')
    if not submission.checkout or not submission.base:
        raise ValueError('Inspect the checkout before submitting')
    endpoint = submission.endpoint
    client = _client(submission.cfg, submission.instance)
    fingerprint = hashlib.sha256(
        json.dumps(
            [
                _repo(submission.topdir),
                endpoint['api'],
                endpoint['pipeline'],
                submission.checkout,
                submission.patches,
                submission.jobs,
                submission.platforms,
            ]
        ).encode()
    ).hexdigest()
    with closing(_db()) as conn:
        try:
            with conn:
                conn.execute('BEGIN IMMEDIATE')
                exists = conn.execute(
                    'SELECT id FROM requests WHERE fingerprint = ? OR fingerprint LIKE ?',
                    (fingerprint, fingerprint + ':%'),
                ).fetchone()
                if exists and not submission.repeat:
                    raise ValueError(
                        'This request was already sent or has an unknown outcome. Check its results, or explicitly select Submit another run.'
                    )
                if submission.repeat:
                    fingerprint += ':' + uuid.uuid4().hex
                row = conn.execute(
                    'INSERT INTO requests (fingerprint, repo, api, pipeline, checkout, state)'
                    ' VALUES (?, ?, ?, ?, ?, ?)',
                    (
                        fingerprint,
                        _repo(submission.topdir),
                        endpoint['api'],
                        endpoint['pipeline'],
                        submission.checkout,
                        'pending',
                    ),
                )
                request_id = row.lastrowid
                conn.executemany(
                    'INSERT INTO messages VALUES (?, ?)',
                    [(request_id, mid) for mid in submission.message_ids],
                )
        except sqlite3.IntegrityError as ex:
            raise ValueError(
                'This request was already sent or has an unknown outcome; check its results before retrying'
            ) from ex
        try:
            response = _call(
                client.trigger_patchset,
                submission.checkout,
                patches=submission.patches,
                job_filter=submission.jobs or None,
                platform_filter=submission.platforms or None,
            )
            node = response.get('node', {}) if isinstance(response, dict) else {}
            node_id, tree_id = node.get('id'), node.get('treeid')
            if not isinstance(node_id, str) or not re.fullmatch(
                r'[0-9a-f]{24}', node_id
            ):
                raise ValueError('No patchset ID returned')
            if not isinstance(tree_id, str) or not tree_id:
                raise ValueError('No tree ID returned')
        except Exception as ex:
            # Never print remote error bodies: they can echo request payloads
            # or credentials. A failed response may follow a successful POST.
            raise ValueError(
                'KernelCI submission outcome is unknown. Check the pipeline before retrying; the request was recorded locally.'
            ) from ex
        try:
            with conn:
                conn.execute(
                    'UPDATE requests SET state = ?, node_id = ?, tree_id = ? WHERE id = ?',
                    ('submitted', node_id, tree_id, request_id),
                )
        except sqlite3.Error as ex:
            raise ValueError(
                f'KernelCI accepted patchset {node_id}, but its receipt could not be saved. Keep this ID before retrying.'
            ) from ex
    return {'node_id': node_id, 'tree_id': tree_id, 'instance': submission.instance}


def check_submission(msgid: str, topdir: str) -> Optional[List[Dict[str, str]]]:
    """Check only the recorded patchset tree, never the unpatched base."""
    cfg, instance = _settings(b4.get_main_config(), topdir, dashboard=False)
    if not instance or not all(cfg[instance].get(k) for k in ('api', 'pipeline')):
        return None
    cfg, instance = settings(topdir)
    endpoint = cfg[instance]
    with closing(_db()) as conn:
        row = conn.execute(
            'SELECT r.* FROM requests r JOIN messages m ON r.id = m.request_id'
            ' WHERE r.repo = ? AND r.api = ? AND r.pipeline = ? AND m.msgid = ?'
            ' ORDER BY r.id DESC LIMIT 1',
            (_repo(topdir), endpoint['api'], endpoint['pipeline'], msgid),
        ).fetchone()
    if row is None:
        return None
    if row['state'] != 'submitted':
        return _result(
            'warn',
            'KernelCI submission outcome is unknown; check the pipeline before retrying',
        )
    client = _client(cfg, instance)
    details = (
        f'Instance: {instance}\nPatchset node: {row["node_id"]}\nTree: {row["tree_id"]}'
    )
    url = f'{endpoint["api"].rstrip("/")}/latest/node/{row["node_id"]}'
    try:
        root = _call(client.get_node, row['node_id'])
        if (
            root.get('id') != row['node_id']
            or root.get('treeid') != row['tree_id']
            or root.get('name') != 'patchset'
        ):
            raise ValueError('Mismatched patchset')
        if root.get('result') in ('fail', 'incomplete'):
            return _result('fail', 'KernelCI patchset failed', details, url)
        nodes: Dict[str, Dict[str, Any]] = {}
        truncated = True
        for offset in range(0, 10000, 200):
            page = _call(
                client.get_nodes,
                limit=200,
                offset=offset,
                filters=[f'treeid={row["tree_id"]}'],
            )
            if not isinstance(page, list):
                raise ValueError('Invalid job list')
            for node in page:
                if node.get('treeid') != row['tree_id']:
                    raise ValueError('Mismatched job tree')
                if node.get('id') != row['node_id']:
                    nodes[node['id']] = node
            if len(page) < 200:
                truncated = False
                break
    except Exception:
        return _result('warn', 'KernelCI patchset results unavailable', details, url)
    passed = failed = other = 0
    for node in nodes.values():
        if node.get('result') in ('fail', 'incomplete'):
            failed += 1
        elif node.get('state') == 'done' and node.get('result') == 'pass':
            passed += 1
        else:
            other += 1
    pending = root.get('state') != 'done' or root.get('result') != 'pass'
    status = (
        'fail'
        if failed
        else 'warn'
        if pending or other or not passed or truncated
        else 'pass'
    )
    summary = (
        f'Patchset jobs: {passed} passed, {failed} failed, {other} pending or other'
    )
    details += '\nSnapshot of reported jobs; scheduling may still be in progress.'
    if truncated:
        details += '\nJob list truncated after 10000 nodes.'
    return _result(status, summary, details, url)
