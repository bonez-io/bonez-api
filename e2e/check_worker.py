# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Opt-in companion for one enrolled Linux computer. Operator controls the mirror and image.

Run once alongside the normal heartbeat. Never expose the machine credential, remote Git
access, mounts or host environment to repository code. A check result is a machine report.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit


def run_check(job, repository, mirror, image):
    sha = job['ref']
    if job['repository'] != repository or job['test'] != 'unittest' or not re.fullmatch('[a-f0-9]{40}', sha):
        raise ValueError('Assignment outside the operator policy')
    if not re.fullmatch('sha256:[a-f0-9]{64}', image):
        raise ValueError('Use the immutable ID of a trusted local image')
    git = ['git', '--no-replace-objects', '--git-dir=' + str(mirror)]
    subprocess.run([*git, 'merge-base', '--is-ancestor', sha, 'refs/heads/main'], check=True, timeout=15)
    # Only the archive, never the mirror or its Git configuration, enters the disposable sandbox.
    cmd = ['docker', 'run', '--pull=never', '--rm', '-i', '--network', 'none', '--read-only', '--cap-drop=ALL',
           '--security-opt', 'no-new-privileges', '--memory', '512m', '--pids-limit', '64', '--cpus', '1',
           '--user', '1000:1000', '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m', '-e', 'HOME=/tmp', '-w', '/tmp',
           '--entrypoint', '/bin/sh', image, '-ec', 'tar xf - && exec timeout -k 3 45 python3 -m unittest discover']
    with subprocess.Popen([*git, 'archive', sha], stdout=subprocess.PIPE) as archive:
        result = subprocess.run(cmd, stdin=archive.stdout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                check=False, timeout=60)
        archive.stdout.close()
        if archive.wait(timeout=10) or result.returncode not in (0, 1):
            raise RuntimeError('Check infrastructure failed; no test verdict submitted')
    return {'attempt': job['id'], 'source_sha': sha, 'exit_code': result.returncode}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True)
    parser.add_argument('--computer', required=True)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--mirror', type=Path, required=True)
    parser.add_argument('--image', required=True)
    args = parser.parse_args()
    url = urlsplit(args.url)
    if (not url.hostname or url.username or url.password or url.path or url.query or url.fragment
            or not re.fullmatch('cmp_[a-f0-9]{8}', args.computer)
            or not (url.scheme == 'https' or (url.scheme == 'http' and url.hostname == '127.0.0.1'
                                              and os.getenv('BONEZ_TEST') == '1'))):
        parser.error('Expected an HTTPS gateway origin and enrolled computer ID')
    credential = sys.stdin.readline().strip()
    if not credential.startswith('bzc_' + args.computer + '_'):
        raise SystemExit('Expected this computer’s credential on stdin')

    def post(action, data=None):
        conn = (HTTPSConnection if url.scheme == 'https' else HTTPConnection)(url.hostname, url.port, timeout=30)
        try:
            conn.request('POST', '/internal/v1/computers/' + args.computer + '/checks/' + action,
                         json.dumps(data) if data else None,
                         {'Content-Type': 'application/json', 'X-Bonez-Token': credential})
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError(f'{action} refused: {response.status}')
            return json.load(response)
        finally:
            conn.close()

    job = post('claim')['check']
    if job is not None:
        result = run_check(job, args.repository, args.mirror.resolve(strict=True), args.image)
        if not post('result', result)['accepted']:
            raise RuntimeError('Result not accepted')
        print('checked')


if __name__ == '__main__':
    main()
