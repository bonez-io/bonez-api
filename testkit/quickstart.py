# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Run with python3 testkit/check.py python3 testkit/quickstart.py."""

import json
import os
from http.client import HTTPConnection
from urllib.parse import quote, urlsplit


def request(method, path, status, body=None, **headers):
    origin = urlsplit(os.environ.get('BONEZ_URL', ''))
    if (origin.scheme != 'http' or origin.hostname != '127.0.0.1' or not origin.port
            or os.getenv('BONEZ_TEST') != '1' or os.getenv('BONEZ_TOKEN') != 'fixture-admin'):
        raise SystemExit('Run python3 testkit/check.py python3 testkit/quickstart.py from the project root.')
    connection = HTTPConnection('127.0.0.1', origin.port, timeout=5)
    try:
        connection.request(method, '/api/v1alpha1/' + path, json.dumps(body) if body is not None else None,
                           {'Authorization': 'Bearer fixture-admin', 'Content-Type': 'application/json',
                            'X-Bonez-Expected-Org': 'example', **headers})
        response = connection.getresponse()
        data = json.load(response)
        if response.status != status:
            raise SystemExit(f'{method} {path}: expected {status}, received {response.status}')
        return data, response.getheader('ETag')
    finally:
        connection.close()


def main():
    workspace, _ = request('GET', 'workspace', 200)
    print('Workspace:', workspace['slug'])

    skill = {'description': 'Review a proposal', 'body': 'Check dependencies.'}
    first, tag = request('PUT', 'skills/review', 200, skill, **{'If-None-Match': '*'})
    edit = dict(skill, body='Check dependencies and owners.')
    updated, _ = request('PUT', 'skills/review', 200, edit, **{'If-Match': tag})
    request('PUT', 'skills/review', 412, skill, **{'If-Match': tag})
    print(f"Skill: revision {first['revision']} -> {updated['revision']}; stale edit refused (412)")

    # This preconfigured loop is independent of the skill. Simulate losing the first response.
    path = 'loops/demo-review/runs'
    event = {'request_id': 'proposal-42', 'input': {'change': 42}}
    accepted, _ = request('POST', path, 202, event)
    replay, _ = request('POST', path, 202, event)
    if accepted['id'] != replay['id']:
        raise SystemExit('Retry started a different run')
    request('POST', path, 409, dict(event, input={'change': 43}))
    print('Run: same ID on retry; changed input refused (409)')
    result, _ = request('GET', 'runs/' + quote(replay['id'], safe=''), 200)
    if not result['terminal'] or result['status'] != 'succeeded':
        raise SystemExit('Expected the local review to finish successfully')
    print('Result:', result['steps'][0]['handoff'])


if __name__ == '__main__':
    main()
