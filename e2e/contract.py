# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Exercise the installed SDKs, independent of gateway implementation and internal fixtures.

Use only a disposable local workspace. The negative suite sends a deliberately
invalid credential to every route; the positive suite only invokes reviewed reads.
"""

import argparse
import json
import os
import subprocess
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from bonez_workspace import ApiError, Bonez


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / 'openapi.json').read_text())
OPERATIONS = {op['operationId']: (method, path, op) for path, methods in SCHEMA['paths'].items()
              for method, op in methods.items() if isinstance(op, dict) and 'operationId' in op}


def params(operation):
    args = {}
    for arg in operation.get('parameters', []):
        if not arg.get('required'):
            continue
        schema = arg['schema']
        value = (schema.get('enum') or [None])[0]
        if value is None:
            value = {'integer': 1, 'number': 1, 'boolean': False}.get(schema.get('type'), 'no-credential-test')
        section = {'path': 'path', 'header': 'headers', 'query': 'query'}[arg['in']]
        args.setdefault(section, {})[arg['name']] = value
    if 'requestBody' in operation:
        args['body'] = {}
    return args


def python_call(client, op_id, args):
    try:
        response = client.api.call(op_id, **args)
    except ApiError as exc:
        return {'status': exc.status, 'code': exc.code}
    return {'status': response.status, 'data': response.data, 'etag': response.etag}


def run(token, cases, negative):
    client = Bonez(url=os.environ['BONEZ_URL'], token=token)
    # Do not expose unrelated CI credentials to a test client.
    env = {'PATH': os.environ['PATH'], 'BONEZ_URL': os.environ['BONEZ_URL'], 'BONEZ_TOKEN': token}
    failures = []
    passed = Counter()
    with subprocess.Popen(['node', ROOT / 'e2e/contract_peer.mjs'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=env, text=True) as peer:
        try:
            for op_id, args in cases.items():
                method, _, op = OPERATIONS[op_id]
                if not negative and method != 'get':
                    raise ValueError(f'not a read: {op_id}')
                peer.stdin.write(json.dumps({'id': op_id, 'args': args}) + '\n')
                peer.stdin.flush()
                actual = json.loads(peer.stdout.readline())
                expected = python_call(client, op_id, args)
                if negative:
                    # Check authorization before input validation. The error strings may be localized.
                    ok = expected['status'] == actual['status'] and expected['status'] in (401, 403)
                else:
                    ok = actual == expected and actual['status'] == 200
                if ok:
                    passed[op['x-bonez-domain']] += 1
                else:
                    failures.append((op_id, expected['status'], actual['status']))
        finally:
            peer.stdin.close()
    if peer.returncode:
        raise SystemExit(f'peer exited {peer.returncode}')
    print(f'{"DENIAL" if negative else "READ"}: {sum(passed.values())}/{len(cases)} via Python + TS; {dict(passed)}')
    if failures:
        raise SystemExit(f'failed (operation, Python, TypeScript): {failures}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reads', type=Path, help='JSON map of stable read operation IDs to arguments')
    args = parser.parse_args()
    if os.getenv('BONEZ_TEST') != '1' or urlsplit(os.environ['BONEZ_URL']).hostname != '127.0.0.1':
        raise SystemExit('Requires BONEZ_TEST=1 and a disposable loopback gateway')
    if args.reads:
        run(os.environ['BONEZ_TOKEN'], json.loads(args.reads.read_text()), False)
    else:
        run('invalid-workspace-credential', {key: params(op) for key, (_, _, op) in OPERATIONS.items()}, True)
