# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Exercise the runner lifecycle against a real test computer. No command or token is persisted."""

import json
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit
from uuid import uuid4

from journeys import sdk, wait


def checks(api, machine, process):
    good, bad = (os.environ[key] for key in ('BONEZ_TEST_CHECK_SHA', 'BONEZ_TEST_FAIL_SHA'))
    assert good != bad and all(re.fullmatch('[a-f0-9]{40}', sha) for sha in (good, bad))
    name = machine['tag']
    path = {'name': name}
    spec = {'repository': os.environ['BONEZ_TEST_REPO'], 'ref': bad, 'test': 'unittest', 'name': name}
    current = api('createEnvironment', body=spec)
    try:
        assert current['state'] == 'ready' and current['test_state'] == 'not_run' and not current['build_id']
        assert any(row['name'] == name for row in api('listEnvironments')['items'])
        for sha, expected in [(bad, 'failed'), (good, 'passed')]:
            if sha != current['ref']:
                previous = current['spec_hash']
                current = api('updateEnvironment', path=path, body={'ref': sha, 'test': 'unittest', 'expected_spec_hash': previous})
                assert current['spec_hash'] != previous and current['test_state'] == 'not_run'
                api('prepareEnvironment', path=path, query={'runner_tag': name, 'expected_spec_hash': previous}, expect=409)
            query = {'runner_tag': name, 'expected_spec_hash': current['spec_hash']}
            api('prepareEnvironment', path=path, query=query, as_token=os.environ['BONEZ_OTHER_TOKEN'], expect=403)
            receipt = api('prepareEnvironment', path=path, query=query)
            assert receipt['check_runner_id'] == machine['id'] and receipt['test_state'] == 'running'
            process.stdin.write('check\n')
            process.stdin.flush()
            assert process.stdout.readline().strip() == 'checked'
            result = api('getEnvironment', path=path)
            assert result['check_id'] == receipt['check_id'] and result['checked_sha'] == sha
            assert result['test_state'] == expected and not result['build_id']
            if expected == 'failed':
                assert result['failure_code'] == 'environment_test_failed' and result['exit_code'] == 1
            else:
                assert result['exit_code'] == 0
            print('PASS', machine['id'], result['test'], result['checked_sha'], expected, 'exit', result['exit_code'], flush=True)
    finally:
        api('deleteEnvironment', path=path)
    api('getEnvironment', path=path, expect=404)


def runner(api, installer):
    tag = 'check-' + uuid4().hex[:12]
    member = os.environ['BONEZ_OTHER_TOKEN']
    register = {'name': tag, 'tag': tag}
    api('registerRunner', body=register, as_token=member, expect=403)
    machine = api('registerRunner', body=register)
    registration = {'runner_id': machine['id']}
    selector = {'tag': tag}
    try:
        assert machine['status'] == 'waiting' and machine == api('getRunner', path=registration)
        assert api('selectRunners', path=selector)['items'] == [machine]
        assert machine in api('listRunners')['items']
        for action, args in [('renameRunner', {'body': {'name': 'other'}}), ('issueRunnerEnrollment', {}), ('removeRunner', {})]:
            api(action, path=registration, as_token=member, expect=403, **args)
        renamed = api('renameRunner', path=registration, body={'name': tag + '-renamed'})
        assert renamed == dict(machine, name=tag + '-renamed')
        enrollment = api('issueRunnerEnrollment', path=registration)
        match = re.search(r' --token (bzj_[a-f0-9]{48})$', enrollment['command'])
        assert match and match[1] in enrollment['windows_command']
        # A trusted installer, never a shell command received from the service. Only the single-use token
        # goes to stdin. No bearer credentials or SDK configuration pass to the machine process.
        with subprocess.Popen(installer, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                              env={k: os.environ[k] for k in ('HOME', 'PATH')}) as process:
            try:
                process.stdin.write(json.dumps({'token': match[1], 'id': machine['id'], 'tag': tag}) + '\n')
                process.stdin.flush()
                if process.stdout.readline().strip() != 'enrolled':
                    raise RuntimeError('Test installer did not enroll')
                connected = wait(lambda: api('getRunner', path=registration), lambda item: item['status'] == 'connected', 90)
                assert connected == dict(renamed, status='connected')
                assert api('selectRunners', path=selector)['items'] == [connected]
                assert not any(prefix in json.dumps(connected) for prefix in ('bzj_', 'bzc_'))
                checks(api, connected, process)
                assert api('removeRunner', path=registration)['status'] == 'removed'
                assert not api('selectRunners', path=selector)['items']
                process.stdin.write('removed\n')
                process.stdin.flush()
                assert process.stdout.readline().strip() == 'revoked'
            finally:
                process.stdin.close()
                if process.wait(timeout=45):
                    raise RuntimeError('Test installer failed')
    finally:
        assert api('removeRunner', path=registration)['status'] == 'removed'
    print('PASS connected, selected and revoked', machine['id'])


if __name__ == '__main__':
    if (not __debug__ or os.getenv('BONEZ_TEST') != '1' or urlsplit(os.environ['BONEZ_URL']).hostname != '127.0.0.1'
            or not sys.argv[1:]):
        raise SystemExit('Expected disposable loopback workspace and a trusted installer command')
    for language in ('python', 'typescript'):
        with sdk(language, os.environ['BONEZ_TOKEN']) as invoke:
            runner(invoke, sys.argv[1:])
