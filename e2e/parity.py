# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Black-box check using installed clients. No internal credentials or server imports."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import uuid4

from bonez_workspace import ApiError, Bonez


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(path, *, expected_org=None):
    req = Request(os.environ['BONEZ_URL'].rstrip('/') + '/api/v1alpha1/' + path,
                  headers={'Authorization': 'Bearer ' + os.environ['BONEZ_TOKEN']})
    if expected_org is not None:
        req.add_header('X-Bonez-Expected-Org', expected_org)
    with build_opener(NoRedirect).open(req, timeout=15) as result:
        return json.load(result), result.headers.get('etag')


def ts(action, *args):
    return json.loads(subprocess.check_output(['node', Path(__file__).with_name('peer.mjs'), action, *args],
                                              text=True, timeout=60))


def terraform(binary, skills, saved, api):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        platform = json.loads(subprocess.check_output(['terraform', 'version', '-json']))['platform']
        mirror = root / 'mirror'
        target = mirror / 'registry.terraform.io/bonez-io/bonez/0.0.1' / platform / 'terraform-provider-bonez_v0.0.1'
        target.parent.mkdir(parents=True)
        shutil.copy(binary, target)
        config = root / 'terraform.rc'
        config.write_text('provider_installation { filesystem_mirror { path = ' + json.dumps(str(mirror)) + ' } }\n')
        (root / 'main.tf.json').write_text(json.dumps({
            'terraform': {'required_providers': {'bonez': {'source': 'bonez-io/bonez'}}},
            'resource': {'bonez_skill': {'parity': {'name': saved.name, **saved.spec}}},
        }))
        env = {k: v for k, v in os.environ.items() if not k.startswith('TF_')}
        env.update(TF_CLI_CONFIG_FILE=str(config), TF_INPUT='0', CHECKPOINT_DISABLE='1')

        def tf(*args, expected=0, diagnostic=None):
            result = subprocess.run(['terraform', *args], check=False, env=env, cwd=root, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, timeout=90)
            if result.returncode != expected:
                raise RuntimeError(f'terraform {args[0]} returned {result.returncode} instead of {expected}')
            if diagnostic and diagnostic not in result.stdout:
                raise RuntimeError(f'terraform {args[0]} failed without the expected diagnostic: {diagnostic}')

        tf('init')
        tf('import', 'bonez_skill.parity', saved.name)
        tf('plan', '-detailed-exitcode')
        if os.getenv('BONEZ_TEST_UI_RECEIPT'):
            config_file = root / 'main.tf.json'
            original = config_file.read_text()
            planned = json.loads(original)
            planned['resource']['bonez_skill']['parity']['description'] = 'Planned in Terraform'
            config_file.write_text(json.dumps(planned))
            tf('plan', '-out=stale.tfplan')
            edited = ts('edit', saved.name, saved.id, saved.etag)
            tf('apply', '-no-color', 'stale.tfplan', expected=1, diagnostic='412')
            assert skills.get(saved.name).etag == edited['etag'] != saved.etag
            config_file.write_text(original)
            print('PASS saved Terraform plan rejected after TypeScript update; Python verified the winning edit')
        else:
            skills.update(saved, description='External edit', body='Check changed requirements.')
        tf('plan', '-detailed-exitcode', expected=2)
        tf('apply', '-auto-approve')
        tf('plan', '-detailed-exitcode')
        fresh = skills.get(saved.name)
        assert fresh.id == saved.id and fresh.spec == saved.spec
        tf('destroy', '-auto-approve')
        print('PASS Terraform import / no-op / SDK drift / reconcile / destroy')
        if os.getenv('BONEZ_TEST_RIG') == '1':
            rig = 'tf-' + uuid4().hex[:12]
            path = {'rig_id': rig}
            source = next(row for row in api.call('listRigs').data['items'] if row['ready'])
            routing = api.call('getRig', path={'rig_id': source['id']}).data['spec']['main']['model']
            spec = {'name': 'Terraform review', 'main': {'model': routing, 'timeout_seconds': 60, 'on_unavailable': 'stop'}}
            api.call('putRig', path=path, headers={'if-none-match': '*'}, body=spec)
            config_doc = json.loads((root / 'main.tf.json').read_text())
            config_doc['resource'] = {'bonez_rig': {'review': {'rig_id': rig, 'spec_json': json.dumps(spec, sort_keys=True)}}}
            (root / 'main.tf.json').write_text(json.dumps(config_doc))
            tf('import', 'bonez_rig.review', rig)
            tf('plan', '-detailed-exitcode')
            current = api.call('getRig', path=path)
            api.call('putRig', path=path, headers={'if-match': current.etag}, body=dict(spec, name='External edit'))
            tf('plan', '-detailed-exitcode', expected=2)
            tf('apply', '-auto-approve')
            tf('plan', '-detailed-exitcode')
            assert api.call('getRig', path=path).data['spec']['name'] == spec['name']
            tf('destroy', '-auto-approve')
            try:
                api.call('getRig', path=path)
            except ApiError as exc:
                assert exc.status == 404 and exc.code == 'rig_not_found'
            else:
                raise AssertionError('destroyed rig still present')
            print('PASS Terraform rig import / no-op / SDK drift / reconcile / destroy')


def main():
    if not __debug__ or os.environ.get('BONEZ_TEST') != '1':
        sys.exit('Set BONEZ_TEST=1 in a disposable workspace and enable assertions.')
    client = Bonez()
    skills = client.workspace.skills
    name = 'parity-' + uuid4().hex
    first = skills.create(name, description='Review', body='Check ownership.')
    assert first.revision == 1
    updated = ts('edit', name, first.id, first.etag)
    assert updated['revision'] == 2
    try:
        skills.update(first, **first.spec)
    except ApiError as error:
        assert error.status == 412
    else:
        raise AssertionError('stale Python write after TS update')
    saved = skills.get(name)
    direct, tag = get('skills/' + name)
    assert saved.id == direct['id'] == first.id and saved.etag == tag == updated['etag']
    assert saved.spec == direct['spec'] == updated['spec'] and saved.spec != first.spec
    cli = Path(sys.executable).parent / 'bonez'
    exported = json.loads(subprocess.check_output([cli, 'skills', 'export', name]))
    assert exported == {'name': name, 'spec': saved.spec}
    print('PASS shared skill + stale edit rejection: Python / TS / CLI / HTTP')
    if provider := os.getenv('BONEZ_TEST_PROVIDER'):
        terraform(provider, skills, saved, client.api)
    else:
        skills.delete(saved)
        print('SKIP Terraform: BONEZ_TEST_PROVIDER unset')
    try:
        skills.get(name)
    except ApiError as error:
        assert error.status == 404
    else:
        raise AssertionError('skill still present')
    loop = os.environ['BONEZ_TEST_LOOP']
    key = uuid4().hex
    run = client.runtime.loops.run(loop, request_id=key, input={})
    assert ts('retry', loop, key)['id'] == run.id
    result = client.runtime.runs.wait(run.id, timeout=120)
    raw, _ = get('runs/' + quote(run.id, safe=''))
    assert raw['id'] == result.id == run.id and raw['terminal'] and result.terminal
    assert raw['status'] == result.status == 'succeeded', result.status
    assert raw['steps'] and len(raw['steps']) == len(result.steps)
    print('PASS manual loop: same request across Python and TS, same successful run via HTTP')


if __name__ == '__main__':
    main()
