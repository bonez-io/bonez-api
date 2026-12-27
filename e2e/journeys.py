# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Run each workflow through both installed SDKs on an isolated local workspace.

No gateway source or nonpublic endpoints. Do not retry mutations here: a lost
write must retain its request key. Keep all service credentials in memory.
"""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
from contextlib import contextmanager
from http.client import HTTPConnection
from urllib.parse import urlsplit
from uuid import uuid4

from contract import OPERATIONS, ROOT, Bonez, python_call


@contextmanager
def sdk(language, token, *, expected_org=None):
    url = os.environ['BONEZ_URL']
    client = Bonez(url=url, token=token, expected_org=expected_org)
    peer = None
    if language == 'typescript':
        env = {'PATH': os.environ['PATH'], 'BONEZ_URL': url, 'BONEZ_TOKEN': token}
        if expected_org is not None:
            env['BONEZ_EXPECTED_ORG'] = expected_org
        peer = subprocess.Popen(['node', ROOT / 'e2e/contract_peer.mjs'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                env=env, text=True)
    passed = set()

    def call(op, *, expect=None, as_token=None, receipt=False, **args):
        if peer:
            peer.stdin.write(json.dumps({'id': op, 'args': args, 'token': as_token}) + '\n')
            peer.stdin.flush()
            result = json.loads(peer.stdout.readline())
        else:
            result = python_call(Bonez(url=url, token=as_token, expected_org=expected_org) if as_token else client, op, args)
        status = result['status']
        if expect is None:
            expect = next(int(code) for code in OPERATIONS[op][2]['responses'] if code.startswith('2'))
        if status != expect:
            raise AssertionError(f'{language} {op}: expected {expect}, got {status} {result.get("code", "")}')
        if status < 300:
            passed.add(op)
        return result if receipt or status >= 400 else result['data']

    try:
        yield call
        print(language, 'PASS', len(passed), 'successful operations:', ' '.join(sorted(passed)), flush=True)
    finally:
        if peer:
            peer.stdin.close()
            if peer.wait(timeout=10):
                raise RuntimeError('SDK subprocess failed')


def wait(fetch, ready, seconds=120):
    deadline = time.monotonic() + seconds
    while True:
        row = fetch()
        if ready(row):
            return row
        if time.monotonic() >= deadline:
            raise TimeoutError('No terminal receipt; inspect this workspace before retrying')
        time.sleep(1)


def identity(call, active_run=None):
    name = 'access-' + uuid4().hex[:12]
    path = {'name': name}
    skill = call('putSkill', path=path, headers={'if-none-match': '*'}, receipt=True,
                 body={'description': 'Review', 'body': 'Verify the owner.'})
    try:
        account = call('createServiceAccount', body={'name': name, 'approval_policy': 'per_use',
                       'vault_item_id': os.environ.get('BONEZ_VAULT_ITEM_ID'),
                       'grant': {'capability': 'skills.read', 'skill_name': name}})
        grant = {'account_id': account['id']}
        try:
            assert account['vault_item_id'] == os.environ.get('BONEZ_VAULT_ITEM_ID')
            if target := os.getenv('BONEZ_TARGET_TOKEN'):
                call('getServiceAccount', path=grant, as_token=target, expect=404)
            issued = call('issueServiceToken', path=grant)
            token = issued['token']
            assert token not in json.dumps(call('getServiceAccount', path=grant))
            call('getSkill', path=path, as_token=token, expect=403)
            call('getServiceSkill', path=path, as_token=token, expect=403)
            call('approveServiceRead', path=grant, body={'token_version': issued['token_version'],
                                                         'revision': skill['data']['revision']})
            assert call('getServiceSkill', path=path, as_token=token) == skill['data']
            call('getServiceSkill', path=path, as_token=token, expect=403)
            if active_run:
                # The caller is waiting on a real loop approval. A second read is explicitly
                # authorized first: the earlier consumption cannot explain the denial below.
                call('approveServiceRead', path=grant, body={'token_version': issued['token_version'],
                                                             'revision': skill['data']['revision']})
                assert call('getServiceAccount', path=grant)['approved_revision'] == skill['data']['revision']
                assert not call('getRun', path=active_run)['terminal']
        finally:
            call('revokeServiceAccount', path=grant)
        call('getServiceSkill', path=path, as_token=token, expect=401)
        if active_run:
            assert not call('getRun', path=active_run)['terminal']
            assert call('getServiceAccount', path=grant)['revoked_at']
            print('PASS revoked while run pending:', active_run['id'], account['id'], flush=True)
    finally:
        call('deleteSkill', path=path, headers={'if-match': skill['etag']})


def personal(call):
    other = os.environ['BONEZ_OTHER_TOKEN']
    assert call('getWorkspace') == call('getWorkspace', as_token=other)
    for op in ('listMyTimers', 'getMyNotificationPreferences', 'getMyAssistantCapabilities'):
        assert call(op)
    watch = call('createMyWatch', body={'operation': 'bonez.session.state_changed', 'once': True, 'expires_in_s': 300,
                 'why': 'SDK owner isolation', 'match': [{'pointer': '/session_id', 'equals': 'ses_' + uuid4().hex}]})
    path = {'watch_id': watch['id']}
    try:
        assert watch in call('listMyWatches')['items']
        assert call('getMyWatch', path=path) == watch
        call('getMyWatch', path=path, as_token=other, expect=404)
        call('updateMyWatch', path=path, body={'state': 'paused'}, as_token=other, expect=404)
        call('deleteMyWatch', path=path, as_token=other, expect=404)
        assert call('updateMyWatch', path=path, body={'state': 'paused'})['state'] == 'paused'
    finally:
        call('deleteMyWatch', path=path)


def model(call):
    assert call('getSystemModelSchema')['types']
    item = call('querySystemModel', body={'type': 'Repository', 'limit': 1})['items'][0]
    target = {'type': 'Repository', 'key': item['key']}
    assert call('getSystemModelRecord', query=target)['provenance']['producer']
    ref = 'Repository:' + item['key']
    memory = call('saveMemory', body={'about': [ref], 'description': 'SDK check ' + uuid4().hex[:10],
                                      'content': 'Use synthetic inputs in the test workspace.'})
    try:
        assert any(row['id'] == memory['id'] for row in call('recallMemories', body={'refs': [ref]})['items'])
    finally:
        call('closeMemory', path={'memory': memory['id']}, body={'reason': 'Fixture complete.'})
    path = {'source': 'runbooks', 'key': uuid4().hex}
    link = {'alias': 'checkout', **target}
    body = {'expected_revision': 0, 'alias': 'checkout', 'value': 'draft', 'mapping': {'version': 1, 'aliases': [link]}}
    assert call('previewModelSourceRecord', path=path, body=body)['link'] == link
    call('getModelSourceRecord', path=path, expect=404)
    result = call('applyModelSourceRecord', path=path, body=body)
    try:
        assert call('applyModelSourceRecord', path=path, body=body)['action'] == 'unchanged'
        update = dict(body, value='ready', expected_revision=1, mapping={'version': 2, 'aliases': [link]})
        result = call('applyModelSourceRecord', path=path, body=update)
        assert call('getModelSourceRecord', path=path)['revision'] == 2
        call('applyModelSourceRecord', path=path, body=body, expect=409)
    finally:
        call('removeModelSourceRecord', path=path, query={'revision': result['revision']})
    call('getModelSourceRecord', path=path, expect=404)


def workspace(call):
    assert call('getWorkspace')['id'] and any(m['role'] == 'admin' for m in call('listWorkspaceMembers')['items'])
    call('exportWorkspace', as_token=os.environ['BONEZ_OTHER_TOKEN'], expect=403)
    for op in ('listAgents', 'listLoops', 'listPlugins'):
        assert 'items' in call(op)
    assert call('listWorkspaceRepositories')['items'] and 'ready' in call('getWorkspaceOnboarding')
    name = 'transfer-' + uuid4().hex[:12]
    path = {'name': name}
    spec = {'description': 'Test import', 'body': 'Use __vault_budget__.'}
    saved = call('putSkill', path=path, body=spec, headers={'if-none-match': '*'}, receipt=True)
    try:
        exported = call('exportWorkspace')
        assert dict(name=name, **spec) in exported['skills']
    finally:
        call('deleteSkill', path=path, headers={'if-match': saved['etag']})
    manifest = {'version': exported['version'], 'skills': [dict(name=name, **spec)], 'vendors': [], 'repositories': []}
    kw = {'as_token': os.environ.get('BONEZ_TARGET_TOKEN')}
    if kw['as_token']:
        assert call('getWorkspace', **kw)['id'] != call('getWorkspace')['id']
        if os.getenv('BONEZ_TEST_CLEAN_IMPORT') == '1':
            assert not call('exportWorkspace', **kw)['skills']
            selected = exported['repositories'][0]
            with_scm = dict(manifest, vendors=[selected['provider']], repositories=[selected])
            missing = call('previewWorkspaceImport', body=with_scm, **kw)
            assert missing['missing_bindings']['repositories'] == [selected]
            assert missing['next_action'] == {'kind': 'vendor_consent', 'vendor': selected['provider'],
                                              'path': '/settings/integrations'}
    plan = call('previewWorkspaceImport', body=manifest, **kw)
    assert plan['create'] == [name] and plan['missing_bindings']['vault_placeholders']
    if os.getenv('BONEZ_TEST_CLEAN_IMPORT') == '1':
        assert plan['next_action']['kind'] == 'add_vault_item'
        # Explicitly drop the optional SCM selection and rebind the skill to the target owner's vault name.
        spec = dict(spec, body='Use ' + os.environ['BONEZ_TEST_TARGET_PLACEHOLDER'] + '.')
        manifest['skills'] = [dict(name=name, **spec)]
        resolved = call('previewWorkspaceImport', body=manifest, **kw)
        assert not any(resolved['missing_bindings'].values()) and resolved['next_action'] is None
        print('PASS consent handoff and explicit target vault rebind')
    assert call('importWorkspace', body=manifest, **kw)['created'] == [name]
    restored = call('getSkill', path=path, receipt=True, **kw)
    try:
        assert restored['data']['spec'] == spec
        assert call('importWorkspace', body=manifest, **kw)['created'] == []
    finally:
        call('deleteSkill', path=path, headers={'if-match': restored['etag']}, **kw)
    print('Import target:', 'second workspace' if kw['as_token'] else 'same workspace')


def usage(call):
    data = call('getUsage')
    assert {'plan', 'calls', 'spend_limit_usd', 'concurrent_agents', 'bonez_turn_denial'} <= data.keys()
    call('getUsage', as_token=os.environ['BONEZ_OTHER_TOKEN'], expect=403)
    print('Usage access:', data['access'], 'denial:', bool(data['bonez_turn_denial']))
    if limited := os.getenv('BONEZ_QUOTA_TOKEN'):
        refusal = call('getUsage', as_token=limited)['bonez_turn_denial']
        assert refusal['status'] == 402 and refusal['code'] == 'payment_required'
        assert refusal['human_action'] and refusal['billing_url'].endswith('/settings/billing')
        print('Expired trial:', refusal['code'], refusal['human_action'])


def evidence(call):
    if os.getenv('BONEZ_TEST_CLOUD') == '1':
        call('getEvidenceCloud')
        if source := os.environ.get('BONEZ_TEST_LOG_SOURCE'):
            probe = dict(json.loads(source), minutes=2, limit=1)
            assert call('lookupCloudLogs', body=probe)['resource_id']
    db = next(row for row in call('listEvidenceDatabases')['items'] if row['name'] == 'Sample shop (PostgreSQL)')
    path = {'connection_id': db['connection_id']}
    if target := os.getenv('BONEZ_TARGET_TOKEN'):
        call('checkTablePresence', path=path, body={'schema_name': 'shop', 'table': 'orders'}, as_token=target, expect=403)
    assert 'shop' in call('getEvidenceSchema', path=path)['schemas']
    result = call('checkTablePresence', path=path, body={'schema_name': 'shop', 'table': 'orders'})
    assert result['has_rows'] and result['resource_id'].endswith('/shop/orders') and 'rows' not in result


def rigs(call):
    ready = next(r for r in call('listRigs')['items'] if r['ready'])
    model_id = call('getRig', path={'rig_id': ready['id']})['spec']['main']['model']
    name = 'routing-' + uuid4().hex[:12]
    path = {'rig_id': name}
    spec = {'name': 'Routing check', 'main': {'model': model_id, 'timeout_seconds': 60, 'on_unavailable': 'stop'}}
    call('validateRig', path=path, body=spec)
    saved = call('putRig', path=path, headers={'if-none-match': '*'}, body=spec, receipt=True)
    headers = {'if-match': saved['etag']}
    try:
        assert call('putRig', path=path, headers=headers, body=spec, receipt=True)['etag'] == saved['etag']
        agent = call('createAgent', body={'handle': name, 'request_id': name, 'spec': {
                     'display_name': 'SDK routing', 'rig': {'mode': 'rig', 'rig': name}}})
        try:
            binding = call('getAgentRig', path={'handle': name})
            assert binding['rig']['id'] == name and binding['rig']['spec']['main']['timeout_seconds'] == 60
            assert call('deleteRig', path=path, headers=headers, expect=409)['code'] == 'rig_in_use'
        finally:
            call('updateAgent', path={'handle': name}, body={'request_id': name + '-reset',
                 'expected_version': agent['version'], 'spec': dict(agent['spec'], rig={'mode': 'default'})})
    finally:
        call('deleteRig', path=path, headers=headers)
    assert call('getRig', path=path, expect=404)['code'] == 'rig_not_found'


def rig_etags(call):
    """Needs per-rig ETags (#13): a tag follows one rig's stored spec and is never reused."""
    ready = next(r for r in call('listRigs')['items'] if r['ready'])
    model_id = call('getRig', path={'rig_id': ready['id']})['spec']['main']['model']
    spec = {'name': 'ETag check', 'main': {'model': model_id, 'timeout_seconds': 60, 'on_unavailable': 'stop'}}
    edit = dict(spec, name='ETag edit')
    paths = [{'rig_id': 'etag-' + uuid4().hex[:12]} for _ in range(3)]
    created = []

    def read(path):
        return call('getRig', path=path, receipt=True)

    def put(path, body, tag=None):
        headers = {'if-match': tag} if tag else {'if-none-match': '*'}
        return call('putRig', path=path, headers=headers, body=body, receipt=True)['etag']

    def delete(path, tag):
        call('deleteRig', path=path, headers={'if-match': tag})

    def stale(path, tag):
        before = read(path)
        headers = {'if-match': tag}
        call('putRig', path=path, headers=headers, body=dict(spec, name='Stale write'), expect=412)
        call('deleteRig', path=path, headers=headers, expect=412)
        assert read(path) == before

    try:
        for path in paths:
            put(path, spec)
            created.append(path)
        tags = [read(path)['etag'] for path in paths]
        tags = [put(path, edit, tag) for path, tag in zip(paths, tags)]
        for path, tag in zip(paths, tags):
            delete(path, tag)

        path = paths[0]
        first = put(path, spec)
        assert put(path, spec, first) == first
        second = put(path, edit, first)
        stale(path, first)
        put(path, spec, second)
        stale(path, first)

        # One version per incarnation, so a counter that restarts would repeat this tag.
        path = paths[1]
        first = put(path, spec)
        delete(path, first)
        put(path, spec)
        stale(path, first)
    finally:
        for path in created:
            if any(r['id'] == path['rig_id'] for r in call('listRigs')['items']):
                delete(path, read(path)['etag'])


def library(call):
    catalog = call('listLibrarySources')
    repo = os.environ['BONEZ_TEST_REPO']
    chosen = {kind: next(r['pin'] for r in catalog[kind + 's'] if r['repository'] == repo)
              for kind in ('skill', 'command', 'rule')}
    plugin = next(r for r in catalog['plugins'] if r['pin']['name'] == '@bonez/pi-video-review')
    allowed = ['video_review_frames', 'video_review_gates', 'video_review_list', 'video_review_score']
    selection = dict(chosen, repository=repo, plugin=plugin['pin'], guardrail={'allowed_plugin_tools': allowed})
    handle = 'assets-' + uuid4().hex[:12]
    path = {'handle': handle}
    agent = call('createAgent', body=dict(path, request_id=handle, spec={'display_name': 'Library proof'}))
    body = {'expected_version': agent['version'], 'selection': selection}
    denied = dict(selection, guardrail={'allowed_plugin_tools': []})
    call('applyAgentLibrary', path=path, body=dict(body, selection=denied), expect=403)
    bound = call('applyAgentLibrary', path=path, body=body)
    try:
        assert bound['in_sync'] and bound['effective_plugin_sha256'] == plugin['pin']['sha256']
        assert call('getAgentLibrary', path=path) == bound
        assert call('applyAgentLibrary', path=path, body=dict(body, expected_version=bound['agent_version'])) == bound
    finally:
        call('removeAgentLibrary', path=path, query={'expected_version': bound['agent_version']})


def execution(call):
    name = 'build-' + uuid4().hex[:12]
    path = {'name': name}
    assert 'items' in call('listRunners') and 'items' in call('listEnvironments')
    if os.getenv('BONEZ_TEST_ENROLL') == '1':
        runner = call('registerRunner', body={'name': name, 'tag': name})
        registration = {'runner_id': runner['id']}
        try:
            assert runner == call('getRunner', path=registration)
            assert runner in call('selectRunners', path={'tag': name})['items']
            assert call('renameRunner', path=registration, body={'name': name + '-renamed'})['id'] == runner['id']
            call('issueRunnerEnrollment', path=registration)
        finally:
            call('removeRunner', path=registration)
    else:
        print('SKIP runner enrollment: requires a configured test box')
    recipe = {'repository': os.environ['BONEZ_TEST_REPO'], 'ref': 'main', 'test': 'readme'}
    call('createEnvironment', body=dict(recipe, **path))
    try:
        def finish():
            row = wait(lambda: call('getEnvironment', path=path), lambda r: r['state'] in ('ready', 'failed'), 300)
            assert row['state'] == 'ready', row['failure_code']
            if not row['build_id']:
                print('SKIP repository check: buildless workspace')
            else:
                assert row['test_state'] == 'passed'
        finish()
        call('prepareEnvironment', path=path)
        finish()
        status = call('getEnvironment', path=path)
        change = {'ref': 'main', 'expected_spec_hash': status['spec_hash'], 'test': 'unittest'}
        updated = call('updateEnvironment', path=path, body=change)
        assert updated['spec_hash'] != status['spec_hash']
        final = wait(lambda: call('getEnvironment', path=path), lambda r: r['state'] in ('ready', 'failed'), 300)
        if final['build_id']:
            assert final['test_state'] == 'failed' and final['exit_code'], 'Use a fixture with a failing unittest'
        else:
            assert final['test_state'] == 'not_run'
    finally:
        call('deleteEnvironment', path=path)


def operations(call):
    tasks = call('listBoardTasks')['items']
    if task := os.environ.get('BONEZ_TEST_BOARD_TASK'):
        assert any(row['id'] == task and row['source'] == 'user' for row in tasks)
        assert not any(row['id'] == task for row in call('listBoardTasks', as_token=os.environ['BONEZ_OTHER_TOKEN'])['items'])
    assert call('listSuggestions', query={'kind': 'finding'})['items']
    mine = call('listSuggestions', query={'scope': 'mine'})['items'][0]
    path = {'suggestion_id': mine['id']}
    assert call('getSuggestion', path=path)['id'] == mine['id']
    call('getSuggestion', path=path, as_token=os.environ['BONEZ_OTHER_TOKEN'], expect=404)
    # Accept only a recommendation explicitly selected from the synthetic fixture.
    key = os.environ.get('BONEZ_TEST_SUGGESTION_' + call.language.upper())
    if not key:
        print('SKIP acceptance: choose a fresh fixture suggestion')
        return
    path = {'suggestion_id': key}
    review = call('getSuggestion', path=path)
    assert review['agent_handles'] and review['run_id'] and review['status'] == 'suggested'
    args = {'expected_revision': review['revision']}
    if review['kind'] == 'loop':
        args['name'] = 'sdk-review-' + uuid4().hex[:12]
    result = call('acceptSuggestion', path=path, body=args)
    assert result['created_agents'] or result['loop_name']
    assert call('getSuggestion', path=path)['status'] == 'accepted'


def integrations(call):
    """Use a signed, disposable webhook connection provisioned by the fixture owner."""
    if os.getenv('BONEZ_TEST_MCP_DIRECTORY'):
        from release_provider import release, serve

        with serve() as provider:
            source = integration_delivery(call, 'unix://workspace-mcp/mcp', 'release_head')
            expected = release()
            assert source == {'title': expected['title'], 'url': expected['contentUrl']}
            assert provider.reads == 1, 'Expected one customer read including replay and revocation attempts'
            print('PASS developer MCP read → title/url mapping → successful run; one read after replay and revocation')
    else:
        source = integration_delivery(call, 'https://learn.microsoft.com/api/mcp', 'microsoft_docs_search')
        assert source['url'].startswith('https://learn.microsoft.com/')


def integration_delivery(call, endpoint, tool):
    hook = os.environ['BONEZ_TEST_HOOK_REF']
    url = urlsplit(os.environ['BONEZ_TEST_HOOK_URL'])
    if url.hostname != '127.0.0.1' or url.scheme != 'http' or not url.path.startswith('/hook/flow/webhook/'):
        raise SystemExit('Only a local test receiver is allowed')
    secret = base64.b64decode(os.environ['BONEZ_TEST_HOOK_SECRET'].removeprefix('whsec_'), validate=True)
    name = 'lookup-' + uuid4().hex[:12]
    path = {'name': name}
    fields = {k: {'type': 'string'} for k in ('title', 'url')}
    spec = {'flow_version': 'v2alpha1', 'name': name, 'display_name': 'Lookup', 'description': 'Read public documentation.',
            'primary_agent_node_id': 'review', 'limits': {'timeout_seconds': 600, 'max_node_runs': 4, 'max_parallel_nodes': 1},
            'nodes': [{'id': 'start', 'kind': 'trigger', 'operation': {'type': 'manual.invoke', 'version': 1},
                       'config': {'input_schema': {'type': 'object', 'properties': fields, 'required': list(fields),
                                                   'additionalProperties': False}}},
                      {'id': 'review', 'kind': 'agent', 'agent': {'ref': 'bonez'}, 'task': 'Summarize the document title.',
                       'capabilities': [], 'input_mapping': [{'target_pointer': '/' + k, 'source': {'kind': 'node_output',
                           'node_id': 'start', 'source_pointer': '/data/' + k}} for k in fields],
                       'result_schema': {'type': 'object', 'properties': {'answer': {'type': 'string'}},
                                         'required': ['answer'], 'additionalProperties': False},
                       'limits': {'timeout_seconds': 300, 'max_steps': 20, 'max_concurrency': 1, 'max_events': 2000,
                                  'max_log_bytes': 2000000}}], 'edges': [{'from_node': 'start', 'to_node': 'review'}]}
    draft = call('saveLoopDraft', path=path, body={'spec': spec, 'expected_revision': 0, 'expected_draft_sha256': None})
    published = call('publishLoop', path=path, body=draft)
    try:
        call('bindLoop', path=path, body={'flow': published['flow'], 'expected_deployment': None, 'switch_on': True, 'bindings': []})
        wait(lambda: call('getLoop', path=path), lambda r: r['deployment']['status'] == 'ready')
        binding = {'loop': name, 'revision': 1, 'step': 'review', 'tool': tool}
        spec = dict(binding, webhook_ref=hook, endpoint=endpoint)
        call('registerIntegration', body=spec, as_token=os.environ['BONEZ_OTHER_TOKEN'], expect=403)
        grant = call('registerIntegration', body=spec)
        target = {'id': grant['id']}
        try:
            assert call('getIntegration', path=target) == grant and grant['tool_sha256']
            if tenant := os.getenv('BONEZ_TARGET_TOKEN'):
                call('getIntegration', path=target, as_token=tenant, expect=404)
            delivery = dict(binding, delivery_id=name)
            raw = b'{"type":"docs.requested"}'
            timestamp = str(int(time.time()))
            signature = hmac.new(secret, f'{name}.{timestamp}.'.encode() + raw, hashlib.sha256).digest()
            headers = {'webhook-id': name, 'webhook-timestamp': timestamp, 'content-type': 'application/json',
                       'webhook-signature': 'v1,' + base64.b64encode(signature).decode()}
            def post(payload, status):
                http = HTTPConnection(url.hostname, url.port, timeout=30)
                try:
                    http.request('POST', url.path, payload, headers)
                    response = http.getresponse()
                    assert response.status == status, response.status
                finally:
                    http.close()
            post(raw + b' ', 401)
            call('runIntegration', path=target, body=delivery, expect=404)
            post(raw, 200)
            call('runIntegration', path=target, body=dict(delivery, step='other'), expect=403)
            call('runIntegration', path=target, body=dict(delivery, tool='other'), expect=403)
            result = call('runIntegration', path=target, body=delivery)
            post(raw, 200)
            assert call('runIntegration', path=target, body=delivery) == result
            run = wait(lambda: call('getRun', path={'id': result['id']}), lambda r: r['terminal'])
            assert run['status'] == 'succeeded' and run['steps'], run['status']
            print('PASS delivery', name, '→', result['id'])
        finally:
            call('revokeIntegration', path=target)
        call('runIntegration', path=target, body=delivery, expect=404)
        return result['source']
    finally:
        call('retireLoop', path=path, body={'expected_revision': 1})


def factory(call):
    name = 'release-' + uuid4().hex[:12]
    path = {'name': name}
    agent = call('createAgent', body={'handle': name, 'request_id': name, 'spec': {'display_name': 'Reviewer'}})
    assert call('getAgent', path={'handle': name}) == agent
    step = {'id': 'review', 'kind': 'agent', 'agent': {'ref': name, 'pin': agent['version']},
            'task': 'Summarize the test. [fake:script=lab-one-step.step]', 'capabilities': [],
            'result_schema': {'type': 'object', 'properties': {'message': {'type': 'string'}},
                              'required': ['message'], 'additionalProperties': False},
            'limits': {'timeout_seconds': 300, 'max_steps': 20, 'max_concurrency': 1,
                       'max_events': 2000, 'max_log_bytes': 2000000}}
    spec = {'flow_version': 'v2alpha1', 'name': name, 'display_name': 'Example', 'description': 'Review a release.',
            'primary_agent_node_id': 'review', 'limits': {'timeout_seconds': 600, 'max_node_runs': 4, 'max_parallel_nodes': 1},
            'nodes': [{'id': 'start', 'kind': 'trigger', 'operation': {'type': 'manual.invoke', 'version': 1}}, step],
            'edges': [{'from_node': 'start', 'to_node': 'review'}]}
    assert call('validateLoop', path=path, body=spec)['valid']
    saved = call('saveLoopDraft', path=path, body={'spec': spec, 'expected_revision': 0, 'expected_draft_sha256': None})
    stamp = '2026-12-14T07:00:00Z'
    sample = {'event_version': 'v1alpha1', 'connection_ref': None, 'received_at': stamp, 'raw_payload_ref': None,
              'event': {'specversion': '1.0', 'id': name, 'source': 'urn:bonez:manual:fixture', 'time': stamp,
                        'type': 'dev.bonez.manual.invoke.v1', 'subject': None, 'datacontenttype': 'application/json',
                        'dataschema': 'urn:bonez:operation:manual.invoke', 'data': {}}}
    trial = call('startLoopTrial', path=path, body={'event': sample})
    assert trial['started']
    trace = wait(lambda: call('getRunTrace', path={'id': trial['id']}), lambda r: r['terminal'])
    assert trace['trial'] and trace['status'] == 'succeeded' and 'cost_microusd' in trace and trace['duration_ms'] >= 0
    check = {'node_id': 'review', 'state': 'skipped', 'trial': 'not_started'}
    for expected in (True, False):
        steps = [check] if expected else [check, dict(check, node_id='removed')]
        assert call('evaluateTrial', body={'id': trial['id'], 'steps': steps})['passed'] is expected

    def bind(revision, previous=None):
        binding = call('bindLoop', path=path, body={'flow': revision['flow'], 'expected_deployment': previous,
                                                    'switch_on': True, 'bindings': []})
        wait(lambda: call('getLoop', path=path), lambda r: r['deployment']['status'] == 'ready')
        return binding['pin']
    first = call('publishLoop', path=path, body=saved)
    pin = bind(first)
    head = call('getLoop', path=path)
    assert call('getLoopRevision', path=dict(path, revision=1)) == first
    run = call('runLoop', path=path, body={'request_id': name})
    updated = dict(head['published']['spec'], description='Updated review.')
    approver = os.environ.get('BONEZ_TEST_APPROVER')
    if approver:
        updated['nodes'] = updated['nodes'] + [{'id': 'ask', 'kind': 'approval', 'approvers': [approver],
            'message_mapping': [{'target_pointer': '/text', 'source': {'kind': 'literal', 'value': 'Deny this SDK fixture.'}}],
            'timeout_seconds': 180, 'on_timeout': 'fail', 'exclude_run_people': True}]
        updated['edges'] = updated['edges'] + [{'from_node': 'review', 'to_node': 'ask'}]
    plan = {'spec': updated, 'expected_revision': 1, 'expected_draft_sha256': head['draft_sha256']}
    saved = call('saveLoopDraft', path=path, body=plan)
    pin = bind(call('publishLoop', path=path, body=saved), pin)
    call('saveLoopDraft', path=path, body=plan, expect=409)
    assert call('runLoop', path=path, body={'request_id': name}) == run
    call('runLoop', path=path, body={'request_id': name, 'input': {'different': True}}, expect=409)
    assert call('getRunTrace', path=run)['revision'] == 1 and pin['revision'] == 2
    outcome = wait(lambda: call('getRun', path=run), lambda r: r['terminal'])
    assert outcome['status'] == 'succeeded' and any(s.get('handoff') for s in outcome['steps']), outcome['status']
    traced = call('getRunTrace', path=run)
    review = next(s for s in traced['steps'] if s['node_id'] == 'review')
    assert review['state'] == 'succeeded' and review['duration_ms'] >= 0 and review['cost_microusd'] >= 0
    call('evaluateTrial', body={'id': run['id'], 'steps': [check]}, expect=409)
    print('PASS trial, negative evaluation and live trace', trial['id'], run['id'])
    if approver:
        other = os.environ['BONEZ_OTHER_TOKEN']
        pending = call('runLoop', path=path, body={'request_id': name + '-approval'})
        def find():
            return next((a for a in call('listApprovals', as_token=other)['items'] if a['run_id'] == pending['id']), None)
        ask = wait(find, bool)
        if os.getenv('BONEZ_TEST_REVOKE') == '1':
            assert os.environ['BONEZ_VAULT_ITEM_ID'] and os.environ['BONEZ_TARGET_TOKEN']
            identity(call, active_run=pending)
            assert find()['id'] == ask['id']
        args = {'path': {'id': ask['id']}, 'body': {'decision': 'deny', 'request_id': name}}
        call('decideApproval', **args, expect=403)
        denied = call('decideApproval', **args, as_token=other)
        assert denied['state'] == 'rejected' and call('decideApproval', **args, as_token=other) == denied
        wait(lambda: call('getRun', path=pending), lambda r: r['terminal'])
    else:
        print('SKIP denial: set BONEZ_TEST_APPROVER to the other member ID')
    restored = call('rollbackLoop', path=path, body={'expected_revision': 2, 'expected_draft_sha256': saved['draft_sha256'],
                                                    'to_revision': 1})
    assert restored['spec'] == first['spec'] and bind(restored, pin)['revision'] == 3
    cancel = call('runLoop', path=path, body={'request_id': name + '-cancel'})
    call('cancelRun', path=cancel, body={'request_id': name})
    assert wait(lambda: call('getRun', path=cancel), lambda r: r['terminal'])['status'] == 'cancelled'
    assert call('retireLoop', path=path, body={'expected_revision': 3})['state'] == 'retired'


def sessions(call):
    key = uuid4().hex
    marker = ' [fake:script=sdk.session]' if os.getenv('BONEZ_TEST_SCRIPTED') == '1' else ''
    def once(op, **kwargs):
        receipt = call(op, **kwargs)
        assert call(op, **kwargs) == receipt
        return receipt
    def answer(receipt):
        result = wait(lambda: call('getSession', path={'id': receipt['id']}, query={'inbox_item_id': receipt['inbox_item_id']}),
                      lambda r: r.get('result'))['result']
        assert result['outcome'] == 'completed', result.get('error_code')
    started = once('startSession', body={'request_id': key, 'prompt': 'Reply with two.' + marker})
    path = {'id': started['id']}
    try:
        answer(started)
        answer(once('sendSessionMessage', path=path, body={'request_id': key, 'text': 'Now double it.' + marker}))
    finally:
        once('stopSession', path=path, body={'request_id': key})
    assert wait(lambda: call('getSession', path=path), lambda r: r['terminal'])['status'] == 'stopped'
    assert 'items' in call('listApprovals')


if __name__ == '__main__':
    if not __debug__ or os.getenv('BONEZ_TEST') != '1' or urlsplit(os.environ['BONEZ_URL']).hostname != '127.0.0.1':
        raise SystemExit('Requires assertions, BONEZ_TEST=1 and a disposable loopback workspace')
    cases = {f.__name__: f for f in (identity, personal, model, workspace, usage, evidence, sessions,
                                    rigs, library, execution, operations, factory, integrations,
                                    rig_etags)}
    # Needs the per-rig ETags from #13; run it by name until the service ships them.
    pending = {'rig_etags'}
    for name in sys.argv[1:] or [c for c in cases if c not in pending]:
        for language in ('python', 'typescript'):
            with sdk(language, os.environ['BONEZ_TOKEN']) as invoke:
                invoke.language = language
                cases[name](invoke)
