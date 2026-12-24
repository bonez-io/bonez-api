# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Compare material results and refusal semantics of public MCP and workspace operations.

Use only a disposable local gateway. This suite does not infer operation parity from
discovery. A scoped or MCP-only operation is reported as such, even on success.
"""

import argparse
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from bonez_workspace import Bonez, BonezMCP
from factory import definition
from journeys import sdk, wait
from parity import ts


class Proof:
    def __init__(self):
        self.actor = BonezMCP()
        self.member = BonezMCP(url=os.environ['BONEZ_URL'], token=os.environ['BONEZ_OTHER_TOKEN'])
        self.tools = set()
        self.records = {}

    def invoke(self, name, /, *, member=False, refuse=None, raw=False, **args):
        result = (self.member if member else self.actor).call(name, args)
        if result.is_error:
            code = (result.structured_content or {}).get('code')
            assert refuse and code == refuse, (name, code, refuse)
            return None
        assert refuse is None and not result.awaiting_approval, name
        self.tools.add(name)
        if raw:
            return result.text
        data = result.structured_content or json.loads(result.text)
        assert data.get('status') == 'succeeded', (name, data.get('status'), data.get('code'))
        return data['output']

    def skills(self, api):
        name = 'shared-' + uuid4().hex[:12]
        spec = {'description': 'Shared task', 'body': '1. Read the shared guide.'}
        path = {'name': name}
        saved = api('putSkill', path=path, headers={'if-none-match': '*'}, body=spec, receipt=True)
        try:
            public = self.invoke('get_skill', scope='org', name=name)
            assert public['version'] == saved['data']['revision'] and public['body'] == spec['body']
            # MCP saves a personal skill only. A matching name must not transfer control of the shared one.
            personal = {'name': name, 'description': 'Private task', 'body': '1. Read the personal guide.'}
            created = self.invoke('save_skill', **personal)
            assert created['scope'] == 'personal' and created['version'] == 1
            assert self.invoke('save_skill', **personal)['version'] == 1
            assert self.invoke('get_skill', name=name)['body'] == personal['body']
            assert self.invoke('get_skill', name=name, member=True)['body'] == spec['body']
            assert {r['scope'] for r in self.invoke('list_skills', q=name)['items'] if r['name'] == name} == {'org', 'personal'}
            assert api('getSkill', path=path) == saved['data']
            api('putSkill', path=path, as_token=os.environ['BONEZ_OTHER_TOKEN'], body=spec,
                headers={'if-match': saved['etag']}, expect=403)
        finally:
            api('deleteSkill', path=path, headers={'if-match': saved['etag']})
        assert api('getSkill', path=path, expect=404)['code'] == 'skill_not_found'
        self.invoke('get_skill', name=name, scope='org', refuse='skill_not_found')
        self.records['personal_skill'] = name

    def memories(self, api):
        repo = os.environ['BONEZ_TEST_REPO']
        assert re.fullmatch(r'[A-Za-z0-9._-]+/[A-Za-z0-9._-]+', repo)
        ref = 'Repository:' + repo
        assert 'Repository' in self.invoke('get_system_model_schema', type='Repository', raw=True)
        assert any(t['name'] == 'Repository' and t['queryable'] for t in api('getSystemModelSchema')['types'])
        assert repo in self.invoke('search_system_model', raw=True, text=repo)
        query = 'query sdk_repository() { match { $r: Repository { key: "' + repo + '" } } return { $r.key as key } limit 1 }'
        assert repo in self.invoke('query_system_model', query=query, raw=True)
        row = api('getSystemModelRecord', query={'type': 'Repository', 'key': repo})
        assert [r['key'] for r in api('querySystemModel', body={'type': 'Repository', 'key': repo})['items']] == [repo]
        assert row['key'] == repo and repo in self.invoke('get_system_model_record', ref=ref, depth=0, raw=True)
        desc = 'SDK parity ' + uuid4().hex[:12]
        note = {'content': desc + ': only for the test workspace.', 'description': desc, 'about': [ref]}
        output = self.invoke('save_memory', raw=True, **note)
        found = re.search(r'm:[a-f0-9]{16}', output)
        assert found, 'MCP did not return a memory id'
        mid = found.group()
        try:
            assert desc in self.invoke('recall_memories', refs=[ref], raw=True)
            assert any(r['id'] == mid for r in api('recallMemories', body={'refs': [ref]})['items'])
            assert not any(r['id'] == mid for r in api('recallMemories', body={'refs': [ref]},
                           as_token=os.environ['BONEZ_OTHER_TOKEN'])['items'])
        finally:
            api('closeMemory', path={'memory': mid}, body={'reason': 'Fixture complete.'})
        assert desc not in self.invoke('recall_memories', refs=[ref], raw=True)
        saved = api('saveMemory', body=dict(note, description=desc + ' reverse'))
        self.invoke('close_memory', raw=True, memory=saved['id'], reason='Reverse check complete.')
        assert not any(r['id'] == saved['id'] for r in api('recallMemories', body={'refs': [ref]})['items'])

    def sessions(self, api):
        key = uuid4().hex
        request = {'request_id': key, 'prompt': 'Reply with two. [fake:script=sdk.session]'}
        start = self.invoke('start_bonez_session', **request)
        sid = start['session_id']
        path = {'id': sid}
        def finish(receipt):
            query = {'inbox_item_id': receipt['inbox_item_id']}
            result = wait(lambda: api('getSession', path=path, query=query), lambda row: row.get('result'))
            assert result['result']['outcome'] == 'completed'
        try:
            assert self.invoke('start_bonez_session', **request)['session_id'] == sid
            finish(start)
            replay = api('startSession', body=request)
            if replay['id'] != sid:
                extra = {'id': replay['id']}
                api('stopSession', path=extra, body={'request_id': key + '-extra'})
                wait(lambda: api('getSession', path=extra), lambda row: row['terminal'])
                raise AssertionError('MCP → HTTP duplicated the session')
            assert replay['inbox_item_id'] == start['inbox_item_id']
            assert sid in {s['id'] for s in self.invoke('list_bonez_sessions', mine=True)['items']}
            follow = self.invoke('send_to_bonez_session', session_id=sid, text='Double it. [fake:script=sdk.session]',
                                 request_id=key)
            assert follow['inbox_item_id'] != start['inbox_item_id']
            message = {'text': 'Double it. [fake:script=sdk.session]', 'request_id': key}
            assert api('sendSessionMessage', path=path, body=message)['inbox_item_id'] == follow['inbox_item_id']
            finish(follow)
        finally:
            stop = api('stopSession', path=path, body={'request_id': key})
            assert self.invoke('stop_bonez_session', session_id=sid, request_id=key)['inbox_item_id'] == stop['inbox_item_id']
        done = wait(lambda: api('getSession', path=path), lambda row: row['terminal'])
        remote = self.invoke('get_bonez_session', session_id=sid)['session']
        assert remote['status'] == done['status'] == 'stopped' and remote['id'] == sid
        self.records['session'] = sid

    def loops(self, api):
        name = 'surface-' + uuid4().hex[:12]
        def find(operation, field):
            query = {}
            while True:
                page = api(operation, query=query)
                for item in page['items']:
                    if item[field] == name:
                        return item
                assert page['next_cursor'] and page['next_cursor'] != query.get('cursor')
                query = {'cursor': page['next_cursor']}
        assert api('getAgent', path={'handle': name}, expect=404)['code'] == 'agent_not_found'
        self.invoke('get_agent', handle=name, refuse='agent_not_found')
        agent = self.invoke('create_agent', handle=name, display_name='Review fixture', request_id=name)
        path = {'handle': name}
        assert api('getAgent', path=path)['version'] == agent['version'] == 1
        directory = self.invoke('list_agents', search=name)['items'][0]
        entry = find('listAgents', 'handle')
        assert directory['handle'] == entry['handle'] and directory['display_name'] == entry['display_name']
        self.invoke('update_agent', handle=name, expected_version=1, persona='Verify ownership.', request_id=name+'-edit')
        view = api('getAgent', path=path)
        assert self.invoke('get_agent', handle=name)['persona'] == view['spec']['persona'] == 'Verify ownership.'
        assert view['version'] == 2
        assert self.invoke('get_loop_catalog', section='triggers', operation_type='manual.invoke')['items'][0]['operation']['type'] == 'manual.invoke'
        gap = {'asked': 'Synthetic catalog gap ' + name, 'why_not_enough': 'Fixture only: no such trigger.'}
        first = self.invoke('save_loop_gap', **gap)
        assert self.invoke('save_loop_gap', **gap) == first
        again = self.invoke('save_loop_gap', **dict(gap, why_not_enough='A second report of this fixture gap.'))
        assert first['gap_id'] == again['gap_id'] and first['count'] == 1 and again['count'] == 2
        spec = definition(name, name)
        spec['nodes'][1]['agent']['pin'] = 2
        approved = os.environ['BONEZ_TEST_APPROVER']
        spec['nodes'].append({'id': 'ask', 'kind': 'approval', 'approvers': [approved], 'exclude_run_people': True,
                              'message_mapping': [{'target_pointer': '/text', 'source': {'kind': 'literal', 'value': 'Deny SDK fixture.'}}],
                              'timeout_seconds': 180, 'on_timeout': 'fail'})
        spec['edges'].append({'from_node': 'step', 'to_node': 'ask'})
        self.invoke('create_loop', spec=spec, request_id=name)
        path = {'name': name}
        try:
            item = self.invoke('list_loops', search=name)['items'][0]
            assert find('listLoops', 'name') == {k: item[k] for k in ('name', 'state', 'revision')}
            assert self.invoke('get_loop', name=name)['loop']['revision'] == api('getLoop', path=path)['revision'] == 1
            spec['description'] = 'Second release'
            updated = self.invoke('update_loop', name=name, expected_revision=1, spec=spec, request_id=name+'-publish')
            assert updated['revision'] == api('getLoop', path=path)['revision'] == 2
            request = {'name': name, 'request_id': name + '-start'}
            run = self.invoke('run_loop', **request)['flow_run_id']
            assert self.invoke('run_loop', **request)['flow_run_id'] == run
            user = os.environ['BONEZ_OTHER_TOKEN']
            def approval():
                return next((a for a in api('listApprovals', as_token=user)['items'] if a['run_id'] == run), None)
            ask = wait(approval, bool)
            replay = api('runLoop', path=path, body={'request_id': request['request_id']})
            if replay['id'] != run:
                api('cancelRun', path=replay, body={'request_id': name + '-extra'})
                assert wait(lambda: api('getRun', path=replay), lambda row: row['terminal'])['status'] == 'cancelled'
                raise AssertionError('MCP → HTTP duplicated the run')
            refusal = api('cancelRun', path={'id': run}, as_token=user, body={'request_id': name}, expect=403)
            self.invoke('cancel_loop_run', flow_run_id=run, request_id=name, member=True, refuse=refusal['code'])
            try:
                Bonez().runtime.runs.wait(run, timeout=1)
            except TimeoutError:
                pass
            else:
                raise AssertionError('The approval should still be pending')
            assert ts('timeout', run)['id'] == run and approval()['id'] == ask['id']
            assert ask['id'] in {a['id'] for a in self.invoke('list_approvals', member=True)['items']}
            assert ask['id'] not in {a['id'] for a in self.invoke('list_approvals')['items']}
            decision = {'id': ask['id'], 'decision': 'deny', 'request_id': name + '-deny'}
            denial = api('decideApproval', path={'id': ask['id']}, body={'decision': 'deny', 'request_id': name}, expect=403)
            assert denial['code'] == 'not_an_approver'
            self.invoke('decide_approval', refuse=denial['code'], **decision)
            self.invoke('decide_approval', member=True, **decision)
            done = wait(lambda: api('getRun', path={'id': run}), lambda row: row['terminal'])
            public = self.invoke('get_loop_run', flow_run_id=run)
            assert public['run']['status'] == done['status'] == 'cancelled' and public['run']['version'] == 2
            assert public['run']['outcome'] == 'rejected'
            assert [(s['node_id'], s['state']) for s in public['steps']] == [(s['node_id'], s['state']) for s in done['steps']]
            cancelled = api('runLoop', path=path, body={'request_id': name + '-cancel'})['id']
            self.invoke('cancel_loop_run', flow_run_id=cancelled, request_id=name)
            assert wait(lambda: api('getRun', path={'id': cancelled}), lambda r: r['terminal'])['status'] == 'cancelled'
            self.records.update(loop=name, agent=name, run=run, approval=ask['id'], cancelled=cancelled)
        finally:
            self.invoke('retire_loop', name=name, request_id=name+'-retire')
        assert api('getLoop', path=path)['state'] == 'retired'

    def history(self, api):
        # A fixture owner recorded a signed webhook before activating the loop. The
        # clients receive only its historical id, not a signing secret or a raw event.
        name, event = os.environ['BONEZ_TEST_HISTORY_LOOP'], os.environ['BONEZ_TEST_EVENT_ID']
        assert re.fullmatch('history-[a-f0-9]{12}', name) and event.startswith('evl_')
        body = {'event_log_id': event, 'published': True}
        trial = self.invoke('run_loop_trial', loop=name, **body)
        assert trial['started'], trial.get('reason')
        ids = [trial['flow_run_id']]
        with sdk('typescript', os.environ['BONEZ_TOKEN']) as peer:
            for client in (api, peer):
                r = client('startLoopTrial', path={'name': name}, body=body)
                assert r['started'], r.get('reason')
                ids.append(r['id'])
        assert len(set(ids)) == 3
        for rid in ids:
            trace = wait(lambda rid=rid: api('getRunTrace', path={'id': rid}), lambda r: r['terminal'])
            assert trace['trial'] and trace['loop'] == name and trace['revision'] == 1
            assert trace['status'] == 'succeeded' and trace['cost_microusd'] == 0, trace
            # The public trace contains business steps only; the fixture owner checks the trigger ledger.
            steps = [{'node_id': 'summarize', 'state': 'skipped', 'trial': 'not_started'}]
            assert api('evaluateTrial', body={'id': rid, 'steps': steps})['passed']
            assert not api('evaluateTrial', body={'id': rid, 'steps': [dict(steps[0], state='succeeded')]})['passed']
        self.records.update(history=name, event=event, trials=ids)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', nargs='+', default=['skills', 'memories', 'sessions', 'loops', 'history'])
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if (not __debug__ or os.getenv('BONEZ_TEST') != '1' or os.getenv('BONEZ_TEST_SCRIPTED') != '1'
            or urlsplit(os.environ['BONEZ_URL']).hostname != '127.0.0.1' or os.environ['BONEZ_MCP_URL'] != os.environ['BONEZ_URL']):
        parser.error('Requires a disposable loopback gateway with scripted inference')
    proof = Proof()
    inventory = sorted(proof.actor.discover())
    assert inventory == sorted(json.loads((Path(__file__).parents[1] / 'capabilities.json').read_text())['mcp'])
    with sdk('python', os.environ['BONEZ_TOKEN']) as api:
        for case in args.cases:
            tests = {'skills': proof.skills, 'memories': proof.memories, 'sessions': proof.sessions, 'loops': proof.loops,
                     'history': proof.history}
            tests[case](api)
            print('PASS', case, flush=True)
    if set(args.cases) == set(tests):
        assert proof.tools == set(inventory), sorted(set(inventory) - proof.tools)
    args.out.write_text(json.dumps({'inventory': inventory, 'successful_tools': sorted(proof.tools),
                                    'records': proof.records}, indent=2) + '\n')
    print('MCP successful calls by name:', len(proof.tools), 'remaining:', sorted(set(inventory) - proof.tools))


if __name__ == '__main__':
    main()
