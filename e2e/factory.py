# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Build and run a minimal factory from scratch in a disposable local workspace."""

import json
import os
from copy import deepcopy
from urllib.parse import urlsplit
from urllib.request import build_opener
from uuid import uuid4

from bonez_workspace import Bonez, BonezMCP
from parity import NoRedirect, ts


def operation(mcp, tool, **args):
    result = mcp.call(tool, args)
    if result.is_error:
        raise RuntimeError(f'{tool}: {(result.structured_content or {}).get("code", "tool_error")}')
    # These named operations provide a JSON envelope; arbitrary MCP text need not be JSON.
    reply = result.structured_content or json.loads(result.content[0]['text'])
    if reply.get('status') != 'succeeded':
        raise RuntimeError(f'{tool}: {reply.get("status")} — inspect the operation before retrying')
    return reply['output']


def definition(name, handle):
    return {
        'flow_version': 'v2alpha1', 'name': name, 'display_name': 'Factory review',
        'description': 'A manual review of the current proposal.', 'primary_agent_node_id': 'step',
        'binding_slots': [], 'metadata': {}, 'output_mapping': [], 'output_schema': None,
        'limits': {'max_node_runs': 4, 'timeout_seconds': 1800, 'max_parallel_nodes': 1},
        'nodes': [
            {'id': 'start', 'kind': 'trigger', 'operation': {'type': 'manual.invoke', 'version': 1},
             'config': {}, 'bindings': {}},
            {'id': 'step', 'kind': 'agent', 'agent': {'ref': handle}, 'capabilities': ['graph:read'],
             'task': '[fake:script=lab-one-step.step] Summarize the review in one sentence.',
             'result_schema': {'type': 'object', 'properties': {'answer': {'type': 'string'}},
                               'required': ['answer'], 'additionalProperties': False},
             'bindings': {}, 'input_mapping': [], 'failure_policy': 'fail_flow',
             'limits': {'max_steps': 30, 'max_events': 1000, 'timeout_seconds': 900,
                        'max_log_bytes': 1000000, 'max_concurrency': 1}},
        ],
        'edges': [{'from_node': 'start', 'to_node': 'step'}],
    }


def main():
    origin = os.environ['BONEZ_URL']
    if (not __debug__ or os.getenv('BONEZ_TEST_FACTORY') != '1' or
            urlsplit(origin).hostname != '127.0.0.1' or os.environ['BONEZ_MCP_URL'] != origin):
        raise SystemExit('Use the same isolated local origin with BONEZ_TEST_FACTORY=1 and fake inference')
    client, mcp = Bonez(), BonezMCP()
    name = 'factory-' + uuid4().hex[:12]
    print('Disposable factory:', name, flush=True)
    marker = 'Identify the owner of review ' + uuid4().hex
    skill = client.workspace.skills.create(name, description='Review a proposal', body=marker)
    assert operation(mcp, 'get_skill', scope='org', name=name)['body'] == skill.spec['body']
    agent = dict(handle=name, display_name='Review bot', persona='Review the current proposal.',
                 skills=[skill.name], rig={'mode': 'default'})
    operation(mcp, 'create_agent', **agent, dry_run=True)
    operation(mcp, 'create_agent', **agent, request_id=uuid4().hex)
    assert skill.name in operation(mcp, 'get_agent', handle=name)['skills']
    print('PASS skill → agent with default rig')
    spec = definition(name, name)
    assert operation(mcp, 'create_loop', spec=spec, dry_run=True)['valid']
    initial = operation(mcp, 'create_loop', spec=spec, request_id=uuid4().hex)
    assert initial['revision'] == 1 and initial['loop']['state'] == 'active'
    try:
        changed = deepcopy(spec)
        changed['description'] = 'Review the revised proposal.'
        for revision, target in [(1, changed), (2, spec)]:
            update = dict(name=name, expected_revision=revision, spec=target)
            assert operation(mcp, 'update_loop', **update, dry_run=True)['valid']
            published = operation(mcp, 'update_loop', **update, request_id=uuid4().hex)
            assert published['revision'] == revision + 1
            assert operation(mcp, 'get_loop', name=name)['spec']['description'] == target['description']
        print('PASS validate, publish, update and restore by republishing the original spec')
        key = uuid4().hex
        run = client.runtime.loops.run(name, request_id=key, input={})
        assert ts('retry', name, key)['id'] == run.id
        result = client.runtime.runs.wait(run.id, timeout=120)
        assert result.status == 'succeeded' and any(step.handoff for step in result.steps), result.status
        assert operation(mcp, 'get_loop_run', flow_run_id=run.id)['steps']
        recorder = os.environ.get('BONEZ_TEST_MODEL_ORIGIN')
        if recorder:
            assert urlsplit(recorder).hostname == '127.0.0.1'
            with build_opener(NoRedirect).open(recorder + '/debug/requests?script=lab-one-step.step&tool=submit_result', timeout=10) as res:
                requests = json.load(res)['requests']
            assert any(marker in req.get('system_text', '') or any(marker in msg.get('text', '')
                       for msg in req.get('messages', [])) for req in requests), 'Skill missing from model instructions'
            print('PASS unique skill body reached model input')
        else:
            print('SKIP model input evidence: no local test recorder')
        print('PASS embedded invocation, TS retry and MCP evidence')
    finally:
        operation(mcp, 'retire_loop', name=name, request_id=uuid4().hex)
    print('PASS retired. Review agent and skill retained for inspection in this disposable workspace.')


if __name__ == '__main__':
    main()
