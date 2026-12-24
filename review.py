# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Publish a manual review workflow in an enrolled workspace using the Python SDK."""

import argparse
import os
import time

from bonez_workspace import Bonez


def definition(name, version):
    return {
        'flow_version': 'v2alpha1', 'name': name, 'display_name': 'Proposal review',
        'description': 'Check a sample proposal for missing owners.', 'primary_agent_node_id': 'review',
        'limits': {'max_node_runs': 4, 'timeout_seconds': 1800, 'max_parallel_nodes': 1},
        'nodes': [
            {'id': 'start', 'kind': 'trigger', 'operation': {'type': 'manual.invoke', 'version': 1},
             'config': {}, 'bindings': {}},
            {'id': 'review', 'kind': 'agent', 'agent': {'ref': name, 'pin': version}, 'capabilities': [],
             'task': 'Review this proposal: We plan to ship Friday after testing. Return a one-sentence summary.',
             'result_schema': {'type': 'object', 'properties': {'summary': {'type': 'string'}},
                               'required': ['summary'], 'additionalProperties': False},
             'bindings': {}, 'input_mapping': [], 'failure_policy': 'fail_flow',
             'limits': {'max_steps': 15, 'max_events': 1000, 'timeout_seconds': 900,
                        'max_log_bytes': 1000000, 'max_concurrency': 1}},
        ],
        'edges': [{'from_node': 'start', 'to_node': 'review'}],
    }


def publish(client, name):
    # Create-only: never adopt an existing skill or overwrite an edited draft.
    skill = client.workspace.skills.create(name, description='Review a proposal',
                                            body='Name dependencies and call out missing owners.')
    print('Created skill', skill.name, skill.revision)
    api = client.api
    rig_id = os.getenv('BONEZ_RIG')
    rig = {'mode': 'rig', 'rig': rig_id} if rig_id else {'mode': 'default'}
    agent = api.create_agent(body={'handle': name, 'request_id': name, 'spec': {
        'display_name': 'Proposal reviewer', 'persona': 'Review proposals briefly.', 'skills': [skill.name], 'rig': rig,
    }}).data
    print('Created agent', name, agent['version'])
    spec = definition(name, agent['version'])
    report = api.validate_loop(name, body=spec).data
    if not report['valid']:
        raise SystemExit(f"Check workflow definition: {report['errors']}")
    draft = api.save_loop_draft(name, body={'spec': spec, 'expected_revision': 0, 'expected_draft_sha256': None}).data
    published = api.publish_loop(name, body=draft).data
    print('Published', name, published['flow']['revision'])
    api.bind_loop(name, body={'flow': published['flow'], 'expected_deployment': None, 'switch_on': True, 'bindings': []})
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        deployment = api.get_loop(name).data['deployment']
        if deployment and deployment['status'] == 'ready':
            print('Ready:', name)
            return
        time.sleep(2)
    raise SystemExit('Check deployment status in Loops before starting. Do not publish again.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['publish', 'retire'])
    args = parser.parse_args()
    client = Bonez(expected_org=os.environ['BONEZ_EXPECTED_ORG'])
    name = os.environ['BONEZ_LOOP']
    if args.action == 'publish':
        publish(client, name)
    else:
        print(client.api.retire_loop(name, body={'expected_revision': 1}).data['state'])
