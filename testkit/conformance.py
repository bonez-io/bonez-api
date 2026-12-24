# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Black-box HTTP checks. Run with `python3 testkit/check.py`."""

import json
import os
import unittest
from http.client import HTTPConnection
from urllib.parse import urlsplit


READER = 'fixture-reader'
SPEC = {'description': 'Review a change', 'body': 'Check dependencies.'}
CREATE = {'If-None-Match': '*'}


class Conformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # This suite writes and deletes data. Only target the disposable fixture.
        url = urlsplit(os.environ.get('BONEZ_URL', ''))
        if (os.environ.get('BONEZ_TEST') != '1' or url.scheme != 'http'
                or url.hostname != '127.0.0.1' or not url.port
                or os.environ.get('BONEZ_TOKEN') != 'fixture-admin'
                or os.environ.get('BONEZ_TEST_LOOP') != 'demo-review'):
            raise RuntimeError('Run via python3 testkit/check.py')
        cls.port = url.port
        cls.start = f"/loops/{os.environ['BONEZ_TEST_LOOP']}/runs"

    def request(self, status, method, path, body=None, headers=None, *, token='fixture-admin', code=None):
        headers = dict(headers or {})
        if token:
            headers['Authorization'] = f'Bearer {token}'
        if body is not None:
            headers['Content-Type'] = 'application/json'
            body = json.dumps(body).encode()
        conn = HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            conn.request(method, '/api/v1alpha1' + path, body, headers)
            response = conn.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, f'{method} {path}: {response.status} != {status}')
            if status == 204:
                self.assertEqual(raw, b'')
                return
            self.assertEqual(response.headers.get_content_type(), 'application/json')
            data = json.loads(raw)
            self.assertIsInstance(data, dict)
            if code:
                self.assertEqual(data['code'], code)
            tag = response.getheader('ETag')
            if status == 200 and path.startswith('/skills/'):
                self.assertRegex(tag or '', r'^"[^"]+"$')
            return data, tag
        finally:
            conn.close()

    def test_skill_lifecycle_and_stale_plan(self):
        path = '/skills/review'
        self.request(404, 'GET', path, code='skill_not_found')
        first, tag = self.request(200, 'PUT', path, SPEC, CREATE)
        self.assertIsInstance(first['id'], str)
        self.assertTrue(first['id'])
        self.assertEqual(first['name'], 'review')
        self.assertIs(first['read_only'], False)
        self.assertEqual(first['revision'], 1)
        self.assertEqual(first['spec'], SPEC)
        self.request(412, 'PUT', path, SPEC, CREATE, code='skill_precondition_failed')
        self.assertEqual(self.request(200, 'GET', path, token=READER), (first, tag))
        planned = {'If-Match': tag}
        padded = {key: f' {value}\n' for key, value in SPEC.items()}
        self.assertEqual(self.request(200, 'PUT', path, padded, planned), (first, tag))
        edit = dict(SPEC, body='Check the tests.')
        changed, current = self.request(200, 'PUT', path, edit, planned)
        self.assertEqual(changed['id'], first['id'])
        self.assertEqual(changed['revision'], 2)
        self.assertEqual(changed['spec'], edit)
        self.assertNotEqual(current, tag)
        self.request(412, 'PUT', path, SPEC, planned, code='skill_precondition_failed')
        self.request(412, 'DELETE', path, headers=planned, code='skill_precondition_failed')
        self.assertEqual(self.request(200, 'GET', path), (changed, current))
        self.request(204, 'DELETE', path, headers={'If-Match': current})
        self.request(404, 'GET', path)
        self.request(404, 'DELETE', path, headers={'If-Match': current})

        # The original plan must fail even when name, spec and revision match again.
        replacement, fresh = self.request(200, 'PUT', path, SPEC, CREATE)
        self.assertEqual(replacement['revision'], first['revision'])
        self.assertNotEqual(replacement['id'], first['id'])
        self.assertNotEqual(fresh, tag)
        self.request(412, 'PUT', path, edit, planned)
        self.request(412, 'DELETE', path, headers=planned)
        self.assertEqual(self.request(200, 'GET', path), (replacement, fresh))
        self.request(204, 'DELETE', path, headers={'If-Match': fresh})

    def test_repository_ownership(self):
        path = '/skills/from-repo'
        row, tag = self.request(200, 'GET', path, token=READER)
        self.assertIs(row['read_only'], True)
        self.request(409, 'PUT', path, SPEC, {'If-Match': tag}, code='skill_from_repo')
        self.request(409, 'DELETE', path, headers={'If-Match': tag}, code='skill_from_repo')
        self.assertEqual(self.request(200, 'GET', path), (row, tag))

    def test_skill_guards(self):
        path = '/skills/guarded'
        self.request(401, 'GET', path, token=None, code='unauthenticated')
        self.request(403, 'PUT', path, SPEC, CREATE, token=READER, code='forbidden')
        self.request(403, 'DELETE', path, headers={'If-Match': '"old"'}, token=READER)
        self.request(428, 'PUT', path, SPEC, code='precondition_required')
        self.request(428, 'PUT', path, SPEC, {'If-Match': '*'})
        self.request(400, 'PUT', path, SPEC, {**CREATE, 'If-Match': '"old"'}, code='invalid_precondition')
        self.request(422, 'DELETE', path)
        for invalid in ({}, dict(SPEC, body=' '), dict(SPEC, extra=True), dict(SPEC, description='x' * 1001)):
            self.request(422, 'PUT', path, invalid, CREATE, code='invalid_request')
        self.request(404, 'GET', path)

    def test_run_replay_and_distinct_events(self):
        event = {'request_id': 'event-1', 'input': {'change': {'number': 7}}}
        first, _ = self.request(202, 'POST', self.start, event)
        self.assertIsInstance(first['id'], str)
        self.assertTrue(first['id'])
        path = '/runs/' + first['id']
        run, _ = self.request(200, 'GET', path)
        self.assertEqual(run['id'], first['id'])
        self.assertIs(run['terminal'], True)
        self.assertIsInstance(run['status'], str)
        self.assertIsInstance(run['steps'], list)
        self.assertTrue(run['steps'])
        for step in run['steps']:
            self.assertIsInstance(step['node_id'], str)
            self.assertIsInstance(step['state'], str)
        self.assertIn('handoff', run['steps'][0])
        replay, _ = self.request(202, 'POST', self.start, event)
        self.assertEqual(replay['id'], first['id'])
        self.request(409, 'POST', self.start, dict(event, input={'changed': True}), code='idempotency_conflict')
        other, _ = self.request(202, 'POST', self.start, dict(event, request_id='event-2'))
        self.assertNotEqual(other['id'], first['id'])
        second, _ = self.request(200, 'GET', '/runs/' + other['id'])
        self.assertEqual(second['id'], other['id'])
        self.assertEqual(self.request(200, 'GET', path, token=READER)[0], run)
        self.request(202, 'POST', self.start, {'request_id': 'no-input'})

    def test_workspace_pin_refuses_writes_before_recording_a_request(self):
        pin = {'X-Bonez-Expected-Org': 'example'}
        wrong = {'X-Bonez-Expected-Org': 'another-workspace'}
        self.request(409, 'PUT', '/skills/pinned', SPEC, CREATE | wrong, code='org_changed')
        self.request(404, 'GET', '/skills/pinned', headers=pin, code='skill_not_found')
        event = {'request_id': 'pin-test', 'input': {'change': 1}}
        self.request(409, 'POST', self.start, event, wrong, code='org_changed')
        self.request(202, 'POST', self.start, dict(event, input={'change': 2}), pin)

    def test_run_guards(self):
        event = {'request_id': 'event-3'}
        self.request(401, 'POST', self.start, event, token='bad-token', code='unauthenticated')
        self.request(403, 'POST', self.start, event, token=READER, code='not_allowed')
        self.request(404, 'POST', '/loops/missing/runs', event, code='loop_not_found')
        self.request(404, 'GET', '/runs/missing', code='flow_run_not_found')
        for invalid in ([], {}, {'request_id': 3}, {'request_id': ' '}, dict(event, extra=True),
                        dict(event, input=None), dict(event, input=[])):
            self.request(422, 'POST', self.start, invalid, code='invalid_request')

    def test_service_account_lifecycle_and_secret_limit(self):
        spec = {'name': 'terraform-ci', 'grant': {'capability': 'workspace.terraform'}, 'approval_policy': 'preapproved'}
        self.request(401, 'GET', '/service-accounts', token=None, code='unauthenticated')
        self.request(403, 'POST', '/service-accounts', spec, token=READER, code='forbidden')
        self.request(422, 'POST', '/service-accounts', dict(spec, name='Bad Name'), code='invalid_request')
        self.request(422, 'POST', '/service-accounts', dict(spec, vault_item_id='0' * 32), code='invalid_request')
        self.request(422, 'POST', '/service-accounts', dict(spec, grant={'capability': 'skills.read', 'skill_name': 'review'}),
                     code='invalid_request')
        account, _ = self.request(201, 'POST', '/service-accounts', spec)
        account_id = account['id']
        self.assertRegex(account_id, r'^svc_[0-9a-f]{32}$')
        self.assertEqual((account['name'], account['org_id'], account['grant']), ('terraform-ci', 'example', spec['grant']))
        self.assertIsNone(account['revoked_at'])
        listed, _ = self.request(200, 'GET', '/service-accounts')
        self.assertIn(account, listed['items'])
        base = f'/service-accounts/{account_id}/secrets'
        issued, _ = self.request(201, 'POST', base)
        self.assertEqual(issued['client_id'], account_id)
        self.assertTrue(issued['client_secret'])
        second, _ = self.request(201, 'POST', base)
        self.request(409, 'POST', base, code='secret_limit')
        rows, _ = self.request(200, 'GET', base)
        self.assertEqual({row['id'] for row in rows['items']}, {issued['id'], second['id']})
        self.assertNotIn('client_secret', str(rows))
        self.request(204, 'DELETE', f'{base}/{issued["id"]}')
        self.request(404, 'DELETE', f'{base}/{issued["id"]}')
        self.request(204, 'DELETE', f'/service-accounts/{account_id}')
        revoked, _ = self.request(200, 'GET', f'/service-accounts/{account_id}')
        self.assertIsNotNone(revoked['revoked_at'])
        self.request(404, 'POST', base)
        self.request(404, 'GET', base)


if __name__ == '__main__':
    unittest.main()
