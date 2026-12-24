# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Disposable, in-memory HTTP fixture for skills and loop runs."""

import json
import re
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from uuid import NAMESPACE_URL, uuid4, uuid5


LOOP = 'demo-review'
INVENTORY = {
    'workspace': {'id': 'example', 'slug': 'example'},
    'agents': {'items': [{'handle': 'reviewer', 'display_name': 'Reviewer', 'version': 1}], 'next_cursor': None},
    'loops': {'items': [{'name': LOOP, 'revision': 1, 'state': 'active'}], 'next_cursor': None},
    'rigs': {'items': [{'id': 'default', 'name': 'Standard', 'builtin': True, 'ready': True}]},
    'plugins': {'items': [{'name': 'review', 'active': True, 'version_count': 1}]},
    'runners': {'items': [{'id': 'runner1', 'name': 'Runner', 'tag': 'build', 'status': 'online'}]},
    'environments': {'items': [{'name': 'dev', 'state': 'ready', 'enabled': True, 'shared': True}]},
}


def etag(row):
    return f'"{row["id"]}:{row["revision"]}"' if row else None


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_request(self, *args):
        # Leave the command's output intact and keep request paths out of CI logs.
        pass

    def reply(self, status, value=None, tag=None):
        raw = json.dumps(value).encode() if value is not None else b''
        self.send_response(status)
        if tag:
            self.send_header('ETag', tag)
        if raw:
            self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def read_object(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= 1_000_000:
            raise ValueError
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError
        return data

    def dispatch(self):
        if self.command == 'POST' and self.path == '/auth/device/token':
            return self.refresh()
        auth = self.headers.get('Authorization')
        if auth not in ('Bearer fixture-admin', 'Bearer fixture-reader'):
            return self.reply(401, {'code': 'unauthenticated'})
        expected = self.headers.get_all('X-Bonez-Expected-Org')
        if expected is not None and expected != [INVENTORY['workspace']['id']]:
            return self.reply(409, {'code': 'org_changed'})
        if self.command != 'GET' and auth != 'Bearer fixture-admin':
            return self.reply(403, {'code': 'not_allowed' if self.path.endswith('/runs') else 'forbidden'})

        parts = urlsplit(self.path)
        resource = parts.path.removeprefix('/api/v1alpha1/')
        if resource.startswith('service-accounts'):
            return self.accounts(parts.path)
        if self.command == 'GET' and resource in INVENTORY:
            if resource in ('agents', 'loops') and parse_qs(parts.query).get('cursor'):
                return self.reply(200, {'items': [], 'next_cursor': None})
            return self.reply(200, INVENTORY[resource])
        skill = re.fullmatch('/api/v1alpha1/skills/([a-z0-9][a-z0-9_-]{0,63})', self.path)
        if skill and self.command in ('GET', 'PUT', 'DELETE'):
            return self.skill(skill[1])
        loop = re.fullmatch('/api/v1alpha1/loops/([^/]+)/runs', self.path)
        if loop and self.command == 'POST':
            if loop[1] != LOOP:
                return self.reply(404, {'code': 'loop_not_found'})
            return self.start_run()
        run = re.fullmatch('/api/v1alpha1/runs/([^/]+)', self.path)
        if run and self.command == 'GET':
            if run[1] not in self.server.runs:
                return self.reply(404, {'code': 'flow_run_not_found'})
            return self.reply(200, self.server.runs[run[1]])
        return self.reply(404, {'code': 'unknown_path'})

    do_GET = do_PUT = do_DELETE = do_POST = dispatch

    def refresh(self):
        # The saved sign-in rotates on every use, as the gateway does. The fixture admin is the only signed-in user.
        try:
            data = self.read_object()
        except ValueError:
            return self.reply(422, {'error': 'invalid_request'})
        if data.get('refresh_token') != self.server.refresh:
            return self.reply(400, {'error': 'invalid_grant'})
        self.server.refresh = f'fixture-refresh-{uuid4().hex}'
        return self.reply(200, {'access_token': 'fixture-admin', 'token_type': 'Bearer', 'refresh_token': self.server.refresh})

    def accounts(self, path):
        # Admin only. A revoked account stays readable by ID, as the contract says; its secrets are gone.
        if self.headers.get('Authorization') != 'Bearer fixture-admin':
            return self.reply(403, {'code': 'forbidden'})
        base = '/api/v1alpha1/service-accounts'
        if path == base:
            if self.command == 'GET':
                return self.reply(200, {'items': [row for row in self.server.accounts.values() if row['revoked_at'] is None]})
            return self.new_account()
        found = re.fullmatch(base + r'/(svc_[0-9a-f]{32})(?:/(secrets)(?:/([0-9a-f]{32}))?)?', path)
        if not found:
            return self.reply(404, {'code': 'unknown_path'})
        account, collection, secret = found[1], found[2], found[3]
        row = self.server.accounts.get(account)
        if row is None:
            return self.reply(404, {'code': 'account_not_found'})
        live = row['revoked_at'] is None
        mine = [item for item in self.server.client_secrets.values() if item['account'] == account and not item['revoked']]
        if collection is None:
            if self.command == 'GET':
                return self.reply(200, row)
            if self.command == 'DELETE' and live:
                row['revoked_at'] = time.time()
                for item in mine:
                    item['revoked'] = True
                return self.reply(204)
        elif not live:
            return self.reply(404, {'code': 'account_not_found'})
        elif secret is None:
            if self.command == 'GET':
                return self.reply(200, {'items': [{'id': item['id'], 'created_at': item['created_at']} for item in mine]})
            if self.command == 'POST':
                return self.new_secret(account, len(mine))
        else:
            item = self.server.client_secrets.get(secret)
            if self.command == 'DELETE' and item and item['account'] == account and not item['revoked']:
                item['revoked'] = True
                return self.reply(204)
        return self.reply(404, {'code': 'not_found'})

    def new_account(self):
        try:
            data = self.read_object()
            name, grant = data.get('name'), data.get('grant')
            if (set(data) - {'name', 'grant', 'approval_policy'} or not {'name', 'grant', 'approval_policy'} <= set(data)
                    or not isinstance(name, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', name)
                    or not isinstance(grant, dict) or set(grant) != {'capability'}
                    or grant['capability'] not in ('workspace.read', 'workspace.terraform')
                    or data['approval_policy'] not in ('preapproved', 'per_use')):
                raise ValueError
        except ValueError:
            return self.reply(422, {'code': 'invalid_request'})
        row = dict(id=f'svc_{uuid4().hex}', name=name, grant={'capability': grant['capability']},
                   approval_policy=data['approval_policy'], org_id=INVENTORY['workspace']['id'], skill_id='',
                   token_version=1, expires_at=None, approved_revision=None, revoked_at=None)
        self.server.accounts[row['id']] = row
        return self.reply(201, row)

    def new_secret(self, account, active):
        # At most two live secrets per account; the client secret is returned here once and never stored.
        if active >= 2:
            return self.reply(409, {'code': 'secret_limit'})
        item = dict(id=uuid4().hex, account=account, created_at=time.time(), revoked=False)
        self.server.client_secrets[item['id']] = item
        return self.reply(201, {'id': item['id'], 'created_at': item['created_at'], 'client_id': account,
                                'client_secret': secrets.token_urlsafe(32)})

    def start_run(self):
        try:
            data = self.read_object()
            request_id = data.get('request_id')
            if not isinstance(request_id, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,64}', request_id):
                raise ValueError
            if data.keys() - {'request_id', 'input'} or not isinstance(data.get('input', {}), dict):
                raise ValueError
            run_id = uuid5(NAMESPACE_URL, f'fixture:{LOOP}:{request_id}').hex
        except ValueError:
            return self.reply(422, {'code': 'invalid_request'})

        # A retry returns the original run. No clock, background work or input echo.
        payload = json.dumps(data.get('input', {}), sort_keys=True)
        if self.server.inputs.setdefault(run_id, payload) != payload:
            return self.reply(409, {'code': 'idempotency_conflict'})
        if run_id not in self.server.runs:
            self.server.runs[run_id] = {
                'id': run_id, 'status': 'succeeded', 'terminal': True,
                'steps': [{'node_id': 'review', 'state': 'succeeded',
                           'handoff': 'Review complete.'}],
            }
        return self.reply(202, {'id': run_id})

    def skill(self, name):
        rows = self.server.rows
        row = rows.get(name)
        if self.command == 'GET':
            return self.reply(200, row, etag(row)) if row else self.reply(404, {'code': 'skill_not_found'})
        match = self.headers.get('If-Match')
        create = self.headers.get('If-None-Match')
        if self.command == 'DELETE':
            if match is None:
                return self.reply(422, {'code': 'invalid_request'})
            if not row:
                return self.reply(404, {'code': 'skill_not_found'})
        if create is not None and (create != '*' or match is not None):
            return self.reply(400, {'code': 'invalid_precondition'})
        if not create and (not match or match == '*'):
            return self.reply(428, {'code': 'precondition_required'})
        if (create and row) or (not create and match != etag(row)):
            return self.reply(412, {'code': 'skill_precondition_failed'})
        if row and row['read_only']:
            return self.reply(409, {'code': 'skill_from_repo'})
        if self.command == 'DELETE':
            del rows[name]
            return self.reply(204)
        try:
            data = self.read_object()
            if set(data) != {'description', 'body'}:
                raise ValueError
            for key, limit in [('description', 1000), ('body', 50000)]:
                if not isinstance(data[key], str) or not 1 <= len(data[key].strip()) <= limit:
                    raise ValueError
                data[key] = data[key].strip()
        except ValueError:
            return self.reply(422, {'code': 'invalid_request'})
        if not row:
            row = rows[name] = dict(id=uuid4().hex, name=name, revision=0, read_only=False)
        if row.get('spec') != data:
            row['revision'] += 1
            row['spec'] = data
        self.reply(200, row, etag(row))


def server(port):
    # Serial requests keep precondition checks and mutations atomic.
    app = HTTPServer(('127.0.0.1', port), Handler)
    app.rows = {'from-repo': dict(name='from-repo', id='fixture-id', revision=1, read_only=True,
                                  spec=dict(description='Repository example', body='Edit in Git.'))}
    app.runs = {}
    app.inputs = {}
    app.accounts = {}
    app.client_secrets = {}
    app.refresh = 'fixture-refresh-initial'
    return app


if __name__ == '__main__':
    with server(int(sys.argv[1]) if len(sys.argv) > 1 else 8787) as app:
        print(f'Fixture only: http://127.0.0.1:{app.server_port}', flush=True)
        app.serve_forever()
