# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

import contextlib
import io
import json
import os
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

import auth


AUTH = Path(__file__).resolve().parents[1] / 'auth.py'
KEYS = '/api/admin/workspace-keys'
WORKSPACE = '/api/v1alpha1/workspace'
DEVICE_CODE = '/auth/device/code'
DEVICE_TOKEN = '/auth/device/token'
SESSION = 'https://gateway.example.com:443 pilot'
FAR_FUTURE = 4102444800.0
SENTINEL = 'SENTINEL-BODY-7f3a'
ALIASES = {'BONEZ_URL': '', 'BONEZ_EXPECTED_ORG': '', 'BONEZ_BASE_URL': '', 'BONEZ_WORKSPACE_ID': ''}
SLEEP = time.sleep
REFRESH_EXPIRED = 'Sign-in expired or was already used. Run: python3 auth.py login'


HELD = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


def current_mask():
    return signal.pthread_sigmask(signal.SIG_BLOCK, set())


class DeviceLogin(unittest.TestCase):
    def test_refuse_insecure_or_ambiguous_origins(self):
        for value in ('http://api.example.com', 'https://a@b', 'https://a/path', 'https://a#b', 'https://a?b'):
            with self.assertRaises(auth.LoginError):
                auth.origin(value)

    def test_issue_only_returns_scoped_key_after_browser_approval(self):
        output, prompts = io.StringIO(), io.StringIO()
        key = 'bwk_' + '0' * 64
        replies = iter([(200, dict(device_code='private', user_code='ABC-123', verification_uri='https://login.example.com',
                                  interval=2, expires_in=600)), (403, dict(error='authorization_pending')),
                        (400, dict(error='slow_down')), (200, dict(access_token='personal', refresh_token='refresh')),
                        (201, dict(id='1'*32, key=key, org_id='pilot', scope='run', loop='review'))])
        env = dict(ALIASES, BONEZ_URL='https://gateway.example.com', BONEZ_EXPECTED_ORG='pilot')
        with patch.object(auth.http.client, 'HTTPSConnection') as conn, patch.object(auth.time, 'sleep') as sleep, \
                patch.dict(os.environ, env), patch.object(auth, 'require_posix', side_effect=AssertionError('issue needs no cache')), \
                patch('sys.argv', ['auth.py', 'issue', 'run', '--loop', 'review']), redirect_stdout(output), redirect_stderr(prompts):
            def receive():
                status, body = next(replies)
                response = Mock(status=status)
                response.read.return_value = json.dumps(body).encode()
                return response
            conn.return_value.getresponse.side_effect = receive
            auth.main()
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2, 2, 7])
        self.assertEqual(output.getvalue(), key + '\n')
        self.assertIn('ABC-123', prompts.getvalue())
        for secret in ('private', 'personal', 'refresh', key):
            self.assertNotIn(secret, prompts.getvalue())
        method, path, body, headers = conn.return_value.request.call_args.args
        self.assertEqual((method, path), ('POST', '/api/admin/workspace-keys'))
        self.assertEqual(headers['Authorization'], 'Bearer personal')
        self.assertEqual(headers['X-Bonez-Expected-Org'], 'pilot')
        self.assertEqual(json.loads(body), {'scope': 'run', 'loop': 'review'})

    def test_login_requires_refresh_token(self):
        gateway = FakeGateway()
        gateway.device_omit_refresh = True
        with tempfile.TemporaryDirectory() as config, patch.dict(os.environ, dict(ALIASES, BONEZ_CONFIG_DIR=config,
                BONEZ_URL='https://gateway.example.com', BONEZ_EXPECTED_ORG='pilot')), \
                patch.object(auth.http.client, 'HTTPSConnection', side_effect=gateway.connect), patch.object(auth.time, 'sleep'), \
                patch('sys.argv', ['auth.py', 'login']), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(auth.LoginError, 'complete sign-in'):
                auth.main()
            self.assertFalse(os.path.exists(os.path.join(config, 'credentials.json')))


class FakeConnection:
    def __init__(self, gateway):
        self.gateway = gateway
        self.reply = None

    def request(self, method, path, body=None, headers=None):
        self.reply = self.gateway.handle(method, path, headers or {}, json.loads(body) if body else None)

    def getresponse(self):
        status, data = self.reply
        if status is None:
            raise ConnectionResetError('reply lost')
        if status >= 400:
            mode = self.gateway.error_body
            if mode == 'empty':
                raw = b''
            elif mode == 'html':
                raw = f'<html><body>{SENTINEL}</body></html>'.encode()
            else:
                raw = json.dumps({**(data or {}), 'detail': SENTINEL}).encode()
        else:
            raw = b'' if data is None else json.dumps(data).encode()
        response = Mock(status=status)
        response.read.return_value = raw
        return response

    def close(self):
        pass


class FakeGateway:
    # Stateful stand-in for device sign-in, rotating refresh tokens and workspace keys. A spent refresh token is refused.
    def __init__(self):
        self.keys = {}
        self.calls = []
        self.guard = threading.Lock()
        self.serial = 0
        self.refresh = None
        self.rotations = 0
        self.workspace_id = 'pilot'
        self.expires_at = FAR_FUTURE
        self.key_status = None
        self.refresh_status = None
        self.refresh_error = 'invalid_grant'
        self.refresh_lost = False
        self.refresh_omit_token = False
        self.refresh_omit_access = False
        self.device_omit_refresh = False
        self.bad_grant = False
        self.bad_id = False
        self.omit_loop = False
        self.error_body = 'json'

    def connect(self, host, port, timeout=None):
        return FakeConnection(self)

    def handle(self, method, path, headers, body):
        self.calls.append((method, path, headers, body))
        if path == DEVICE_TOKEN and body and 'refresh_token' in body:
            SLEEP(0.05)  # widens the race that the lock must close
        with self.guard:
            return self.route(method, path, headers, body)

    def route(self, method, path, headers, body):
        bearer = headers.get('Authorization', '')
        org = headers.get('X-Bonez-Expected-Org')
        if path == DEVICE_CODE:
            return 200, {'device_code': 'device-private', 'user_code': 'ABC-123',
                         'verification_uri': 'https://login.example.com', 'interval': 1, 'expires_in': 600}
        if path == DEVICE_TOKEN and 'device_code' in body:
            self.serial += 1
            self.refresh = f'refresh-{self.serial}'
            if self.device_omit_refresh:
                return 200, {'access_token': 'personal'}
            return 200, {'access_token': 'personal', 'refresh_token': self.refresh}
        if path == DEVICE_TOKEN:
            if self.refresh_status:
                return self.refresh_status, {'error': self.refresh_error}
            if body.get('refresh_token') != self.refresh:
                return 400, {'error': 'invalid_grant'}
            self.rotations += 1
            self.serial += 1
            self.refresh = f'refresh-{self.serial}'
            if self.refresh_lost:
                return None, None
            reply = {'access_token': 'personal', 'refresh_token': self.refresh}
            if self.refresh_omit_token:
                del reply['refresh_token']
            if self.refresh_omit_access:
                del reply['access_token']
            return 200, reply
        if bearer not in {'Bearer personal', *(f'Bearer {row["key"]}' for row in self.keys.values())}:
            return 401, {'code': 'unauthenticated'}
        if method == 'GET' and path == WORKSPACE:
            return 200, {'id': self.workspace_id, 'slug': 'pilot'}
        if bearer != 'Bearer personal':
            return 403, {'code': 'forbidden'}
        if method == 'POST' and path == KEYS:
            if self.key_status:
                return self.key_status, {'code': 'error'}
            row = {'id': 'NOT-HEX' if self.bad_id else secrets.token_hex(16), 'key': 'bwk_' + secrets.token_hex(32),
                   'user_id': 'me', 'org_id': org, 'scope': 'read' if self.bad_grant else body['scope'],
                   'loop': body['loop'], 'expires_at': self.expires_at}
            self.keys[row['id']] = row
            return 201, {k: v for k, v in row.items() if not (self.omit_loop and k == 'loop')}
        key = re.fullmatch(KEYS + '/([a-f0-9]{32})', path)
        if key and method == 'DELETE':
            if key[1] not in self.keys:
                return 404, {}
            del self.keys[key[1]]
            return 204, None
        return 404, {}


class CachedSignIn(unittest.TestCase):
    def setUp(self):
        self.gateway = FakeGateway()
        self.config = tempfile.TemporaryDirectory()
        self.addCleanup(self.config.cleanup)
        self.cache = os.path.join(self.config.name, 'credentials.json')
        # Empty values count as unset, so a developer's own aliases cannot leak into these tests.
        env = dict(ALIASES, BONEZ_CONFIG_DIR=self.config.name, BONEZ_URL='https://gateway.example.com',
                   BONEZ_EXPECTED_ORG='pilot', BONEZ_TOKEN='')
        patch.dict(os.environ, env).start()
        self.http = patch.object(auth.http.client, 'HTTPSConnection', side_effect=self.gateway.connect).start()
        patch.object(auth.time, 'sleep').start()
        self.addCleanup(patch.stopall)
        self.mask = current_mask()
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, self.mask)

    def run_cli(self, *argv, tty=False):
        self.out = io.StringIO()
        self.err = io.StringIO()
        with patch('sys.argv', ['auth.py', *argv]), redirect_stdout(self.out), redirect_stderr(self.err):
            auth.main()
        return self.out.getvalue()

    def gateway_calls(self, method, path):
        return [call for call in self.gateway.calls if call[0] == method and call[1] == path]

    def cache_data(self):
        with open(self.cache) as handle:
            return json.load(handle)

    def cache_bytes(self):
        with open(self.cache, 'rb') as handle:
            return handle.read()

    def probe_masks(self, seen):
        # Records the signal mask in the calling thread at each refresh, key issue and cache save.
        real_request, real_save = auth.request, auth.save_cache

        def request(url, method, path, body=None, headers=None):
            if method == 'POST' and path in (DEVICE_TOKEN, KEYS):
                seen.append((path, current_mask()))
            return real_request(url, method, path, body, headers)

        def save(cache):
            seen.append(('save', current_mask()))
            return real_save(cache)

        return patch.object(auth, 'request', side_effect=request), patch.object(auth, 'save_cache', side_effect=save)

    def test_token_without_login_fails_with_empty_stdout(self):
        with self.assertRaisesRegex(auth.LoginError, 'auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.http.call_count, 0)

    def test_token_exit_code(self):
        env = dict(os.environ, BONEZ_CONFIG_DIR=self.config.name, BONEZ_URL='https://gateway.example.com',
                   BONEZ_EXPECTED_ORG='pilot', BONEZ_BASE_URL='', BONEZ_WORKSPACE_ID='')
        result = subprocess.run([sys.executable, str(AUTH), 'token', '--scope', 'terraform'],
                                env=env, capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn('auth.py login', result.stderr)

    def test_repeated_token_issues_one_key(self):
        self.run_cli('login')
        key = self.run_cli('token', '--scope', 'terraform')
        self.assertTrue(key.startswith('bwk_') and key.endswith('\n'))
        for _ in range(2):
            self.assertEqual(self.run_cli('token', '--scope', 'terraform'), key)
        self.assertEqual(self.gateway.rotations, 1)
        self.assertEqual(len(self.gateway.keys), 1)
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 1)
        self.assertEqual(len(self.gateway_calls('GET', WORKSPACE)), 3)
        self.assertEqual(stat.S_IMODE(os.stat(self.config.name).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.cache).st_mode), 0o600)

    def test_one_login_serves_both_scopes(self):
        self.run_cli('login')
        read = self.run_cli('token', '--scope', 'read')
        terraform = self.run_cli('token', '--scope', 'terraform')
        self.assertNotEqual(read, terraform)
        self.assertEqual(len(self.gateway_calls('POST', DEVICE_CODE)), 1)
        self.assertEqual(sorted(self.cache_data()['sessions'][SESSION]['keys']), ['read', 'terraform'])

    def test_token_renews_near_expiry_without_prompting(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        expires = self.cache_data()['sessions'][SESSION]['keys']['terraform']['expires_at']
        codes, rotations, keys = len(self.gateway_calls('POST', DEVICE_CODE)), self.gateway.rotations, len(self.gateway_calls('POST', KEYS))
        with patch.object(auth.time, 'time', return_value=expires - auth.MARGIN + 1):
            key = self.run_cli('token', '--scope', 'terraform')
        self.assertTrue(key.startswith('bwk_'))
        self.assertEqual(self.gateway.rotations, rotations + 1)
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), keys + 1)
        self.assertEqual(len(self.gateway_calls('POST', DEVICE_CODE)), codes)
        self.assertEqual(len(self.gateway.keys), 2)

    def test_relogin_revokes_previous_key(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        first = next(iter(self.gateway.keys))
        self.run_cli('login')
        self.assertEqual(len(self.gateway_calls('DELETE', KEYS + '/' + first)), 1)
        self.assertEqual(self.gateway.keys, {})
        second = self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(second, self.gateway.keys[next(iter(self.gateway.keys))]['key'] + '\n')

    def test_token_is_scoped_and_pinned(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        calls = len(self.gateway.calls)
        with patch.dict(os.environ, BONEZ_EXPECTED_ORG='other'), self.assertRaisesRegex(auth.LoginError, 'auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(len(self.gateway.calls), calls)
        self.gateway.workspace_id = 'another'
        with self.assertRaisesRegex(auth.LoginError, 'Wrong organization.'):
            self.run_cli('token', '--scope', 'terraform')

    def test_origin_or_org_change_sends_nothing(self):
        self.run_cli('login')
        calls = len(self.gateway.calls)
        for env in ({'BONEZ_URL': 'https://other.example.com'}, {'BONEZ_EXPECTED_ORG': 'other'}):
            with self.subTest(env=env), patch.dict(os.environ, env), self.assertRaisesRegex(auth.LoginError, 'auth.py login'):
                self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(len(self.gateway.calls), calls)

    def test_token_refuses_shared_cache_file(self):
        self.run_cli('login')
        os.chmod(self.cache, 0o644)
        with self.assertRaisesRegex(auth.LoginError, 'not private'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')

    def test_login_refuses_shared_cache_before_issuing(self):
        self.run_cli('login')
        os.chmod(self.cache, 0o644)
        codes = len(self.gateway_calls('POST', DEVICE_CODE))
        with self.assertRaisesRegex(auth.LoginError, 'not private'):
            self.run_cli('login')
        self.assertEqual(len(self.gateway_calls('POST', DEVICE_CODE)), codes)

    def test_token_rejects_unexpected_grant(self):
        self.run_cli('login')
        self.gateway.bad_grant = True
        with self.assertRaisesRegex(auth.LoginError, 'Unexpected grant'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.gateway.keys, {})
        self.assertEqual(self.cache_data()['sessions'][SESSION]['keys'], {})

    def test_refused_grant_is_revoked_and_not_echoed(self):
        self.run_cli('login')
        self.gateway.bad_grant = True
        with self.assertRaisesRegex(auth.LoginError, 'was revoked') as raised:
            self.run_cli('token', '--scope', 'terraform')
        deleted = [call[1] for call in self.gateway.calls if call[0] == 'DELETE']
        self.assertEqual(len(deleted), 1)
        self.assertIn(deleted[0].rsplit('/', 1)[1], str(raised.exception))
        self.assertEqual(self.gateway.keys, {})
        self.assertNotIn('bwk_', str(raised.exception))
        self.assertEqual(self.out.getvalue(), '')

    def test_refused_grant_failed_revocation_warns_about_24_hours(self):
        self.run_cli('login')
        self.gateway.bad_grant = True
        with patch.object(auth, 'revoke_key', return_value=False), \
                self.assertRaisesRegex(auth.LoginError, 'up to 24 hours') as raised:
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(len(self.gateway.keys), 1)
        self.assertIn(next(iter(self.gateway.keys)), str(raised.exception))
        self.assertNotIn('bwk_', str(raised.exception))

    def test_refused_grant_with_malformed_id_is_not_revoked(self):
        self.run_cli('login')
        self.gateway.bad_grant = True
        self.gateway.bad_id = True
        with self.assertRaisesRegex(auth.LoginError, 'Check active keys'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.gateway_calls('DELETE', KEYS + '/NOT-HEX'), [])
        self.assertEqual(len([call for call in self.gateway.calls if call[0] == 'DELETE']), 0)

    def test_v1_cache_requires_login_then_login_replaces_it(self):
        with open(self.cache, 'w') as handle:
            json.dump({'version': 1, 'keys': {'https://gateway.example.com:443 pilot terraform':
                                             {'id': '1' * 32, 'key': 'bwk_' + '0' * 64, 'expires_at': FAR_FUTURE}}}, handle)
        os.chmod(self.cache, 0o600)
        with self.assertRaisesRegex(auth.LoginError, 'auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.http.call_count, 0)
        self.run_cli('login')
        self.assertEqual(self.cache_data()['version'], 2)
        self.assertEqual(list(self.cache_data()['sessions']), [SESSION])
        self.assertEqual(self.cache_data()['sessions'][SESSION]['keys'], {})

    def test_unknown_cache_version_is_refused_by_token_and_login(self):
        with open(self.cache, 'w') as handle:
            json.dump({'version': 3, 'sessions': {}}, handle)
        os.chmod(self.cache, 0o600)
        with self.assertRaisesRegex(auth.LoginError, 'Credential file is invalid'):
            self.run_cli('token', '--scope', 'terraform')
        with self.assertRaisesRegex(auth.LoginError, 'Credential file is invalid'):
            self.run_cli('login')
        self.assertEqual(self.http.call_count, 0)

    def test_concurrent_renewal_rotates_once(self):
        self.run_cli('login')
        results, errors = [], []
        barrier = threading.Barrier(8)

        def call():
            barrier.wait()
            try:
                results.append(auth.scoped_key(auth.base_url(), 'pilot', 'terraform'))
            except auth.LoginError as error:
                errors.append(str(error))

        workers = [threading.Thread(target=call) for _ in range(8)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(self.gateway.rotations, 1)
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 1)

    def test_another_process_key_is_reused_after_fast_path_401(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        stale = next(iter(self.gateway.keys))
        del self.gateway.keys[stale]  # the first process sees 401 on its cached key
        real_verified, state = auth.verified, {'calls': 0}
        other = {}

        def verified(url, org, key):
            state['calls'] += 1
            if state['calls'] == 1:
                # Another process reloads, renews and writes a fresh key before this one takes the lock.
                other['key'] = auth.scoped_key(url, org, 'terraform')
                raise auth.LoginError('HTTP 401', 401)
            return real_verified(url, org, key)

        with patch.object(auth, 'verified', side_effect=verified):
            result = auth.scoped_key(auth.base_url(), 'pilot', 'terraform')
        self.assertEqual(result, other['key'])
        self.assertEqual(self.gateway.rotations, 2)
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 2)

    def test_browser_flow_runs_without_the_lock(self):
        held = {'lock': False}
        real_lock = auth.cache_lock
        seen = []

        @contextlib.contextmanager
        def tracked_lock():
            with real_lock():
                held['lock'] = True
                try:
                    yield
                finally:
                    held['lock'] = False

        real_login = auth.login

        def login(url):
            seen.append(held['lock'])
            return real_login(url)

        with patch.object(auth, 'cache_lock', side_effect=tracked_lock), patch.object(auth, 'login', side_effect=login):
            self.run_cli('login')
        self.assertEqual(seen, [False])

    def test_signing_in_to_wrong_org_saves_nothing(self):
        self.gateway.workspace_id = 'another'
        with self.assertRaisesRegex(auth.LoginError, 'Wrong organization.'):
            self.run_cli('login')
        self.assertFalse(os.path.exists(self.cache))

    def test_renewal_requires_access_token(self):
        self.run_cli('login')
        before = self.cache_bytes()
        self.gateway.refresh_omit_access = True
        with self.assertRaisesRegex(auth.LoginError, 'incomplete'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.cache_bytes(), before)

    def test_renewal_requires_refresh_token(self):
        self.run_cli('login')
        before = self.cache_bytes()
        self.gateway.refresh_omit_token = True
        with self.assertRaisesRegex(auth.LoginError, 'incomplete'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.cache_bytes(), before)

    def test_save_loginerror_after_rotation_says_renewed_but_not_saved(self):
        self.run_cli('login')
        real, saves = auth.save_cache, []

        def fail_second(cache):
            saves.append(1)
            if len(saves) == 2:
                raise auth.LoginError('directory vanished')
            return real(cache)

        with patch.object(auth, 'save_cache', side_effect=fail_second), \
                self.assertRaisesRegex(auth.LoginError, 'renewed but not saved. Run: python3 auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')

    def test_login_refuses_unwritable_directory_before_browser(self):
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            self.skipTest('root ignores directory modes')
        self.run_cli('login')
        self.gateway.keys.clear()
        os.chmod(self.config.name, 0o500)
        self.addCleanup(os.chmod, self.config.name, 0o700)
        codes = len(self.gateway_calls('POST', DEVICE_CODE))
        with self.assertRaisesRegex(auth.LoginError, 'not writable'):
            self.run_cli('login')
        self.assertEqual(len(self.gateway_calls('POST', DEVICE_CODE)), codes)

    def test_stale_temp_files_removed_under_lock(self):
        self.run_cli('login')
        stale = os.path.join(self.config.name, 'credentials.json.0123456789abcdef.tmp')
        open(stale, 'w').close()
        other = os.path.join(self.config.name, 'credentials.json.not-a-match.tmp')
        open(other, 'w').close()
        target = os.path.join(self.config.name, 'elsewhere.txt')
        open(target, 'w').close()
        link = os.path.join(self.config.name, 'credentials.json.fedcba9876543210.tmp')
        os.symlink(target, link)
        self.run_cli('token', '--scope', 'terraform')
        self.assertFalse(os.path.exists(stale))
        self.assertTrue(os.path.exists(other))
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.path.exists(target))

    def test_unwritable_cache_does_not_spend_refresh_token(self):
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            self.skipTest('root ignores directory modes')
        self.run_cli('login')
        before = self.cache_bytes()
        os.chmod(self.config.name, 0o500)
        self.addCleanup(os.chmod, self.config.name, 0o700)
        with self.assertRaisesRegex(auth.LoginError, 'cannot be written'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.gateway.rotations, 0)
        self.assertEqual(self.cache_bytes(), before)

    def test_lost_response_leaves_cache_unchanged(self):
        self.run_cli('login')
        before = self.cache_bytes()
        self.gateway.refresh_lost = True
        with self.assertRaisesRegex(auth.LoginError, 'renewal reply was lost.*Retry now; if that fails, run: python3 auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.cache_bytes(), before)
        self.assertEqual(self.gateway.rotations, 1)
        self.assertEqual(self.gateway_calls('POST', KEYS), [])

    def test_rejected_refresh_leaves_cache_unchanged(self):
        self.run_cli('login')
        before = self.cache_bytes()
        for status in (400, 401, 403):
            self.gateway.refresh_status = status
            with self.subTest(status=status), self.assertRaisesRegex(auth.LoginError, 'Sign-in expired or was already used'):
                self.run_cli('token', '--scope', 'terraform')
            self.assertEqual(self.out.getvalue(), '')
            self.assertEqual(self.cache_bytes(), before)
        self.gateway.refresh_status = None

    def test_rejected_refresh_warns_login_may_not_end_a_copied_sign_in(self):
        self.run_cli('login')
        self.gateway.refresh_status = 403
        with self.assertRaisesRegex(auth.LoginError, 'a new login may not end the copied sign-in'):
            self.run_cli('token', '--scope', 'terraform')

    def test_other_refresh_errors_keep_sign_in_and_can_be_retried(self):
        self.run_cli('login')
        before = self.cache_bytes()
        for status, code in ((400, 'invalid_request'), (401, 'unauthenticated'), (403, 'access_denied'),
                             (403, ['invalid_grant']), (429, 'too_many_requests')):
            self.gateway.refresh_status, self.gateway.refresh_error = status, code
            with self.subTest(status=status, code=code):
                with self.assertRaisesRegex(auth.LoginError, f'HTTP {status}.*Retry; the saved sign-in is unchanged') as caught:
                    self.run_cli('token', '--scope', 'terraform')
                self.assertNotIn('auth.py login', str(caught.exception))
                self.assertEqual(self.out.getvalue(), '')
                self.assertEqual(self.cache_bytes(), before)
        self.gateway.refresh_status = None
        self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))

    def test_server_error_on_refresh_leaves_cache_unchanged(self):
        self.run_cli('login')
        before = self.cache_bytes()
        for status, code in ((500, 'internal'), (502, 'idp_unavailable'), (503, 'unavailable'), (504, 'timeout')):
            self.gateway.refresh_status, self.gateway.refresh_error = status, code
            with self.subTest(status=status), self.assertRaisesRegex(
                    auth.LoginError, f'not confirmed .HTTP {status}.*Retry now; if that fails, run: python3 auth.py login') as caught:
                self.run_cli('token', '--scope', 'terraform')
            self.assertNotIn('unchanged', str(caught.exception))
            self.assertEqual(self.out.getvalue(), '')
            self.assertEqual(self.cache_bytes(), before)
            self.assertEqual(self.gateway.rotations, 0)
        self.gateway.refresh_status = None
        self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))

    def test_html_401_on_cached_key_reissues_once(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        del self.gateway.keys[next(iter(self.gateway.keys))]
        self.gateway.error_body = 'html'
        key = self.run_cli('token', '--scope', 'terraform')
        self.assertTrue(key.startswith('bwk_'))
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 2)

    def test_empty_401_on_cached_key_reissues_once(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        del self.gateway.keys[next(iter(self.gateway.keys))]
        self.gateway.error_body = 'empty'
        self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 2)

    def test_unreadable_400_401_403_on_refresh_give_retry_advice(self):
        self.run_cli('login')
        for mode in ('html', 'empty'):
            for status in (400, 401, 403):
                self.gateway.error_body, self.gateway.refresh_status = mode, status
                with self.subTest(mode=mode, status=status), self.assertRaisesRegex(auth.LoginError, 'Retry; the saved sign-in is unchanged'):
                    self.run_cli('token', '--scope', 'terraform')

    def test_html_502_on_refresh_gives_retry_advice(self):
        self.run_cli('login')
        self.gateway.error_body = 'html'
        self.gateway.refresh_status = 502
        with self.assertRaisesRegex(auth.LoginError, 'Retry'):
            self.run_cli('token', '--scope', 'terraform')

    def test_error_bodies_never_reach_output_or_errors(self):
        self.run_cli('login')
        cases = [(mode, status, field) for mode in ('json', 'html', 'empty')
                 for status, field in ((400, 'refresh'), (401, 'refresh'), (502, 'refresh'), (500, 'key'))]
        for mode, status, field in cases:
            with self.subTest(mode=mode, status=status, field=field):
                self.gateway.error_body = mode
                self.gateway.refresh_status = status if field == 'refresh' else None
                self.gateway.key_status = status if field == 'key' else None
                self.out, self.err = io.StringIO(), io.StringIO()
                try:
                    with patch('sys.argv', ['auth.py', 'token', '--scope', 'terraform']), \
                            redirect_stdout(self.out), redirect_stderr(self.err):
                        auth.main()
                except auth.LoginError as error:
                    text = str(error)
                else:
                    text = ''
                self.assertNotIn(SENTINEL, text)
                self.assertNotIn(SENTINEL, self.out.getvalue())
                self.assertNotIn(SENTINEL, self.err.getvalue())
        self.gateway.error_body = 'json'
        self.gateway.refresh_status = None
        self.gateway.key_status = None

    def test_signals_blocked_during_refresh_issue_and_save(self):
        self.run_cli('login')
        seen = []
        request_patch, save_patch = self.probe_masks(seen)
        with request_patch, save_patch:
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual({path for path, _ in seen}, {DEVICE_TOKEN, KEYS, 'save'})
        for path, mask in seen:
            self.assertTrue(HELD <= mask, path)
        self.assertFalse(HELD & current_mask())

    def test_signals_restored_after_error_in_locked_section(self):
        self.run_cli('login')
        self.gateway.key_status = 500
        with self.assertRaisesRegex(auth.LoginError, 'HTTP 500'):
            self.run_cli('token', '--scope', 'terraform')
        self.gateway.key_status = None
        self.assertFalse(HELD & current_mask())

    def test_signals_blocked_on_401_replacement(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        del self.gateway.keys[next(iter(self.gateway.keys))]
        seen = []
        request_patch, save_patch = self.probe_masks(seen)
        with request_patch, save_patch:
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual({path for path, _ in seen}, {DEVICE_TOKEN, KEYS, 'save'})
        for path, mask in seen:
            self.assertTrue(HELD <= mask, path)
        self.assertFalse(HELD & current_mask())

    def test_new_refresh_token_saved_before_key_request(self):
        self.run_cli('login')
        self.gateway.key_status = 500
        with self.assertRaisesRegex(auth.LoginError, 'HTTP 500'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.cache_data()['sessions'][SESSION]['refresh_token'], self.gateway.refresh)
        self.gateway.key_status = None
        self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))
        self.assertEqual(self.gateway.rotations, 2)

    def test_revoke_previous_failure_keeps_new_key(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        first = next(iter(self.gateway.keys))
        del self.gateway.keys[first]  # the gateway now answers 404 for the old key
        self.run_cli('login')
        self.assertIn(f'Could not revoke the previous key {first}.', self.err.getvalue())
        self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))

    def test_token_refuses_tty_stdout(self):
        self.run_cli('login')
        with patch('sys.argv', ['auth.py', 'token', '--scope', 'terraform']), patch.object(auth.sys, 'stdout') as stdout, \
                self.assertRaisesRegex(auth.LoginError, 'Capture the key instead'):
            stdout.isatty.return_value = True
            auth.main()
        self.assertEqual(self.gateway.rotations, 0)

    def test_corrupt_cache_message_is_specific(self):
        self.run_cli('login')
        with open(self.cache, 'w') as handle:
            handle.write('not json')
        os.chmod(self.cache, 0o600)
        with self.assertRaisesRegex(auth.LoginError, 'Credential file is invalid'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')

    def test_revoked_key_is_reissued_once(self):
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        revoked = next(iter(self.gateway.keys))
        del self.gateway.keys[revoked]
        key = self.run_cli('token', '--scope', 'terraform')
        self.assertTrue(key.startswith('bwk_'))
        self.assertEqual(self.gateway.rotations, 2)
        self.assertEqual(len(self.gateway_calls('POST', KEYS)), 2)
        self.assertEqual(self.gateway_calls('DELETE', KEYS + '/' + revoked), [])

    def test_grant_without_loop_field_is_refused(self):
        self.run_cli('login')
        self.gateway.omit_loop = True
        with self.assertRaisesRegex(auth.LoginError, 'was revoked'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.gateway.keys, {})
        self.assertEqual(self.cache_data()['sessions'][SESSION]['keys'], {})

    def test_first_save_loginerror_does_not_spend_refresh_token(self):
        self.run_cli('login')
        before = self.cache_bytes()

        def refuse(cache):
            raise auth.LoginError('directory vanished')

        with patch.object(auth, 'save_cache', side_effect=refuse), \
                self.assertRaisesRegex(auth.LoginError, 'cannot be written'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.gateway.rotations, 0)
        self.assertEqual(self.cache_bytes(), before)

    def test_env_aliases(self):
        with patch.dict(os.environ, BONEZ_URL='', BONEZ_EXPECTED_ORG='', BONEZ_BASE_URL='https://gateway.example.com',
                        BONEZ_WORKSPACE_ID='pilot'):
            self.run_cli('login')
            self.assertTrue(self.run_cli('token', '--scope', 'terraform').startswith('bwk_'))
            with patch.dict(os.environ, BONEZ_EXPECTED_ORG='pilot', BONEZ_WORKSPACE_ID='other'), \
                    self.assertRaisesRegex(auth.LoginError, 'differ'):
                self.run_cli('token', '--scope', 'terraform')

    def test_response_expiry_caps_cached_expiry(self):
        shorter = time.time() + 600
        self.gateway.expires_at = shorter
        self.run_cli('login')
        self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.cache_data()['sessions'][SESSION]['keys']['terraform']['expires_at'], shorter)

    def test_save_failure_after_rotation_exits_without_output(self):
        self.run_cli('login')
        real, saves = auth.save_cache, []

        def fail_second(cache):
            saves.append(1)
            if len(saves) == 2:
                raise OSError('disk full')
            return real(cache)

        with patch.object(auth, 'save_cache', side_effect=fail_second), \
                self.assertRaisesRegex(auth.LoginError, 'renewed but not saved. Run: python3 auth.py login'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.gateway.rotations, 1)
        self.assertEqual(self.gateway.keys, {})

    def test_save_failure_revokes_new_key(self):
        self.run_cli('login')
        real, saves = auth.save_cache, []

        def fail_third(cache):
            saves.append(1)
            if len(saves) == 3:
                raise OSError('disk full')
            return real(cache)

        with patch.object(auth, 'save_cache', side_effect=fail_third), \
                self.assertRaisesRegex(auth.LoginError, 'so it was revoked'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.out.getvalue(), '')
        self.assertEqual(self.gateway.keys, {})

    def test_save_failure_reports_unrevoked_key_id(self):
        self.run_cli('login')
        real, saves = auth.save_cache, []

        def fail_third(cache):
            saves.append(1)
            if len(saves) == 3:
                raise OSError('disk full')
            return real(cache)

        with patch.object(auth, 'save_cache', side_effect=fail_third), patch.object(auth, 'revoke_key', return_value=False), \
                self.assertRaisesRegex(auth.LoginError, 'was not revoked'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(len(self.gateway.keys), 1)

    def test_interrupt_during_key_save_revokes_new_key(self):
        self.run_cli('login')
        real, saves = auth.save_cache, []

        def interrupt_third(cache):
            saves.append(1)
            if len(saves) == 3:
                raise KeyboardInterrupt
            return real(cache)

        with patch.object(auth, 'save_cache', side_effect=interrupt_third), self.assertRaises(KeyboardInterrupt):
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(self.gateway.keys, {})

    def test_secrets_stay_out_of_output_and_file(self):
        self.run_cli('login')
        login_err = self.err.getvalue()
        key = self.run_cli('token', '--scope', 'terraform')
        text = login_err + self.err.getvalue()
        for secret in ('personal', 'device-private', 'refresh-', *(row['key'] for row in self.gateway.keys.values())):
            self.assertNotIn(secret, text)
        self.assertNotIn(key.strip(), self.err.getvalue())
        with open(self.cache) as handle:
            stored = handle.read()
        self.assertNotIn('personal', stored)
        self.assertNotIn('device-private', stored)
        self.assertEqual(stat.S_IMODE(os.stat(self.cache).st_mode), 0o600)

    def test_symlinked_cache_file_is_refused(self):
        self.run_cli('login')
        target = os.path.join(self.config.name, 'elsewhere.json')
        os.rename(self.cache, target)
        os.symlink(target, self.cache)
        with self.assertRaisesRegex(auth.LoginError, 'cannot be opened safely'):
            self.run_cli('token', '--scope', 'terraform')

    def test_fifo_cache_is_refused_without_hanging(self):
        os.mkfifo(self.cache, 0o600)
        outcome = []

        def attempt():
            try:
                self.run_cli('token', '--scope', 'terraform')
            except auth.LoginError as error:
                outcome.append(str(error))

        worker = threading.Thread(target=attempt, daemon=True)
        worker.start()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), 'opening a FIFO blocked')
        self.assertEqual(len(outcome), 1)
        self.assertIn('Credential file is not a regular file', outcome[0])

    def test_symlinked_config_dir_is_refused(self):
        real = os.path.join(self.config.name, 'real')
        link = os.path.join(self.config.name, 'link')
        os.mkdir(real, 0o700)
        os.symlink(real, link)
        with patch.dict(os.environ, BONEZ_CONFIG_DIR=link), \
                self.assertRaisesRegex(auth.LoginError, 'is a symlink'):
            self.run_cli('token', '--scope', 'terraform')

    def test_hints_shell_quote_the_path(self):
        spaced = os.path.join(self.config.name, 'my dir')
        os.mkdir(spaced)
        os.chmod(spaced, 0o707)  # the umask would otherwise strip the write bit
        with patch.dict(os.environ, BONEZ_CONFIG_DIR=spaced), self.assertRaisesRegex(auth.LoginError, 'chmod 700 ' + re.escape(shlex.quote(spaced))):
            self.run_cli('login')

    def test_directory_writable_by_others_is_refused(self):
        os.chmod(self.config.name, 0o707)  # others may write
        try:
            with self.assertRaisesRegex(auth.LoginError, 'writable by others: .* chmod 700 ' + re.escape(shlex.quote(self.config.name))):
                self.run_cli('login')
        finally:
            os.chmod(self.config.name, 0o700)
        self.assertEqual(self.http.call_count, 0)

    def test_corrupt_cache_is_not_repaired_by_login(self):
        with open(self.cache, 'w') as handle:
            handle.write('{')
        os.chmod(self.cache, 0o600)
        with self.assertRaisesRegex(auth.LoginError, 'Credential file is invalid'):
            self.run_cli('login')
        self.assertEqual(self.gateway_calls('POST', DEVICE_CODE), [])

    def test_save_runs_only_while_locked(self):
        events, state = [], {'held': False}
        real_lock, real_save = auth.cache_lock, auth.save_cache

        @contextlib.contextmanager
        def tracked_lock():
            with real_lock():
                state['held'] = True
                try:
                    yield
                finally:
                    state['held'] = False

        def save(cache):
            events.append(state['held'])
            return real_save(cache)

        with patch.object(auth, 'cache_lock', side_effect=tracked_lock), patch.object(auth, 'save_cache', side_effect=save):
            self.run_cli('login')
            self.run_cli('token', '--scope', 'terraform')
        self.assertEqual(events, [True] * 4)

    def test_lock_file_must_be_regular_and_is_refused_without_hanging(self):
        os.mkfifo(os.path.join(self.config.name, 'credentials.lock'), 0o600)
        outcome = []

        def attempt():
            try:
                self.run_cli('login')
            except auth.LoginError as error:
                outcome.append(str(error))

        worker = threading.Thread(target=attempt, daemon=True)
        worker.start()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), 'opening a FIFO lock blocked')
        self.assertEqual(len(outcome), 1)
        self.assertIn('Credential lock is not a regular file', outcome[0])
        self.assertEqual(self.gateway_calls('POST', DEVICE_CODE), [])

    def test_missing_fcntl_gives_clear_error_before_cache(self):
        with patch.dict(sys.modules, {'fcntl': None}), self.assertRaisesRegex(auth.LoginError, 'POSIX'):
            self.run_cli('token', '--scope', 'terraform')
        self.assertFalse(os.path.exists(self.cache))

    def test_missing_getuid_gives_clear_error_for_login_and_token(self):
        with patch.object(os, 'getuid'):
            del os.getuid
            for command in (['login'], ['token', '--scope', 'terraform']):
                with self.subTest(command=command), self.assertRaisesRegex(auth.LoginError, 'POSIX'):
                    self.run_cli(*command)
        self.assertEqual(self.http.call_count, 0)

    def test_invalid_directory_fails_before_device_request(self):
        os.chmod(self.config.name, 0o707)
        try:
            with self.assertRaisesRegex(auth.LoginError, 'writable by others'):
                self.run_cli('login')
        finally:
            os.chmod(self.config.name, 0o700)
        self.assertEqual(self.gateway_calls('POST', DEVICE_CODE), [])
        self.assertEqual(self.gateway.keys, {})


class Aliases(unittest.TestCase):
    def test_url_aliases_compare_normalized_origins(self):
        for other in ('https://gateway.example.com/', 'https://GATEWAY.example.com', 'https://gateway.example.com:443'):
            with patch.dict(os.environ, BONEZ_URL='https://gateway.example.com', BONEZ_BASE_URL=other):
                self.assertEqual(auth.base_url().hostname, 'gateway.example.com')

    def test_url_aliases_refuse_different_hosts_or_schemes(self):
        for other in ('https://other.example.com', 'https://gateway.example.com:8443'):
            with patch.dict(os.environ, BONEZ_URL='https://gateway.example.com', BONEZ_BASE_URL=other), \
                    self.assertRaisesRegex(auth.LoginError, 'differ'):
                auth.base_url()
        with patch.dict(os.environ, BONEZ_URL='http://localhost:8787', BONEZ_BASE_URL='https://localhost:8787'), \
                self.assertRaisesRegex(auth.LoginError, 'differ'):
            auth.base_url()

    def test_org_aliases_stay_exact(self):
        with patch.dict(os.environ, BONEZ_EXPECTED_ORG='pilot', BONEZ_WORKSPACE_ID='Pilot'), \
                self.assertRaisesRegex(auth.LoginError, 'differ'):
            auth.setting('BONEZ_EXPECTED_ORG', 'BONEZ_WORKSPACE_ID')

    def test_disagreeing_alias_stops_every_command(self):
        with patch.dict(os.environ, dict(ALIASES, BONEZ_URL='https://gateway.example.com', BONEZ_BASE_URL='https://other.example.com')), \
                patch('sys.argv', ['auth.py', 'token', '--scope', 'terraform']), self.assertRaisesRegex(auth.LoginError, 'differ'):
            auth.main()


if __name__ == '__main__':
    unittest.main()
