# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""auth.py client commands, run against the in-memory fixture over real HTTP. Only fault injection is patched."""

import http.server
import io
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import auth
from server import server


ROOT = Path(__file__).resolve().parents[1]
ACCOUNTS = '/api/v1alpha1/service-accounts'
WORKSPACE = '/api/v1alpha1/workspace'
ORG = 'example'
ALIASES = {'BONEZ_URL': '', 'BONEZ_EXPECTED_ORG': '', 'BONEZ_BASE_URL': '', 'BONEZ_WORKSPACE_ID': ''}
PAIR = re.compile(r'bonez_client_id = "(svc_[0-9a-f]{32})"\nbonez_client_secret = "([A-Za-z0-9._~+/=-]+)"\n')


class Client(unittest.TestCase):
    def setUp(self):
        self.app = server(0)
        self.addCleanup(self.stop_server)
        threading.Thread(target=self.app.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.app.server_port}'
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config, self.work = os.path.join(self.tmp.name, 'config'), os.path.join(self.tmp.name, 'work')
        os.mkdir(self.config, 0o700)
        os.mkdir(self.work)
        self.cache = os.path.join(self.config, 'credentials.json')
        self.write_session()
        env = dict(ALIASES, BONEZ_CONFIG_DIR=self.config, BONEZ_URL=self.url, BONEZ_EXPECTED_ORG=ORG, BONEZ_TOKEN='')
        patch.dict(os.environ, env).start()
        self.real = auth.request
        self.calls, self.seen = [], []

        def record(url, method, path, body=None, headers=None):
            self.calls.append((method, path))
            return self.real(url, method, path, body, headers)

        patch.object(auth, 'request', side_effect=record).start()
        self.addCleanup(patch.stopall)
        self.mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, self.mask)

    def stop_server(self):
        self.app.shutdown()
        self.app.server_close()

    def write_session(self, refresh=None):
        refresh = refresh or self.app.refresh
        fd = os.open(self.cache, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as handle:
            json.dump({'version': 2, 'sessions': {f'{self.url} {ORG}': {'refresh_token': refresh, 'keys': {}}}}, handle)

    def cache_text(self):
        with open(self.cache) as handle:
            return handle.read()

    def run_cli(self, *argv):
        self.out, self.err = io.StringIO(), io.StringIO()
        with patch('sys.argv', ['auth.py', 'client', *argv]), redirect_stdout(self.out), redirect_stderr(self.err):
            auth.main()
        self.seen.append(self.out.getvalue() + self.err.getvalue())
        return self.out.getvalue()

    def api(self, method, path):
        headers = {'Authorization': 'Bearer fixture-admin', 'X-Bonez-Expected-Org': ORG}
        return self.real(auth.origin(self.url), method, path, None, headers)

    def active_secrets(self, account):
        return [row['id'] for row in self.api('GET', f'{ACCOUNTS}/{account}/secrets')['items']]

    def tamper(self, method, endpoint, change=None, lose=False, forward=True):
        # Wraps the recording client to lose or edit a reply, forcing a failure path. forward=False never reaches the fixture.
        inner = auth.request

        def respond(url, verb, path, body=None, headers=None):
            if verb != method or not path.endswith(endpoint):
                return inner(url, verb, path, body, headers)
            if lose and not forward:
                raise ConnectionResetError('reply lost')
            data = inner(url, verb, path, body, headers)
            if lose:
                raise ConnectionResetError('reply lost')
            return change(data) if change else data

        return patch.object(auth, 'request', side_effect=respond)

    def listing_fails_after_post(self, endpoint):
        # The POST reaches the fixture and its reply is lost; then the listing that would show it fails.
        inner, state = auth.request, {'posted': False}

        def respond(url, verb, path, body=None, headers=None):
            if verb == 'POST' and path.endswith(endpoint):
                state['posted'] = True
                inner(url, verb, path, body, headers)
                raise ConnectionResetError('reply lost')
            if verb == 'GET' and path.endswith(endpoint) and state['posted']:
                raise ConnectionResetError('listing failed')
            return inner(url, verb, path, body, headers)

        return patch.object(auth, 'request', side_effect=respond)

    def create(self, name='terraform-ci', scope='terraform', out='ci.tfvars'):
        path = os.path.join(self.work, out)
        stdout = self.run_cli('create', name, '--scope', scope, '--out', path)
        with open(path) as handle:
            client_id, value = PAIR.fullmatch(handle.read()).groups()
        secret = re.search(r'Secret ([0-9a-f]{32}) created', stdout)[1]
        return client_id, secret, value, path

    def rotate(self, account, out='rotated.tfvars', name='terraform-ci', scope='terraform'):
        path = os.path.join(self.work, out)
        stdout = self.run_cli('rotate', account, '--name', name, '--scope', scope, '--out', path)
        with open(path) as handle:
            _, value = PAIR.fullmatch(handle.read()).groups()
        secret = re.search(r'Secret ([0-9a-f]{32}) created', stdout)[1]
        return secret, value, path, stdout

    def child(self, argv, hook=''):
        # Default signal handling and an empty mask, as a shell background job would need. An inherited ignored SIGINT is not used.
        launcher = (
            'import os, signal, sys, time\n'
            f'sys.path.insert(0, {str(ROOT)!r})\n'
            'for name in ("SIGTERM", "SIGHUP", "SIGQUIT"):\n'
            '    signal.signal(getattr(signal, name), signal.SIG_DFL)\n'
            'signal.signal(signal.SIGINT, signal.default_int_handler)\n'
            'signal.pthread_sigmask(signal.SIG_SETMASK, set())\n'
            'import auth\n'
            f'{hook}'
            f'sys.argv = ["auth.py", "client", *{argv!r}]\n'
            'auth.main()\n')
        return subprocess.Popen([sys.executable, '-c', launcher], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def interrupted(self, argv):
        # The child pauses inside the save, then gets a real SIGINT and resumes.
        marker, go = os.path.join(self.tmp.name, 'saving'), os.path.join(self.tmp.name, 'go')
        hook = ('real_write = auth.OutputFile.write\n'
                'def paused(self, text):\n'
                f'    open({marker!r}, "w").close()\n'
                f'    while not os.path.exists({go!r}):\n'
                '        time.sleep(0.01)\n'
                '    return real_write(self, text)\n'
                'auth.OutputFile.write = paused\n')
        child = self.child(argv, hook)
        self.addCleanup(child.kill)
        deadline = time.monotonic() + 20
        while not os.path.exists(marker) and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(os.path.exists(marker), 'the child never reached the save step')
        child.send_signal(signal.SIGINT)
        open(go, 'w').close()
        stdout, stderr = child.communicate(timeout=20)
        return child.returncode, stdout, stderr


class Commands(Client):
    def test_create_writes_exact_pair_mode_0600_and_prints_ids(self):
        account, secret, value, path = self.create()
        with open(path) as handle:
            self.assertEqual(handle.read(), f'bonez_client_id = "{account}"\nbonez_client_secret = "{value}"\n')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        out = self.seen[-1]
        self.assertIn(account, out)
        self.assertIn(f'Secret {secret} created', out)
        self.assertNotIn(value, out)
        row = self.api('GET', f'{ACCOUNTS}/{account}')
        self.assertEqual((row['name'], row['grant'], row['approval_policy'], row['org_id']),
                         ('terraform-ci', {'capability': 'workspace.terraform'}, 'preapproved', ORG))
        self.assertEqual(self.active_secrets(account), [secret])

    def test_read_scope_grants_workspace_read(self):
        account, *_ = self.create(name='reader', scope='read', out='read.tfvars')
        self.assertEqual(self.api('GET', f'{ACCOUNTS}/{account}')['grant'], {'capability': 'workspace.read'})

    def test_list_shows_ids_and_times_but_never_a_secret_value(self):
        account, secret, value, _ = self.create()
        rows = json.loads(self.run_cli('list'))
        self.assertEqual([row['id'] for row in rows], [account])
        self.assertEqual(rows[0]['name'], 'terraform-ci')
        self.assertEqual(rows[0]['grant'], 'workspace.terraform')
        self.assertEqual([item['id'] for item in rows[0]['secrets']], [secret])
        self.assertIn(type(rows[0]['secrets'][0]['created_at']), (int, float))
        self.assertNotIn(value, self.seen[-1])

    def test_rotate_adds_a_second_secret_and_prints_the_exact_revoke_command(self):
        account, first, first_value, _ = self.create()
        second, value, path, stdout = self.rotate(account)
        self.assertNotEqual(second, first)
        self.assertEqual(sorted(self.active_secrets(account)), sorted([first, second]))
        self.assertIn(f'Earlier secret {first} is still active', stdout)
        self.assertIn(f'python3 auth.py client revoke {account} {first} --name terraform-ci --scope terraform', stdout)
        self.assertNotIn(value, self.seen[-1])
        self.assertNotIn(first_value, self.seen[-1])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_revoke_one_secret_then_whole_account_needs_its_flag(self):
        account, first, *_ = self.create()
        second = self.rotate(account)[0]
        self.run_cli('revoke', account, first, '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertEqual(self.active_secrets(account), [second])
        with self.assertRaises(SystemExit):
            self.run_cli('revoke', account, '--name', 'terraform-ci', '--scope', 'terraform')
        with self.assertRaises(SystemExit):
            self.run_cli('revoke', account, second, '--whole-account', '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertEqual(self.active_secrets(account), [second])
        self.run_cli('revoke', account, '--whole-account', '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertIsNotNone(self.api('GET', f'{ACCOUNTS}/{account}')['revoked_at'])
        self.assertEqual(self.api('GET', ACCOUNTS)['items'], [])

    def test_no_secret_or_token_reaches_output_across_every_command(self):
        account, _, first_value, _ = self.create()
        second, second_value, _, _ = self.rotate(account)
        self.run_cli('list')
        self.run_cli('revoke', account, second, '--name', 'terraform-ci', '--scope', 'terraform')
        text = ''.join(self.seen)
        refresh = json.loads(self.cache_text())['sessions'][f'{self.url} {ORG}']['refresh_token']
        for secret in (first_value, second_value, 'fixture-admin', refresh):
            self.assertNotIn(secret, text)
        self.assertNotIn('fixture-admin', self.cache_text())

    def test_client_commands_hold_every_stop_signal_from_the_first_change(self):
        held = {}

        def record(url, headers, org, name, scope, before):
            held['mask'] = signal.pthread_sigmask(signal.SIG_BLOCK, set())
            raise auth.LoginError('stop after recording')

        with patch.object(auth, 'post_account', side_effect=record), self.assertRaisesRegex(auth.LoginError, 'stop after'):
            self.run_cli('create', 'ci', '--scope', 'read', '--out', os.path.join(self.work, 'mask.tfvars'))
        self.assertTrue(auth.stop_numbers(auth.STOP_NAMES) <= held['mask'])


    def test_closed_stdout_after_a_successful_create_is_not_a_failed_request(self):
        class Closed(io.StringIO):
            def write(self, text):
                raise BrokenPipeError('closed')

            def flush(self):
                raise BrokenPipeError('closed')

        self.err = io.StringIO()
        path = os.path.join(self.work, 'closed.tfvars')
        with patch('sys.argv', ['auth.py', 'client', 'create', 'terraform-ci', '--scope', 'terraform', '--out', path]), \
                patch('sys.stdout', Closed()), redirect_stderr(self.err):
            auth.main()
        with open(path) as handle:
            account = PAIR.fullmatch(handle.read()).group(1)
        self.assertEqual(len(self.active_secrets(account)), 1)
        self.assertNotIn('DELETE', [verb for verb, _ in self.calls])
        self.assertIn('Secret ', self.err.getvalue())


    def test_create_reports_ids_on_stderr_when_stdout_is_closed_or_a_broken_pipe(self):
        for mode in ('closed', 'broken'):
            with self.subTest(mode=mode):
                path = os.path.join(self.work, f'{mode}.tfvars')
                command = [sys.executable, str(ROOT / 'auth.py'), 'client', 'create', f'ci-{mode}', '--scope', 'terraform', '--out', path]
                if mode == 'closed':
                    result = subprocess.run(['sh', '-c', 'exec "$@" >&-', 'sh', *command], stderr=subprocess.PIPE, text=True, timeout=60)
                else:
                    reader, writer = os.pipe()
                    os.close(reader)
                    try:
                        result = subprocess.run(command, stdout=writer, stderr=subprocess.PIPE, text=True, timeout=60)
                    finally:
                        os.close(writer)
                self.assertEqual(result.returncode, 0, result.stderr)
                with open(path) as handle:
                    account, value = PAIR.fullmatch(handle.read()).groups()
                secret, = self.active_secrets(account)
                self.assertIn(f'Account {account}', result.stderr)
                self.assertIn(f'Secret {secret} created', result.stderr)
                self.assertNotIn(value, result.stderr)


class Refusals(Client):
    def test_create_refuses_a_name_in_use_and_points_to_rotate(self):
        account, secret, *_ = self.create()
        path = os.path.join(self.work, 'again.tfvars')
        for scope in ('terraform', 'read'):
            with self.subTest(scope=scope), self.assertRaisesRegex(auth.LoginError, 'terraform-ci already exists.*client rotate.*Nothing was created'):
                self.run_cli('create', 'terraform-ci', '--scope', scope, '--out', path)
            self.assertFalse(os.path.exists(path))
        self.assertEqual([call for call in self.calls if call == ('POST', ACCOUNTS)], [('POST', ACCOUNTS)])
        self.assertEqual(self.active_secrets(account), [secret])
        self.run_cli('revoke', account, '--whole-account', '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertNotEqual(self.create(out='new.tfvars')[0], account)

    def test_bad_output_path_refuses_before_any_request_or_sign_in(self):
        account, *_ = self.create()
        before = self.cache_text()
        existing = os.path.join(self.work, 'exists.tfvars')
        with open(existing, 'w') as handle:
            handle.write('keep')
        target = os.path.join(self.work, 'target.txt')
        with open(target, 'w') as handle:
            handle.write('keep')
        link = os.path.join(self.work, 'link.tfvars')
        os.symlink(target, link)
        bad_paths = [os.path.join(self.work, name) for name in ('ci.txt', '.tfvars')]
        bad_paths += [os.path.join(self.work, 'missing', 'ci.tfvars'), existing, link]
        for out in bad_paths:
            for argv in (['create', 'other', '--scope', 'read', '--out', out],
                         ['rotate', account, '--name', 'terraform-ci', '--scope', 'terraform', '--out', out]):
                with self.subTest(out=out, command=argv[0]):
                    self.calls.clear()
                    with self.assertRaises(auth.LoginError):
                        self.run_cli(*argv)
                    self.assertEqual(self.calls, [])
        self.assertEqual(self.cache_text(), before)
        for path in (existing, target):
            with open(path) as handle:
                self.assertEqual(handle.read(), 'keep')

    def test_missing_sign_in_costs_no_request_and_leaves_no_file(self):
        os.remove(self.cache)
        path = os.path.join(self.work, 'ci.tfvars')
        with self.assertRaisesRegex(auth.LoginError, 'Not signed in'):
            self.run_cli('create', 'ci', '--scope', 'terraform', '--out', path)
        self.assertEqual(self.calls, [])
        self.assertFalse(os.path.exists(path))

    def test_invalid_arguments_refuse_before_any_request_and_never_echo_a_value(self):
        for argv in (['create', 'Bad Name', '--scope', 'read', '--out', os.path.join(self.work, 'a.tfvars')],
                     ['rotate', 'svc.short', '--name', 'x', '--scope', 'read', '--out', os.path.join(self.work, 'b.tfvars')],
                     ['revoke', 'svc_' + 'a' * 32, 'x"y', '--name', 'x', '--scope', 'read']):
            with self.subTest(argv=argv[0]), self.assertRaises(SystemExit):
                self.run_cli(*argv)
            self.assertNotIn('x"y', self.err.getvalue())
        self.assertEqual(self.calls, [])

    def test_unrecognized_argument_is_never_echoed(self):
        with self.assertRaises(SystemExit):
            self.run_cli('list', 'PASTED-SECRET-XYZ')
        self.assertNotIn('XYZ', self.err.getvalue())
        self.assertEqual(self.calls, [])

    def test_client_refuses_without_posix_with_its_own_advice(self):
        with patch.object(os, 'getuid'):
            del os.getuid
            with self.assertRaisesRegex(auth.LoginError, 'Client commands need a POSIX system'):
                self.run_cli('list')
        self.assertEqual(self.calls, [])

    def test_id_patterns_are_the_contract_patterns_and_refuse_anything_else(self):
        for ok in ('svc_' + 'a' * 32, 'svc_0123456789abcdef0123456789abcdef'):
            self.assertTrue(auth.matches(ok, auth.ACCOUNT_ID), ok)
        self.assertTrue(auth.matches('a' * 32, auth.SECRET_ID))
        for bad in ('', 'svc_' + 'a' * 31, 'svc_' + 'A' * 32, 'svc_' + 'a' * 33, 'a' * 32, 'svc-' + 'a' * 32, 'svc_' + 'a' * 32 + '\n'):
            self.assertFalse(auth.matches(bad, auth.ACCOUNT_ID), repr(bad))
        for bad in ('', 'a' * 31, 'A' * 32, 'a' * 33, 'svc_' + 'a' * 32, 'a.b'):
            self.assertFalse(auth.matches(bad, auth.SECRET_ID), repr(bad))
        with self.assertRaises(SystemExit):
            self.run_cli('revoke', 'a.b', '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertEqual(self.calls, [])

    def test_server_ids_that_break_the_contract_are_shown_safely_and_never_used(self):
        self.create()
        with self.tamper('GET', ACCOUNTS, lambda data: {'items': [dict(row, id='svc.bad/x') for row in data['items']]}):
            rows = json.loads(self.run_cli('list'))
        self.assertEqual(rows[0]['id'], 'svc?bad?x')
        self.assertTrue(rows[0]['unexpected_format'])
        self.assertEqual(rows[0]['secrets'], [])
        self.assertFalse(any('svc.bad' in path for _, path in self.calls))

    def test_pasted_secret_is_refused_in_every_id_position_without_a_request_or_echo(self):
        account, secret, value, _ = self.create()
        attempts = [
            ['rotate', value, '--name', 'terraform-ci', '--scope', 'terraform', '--out', os.path.join(self.work, 'p.tfvars')],
            ['revoke', value, secret, '--name', 'terraform-ci', '--scope', 'terraform'],
            ['revoke', account, value, '--name', 'terraform-ci', '--scope', 'terraform'],
        ]
        for argv in attempts:
            with self.subTest(argv=argv[0], position=argv.index(value)):
                sent = len(self.calls)
                with self.assertRaises(SystemExit):
                    self.run_cli(*argv)
                self.assertEqual(self.calls[sent:], [])
                self.assertNotIn(value, self.err.getvalue() + self.out.getvalue())

    def test_argparse_errors_inside_client_never_echo_the_value(self):
        for argv in (['create', 'x', '--scope', 'bogusXYZ', '--out', os.path.join(self.work, 'e.tfvars')],
                     ['bogusXYZ'],
                     ['revoke', 'svc_' + 'a' * 32, '--whole-account=PASTEDXYZ', '--name', 'x', '--scope', 'read']):
            with self.subTest(argv=argv[0]), self.assertRaises(SystemExit) as stop:
                self.run_cli(*argv)
            self.assertEqual(stop.exception.code, 2)
            self.assertNotIn('XYZ', self.err.getvalue() + self.out.getvalue())
        self.assertEqual(self.calls, [])

    def test_409_hints_differ_for_account_and_secret_creation(self):
        class Conflict(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get('Content-Length', 0)))
                self.send_response(409)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = http.server.HTTPServer(('127.0.0.1', 0), Conflict)
        threading.Thread(target=httpd.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        url = auth.origin(f'http://127.0.0.1:{httpd.server_port}')
        with self.assertRaisesRegex(auth.LoginError, 'Check the organization ID') as failure:
            auth.request(url, 'POST', ACCOUNTS, {}, {})
        self.assertNotIn('name', str(failure.exception))
        with self.assertRaisesRegex(auth.LoginError, 'revoke a secret if the account already has two'):
            auth.request(url, 'POST', f'{ACCOUNTS}/svc_{"a" * 32}/secrets', None, {})

    def test_refused_connection_during_renewal_keeps_the_saved_sign_in_wording(self):
        real = auth.request

        def refuse(url, verb, path, body=None, headers=None):
            if path == '/auth/device/token':
                raise ConnectionRefusedError('refused')
            return real(url, verb, path, body, headers)

        with patch.object(auth, 'request', side_effect=refuse), \
                self.assertRaisesRegex(auth.LoginError, 'Could not renew the sign-in. Retry; the saved sign-in is unchanged.') as failure:
            self.run_cli('list')
        self.assertNotIn('lost', str(failure.exception))

    def test_reply_ids_outside_the_contract_are_shown_but_never_put_in_a_url(self):
        account, *_ = self.create()
        sent = len(self.calls)
        with self.tamper('POST', '/secrets', lambda data: dict(data, id='a.bad')), \
                self.assertRaisesRegex(auth.LoginError, 'could not be used'):
            self.run_cli('rotate', account, '--name', 'terraform-ci', '--scope', 'terraform', '--out', os.path.join(self.work, 'r.tfvars'))
        self.assertFalse(any('a.bad' in path for _, path in self.calls[sent:]))
        self.assertIn('a?bad', self.err.getvalue())
        self.assertNotIn('revoke a.bad', self.err.getvalue())
        sent = len(self.calls)
        with self.tamper('POST', ACCOUNTS, lambda data: dict(data, id='svc.bad')), \
                self.assertRaisesRegex(auth.LoginError, 'did not match this run'):
            self.run_cli('create', 'other', '--scope', 'read', '--out', os.path.join(self.work, 'o.tfvars'))
        self.assertFalse(any('svc.bad' in path for _, path in self.calls[sent:]))
        self.assertIn('svc?bad', self.err.getvalue())

    def test_matching_account_message_also_names_another_administrator(self):
        row = {'id': 'svc_' + 'a' * 32, 'name': 'x', 'org_id': ORG, 'revoked_at': None,
               'grant': {'capability': 'workspace.read'}, 'approval_policy': 'preapproved'}
        self.assertIn('from another administrator', auth.describe_account(row, ORG, 'x', 'read'))

    def test_delete_answered_with_a_server_error_is_not_confirmed(self):
        account, secret, *_ = self.create()
        real = auth.request

        def fail(url, verb, path, body=None, headers=None):
            if verb == 'DELETE':
                raise auth.LoginError(f'{path}: HTTP 500. Check the request and retry.', 500)
            return real(url, verb, path, body, headers)

        with patch.object(auth, 'request', side_effect=fail), \
                self.assertRaisesRegex(auth.LoginError, 'Revocation is not confirmed') as failure:
            self.run_cli('revoke', account, secret, '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertIn('client list', str(failure.exception))
        self.assertNotIn('HTTP 500', str(failure.exception))

    def test_wrong_org_in_the_workspace_reply_refuses_before_any_write(self):
        with self.tamper('GET', WORKSPACE, lambda data: dict(data, id='other-org')), \
                self.assertRaisesRegex(auth.LoginError, 'Wrong organization'):
            self.run_cli('create', 'ci', '--scope', 'terraform', '--out', os.path.join(self.work, 'org.tfvars'))
        self.assertFalse([call for call in self.calls if call[0] == 'POST' and call[1] == ACCOUNTS])

    def test_wrong_name_or_scope_in_rotate_and_revoke_writes_nothing(self):
        account, secret, *_ = self.create(scope='terraform')
        self.calls.clear()
        path = os.path.join(self.work, 'x.tfvars')
        with self.assertRaisesRegex(auth.LoginError, 'not an active account'):
            self.rotate(account, 'x.tfvars', name='other-name')
        with self.assertRaisesRegex(auth.LoginError, 'not an active account'):
            self.rotate(account, 'x.tfvars', scope='read')
        with self.assertRaisesRegex(auth.LoginError, 'not an active account'):
            self.run_cli('revoke', account, secret, '--name', 'terraform-ci', '--scope', 'read')
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.active_secrets(account), [secret])
        writes = [call for call in self.calls if call[0] in ('POST', 'DELETE') and call[1] != '/auth/device/token']
        self.assertEqual(writes, [])

    def test_wrong_org_in_account_response_is_refused(self):
        account, secret, *_ = self.create()
        with self.tamper('GET', f'{ACCOUNTS}/{account}', lambda row: dict(row, org_id='other-org')), \
                self.assertRaisesRegex(auth.LoginError, 'not an active account'):
            self.rotate(account, 'wrong.tfvars')
        self.assertFalse(os.path.exists(os.path.join(self.work, 'wrong.tfvars')))
        self.assertEqual(self.active_secrets(account), [secret])

    def test_revoked_account_is_refused_by_rotate(self):
        account, *_ = self.create()
        self.api('DELETE', f'{ACCOUNTS}/{account}')
        self.calls.clear()
        with self.assertRaisesRegex(auth.LoginError, 'not an active account'):
            self.rotate(account, 'revoked.tfvars')
        self.assertFalse([call for call in self.calls if call[0] == 'POST' and call[1] != '/auth/device/token'])

    def test_org_mismatch_in_client_list_is_refused(self):
        self.create()
        with self.tamper('GET', ACCOUNTS, lambda data: {'items': [dict(row, org_id='other-org') for row in data['items']]}), \
                self.assertRaisesRegex(auth.LoginError, 'Unexpected listing'):
            self.run_cli('list')

    def test_wrong_org_name_or_grant_in_create_response_is_refused_and_reported(self):
        changes = {'org': lambda row: dict(row, org_id='other-org'),
                   'name': lambda row: dict(row, name='renamed'),
                   'grant': lambda row: dict(row, grant={'capability': 'workspace.read'}),
                   'approval': lambda row: dict(row, approval_policy='per_use')}
        for label, change in changes.items():
            with self.subTest(change=label):
                path = os.path.join(self.work, f'{label}.tfvars')
                with self.tamper('POST', ACCOUNTS, change), self.assertRaisesRegex(auth.LoginError, 'No secret was created'):
                    self.run_cli('create', f'ci-{label}', '--scope', 'terraform', '--out', path)
                self.assertFalse(os.path.exists(path))
                self.assertRegex(self.err.getvalue(), r'Possible new account svc_[0-9a-f]{32} with this run')

    def test_two_secret_limit_refuses_before_any_post(self):
        account, *_ = self.create()
        self.rotate(account, 'second.tfvars')
        self.calls.clear()
        path = os.path.join(self.work, 'third.tfvars')
        with self.assertRaisesRegex(auth.LoginError, 'already has two secrets'):
            self.rotate(account, 'third.tfvars')
        self.assertFalse(os.path.exists(path))
        self.assertNotIn(('POST', f'{ACCOUNTS}/{account}/secrets'), self.calls)
        self.assertEqual(len(self.active_secrets(account)), 2)

    def test_save_failure_revokes_the_new_secret_and_removes_the_partial_file(self):
        account, first, *_ = self.create()
        path = os.path.join(self.work, 'failed.tfvars')
        with patch.object(auth.OutputFile, 'write', side_effect=OSError('disk full')), \
                self.assertRaisesRegex(auth.LoginError, 'Could not write'):
            self.rotate(account, 'failed.tfvars')
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.active_secrets(account), [first])
        self.assertIn('was revoked because the file was not written', self.err.getvalue())
        self.assertNotIn('disk full', self.err.getvalue())

    def test_secret_is_revoked_before_the_partial_file_is_removed(self):
        account, *_ = self.create()
        real_revoke, order = auth.revoke_path, []

        def record(url, path, headers):
            order.append(os.path.exists(os.path.join(self.work, 'order.tfvars')))
            return real_revoke(url, path, headers)

        with patch.object(auth.OutputFile, 'write', side_effect=OSError('disk full')), \
                patch.object(auth, 'revoke_path', side_effect=record), self.assertRaisesRegex(auth.LoginError, 'Could not write'):
            self.rotate(account, 'order.tfvars')
        self.assertEqual(order, [True])

    def test_failed_revocation_after_failed_save_is_not_reported_as_revoked(self):
        account, *_ = self.create()
        with self.tamper('DELETE', '', lose=True, forward=False), \
                patch.object(auth.OutputFile, 'write', side_effect=OSError('disk full')), \
                self.assertRaisesRegex(auth.LoginError, 'Could not write'):
            self.rotate(account, 'nodelete.tfvars')
        self.assertIn('Could not revoke secret', self.err.getvalue())
        self.assertNotIn('was revoked', self.err.getvalue())
        self.assertEqual(len(self.active_secrets(account)), 2)

    def test_interrupt_during_save_revokes_the_secret_and_removes_the_file(self):
        account, first, *_ = self.create()
        path = os.path.join(self.work, 'interrupted.tfvars')
        with patch.object(auth.OutputFile, 'write', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.rotate(account, 'interrupted.tfvars')
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.active_secrets(account), [first])

    def test_create_save_failure_reports_the_account_left_without_a_secret(self):
        path = os.path.join(self.work, 'no-secret.tfvars')
        with patch.object(auth.OutputFile, 'write', side_effect=OSError('disk full')), \
                self.assertRaisesRegex(auth.LoginError, 'Could not write'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        self.assertFalse(os.path.exists(path))
        account = re.search(r'Account (svc_[0-9a-f]{32}) has no secret', self.err.getvalue())[1]
        self.assertEqual(self.active_secrets(account), [])

    def test_unfinished_create_with_unknown_secret_state_never_says_no_secret(self):
        path = os.path.join(self.work, 'unknown.tfvars')
        with self.listing_fails_after_post('/secrets'), self.assertRaisesRegex(auth.LoginError, 'Nothing was written'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        self.assertIn('may have a live secret', self.err.getvalue())
        self.assertNotIn('has no secret', self.err.getvalue())
        self.assertFalse(os.path.exists(path))

    def test_unfinished_create_lists_a_live_secret_with_its_revoke_command(self):
        path = os.path.join(self.work, 'live.tfvars')
        with self.tamper('POST', '/secrets', lose=True), self.assertRaisesRegex(auth.LoginError, 'unexpected response'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        account = re.search(r'Account (svc_[0-9a-f]{32}) has live secret', self.err.getvalue())[1]
        (secret,) = self.active_secrets(account)
        self.assertIn(f'Account {account} has live secret {secret}. Revoke it with: python3 auth.py client revoke {account} {secret}',
                      self.err.getvalue())

    def test_lost_secret_response_prints_the_new_id_and_never_retries(self):
        account, *_ = self.create()
        before = set(self.active_secrets(account))
        self.calls.clear()
        with self.tamper('POST', '/secrets', lose=True), self.assertRaisesRegex(auth.LoginError, 'unexpected response'):
            self.rotate(account, 'lost.tfvars')
        self.assertEqual(self.calls.count(('POST', f'{ACCOUNTS}/{account}/secrets')), 1)
        (new,) = set(self.active_secrets(account)) - before
        self.assertIn(f'Possible new secret {new} on {account}. It may be from this run or from another administrator. '
                      f'Revoke it with: python3 auth.py client revoke {account} {new} --name terraform-ci --scope terraform',
                      self.err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.work, 'lost.tfvars')))

    def test_listing_failure_after_a_lost_post_is_reported_not_raised_raw(self):
        account, *_ = self.create()
        with self.listing_fails_after_post('/secrets'), self.assertRaisesRegex(auth.LoginError, 'Nothing was written'):
            self.rotate(account, 'listfail.tfvars')
        self.assertIn('Could not list', self.err.getvalue())
        self.assertIn('client list', self.err.getvalue())

    def test_lost_account_response_prints_the_new_account_with_its_revoke_command(self):
        path = os.path.join(self.work, 'lost-account.tfvars')
        with self.tamper('POST', ACCOUNTS, lose=True), self.assertRaisesRegex(auth.LoginError, 'No secret was created'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        account = re.search(r'Possible new account (svc_[0-9a-f]{32}) with this run', self.err.getvalue())[1]
        self.assertIn(f'python3 auth.py client revoke {account} --whole-account --name terraform-ci --scope terraform', self.err.getvalue())
        self.assertFalse(os.path.exists(path))

    def test_nothing_new_after_a_lost_account_says_so_and_points_to_the_listing(self):
        path = os.path.join(self.work, 'nothing.tfvars')
        with self.tamper('POST', ACCOUNTS, lose=True, forward=False), self.assertRaisesRegex(auth.LoginError, 'No new ID was found') as failure:
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        self.assertIn('client list', str(failure.exception))
        self.assertNotIn('IDs above', str(failure.exception))

    def test_new_account_that_does_not_match_gets_no_revoke_command(self):
        path = os.path.join(self.work, 'mismatch.tfvars')
        inner = auth.request

        def respond(url, verb, route, body=None, headers=None):
            if verb == 'POST' and route == ACCOUNTS:
                inner(url, verb, route, dict(body, name='other-name'), headers)
                raise ConnectionResetError('reply lost')
            return inner(url, verb, route, body, headers)

        with patch.object(auth, 'request', side_effect=respond), self.assertRaisesRegex(auth.LoginError, 'No secret was created'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        self.assertIn("does not match this run's name and grant", self.err.getvalue())
        self.assertNotRegex(self.err.getvalue(), r'Revoke it with: python3 auth\.py client revoke svc_')
        self.assertIn('Check with: python3 auth.py client list', self.err.getvalue())

    def test_account_reply_naming_an_existing_account_adds_no_secret(self):
        existing, *_ = self.create()
        self.calls.clear()
        reply = {'id': existing, 'name': 'ci-new', 'grant': {'capability': 'workspace.terraform'}, 'org_id': ORG,
                 'approval_policy': 'preapproved', 'revoked_at': None, 'skill_id': '', 'token_version': 1,
                 'expires_at': None, 'approved_revision': None}
        inner = auth.request

        def respond(url, verb, route, body=None, headers=None):
            if verb == 'POST' and route == ACCOUNTS:
                return reply
            return inner(url, verb, route, body, headers)

        with patch.object(auth, 'request', side_effect=respond), self.assertRaisesRegex(auth.LoginError, 'already existed'):
            self.run_cli('create', 'ci-new', '--scope', 'terraform', '--out', os.path.join(self.work, 'exists.tfvars'))
        self.assertFalse([call for call in self.calls if call[0] == 'POST' and call[1].endswith('/secrets')])
        self.assertNotIn('--whole-account', self.err.getvalue())

    def test_approval_policy_other_than_preapproved_is_refused(self):
        path = os.path.join(self.work, 'approval.tfvars')
        with self.tamper('POST', ACCOUNTS, lambda row: dict(row, approval_policy='per_use')), \
                self.assertRaisesRegex(auth.LoginError, 'No secret was created'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        self.assertFalse([call for call in self.calls if call[0] == 'POST' and call[1].endswith('/secrets')])

    def test_malformed_or_unsafe_secret_values_are_refused_and_never_written(self):
        unsafe = ('a"b', '${var.token}', 'a b', 'a\\b', 'x%{y}', '')
        for index, bad in enumerate(unsafe):
            with self.subTest(value=bad):
                path = os.path.join(self.work, f'unsafe-{index}.tfvars')

                def replace(row, value=bad):
                    return dict(row, client_secret=value)

                with self.tamper('POST', '/secrets', replace), self.assertRaisesRegex(auth.LoginError, 'could not be used'):
                    self.run_cli('create', f'ci-{index}', '--scope', 'terraform', '--out', path)
                self.assertFalse(os.path.exists(path))
                if bad:
                    self.assertNotIn(bad, self.err.getvalue() + self.out.getvalue())

    def test_refused_secret_with_valid_id_and_client_id_is_revoked_at_once(self):
        account, *_ = self.create()
        path = os.path.join(self.work, 'refused.tfvars')
        before = set(self.active_secrets(account))
        with self.tamper('POST', '/secrets', lambda row: dict(row, client_secret='a"b')), \
                self.assertRaisesRegex(auth.LoginError, 'could not be used'):
            self.rotate(account, 'refused.tfvars')
        self.assertIn('Refused secret', self.err.getvalue())
        self.assertNotIn('Revoke it with', self.err.getvalue())
        self.assertEqual(set(self.active_secrets(account)), before)
        self.assertFalse(os.path.exists(path))

    def test_refused_secret_that_cannot_be_revoked_gets_the_manual_command(self):
        account, *_ = self.create()
        with self.tamper('POST', '/secrets', lambda row: dict(row, client_secret='a"b')), \
                self.tamper('DELETE', '', lose=True, forward=False), self.assertRaisesRegex(auth.LoginError, 'could not be used'):
            self.rotate(account, 'refused2.tfvars')
        self.assertRegex(self.err.getvalue(), r'Could not revoke refused secret [0-9a-f]{32}\. Revoke it with: python3 auth\.py client revoke')

    def test_secret_reply_with_another_client_id_is_only_reported(self):
        account, *_ = self.create()
        other = 'svc_' + 'b' * 32
        before = set(self.active_secrets(account))
        with self.tamper('POST', '/secrets', lambda row: dict(row, client_id=other)), \
                self.assertRaisesRegex(auth.LoginError, 'unexpected response'):
            self.rotate(account, 'other.tfvars')
        (new,) = set(self.active_secrets(account)) - before
        self.assertIn(f'Possible new secret {new}', self.err.getvalue())

    def test_service_account_409_has_its_own_hint_and_other_routes_keep_theirs(self):
        account, *_ = self.create()
        self.api('POST', f'{ACCOUNTS}/{account}/secrets')
        headers = {'Authorization': 'Bearer fixture-admin', 'X-Bonez-Expected-Org': ORG}
        with self.assertRaisesRegex(auth.LoginError, 'revoke a secret if the account already has two'):
            self.real(auth.origin(self.url), 'POST', f'{ACCOUNTS}/{account}/secrets', None, headers)
        other = dict(headers, **{'X-Bonez-Expected-Org': 'another-workspace'})
        with self.assertRaisesRegex(auth.LoginError, 'Check the organization ID before trying again'):
            self.real(auth.origin(self.url), 'GET', '/api/v1alpha1/skills/review', None, other)

    def test_revoke_that_is_not_confirmed_says_so_and_points_to_the_listing(self):
        account, secret, *_ = self.create()
        with self.tamper('DELETE', '', lose=True, forward=False), \
                self.assertRaisesRegex(auth.LoginError, 'Revocation is not confirmed') as failure:
            self.run_cli('revoke', account, secret, '--name', 'terraform-ci', '--scope', 'terraform')
        self.assertIn('client list', str(failure.exception))
        self.assertNotIn('key', str(failure.exception))

    def test_client_network_error_never_suggests_listing_workspace_keys(self):
        with self.tamper('GET', ACCOUNTS, lose=True, forward=False), \
                self.assertRaisesRegex(auth.LoginError, 'could not be completed') as failure:
            self.run_cli('list')
        self.assertIn('client list', str(failure.exception))
        self.assertNotIn('key', str(failure.exception))


class StopSignals(Client):
    # Arms the hold: once the lookup or claim has run, the next client block receives a real SIGINT while masked, so it stays pending.
    ARM = ('import contextlib\n'
           'armed, real_blocked = [], auth.signals_blocked\n'
           'def arming(name):\n'
           '    real = getattr(auth, name)\n'
           '    def run(*args):\n'
           '        result = real(*args)\n'
           '        armed.append(name)\n'
           '        return result\n'
           '    setattr(auth, name, run)\n'
           'arming("listed")\n'
           'arming("fetch_account")\n'
           '@contextlib.contextmanager\n'
           'def arrive(names=("SIGINT", "SIGTERM", "SIGHUP")):\n'
           '    with real_blocked(names):\n'
           '        if names is auth.STOP_NAMES and armed:\n'
           '            os.kill(os.getpid(), signal.SIGINT)\n'
           '        yield\n'
           'auth.signals_blocked = arrive\n')

    def run_child(self, argv, hook):
        child = self.child(argv, hook)
        self.addCleanup(child.kill)
        stdout, stderr = child.communicate(timeout=20)
        return child.returncode, stdout, stderr

    def test_ctrl_c_during_the_account_check_of_revoke_sends_no_delete(self):
        account, secret, *_ = self.create()
        hook = ('real_fetch = auth.fetch_account\n'
                'def check(*args):\n'
                '    os.kill(os.getpid(), signal.SIGINT)\n'
                '    return real_fetch(*args)\n'
                'auth.fetch_account = check\n')
        returncode, stdout, stderr = self.run_child(['revoke', account, '--whole-account', '--name', 'terraform-ci', '--scope', 'terraform'], hook)
        self.assertNotEqual(returncode, 0)
        self.assertEqual(self.active_secrets(account), [secret])
        self.assertIsNone(self.api('GET', f'{ACCOUNTS}/{account}')['revoked_at'])

    def test_ctrl_c_held_before_the_revoke_request_sends_no_delete(self):
        account, secret, *_ = self.create()
        returncode, stdout, stderr = self.run_child(
            ['revoke', account, '--whole-account', '--name', 'terraform-ci', '--scope', 'terraform'], self.ARM)
        self.assertNotEqual(returncode, 0)
        self.assertIn('Nothing was revoked', stderr)
        self.assertEqual(self.active_secrets(account), [secret])
        self.assertIsNone(self.api('GET', f'{ACCOUNTS}/{account}')['revoked_at'])

    def test_ctrl_c_held_before_the_account_post_sends_no_account(self):
        before = len(self.api('GET', ACCOUNTS)['items'])
        out = os.path.join(self.work, 'early.tfvars')
        returncode, stdout, stderr = self.run_child(['create', 'ci', '--scope', 'terraform', '--out', out], self.ARM)
        self.assertNotEqual(returncode, 0)
        self.assertEqual(len(self.api('GET', ACCOUNTS)['items']), before)
        self.assertFalse(os.path.exists(out))

    def test_ctrl_c_between_the_account_post_and_the_secret_post_sends_no_secret(self):
        out = os.path.join(self.work, 'mid.tfvars')
        hook = ('real_post = auth.post_account\n'
                'def after(*args):\n'
                '    row = real_post(*args)\n'
                '    os.kill(os.getpid(), signal.SIGINT)\n'
                '    return row\n'
                'auth.post_account = after\n')
        returncode, stdout, stderr = self.run_child(['create', 'ci', '--scope', 'terraform', '--out', out], hook)
        self.assertNotEqual(returncode, 0)
        account = re.search(r'Account (svc_[0-9a-f]{32}) has no secret', stderr)[1]
        self.assertEqual(self.active_secrets(account), [])
        self.assertFalse(os.path.exists(out))

    def test_ctrl_c_during_a_failed_save_still_revokes_the_new_secret(self):
        out = os.path.join(self.work, 'failed-save.tfvars')
        hook = ('def failing(self, text):\n'
                '    os.kill(os.getpid(), signal.SIGINT)\n'
                '    raise OSError("disk full")\n'
                'auth.OutputFile.write = failing\n')
        returncode, stdout, stderr = self.run_child(['create', 'ci', '--scope', 'terraform', '--out', out], hook)
        self.assertNotEqual(returncode, 0)
        account = re.search(r'Account (svc_[0-9a-f]{32}) has no secret', stderr)[1]
        self.assertEqual(self.active_secrets(account), [])
        self.assertFalse(os.path.exists(out))

    def interrupt_hook(self, name):
        return (f'def hit(url, org):\n'
                f'    os.kill(os.getpid(), signal.{name})\n'
                '    raise RuntimeError("stopped")\n'
                'auth.admin_headers = hit\n')

    def test_stop_signal_during_sign_in_leaves_no_claimed_file(self):
        for name in ('SIGTERM', 'SIGHUP'):
            with self.subTest(signal=name):
                path = os.path.join(self.work, f'{name}.tfvars')
                child = self.child(['create', 'ci', '--scope', 'terraform', '--out', path], self.interrupt_hook(name))
                child.communicate(timeout=20)
                self.assertEqual(child.returncode, -getattr(signal, name))
                self.assertFalse(os.path.exists(path))

    def test_ignored_hangup_does_not_stop_a_command(self):
        # nohup starts the process with SIGHUP ignored.
        path = os.path.join(self.work, 'nohup.tfvars')
        code = ('import os, signal, sys\n'
                'signal.signal(signal.SIGHUP, signal.SIG_IGN)\n'
                f'sys.path.insert(0, {str(ROOT)!r})\n'
                'import auth\n'
                'headers, post = auth.admin_headers, auth.post_account\n'
                'def hit(real):\n'
                '    def call(*args):\n'
                '        os.kill(os.getpid(), signal.SIGHUP)\n'
                '        return real(*args)\n'
                '    return call\n'
                'auth.admin_headers, auth.post_account = hit(headers), hit(post)\n'
                f'sys.argv = ["auth.py", "client", "create", "ci", "--scope", "terraform", "--out", {path!r}]\n'
                'auth.main()\n')
        result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.getsize(path))

    def test_stop_signal_before_the_revoke_request_still_reports_the_outcome(self):
        account, secret, *_ = self.create()
        hook = ('real = auth.fetch_account\n'
                'def checked(*args):\n'
                '    row = real(*args)\n'
                '    pending = auth.stop_pending\n'
                '    def hit(message):\n'
                '        os.kill(os.getpid(), signal.SIGTERM)\n'
                '        pending(message)\n'
                '    auth.stop_pending = hit\n'
                '    return row\n'
                'auth.fetch_account = checked\n')
        child = self.child(['revoke', account, secret, '--name', 'terraform-ci', '--scope', 'terraform'], hook)
        _, stderr = child.communicate(timeout=20)
        self.assertEqual(child.returncode, -signal.SIGTERM)
        self.assertIn('Nothing was revoked.', stderr)
        self.assertEqual(self.active_secrets(account), [secret])

    def test_client_renewal_holds_every_stop_signal(self):
        held = {}
        real = auth.renew

        def watched(*args):
            held['mask'] = signal.pthread_sigmask(signal.SIG_BLOCK, set())
            return real(*args)

        with patch.object(auth, 'renew', watched):
            self.run_cli('list')
        self.assertTrue(auth.stop_numbers(auth.STOP_NAMES) <= held['mask'])

    def test_stop_handlers_are_restored(self):
        numbers = auth.stop_numbers(auth.STOP_NAMES)
        before = {number: signal.getsignal(number) for number in numbers}
        self.run_cli('list')
        self.assertEqual({number: signal.getsignal(number) for number in numbers}, before)

    def test_ctrl_c_between_secret_post_and_save_keeps_the_pair_and_the_secret(self):
        out = os.path.join(self.work, 'ctrl.tfvars')
        returncode, stdout, stderr = self.interrupted(['create', 'ci', '--scope', 'terraform', '--out', out])
        self.assertNotEqual(returncode, 0)
        self.assertIn('KeyboardInterrupt', stderr)
        with open(out) as handle:
            client_id, value = PAIR.fullmatch(handle.read()).groups()
        secret = re.search(r'Secret ([0-9a-f]{32}) created', stdout)[1]
        self.assertEqual(self.active_secrets(client_id), [secret])
        self.assertNotIn(value, stdout + stderr)

    def test_ctrl_c_between_rotate_post_and_save_keeps_the_pair_and_the_secret(self):
        account, first, *_ = self.create()
        out = os.path.join(self.work, 'ctrl-rotate.tfvars')
        returncode, stdout, stderr = self.interrupted(['rotate', account, '--name', 'terraform-ci', '--scope', 'terraform', '--out', out])
        self.assertNotEqual(returncode, 0)
        self.assertIn('KeyboardInterrupt', stderr)
        with open(out) as handle:
            _, value = PAIR.fullmatch(handle.read()).groups()
        secret = re.search(r'Secret ([0-9a-f]{32}) created', stdout)[1]
        self.assertEqual(sorted(self.active_secrets(account)), sorted([first, secret]))
        self.assertNotIn(value, stdout + stderr)


class Platform(unittest.TestCase):
    def test_module_imports_where_sighup_and_sigquit_are_missing(self):
        # Windows has no SIGHUP or SIGQUIT. The module must still import, and the client stop set must leave them out.
        code = ('import signal, sys\n'
                'for name in ("SIGHUP", "SIGQUIT"):\n'
                '    delattr(signal, name)\n'
                f'sys.path.insert(0, {str(ROOT)!r})\n'
                'import auth\n'
                'print(len(auth.stop_numbers(auth.STOP_NAMES)))\n')
        result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '2')


class OutputFileIdentity(Client):
    def test_replaced_output_file_is_refused_and_the_replacement_survives(self):
        path = os.path.join(self.work, 'swap.tfvars')
        real_fsync, swapped = os.fsync, []

        def swap(fd):
            if not swapped:
                swapped.append(True)
                other = path + '.other'
                with open(other, 'w') as handle:
                    handle.write('mine')
                os.replace(other, path)
            return real_fsync(fd)

        with patch.object(auth.os, 'fsync', side_effect=swap), self.assertRaisesRegex(auth.LoginError, 'Could not write'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        with open(path) as handle:
            self.assertEqual(handle.read(), 'mine')
        self.assertIn('was revoked because the file was not written', self.err.getvalue())

    def test_claim_removal_never_deletes_a_file_it_did_not_create(self):
        path = os.path.join(self.work, 'claimed.tfvars')

        def replace_then_fail(url, org):
            other = path + '.other'
            with open(other, 'w') as handle:
                handle.write('mine')
            os.replace(other, path)
            raise auth.LoginError('sign-in failed')

        with patch.object(auth, 'admin_headers', side_effect=replace_then_fail), self.assertRaisesRegex(auth.LoginError, 'sign-in failed'):
            self.run_cli('create', 'terraform-ci', '--scope', 'terraform', '--out', path)
        with open(path) as handle:
            self.assertEqual(handle.read(), 'mine')


if __name__ == '__main__':
    unittest.main()
