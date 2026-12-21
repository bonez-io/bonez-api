import io
import json
import os
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import auth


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
        with patch.object(auth.http.client, 'HTTPSConnection') as conn, patch.object(auth.time, 'sleep') as sleep, \
                patch.dict(os.environ, BONEZ_URL='https://gateway.example.com', BONEZ_EXPECTED_ORG='pilot'), \
                patch('sys.argv', ['auth.py', 'issue', 'run', '--loop', 'review']), redirect_stdout(output), redirect_stderr(prompts):
            def receive():
                status, body = next(replies)
                response = unittest.mock.Mock(status=status)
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
