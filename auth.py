"""Sign in to a Bonez pilot workspace. Python 3.10+, no SDK or saved session required."""

import argparse
import http.client
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit

KEYS = '/api/admin/workspace-keys'


class LoginError(Exception):
    pass


def origin(value):
    url = urlsplit(value)
    if (not value.isascii() or not value.isprintable() or not url.hostname or url.username is not None
            or url.path not in ('', '/') or url.query or url.fragment or '\\' in value or ' ' in value
            or not (url.scheme == 'https' or (url.scheme == 'http' and url.hostname in ('localhost', '127.0.0.1', '::1')))):
        raise LoginError('Set BONEZ_URL to your workspace HTTPS origin, without an API path.')
    return url


def request(url, method, path, body=None, headers=None):
    # One connection to the configured origin. Never forward a bearer to a redirect.
    transport = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
    conn = transport(url.hostname, url.port, timeout=15)
    try:
        conn.request(method, path, None if body is None else json.dumps(body),
                     {'Content-Type': 'application/json', **(headers or {})})
        response = conn.getresponse()
        if response.status == 204:
            return None
        data = json.loads(response.read(1_048_576))
        if 200 <= response.status < 300:
            return data
        if path == '/auth/device/token' and response.status in (400, 403) and data.get('error') in ('authorization_pending', 'slow_down'):
            return {'error': data['error']}
        hint = {401: 'Sign in again.', 403: 'Check administrator access and the requested grant.',
                404: 'Check the gateway, pilot enrollment and resource name.',
                409: 'Check the organization ID before trying again.'}.get(response.status, 'Check the request and retry.')
        raise LoginError(f'{path}: HTTP {response.status}. {hint}')
    finally:
        conn.close()


def login(url):
    challenge = request(url, 'POST', '/auth/device/code', {})
    link = challenge.get('verification_uri') or challenge['verification_uri_complete']
    code = challenge['user_code']
    if link.startswith('/auth/device?') and url.scheme == 'http':
        link = f'http://{url.netloc}{link}'
    elif not link.startswith('https://'):
        raise LoginError('The gateway did not offer HTTPS sign-in.')
    if not link.isascii() or not link.isprintable() or not re.fullmatch('[A-Za-z0-9-]{1,32}', code):
        raise LoginError('Invalid sign-in instructions.')
    print(f'Open {link} in your browser and confirm code {code}.', file=sys.stderr, flush=True)
    deadline = time.monotonic() + min(int(challenge['expires_in']), 900)
    interval = max(1, int(challenge.get('interval', 5)))
    while time.monotonic() + interval < deadline:
        time.sleep(interval)
        result = request(url, 'POST', '/auth/device/token', {'device_code': challenge['device_code']})
        if result.get('error') == 'slow_down':
            interval += 5
        elif result.get('error') != 'authorization_pending':
            return result['access_token']
    raise LoginError('Sign-in timed out. Start again.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    issue = commands.add_parser('issue', help='sign in and emit one 24-hour key to a pipe')
    issue.add_argument('scope', choices=['read', 'terraform', 'factory', 'run'])
    issue.add_argument('--loop', help='required only for run')
    commands.add_parser('list', help='sign in and list active keys in this organization')
    commands.add_parser('revoke', help='sign in and revoke a key by ID').add_argument('id')
    commands.add_parser('whoami', help='check BONEZ_TOKEN against the intended workspace')
    args = parser.parse_args()
    url = origin(os.getenv('BONEZ_URL', ''))
    org = os.getenv('BONEZ_EXPECTED_ORG', '')
    if not re.fullmatch('[A-Za-z0-9_.-]{1,64}', org):
        raise LoginError('Set BONEZ_EXPECTED_ORG to your confirmed organization ID.')
    if args.command == 'issue':
        if (args.scope == 'run') != (args.loop is not None):
            parser.error('Only run requires --loop NAME.')
        if sys.stdout.isatty():
            raise LoginError('Capture the key instead: BONEZ_TOKEN=$(python3 auth.py issue read)')
    if args.command == 'revoke' and not re.fullmatch('[0-9a-f]{32}', args.id):
        parser.error('Use the ID from list, never the secret.')
    token = os.environ.get('BONEZ_TOKEN') if args.command == 'whoami' else login(url)
    if not token:
        raise LoginError('Missing credential. Set BONEZ_TOKEN.')
    headers = {'Authorization': f'Bearer {token}', 'X-Bonez-Expected-Org': org}
    if args.command == 'whoami':
        data = request(url, 'GET', '/api/v1alpha1/workspace', headers=headers)
        if data['id'] != org:
            raise LoginError('Wrong organization.')
        print(json.dumps({'id': org, 'slug': data['slug']}))
    elif args.command == 'issue':
        data = request(url, 'POST', KEYS, {'scope': args.scope, 'loop': args.loop}, headers)
        if (data['org_id'] != org or data['scope'] != args.scope or data['loop'] != args.loop
                or not re.fullmatch('bwk_[a-f0-9]{64}', data['key']) or not re.fullmatch('[a-f0-9]{32}', data['id'])):
            raise LoginError('Unexpected grant. Check active keys before trying again.')
        print(f"Issued {args.scope} key {data['id']} for {org}. Expires in 24 hours.", file=sys.stderr)
        print(data['key'])
    elif args.command == 'list':
        fields = ('id', 'user_id', 'scope', 'loop', 'expires_at')
        print(json.dumps([{k: row[k] for k in fields} for row in request(url, 'GET', KEYS, headers=headers)], indent=2))
    else:
        request(url, 'DELETE', KEYS + '/' + args.id, headers=headers)
        print('Revoked ' + args.id)


if __name__ == '__main__':
    try:
        main()
    except LoginError as error:
        sys.exit(str(error))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, http.client.HTTPException):
        sys.exit('Could not complete the request. Check the gateway URL and sign-in, then list keys before retrying issuance.')
