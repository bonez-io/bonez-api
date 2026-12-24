# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Sign in once to a Bonez pilot workspace, then print short-lived scoped keys. Python 3.10+, standard library only."""

import argparse
import contextlib
import http.client
import importlib
import json
import os
import re
import secrets
import shlex
import signal
import stat
import sys
import time
from urllib.parse import urlsplit

KEYS = '/api/admin/workspace-keys'
WORKSPACE = '/api/v1alpha1/workspace'
CACHE_NAME = 'credentials.json'
KEY_LIFETIME = 86400
MARGIN = 3600
SCOPES = ['read', 'terraform']
POSIX_ONLY = 'Cached sign-in needs a POSIX system (os.getuid and fcntl). On Windows, use: python3 auth.py issue read'


class LoginError(Exception):
    def __init__(self, message, status=None, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


def origin(value):
    url = urlsplit(value)
    if (not value.isascii() or not value.isprintable() or not url.hostname or url.username is not None
            or url.path not in ('', '/') or url.query or url.fragment or '\\' in value or ' ' in value
            or not (url.scheme == 'https' or (url.scheme == 'http' and url.hostname in ('localhost', '127.0.0.1', '::1')))):
        raise LoginError('Set BONEZ_URL to your workspace HTTPS origin, without an API path.')
    return url


def origin_key(value):
    url = origin(value)
    return url.scheme, url.hostname, url.port or (443 if url.scheme == 'https' else 80)


def setting(primary, alias, same=lambda a, b: a == b):
    # Accept either name, but never silently pick one when they disagree.
    values = [value for value in (os.getenv(name, '') for name in (primary, alias)) if value]
    if len(values) > 1 and not all(same(values[0], value) for value in values[1:]):
        raise LoginError(f'{primary} and {alias} differ. Set only one.')
    return values[0] if values else ''


def base_url():
    return origin(setting('BONEZ_URL', 'BONEZ_BASE_URL', same=lambda a, b: origin_key(a) == origin_key(b)))


def printable(value):
    return isinstance(value, str) and bool(value) and value.isascii() and value.isprintable()


def require_posix():
    # Checked before the cache is touched. Only login and token need it.
    if not hasattr(os, 'getuid'):
        raise LoginError(POSIX_ONLY)
    try:
        importlib.import_module('fcntl')
    except ImportError as error:
        raise LoginError(POSIX_ONLY) from error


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
        raw = response.read(1_048_576)
        if 200 <= response.status < 300:
            return json.loads(raw)
        # The error body is never echoed: it may be HTML, empty or hold secrets.
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if (path == '/auth/device/token' and response.status in (400, 403) and isinstance(data, dict)
                and data.get('error') in ('authorization_pending', 'slow_down')):
            return {'error': data['error']}
        hint = {401: 'Sign in again.', 403: 'Check administrator access and the requested grant.',
                404: 'Check the gateway, pilot enrollment and resource name.',
                409: 'Check the organization ID before trying again.'}.get(response.status, 'Check the request and retry.')
        # Only this known code is passed on, so no other part of the body can leak.
        code = 'invalid_grant' if isinstance(data, dict) and data.get('error') == 'invalid_grant' else None
        raise LoginError(f'{path}: HTTP {response.status}. {hint}', response.status, code)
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
            return result
    raise LoginError('Sign-in timed out. Start again.')


def grant_ok(data, org, scope, loop):
    return (isinstance(data, dict) and data.get('org_id') == org and data.get('scope') == scope and 'loop' in data and data['loop'] == loop
            and isinstance(data.get('key'), str) and re.fullmatch('bwk_[a-f0-9]{64}', data['key']) is not None
            and isinstance(data.get('id'), str) and re.fullmatch('[a-f0-9]{32}', data['id']) is not None)


def issue_key(url, org, scope, loop, headers):
    started = time.time()
    data = request(url, 'POST', KEYS, {'scope': scope, 'loop': loop}, headers)
    if not grant_ok(data, org, scope, loop):
        key_id = data.get('id') if isinstance(data, dict) else None
        if not (isinstance(key_id, str) and re.fullmatch('[a-f0-9]{32}', key_id)):
            raise LoginError('Unexpected grant. Check active keys before trying again.')
        if revoke_key(url, key_id, headers):
            raise LoginError(f'Unexpected grant. Key {key_id} was revoked. Try again.')
        raise LoginError(f'Unexpected grant. Key {key_id} could not be revoked. It may stay active for up to 24 hours '
                         'and may not appear in auth.py list.')
    expires = started + KEY_LIFETIME
    if type(data.get('expires_at')) in (int, float):
        expires = min(expires, data['expires_at'])
    return {'id': data['id'], 'key': data['key'], 'expires_at': expires}


def cache_path():
    base = os.getenv('BONEZ_CONFIG_DIR') or os.path.join(os.getenv('XDG_CONFIG_HOME') or os.path.expanduser('~/.config'), 'bonez')
    return os.path.join(base, CACHE_NAME)


def cache_key(url, org):
    port = url.port or (443 if url.scheme == 'https' else 80)
    return f'{url.scheme}://{url.hostname}:{port} {org}'


def config_dir(create=False):
    # The directory must be ours, real, and not writable by others; it is never repaired silently.
    path = os.path.dirname(cache_path())
    if create:
        with contextlib.suppress(FileExistsError):
            os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        raise LoginError(f'Credential directory is a symlink: {path}. Point BONEZ_CONFIG_DIR at a real directory.')
    if not stat.S_ISDIR(info.st_mode):
        raise LoginError(f'Credential path is not a directory: {path}. Delete it or set BONEZ_CONFIG_DIR.')
    if info.st_uid != os.getuid():
        raise LoginError(f'Credential directory is owned by another user: {path}. Set BONEZ_CONFIG_DIR to a directory you own.')
    if info.st_mode & 0o022:
        raise LoginError(f'Credential directory is writable by others: {path}. Run: chmod 700 {shlex.quote(path)}')
    return path


def remove_stale_temps(directory):
    # Only the exact names save_cache creates, and only regular files we own. Symlinks are never followed.
    pattern = re.escape(CACHE_NAME) + r'\.[0-9a-f]{16}\.tmp'
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        if re.fullmatch(pattern, name):
            with contextlib.suppress(OSError):
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid():
                    os.unlink(path)


@contextlib.contextmanager
def cache_lock():
    # Serialize read-modify-write so concurrent processes never rotate the same refresh token twice.
    try:
        import fcntl
    except ImportError as error:
        raise LoginError(POSIX_ONLY) from error
    directory = config_dir(create=True)
    path = os.path.join(directory, 'credentials.lock')
    try:
        # O_NONBLOCK keeps a FIFO from hanging the open; fstat then refuses anything but a regular file.
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError as error:
        raise LoginError(f'Credential lock cannot be opened safely: {path}. Check its ownership and permissions, then try again.') from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise LoginError(f'Credential lock is not a regular file owned by you: {path}. Delete it and try again.')
        fcntl.flock(fd, fcntl.LOCK_EX)
        remove_stale_temps(directory)
        yield
    finally:
        os.close(fd)


def load_cache():
    empty = {'version': 2, 'sessions': {}}
    if config_dir() is None:
        return empty
    path = cache_path()
    try:
        # O_NONBLOCK keeps a FIFO from hanging the open; fstat then refuses anything but a regular file.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return empty
    except OSError as error:
        raise LoginError(f'Credential file is a symlink or cannot be opened safely: {path}. Delete it and sign in again.') from error
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise LoginError(f'Credential file is not a regular file: {path}. Delete it and sign in again.')
        if info.st_uid != os.getuid():
            raise LoginError(f'Credential file is owned by another user: {path}. Delete it and sign in again.')
        if info.st_mode & 0o077:
            raise LoginError(f'Credential file is not private: {path}. Run: chmod 600 {shlex.quote(path)}')
        try:
            data = json.loads(handle.read(1_048_576))
        except ValueError as error:
            raise LoginError('Credential file is invalid. Delete it and sign in again.') from error
    if isinstance(data, dict) and data.get('version') == 1:
        # Version 1 held keys only and no sign-in, so the next login replaces it.
        return empty
    sessions = data.get('sessions') if isinstance(data, dict) else None
    if (not isinstance(data, dict) or data.get('version') != 2 or not isinstance(sessions, dict)
            or not all(isinstance(s, dict) and printable(s.get('refresh_token')) and isinstance(s.get('keys'), dict)
                       for s in sessions.values())):
        raise LoginError('Credential file is invalid. Delete it and sign in again.')
    return data


def save_cache(cache):
    path = cache_path()
    config_dir(create=True)
    temp = f'{path}.{secrets.token_hex(8)}.tmp'
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'w') as handle:
            json.dump(cache, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise
    # Best-effort: some platforms refuse to open a directory for fsync.
    with contextlib.suppress(OSError):
        dir_fd = os.open(os.path.dirname(path), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def sign_in(url, org):
    # Validate the directory, lock and cache before the browser flow, so a bad setup never costs a sign-in.
    with cache_lock():
        load_cache()
        directory = config_dir(create=True)
        if not os.access(directory, os.W_OK | os.X_OK):
            raise LoginError(f'Credential directory is not writable: {directory}. Fix its permissions and try again.')
    tokens = login(url)
    refresh = tokens.get('refresh_token')
    if not printable(tokens.get('access_token')) or not printable(refresh):
        raise LoginError('The gateway did not return a complete sign-in. Sign in again.')
    headers = {'Authorization': f"Bearer {tokens['access_token']}", 'X-Bonez-Expected-Org': org}
    if request(url, 'GET', WORKSPACE, headers=headers)['id'] != org:
        raise LoginError('Wrong organization.')
    name = cache_key(url, org)
    with cache_lock():
        cache = load_cache()
        previous = list(cache['sessions'].get(name, {}).get('keys', {}).values())
        cache['sessions'][name] = {'refresh_token': refresh, 'keys': {}}
        save_cache(cache)
    for entry in previous:
        revoke_previous(url, entry, headers)
    print(f'Signed in for {org}. Get a key with: python3 auth.py token --scope terraform', file=sys.stderr)


@contextlib.contextmanager
def signals_blocked():
    # Masks are per thread. The caller holds the lock and runs its refresh, key issue and saves inside this block.
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM, signal.SIGHUP})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def renew(url, cache, name):
    # Caller holds the lock and blocks signals. The rotated refresh token is saved before any other request.
    try:
        save_cache(cache)
    except (OSError, ValueError, LoginError) as error:
        raise LoginError('Credential file cannot be written. Fix its directory and retry; the sign-in was not used.') from error
    session = cache['sessions'][name]
    try:
        tokens = request(url, 'POST', '/auth/device/token', {'refresh_token': session['refresh_token']})
    except LoginError as error:
        # A bare 400, 401 or 403 can come from a proxy or a policy, so only invalid_grant means the sign-in is spent.
        if error.status in (400, 401, 403) and error.code == 'invalid_grant':
            raise LoginError('Sign-in expired or was already used. Run: python3 auth.py login. If you did not use this sign-in '
                             'elsewhere, the file may have been copied, and a new login may not end the copied sign-in.') from error
        raise LoginError(f'Could not renew the sign-in (HTTP {error.status}). Retry; the saved sign-in is unchanged.') from error
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise LoginError('Could not renew the sign-in. Retry; the saved sign-in is unchanged.') from error
    if not printable(tokens.get('access_token')) or not printable(tokens.get('refresh_token')):
        raise LoginError('The gateway returned an incomplete renewal. Run: python3 auth.py login')
    session['refresh_token'] = tokens['refresh_token']
    try:
        save_cache(cache)
    except (OSError, ValueError, LoginError) as error:
        raise LoginError('Sign-in was renewed but not saved. Run: python3 auth.py login') from error
    return tokens['access_token']


def entry_for(cache, name, scope):
    session = cache['sessions'].get(name)
    return session['keys'].get(scope) if session else None


def fresh(entry, stale=None):
    return (isinstance(entry, dict) and printable(entry.get('key')) and entry['key'] != stale
            and type(entry.get('expires_at')) in (int, float) and entry['expires_at'] - time.time() >= MARGIN)


def verified(url, org, key):
    headers = {'Authorization': f'Bearer {key}', 'X-Bonez-Expected-Org': org}
    if request(url, 'GET', WORKSPACE, headers=headers)['id'] != org:
        raise LoginError('Wrong organization.')
    return key


def scoped_key(url, org, scope):
    name = cache_key(url, org)
    stale = None
    entry = entry_for(load_cache(), name, scope)
    if fresh(entry):
        try:
            return verified(url, org, entry['key'])
        except LoginError as error:
            if error.status != 401:
                raise
            stale = entry['key']
    with cache_lock():
        cache = load_cache()
        if name not in cache['sessions']:
            raise LoginError('Not signed in for this workspace. Run: python3 auth.py login')
        entry = entry_for(cache, name, scope)
        if fresh(entry, stale):
            return entry['key']
        with signals_blocked():
            access = renew(url, cache, name)
            headers = {'Authorization': f'Bearer {access}', 'X-Bonez-Expected-Org': org}
            key = issue_key(url, org, scope, None, headers)
            cache['sessions'][name]['keys'][scope] = key
            try:
                save_cache(cache)
            except BaseException as error:
                revoked = revoke_key(url, key['id'], headers)
                if not isinstance(error, (LoginError, OSError, ValueError)):
                    raise
                if revoked:
                    raise LoginError('Could not save the new key, so it was revoked. Retry the command.') from error
                raise LoginError(f"Could not save the new key {key['id']}, and it was not revoked. "
                                 f"Revoke it with: python3 auth.py revoke {key['id']}") from error
    return key['key']


def revoke_key(url, key_id, headers):
    if not re.fullmatch('[a-f0-9]{32}', key_id):
        return False
    try:
        request(url, 'DELETE', KEYS + '/' + key_id, headers=headers)
    except (LoginError, OSError, ValueError, http.client.HTTPException):
        return False
    return True


def revoke_previous(url, previous, headers):
    old = previous.get('id') if isinstance(previous, dict) else None
    if isinstance(old, str) and not revoke_key(url, old, headers):
        print(f'Could not revoke the previous key {old}. Revoke it with: python3 auth.py revoke {old}', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    issue = commands.add_parser('issue', help='sign in and emit one 24-hour key to a pipe')
    issue.add_argument('scope', choices=['read', 'terraform', 'factory', 'run'])
    issue.add_argument('--loop', help='required only for run')
    commands.add_parser('login', help='sign in once; token then renews keys without prompting')
    token_cmd = commands.add_parser('token', help='print a 24-hour key for a scope to a pipe; never prompts')
    token_cmd.add_argument('--scope', required=True, choices=SCOPES)
    commands.add_parser('list', help='sign in and list active keys in this organization')
    commands.add_parser('revoke', help='sign in and revoke a key by ID').add_argument('id')
    commands.add_parser('whoami', help='check BONEZ_TOKEN against the intended workspace')
    args = parser.parse_args()
    if args.command in ('login', 'token'):
        require_posix()
    url = base_url()
    org = setting('BONEZ_EXPECTED_ORG', 'BONEZ_WORKSPACE_ID')
    if not re.fullmatch('[A-Za-z0-9_.-]{1,64}', org):
        raise LoginError('Set BONEZ_EXPECTED_ORG to your confirmed organization ID.')
    if args.command == 'issue':
        if (args.scope == 'run') != (args.loop is not None):
            parser.error('Only run requires --loop NAME.')
        if sys.stdout.isatty():
            raise LoginError('Capture the key instead: BONEZ_TOKEN=$(python3 auth.py issue read)')
    if args.command == 'token':
        if sys.stdout.isatty():
            raise LoginError('Capture the key instead: BONEZ_TOKEN=$(python3 auth.py token --scope terraform)')
        print(scoped_key(url, org, args.scope))
        return
    if args.command == 'login':
        sign_in(url, org)
        return
    if args.command == 'revoke' and not re.fullmatch('[0-9a-f]{32}', args.id):
        parser.error('Use the ID from list, never the secret.')
    token = os.environ.get('BONEZ_TOKEN') if args.command == 'whoami' else login(url)['access_token']
    if not token:
        raise LoginError('Missing credential. Set BONEZ_TOKEN.')
    headers = {'Authorization': f'Bearer {token}', 'X-Bonez-Expected-Org': org}
    if args.command == 'whoami':
        data = request(url, 'GET', WORKSPACE, headers=headers)
        if data['id'] != org:
            raise LoginError('Wrong organization.')
        print(json.dumps({'id': org, 'slug': data['slug']}))
    elif args.command == 'issue':
        key = issue_key(url, org, args.scope, args.loop, headers)
        print(f"Issued {args.scope} key {key['id']} for {org}. Expires in 24 hours.", file=sys.stderr)
        print(key['key'])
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
