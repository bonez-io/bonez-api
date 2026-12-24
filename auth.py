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
import socket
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
ACCOUNTS = '/api/v1alpha1/service-accounts'
ACCOUNT_ID = re.compile(r'svc_[0-9a-f]{32}')
SECRET_ID = re.compile(r'[0-9a-f]{32}')
SERVICE_NAME = re.compile(r'[a-z0-9][a-z0-9_-]{0,63}')
CAPABILITY = re.compile(r'workspace\.(read|terraform)|skills\.read')
CLIENT_SECRET = re.compile(r'[A-Za-z0-9._~+/=-]{1,512}')
GRANTS = {'read': 'workspace.read', 'terraform': 'workspace.terraform'}
STOP_NAMES = ('SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT')
CLIENT_POSIX = 'Client commands need a POSIX system (os.getuid and fcntl). Run them on Linux or macOS.'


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


def require_posix(command='login'):
    # Checked before the cache is touched. login, token and the client commands need it.
    message = CLIENT_POSIX if command == 'client' else POSIX_ONLY
    if not hasattr(os, 'getuid'):
        raise LoginError(message)
    try:
        importlib.import_module('fcntl')
    except ImportError as error:
        raise LoginError(message) from error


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
        if response.status == 409 and method == 'POST' and path.startswith(ACCOUNTS) and path.endswith('/secrets'):
            hint = 'Check the account ID, or revoke a secret if the account already has two.'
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


def stop_numbers(names):
    # Looked up at call time: Windows lacks SIGHUP and SIGQUIT, and the module must still import there.
    return {getattr(signal, name) for name in names if hasattr(signal, name)}


@contextlib.contextmanager
def signals_blocked(names=('SIGINT', 'SIGTERM', 'SIGHUP')):
    # Masks are per thread. The caller holds the lock and runs its refresh, key issue and saves inside this block.
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, stop_numbers(names))
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)


class Stopped(BaseException):
    def __init__(self, number):
        super().__init__(number)
        self.number = number


@contextlib.contextmanager
def stop_as_error():
    # While a client command waits, SIGTERM, SIGHUP and SIGQUIT raise Stopped, so its cleanup runs as it does for Ctrl-C.
    def stop(number, frame):
        raise Stopped(number)

    # A signal that is already ignored, as under nohup, stays ignored.
    saved = {number: signal.signal(number, stop) for number in stop_numbers(STOP_NAMES) - {signal.SIGINT}
             if signal.getsignal(number) != signal.SIG_IGN}
    try:
        yield
    finally:
        for number, handler in saved.items():
            signal.signal(number, handler)


def stop_pending(message):
    # A stop signal that arrived before a change cancels it. Nothing is sent after this check.
    if any(signal.getsignal(number) != signal.SIG_IGN for number in signal.sigpending() & stop_numbers(STOP_NAMES)):
        raise LoginError(message)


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
        # The gateway answers 5xx when the provider's reply is lost, and the token may already be rotated by then.
        if error.status is not None and error.status >= 500:
            raise LoginError(f'The renewal is not confirmed (HTTP {error.status}). Retry now; if that fails, run: '
                             'python3 auth.py login') from error
        raise LoginError(f'Could not renew the sign-in (HTTP {error.status}). Retry; the saved sign-in is unchanged.') from error
    except (ConnectionRefusedError, socket.gaierror) as error:
        # Nothing was sent, so the old wording stays.
        raise LoginError('Could not renew the sign-in. Retry; the saved sign-in is unchanged.') from error
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise LoginError('The renewal reply was lost or unreadable. Retry now; if that fails, run: python3 auth.py login') from error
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


CLIENT_ERRORS = (LoginError, OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException)


def matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def text_id(value):
    # Any bounded string may be listed, so a server ID that breaks the contract is still shown.
    return type(value) is str and 0 < len(value) <= 256


def shown(value):
    # A safe, bounded label for a server ID that breaks the contract. It is never used in a command or URL.
    return re.sub(r'[^A-Za-z0-9_-]', '?', value)[:64] if text_id(value) else '?'


def account_row(row):
    grant = row.get('grant') if isinstance(row, dict) else None
    return (isinstance(row, dict) and text_id(row.get('id')) and matches(row.get('name'), SERVICE_NAME)
            and isinstance(grant, dict) and matches(grant.get('capability'), CAPABILITY))


def account_ok(row, org, name=None, scope=None):
    # Only an active workspace account in this organization, with a contract ID, is changed. A name or scope given by the admin must match.
    capability = row['grant']['capability'] if account_row(row) else None
    return (account_row(row) and matches(row['id'], ACCOUNT_ID) and row.get('org_id') == org and row.get('revoked_at') is None
            and capability in GRANTS.values() and (name is None or row['name'] == name)
            and (scope is None or capability == GRANTS[scope]))


def secret_row(row):
    return isinstance(row, dict) and text_id(row.get('id')) and type(row.get('created_at')) in (int, float)


def secret_ok(issued, account):
    return (secret_row(issued) and matches(issued.get('id'), SECRET_ID) and issued.get('client_id') == account
            and matches(issued.get('client_secret'), CLIENT_SECRET))


def listed(url, headers, path, valid):
    data = request(url, 'GET', path, headers=headers)
    items = data.get('items') if isinstance(data, dict) else None
    if not isinstance(items, list) or not all(valid(row) for row in items):
        raise LoginError(f'Unexpected listing from {path}. Nothing was changed.')
    return items


def active_ids(url, headers, path, valid):
    return {row['id'] for row in listed(url, headers, path, valid)}


def account_command(row, org):
    if not account_ok(row, org):
        return 'python3 auth.py client list'
    scope = next(key for key, capability in GRANTS.items() if capability == row['grant']['capability'])
    return f"python3 auth.py client revoke {row['id']} --whole-account --name {row['name']} --scope {scope}"


def admin_headers(url, org):
    # Renews the saved sign-in under the lock, as token does. The access token stays in memory only.
    name = cache_key(url, org)
    with cache_lock():
        cache = load_cache()
        if name not in cache['sessions']:
            raise LoginError('Not signed in for this workspace. Run: python3 auth.py login')
        with signals_blocked(STOP_NAMES):
            access = renew(url, cache, name)
    headers = {'Authorization': f'Bearer {access}', 'X-Bonez-Expected-Org': org}
    if request(url, 'GET', WORKSPACE, headers=headers)['id'] != org:
        raise LoginError('Wrong organization.')
    return headers


def revoke_path(url, path, headers):
    try:
        request(url, 'DELETE', path, headers=headers)
    except CLIENT_ERRORS:
        return False
    return True


def refuse_secret(url, headers, account, secret, name, scope):
    # A reply that cannot be used is revoked at once, as issue_key does; the manual command is printed only if that fails.
    if revoke_path(url, f'{ACCOUNTS}/{account}/secrets/{secret}', headers):
        print(f'Refused secret {secret} was revoked.', file=sys.stderr)
    else:
        print(f'Could not revoke refused secret {secret}. Revoke it with: python3 auth.py client revoke {account} {secret} '
              f'--name {name} --scope {scope}', file=sys.stderr)


def recovery(found):
    if found is None:
        return 'Check with: python3 auth.py client list before retrying.'
    if found:
        return 'Check the IDs above before retrying.'
    return 'No new ID was found. Check with: python3 auth.py client list before retrying.'


def print_new(url, headers, path, before, valid, describe):
    # After a lost or malformed POST the server may hold a new row. Show it at once. The POST is never retried.
    try:
        rows = listed(url, headers, path, valid)
    except CLIENT_ERRORS:
        print(f'Could not list {path} to find a new ID. Check with: python3 auth.py client list', file=sys.stderr)
        return None
    found = [row for row in rows if row['id'] not in before]
    for row in found:
        print(describe(row), file=sys.stderr)
    return [row['id'] for row in found]


def describe_account(row, org, name, scope):
    if not matches(row['id'], ACCOUNT_ID):
        return f"Possible new account {shown(row['id'])} in an unexpected format. Check with: python3 auth.py client list"
    if account_ok(row, org, name, scope):
        return (f"Possible new account {row['id']} with this run's name and grant. It may be from this run or from another "
                f"administrator. Revoke it with: python3 auth.py client revoke {row['id']} --whole-account --name {name} "
                f'--scope {scope}')
    return (f"Possible new account {row['id']} that does not match this run's name and grant. Another administrator "
            'may have created it. Check with: python3 auth.py client list')


def describe_secret(row, account, name, scope):
    if not matches(row['id'], SECRET_ID):
        return f"Possible new secret {shown(row['id'])} on {account} in an unexpected format. Check with: python3 auth.py client list"
    return (f"Possible new secret {row['id']} on {account}. It may be from this run or from another administrator. "
            f"Revoke it with: python3 auth.py client revoke {account} {row['id']} --name {name} --scope {scope}")


def earlier_line(account, old, name, scope):
    if matches(old, SECRET_ID):
        return (f'Earlier secret {old} is still active. After the apply uses the new file, revoke it with: '
                f'python3 auth.py client revoke {account} {old} --name {name} --scope {scope}')
    return f'Earlier secret {shown(old)} in an unexpected format is still active. Check with: python3 auth.py client list'


def fetch_account(url, headers, org, account, name, scope):
    row = request(url, 'GET', f'{ACCOUNTS}/{account}', headers=headers)
    if not account_ok(row, org, name, scope) or row['id'] != account:
        raise LoginError('The account is not an active account in this organization with that name and scope. Nothing was changed.')
    return row


def post_account(url, headers, org, name, scope, before):
    body = {'name': name, 'grant': {'capability': GRANTS[scope]}, 'approval_policy': 'preapproved'}
    stop_pending('Interrupted before the account request was sent. Nothing was created.')
    reason, reported = 'The account request failed or returned an unexpected response.', set()
    try:
        row = request(url, 'POST', ACCOUNTS, body, headers)
        if account_ok(row, org, name, scope) and row.get('approval_policy') == 'preapproved' and row['id'] not in before:
            return row
        reason = 'The reply did not match this run, or named an account that already existed.'
        if isinstance(row, dict) and text_id(row.get('id')) and not matches(row['id'], ACCOUNT_ID) and row['id'] not in before:
            reported = {row['id']}
            print(describe_account(row, org, name, scope), file=sys.stderr)
    except LoginError as error:
        reason = str(error)
    except CLIENT_ERRORS:
        pass
    found = print_new(url, headers, ACCOUNTS, before | reported, account_row, lambda row: describe_account(row, org, name, scope))
    if found is not None:
        found = [*found, *reported]
    raise LoginError(f'{reason} No secret was created. {recovery(found)}')


def post_secret(url, headers, account, name, scope, before):
    path = f'{ACCOUNTS}/{account}/secrets'
    stop_pending('Interrupted before the secret request was sent. No new secret was created.')
    reason, reported = 'The secret request failed or returned an unexpected response.', set()
    try:
        issued = request(url, 'POST', path, None, headers)
        if secret_ok(issued, account) and issued['id'] not in before:
            return issued
        if isinstance(issued, dict) and text_id(issued.get('id')) and issued.get('client_id') == account \
                and issued['id'] not in before:
            if matches(issued['id'], SECRET_ID):
                before = before | {issued['id']}
                refuse_secret(url, headers, account, issued['id'], name, scope)
            else:
                reported = {issued['id']}
                print(describe_secret(issued, account, name, scope), file=sys.stderr)
            reason = 'The server returned a secret that could not be used.'
    except LoginError as error:
        reason = str(error)
    except CLIENT_ERRORS:
        pass
    found = print_new(url, headers, path, before | reported, secret_row, lambda row: describe_secret(row, account, name, scope))
    if found is not None:
        found = [*found, *reported]
    raise LoginError(f'{reason} Nothing was written. {recovery(found)}')


class OutputFile:
    # Claimed before sign-in, so a bad path costs no request. Only the file this run created is ever removed.
    def __init__(self, path):
        if not isinstance(path, str) or not path.endswith('.tfvars') or os.path.basename(path) == '.tfvars':
            raise LoginError('Use a new file name ending in .tfvars. Nothing was changed.')
        if not os.path.isdir(os.path.dirname(os.path.abspath(path))):
            raise LoginError(f'The directory for {path} does not exist. Nothing was changed.')
        self.path, self.fd, self.identity, self.done = path, None, None, False
        try:
            with signals_blocked(STOP_NAMES):
                try:
                    self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                except FileExistsError as error:
                    raise LoginError(f'{path} already exists or is a symlink. Choose a new file name; nothing was changed.') from error
                except OSError as error:
                    raise LoginError(f'Cannot create {path}. Check the directory and its permissions.') from error
                info = os.fstat(self.fd)
                self.identity = (info.st_dev, info.st_ino)
        except BaseException:
            # A stop that lands during the claim still removes the file this run just created.
            self.discard()
            raise

    def write(self, text):
        handle, self.fd = os.fdopen(self.fd, 'w', encoding='ascii'), None
        with handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        info = os.lstat(self.path)
        if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != self.identity:
            raise OSError('The output file was replaced.')
        # Best-effort, as in save_cache: some platforms refuse to open a directory for fsync.
        with contextlib.suppress(OSError):
            dir_fd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        self.done = True

    def discard(self):
        # Removes the file only if it is still the regular file this run created.
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = None
        if self.done:
            return
        with contextlib.suppress(OSError):
            info = os.lstat(self.path)
            if stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == self.identity:
                os.unlink(self.path)


def save_secret(target, url, headers, account, issued, name, scope):
    # The file holds exactly the two assignments. If it cannot be written, the new secret is revoked before the partial file is removed.
    text = f'bonez_client_id = "{account}"\nbonez_client_secret = "{issued["client_secret"]}"\n'
    try:
        target.write(text)
    except BaseException as error:
        if revoke_path(url, f'{ACCOUNTS}/{account}/secrets/{issued["id"]}', headers):
            print(f'Secret {issued["id"]} was revoked because the file was not written.', file=sys.stderr)
        else:
            print(f'Could not revoke secret {issued["id"]}. Revoke it with: python3 auth.py client revoke {account} '
                  f'{issued["id"]} --name {name} --scope {scope}', file=sys.stderr)
        if isinstance(error, OSError):
            raise LoginError(f'Could not write {target.path}.') from error
        raise


def report_unfinished(url, headers, org, account, name, scope, sent):
    # Only "no secret" may be claimed when no secret request was sent, or when a successful listing is empty.
    rows = None
    if sent:
        try:
            rows = listed(url, headers, f'{ACCOUNTS}/{account["id"]}/secrets', secret_row)
        except CLIENT_ERRORS:
            rows = None
    if not sent or rows == []:
        print(f'Account {account["id"]} has no secret. Revoke the account with: {account_command(account, org)}', file=sys.stderr)
    elif rows is None:
        print(f'Account {account["id"]} may have a live secret. Check with: python3 auth.py client list', file=sys.stderr)
    else:
        for row in rows:
            if matches(row['id'], SECRET_ID):
                print(f'Account {account["id"]} has live secret {row["id"]}. Revoke it with: python3 auth.py client revoke '
                      f'{account["id"]} {row["id"]} --name {name} --scope {scope}', file=sys.stderr)
            else:
                print(f'Account {account["id"]} has a live secret in an unexpected format: {shown(row["id"])}. '
                      'Check with: python3 auth.py client list', file=sys.stderr)


def success(line):
    # Printed after a change has already happened. A closed or failed stdout must not look like a failed request.
    # Flushed at once, and stdout is replaced by stderr when it fails, so the IDs are never lost in a buffer.
    for _ in range(2):
        try:
            sys.stdout.write(f'{line}\n')
            sys.stdout.flush()
            return
        except (AttributeError, OSError, ValueError):
            sys.stdout = sys.stderr


def flush_output():
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.flush()


def client_create(url, org, name, scope, out):
    target = account = headers = None
    sent = False
    try:
        target = OutputFile(out)
        headers = admin_headers(url, org)
        rows = listed(url, headers, ACCOUNTS, account_row)
        # The gateway allows duplicate names, so a repeated create would leave a second live account.
        if any(row['name'] == name for row in rows):
            raise LoginError(f'An active account named {name} already exists. To add a secret to it, use client rotate with its ID '
                             'from: python3 auth.py client list. Nothing was created.')
        before = {row['id'] for row in rows}
        with signals_blocked(STOP_NAMES):
            try:
                account = post_account(url, headers, org, name, scope, before)
                sent = True
                issued = post_secret(url, headers, account['id'], name, scope, set())
                save_secret(target, url, headers, account['id'], issued, name, scope)
                success(f"Account {account['id']} ({name}, {scope}) in {org}.")
                success(f"Secret {issued['id']} created {issued['created_at']}, written to {out}. The value is not shown.")
            except BaseException:
                target.discard()
                if account is not None and not target.done:
                    report_unfinished(url, headers, org, account, name, scope, sent)
                raise
    except BaseException:
        if target is not None:
            target.discard()
        raise


def client_rotate(url, org, account, name, scope, out):
    target = None
    try:
        target = OutputFile(out)
        headers = admin_headers(url, org)
        fetch_account(url, headers, org, account, name, scope)
        active = active_ids(url, headers, f'{ACCOUNTS}/{account}/secrets', secret_row)
        if len(active) >= 2:
            listing = ', '.join(sorted(shown(item) for item in active))
            raise LoginError(f'{account} already has two secrets ({listing}). Revoke one first with: '
                             f'python3 auth.py client revoke {account} SECRET_ID --name {name} --scope {scope}. Nothing was changed.')
        with signals_blocked(STOP_NAMES):
            try:
                issued = post_secret(url, headers, account, name, scope, active)
                save_secret(target, url, headers, account, issued, name, scope)
                success(f"Secret {issued['id']} created {issued['created_at']}, written to {out}. The value is not shown.")
                for old in sorted(active):
                    success(earlier_line(account, old, name, scope))
                if not active:
                    success('No earlier secret was active.')
            except BaseException:
                target.discard()
                raise
    except BaseException:
        if target is not None:
            target.discard()
        raise


def client_revoke(url, org, account, secret, name, scope):
    headers = admin_headers(url, org)
    fetch_account(url, headers, org, account, name, scope)
    path = f'{ACCOUNTS}/{account}' + (f'/secrets/{secret}' if secret else '')
    print('Any job or apply that uses it stops working.', file=sys.stderr)
    with signals_blocked(STOP_NAMES):
        stop_pending('Interrupted before the revoke request was sent. Nothing was revoked.')
        try:
            request(url, 'DELETE', path, headers=headers)
        except LoginError as error:
            if error.status is None or error.status < 500:
                raise
            raise LoginError('Revocation is not confirmed. Check with: python3 auth.py client list') from error
        except CLIENT_ERRORS as error:
            raise LoginError('Revocation is not confirmed. Check with: python3 auth.py client list') from error
        success(f'Revoked secret {secret} of {account}.' if secret else f'Revoked account {account} and all its secrets.')


def client_list(url, org):
    headers = admin_headers(url, org)
    rows = []
    for row in listed(url, headers, ACCOUNTS, lambda row: account_row(row) and row.get('org_id') == org):
        entry = {'id': shown(row['id']), 'name': row['name'], 'grant': row['grant']['capability'], 'secrets': []}
        if not matches(row['id'], ACCOUNT_ID):
            # Without a contract ID no secrets are listed, because the URL would be built from the server's value.
            entry['unexpected_format'] = True
        else:
            for item in listed(url, headers, f'{ACCOUNTS}/{row["id"]}/secrets', secret_row):
                secret = {'id': shown(item['id']), 'created_at': item['created_at']}
                if not matches(item['id'], SECRET_ID):
                    secret['unexpected_format'] = True
                entry['secrets'].append(secret)
        rows.append(entry)
    print(json.dumps(rows, indent=2))


def client_command(args, url, org):
    try:
        with stop_as_error():
            if args.action == 'create':
                client_create(url, org, args.name, args.scope, args.out)
            elif args.action == 'rotate':
                client_rotate(url, org, args.account, args.name, args.scope, args.out)
            elif args.action == 'revoke':
                client_revoke(url, org, args.account, args.secret, args.name, args.scope)
            else:
                client_list(url, org)
    except Stopped as stop:
        # Cleanup has run. The process then ends by the same signal, as it would without the handler.
        if isinstance(stop.__context__, LoginError):
            print(stop.__context__, file=sys.stderr)
        flush_output()
        signal.signal(stop.number, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {stop.number})
        os.kill(os.getpid(), stop.number)
        # Only reached where the kernel drops the signal, as for PID 1 in a container.
        sys.exit(128 + stop.number)
    except CLIENT_ERRORS as error:
        if isinstance(error, LoginError):
            raise
        raise LoginError('The client request could not be completed. Check the gateway URL and sign-in, '
                         'then check with: python3 auth.py client list.') from error
    finally:
        flush_output()


def quiet_errors(parser):
    # argparse echoes a bad value in its messages, and a client value may be a pasted secret.
    def error(message):
        parser.print_usage(sys.stderr)
        parser.exit(2, f'{parser.prog}: error: Invalid client arguments. Check them with: python3 auth.py client --help\n')

    parser.error = error
    return parser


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
    client_cmd = quiet_errors(commands.add_parser('client', help='administrator: create, rotate, list and revoke Terraform service accounts'))
    client_commands = client_cmd.add_subparsers(dest='action', required=True)
    create_cmd = quiet_errors(client_commands.add_parser('create', help='new account and first secret, written to a new .tfvars file'))
    create_cmd.add_argument('name')
    create_cmd.add_argument('--scope', required=True, choices=sorted(GRANTS))
    create_cmd.add_argument('--out', required=True, help='new file ending in .tfvars, created with mode 0600')
    rotate_cmd = quiet_errors(client_commands.add_parser('rotate', help='second secret for an account, written to a new .tfvars file'))
    rotate_cmd.add_argument('account')
    rotate_cmd.add_argument('--name', required=True)
    rotate_cmd.add_argument('--scope', required=True, choices=sorted(GRANTS))
    rotate_cmd.add_argument('--out', required=True, help='new file ending in .tfvars, created with mode 0600')
    quiet_errors(client_commands.add_parser('list', help='accounts with secret IDs and creation times; never a secret value'))
    revoke_cmd = quiet_errors(client_commands.add_parser('revoke', help='revoke one secret by ID, or a whole account with --whole-account'))
    revoke_cmd.add_argument('account')
    revoke_cmd.add_argument('secret', nargs='?')
    revoke_cmd.add_argument('--whole-account', action='store_true')
    revoke_cmd.add_argument('--name', required=True)
    revoke_cmd.add_argument('--scope', required=True, choices=sorted(GRANTS))
    args, extra = parser.parse_known_args()
    if extra:
        # Client commands never echo a pasted argument, which may be a secret.
        if args.command == 'client':
            parser.error('Unrecognized argument for a client command. Check the arguments with: python3 auth.py client --help')
        parser.error('unrecognized arguments: ' + ' '.join(extra))
    if args.command in ('login', 'token', 'client'):
        require_posix(args.command)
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
    if args.command == 'client':
        if args.action in ('rotate', 'revoke') and not matches(args.account, ACCOUNT_ID):
            parser.error('Use the account ID printed by create or list (svc_ and 32 lowercase hex digits), never a secret value.')
        if getattr(args, 'name', None) is not None and not matches(args.name, SERVICE_NAME):
            parser.error('Use a name of 1 to 64 lowercase letters, digits, hyphens or underscores, starting with a letter or digit.')
        if args.action == 'revoke':
            if (args.secret is None) != args.whole_account:
                parser.error('Give one secret ID to revoke that secret, or use --whole-account alone to revoke the account and all its secrets.')
            if args.secret is not None and not matches(args.secret, SECRET_ID):
                parser.error('Use the secret ID printed by create or list (32 lowercase hex digits), never the secret value.')
        client_command(args, url, org)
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
