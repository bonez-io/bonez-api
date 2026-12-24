# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""A customer-owned, stateless, read-only MCP tool for the Git revision of this checkout.

Serve Streamable HTTP over an operator-mounted Unix socket, never a public port.
Only the revision and its link are returned; neither a repository nor a command
can be selected by the caller.
"""

import json
import os
import re
import subprocess
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import UnixStreamServer
from threading import Thread

TOOL = {'name': 'release_head', 'description': 'Read the checked-out release revision.',
        'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
        'annotations': {'readOnlyHint': True, 'destructiveHint': False}}
VERSION = '2025-06-18'


def release():
    commit = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'],
                                     cwd=Path(__file__).parent, text=True, timeout=5).strip()
    assert re.fullmatch('[a-f0-9]{40}', commit)
    return {'title': 'Revision ' + commit, 'contentUrl': 'https://github.com/bonez-io/bonez-api/commit/' + commit}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get('Content-Length', 0))
        if self.path != '/mcp' or not 0 < size <= 8192 or 'Authorization' in self.headers or 'Cookie' in self.headers:
            self.send_error(400)
            return
        message = json.loads(self.rfile.read(size))
        method, params = message['method'], message['params']
        if method == 'initialize':
            result = {'protocolVersion': VERSION, 'capabilities': {'tools': {}},
                      'serverInfo': {'name': 'release-history', 'version': '1'}}
        elif self.headers.get('MCP-Protocol-Version') != VERSION:
            self.send_error(400)
            return
        elif method == 'notifications/initialized':
            self.send_response(202)
            self.end_headers()
            return
        elif method == 'tools/list':
            result = {'tools': [TOOL]}
        elif method == 'tools/call' and params == {'name': TOOL['name'], 'arguments': {}}:
            item = release()
            self.server.reads += 1
            result = {'content': [{'type': 'text', 'text': item['title']}], 'structuredContent': {'results': [item]}}
        else:
            self.send_error(400)
            return
        body = json.dumps({'jsonrpc': '2.0', 'id': message['id'], 'result': result}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def serve():
    socket = Path(os.environ['BONEZ_TEST_MCP_DIRECTORY']) / 'provider.sock'
    with UnixStreamServer(str(socket), Handler) as server:
        server.reads = 0
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()
            socket.unlink()
