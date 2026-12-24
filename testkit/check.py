# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Run one command against a fresh loopback fixture, then release the port."""

import os
from pathlib import Path
import subprocess
import sys
import threading

from server import LOOP, server


def main(command):
    if not command:
        command = [sys.executable, str(Path(__file__).with_name('conformance.py'))]
    with server(0) as app:
        worker = threading.Thread(target=app.serve_forever, daemon=True)
        worker.start()
        try:
            env = dict(os.environ, BONEZ_URL=f'http://127.0.0.1:{app.server_port}',
                       BONEZ_TOKEN='fixture-admin', BONEZ_TEST='1', BONEZ_TEST_LOOP=LOOP,
                       BONEZ_EXPECTED_ORG='example', BONEZ_LOOP=LOOP)
            # A local fixture must never fall through to a real person's MCP account.
            for key in ('BONEZ_MCP_TOKEN', 'BONEZ_MCP_URL', 'BONEZ_TEST_FACTORY'):
                env.pop(key, None)
            return subprocess.call(command, env=env)
        finally:
            app.shutdown()
            worker.join()


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
