# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Exercise the runner like an SDK checkout would, without importing the server."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from urllib.parse import urlsplit


CHECK = Path(__file__).resolve().with_name('check.py')


class Runner(unittest.TestCase):
    def test_quickstart(self):
        result = subprocess.check_output([sys.executable, CHECK, sys.executable, CHECK.with_name('quickstart.py')],
                                         text=True, timeout=15)
        self.assertIn('revision 1 -> 2', result)
        self.assertIn('Result: Review complete.', result)

    def test_default_conformance_suite(self):
        subprocess.run([sys.executable, CHECK], check=True, timeout=15)

    def test_command_failure_releases_port(self):
        env = dict(os.environ, BONEZ_TEST='0', BONEZ_TOKEN='wrong', BONEZ_TEST_LOOP='wrong',
                   BONEZ_URL='https://invalid.example')
        child = """
import os, sys
print(os.environ['BONEZ_URL'])
print(os.environ['BONEZ_TOKEN'], os.environ['BONEZ_TEST'], os.environ['BONEZ_TEST_LOOP'])
print(sys.argv[1])
sys.exit(17)
"""
        result = subprocess.run([sys.executable, CHECK, sys.executable, '-c', child, 'one argument'],
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 17, result.stderr)
        url, settings, arg = result.stdout.splitlines()
        self.assertEqual(settings, 'fixture-admin 1 demo-review')
        self.assertEqual(arg, 'one argument')
        self.assertRegex(url, r'^http://127\.0\.0\.1:\d+$')
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(('127.0.0.1', urlsplit(url).port), timeout=2).close()
