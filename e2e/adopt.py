# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Adopt a fresh skill saved by a human through Library, then exercise real stale state."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from bonez_workspace import ApiError, Bonez, BonezMCP
from factory import operation
from parity import get, terraform


def main():
    origin = os.environ['BONEZ_URL']
    if (not __debug__ or os.getenv('BONEZ_TEST') != '1' or urlsplit(origin).hostname != '127.0.0.1'
            or os.environ['BONEZ_MCP_URL'] != origin):
        raise SystemExit('Requires a disposable loopback test workspace, MCP and assertions')
    row = json.loads(Path(os.environ['BONEZ_TEST_UI_RECEIPT']).read_text())
    name = row['name']
    if not re.fullmatch(r'migration-[a-f0-9]{12}', name) or row['version'] != 1:
        raise SystemExit('Only a fresh migration-<12hex> fixture may be destroyed')
    sdk, mcp = Bonez(), BonezMCP()
    skills = sdk.workspace.skills
    saved = skills.get(name)
    raw, tag = get('skills/' + name)
    exported = json.loads(subprocess.check_output([Path(sys.executable).parent / 'bonez', 'skills', 'export', name]))
    visible = operation(mcp, 'get_skill', scope='org', name=name)
    assert saved.id == row['id'] == raw['id'] and saved.etag == tag
    assert saved.revision == visible['version'] == row['version']
    assert saved.spec == exported['spec'] == raw['spec'] == {key: row[key] for key in ('body', 'description')}
    assert all(visible[key] == value for key, value in saved.spec.items())
    print('PASS Library save + reload → HTTP / Python / CLI / MCP: identical identity, version and content')
    # A Git-owned entry must stay intact. Assert the exact server refusal, then re-read the same version.
    managed = skills.get(os.environ['BONEZ_TEST_REPO_SKILL'])
    assert managed.read_only
    try:
        sdk.api.call('putSkill', path={'name': managed.name}, headers={'if-match': managed.etag},
                     body={'description': 'Rejected', 'body': 'Must change this through Git.'})
    except ApiError as exc:
        assert exc.status == 409 and exc.code == 'skill_from_repo', (exc.status, exc.code)
    else:
        raise AssertionError('Repository ownership violated')
    assert skills.get(managed.name) == managed
    print('PASS repository-owned edit denied; content and revision unchanged')
    terraform(os.environ['BONEZ_TEST_PROVIDER'], skills, saved, sdk.api)
    try:
        skills.get(name)
    except ApiError as exc:
        assert exc.status == 404 and exc.code == 'skill_not_found'
    else:
        raise AssertionError('Terraform did not remove the test skill')
    assert not any(item['name'] == name for item in operation(mcp, 'list_skills', q=name, scope='org')['items'])
    print('PASS destruction visible through SDK and MCP')


if __name__ == '__main__':
    main()
