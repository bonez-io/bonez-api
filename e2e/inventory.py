# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Compare installed clients and direct workspace reads. MCP uses a separate explicit person credential."""

import json
import os
from dataclasses import asdict
from pathlib import Path
from urllib.error import HTTPError

from bonez_workspace import ApiError, Bonez, BonezMCP
from parity import get, ts

if not __debug__ or os.getenv('BONEZ_TEST') != '1':
    raise SystemExit('Use a disposable test workspace with assertions enabled')

workspace = Bonez().workspace
for name in ('workspace', 'agents', 'loops', 'rigs', 'environments', 'runners', 'plugins'):
    options = {'limit': 2} if name in ('agents', 'loops') else {}
    results = []
    try:
        results.append(get(name + ('?limit=2' if options else ''))[0])
    except HTTPError as exc:
        results.append({'error': exc.code, 'code': json.load(exc).get('code')})
    try:
        data = workspace.get() if name == 'workspace' else getattr(workspace, name).list(**options)
        results.append(asdict(data))
    except ApiError as exc:
        results.append({'error': exc.status, 'code': exc.code})
    results.append(ts('inventory', name))
    assert results[0] == results[1] == results[2], f'{name} differs across interfaces'
    if 'error' in results[0]:
        assert results[0]['code'] == 'feature_not_enabled', name
        print(f'BLOCKED {name}: flag off, clients agree')
    else:
        print(f'PASS {name}: HTTP, Python and TS')

if os.getenv('BONEZ_MCP_TOKEN'):
    mcp = BonezMCP()
    names = set(mcp.discover())
    assert names == set(json.loads((Path(__file__).parents[1] / 'capabilities.json').read_text())['mcp'])
    peer = ts('mcp', 'list_agents')
    assert set(peer['names']) == names
    result = mcp.call('list_agents', {'limit': 2})
    assert not result.is_error
    payload = result.structured_content or json.loads(result.content[0]['text'])
    expected = [item.handle for item in workspace.agents.list(limit=2).items]
    assert [item['handle'] for item in payload['output']['items']] == peer['handles'] == expected
    print(f'PASS MCP discovery ({len(names)} names) and list_agents comparison with workspace API')
else:
    print('SKIP MCP: no separate MCP credential')
