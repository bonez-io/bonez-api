# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Check every public route has a reviewed capability; don't count overlaps as parity."""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).parent
parser = argparse.ArgumentParser()
parser.add_argument('--release', action='store_true')
parser.add_argument('--mcp-names', type=Path, help='JSON array from a trusted public tool inventory')
args = parser.parse_args()
schema = json.loads((ROOT / 'openapi.json').read_text())
ledger = json.loads((ROOT / 'capabilities.json').read_text())
operations = {f'{method.upper()} {path}': desc for path, methods in schema['paths'].items()
              for method, desc in methods.items() if method in {'get', 'put', 'post', 'delete', 'patch', 'head', 'options', 'trace'}}
diff = set(operations) ^ set(ledger['http'])
if diff:
    raise SystemExit(f'Contract/ledger mismatch: {sorted(diff)}')
ids = [op.get('operationId') for op in operations.values()]
if not all(ids) or len(ids) != len(set(ids)) or not schema.get('security'):
    raise SystemExit('Missing global auth or missing/duplicate operation IDs')
for path, op in operations.items():
    if op.get('security') == [] or not any(code.startswith('2') for code in op['responses']):
        raise SystemExit(f'Unauthenticated or missing success response: {path}')
tools = ledger['mcp']
if args.mcp_names:
    changed = set(json.loads(args.mcp_names.read_text())) ^ set(tools)
    if changed:
        raise SystemExit(f'Public MCP inventory changed: {sorted(changed)}')
known = {k for k, v in tools.items() if v in ledger['http'].values()}
if not set(ledger['partial']) <= known or any(v and k not in known for k, v in tools.items()):
    raise SystemExit('Invalid MCP mapping')
if set(ledger['unmapped']) != set(tools) - known or not all(ledger['unmapped'].values()):
    raise SystemExit('Every unmapped public MCP operation needs its own reason')
print(f'{len(ids)} HTTP operations; {len(known)}/{len(tools)} MCP names overlap, '
      f'{len(ledger["partial"])} partial. Mapping is not behavioral evidence.')
if args.release and (not args.mcp_names or not tools or len(known) != len(tools) or ledger['partial'] or ledger['release_gaps']):
    raise SystemExit('Release blocked: supply a current inventory and close parity gaps with evidence.')
