# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Check the exported OpenAPI subset against the published v1alpha1 wire contract.

New operations, optional inputs and extra output fields are additive. Existing
fields, constraints, auth and status codes are stable, including error responses.
Run `python compatibility/check.py` alongside OpenAPI spec validation.
"""

import hashlib
import json
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
# git show f47efaaf360401512d3b260c3e46840cef43e5a7:openapi.json
PIN = 'c6194f78baa2df88f0b1a954c475f0af2043e488c8185ec8d01ba195e0cae592'
METHODS = {'get', 'put', 'post', 'delete', 'patch', 'head', 'options', 'trace'}
DOCS = {'description', 'title', 'example', 'examples', 'deprecated', 'externalDocs', '$comment'}
UNIONS = ('anyOf', 'oneOf', 'allOf')


class BreakingChange(ValueError):
    pass


def baseline():
    data = (HERE / 'v1alpha1.json').read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        raise BreakingChange('v1alpha1.json differs from f47efaa:openapi.json')
    return json.loads(data)


def resolve(doc, obj):
    """Follow local JSON Pointer chains. Structural recursion is handled in schema()."""
    seen = set()
    while isinstance(obj, dict) and '$ref' in obj:
        ref = obj['$ref']
        if not ref.startswith('#/') or ref in seen or obj.keys() - DOCS - {'$ref', 'summary'}:
            raise BreakingChange(f'Unsupported, cyclic or constrained reference: {ref}')
        seen.add(ref)
        obj = doc
        try:
            for key in unquote(ref[2:]).split('/'):
                key = key.replace('~1', '/').replace('~0', '~')
                obj = obj[int(key)] if isinstance(obj, list) else obj[key]
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise BreakingChange(f'Unresolved reference: {ref}') from exc
    return obj


def same(where, old, new):
    if old != new:
        raise BreakingChange(f'{where}: changed from {old!r} to {new!r}')


def existing(where, old, new):
    for key, value in old.items():
        if key not in new:
            raise BreakingChange(f'{where}: removed {key}')
        yield f'{where} {key}', value, new[key]


def parameters(doc, path, op):
    result = {}
    for group in (path, op):  # Operation parameters override path defaults.
        for param in group.get('parameters', []):
            param = resolve(doc, param)
            name = param['name'].lower() if param['in'] == 'header' else param['name']
            result[param['in'], name] = param
    return result


def security(requirements):
    return {tuple(sorted((name, tuple(sorted(scopes))) for name, scopes in entry.items()))
            for entry in requirements}


class Check:
    def __init__(self, old, new):
        self.old = old
        self.new = new

    def schema(self, where, old, new, *, output, active=frozenset()):
        old, new = resolve(self.old, old), resolve(self.new, new)
        if not isinstance(old, dict) or not isinstance(new, dict):
            return same(where, old, new)
        pair = (id(old), id(new))
        if pair in active:
            return
        active = active | {pair}

        # Compare all validation keywords by default; only annotations are cosmetic.
        nested = {'properties', 'required', 'items', 'additionalProperties', *UNIONS}
        for key in sorted((old.keys() | new.keys()) - DOCS - nested):
            if key not in old or key not in new:
                raise BreakingChange(f'{where}: added or removed {key}')
            a, b = old[key], new[key]
            if key in ('enum', 'type') and isinstance(a, list) and isinstance(b, list):
                # JSON booleans and numbers are distinct even though True == 1 in Python.
                a = sorted(json.dumps(item, sort_keys=True) for item in a)
                b = sorted(json.dumps(item, sort_keys=True) for item in b)
            same(f'{where}.{key}', a, b)

        props = old.get('properties', {})
        required = set(new.get('required', []))
        if output:  # Existing clients ignore new response fields, even mandatory ones.
            required -= new.get('properties', {}).keys() - props.keys()
        same(f'{where}.required', sorted(old.get('required', [])), sorted(required))
        for name, a, b in existing(where, props, new.get('properties', {})):
            self.schema(name, a, b, output=output, active=active)
        for key in ('items', 'additionalProperties'):
            if key in old or key in new:
                self.schema(f'{where}.{key}', old.get(key, True), new.get(key, True),
                            output=output, active=active)
        for key in UNIONS:
            branches = list(new.get(key, []))
            same(f'{where}.{key} count', len(old.get(key, [])), len(branches))
            for branch in old.get(key, []):
                for i, candidate in enumerate(branches):
                    try:
                        self.schema(f'{where}.{key}', branch, candidate, output=output, active=active)
                    except BreakingChange:
                        continue
                    branches.pop(i)
                    break
                else:
                    raise BreakingChange(f'{where}.{key}: changed branch {branch}')

    def payload(self, where, old, new, *, output):
        old, new = resolve(self.old, old), resolve(self.new, new)
        same(f'{where}.required', old.get('required', False), new.get('required', False))
        for key in ('style', 'explode', 'allowReserved', 'allowEmptyValue', 'encoding'):
            same(f'{where}.{key}', old.get(key), new.get(key))
        if 'schema' in old or 'schema' in new:
            self.schema(where, old.get('schema'), new.get('schema'), output=output)
        for name, a, b in existing(where, old.get('content', {}), new.get('content', {})):
            self.payload(name, a, b, output=output)
        headers = {k.lower(): v for k, v in old.get('headers', {}).items()}
        current = {k.lower(): v for k, v in new.get('headers', {}).items()}
        for name, a, b in existing(f'{where} header', headers, current):
            self.payload(name, a, b, output=output)

    def operation(self, where, before, after, method):
        if method not in after:
            raise BreakingChange(f'{where}: removed operation')
        old, new = before[method], after[method]
        same(f'{where} operationId', old['operationId'], new.get('operationId'))
        same(f'{where} security', security(old.get('security', self.old['security'])),
             security(new.get('security', self.new['security'])))

        params = parameters(self.old, before, old)
        current = parameters(self.new, after, new)
        for name, a, b in existing(where, params, current):
            self.payload(name, a, b, output=False)
        for key in current.keys() - params.keys():
            if current[key].get('required'):
                raise BreakingChange(f'{where}: added required parameter {key}')

        if 'requestBody' in old and 'requestBody' not in new:
            raise BreakingChange(f'{where}: removed requestBody')
        self.payload(f'{where} requestBody', old.get('requestBody', {}),
                     new.get('requestBody', {}), output=False)
        same(f'{where} statuses', sorted(old['responses']), sorted(new['responses']))
        for name, a, b in existing(where, old['responses'], new['responses']):
            self.payload(name, a, b, output=True)

    def run(self):
        old, new = self.old, self.new
        same('security', security(old['security']), security(new.get('security', [])))
        schemes = new.get('components', {}).get('securitySchemes', {})
        for name, a, b in existing('securitySchemes', old['components']['securitySchemes'], schemes):
            a, b = resolve(old, a), resolve(new, b)
            for key in (a.keys() | b.keys()) - DOCS:
                same(f'{name}.{key}', a.get(key), b.get(key))

        # An empty alternative makes authentication optional, even on a new route.
        for path, item in new['paths'].items():
            if path.startswith('x-'):
                continue
            item = resolve(new, item)
            for method in METHODS & item.keys():
                requirements = item[method].get('security', new['security'])
                if not requirements or not all(requirements):
                    raise BreakingChange(f'{method.upper()} {path}: anonymous security alternative')

        for path, item in old['paths'].items():
            if path not in new['paths']:
                raise BreakingChange(f'removed path {path}')
            before, after = resolve(old, item), resolve(new, new['paths'][path])
            for method in sorted(METHODS & before.keys()):
                self.operation(f'{method.upper()} {path}', before, after, method)


if __name__ == '__main__':
    try:
        Check(baseline(), json.loads((HERE.parent / 'openapi.json').read_text())).run()
    except BreakingChange as exc:
        raise SystemExit(f'Breaking v1alpha1 change: {exc}') from exc
    print('OpenAPI is compatible with v1alpha1 (f47efaa).')
