# Copyright (c) 2026 Bonez and contributors
# SPDX-License-Identifier: MPL-2.0

"""Mutate the published artifact, independently of the working export and ledger."""

import unittest
from copy import deepcopy

from compatibility.check import BreakingChange, Check, baseline

SKILLS = '/api/v1alpha1/skills/{name}'
RUN = '/api/v1alpha1/loops/{name}/runs'
AGENTS = '/api/v1alpha1/agents'


class CompatibilityTest(unittest.TestCase):
    def setUp(self):
        self.old = baseline()
        self.new = deepcopy(self.old)
        self.paths = self.new['paths']
        self.schemas = self.new['components']['schemas']
        self.skills = self.paths[SKILLS]
        self.agents = self.paths[AGENTS]['get']
        self.run_loop = self.paths[RUN]['post']

    def rejects(self, reason):
        with self.assertRaisesRegex(BreakingChange, reason):
            Check(self.old, self.new).run()

    def test_additive_changes_and_reordering(self):
        self.paths['/api/v1alpha1/more'] = {'get': {
            'operationId': 'more', 'responses': {'200': {'description': 'OK'}}}}
        self.schemas['SkillSpec']['properties']['hint'] = {'type': 'string'}
        step = self.schemas['RunStep']
        step['properties']['extra'] = {'type': 'integer'}
        step['required'].insert(0, 'extra')
        step['required'].reverse()
        self.agents['description'] = 'New docs'
        self.agents['parameters'][0]['schema']['anyOf'].reverse()
        self.agents['parameters'].reverse()
        self.agents['parameters'].append({'in': 'query', 'name': 'q', 'schema': {'type': 'string'}})
        self.skills['delete']['parameters'][1]['name'] = 'If-Match'
        Check(self.old, self.new).run()

    def test_removed_path(self):
        del self.paths[SKILLS]
        self.rejects('removed .*skills')

    def test_removed_method(self):
        del self.skills['put']
        self.rejects('PUT .*removed operation')

    def test_renamed_operation(self):
        self.agents['operationId'] = 'getAgents'
        self.rejects('operationId')

    def test_required_input(self):
        self.schemas['RunLoopRequest']['required'].append('input')
        self.rejects('requestBody .*required')

    def test_required_body(self):
        self.run_loop['requestBody']['required'] = False
        self.rejects('requestBody.required')

    def test_missing_body_media_type(self):
        self.run_loop['requestBody']['content'].clear()
        self.rejects('removed application/json')

    def test_required_output(self):
        self.schemas['WorkspaceRun']['required'].remove('terminal')
        self.rejects('200 .*required')

    def test_removed_optional_output(self):
        del self.schemas['RunStep']['properties']['handoff']
        self.rejects('removed handoff')

    def test_nested_array_item_type(self):
        self.schemas['RunStep']['properties']['node_id']['type'] = 'integer'
        self.rejects('steps.items node_id.type')

    def test_error_response_schema(self):
        content = self.skills['put']['responses']['412']['content']
        content['application/json']['schema']['properties']['code']['type'] = 'integer'
        self.rejects('412 .*code.type')

    def test_removed_query(self):
        self.agents['parameters'].pop()
        self.rejects('removed .*query.*limit')

    def test_query_default(self):
        self.agents['parameters'][1]['schema']['default'] = 1
        self.rejects('limit.*default')

    def test_nullable_query_type(self):
        self.agents['parameters'][0]['schema']['anyOf'][0]['type'] = 'integer'
        self.rejects('cursor.*anyOf')

    def test_new_required_path_level_header(self):
        self.paths[AGENTS]['parameters'] = [{'in': 'header', 'name': 'X-New', 'required': True,
                                             'schema': {'type': 'string'}}]
        self.rejects('added required parameter .*x-new')

    def test_path_parameter_constraint(self):
        del self.skills['get']['parameters'][0]['schema']['pattern']
        self.rejects('path.*name.*pattern')

    def test_if_match_required(self):
        self.skills['delete']['parameters'][1]['required'] = False
        self.rejects('if-match.*required')

    def test_etag_removed(self):
        del self.skills['get']['responses']['200']['headers']
        self.rejects('removed etag')

    def test_enum_drift(self):
        for doc in (self.old, self.new):
            doc['components']['schemas']['RunStep']['properties']['state']['enum'] = ['a', 'b']
        state = self.schemas['RunStep']['properties']['state']
        state['enum'].reverse()
        Check(self.old, self.new).run()
        for choices in (['a'], ['a', 'b', 'c']):
            with self.subTest(choices=choices):
                state['enum'] = choices
                self.rejects('state.enum')

    def test_bearer_scheme(self):
        self.new['components']['securitySchemes']['bearer']['scheme'] = 'basic'
        self.rejects('bearer.scheme')

    def test_global_auth(self):
        self.new['security'].append({})
        self.rejects('security')

    def test_operation_auth(self):
        for requirements in ([], [{}], [{'bearer': ['admin']}]):
            with self.subTest(requirements=requirements):
                self.run_loop['security'] = requirements
                self.rejects('POST .*security')

    def test_new_operation_cannot_opt_out_of_auth(self):
        self.paths['/new'] = {'get': {'security': [{'bearer': []}, {}]}}
        self.rejects('/new.*security')

    def test_status_changes(self):
        responses = self.run_loop['responses']
        for status in ('202', '403', '409'):
            with self.subTest(status=status):
                response = responses.pop(status)
                self.rejects('POST /api/v1alpha1/loops/.*/runs statuses')
                responses[status] = response
        responses['200'] = responses['202']
        self.rejects('statuses')

    def test_recursive_refs_compare_pairs_not_just_the_old_node(self):
        for doc in (self.old, self.new):
            schemas = doc['components']['schemas']
            schemas['RunStep']['properties']['child'] = {'$ref': '#/components/schemas/RunStep'}
        self.schemas['Child'] = deepcopy(self.schemas['RunStep'])
        self.schemas['RunStep']['properties']['child'] = {'$ref': '#/components/schemas/Child'}
        Check(self.old, self.new).run()
        self.schemas['Child']['properties']['state']['type'] = 'integer'
        self.rejects('child state.type')

    def test_chained_local_refs_and_missing_target(self):
        self.new['components']['requestBodies'] = {'a/b': self.run_loop['requestBody']}
        self.run_loop['requestBody'] = {'$ref': '#/components/requestBodies/a~1b'}
        self.schemas['Alias'] = self.schemas['RunLoopRequest']
        self.schemas['RunLoopRequest'] = {'$ref': '#/components/schemas/Alias'}
        Check(self.old, self.new).run()
        del self.schemas['Alias']
        self.rejects('Unresolved reference')

    def test_ref_cannot_hide_a_new_requirement(self):
        schema = self.run_loop['requestBody']['content']['application/json']['schema']
        schema['required'] = ['input']
        self.rejects('constrained reference')

    def test_reference_only_cycle(self):
        self.schemas['RunStep'] = {'$ref': '#/components/schemas/RunStep'}
        self.rejects('cyclic')
