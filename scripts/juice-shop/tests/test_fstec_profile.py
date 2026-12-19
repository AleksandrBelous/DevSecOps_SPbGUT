"""Boundary cases from FSTEC tables P.1–P.15, including permitted alternatives."""
import copy
import unittest
from test_sbom_generation import fixture, merge
from test_enrich_sbom import enrich
from sbom_validate import validate


class FstecProfileTests(unittest.TestCase):
    def docs(self):
        return merge.generate(*fixture(), {})

    def assert_pass(self, doc, profile, **kwargs):
        result = validate(doc, profile, **kwargs)
        self.assertEqual('passed', result['status'], result)

    def test_both_spec_versions_and_all_gost_hash_spellings(self):
        for version in ('1.6', '1.7'):
            for algorithm, length in [('Streebog-256', 64), ('STREEBOG-256', 64),
                                      ('Streebog-512', 128), ('STREEBOG-512', 128)]:
                with self.subTest(version=version, algorithm=algorithm):
                    software, container = self.docs()
                    for doc in (software, container):
                        doc['specVersion'] = version
                        doc['$schema'] = f'http://cyclonedx.org/schema/bom-{version}.schema.json'
                    software['components'][0]['externalReferences'][-1]['hashes'] = [{'alg': algorithm, 'content': 'f' * length}]
                    self.assert_pass(software, 'oss')
                    self.assert_pass(container, 'container')

    def test_hash_extension_does_not_weaken_unrelated_component_hash_fields(self):
        software, _ = self.docs()
        software['components'][0]['hashes'] = [{'alg': 'STREEBOG-256', 'content': 'a' * 64}]
        self.assertEqual('failed', validate(software, 'oss')['status'])

    def test_root_components_optional_for_software_without_components(self):
        software, containers = self.docs()
        for doc in (software, containers):
            doc.pop('components')
            doc.pop('dependencies')
        self.assert_pass(software, 'oss')
        self.assertEqual('failed', validate(containers, 'container')['status'])

    def test_root_components_may_be_empty_without_inventory_evidence(self):
        software, containers = self.docs()
        for doc in (software, containers):
            doc['components'] = []
            doc.pop('dependencies')
        self.assert_pass(software, 'oss')
        self.assert_pass(containers, 'container')

    def test_identical_repeated_properties_are_allowed(self):
        software, containers = self.docs()
        for doc in (software, containers):
            component = doc['components'][0]
            component['properties'].append(copy.deepcopy(component['properties'][-1]))
        self.assert_pass(software, 'oss')
        self.assert_pass(containers, 'container')

    def test_no_maximum_rule_for_container_properties(self):
        _, containers = self.docs()
        for component in containers['components'][0]['components']:
            for prop in component.get('properties', []):
                if prop['name'].startswith('GOST:'):
                    prop['value'] = 'no'
        self.assert_pass(containers, 'container')

    def test_software_can_be_listed_at_container_document_root(self):
        _, doc = self.docs()
        doc['components'].extend(doc['components'][0]['components'])
        doc['components'][0]['components'] = []
        self.assert_pass(doc, 'container')

    def test_image_cannot_be_retyped_as_software_to_bypass_p13(self):
        _, doc = self.docs()
        image = doc['components'][0]
        image['type'] = 'application'
        image['purl'] = 'pkg:generic/image@1'
        self.assertTrue(any(e['rule'] == 'П.13' for e in validate(doc, 'container')['errors']))

    def test_container_software_parent_without_purl_allowed_leaf_requires_it(self):
        _, doc = self.docs()
        parent, child = doc['components'][0]['components']
        doc['components'][0]['components'] = [parent]
        parent['components'] = [child]
        parent.pop('purl')
        self.assert_pass(doc, 'container')
        child.pop('purl')
        self.assertEqual('failed', validate(doc, 'container')['status'])

    def test_product_type_restriction_is_only_in_p11(self):
        software, doc = self.docs()
        software['metadata']['component']['type'] = 'container'
        doc['metadata']['component']['type'] = 'container'
        self.assert_pass(software, 'oss')
        self.assertTrue(any(e['rule'] == 'П.11' for e in validate(doc, 'container')['errors']))

    def test_product_optional_properties_follow_cyclonedx(self):
        software, _ = self.docs()
        software['metadata']['component']['properties'].append({'name': 'vendor:flag'})
        self.assert_pass(software, 'oss')
        software['components'][0]['properties'].append({'name': 'vendor:flag'})
        self.assertEqual('failed', validate(software, 'oss')['status'])

    def test_required_fields_and_version_limits(self):
        for path in [('version',), ('metadata', 'timestamp'), ('metadata', 'component', 'manufacturer', 'name'),
                     ('components', 0, 'version'), ('components', 0, 'properties')]:
            with self.subTest(path=path):
                doc, _ = self.docs()
                node = doc
                for key in path[:-1]:
                    node = node[key]
                del node[path[-1]]
                self.assertEqual('failed', validate(doc, 'oss')['status'])
        doc, _ = self.docs()
        doc['metadata']['component']['version'] = 'a' * 1025
        doc['components'][0]['version'] = 'a' * 1025
        result = validate(doc, 'oss')
        self.assertTrue(any(e['path'] == '/metadata/component/version' for e in result['errors']))
        self.assertTrue(any(e['path'] == '/components/0/version' for e in result['errors']))

    def test_timestamp_and_bad_property_type_do_not_pass(self):
        doc, _ = self.docs()
        doc['metadata']['timestamp'] = 'not-a-date'
        doc['components'][0]['properties'].append({'name': 'GOST:attack_surface', 'value': ['indirect']})
        result = validate(doc, 'oss')
        self.assertTrue(any(e['path'] == '/metadata/timestamp' for e in result['errors']))
        self.assertTrue(any('Property value' in e['message'] for e in result['errors']))

    def test_modified_document_version_must_increment_by_one(self):
        old, _ = self.docs()
        changed = copy.deepcopy(old)
        changed['metadata']['timestamp'] = '2026-12-20T00:00:00Z'
        self.assertEqual('failed', validate(changed, 'oss', previous=old)['status'])
        changed['version'] = old['version'] + 1
        self.assert_pass(changed, 'oss', previous=old)
        changed['version'] += 1
        self.assertEqual('failed', validate(changed, 'oss', previous=old)['status'])

    def test_metadata_matches_supplied_description(self):
        doc, _ = self.docs()
        expected = copy.deepcopy(doc['metadata']['component'])
        doc['metadata']['component']['manufacturer']['name'] = 'Other developer'
        self.assertEqual('failed', validate(doc, 'oss', expected_product=expected)['status'])

    def test_optional_source_languages_accept_canonical_language_outside_list(self):
        doc, _ = self.docs()
        doc['components'][0]['properties'].extend([
            {'name': 'GOST:source_langs', 'value': 'JavaScript'},
            {'name': 'GOST:source_langs', 'value': 'Zig'}])
        self.assert_pass(doc, 'oss')

    def test_multiple_languages_need_separate_properties(self):
        doc, _ = self.docs()
        doc['components'][0]['properties'].append({'name': 'GOST:source_langs', 'value': 'JavaScript, TypeScript'})
        self.assertTrue(any(e['rule'] == 'П.8' for e in validate(doc, 'oss')['errors']))

    def test_distinct_vcs_urls_cannot_silently_merge_source_repositories(self):
        doc, _ = self.docs()
        c = doc['components'][0]
        c['externalReferences'].extend([{'type': 'vcs', 'url': 'https://example.com/repo-a'},
                                        {'type': 'vcs', 'url': 'https://example.com/repo-b'}])
        self.assertEqual('requires_review', validate(doc, 'oss')['status'])
        self.assertEqual('failed', validate(doc, 'oss', evidence={c['purl']: {'single_source_repository': False}})['status'])

    def test_vcs_does_not_exempt_archives_from_gost_hashes(self):
        doc, _ = self.docs()
        refs = doc['components'][0]['externalReferences']
        refs.append({'type': 'vcs', 'url': 'https://example.com/repository'})
        refs[1].pop('hashes')
        self.assertTrue(any(e['rule'] == 'П.6–П.7' for e in validate(doc, 'oss')['errors']))

    def test_gost_hash_length_is_checked_for_every_external_resource(self):
        doc, _ = self.docs()
        doc['components'][0]['externalReferences'].append({
            'type': 'vcs', 'url': 'https://example.com/repository',
            'hashes': [{'alg': 'STREEBOG-512', 'content': 'a' * 64}]})
        self.assertTrue(any(e['rule'] == 'П.7' for e in validate(doc, 'oss')['errors']))

    def test_nested_source_exception_needs_full_source_coverage(self):
        doc, _ = self.docs()
        parent = doc['components'][0]
        child = copy.deepcopy(parent)
        child.update({'purl': 'pkg:npm/child@1.0.0', 'name': 'child', 'bom-ref': 'child'})
        parent['components'] = [child]
        parent['externalReferences'] = []
        self.assertEqual('requires_review', validate(doc, 'oss')['status'])
        self.assert_pass(doc, 'oss', evidence={parent['purl']: {'all_code_in_components': True}})
        result = validate(doc, 'oss', evidence={parent['purl']: {'all_code_in_components': False}})
        self.assertEqual('failed', result['status'])
        parent.pop('externalReferences')
        self.assertEqual('failed', validate(doc, 'oss', evidence={parent['purl']: {'all_code_in_components': True}})['status'])

    def test_proprietary_exception_checks_borrowed_components_not_just_license(self):
        doc, _ = self.docs()
        c = doc['components'][0]
        c['externalReferences'] = []
        c['licenses'] = [{'license': {'name': 'Proprietary'}}]
        self.assertEqual('requires_review', validate(doc, 'oss')['status'])
        facts = {c['purl']: {'closed_source': True, 'borrowed_components_complete': True}}
        self.assert_pass(doc, 'oss', evidence=facts)
        facts[c['purl']]['borrowed_components_complete'] = False
        self.assertEqual('failed', validate(doc, 'oss', evidence=facts)['status'])

    def test_provided_by_requires_all_applicable_conditions(self):
        doc, _ = self.docs()
        c = doc['components'][0]
        c['externalReferences'] = []
        c['properties'].append({'name': 'GOST:provided_by', 'value': 'Named SZI'})
        self.assertEqual('requires_review', validate(doc, 'oss')['status'])
        facts = {c['purl']: {'provided_by': {'name': 'Named SZI', 'certificate_valid': True,
                 'in_operating_environment': True, 'attack_surface': 'yes', 'security_function': 'yes'}}}
        self.assert_pass(doc, 'oss', evidence=facts)
        facts[c['purl']]['provided_by']['certificate_valid'] = False
        self.assertEqual('failed', validate(doc, 'oss', evidence=facts)['status'])

    def test_external_bom_links_are_not_mistaken_for_missing_local_references(self):
        doc, _ = self.docs()
        doc['dependencies'][0]['dependsOn'].append('urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#component')
        self.assert_pass(doc, 'oss')


class ClassificationDefaultsTests(unittest.TestCase):
    row = {'purl': 'pkg:npm/example@1', 'contexts': ['backend-image']}
    defaults = {'GOST:attack_surface': 'indirect', 'GOST:security_function': 'indirect'}

    def test_defaults_fill_both_properties_and_remain_distinguishable(self):
        result, issues = enrich.classify(self.row, {}, self.defaults)
        self.assertEqual(self.defaults, result['properties'])
        self.assertEqual(sorted(self.defaults), result['defaulted_properties'])
        self.assertEqual([], issues)
        self.assertEqual('partial', result['review_status'])

    def test_confirmed_values_are_not_overwritten(self):
        review = {'review_status': 'confirmed', 'contexts': self.row['contexts'],
                  'properties': {'GOST:attack_surface': 'yes', 'GOST:security_function': 'no'},
                  'rationale': 'Reviewed role', 'evidence': ['source/file.ts']}
        result, issues = enrich.classify(self.row, {self.row['purl']: review}, self.defaults)
        self.assertEqual(review['properties'], result['properties'])
        self.assertEqual([], result['defaulted_properties'])
        self.assertEqual([], issues)

    def test_reviewed_security_function_can_combine_with_attack_default(self):
        review = {'review_status': 'confirmed', 'contexts': self.row['contexts'],
                  'properties': {'GOST:security_function': 'no'},
                  'rationale': 'Reviewed role', 'evidence': ['source/file.ts']}
        result, issues = enrich.classify(self.row, {self.row['purl']: review}, self.defaults)
        self.assertEqual({'GOST:attack_surface': 'indirect', 'GOST:security_function': 'no'}, result['properties'])
        self.assertEqual([], issues)
        self.assertEqual('partial', result['review_status'])

    def test_invalid_defaults_fail_before_generation(self):
        with self.assertRaises(ValueError):
            enrich.classify(self.row, {}, {'GOST:attack_surface': 'unknown'})
        with self.assertRaises(ValueError):
            enrich.classify(self.row, {}, {'GOST:security_function': 'unknown'})
        with self.assertRaises(ValueError):
            enrich.classify(self.row, {}, {'GOST:provided_by': 'indirect'})

    def test_reviewed_attack_surface_can_combine_with_security_default(self):
        review = {'review_status': 'confirmed', 'contexts': self.row['contexts'],
                  'properties': {'GOST:attack_surface': 'no'}}
        result, issues = enrich.classify(self.row, {self.row['purl']: review}, self.defaults)
        self.assertEqual({'GOST:attack_surface': 'no', 'GOST:security_function': 'indirect'}, result['properties'])
        self.assertEqual(['GOST:security_function'], result['defaulted_properties'])
        self.assertEqual([], issues)

    def test_defaults_do_not_hide_obsolete_review_context(self):
        review = {'review_status': 'confirmed', 'contexts': ['other-context'],
                  'properties': {'GOST:attack_surface': 'no', 'GOST:security_function': 'no'}}
        result, issues = enrich.classify(self.row, {self.row['purl']: review}, self.defaults)
        self.assertEqual(self.defaults, result['properties'])
        self.assertIn('Package contexts differ from reviewed classification', issues)

    def test_rationale_and_evidence_are_not_additional_required_sbom_fields(self):
        review = {'review_status': 'confirmed', 'contexts': self.row['contexts'],
                  'properties': {'GOST:attack_surface': 'yes', 'GOST:security_function': 'no'}}
        result, issues = enrich.classify(self.row, {self.row['purl']: review}, self.defaults)
        self.assertEqual(review['properties'], result['properties'])
        self.assertEqual([], issues)
