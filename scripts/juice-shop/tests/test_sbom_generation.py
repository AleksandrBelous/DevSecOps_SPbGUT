import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from sbom_validate import validate
from sbom_sources import archive_reference, fields
spec = importlib.util.spec_from_file_location('merge_sbom', SCRIPTS / 'merge-sbom.py')
merge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(merge)


def fixture():
    properties = [{'name': 'GOST:attack_surface', 'value': 'yes'},
                  {'name': 'GOST:security_function', 'value': 'yes'}]
    metadata = {'product': {'type': 'application', 'name': 'Example', 'version': '1.0',
                           'manufacturer': {'name': 'Example developer'},
                           'purl': 'pkg:generic/example@1.0', 'properties': properties},
                'source': {'commit': 'abc'},
                'container': {'type': 'container', 'name': 'example', 'version': '1.0',
                              'description': 'Application server', 'properties': properties,
                              'image': 'example@sha256:' + 'a' * 64}}
    purl = 'pkg:npm/example-lib@1.0.0'
    component = {'type': 'library', 'name': 'example-lib', 'version': '1.0.0', 'purl': purl,
                 'bom-ref': 'original-ref', 'licenses': [{'license': {'id': 'MIT'}}],
                 'properties': [{'name': 'vendor:optional', 'value': 'preserved'}],
                 'externalReferences': [{'type': 'website', 'url': 'https://example.com'}]}
    inventory = [{'metadata': {'component': {'bom-ref': 'raw-root'}, 'tools': {'components': []}},
                  'components': [component], 'dependencies': [{'ref': 'raw-root', 'dependsOn': ['original-ref']}]}]
    enrichment = {'components': [{'name': 'example-lib', 'version': '1.0.0', 'purl': purl,
                                 'contexts': ['backend-image'], 'source_references': [
                                     {'type': 'source-distribution', 'url': 'https://example.com/source.tgz',
                                      'hashes': [{'alg': 'Streebog-256', 'content': 'a' * 64}],
                                      'evidence': {'sha256': 'b' * 64}}],
                                 'classification': {'properties': {p['name']: p['value'] for p in properties}},
                                 'issues': []}]}
    return metadata, inventory, enrichment


class GenerationTests(unittest.TestCase):
    def documents(self):
        return merge.generate(*fixture(), {})

    def test_both_formats_pass_cyclonedx_and_fstec_checks(self):
        software, containers = self.documents()
        self.assertEqual([], validate(software, 'oss')['errors'])
        self.assertEqual([], validate(containers, 'container')['errors'])
        self.assertEqual('container', containers['components'][0]['type'])
        self.assertEqual(2, len(containers['components'][0]['components']))

    def test_optional_cyclonedx_fields_and_dependencies_survive(self):
        software, _ = self.documents()
        c = software['components'][0]
        self.assertEqual('MIT', c['licenses'][0]['license']['id'])
        self.assertIn({'name': 'vendor:optional', 'value': 'preserved'}, c['properties'])
        self.assertIn({'type': 'website', 'url': 'https://example.com'}, c['externalReferences'])
        self.assertNotIn('evidence', c['externalReferences'][-1])
        root = software['metadata']['component']['bom-ref']
        self.assertIn({'ref': root, 'dependsOn': [c['bom-ref']]}, software['dependencies'])

    def test_all_missing_mandatory_fields_are_reported(self):
        software, _ = self.documents()
        del software['metadata']['component']['manufacturer']
        c = software['components'][0]
        del c['version'], c['purl'], c['properties']
        result = validate(software, 'oss')
        messages = '\n'.join(e['message'] for e in result['errors'])
        for field in ['manufacturer', 'version', 'purl', 'properties']:
            self.assertIn(field, messages)

    def test_pending_review_never_becomes_no(self):
        metadata, inventory, enrichment = fixture()
        enrichment['components'][0]['classification'] = None
        software, containers = merge.generate(metadata, inventory, enrichment, {})
        self.assertFalse(any(p['name'].startswith('GOST:') for p in software['components'][0]['properties']))
        self.assertEqual('failed', validate(software, 'oss')['status'])
        self.assertEqual('failed', validate(containers, 'container')['status'])

    def test_archive_requires_gost_digest_even_with_vcs(self):
        software, _ = self.documents()
        refs = software['components'][0]['externalReferences']
        refs[-1]['hashes'] = [{'alg': 'SHA-256', 'content': 'a' * 64}]
        refs.append({'type': 'vcs', 'url': 'https://github.com/example/example'})
        self.assertTrue(any(e['rule'] == 'П.6–П.7' for e in validate(software, 'oss')['errors']))

    def test_container_does_not_require_software_source_references(self):
        _, containers = self.documents()
        for c in containers['components'][0]['components']:
            c.pop('externalReferences', None)
        self.assertEqual([], validate(containers, 'container')['errors'])

    def test_leaf_requires_purl_but_array_has_no_invented_minimum(self):
        _, containers = self.documents()
        del containers['components'][0]['components'][1]['purl']
        self.assertEqual('failed', validate(containers, 'container')['status'])
        containers['components'][0]['components'] = []
        containers.pop('dependencies')
        self.assertEqual([], validate(containers, 'container')['errors'])

    def test_multiple_versions_are_distinct_and_kept_in_both_documents(self):
        metadata, inventory, enrichment = fixture()
        record = copy.deepcopy(enrichment['components'][0])
        record.update(version='2.0.0', purl='pkg:npm/example-lib@2.0.0')
        enrichment['components'].append(record)
        software, containers = merge.generate(metadata, inventory, enrichment, {})
        self.assertEqual({'1.0.0', '2.0.0'}, {c['version'] for c in software['components']})
        self.assertEqual(3, len(containers['components'][0]['components']))
        self.assertEqual([], validate(software, 'oss')['errors'])

    def test_invalid_property_duplicate_reference_and_dangling_edge_fail(self):
        software, _ = self.documents()
        software['components'][0]['properties'].append({'name': 'GOST:attack_surface', 'value': 'unknown'})
        software['components'].append(copy.deepcopy(software['components'][0]))
        software['dependencies'].append({'ref': 'missing', 'dependsOn': []})
        errors = validate(software, 'oss')['errors']
        self.assertTrue(any('Duplicate component' in e['message'] for e in errors))
        self.assertTrue(any('Unresolved' in e['message'] for e in errors))
        self.assertTrue(any('Expected yes, indirect or no' in e['message'] for e in errors))

    def test_corrupt_cached_source_is_rejected_before_hashing(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            url = 'https://nodejs.org/dist/v1/source.tar.xz'
            (cache / (hashlib.sha256(url.encode()).hexdigest() + '.source')).write_bytes(b'corrupt')
            with patch('sbom_sources.subprocess.check_output') as rhash:
                with self.assertRaisesRegex(ValueError, 'checksum mismatch'):
                    archive_reference(url, hashlib.sha256(b'original').hexdigest(), cache, False)
                rhash.assert_not_called()

    def test_debian_epoch_qualifier_matches_dpkg_version(self):
        self.assertEqual(merge.package_key('pkg:deb/debian/zlib1g@1.3?epoch=1'),
                         merge.package_key('pkg:deb/debian/zlib1g@1%3A1.3'))

    def test_unaccounted_image_component_is_rejected(self):
        metadata, _, enrichment = fixture()
        image = {'components': [{'name': 'unexpected', 'version': '1',
                                  'purl': 'pkg:npm/unexpected@1', 'bom-ref': 'unexpected'}]}
        with patch.object(merge, 'read', return_value=[]):
            with self.assertRaisesRegex(ValueError, 'not accounted for'):
                merge.image_coverage(image, enrichment['components'], Path('unused'), metadata)

    def test_contained_example_manifest_maps_to_actual_parent(self):
        metadata, _, enrichment = fixture()
        image = {'components': [{'name': 'example-fixture', 'version': '0.0.0',
                                 'purl': 'pkg:npm/example-fixture@0.0.0', 'bom-ref': 'fixture',
                                 'properties': [{'name': 'aquasecurity:trivy:FilePath',
                                                 'value': 'juice-shop/node_modules/example-lib/test/a/package.json'}]}]}
        installed = [{'path': '/juice-shop/node_modules/example-lib', 'name': 'example-lib', 'version': '1.0.0'}]
        with patch.object(merge, 'read', return_value=installed):
            aliases, coverage = merge.image_coverage(image, enrichment['components'], Path('unused'), metadata)
        self.assertEqual('pkg:npm/example-lib@1.0.0', aliases['fixture'])
        self.assertEqual(1, len(coverage))

    def test_debian_continuation_fields(self):
        result = fields('Source: example\nVersion: 1\nChecksums-Sha256:\n abc 5 a.tar.xz\n def 8 b.tar.xz\n')
        self.assertEqual(['abc 5 a.tar.xz', 'def 8 b.tar.xz'], result['Checksums-Sha256'].strip().splitlines())

    def test_generation_failure_creates_validation_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with patch.object(merge, 'input_inventories', side_effect=ValueError('broken input')):
                self.assertEqual(1, merge.main(directory))
            result = json.loads((directory / 'validation.json').read_text())
            self.assertEqual('failed', result['status'])
            self.assertEqual('broken input', result['errors'][0]['message'])


if __name__ == '__main__':
    unittest.main()
