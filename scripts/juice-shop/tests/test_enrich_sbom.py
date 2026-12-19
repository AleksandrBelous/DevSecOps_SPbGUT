import base64
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('enrich_sbom', Path(__file__).parents[1] / 'enrich-sbom.py')
enrich = importlib.util.module_from_spec(spec)
spec.loader.exec_module(enrich)


class EnrichmentTests(unittest.TestCase):
    def test_pending_values_cannot_be_applied(self):
        row = {'purl': 'pkg:npm/example@1.0.0', 'contexts': ['frontend-bundle']}
        candidate = {'review_status': 'requires_review',
                     'proposed_properties': {'GOST:attack_surface': 'no', 'GOST:security_function': 'no'}}
        result, errors = enrich.classify(row, {row['purl']: candidate})
        self.assertIsNone(result)
        self.assertTrue(errors)

    def test_context_change_invalidates_review(self):
        row = {'purl': 'pkg:npm/example@1.0.0', 'contexts': ['frontend-bundle', 'backend-image']}
        review = {'review_status': 'confirmed', 'contexts': ['frontend-bundle']}
        result, errors = enrich.classify(row, {row['purl']: review})
        self.assertIsNone(result)
        self.assertTrue(errors)

    def test_review_for_other_version_is_not_reused(self):
        row = {'purl': 'pkg:npm/example@2.0.0', 'contexts': ['backend-image']}
        result, errors = enrich.classify(row, {'pkg:npm/example@1.0.0': {'review_status': 'confirmed'}})
        self.assertIsNone(result)
        self.assertTrue(errors)

    def test_invalid_review_reports_issue_without_interrupting_other_components(self):
        row = {'purl': 'pkg:npm/example@1.0.0', 'contexts': ['backend-image']}
        review = {'review_status': 'confirmed', 'contexts': row['contexts'],
                  'properties': {'GOST:attack_surface': 'unknown', 'GOST:security_function': 'no'}}
        result, errors = enrich.classify(row, {row['purl']: review})
        self.assertIsNone(result)
        self.assertIn('Invalid reviewed GOST value', errors)

    def test_corrupt_archive_fails_integrity(self):
        data = b'original'
        sri = 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode()
        enrich.verify_sri(data, sri)
        with self.assertRaises(ValueError):
            enrich.verify_sri(b'changed', sri)

    def test_weaker_digest_cannot_override_stronger_mismatch(self):
        data = b'archive'
        sri = ('sha1-' + base64.b64encode(hashlib.sha1(data).digest()).decode()
               + ' sha512-' + base64.b64encode(hashlib.sha512(b'other').digest()).decode())
        with self.assertRaises(ValueError):
            enrich.verify_sri(data, sri)

    def test_wrong_package_in_valid_archive_is_rejected(self):
        url = 'https://registry.npmjs.org/example/-/example-1.0.0.tgz'
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w:gz') as tar:
            data = json.dumps({'name': 'different-package', 'version': '1.0.0'}).encode()
            entry = tarfile.TarInfo('package/package.json')
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
        archive = out.getvalue()
        sri = 'sha512-' + base64.b64encode(hashlib.sha512(archive).digest()).decode()
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp)
            (cache / (hashlib.sha256(url.encode()).hexdigest() + '.tgz')).write_bytes(archive)
            with self.assertRaisesRegex(ValueError, 'identity'):
                enrich.fetch_archive({'name': 'example', 'version': '1.0.0'},
                                     {'resolved': url, 'integrity': sri}, cache, False)

    def test_cache_miss_does_not_use_network_without_download(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(enrich.urllib.request, 'urlopen') as network:
            refs, errors = enrich.provenance({'name': 'example', 'version': '1.0.0', 'archives': []},
                                            Path(temp), False)
            self.assertEqual([], refs)
            self.assertTrue(errors)
            network.assert_not_called()

    def test_nested_and_scoped_package_location(self):
        self.assertEqual('node_modules/a/node_modules/@scope/b',
                         enrich.package_root('node_modules/a/node_modules/@scope/b/dist/index.js'))


if __name__ == '__main__':
    unittest.main()
