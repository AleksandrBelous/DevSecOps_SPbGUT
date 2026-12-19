import copy
import importlib.util
import io
import json
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock

SCRIPT = Path(__file__).resolve().parents[1] / 'ensure-tests.py'
spec = importlib.util.spec_from_file_location('ensure_tests', SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
CONFIG = SCRIPT.parents[2] / 'config/defectdojo.json'


class FakeAPI:
    def __init__(self, reports):
        names = sorted({r['scan_type'] for r in reports})
        self.types = [{'id': i + 1, 'name': name} for i, name in enumerate(names)]
        self.products = {1: {'name': 'Juice Shop'}, 2: {'name': 'WebGoat'}}
        self.tests = []
        for r in reports:
            if r['test'] <= 8:
                self.tests.append({'id': r['test'], 'engagement': r['engagement'],
                                   'title': r['title'], 'test_type': self.type_id(r['scan_type'])})
        self.next_id = 101
        self.created = []
        self.fail_after_create = False

    def type_id(self, name):
        return next(t['id'] for t in self.types if t['name'] == name)

    def listing(self, endpoint, **filters):
        if endpoint == 'test_types/':
            return copy.deepcopy(self.types)
        return copy.deepcopy([t for t in self.tests if t['engagement'] == filters['engagement']])

    def request(self, endpoint, payload=None):
        if payload is not None:
            assert endpoint == 'tests/'
            result = {**payload, 'id': self.next_id}
            self.next_id += 1
            self.tests.append(result)
            self.created.append(copy.deepcopy(result))
            if self.fail_after_create:
                self.fail_after_create = False
                raise RuntimeError('Connection lost after server committed Test')
            return copy.deepcopy(result)
        kind, identifier = endpoint.strip('/').split('/')
        if kind == 'engagements':
            return {'id': int(identifier), 'product': int(identifier)}
        return self.products[int(identifier)]


class EnsureTests(unittest.TestCase):
    def setUp(self):
        self.reports = json.loads(CONFIG.read_text())
        self.api = FakeAPI(self.reports)
        self.output = io.StringIO()
        self.redirect = redirect_stdout(self.output)
        self.redirect.__enter__()
        self.addCleanup(self.redirect.__exit__, None, None, None)

    def test_missing_four_created_actual_ids_saved_and_rerun_is_idempotent(self):
        original_tests = copy.deepcopy(self.api.tests)
        updated, created = module.ensure_tests(self.api, self.reports)
        self.assertEqual(4, created)
        self.assertEqual([101, 102, 103, 104], [r['test'] for r in updated[-4:]])
        self.assertEqual(original_tests, self.api.tests[:8])
        for old, new in zip(self.reports, updated):
            self.assertEqual({k: v for k, v in old.items() if k != 'test'},
                             {k: v for k, v in new.items() if k != 'test'})
        again, created = module.ensure_tests(self.api, self.reports)
        self.assertEqual(updated, again)
        self.assertEqual(0, created)
        self.assertEqual(12, len(self.api.tests))

    def test_wrong_type_rejected_before_any_creation(self):
        # A conflict at the END of config must prevent earlier missing Tests being created.
        r = self.reports[-1]
        self.api.tests.append({'id': 90, 'engagement': r['engagement'],
                               'title': r['title'], 'test_type': self.api.type_id('ZAP Scan')})
        with self.assertRaisesRegex(ValueError, 'Wrong Test'):
            module.ensure_tests(self.api, self.reports)
        self.assertFalse(self.api.created)

    def test_ambiguous_titles_rejected_even_with_known_id(self):
        duplicate = dict(self.api.tests[0], id=99)
        self.api.tests.append(duplicate)
        with self.assertRaisesRegex(ValueError, 'Ambiguous Tests'):
            module.ensure_tests(self.api, self.reports)
        self.assertFalse(self.api.created)

    def test_wrong_engagement_product_rejected(self):
        self.api.products[2]['name'] = 'Unrelated product'
        with self.assertRaisesRegex(ValueError, 'another product'):
            module.ensure_tests(self.api, self.reports)
        self.assertFalse(self.api.created)

    def test_dry_run_does_not_write(self):
        updated, created = module.ensure_tests(self.api, self.reports, dry_run=True)
        self.assertEqual(0, created)
        self.assertEqual(self.reports, updated)
        self.assertEqual(4, self.output.getvalue().count('WOULD CREATE:'))
        self.assertFalse(self.api.created)

    def test_interrupted_post_recovers_without_duplicate(self):
        self.api.fail_after_create = True
        with self.assertRaises(RuntimeError):
            module.ensure_tests(self.api, self.reports)
        updated, created = module.ensure_tests(self.api, self.reports)
        self.assertEqual(3, created)
        self.assertEqual([101, 102, 103, 104], [r['test'] for r in updated[-4:]])
        self.assertEqual(12, len(self.api.tests))

    def test_duplicate_config_and_missing_parser_fail_before_post(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            module.ensure_tests(self.api, self.reports + [self.reports[0]])
        self.api.types = []
        with self.assertRaisesRegex(ValueError, 'Test Type'):
            module.ensure_tests(self.api, self.reports)
        self.assertFalse(self.api.created)

    def test_config_save_preserves_noop_and_rejects_concurrent_edit(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'config.json'
            original = json.dumps(self.reports, indent=4) + '\n'
            path.write_text(original)
            self.assertFalse(module.save_config(path, original, self.reports))
            self.assertEqual(original, path.read_text())
            updated, _ = module.ensure_tests(self.api, self.reports)
            self.assertTrue(module.save_config(path, original, updated))
            self.assertEqual(updated, json.loads(path.read_text()))
            with self.assertRaisesRegex(ValueError, 'changed during'):
                module.save_config(path, original, self.reports)
            self.assertEqual(updated, json.loads(path.read_text()))


class APITransport(unittest.TestCase):
    def test_pagination_keeps_filters_and_does_not_follow_remote_next_url(self):
        api = module.DojoAPI('http://localhost:8082', 'sensitive-token')
        api.request = Mock(side_effect=[{'results': [{'id': 1}], 'next': 'http://other-host/'},
                                       {'results': [{'id': 2}], 'next': None}])
        self.assertEqual([{'id': 1}, {'id': 2}], api.listing('tests/', engagement=2))
        self.assertEqual('tests/?engagement=2&limit=100&offset=1', api.request.call_args.args[0])

    def test_http_failure_does_not_expose_token_or_response_body(self):
        api = module.DojoAPI('http://localhost:8082', 'sensitive-token')
        api.opener = Mock()
        api.opener.open.side_effect = urllib.error.HTTPError(
            'http://localhost:8082/api/v2/tests/', 403, 'error', {}, io.BytesIO(b'sensitive-token'))
        with self.assertRaisesRegex(RuntimeError, 'HTTP 403') as caught:
            api.request('tests/')
        self.assertNotIn('sensitive-token', str(caught.exception))

    def test_redirects_disabled(self):
        self.assertIsNone(module.NoRedirect().redirect_request(None, None, 302, '', {}, 'http://other-host'))


if __name__ == '__main__':
    unittest.main()
