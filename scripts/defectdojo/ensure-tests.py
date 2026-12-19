"""Create missing DefectDojo Tests and reconcile their IDs with import config.

Uses API v2, never modifies existing Tests or findings. Run on the host with
Python 3; DOJO_API_TOKEN is read from the environment or a hidden prompt.
"""

import argparse
import fcntl
import getpass
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Do not forward the API token to another endpoint or host.
        return None


class DojoAPI:
    def __init__(self, url, token):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError('Invalid DOJO_URL; expected an HTTP(S) URL without credentials')
        if not token.strip():
            raise ValueError('Empty DOJO_API_TOKEN')
        self.base = url.rstrip('/') + '/api/v2/'
        self.token = token.strip()
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(self, endpoint, payload=None):
        headers = {'Authorization': 'Token ' + self.token, 'Accept': 'application/json'}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(self.base + endpoint, data=data, headers=headers)
        try:
            with self.opener.open(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            error.close()
            raise RuntimeError(f'DefectDojo {request.get_method()} {endpoint}: HTTP {error.code}') from None
        except (urllib.error.URLError, TimeoutError):
            # A failed POST may have reached the server: never retry it blindly.
            raise RuntimeError(f'DefectDojo {request.get_method()} {endpoint}: connection failed; '
                               'rerun the script to check server state') from None

    def listing(self, endpoint, **filters):
        result, offset = [], 0
        while True:
            query = urllib.parse.urlencode({**filters, 'limit': 100, 'offset': offset})
            page = self.request(endpoint + '?' + query)
            if not isinstance(page, dict) or not isinstance(page.get('results'), list):
                raise ValueError('Invalid paginated response: ' + endpoint)
            result.extend(page['results'])
            if not page.get('next'):
                return result
            if not page['results']:
                raise ValueError('Empty page with next link: ' + endpoint)
            # Rebuild the query locally; do not send credentials to a next-link URL.
            offset += len(page['results'])


def positive_id(value):
    return type(value) is int and value > 0


def check_test(test, item, type_id):
    if (not isinstance(test, dict) or not positive_id(test.get('id'))
            or test.get('engagement') != item['engagement']
            or test.get('title') != item['title'] or test.get('test_type') != type_id):
        raise ValueError(f'Wrong Test destination/type: {item["product"]} / {item["title"]}')


def matching_test(tests, item, type_id):
    matches = [t for t in tests if t.get('title') == item['title']
               and t.get('engagement') == item['engagement']]
    if len(matches) > 1:
        raise ValueError(f'Ambiguous Tests: Engagement {item["engagement"]} / {item["title"]}')
    if matches:
        check_test(matches[0], item, type_id)
        return matches[0]
    return None


def ensure_tests(api, reports, *, dry_run=False):
    if not isinstance(reports, list) or not reports:
        raise ValueError('Expected a non-empty list in config/defectdojo.json')
    keys, report_paths = set(), set()
    for item in reports:
        if not isinstance(item, dict) or any(not isinstance(item.get(k), str) or not item[k].strip()
                                           for k in ('product', 'title', 'scan_type', 'report')):
            raise ValueError('Invalid import configuration entry')
        if not positive_id(item.get('engagement')):
            raise ValueError('Invalid Engagement ID')
        key = (item['engagement'], item['title'])
        if key in keys or item['report'] in report_paths:
            raise ValueError('Duplicate destination or report in import configuration')
        keys.add(key)
        report_paths.add(item['report'])

    # Resolve and validate ALL destinations before the first POST.
    types = api.listing('test_types/')
    engagements, products, tests = {}, {}, {}
    plan = []
    for item in reports:
        eid = item['engagement']
        if eid not in engagements:
            engagements[eid] = api.request(f'engagements/{eid}/')
        engagement = engagements[eid]
        pid = engagement['product']
        if pid not in products:
            products[pid] = api.request(f'products/{pid}/')
        if products[pid]['name'] != item['product']:
            raise ValueError(f'Engagement {eid} belongs to another product; config unchanged')
        candidates = [t for t in types if t.get('name') == item['scan_type']]
        if len(candidates) != 1 or not positive_id(candidates[0].get('id')):
            raise ValueError('Missing or ambiguous Test Type: ' + item['scan_type'])
        type_id = candidates[0]['id']
        if eid not in tests:
            tests[eid] = api.listing('tests/', engagement=eid)
        found = matching_test(tests[eid], item, type_id)
        plan.append((item, type_id, found))

    updated, created = [], 0
    for item, type_id, found in plan:
        entry = dict(item)
        label = f'{item["product"]} / Engagement {item["engagement"]} / {item["title"]}'
        if found is None and not dry_run:
            # Recheck just before creation, including after an interrupted previous run.
            found = matching_test(api.listing('tests/', engagement=item['engagement']), item, type_id)
            if found is None:
                now = datetime.now(timezone.utc).isoformat()
                found = api.request('tests/', {
                    'engagement': item['engagement'], 'title': item['title'],
                    'test_type': type_id, 'target_start': now, 'target_end': now,
                })
                check_test(found, item, type_id)
                created += 1
                print(f'CREATED: {label} -> Test {found["id"]}', flush=True)
        elif found is None:
            print(f'WOULD CREATE: {label}', flush=True)
        else:
            print(f'EXISTS: {label} -> Test {found["id"]}', flush=True)
        if found is not None:
            check_test(found, item, type_id)
            entry['test'] = found['id']
        updated.append(entry)

    if not dry_run:
        # Refuse to write a mapping if concurrent external changes made it ambiguous.
        for eid in engagements:
            current = api.listing('tests/', engagement=eid)
            for entry, (_, type_id, _) in zip(updated, plan):
                if entry['engagement'] == eid:
                    found = matching_test(current, entry, type_id)
                    if found is None or found['id'] != entry['test']:
                        raise ValueError('Tests changed during synchronization; rerun to reconcile')
    return updated, created


def save_config(path, original, reports):
    if path.read_text() != original:
        raise ValueError('Import configuration changed during synchronization; rerun')
    if json.loads(original) == reports:
        return False
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, prefix=path.name + '.',
                                         suffix='.tmp', delete=False) as output:
            temporary = Path(output.name)
            output.write(json.dumps(reports, ensure_ascii=False, indent=2) + '\n')
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(path.stat().st_mode & 0o777)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', default=os.environ.get('DOJO_URL', 'http://localhost:8082'))
    parser.add_argument('--config', type=Path, default=ROOT / 'config/defectdojo.json')
    parser.add_argument('--dry-run', action='store_true', help='Show missing Tests without creating or saving')
    args = parser.parse_args()
    lock_path = ROOT / '.local/locks/defectdojo-tests.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another ensure-tests process is running for this checkout') from None
        original = args.config.read_text()
        token = os.environ.get('DOJO_API_TOKEN') or getpass.getpass('DefectDojo API v2 token: ')
        reports, created = ensure_tests(DojoAPI(args.url, token), json.loads(original), dry_run=args.dry_run)
        if args.dry_run:
            print('Dry run complete; Dojo and configuration unchanged.')
            return
        changed = save_config(args.config, original, reports)
        print(f'Ready: {len(reports)} Tests; created {created}; '
              f'config {"updated" if changed else "unchanged"}.')
        if changed:
            print('Review config/defectdojo.json, commit it and push to laptop GitLab before starting a new pipeline.')
        else:
            print('You can retry the failed defectdojo-import job.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, RuntimeError, KeyError, EOFError) as error:
        print(f'Test synchronization failed: {error}', file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print('Test synchronization interrupted; rerun to reconcile.', file=sys.stderr)
        sys.exit(130)
