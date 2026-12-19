"""Prepare version-specific component provenance and reviewed GOST properties."""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import tarfile
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def package_root(path):
    matches = list(re.finditer(r'(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)', path))
    return path[:matches[-1].end()] if matches else None


def collect(inputs, metadata):
    manifest = read(inputs / 'inputs-manifest.json')
    required = {'backend.cdx.json', 'frontend.cdx.json', 'browser-stats.json',
                'installed-packages.json', 'dpkg-status.json', 'runtime-components.json'}
    if set(manifest['sha256']) != required:
        raise ValueError('Incomplete collected input manifest')
    if (manifest['image'] != metadata['container']['image']
            or manifest['source_commit'] != metadata['source']['commit']):
        raise ValueError('Collected inputs are for another image or source revision')
    for name, digest in manifest['sha256'].items():
        if Path(name).name != name:
            raise ValueError('Invalid input filename')
        if hashlib.sha256((inputs / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Collected input checksum mismatch: {name}')
    source = Path(metadata['source']['path'])
    locks = {'backend': read(source / 'package-lock.json')['packages'],
             'frontend': read(source / 'frontend/package-lock.json')['packages']}
    for item in metadata['inventory_sources']:
        if 'source_path' in item:
            actual = hashlib.sha256(Path(item['source_path']).read_bytes()).hexdigest()
            if actual != item['sha256']:
                raise ValueError(f"Changed source input: {item['source_path']}")
    for name, id_ in [('backend.cdx.json', 'backend-build-bom'),
                      ('frontend.cdx.json', 'frontend-build-bom'),
                      ('browser-stats.json', 'frontend-build-stats')]:
        expected = next(x['sha256'] for x in metadata['inventory_sources'] if x['id'] == id_)
        if hashlib.sha256((inputs / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f'Changed image input: {name}')
    records = {}

    def add(name, version, context, location, package, lock):
        purl = 'pkg:npm/' + urllib.parse.quote(name, safe='/') + '@' + version
        r = records.setdefault(purl, {'purl': purl, 'name': name, 'version': version,
                                     'contexts': [], 'locations': [], 'descriptions': [],
                                     'repositories': [], 'archives': []})
        for key, value in [('contexts', context), ('locations', location),
                           ('descriptions', package.get('description')),
                           ('repositories', package.get('repository'))]:
            if value and value not in r[key]:
                r[key].append(value)
        if lock:
            archive = {k: lock[k] for k in ('resolved', 'integrity') if k in lock}
            if archive and archive not in r['archives']:
                r['archives'].append(archive)

    for p in read(inputs / 'installed-packages.json'):
        location = p['path'].removeprefix('/juice-shop/')
        lock = locks['backend'].get(location, {})
        if lock.get('version') != p['version']:
            raise ValueError(f'Installed package/lock mismatch: {location}')
        add(p['name'], p['version'], 'backend-image', p['path'], p, lock)

    stats = read(inputs / 'browser-stats.json')
    emitted = {p for output in stats['outputs'].values()
               for p, detail in output.get('inputs', {}).items()
               if detail.get('bytesInOutput', 0) > 0 and not p.startswith('(disabled):')}
    frontend_metadata = {}
    for c in read(inputs / 'frontend.cdx.json')['components']:
        if not c.get('version'):
            continue
        name = (c.get('group', '') + '/' if c.get('group') else '') + c['name']
        vcs = [r['url'] for r in c.get('externalReferences', []) if r['type'] == 'vcs']
        frontend_metadata[(name, c['version'])] = {
            'description': c.get('description'), 'repository': vcs[0] if vcs else None}
    for root in sorted({package_root(p) for p in emitted} - {None}):
        lock = (locks['backend'].get(root[3:]) if root.startswith('../')
                else locks['frontend'].get(root))
        if not lock or not lock.get('version'):
            raise ValueError(f'Frontend output package missing from lock: {root}')
        name = lock.get('name') or root.rsplit('node_modules/', 1)[-1]
        add(name, lock['version'], 'frontend-bundle', root,
            frontend_metadata.get((name, lock['version']), {}), lock)
    return sorted(records.values(), key=lambda x: x['purl'])


def verify_sri(data, integrity):
    supported = []
    for token in integrity.split():
        algorithm, value = token.split('-', 1)
        if algorithm in ('sha256', 'sha384', 'sha512', 'sha1'):
            supported.append((algorithm, value.split('?', 1)[0]))
    if not supported:
        raise ValueError('No supported source integrity digest')
    rank = {'sha1': 1, 'sha256': 2, 'sha384': 3, 'sha512': 4}
    strongest = max(rank[a] for a, _ in supported)
    if not any(base64.b64encode(hashlib.new(a, data).digest()).decode() == v
               for a, v in supported if rank[a] == strongest):
        raise ValueError('Source archive does not match lock integrity')


def fetch_archive(record, archive, cache, download):
    url = archive.get('resolved', '')
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname != 'registry.npmjs.org':
        raise ValueError('Source archive is not a pinned HTTPS npm registry URL')
    if not archive.get('integrity'):
        raise ValueError('Source archive has no lock integrity')
    path = cache / (hashlib.sha256(url.encode()).hexdigest() + '.tgz')
    if not path.exists():
        if not download:
            raise ValueError('Archive is not cached; rerun with --download')
        req = urllib.request.Request(url, headers={'User-Agent': 'DevSecOps-SBOM/1.0'})
        with urllib.request.urlopen(req, timeout=45) as response:
            final = urllib.parse.urlsplit(response.url)
            if final.scheme != 'https' or final.hostname != 'registry.npmjs.org':
                raise ValueError('Unexpected archive redirect')
            data = response.read(100 * 1024 * 1024 + 1)
        if len(data) > 100 * 1024 * 1024:
            raise ValueError('Archive exceeds size limit')
        verify_sri(data, archive['integrity'])
        path.write_bytes(data)
    else:
        data = path.read_bytes()
        verify_sri(data, archive['integrity'])
    with tarfile.open(path) as tar:
        candidates = [m for m in tar.getmembers() if m.isfile()
                      and m.name.lstrip('./').endswith('/package.json')
                      and len(m.name.lstrip('./').split('/')) == 2]
        if len(candidates) != 1 or candidates[0].size > 1024 * 1024:
            raise ValueError('Missing or invalid source package.json')
        package = json.load(tar.extractfile(candidates[0]))
    if (package.get('name'), package.get('version')) != (record['name'], record['version']):
        raise ValueError('Archive package identity differs from inventory')
    digest = subprocess.check_output(
        ['rhash', '--gost12-256', '--one-hash', str(path)], text=True).strip().lower()
    if not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('Invalid RHash output')
    return {'type': 'source-distribution', 'url': url,
            'hashes': [{'alg': 'Streebog-256', 'content': digest}],
            'evidence': {'integrity': archive['integrity'],
                         'integrity_source': archive.get('integrity_source', 'package-lock.json'),
                         'sha256': hashlib.sha256(data).hexdigest(),
                         'package_repository': package.get('repository'),
                         'package_name': package['name'], 'package_version': package['version']}}


def provenance(record, cache, download):
    refs, errors = [], []
    archives = record['archives']
    if not archives:
        url = ('https://registry.npmjs.org/' + urllib.parse.quote(record['name'], safe='')
               + '/' + urllib.parse.quote(record['version'], safe=''))
        path = cache / (hashlib.sha256(url.encode()).hexdigest() + '.json')
        try:
            if not path.exists():
                if not download:
                    raise ValueError('Registry metadata is not cached; rerun with --download')
                with urllib.request.urlopen(url, timeout=45) as response:
                    data = response.read(5 * 1024 * 1024 + 1)
                if len(data) > 5 * 1024 * 1024:
                    raise ValueError('Registry metadata exceeds size limit')
                path.write_bytes(data)
            package = read(path)
            if (package.get('name'), package.get('version')) != (record['name'], record['version']):
                raise ValueError('Registry identity differs from inventory')
            dist = package['dist']
            integrity = dist.get('integrity')
            if not integrity and dist.get('shasum'):
                integrity = 'sha1-' + base64.b64encode(bytes.fromhex(dist['shasum'])).decode()
            archives = [{'resolved': dist['tarball'], 'integrity': integrity,
                         'integrity_source': url}]
        except Exception as error:
            errors.append(f'Registry: {error}')
    for archive in archives:
        try:
            refs.append(fetch_archive(record, archive, cache, download))
        except Exception as error:
            errors.append(str(error))
    if not refs and not errors:
        errors.append('Source archive verification has not been performed')
    return refs, errors


def classify(record, reviews, defaults=None):
    defaults = defaults or {}
    if (set(defaults) - {'GOST:attack_surface', 'GOST:security_function'}
            or any(v not in ('yes', 'indirect', 'no') for v in defaults.values())):
        raise ValueError('Invalid classification_defaults configuration')
    review = reviews.get(record['purl'])
    errors, confirmed = [], None
    if review:
        if review.get('review_status') != 'confirmed':
            errors.append('Component role requires review; proposed GOST values are not applied')
        elif sorted(review.get('contexts', [])) != sorted(record['contexts']):
            errors.append('Package contexts differ from reviewed classification')
        else:
            values = review.get('properties', {})
            if not isinstance(values, dict) or not values or set(values) - {'GOST:attack_surface', 'GOST:security_function'}:
                errors.append('Invalid reviewed GOST properties')
            elif not all(v in ('yes', 'indirect', 'no') for v in values.values()):
                errors.append('Invalid reviewed GOST value')
            else:
                confirmed = review
    values = dict(defaults)
    if confirmed:
        values.update(confirmed['properties'])
    defaulted = sorted(set(defaults) - set(confirmed['properties'] if confirmed else {}))
    missing = sorted({'GOST:attack_surface', 'GOST:security_function'} - set(values))
    errors.extend('Missing ' + name for name in missing)
    if not values:
        return None, errors
    result = dict(confirmed or {})
    result.update(properties=values, defaulted_properties=defaulted,
                  review_status='confirmed' if confirmed and not missing and not defaulted else 'partial')
    return result, errors


def enrich(inputs, output, cache, download=False):
    metadata = read('config/sbom/juice-shop.json')
    records = collect(inputs, metadata)
    reviews = {r['purl']: r for r in metadata['reviews']}
    if len(reviews) != len(metadata['reviews']):
        raise ValueError('Duplicate review PURL')
    defaults = metadata.get('classification_defaults', {})
    # Validate defaults even if every current component has an individual review.
    classify({'purl': '', 'contexts': []}, {}, defaults)
    cache.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=6) as pool:
        tasks = {pool.submit(provenance, r, cache, download): r for r in records}
        for i, future in enumerate(as_completed(tasks), 1):
            record = tasks[future]
            record['source_references'], source_errors = future.result()
            record['classification'], review_errors = classify(record, reviews, defaults)
            record['source_errors'] = source_errors
            record['issues'] = source_errors + review_errors
            if i % 100 == 0:
                print(f'Processed {i}/{len(records)} npm packages', flush=True)
    from sbom_sources import additional_components
    extra = additional_components(inputs, metadata, cache, download)
    for record in extra:
        record['classification'], errors = classify(record, reviews, defaults)
        record['issues'].extend(errors)
    all_records = records + extra
    if len({r['purl'] for r in all_records}) != len(all_records):
        raise ValueError('Duplicate component PURL in enrichment catalogue')
    summary = {'npm_components': len(records), 'additional_components': len(extra),
               'total_components': len(all_records),
               'provenance_verified': sum(bool(r['source_references']) and not r.get('source_errors') for r in all_records),
               'classified': sum(bool(r['classification']) and r['classification']['review_status'] == 'confirmed' for r in all_records),
               'defaulted_attack_surface': sum(bool(r['classification']) and 'GOST:attack_surface' in r['classification'].get('defaulted_properties', []) for r in all_records),
               'defaulted_security_function': sum(bool(r['classification']) and 'GOST:security_function' in r['classification'].get('defaulted_properties', []) for r in all_records),
               'with_issues': sum(bool(r['issues']) for r in all_records)}
    result = {'source_commit': metadata['source']['commit'],
              'image': metadata['container']['image'],
              'summary': summary, 'components': all_records}
    write(output, result)
    print(json.dumps(summary), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, default=Path('.local/reports/sbom/enrichment-inputs'))
    parser.add_argument('--output', type=Path, default=Path('.local/reports/sbom/enrichment.json'))
    parser.add_argument('--cache', type=Path, default=Path('.local/cache/sbom-sources'))
    parser.add_argument('--download', action='store_true')
    args = parser.parse_args()
    result = enrich(args.inputs, args.output, args.cache, args.download)
    return 1 if result['summary']['with_issues'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
