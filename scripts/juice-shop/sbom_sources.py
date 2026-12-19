"""Discover non-npm components and verify their version-specific source archives."""
import copy
import hashlib
import json
import re
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path


def fetch(url, cache, download, limit=300 * 1024 * 1024):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in {
            'nodejs.org', 'deb.debian.org', 'www.sqlite.org'}:
        raise ValueError('Unexpected source host: ' + url)
    path = cache / (hashlib.sha256(url.encode()).hexdigest() + '.source')
    if not path.exists():
        if not download:
            raise ValueError('Source is not cached: ' + url)
        temporary = path.with_suffix('.part')
        try:
            with urllib.request.urlopen(url, timeout=60) as response, temporary.open('wb') as output:
                final = urllib.parse.urlsplit(response.url)
                if final.scheme != 'https' or final.hostname != parsed.hostname:
                    raise ValueError('Unexpected source redirect: ' + response.url)
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise ValueError('Source exceeds size limit: ' + url)
                    output.write(chunk)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)
    return path


def archive_reference(url, sha256, cache, download, checksum_source=None):
    path = fetch(url, cache, download)
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != sha256:
        raise ValueError('Source checksum mismatch: ' + url)
    digest = subprocess.check_output(['rhash', '--gost12-256', '--one-hash', str(path)], text=True).strip()
    if not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('Invalid RHash output')
    evidence = {'sha256': actual}
    if checksum_source:
        evidence['checksum_source'] = checksum_source
    return {'type': 'source-distribution', 'url': url,
            'hashes': [{'alg': 'Streebog-256', 'content': digest}], 'evidence': evidence}


def fields(text):
    result = {}
    key = None
    for line in text.splitlines():
        if line.startswith((' ', '\t')) and key:
            result[key] += '\n' + line.strip()
        elif ':' in line:
            key, value = line.split(':', 1)
            result[key] = value.strip()
        else:
            key = None
    return result


def debian_sources(name, version, cache, download):
    base = 'https://deb.debian.org/debian/pool/main/'
    base += (name[:4] if name.startswith('lib') else name[0]) + '/' + name + '/'
    url = base + name + '_' + version.split(':')[-1] + '.dsc'
    document = fields(fetch(url, cache, download, 1024 * 1024).read_text())
    if document.get('Source') != name or document.get('Version') != version:
        raise ValueError('Debian source identity mismatch: ' + url)
    refs = []
    for line in document['Checksums-Sha256'].splitlines():
        if not line.strip():
            continue
        digest, size, filename = line.split()
        if Path(filename).name != filename or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('Invalid Debian archive descriptor')
        if filename.endswith('.asc'):
            continue
        refs.append(archive_reference(base + filename, digest, cache, download, url))
    if not refs:
        raise ValueError('No source archives in ' + url)
    return refs


def additional_components(inputs, metadata, cache, download):
    read = lambda name: json.loads((inputs / name).read_text())
    records = []

    def add(name, version, purl, context, refs, errors=(), **extra):
        records.append({'name': name, 'version': version, 'purl': purl, 'contexts': [context],
                        'source_references': copy.deepcopy(refs), 'issues': list(errors),
                        'source_errors': list(errors), **extra})

    sources = {}
    for raw in read('dpkg-status.json'):
        f = fields(raw['content'])
        name, version = f['Package'], f['Version']
        source = re.fullmatch(r'([^ ()]+)(?: \(([^()]+)\))?', f.get('Source', name))
        if not source:
            raise ValueError('Invalid Debian source field: ' + name)
        key = source[1], source[2] or version
        if key not in sources:
            try:
                sources[key] = debian_sources(*key, cache, download), []
            except Exception as error:
                sources[key] = [], [str(error)]
        purl = ('pkg:deb/debian/' + name + '@' + urllib.parse.quote(version, safe='')
                + '?arch=' + f['Architecture'] + '&distro=debian-13')
        add(name, version, purl, 'image-os', *sources[key],
            source_package={'name': key[0], 'version': key[1]})

    runtime = read('runtime-components.json')
    version = runtime['versions']['node']
    node_purl = 'pkg:generic/node@' + version
    node_refs, node_errors = [], []
    try:
        base = 'https://nodejs.org/dist/v' + version + '/'
        filename = 'node-v' + version + '.tar.xz'
        sums = fetch(base + 'SHASUMS256.txt', cache, download, 1024 * 1024).read_text()
        digest = next(line.split()[0] for line in sums.splitlines() if line.split()[-1] == filename)
        node_refs = [archive_reference(base + filename, digest, cache, download, base + 'SHASUMS256.txt')]
    except Exception as error:
        node_errors = [str(error)]
    add('Node.js', version, node_purl, 'image-runtime', node_refs, node_errors)
    paths = {'ares': 'cares', 'icu': 'icu-small', 'cldr': 'icu-small', 'unicode': 'icu-small',
             'tz': 'icu-small', 'simdutf': 'v8/third_party/simdutf'}
    for name, version in runtime['versions'].items():
        if not version or name in {'node', 'modules', 'napi'}:
            continue
        add(name, version, 'pkg:generic/' + name + '@' + urllib.parse.quote(version, safe=''),
            'node-bundled', node_refs, node_errors, parent=node_purl,
            source_path='deps/' + paths.get(name, name))

    installed = {'pkg:npm/' + urllib.parse.quote(p['name'], safe='/') + '@' + p['version']
                 for p in read('installed-packages.json')}
    for context, original in metadata['source_overrides'].items():
        item = copy.deepcopy(original)
        errors, refs = [], []
        if item['parent'] not in installed:
            errors.append('Native source mapping does not match installed parent: ' + item['parent'])
        if context == 'sqlite3-addon' and item['version'] != runtime['sqlite']:
            errors.append('SQLite runtime version differs from source mapping')
        for reference in item.pop('source_references'):
            try:
                if reference['type'] == 'source-distribution':
                    reference = archive_reference(reference['url'], reference['evidence']['sha256'],
                                                  cache, download)
                refs.append(reference)
            except Exception as error:
                errors.append(str(error))
        add(item.pop('name'), item.pop('version'), item.pop('purl'), context, refs, errors, **item)

    for asset in metadata['scope']['vendored_assets']:
        path = Path(asset['source_path'])
        relative = str(path.relative_to(metadata['source']['path']))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != asset['sha256']:
            raise ValueError('Vendored source checksum mismatch: ' + str(path))
        refs = [{'type': 'vcs', 'url': metadata['source']['repository'],
                 'evidence': {'commit': metadata['source']['commit'], 'path': relative, 'sha256': digest}}]
        add(path.name, metadata['source']['commit'], metadata['product']['purl'] + '#' + relative,
            'vendored-browser', refs, image_path=asset['image_path'])
    return records
