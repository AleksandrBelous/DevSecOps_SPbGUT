"""Generate both FSTEC inventories from observed delivery contents and metadata."""
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from packageurl import PackageURL
from sbom_validate import validate


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def package_key(purl):
    p = PackageURL.from_string(purl)
    version = p.version
    if p.type == 'deb' and p.qualifiers.get('epoch') and ':' not in version:
        version = p.qualifiers['epoch'] + ':' + version
    return p.type, p.namespace, p.name, version


def walk(components):
    for component in components:
        yield component
        yield from walk(component.get('components', []))


def input_inventories(directory, metadata):
    target = read(Path('config/targets.json'))['juice-shop']
    if (metadata['source']['commit'] != target['source_commit']
            or metadata['container']['image'] != target['image']
            or metadata['product']['version'] != target['version']):
        raise ValueError('SBOM metadata differs from config/targets.json')
    source_path = Path(metadata['source']['path']).resolve()
    git = ['git', '-c', 'safe.directory=' + str(source_path), '-C', str(source_path)]
    if subprocess.check_output([*git, 'rev-parse', 'HEAD'], text=True).strip() != target['source_commit']:
        raise ValueError('Source checkout is not the pinned revision')
    if subprocess.check_output([*git, 'status', '--porcelain', '--untracked-files=no'], text=True).strip():
        raise ValueError('Source checkout has tracked modifications')
    image, source = (read(directory / (name + '.cdx.json')) for name in ('image', 'source'))
    for name, document in [('image', image), ('source', source)]:
        if (document.get('bomFormat'), document.get('specVersion')) != ('CycloneDX', '1.7'):
            raise ValueError(name + ': expected CycloneDX 1.7')
        refs = [c['bom-ref'] for c in [document['metadata']['component'], *walk(document['components'])]]
        if len(refs) != len(set(refs)):
            raise ValueError(name + ': duplicate bom-ref')
    if image['metadata']['component']['name'] != target['image']:
        raise ValueError('Trivy inventory refers to another image')
    packages = {package_key(c['purl']) for c in walk(source['components']) if c.get('purl')}
    hashes = {}
    for relative in ['package-lock.json', 'frontend/package-lock.json']:
        path = Path(metadata['source']['path']) / relative
        hashes[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        if hashes[relative] != target['verified_file_sha256'][relative]:
            raise ValueError('Lock checksum mismatch: ' + relative)
        missing = []
        for location, item in read(path)['packages'].items():
            if not location or item.get('link') or not item.get('version'):
                continue
            name = item.get('name') or location.rsplit('node_modules/', 1)[-1]
            key = package_key('pkg:npm/' + name.replace('@', '%40') + '@' + item['version'])
            if key not in packages:
                missing.append(name + '@' + item['version'])
        if missing:
            raise ValueError(relative + ': packages missing from source inventory: ' + ', '.join(missing))
    inputs = directory / 'enrichment-inputs'
    return [image, source, read(inputs / 'backend.cdx.json'), read(inputs / 'frontend.cdx.json')], hashes


def image_coverage(image, records, inputs, metadata):
    selected = {package_key(r['purl']): r['purl'] for r in records}
    installed = {p['path']: 'pkg:npm/' + p['name'].replace('@', '%40') + '@' + p['version']
                 for p in read(inputs / 'installed-packages.json')}
    aliases, coverage = {}, []
    own_paths = {'juice-shop/package.json', 'juice-shop/build/package.json', 'juice-shop/frontend/package.json'}
    for c in walk(image['components']):
        if not c.get('purl'):
            if c.get('type') == 'operating-system' and c.get('name') == 'debian':
                packages = [r['purl'] for r in records if 'image-os' in r['contexts']]
                if not packages:
                    raise ValueError('OS aggregate has no installed packages')
                aliases[c['bom-ref']] = metadata['product']['purl']
                coverage.append({'bom-ref': c['bom-ref'], 'name': c['name'], 'version': c.get('version'),
                                 'represented_by': packages, 'reason': 'OS aggregate represented by installed Debian packages'})
                continue
            raise ValueError('Unidentified image component: ' + c.get('name', '<unnamed>'))
        represented = selected.get(package_key(c['purl']))
        reason = 'observed component'
        paths = [p['value'].lstrip('/') for p in c.get('properties', []) if p['name'] == 'aquasecurity:trivy:FilePath']
        if not represented and paths and all(p in own_paths for p in paths) and c.get('version') == metadata['product']['version']:
            represented, reason = metadata['product']['purl'], 'application manifest'
        if not represented and len(paths) == 1:
            path = '/' + paths[0]
            for parent in sorted(installed, key=len, reverse=True):
                relative = path.removeprefix(parent + '/')
                if relative != path and relative.startswith(('test/', 'example/')):
                    represented, reason = installed[parent], 'test/example manifest within installed package source'
                    break
        if not represented or (represented != metadata['product']['purl'] and represented not in selected.values()):
            raise ValueError('Image component is not accounted for: ' + c['purl'] + ' ' + ','.join(paths))
        aliases[c['bom-ref']] = represented
        coverage.append({'purl': c['purl'], 'paths': paths, 'represented_by': represented, 'reason': reason})
    return aliases, coverage


def generate(metadata, inventory, enrichment, hashes, image_aliases=None):
    records = enrichment['components']
    selected = {package_key(r['purl']): r['purl'] for r in records}
    preserved = {}
    for document in inventory:
        for c in walk(document.get('components', [])):
            if c.get('purl'):
                key = package_key(c['purl'])
                if key in selected:
                    previous = preserved.setdefault(selected[key], {})
                    for field, value in c.items():
                        if field in ('bom-ref', 'components'):
                            continue
                        if field not in previous:
                            previous[field] = copy.deepcopy(value)
                        elif isinstance(value, list):
                            previous[field].extend(copy.deepcopy(v) for v in value if v not in previous[field])
    components = []
    for record in records:
        c = copy.deepcopy(preserved.get(record['purl'], {}))
        c.setdefault('type', 'file' if 'vendored-browser' in record['contexts'] else 'library')
        if 'image-runtime' in record['contexts']:
            c['type'] = 'application'
        c.setdefault('name', record['name'])
        observed_purl = c.get('purl')
        c.update({'version': record['version'], 'purl': record['purl'], 'bom-ref': record['purl']})
        if observed_purl and observed_purl != record['purl']:
            c.setdefault('properties', []).append({'name': 'devsecops:observed-purl', 'value': observed_purl})
        references = c.setdefault('externalReferences', [])
        for reference in record['source_references']:
            # Evidence belongs in enrichment.json; it is not an externalReference field.
            clean = {k: v for k, v in reference.items() if k != 'evidence'}
            if clean not in references:
                references.append(clean)
        properties = c.setdefault('properties', [])
        properties[:] = [p for p in properties if p['name'] not in ('GOST:attack_surface', 'GOST:security_function')]
        properties.extend({'name': 'devsecops:delivery-context', 'value': context} for context in record['contexts'])
        if record['classification']:
            properties.extend({'name': k, 'value': v} for k, v in record['classification']['properties'].items())
        if record.get('source_path'):
            properties.append({'name': 'devsecops:source-path', 'value': record['source_path']})
        components.append(c)
    product = copy.deepcopy(metadata['product'])
    product['bom-ref'] = 'product:' + metadata['source']['commit']
    timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    tools = []
    for doc in inventory[:2]:
        for tool in doc['metadata'].get('tools', {}).get('components', []):
            if tool not in tools:
                tools.append(copy.deepcopy(tool))
    tools.append({'type': 'application', 'name': 'DevSecOps SBOM enrichment', 'version': '1'})
    common = {'timestamp': timestamp, 'component': product, 'tools': {'components': tools},
              'properties': [{'name': 'devsecops:source-commit', 'value': metadata['source']['commit']},
                             {'name': 'devsecops:image', 'value': metadata['container']['image']},
                             *({'name': 'devsecops:sha256:' + k, 'value': v} for k, v in hashes.items())]}

    def document():
        return {'$schema': 'http://cyclonedx.org/schema/bom-1.7.schema.json',
                'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'version': 1,
                'serialNumber': 'urn:uuid:' + str(uuid.uuid4()), 'metadata': copy.deepcopy(common)}

    # Preserve edges only for components in the delivery; retain full graphs in raw inventories.
    edges = {c['bom-ref']: set() for c in components}
    edges[product['bom-ref']] = set()
    for doc_index, doc in enumerate(inventory):
        mapping = {doc['metadata']['component']['bom-ref']: product['bom-ref']}
        for c in walk(doc.get('components', [])):
            if c.get('purl') and package_key(c['purl']) in selected:
                mapping[c['bom-ref']] = selected[package_key(c['purl'])]
        if doc_index == 0 and image_aliases:
            mapping.update({ref: product['bom-ref'] if purl == product['purl'] else purl
                            for ref, purl in image_aliases.items()})
        for dependency in doc.get('dependencies', []):
            if dependency['ref'] in mapping:
                source = mapping[dependency['ref']]
                edges[source].update(mapping[r] for r in dependency.get('dependsOn', []) if r in mapping and mapping[r] != source)
    for record in records:
        if record.get('parent') in edges:
            edges[record['parent']].add(record['purl'])
    software = document()
    software['components'] = components
    software['dependencies'] = [{'ref': key, 'dependsOn': sorted(value)} for key, value in sorted(edges.items())]
    containers = document()
    container = {k: copy.deepcopy(metadata['container'][k]) for k in ('type', 'name', 'version', 'description', 'properties')}
    container['bom-ref'] = 'image:' + metadata['container']['image'].split('@')[1]
    application = copy.deepcopy(product)
    application['bom-ref'] = 'application:' + metadata['source']['commit']
    container['components'] = [application, *copy.deepcopy(components)]
    containers['components'] = [container]
    containers['dependencies'] = [
        {'ref': application['bom-ref'] if d['ref'] == product['bom-ref'] else d['ref'],
         'dependsOn': [application['bom-ref'] if r == product['bom-ref'] else r for r in d['dependsOn']]}
        for d in software['dependencies']]
    return software, containers


def main(directory):
    directory.mkdir(parents=True, exist_ok=True)
    validation_path = directory / 'validation.json'
    try:
        metadata = read(Path('config/sbom/juice-shop.json'))
        inventory, hashes = input_inventories(directory, metadata)
        spec = importlib.util.spec_from_file_location('enrich_sbom', Path(__file__).with_name('enrich-sbom.py'))
        enrich = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(enrich)
        enrichment = enrich.enrich(directory / 'enrichment-inputs', directory / 'enrichment.json',
                                   Path('.local/cache/sbom-sources'), os.environ.get('SBOM_DOWNLOAD', '1') == '1')
        image_aliases, coverage = image_coverage(inventory[0], enrichment['components'], directory / 'enrichment-inputs', metadata)
        write(directory / 'coverage.json', {'image_components': coverage})
        software, containers = generate(metadata, inventory, enrichment, hashes, image_aliases)
        documents = {'sbom-juice-shop.cdx.json': software, 'containers-juice-shop.cdx.json': containers}
        results = {}
        for name, doc in documents.items():
            write(directory / name, doc)
            digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
            (directory / (name + '.sha256')).write_text(digest + '  ' + name + '\n')
            results[name] = validate(doc, 'container' if name.startswith('containers') else 'oss',
                                     evidence=metadata.get('method_evidence'), expected_product=metadata['product'])
        pending = [{'purl': r['purl'], 'contexts': r['contexts'], 'issues': r['issues'],
                    'defaulted_properties': (r['classification'] or {}).get('defaulted_properties', [])}
                   for r in enrichment['components'] if r['issues']]
        write(directory / 'pending.json', pending)
        errors = sum(len(r['errors']) for r in results.values())
        review_count = sum(len(r['review_required']) for r in results.values())
        result = {'status': 'failed' if pending or errors or review_count else 'passed',
                  'classification_defaults': metadata.get('classification_defaults', {}),
                  'conditional_requirements_pending': review_count,
                  'assessment_scope': 'format, mandatory fields, supplied facts and inventory consistency',
                  'source_commit': metadata['source']['commit'], 'image': metadata['container']['image'],
                  'documents': results, 'incomplete_components': len(pending),
                  'coverage': {'lockfiles_verified': True, 'delivery_components': len(enrichment['components']),
                               'image_components_accounted_for': len(coverage),
                               'container_software_components': len(containers['components'][0]['components'])}}
        expected = {r['purl'] for r in enrichment['components']}
        if ({c['purl'] for c in software['components']} != expected
                or {c['purl'] for c in containers['components'][0]['components'][1:]} != expected):
            raise ValueError('Final inventories lost delivery components')
        write(validation_path, result)
        write(directory / 'summary.json', {**enrichment['summary'], **result['coverage'], 'status': result['status']})
        print(f"SBOM validation: {result['status']}; {errors} errors; {len(pending)} incomplete components.")
        print('Both CycloneDX documents, validation.json and pending.json are saved in ' + str(directory))
        return int(result['status'] != 'passed')
    except Exception as error:
        write(validation_path, {'status': 'failed', 'errors': [{'phase': 'generation', 'message': str(error)}]})
        print('SBOM generation failed: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main(Path(sys.argv[1])))
