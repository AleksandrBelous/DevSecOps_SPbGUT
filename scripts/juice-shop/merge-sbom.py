"""Combine image and source inventories while retaining their separate evidence."""
import copy
import hashlib
import json
import sys
import uuid
from pathlib import Path


def merge(directory):
    target = json.loads(Path('config/targets.json').read_text())['juice-shop']
    components, dependencies, counts = [], [], {}
    roots = []
    tools = []
    timestamp = None
    for origin in ('image', 'source'):
        bom = json.loads((directory / f'{origin}.cdx.json').read_text())
        if (bom.get('bomFormat'), bom.get('specVersion')) != ('CycloneDX', '1.7'):
            raise ValueError(f'{origin}: expected CycloneDX 1.7')
        if origin == 'image' and bom['metadata']['component']['name'] != target['image']:
            raise ValueError('Image does not match config/targets.json')
        entries = [bom['metadata']['component'], *bom['components']]
        refs = [entry['bom-ref'] for entry in entries]
        if len(set(refs)) != len(refs):
            raise ValueError(f'{origin}: duplicate component references')
        mapping = {ref: origin + ':' + hashlib.sha256(ref.encode()).hexdigest()
                   for ref in refs}

        def remap(value, key=None):
            if isinstance(value, dict):
                return {field: remap(item, field) for field, item in value.items()}
            if isinstance(value, list):
                return [remap(item, key) for item in value]
            if key in ('bom-ref', 'ref', 'dependsOn', 'provides') and isinstance(value, str):
                return mapping.get(value, value)
            return value

        for entry in entries:
            original_purl = entry.get('purl')
            entry = remap(copy.deepcopy(entry))
            if entry.get('purl') != original_purl:
                raise ValueError(f'{origin}: package URL changed while remapping references')
            entry.setdefault('properties', []).append(
                {'name': 'devsecops:inventory', 'value': origin})
            components.append(entry)
        roots.append(mapping[refs[0]])
        dependencies.extend(remap(bom.get('dependencies', [])))
        counts[origin] = len(bom['components'])
        timestamp = timestamp or bom['metadata']['timestamp']
        for tool in bom['metadata'].get('tools', {}).get('components', []):
            if tool not in tools:
                tools.append(tool)

    root_ref = 'juice-shop:' + target['source_commit']
    dependencies.append({'ref': root_ref, 'dependsOn': roots})
    all_refs = {root_ref, *(entry['bom-ref'] for entry in components)}
    for dependency in dependencies:
        if dependency['ref'] not in all_refs or not set(dependency.get('dependsOn', [])) <= all_refs:
            raise ValueError('Dangling dependency reference')
    for origin in ('image', 'source'):
        names = {(c.get('group', '') + '/' if c.get('group') else '') + c['name'] for c in components if any(
            p == {'name': 'devsecops:inventory', 'value': origin}
            for p in c.get('properties', []))}
        required = {'express', 'jsonwebtoken', 'sqlite3'}
        if origin == 'source':
            required |= {'@angular/core', 'typescript'}
        if not required <= names:
            raise ValueError(f'{origin}: missing expected packages {required - names}')

    hashes = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in (Path('apps/juice-shop/package-lock.json'),
                           Path('apps/juice-shop/frontend/package-lock.json'))}
    for name, digest in hashes.items():
        relative = str(Path(name).relative_to('apps/juice-shop'))
        if digest != target['verified_file_sha256'][relative]:
            raise ValueError(f'{relative}: does not match the pinned source snapshot')
    source_packages = {
        ((c.get('group', '') + '/' if c.get('group') else '') + c['name'], c.get('version'))
        for c in components if c['bom-ref'].startswith('source:')
    }
    for name in hashes:
        lock = json.loads(Path(name).read_text())
        expected = {(item.get('name') or path.rsplit('node_modules/', 1)[-1], item['version'])
                    for path, item in lock['packages'].items()
                    if path and item.get('version') and not item.get('link')}
        if expected - source_packages:
            raise ValueError(f'{name}: missing packages {sorted(expected - source_packages)}')
    bom = {
        '$schema': 'http://cyclonedx.org/schema/bom-1.7.schema.json',
        'bomFormat': 'CycloneDX', 'specVersion': '1.7', 'version': 1,
        'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
        'metadata': {
            'timestamp': timestamp, 'tools': {'components': tools},
            'component': {'type': 'application', 'name': 'juice-shop',
                          'version': target['version'], 'bom-ref': root_ref},
            'properties': [
                {'name': 'devsecops:source-commit', 'value': target['source_commit']},
                {'name': 'devsecops:coverage', 'value': 'image + backend/frontend lockfiles including dev dependencies'},
                *({'name': 'devsecops:sha256:' + name, 'value': digest}
                  for name, digest in hashes.items()),
            ],
        },
        'components': components, 'dependencies': dependencies,
    }
    summary = {'specVersion': '1.7', 'inventory_components': counts,
               'component_records': len(components),
               'lockfile_packages_verified': True,
               'unique_package_purls': len({c['purl'] for c in components if c.get('purl', '').startswith('pkg:') and c['type'] == 'library'}),
               'lockfile_sha256': hashes}
    (directory / 'sbom-juice-shop.cdx.json').write_text(json.dumps(bom, indent=2) + '\n')
    (directory / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    merge(Path(sys.argv[1]))
