"""CycloneDX plus the fields of FSTEC annexes 1–2, edition 2026-05-12.

See config/sbom/schema/README.md for the requirement-to-check mapping.
Evidence is separate from the SBOM: it records reviewed facts for conditional
exceptions, not additional mandatory CycloneDX fields.
"""
import copy
import json
import re
import uuid
from urllib.parse import urlsplit
from pathlib import Path

import jsonschema
from packageurl import PackageURL
from referencing import Registry, Resource

SCHEMAS = Path(__file__).resolve().parents[2] / 'config/sbom/schema'
GOST = ('GOST:attack_surface', 'GOST:security_function')
VALUES = {'yes', 'indirect', 'no'}
HASH_LENGTHS = {'Streebog-256': 64, 'Streebog-512': 128,
                'STREEBOG-256': 64, 'STREEBOG-512': 128}
COMPONENT_TYPES = {'application', 'framework', 'library', 'container', 'platform',
                   'operating-system', 'device', 'device-driver', 'firmware',
                   'file', 'machine-learning-model', 'data', 'cryptographic-asset'}
LANGUAGES = {'1C', 'Assembly', 'C', 'C#', 'C++', 'Clojure', 'Dart', 'Elixir', 'Erlang',
             'F#', 'Fortran', 'Go', 'Groovy', 'Haskell', 'Java', 'JavaScript', 'Julia',
             'Kotlin', 'Lisp', 'Lua', 'Nix', 'Objective-C', 'OCaml', 'Perl', 'PHP',
             'PowerShell', 'Python', 'R', 'Ruby', 'Rust', 'Scala', 'Swift', 'TypeScript', 'WebAssembly'}
PRODUCT_TYPES = {'application', 'framework', 'library', 'operating-system',
                 'device-driver', 'firmware'}


def objects(value):
    return value if isinstance(value, list) else []


def walk(components, path='/components'):
    for index, component in enumerate(objects(components)):
        if not isinstance(component, dict):
            continue
        current = path + '/' + str(index)
        yield component, current
        yield from walk(component.get('components', []), current + '/components')


def properties(component, name):
    return [p.get('value') for p in objects(component.get('properties'))
            if isinstance(p, dict) and p.get('name') == name]


def schema_for(version):
    schema = json.loads((SCHEMAS / f'bom-{version}.schema.json').read_text())
    # P.7 explicitly extends the standard hash identifiers. Original vendor
    # schema files remain unchanged; the extension exists only in this view.
    allowed = list(schema['definitions']['hash-alg']['enum'])
    allowed.extend(name for name in HASH_LENGTHS if name not in allowed)
    external_hash = copy.deepcopy(schema['definitions']['hash'])
    external_hash['properties']['alg'] = {'type': 'string', 'enum': allowed}
    schema['definitions']['externalReference']['properties']['hashes']['items'] = external_hash
    return schema


def validate(document, profile, *, evidence=None, expected_product=None, previous=None):
    if profile not in ('oss', 'container'):
        raise ValueError('Unknown FSTEC inventory profile')
    errors, review_required = [], []
    evidence = evidence or {}
    root_rule = 'П.1' if profile == 'oss' else 'П.9'
    product_rule = 'П.3–П.4' if profile == 'oss' else 'П.11–П.12'

    def error(path, message, rule):
        errors.append({'path': path, 'message': message, 'rule': rule})

    def review(path, message, rule):
        item = {'path': path, 'message': message, 'rule': rule}
        if item not in review_required:
            review_required.append(item)

    def required(obj, fields, path, rule):
        if not isinstance(obj, dict):
            return
        for field in fields:
            if field not in obj:
                error(path + '/' + field, 'Missing required field: ' + field, rule)

    if not isinstance(document, dict):
        error('/', 'Expected a JSON object', root_rule)
        return {'status': 'failed', 'errors': errors, 'review_required': []}
    required(document, ('bomFormat', 'specVersion', 'version', 'metadata'), '', root_rule)
    if profile == 'container':
        required(document, ('components',), '', root_rule)
    version = document.get('specVersion')
    if version not in ('1.6', '1.7'):
        error('/specVersion', 'Expected CycloneDX 1.6 or 1.7', root_rule)
    else:
        registry = Registry()
        for name in ('spdx.schema.json', 'jsf-0.82.schema.json'):
            auxiliary_path = SCHEMAS / version / name
            auxiliary = json.loads((auxiliary_path if auxiliary_path.exists() else SCHEMAS / name).read_text())
            resource = Resource.from_contents(auxiliary)
            for uri in (name, auxiliary['$id']):
                registry = registry.with_resource(uri, resource)
        schema = schema_for(version)
        cls = jsonschema.validators.validator_for(schema)
        validator = cls(schema, registry=registry, format_checker=jsonschema.FormatChecker())
        for failure in validator.iter_errors(document):
            error('/' + '/'.join(str(p) for p in failure.absolute_path), failure.message,
                  f'CycloneDX {version} / {root_rule}; расширение алгоритмов П.7')

    serial = document.get('serialNumber')
    if isinstance(serial, str):
        try:
            identifier = uuid.UUID(serial)
            if identifier.variant != uuid.RFC_4122 or identifier.version not in range(1, 6):
                raise ValueError('Not an RFC 4122 generated UUID')
        except ValueError:
            error('/serialNumber', 'Expected an RFC 4122 UUID', root_rule)
    if previous is not None:
        if document.get('serialNumber') == previous.get('serialNumber'):
            if document != previous and document.get('version') != previous.get('version', 0) + 1:
                error('/version', 'A modified document must increment version by 1', root_rule)
        elif document.get('version') != 1:
            error('/version', 'A new document starts at version 1', root_rule)

    metadata = document.get('metadata', {})
    required(metadata, ('timestamp', 'component'), '/metadata', 'П.2' if profile == 'oss' else 'П.10')
    product = metadata.get('component', {}) if isinstance(metadata, dict) else {}
    required(product, ('type', 'name', 'version', 'manufacturer'), '/metadata/component', product_rule)
    if isinstance(product, dict):
        required(product.get('manufacturer', {}), ('name',), '/metadata/component/manufacturer', product_rule)
        if profile == 'container' and product.get('type') not in tuple(PRODUCT_TYPES):
            error('/metadata/component/type', 'Product type is not listed in П.11', 'П.11')
        if isinstance(product.get('version'), str) and len(product['version']) > 1024:
            error('/metadata/component/version', 'Version exceeds 1024 characters', product_rule)
        if expected_product is not None:
            for field in ('name', 'version', 'manufacturer'):
                expected = expected_product.get(field)
                actual = product.get(field)
                if field == 'manufacturer':
                    expected = expected.get('name') if isinstance(expected, dict) else None
                    actual = actual.get('name') if isinstance(actual, dict) else None
                if actual != expected:
                    error('/metadata/component/' + field, 'Product metadata differs from supplied product description', product_rule)

    def check_properties(component, path, rule, mandatory=True):
        if mandatory:
            required(component, ('properties',), path, rule)
        for i, prop in enumerate(objects(component.get('properties'))):
            if not isinstance(prop, dict):
                continue
            pp = path + f'/properties/{i}'
            required(prop, ('name', 'value'), pp, rule)
            if 'value' in prop and not isinstance(prop['value'], str):
                error(pp + '/value', 'Property value must be a string', rule)
            if profile == 'oss' and prop.get('name') == 'GOST:source_langs' and isinstance(prop.get('value'), str):
                languages = re.split(r'[,;]\s*', prop['value'])
                if len(languages) > 1 and all(x in LANGUAGES for x in languages):
                    error(pp + '/value', 'Each source language requires a separate property', 'П.8')
            if prop.get('name') in GOST and prop.get('value') not in tuple(VALUES):
                error(pp + '/value', 'Expected yes, indirect or no', rule)
        for name in GOST:
            values = properties(component, name)
            if mandatory and not values:
                error(path + '/properties', 'Missing required value: ' + name, rule)
            # Identical repeated properties are allowed. Conflicting assertions
            # violate consistency, rather than an invented maxContains=1 limit.
            if len({v for v in values if isinstance(v, str)}) > 1:
                error(path + '/properties', 'Conflicting values of ' + name, '3.1: согласованность исходных данных')
        facts = evidence.get(component.get('purl') or component.get('bom-ref') or path, {})
        providers = properties(component, 'GOST:provided_by')
        if providers:
            if len(set(v for v in providers if isinstance(v, str))) > 1:
                review(path + '/properties', 'Confirm the source SZI for each component', rule)
            proof = facts.get('provided_by', {})
            conditions = [('name', providers[0]), ('certificate_valid', True),
                          ('in_operating_environment', True)]
            if 'yes' in properties(component, GOST[0]):
                conditions.append(('attack_surface', 'yes'))
            if 'yes' in properties(component, GOST[1]):
                conditions.append(('security_function', 'yes'))
            for key, expected in conditions:
                if key not in proof:
                    review(path + '/properties', 'GOST:provided_by requires confirmation: ' + key, rule)
                elif proof[key] != expected:
                    error(path + '/properties', 'GOST:provided_by condition not met: ' + key, rule)
            return all(key in proof and proof[key] == expected for key, expected in conditions)
        return False

    def check_sources(component, path, provider_verified):
        required(component, ('externalReferences',), path, 'П.5')
        references = [r for r in objects(component.get('externalReferences')) if isinstance(r, dict)]
        facts = evidence.get(component.get('purl') or component.get('bom-ref') or path, {})
        repositories = set()
        for reference in references:
            if reference.get('type') == 'vcs' and isinstance(reference.get('url'), str):
                try:
                    parsed = urlsplit(reference['url'].removeprefix('git+'))
                except ValueError:
                    # The schema reports the malformed URI; continue collecting errors.
                    continue
                repositories.add((parsed.netloc.lower(), parsed.path.rstrip('/').removesuffix('.git')))
        if len(repositories) > 1:
            if facts.get('single_source_repository') is False:
                error(path + '/externalReferences', 'Component merges code from different repositories', 'П.1')
            elif facts.get('single_source_repository') is not True:
                review(path + '/externalReferences', 'Confirm whether vcs URLs refer to one repository; separate different source repositories', 'П.1')
        for i, reference in enumerate(objects(component.get('externalReferences'))):
            if not isinstance(reference, dict):
                continue
            rp = path + f'/externalReferences/{i}'
            required(reference, ('type', 'url'), rp, 'П.6')
            if isinstance(reference.get('url'), str) and not reference['url'].strip():
                error(rp + '/url', 'External source URL is empty', 'П.6')
            hashes = [h for h in objects(reference.get('hashes')) if isinstance(h, dict)]
            if reference.get('type') == 'source-distribution':
                required(reference, ('hashes',), rp, 'П.6')
                if not any(h.get('alg') in tuple(HASH_LENGTHS) for h in hashes):
                    error(rp + '/hashes', 'Source archive requires a GOST 34.11-2012 digest', 'П.6–П.7')
            for j, digest in enumerate(hashes):
                required(digest, ('alg', 'content'), rp + f'/hashes/{j}', 'П.7')
                length = HASH_LENGTHS.get(digest.get('alg')) if isinstance(digest.get('alg'), str) else None
                if length and not re.fullmatch('[0-9a-fA-F]{' + str(length) + '}', str(digest.get('content', ''))):
                    error(rp + f'/hashes/{j}/content', 'Incorrect GOST digest length or encoding', 'П.7')
        if any(r.get('type') in ('vcs', 'source-distribution') for r in references):
            return
        facts = evidence.get(component.get('purl') or component.get('bom-ref') or path, {})
        if provider_verified:
            return
        if properties(component, 'GOST:provided_by'):
            # The unresolved or contradicted conditions were reported above.
            return
        proprietary = any(isinstance(x, dict) and isinstance(x.get('license'), dict)
                          and x['license'].get('name') == 'Proprietary'
                          for x in objects(component.get('licenses')))
        if proprietary:
            for key in ('closed_source', 'borrowed_components_complete'):
                if facts.get(key) is False:
                    error(path + '/externalReferences', 'Proprietary exception condition not met: ' + key, 'П.5')
                elif facts.get(key) is not True:
                    review(path + '/externalReferences', 'Confirm Proprietary exception: ' + key, 'П.5')
            return
        if component.get('components'):
            if facts.get('all_code_in_components') is True:
                return
            if facts.get('all_code_in_components') is False:
                error(path + '/externalReferences', 'Own source code is not covered by subcomponents', 'П.5')
            else:
                review(path + '/externalReferences', 'Confirm that subcomponents describe all source code', 'П.5')
            return
        error(path + '/externalReferences', 'Expected vcs or source-distribution, or a justified П.5 exception', 'П.5')

    has_root_images = any(isinstance(c, dict) and c.get('type') == 'container'
                          for c in objects(document.get('components')))
    for component, path in walk(document.get('components')):
        root_image = (profile == 'container' and path.count('/') == 2
                      and (component.get('type') == 'container' or not has_root_images))
        rule = 'П.5' if profile == 'oss' else ('П.13' if root_image else 'П.15')
        required(component, ('type', 'name', 'version'), path, rule)
        if component.get('type') not in tuple(COMPONENT_TYPES):
            error(path + '/type', 'Component type is not listed in ' + rule, rule)
        if root_image:
            if component.get('type') != 'container':
                error(path + '/type', 'Image type must be container', 'П.13')
            required(component, ('description', 'components'), path, 'П.13')
        elif profile == 'oss' or not component.get('components'):
            required(component, ('purl',), path, rule)
        if profile == 'oss' and isinstance(component.get('version'), str) and len(component['version']) > 1024:
            error(path + '/version', 'Version exceeds 1024 characters', 'П.5')
        provider_verified = check_properties(component, path, 'П.8' if profile == 'oss' else 'П.14')
        if profile == 'oss':
            check_sources(component, path, provider_verified)

    # Optional identifiers and graph references obey CycloneDX, not extra FSTEC rules.
    refs = set()
    def identifiers(value, path=''):
        if isinstance(value, dict):
            ref = value.get('bom-ref')
            if isinstance(ref, str):
                if ref in refs:
                    error(path + '/bom-ref', 'Duplicate component reference', 'CycloneDX: bom-ref uniqueness')
                refs.add(ref)
            if isinstance(value.get('purl'), str):
                try:
                    for message in PackageURL.validate_string(value['purl']):
                        error(path + '/purl', message.message, 'П.5 / П.13 / П.15: Package URL')
                except ValueError as exception:
                    error(path + '/purl', str(exception), 'П.5 / П.13 / П.15: Package URL')
            for key, child in value.items():
                identifiers(child, path + '/' + key)
        elif isinstance(value, list):
            for i, child in enumerate(value):
                identifiers(child, path + '/' + str(i))
    identifiers(document)
    for i, dependency in enumerate(objects(document.get('dependencies'))):
        if not isinstance(dependency, dict):
            continue
        for ref in [dependency.get('ref'), *objects(dependency.get('dependsOn')), *objects(dependency.get('provides'))]:
            if isinstance(ref, str) and ref not in refs and not ref.startswith('urn:cdx:'):
                error(f'/dependencies/{i}', 'Unresolved reference: ' + ref, 'CycloneDX: dependency references')
    return {'status': 'failed' if errors else ('requires_review' if review_required else 'passed'),
            'errors': errors, 'review_required': review_required,
            'scope': 'format, mandatory fields and supplied facts for conditional requirements'}
