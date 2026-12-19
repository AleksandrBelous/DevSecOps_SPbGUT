"""Read SBOM enrichment inputs from the immutable, pinned Juice Shop image."""
import argparse
import hashlib
import json
import subprocess
import os
import tempfile
from pathlib import Path


PACKAGES_JS = r'''
const fs = require('fs'), path = require('path'), items = [];
function walk(dir) {
  for (const e of fs.readdirSync(dir, {withFileTypes: true}).sort((a,b) => a.name.localeCompare(b.name))) {
    if (!e.isDirectory()) continue;
    const p = path.join(dir, e.name);
    if (e.name.startsWith('@')) { walk(p); continue; }
    const file = path.join(p, 'package.json');
    if (fs.existsSync(file)) {
      const j = JSON.parse(fs.readFileSync(file)), r = {path:p};
      for (const k of ['name','version','description','repository','homepage','license',
                       'dependencies','optionalDependencies','peerDependencies',
                       'bin','main','module','browser','exports','_resolved','_integrity'])
        if (j[k] !== undefined) r[k] = j[k];
      items.push(r);
    }
    const nested = path.join(p, 'node_modules');
    if (fs.existsSync(nested)) walk(nested);
  }
}
walk('/juice-shop/node_modules');
console.log(JSON.stringify(items, null, 2));
'''


def collect(rootfs, output, meta, image_id):
    files = {'backend.cdx.json': '/juice-shop/bom.json',
             'frontend.cdx.json': '/juice-shop/frontend/dist/bom/bom.json',
             'browser-stats.json': '/juice-shop/frontend/dist/frontend/browser-stats.json'}
    output.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name, path in files.items():
        data = (rootfs / path.lstrip('/')).read_bytes()
        json.loads(data)
        (output / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    for item in meta['inventory_sources'] + meta['scope']['vendored_assets']:
        if 'image_path' in item:
            digest = hashlib.sha256((rootfs / item['image_path'].lstrip('/')).read_bytes()).hexdigest()
            if digest != item['sha256']:
                raise ValueError(f"Image input changed: {item['image_path']}")
    scripts = {'installed-packages.json': PACKAGES_JS,
               'dpkg-status.json': r'''const fs=require('fs'), dir='/var/lib/dpkg/status.d';
console.log(JSON.stringify(fs.readdirSync(dir).sort().filter(n=>!n.endsWith('.md5sums'))
.map(n=>({file:dir+'/'+n,content:fs.readFileSync(dir+'/'+n,'utf8')})),null,2));''',
               'runtime-components.json': r'''const sqlite=require('/juice-shop/node_modules/sqlite3').VERSION;
console.log(JSON.stringify({versions:process.versions,sqlite,
sharedObjects:process.report.getReport().sharedObjects},null,2));'''}
    for name, script in scripts.items():
        data = subprocess.check_output(['chroot', str(rootfs), '/nodejs/bin/node', '-e', script],
                                       env={'PATH': os.environ['PATH']})
        json.loads(data)
        (output / name).write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    manifest = {'image': meta['container']['image'], 'image_id': image_id,
                'source_commit': meta['source']['commit'], 'sha256': hashes}
    (output / 'inputs-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(f'Collected {len(hashes)} inputs from pinned image', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('.local/reports/sbom/enrichment-inputs'))
    args = parser.parse_args()
    meta = json.loads(Path('config/sbom/juice-shop.json').read_text())
    image_ref = meta['container']['image']
    if os.environ.get('JUICE_SHOP_IMAGE', image_ref) != image_ref:
        raise ValueError('JUICE_SHOP_IMAGE differs from SBOM metadata')
    repository, digest = image_ref.split('@sha256:')
    # containers/image accepts digest references without an additional tag.
    repository = repository.rsplit(':', 1)[0]
    with tempfile.TemporaryDirectory(prefix='sbom-image-') as temporary:
        base = Path(temporary)
        oci = str(base / 'oci') + ':juice-shop'
        subprocess.run(['skopeo', 'copy', '--override-os', 'linux', '--override-arch', 'amd64',
                        'docker://' + repository + '@sha256:' + digest, 'oci:' + oci], check=True)
        index = json.loads((base / 'oci/index.json').read_text())
        manifest_digest = index['manifests'][0]['digest'].split(':')[1]
        manifest = json.loads((base / 'oci/blobs/sha256' / manifest_digest).read_text())
        image_id = manifest['config']['digest']
        config = json.loads((base / 'oci/blobs/sha256' / image_id.split(':')[1]).read_text())
        if config['os'] + '/' + config['architecture'] != meta['container']['platform']:
            raise ValueError('Unexpected image platform')
        subprocess.run(['umoci', 'unpack', '--rootless', '--image', oci, str(base / 'bundle')], check=True)
        collect(base / 'bundle/rootfs', args.output, meta, image_id)


if __name__ == '__main__':
    main()
