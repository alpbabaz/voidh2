import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const PKG_PATH = path.join(ROOT, 'package.json');
const REGISTRY_URL = 'https://registry.npmjs.org/voidh2/latest';

function compareSemver(a, b) {
  const pa = String(a).split('-')[0].split('.').map(Number);
  const pb = String(b).split('-')[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function main() {
  const dryRun = process.argv.includes('--dry-run');
  const localPkg = JSON.parse(fs.readFileSync(PKG_PATH, 'utf8'));

  const res = await fetch(REGISTRY_URL, {
    headers: { accept: 'application/json' }
  });
  if (!res.ok) {
    throw new Error(`Registry fetch failed: ${res.status} ${res.statusText}`);
  }

  const remote = await res.json();
  const remoteVersion = remote.version;
  const tarballUrl = remote.dist?.tarball;

  console.log(`Local version: ${localPkg.version} | npm latest: ${remoteVersion}`);

  if (!remoteVersion || compareSemver(remoteVersion, localPkg.version) <= 0) {
    console.log('Already up to date (npm is not newer than local).');
    return;
  }

  if (dryRun) {
    console.log(`[dry-run] Would sync ${remoteVersion} from ${tarballUrl}`);
    return;
  }

  if (!tarballUrl) {
    throw new Error('Missing dist.tarball in registry metadata');
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'voidh2-sync-'));
  const tgzPath = path.join(tmpDir, 'pkg.tgz');

  try {
    const tgzRes = await fetch(tarballUrl);
    if (!tgzRes.ok) {
      throw new Error(`Tarball download failed: ${tgzRes.status}`);
    }
    const arrayBuf = await tgzRes.arrayBuffer();
    fs.writeFileSync(tgzPath, Buffer.from(arrayBuf));

    execFileSync('tar', ['-xzf', tgzPath, '-C', tmpDir], { stdio: 'inherit' });
    const extracted = path.join(tmpDir, 'package');

    const syncTargets = ['src', 'types', 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE'];
    for (const target of syncTargets) {
      const srcPath = path.join(extracted, target);
      const dstPath = path.join(ROOT, target);
      if (!fs.existsSync(srcPath)) continue;

      const stat = fs.statSync(srcPath);
      if (stat.isDirectory()) {
        fs.rmSync(dstPath, { recursive: true, force: true });
        fs.cpSync(srcPath, dstPath, { recursive: true });
      } else {
        fs.copyFileSync(srcPath, dstPath);
      }
    }

    console.log(`Synced voidh2@${remoteVersion} into ${ROOT}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
