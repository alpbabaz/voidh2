#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';

const PKG_NAME = 'voidh2';
const REGISTRY_URL = `https://registry.npmjs.org/${PKG_NAME}/latest`;
const ROOT = process.cwd();
const args = new Set(process.argv.slice(2));
const shouldPush = args.has('--push');
const dryRun = args.has('--dry-run');

function readLocalVersion() {
  const pkgPath = path.join(ROOT, 'package.json');
  if (!fs.existsSync(pkgPath)) return '0.0.0';
  return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version ?? '0.0.0';
}

function isNewerVersion(remote, local) {
  const parse = (v) => String(v).split('-')[0].split('.').map((n) => Number.parseInt(n, 10) || 0);
  const [r1, r2, r3] = parse(remote);
  const [l1, l2, l3] = parse(local);
  if (r1 !== l1) return r1 > l1;
  if (r2 !== l2) return r2 > l2;
  return r3 > l3;
}

function copyDirRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

async function main() {
  const localVersion = readLocalVersion();
  const res = await fetch(REGISTRY_URL);
  if (!res.ok) {
    throw new Error(`Failed to fetch ${REGISTRY_URL}: HTTP ${res.status}`);
  }

  const meta = await res.json();
  const remoteVersion = meta.version;
  const tarballUrl = meta.dist?.tarball;

  console.log(`[voidh2-sync] Local: ${localVersion} | npm: ${remoteVersion}`);

  if (!isNewerVersion(remoteVersion, localVersion)) {
    console.log('[voidh2-sync] Local version is up to date or ahead of npm.');
    return;
  }

  if (!tarballUrl) {
    throw new Error('No dist.tarball URL found in npm metadata.');
  }

  if (dryRun) {
    console.log(`[voidh2-sync] Dry-run: would download ${tarballUrl}`);
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'voidh2-sync-'));
  const tgzPath = path.join(tmpDir, 'pkg.tgz');
  const extractDir = path.join(tmpDir, 'out');
  fs.mkdirSync(extractDir, { recursive: true });

  try {
    const tbRes = await fetch(tarballUrl);
    if (!tbRes.ok) throw new Error(`Failed to download tarball: HTTP ${tbRes.status}`);
    const buf = Buffer.from(await tbRes.arrayBuffer());
    fs.writeFileSync(tgzPath, buf);

    execFileSync('tar', ['-xzf', tgzPath, '-C', extractDir], { stdio: 'inherit' });
    const pkgRoot = path.join(extractDir, 'package');
    if (!fs.existsSync(pkgRoot)) {
      throw new Error('Extracted tarball missing package/ directory.');
    }

    // Replace src/ and types/ cleanly, and copy top-level package files without touching test/, .github/, scripts/
    for (const dirName of ['src', 'types']) {
      const targetDir = path.join(ROOT, dirName);
      const sourceDir = path.join(pkgRoot, dirName);
      if (fs.existsSync(sourceDir)) {
        fs.rmSync(targetDir, { recursive: true, force: true });
        copyDirRecursive(sourceDir, targetDir);
      }
    }

    for (const entry of fs.readdirSync(pkgRoot, { withFileTypes: true })) {
      if (entry.isFile()) {
        fs.copyFileSync(path.join(pkgRoot, entry.name), path.join(ROOT, entry.name));
      }
    }

    console.log(`[voidh2-sync] Synced files to v${remoteVersion}.`);

    if (shouldPush) {
      const gitBin = fs.existsSync('C:\\Program Files\\Git\\cmd\\git.exe')
        ? 'C:\\Program Files\\Git\\cmd\\git.exe'
        : 'git';
      execFileSync(gitBin, ['add', 'src', 'types', 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE'], { stdio: 'inherit' });
      const status = execFileSync(gitBin, ['status', '--porcelain'], { encoding: 'utf8' }).trim();
      if (status) {
        execFileSync(gitBin, ['commit', '-m', `chore(sync): sync voidh2 v${remoteVersion} from npm`], { stdio: 'inherit' });
        execFileSync(gitBin, ['push', 'origin', 'main'], { stdio: 'inherit' });
        console.log(`[voidh2-sync] Pushed v${remoteVersion} to GitHub.`);
      } else {
        console.log('[voidh2-sync] No git changes to push.');
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[voidh2-sync] Error:', err.message);
  process.exit(1);
});
