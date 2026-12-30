import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';

const root = process.cwd();
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

const latestMeta = JSON.parse(
  execSync('npm.cmd view voidh2@latest version dist.tarball --json', { encoding: 'utf8' })
);

const remoteVersion = latestMeta.version ?? latestMeta;
console.log(`Local version : ${pkg.version}`);
console.log(`npm latest    : ${remoteVersion}`);

if (remoteVersion === pkg.version) {
  console.log('Already in sync with npm.');
  process.exit(0);
}

const tmpDir = path.join(root, '.sync-tmp');
fs.rmSync(tmpDir, { recursive: true, force: true });
fs.mkdirSync(tmpDir, { recursive: true });

try {
  console.log(`Downloading voidh2@${remoteVersion} from npm...`);
  const packed = execSync(`npm.cmd pack voidh2@${remoteVersion}`, { cwd: tmpDir, encoding: 'utf8' }).trim().split(/\r?\n/).pop();
  const tgzPath = path.join(tmpDir, packed);
  execSync(`tar -xzf "${tgzPath}" -C "${tmpDir}"`, { stdio: 'inherit' });

  const extracted = path.join(tmpDir, 'package');
  for (const rel of ['src', 'types', 'package.json', 'README.md', 'CHANGELOG.md', 'LICENSE']) {
    const srcPath = path.join(extracted, rel);
    const dstPath = path.join(root, rel);
    if (!fs.existsSync(srcPath)) continue;
    fs.cpSync(srcPath, dstPath, { recursive: true, force: true });
  }

  console.log(`Synced files from npm voidh2@${remoteVersion}. Running tests...`);
  execSync('npm.cmd run check && npm.cmd test', { stdio: 'inherit' });
  console.log(`Done! Review 'git status' and push to GitHub.`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
