'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const pluginDir = path.join(__dirname, 'deartex');
const pluginFile = path.join(pluginDir, 'deartex.php');
const readmeFile = path.join(pluginDir, 'readme.txt');
const packageJson = require(path.join(root, 'package.json'));

for (const file of [pluginFile, readmeFile]) {
  if (!fs.existsSync(file)) throw new Error(`Missing WordPress plugin file: ${file}`);
}

const php = fs.readFileSync(pluginFile, 'utf8');
const readme = fs.readFileSync(readmeFile, 'utf8');
const version = php.match(/^\s*\* Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$/m)?.[1];
const stableTag = readme.match(/^Stable tag:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$/m)?.[1];
if (!version || stableTag !== version) {
  throw new Error(`WordPress plugin version mismatch: plugin=${version || 'missing'}, readme=${stableTag || 'missing'}`);
}

const outDir = path.join(root, 'dist');
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, `${packageJson.name}-wordpress-${version}.zip`);
fs.rmSync(outFile, { force: true });

const result = spawnSync('zip', ['-X', '-q', '-r', outFile, 'deartex'], {
  cwd: __dirname,
  encoding: 'utf8',
});
if (result.error) {
  throw new Error(`Could not run zip to package the WordPress plugin: ${result.error.message}`);
}
if (result.status !== 0) {
  throw new Error(`zip failed (${result.status}): ${result.stderr || result.stdout}`);
}

console.log(`Created ${path.relative(root, outFile)}`);
