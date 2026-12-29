'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const fixture = path.join(__dirname, 'wordpress-plugin-runtime.php');
const phpCheck = spawnSync('php', ['-v'], { encoding: 'utf8' });
const phpAvailable = !phpCheck.error && phpCheck.status === 0;

test('WordPress PHP plugin runtime contract with WordPress API stubs', {
  skip: !phpAvailable && 'PHP CLI is not installed',
}, () => {
  for (const scenario of ['serve', 'blocked', 'allowlisted', 'rest']) {
    const result = spawnSync('php', [fixture, scenario], { encoding: 'utf8' });
    assert.equal(result.status, 0, `${scenario}: ${result.stderr || result.stdout}`);
  }
});
