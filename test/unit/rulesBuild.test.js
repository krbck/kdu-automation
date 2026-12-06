const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { out } = require('../../rules/build');

test('database.rules.json is in sync with rules/build.js', () => {
  const file = path.join(__dirname, '..', '..', 'database.rules.json');
  assert.equal(fs.readFileSync(file, 'utf8'), out, 'run `npm run rules:build`');
});

test('rules have no root-level grant (cascading would defeat server-only nodes)', () => {
  const { rules } = JSON.parse(out);
  assert.equal(rules['.read'], undefined);
  assert.equal(rules['.write'], undefined);
});
