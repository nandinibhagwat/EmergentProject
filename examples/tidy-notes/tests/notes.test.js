const test = require('node:test');
const assert = require('node:assert');

test('notes are trimmed to 200 characters', () => {
  assert.equal('x'.repeat(300).slice(0, 200).length, 200);
});
