import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const html = fs.readFileSync(path.join(rootDir, 'verify.html'), 'utf8');

const start = html.indexOf('function canon(value) {');
const end = html.indexOf('async function leafHash', start);
if (start < 0 || end < 0) throw new Error('could not locate inline canon() in verify.html');
const canonSource = html.slice(start, end);
const context = {};
vm.createContext(context);
vm.runInContext(canonSource + '\nthis.canon = canon;', context);
const canon = context.canon;

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

function assertThrows(fn, label) {
  let threw = false;
  try {
    fn();
  } catch (e) {
    threw = true;
  }
  assert(threw, `expected canon() to throw for ${label}`);
}

const vectors = JSON.parse(fs.readFileSync(path.join(rootDir, 'tests/fixtures/canon_vectors.json'), 'utf8'));
assert(Array.isArray(vectors), 'canon vectors must be an array');
for (let i = 0; i < vectors.length; i++) {
  const item = vectors[i];
  const actual = canon(item.value);
  assert(actual === item.canon, `vector ${i}: got ${actual}, expected ${item.canon}`);
}

for (const [value, label] of [
  [1.5, 'float 1.5'],
  [-0.25, 'negative float'],
  [{ nested: [1.5] }, 'nested float'],
  [9007199254740993, '9007199254740993'],
  [Number.MAX_SAFE_INTEGER + 1, 'Number.MAX_SAFE_INTEGER + 1'],
  [-9007199254740993, '-9007199254740993'],
  [NaN, 'NaN'],
  [Infinity, 'Infinity'],
]) {
  assertThrows(() => canon(value), label);
}

// Salt validation contract used by verify.html's slot checks.
const saltPattern = /^[0-9a-f]{32}$/;
assert(saltPattern.test('0123456789abcdef0123456789abcdef'), 'valid salt must match');
assert(!saltPattern.test('0123456789ABCDEF0123456789abcdef'), 'uppercase salt must fail');
assert(!saltPattern.test('0123456789abcdef0123456789abcde'), 'short salt must fail');
assert(!saltPattern.test('g123456789abcdef0123456789abcdef'), 'non-hex salt must fail');
assert(!saltPattern.test('0123456789abcdef0123456789abcdef\n'), 'salt with newline must fail');
assert(html.includes('salt must be 32 lowercase hex'), 'verify.html must report the salt error message');
assert(html.includes('/^[0-9a-f]{32}$/'), 'verify.html must use the 32 lowercase hex salt regex');

console.log(`verify inline sync OK: ${vectors.length} canon vectors and salt checks`);
