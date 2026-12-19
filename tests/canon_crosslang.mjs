import fs from 'node:fs';

export function canon(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new Error(`invalid canonical number: ${value}`);
    }
    return String(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map(v => (v === undefined ? 'null' : canon(v))).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canon(value[k])).join(',') + '}';
  }
  throw new Error(`unsupported value type in canonical JSON: ${t}`);
}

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

const fixtureUrl = new URL('./fixtures/canon_vectors.json', import.meta.url);
const vectors = JSON.parse(fs.readFileSync(fixtureUrl, 'utf8'));
assert(Array.isArray(vectors), 'fixture must be an array');
for (let i = 0; i < vectors.length; i++) {
  const item = vectors[i];
  const actual = canon(item.value);
  assert(actual === item.canon, `vector ${i}: got ${actual}, expected ${item.canon}`);
}

const negativeValues = [
  [1.5, 'float 1.5'],
  [-0.25, 'negative float'],
  [{ a: 1.5 }, 'nested float'],
  [1.5, 'float in array'],
  [9007199254740993, '9007199254740993'],
  [Number.MAX_SAFE_INTEGER + 1, 'Number.MAX_SAFE_INTEGER + 1'],
  [-(Number.MAX_SAFE_INTEGER + 1), '-(Number.MAX_SAFE_INTEGER + 1)'],
  [-9007199254740993, '-9007199254740993'],
  [NaN, 'NaN'],
  [Infinity, 'Infinity'],
];
for (const [value, label] of negativeValues) {
  assertThrows(() => canon(value), label);
}

console.log(`canon cross-language OK: ${vectors.length} vectors, ${negativeValues.length} negative cases`);
