import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import AOTCR from '../aot_cr.js';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = name => JSON.parse(fs.readFileSync(path.join(rootDir, name), 'utf8'));
const quote = read('examples/2026-12-17/swap1_quote.json');
const status = read('examples/2026-12-17/swap1_status.json');
const exampleReceipt = read('examples/2026-12-17/receipt.aot.json');
const exampleView = read('examples/2026-12-17/view.json');
const exampleFull = read('examples/2026-12-17/full.json');

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const sortedExampleSlots = exampleReceipt.slots.slice().sort((a, b) => a.index - b.index);
const salts = sortedExampleSlots.map(s => s.salt);
const createdAt = exampleReceipt.slots.find(s => s.index === 1).value;

const receipt = await AOTCR.buildReceipt(quote, status, { createdAt, salts });
assert(receipt.merkle.root === 'ce738f9fb3b7413e011ca3a190cc50fadd30095f3d3a55cda171912a57db8174',
  `unexpected root: ${receipt.merkle.root}`);
assert(AOTCR.canon(receipt) === AOTCR.canon(exampleReceipt), 'built receipt does not match example receipt');
assert(AOTCR.canon(receipt.merkle.leaves) === AOTCR.canon(exampleReceipt.merkle.leaves),
  'built leaves do not match example leaves');

const view = await AOTCR.buildView(receipt, [0, 1, 5, 6, 11]);
assert(view.schema === 'aot-cr1-view', 'view schema mismatch');
assert(view.anchor === null, 'draft view anchor must be null');
assert(AOTCR.canon(view.merkle) === AOTCR.canon(exampleView.merkle), 'view merkle mismatch');
assert(AOTCR.canon(view.revealed) === AOTCR.canon(exampleView.revealed), 'view revealed mismatch');

const full = await AOTCR.buildFull(receipt);
assert(full.schema === 'aot-cr1-full', 'full schema mismatch');
assert(full.anchor === null, 'draft full anchor must be null');
assert(AOTCR.canon(full.merkle) === AOTCR.canon(exampleFull.merkle), 'full merkle mismatch');
assert(AOTCR.canon(full.slots) === AOTCR.canon(exampleFull.slots), 'full slots mismatch');

const quoteOnly = await AOTCR.buildReceipt(quote, null, { createdAt, salts });
assert(quoteOnly.slots[16].value === null, 'slot 16 must be null without status');
assert(quoteOnly.slots[11].value === null, 'slot 11 must be null without status');
assert(Array.isArray(quoteOnly.slots[12].value) && quoteOnly.slots[12].value.length === 0,
  'slot 12 must be an empty array without status');

const badQuote = JSON.parse(JSON.stringify(quote));
badQuote.quote.amountOut = 1.5;
let threw = false;
try {
  await AOTCR.buildReceipt(badQuote, null, { createdAt, salts });
} catch (e) {
  threw = true;
}
assert(threw, 'float value must be rejected by buildReceipt/canon');

console.log(`builder cross-language OK: root ${receipt.merkle.root}`);
