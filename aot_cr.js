(function (global) {
  'use strict';

  const SCHEMA_VERSION = 'aot-cr1';
  const SLOT_KEYS = [
    'schemaVersion',
    'createdAt',
    'quoteTimestamp',
    'originChain',
    'destinationChain',
    'amountIn',
    'amountOut',
    'originAsset',
    'destinationAsset',
    'recipient',
    'depositAddress',
    'status',
    'originTxHashes',
    'destinationTxHashes',
    'nearTxHashes',
    'raw_1click_quote',
    'raw_1click_status',
  ];
  const SLOT_COUNT = SLOT_KEYS.length;
  const CHAIN_ALIASES = {
    bnb: 'bsc', bsc: 'bsc', eth: 'ethereum', ethereum: 'ethereum', base: 'base',
    arb: 'arbitrum', arbitrum: 'arbitrum', op: 'optimism', optimism: 'optimism',
    avax: 'avalanche', avalanche: 'avalanche', poly: 'polygon', polygon: 'polygon',
    matic: 'polygon', near: 'near', sol: 'solana', solana: 'solana',
    btc: 'bitcoin', bitcoin: 'bitcoin', tron: 'tron',
  };

  const enc = new TextEncoder();

  function canon(value) {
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
      const keys = Object.keys(value).filter(k => value[k] !== undefined);
      for (const k of keys) {
        if (typeof k !== 'string') throw new Error('object keys must be strings');
      }
      keys.sort();
      return '{' + keys.map(k => JSON.stringify(k) + ':' + canon(value[k])).join(',') + '}';
    }
    throw new Error(`unsupported value type in canonical JSON: ${t}`);
  }

  function validateSalt(salt) {
    if (typeof salt !== 'string' || salt.length !== 32 || !/^[0-9a-f]{32}$/.test(salt)) {
      throw new Error('salt must be 32 lowercase hex characters (16 bytes)');
    }
    return salt;
  }

  function bytesToHex(bytes) {
    let out = '';
    for (const b of bytes) out += b.toString(16).padStart(2, '0');
    return out;
  }

  async function sha256Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  function randomSalt() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return bytesToHex(bytes);
  }

  function randomSalts(count) {
    return Array.from({ length: count === undefined ? SLOT_COUNT : count }, () => randomSalt());
  }

  async function leafHash(idx, key, value, salt) {
    validateSalt(salt);
    const payload = `AOT-CR1:leaf:${idx}:${key}:${canon(value)}:${salt}`;
    return sha256Hex(enc.encode(payload));
  }

  async function nodeHash(leftHex, rightHex) {
    return sha256Hex(enc.encode(`AOT-CR1:node:${leftHex}${rightHex}`));
  }

  async function merkleRoot(leaves) {
    if (!Array.isArray(leaves) || !leaves.length) {
      throw new Error('merkle tree needs at least one leaf');
    }
    let level = leaves.slice();
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        if (i + 1 < level.length) next.push(await nodeHash(level[i], level[i + 1]));
        else next.push(level[i]);
      }
      level = next;
    }
    if (typeof level[0] !== 'string' || level[0].length !== 64) {
      throw new Error('merkle root must be 64 hex characters');
    }
    return level[0];
  }

  async function makeProof(leaves, i) {
    if (!Array.isArray(leaves) || !Number.isInteger(i) || i < 0 || i >= leaves.length) {
      throw new Error('leaf index out of range');
    }
    let level = leaves.slice();
    let idx = i;
    const proof = [];
    while (level.length > 1) {
      const next = [];
      for (let j = 0; j < level.length; j += 2) {
        if (j + 1 < level.length) {
          if (j === idx) proof.push({ side: 'R', hash: level[j + 1] });
          else if (j + 1 === idx) proof.push({ side: 'L', hash: level[j] });
          next.push(await nodeHash(level[j], level[j + 1]));
        } else {
          next.push(level[j]);
        }
      }
      idx = Math.floor(idx / 2);
      level = next;
    }
    return proof;
  }

  function deriveChain(asset) {
    if (typeof asset !== 'string' || !asset) return null;
    let raw = asset;
    if (raw.startsWith('nep141:')) raw = raw.slice(7);
    const head = raw.split('-')[0].split('.')[0].toLowerCase();
    return CHAIN_ALIASES[head] || head;
  }

  function txHashes(items) {
    if (!Array.isArray(items)) return [];
    const out = [];
    for (const item of items) {
      if (typeof item === 'string') out.push(item);
      else if (item && typeof item === 'object' && typeof item.hash === 'string') out.push(item.hash);
    }
    return out;
  }

  function normalizeInputs(quoteOrStatus, statusObj) {
    if (statusObj !== undefined && statusObj !== null) {
      let quote = quoteOrStatus;
      if (quote && typeof quote === 'object' && Object.prototype.hasOwnProperty.call(quote, 'quoteResponse')) {
        quote = quote.quoteResponse;
      }
      return { quote, status: statusObj };
    }
    const data = quoteOrStatus;
    if (data && typeof data === 'object' && Object.prototype.hasOwnProperty.call(data, 'quoteResponse')) {
      return { quote: data.quoteResponse, status: data };
    }
    if (data && typeof data === 'object' && 'quote' in data && 'quoteRequest' in data) {
      return { quote: data, status: null };
    }
    if (data && typeof data === 'object' && 'swapDetails' in data && 'quote' in data) {
      return { quote: data, status: data };
    }
    return { quote: data, status: null };
  }

  function nowIsoUtc() {
    return new Date().toISOString().slice(0, 19) + 'Z';
  }

  async function buildReceipt(quoteOrStatus, statusObjOrNull, opts) {
    const options = opts || {};
    const { quote, status } = normalizeInputs(quoteOrStatus, statusObjOrNull);
    if (!quote || typeof quote !== 'object' || !quote.quoteRequest || typeof quote.quoteRequest !== 'object') {
      throw new Error('input must contain a quote response with quoteRequest and quote');
    }
    const qr = quote.quoteRequest;
    const qt = quote.quote && typeof quote.quote === 'object' ? quote.quote : {};
    const sd = status && typeof status === 'object' && status.swapDetails && typeof status.swapDetails === 'object'
      ? status.swapDetails : {};
    const createdAt = options.createdAt !== undefined && options.createdAt !== null
      ? options.createdAt : nowIsoUtc();
    const hasAmountOut = Object.prototype.hasOwnProperty.call(sd, 'amountOut') && sd.amountOut !== undefined;
    const amountOut = hasAmountOut ? sd.amountOut
      : (qt.amountOut !== undefined ? qt.amountOut : null);
    const values = [
      SCHEMA_VERSION,
      createdAt,
      quote.timestamp !== undefined ? quote.timestamp : null,
      deriveChain(qr.originAsset),
      deriveChain(qr.destinationAsset),
      qr.amount !== undefined ? qr.amount : null,
      amountOut,
      qr.originAsset !== undefined ? qr.originAsset : null,
      qr.destinationAsset !== undefined ? qr.destinationAsset : null,
      qr.recipient !== undefined ? qr.recipient : null,
      qt.depositAddress !== undefined ? qt.depositAddress : null,
      status && status.status !== undefined ? status.status : null,
      txHashes(sd.originChainTxHashes),
      txHashes(sd.destinationChainTxHashes),
      Array.isArray(sd.nearTxHashes) ? sd.nearTxHashes.slice() : [],
      quote,
      status === undefined ? null : status,
    ];

    let salts;
    if (options.salts !== undefined && options.salts !== null) {
      if (!Array.isArray(options.salts) || options.salts.length !== SLOT_COUNT) {
        throw new Error(`expected ${SLOT_COUNT} salts`);
      }
      salts = options.salts.slice();
    } else {
      salts = randomSalts(SLOT_COUNT);
    }

    const slots = [];
    for (let i = 0; i < SLOT_COUNT; i++) {
      const key = SLOT_KEYS[i];
      const value = values[i];
      const salt = salts[i];
      slots.push({
        index: i,
        key,
        value,
        salt,
        leaf: await leafHash(i, key, value, salt),
      });
    }
    const leaves = slots.map(s => s.leaf);
    const root = await merkleRoot(leaves);
    return {
      schema: SCHEMA_VERSION,
      slots,
      merkle: { algo: SCHEMA_VERSION, root, leaves },
    };
  }

  function merkleBlock(receipt) {
    const slots = receipt.slots.slice().sort((a, b) => a.index - b.index);
    return {
      algo: (receipt.merkle && receipt.merkle.algo) || SCHEMA_VERSION,
      root: receipt.merkle.root,
      leaves: slots.map(s => ({ index: s.index, key: s.key, hash: s.leaf })),
    };
  }

  async function buildView(receipt, revealedIndexes) {
    if (!receipt || !Array.isArray(receipt.slots) || receipt.slots.length !== SLOT_COUNT) {
      throw new Error(`receipt must contain exactly ${SLOT_COUNT} slots`);
    }
    const slots = receipt.slots.slice().sort((a, b) => a.index - b.index);
    const leaves = slots.map(s => s.leaf);
    const selected = Array.from(new Set(revealedIndexes || [])).sort((a, b) => a - b);
    const revealed = [];
    for (const idx of selected) {
      if (!Number.isInteger(idx) || idx < 0 || idx >= SLOT_COUNT) {
        throw new Error(`field index out of range: ${idx}`);
      }
      const slot = slots[idx];
      revealed.push({
        index: idx,
        key: slot.key,
        value: slot.value,
        salt: slot.salt,
        proof: await makeProof(leaves, idx),
      });
    }
    return {
      schema: 'aot-cr1-view',
      merkle: merkleBlock(receipt),
      revealed,
      anchor: null,
    };
  }

  async function buildFull(receipt) {
    if (!receipt || !Array.isArray(receipt.slots) || receipt.slots.length !== SLOT_COUNT) {
      throw new Error(`receipt must contain exactly ${SLOT_COUNT} slots`);
    }
    const slots = receipt.slots.slice().sort((a, b) => a.index - b.index).map(s => ({
      index: s.index,
      key: s.key,
      value: s.value,
      salt: s.salt,
      leaf: s.leaf,
    }));
    return {
      schema: 'aot-cr1-full',
      merkle: merkleBlock(receipt),
      slots,
      anchor: null,
    };
  }

  const api = {
    SCHEMA_VERSION,
    SLOT_KEYS,
    SLOT_COUNT,
    canon,
    validateSalt,
    randomSalt,
    randomSalts,
    leafHash,
    nodeHash,
    merkleRoot,
    makeProof,
    deriveChain,
    buildReceipt,
    buildView,
    buildFull,
  };

  global.AOTCR = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
