/**
 * IMB Labs / The Total Authority LLC
 * Zero-dependency isomorphic W3C Web Crypto Ed25519 ledger verifier, RFC 8785 canonicalizer,
 * multi-tenant Merkle checkpoint verifier, and SHA-256 Merkle inclusion proof exporter.
 */

export const GENESIS_HASH = '0'.repeat(64);
export const AUDIT_BUNDLE_SCHEMA = 'imb-ledger-audit-bundle/v1';
export const ISSUER_BRAND = 'IMB Labs / The Total Authority LLC';

export interface LedgerEntry {
  seq: number;
  event_id: string;
  event_type: string;
  timestamp: string;
  canonical_payload_sha256: string;
  prev_hash: string;
  entry_hash: string;
  signature_b64: string;
  key_id?: string;
  tenant_id?: string;
  payload: Record<string, unknown>;
}

export interface SignedMerkleCheckpoint {
  tenant_id: string;
  checkpoint_seq: number;
  through_entry_seq: number;
  head_hash: string;
  merkle_root: string;
  prev_checkpoint_hash: string;
  checkpoint_hash: string;
  rfc3161_message_imprint_sha256: string;
  anchored_at: string;
  key_id: string;
  signature_b64: string;
}

export interface LedgerPubkeyResponse {
  issuer: string;
  algorithm: 'Ed25519';
  canonicalization?: string;
  public_key_b64: string;
  public_key_hex: string;
  key_id: string;
}

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

export interface EntryVerificationResult {
  seq: number;
  event_id: string;
  event_type: string;
  timestamp: string;
  verified: boolean;
  signatureValid: boolean;
  payloadHashValid: boolean;
  prevHashValid: boolean;
  entryHashValid: boolean;
  seqValid: boolean;
  expectedPrevHash: string;
  recomputedPayloadHash: string;
  recomputedEntryHash: string;
  reasons: string[];
}

export interface ChainVerificationReport {
  verified: boolean;
  checkedCount: number;
  headHash: string;
  merkleRoot: string;
  publicKeyB64: string;
  results: EntryVerificationResult[];
  failureCount: number;
}

export interface SignedAuditBundle {
  schema_version: typeof AUDIT_BUNDLE_SCHEMA;
  issuer: typeof ISSUER_BRAND;
  tenant_id: string;
  generated_at: string;
  algorithm: 'Ed25519';
  canonicalization: 'RFC-8785-JCS';
  hash_function: 'SHA-256';
  public_key_b64: string;
  public_key_hex: string;
  key_id: string;
  genesis_hash: string;
  head_hash: string;
  merkle_root: string;
  entry_count: number;
  verified: boolean;
  entries: Array<
    LedgerEntry & {
      client_verified: boolean;
      recomputed_canonical_payload_sha256: string;
      recomputed_entry_hash: string;
    }
  >;
  merkle_proofs: Array<{
    seq: number;
    entry_hash: string;
    merkle_proof: MerkleProofStep[];
  }>;
  merkle_checkpoints?: SignedMerkleCheckpoint[];
}

function escapeJcsString(str: string): string {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x08) {
      out += '\\b';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0c) {
      out += '\\f';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (code < 0x20) {
      out += '\\u' + code.toString(16).padStart(4, '0');
    } else {
      out += str[i];
    }
  }
  out += '"';
  return out;
}

function compareUtf16CodeUnits(a: string, b: string): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS).
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new Error('RFC 8785 canonical JSON forbids NaN and Infinity');
    }
    if (Object.is(num, -0) || num === 0) return '0';
    return JSON.stringify(num);
  }
  if (t === 'string') {
    return escapeJcsString(value as string);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']';
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf16CodeUnits);
    return (
      '{' +
      keys.map((k) => `${escapeJcsString(k)}:${canonicalizeJson(obj[k])}`).join(',') +
      '}'
    );
  }
  throw new Error(`Unsupported value type in RFC 8785 canonicalizer: ${t}`);
}

export function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.trim();
  if (typeof globalThis.atob === 'function') {
    const binary = globalThis.atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  throw new Error('Base64 decoder unavailable in runtime');
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex digest');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const buf = new Uint8Array(data.byteLength);
  buf.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', buf);
  return bytesToHex(new Uint8Array(digest));
}

export function buildCanonicalEnvelope(entry: {
  seq: number;
  event_id: string;
  event_type: string;
  timestamp: string;
  prev_hash: string;
  canonical_payload_sha256: string;
}): string {
  return canonicalizeJson({
    canonical_payload_sha256: entry.canonical_payload_sha256,
    event_id: entry.event_id,
    event_type: entry.event_type,
    prev_hash: entry.prev_hash,
    seq: entry.seq,
    timestamp: entry.timestamp,
  });
}

export function buildCheckpointCanonicalEnvelope(ckpt: {
  tenant_id: string;
  checkpoint_seq: number;
  through_entry_seq: number;
  head_hash: string;
  merkle_root: string;
  prev_checkpoint_hash: string;
  anchored_at: string;
}): string {
  return canonicalizeJson({
    anchored_at: ckpt.anchored_at,
    checkpoint_seq: ckpt.checkpoint_seq,
    head_hash: ckpt.head_hash,
    merkle_root: ckpt.merkle_root,
    prev_checkpoint_hash: ckpt.prev_checkpoint_hash,
    tenant_id: ckpt.tenant_id,
    through_entry_seq: ckpt.through_entry_seq,
  });
}

/**
 * Import 32-byte raw Ed25519 public key via native W3C Web Crypto API.
 */
export async function importEd25519PublicKey(publicKeyB64: string): Promise<CryptoKey> {
  const rawBytes = base64ToBytes(publicKeyB64);
  if (rawBytes.byteLength !== 32) {
    throw new Error(`Ed25519 raw public key must be 32 bytes, got ${rawBytes.byteLength}`);
  }
  const keyBuf = new Uint8Array(32);
  keyBuf.set(rawBytes);
  return globalThis.crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'Ed25519' },
    false,
    ['verify']
  );
}

export async function verifyCheckpointWebCrypto(
  checkpoint: SignedMerkleCheckpoint,
  publicKeyB64: string
): Promise<boolean> {
  const cryptoKey = await importEd25519PublicKey(publicKeyB64);
  const canonicalEnv = buildCheckpointCanonicalEnvelope(checkpoint);
  const recomputedHash = await sha256Hex(canonicalEnv);
  if (recomputedHash.toLowerCase() !== checkpoint.checkpoint_hash.toLowerCase()) {
    return false;
  }
  try {
    const sigRaw = base64ToBytes(checkpoint.signature_b64);
    if (sigRaw.byteLength !== 64) return false;
    const sigBuf = new Uint8Array(64);
    sigBuf.set(sigRaw);
    const msgBytes = new TextEncoder().encode(canonicalEnv);
    const msgBuf = new Uint8Array(msgBytes.byteLength);
    msgBuf.set(msgBytes);
    return await globalThis.crypto.subtle.verify(
      { name: 'Ed25519' },
      cryptoKey,
      sigBuf,
      msgBuf
    );
  } catch {
    return false;
  }
}

async function merkleLeafHash(entryHashHex: string): Promise<string> {
  const raw = hexToBytes(entryHashHex);
  const prefixed = new Uint8Array(1 + raw.length);
  prefixed[0] = 0x00;
  prefixed.set(raw, 1);
  return sha256Hex(prefixed);
}

async function merkleNodeHash(leftHex: string, rightHex: string): Promise<string> {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  const combined = new Uint8Array(1 + left.length + right.length);
  combined[0] = 0x01;
  combined.set(left, 1);
  combined.set(right, 1 + left.length);
  return sha256Hex(combined);
}

export async function computeMerkleRootWebCrypto(entryHashes: string[]): Promise<string> {
  if (entryHashes.length === 0) return GENESIS_HASH;
  let level = await Promise.all(entryHashes.map((h) => merkleLeafHash(h)));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(await merkleNodeHash(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0];
}

export async function buildMerkleProofWebCrypto(
  entryHashes: string[],
  targetIndex: number
): Promise<MerkleProofStep[]> {
  if (targetIndex < 0 || targetIndex >= entryHashes.length) {
    throw new RangeError('targetIndex out of bounds for Merkle proof');
  }
  let level = await Promise.all(entryHashes.map((h) => merkleLeafHash(h)));
  const proof: MerkleProofStep[] = [];
  let idx = targetIndex;

  while (level.length > 1) {
    if (idx % 2 === 0) {
      if (idx + 1 < level.length) {
        proof.push({ position: 'right', hash: level[idx + 1] });
      }
    } else {
      proof.push({ position: 'left', hash: level[idx - 1] });
    }
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(await merkleNodeHash(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export async function verifyMerkleProofWebCrypto(
  entryHashHex: string,
  proof: MerkleProofStep[],
  expectedRootHex: string
): Promise<boolean> {
  let current = await merkleLeafHash(entryHashHex);
  for (const step of proof) {
    if (!/^[0-9a-fA-F]{64}$/.test(step.hash)) return false;
    if (step.position === 'right') {
      current = await merkleNodeHash(current, step.hash);
    } else if (step.position === 'left') {
      current = await merkleNodeHash(step.hash, current);
    } else {
      return false;
    }
  }
  return current.toLowerCase() === expectedRootHex.toLowerCase();
}

export async function verifyEntryWebCrypto(
  entry: LedgerEntry,
  cryptoKey: CryptoKey,
  expectedPrevHash: string,
  expectedSeq: number
): Promise<EntryVerificationResult> {
  const reasons: string[] = [];
  const seqValid = entry.seq === expectedSeq;
  if (!seqValid) {
    reasons.push(`Sequence mismatch: expected ${expectedSeq}, got ${entry.seq}`);
  }

  const prevHashValid = entry.prev_hash.toLowerCase() === expectedPrevHash.toLowerCase();
  if (!prevHashValid) {
    reasons.push(`Broken prev_hash chain link at seq ${entry.seq}`);
  }

  const recomputedPayloadHash = await sha256Hex(canonicalizeJson(entry.payload));
  const payloadHashValid =
    recomputedPayloadHash.toLowerCase() === entry.canonical_payload_sha256.toLowerCase();
  if (!payloadHashValid) {
    reasons.push('Payload canonical SHA-256 mismatch (payload tampered)');
  }

  const canonicalEnvelope = buildCanonicalEnvelope(entry);
  const recomputedEntryHash = await sha256Hex(canonicalEnvelope);
  const entryHashValid =
    recomputedEntryHash.toLowerCase() === entry.entry_hash.toLowerCase();
  if (!entryHashValid) {
    reasons.push('Envelope SHA-256 digest does not match entry_hash');
  }

  let signatureValid = false;
  try {
    const sigRaw = base64ToBytes(entry.signature_b64);
    if (sigRaw.byteLength === 64) {
      const sigBuf = new Uint8Array(64);
      sigBuf.set(sigRaw);
      const msgBytes = new TextEncoder().encode(canonicalEnvelope);
      const msgBuf = new Uint8Array(msgBytes.byteLength);
      msgBuf.set(msgBytes);
      signatureValid = await globalThis.crypto.subtle.verify(
        { name: 'Ed25519' },
        cryptoKey,
        sigBuf,
        msgBuf
      );
    }
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    reasons.push('Ed25519 signature rejected by W3C Web Crypto');
  }

  return {
    seq: entry.seq,
    event_id: entry.event_id,
    event_type: entry.event_type,
    timestamp: entry.timestamp,
    verified:
      seqValid && prevHashValid && payloadHashValid && entryHashValid && signatureValid,
    signatureValid,
    payloadHashValid,
    prevHashValid,
    entryHashValid,
    seqValid,
    expectedPrevHash,
    recomputedPayloadHash,
    recomputedEntryHash,
    reasons,
  };
}

export async function verifyChainWebCrypto(
  entries: LedgerEntry[],
  publicKeyB64: string,
  startPrevHash: string = GENESIS_HASH,
  startSeq: number = 1
): Promise<ChainVerificationReport> {
  const cryptoKey = await importEd25519PublicKey(publicKeyB64);
  const results: EntryVerificationResult[] = [];
  let expectedPrev = startPrevHash;
  let expectedSeq = startSeq;

  for (const entry of entries) {
    const res = await verifyEntryWebCrypto(entry, cryptoKey, expectedPrev, expectedSeq);
    results.push(res);
    expectedPrev = entry.entry_hash;
    expectedSeq = entry.seq + 1;
  }

  const validHashes = entries.every((e) => /^[0-9a-fA-F]{64}$/.test(e.entry_hash));
  const merkleRoot =
    entries.length > 0 && validHashes
      ? await computeMerkleRootWebCrypto(entries.map((e) => e.entry_hash))
      : GENESIS_HASH;

  const failureCount = results.filter((r) => !r.verified).length;
  return {
    verified: failureCount === 0,
    checkedCount: entries.length,
    headHash: entries.length > 0 ? entries[entries.length - 1].entry_hash : startPrevHash,
    merkleRoot,
    publicKeyB64,
    results,
    failureCount,
  };
}

export async function createSignedAuditBundle(
  entries: LedgerEntry[],
  pubkey: LedgerPubkeyResponse,
  options?: {
    tenantId?: string;
    checkpoints?: SignedMerkleCheckpoint[];
  }
): Promise<SignedAuditBundle> {
  const report = await verifyChainWebCrypto(entries, pubkey.public_key_b64);
  const entryHashes = entries.map((e) => e.entry_hash);
  const merkleProofs: SignedAuditBundle['merkle_proofs'] = [];

  for (let i = 0; i < entries.length; i++) {
    const proof = await buildMerkleProofWebCrypto(entryHashes, i);
    merkleProofs.push({
      seq: entries[i].seq,
      entry_hash: entries[i].entry_hash,
      merkle_proof: proof,
    });
  }

  return {
    schema_version: AUDIT_BUNDLE_SCHEMA,
    issuer: ISSUER_BRAND,
    tenant_id: options?.tenantId || 'default',
    generated_at: new Date().toISOString(),
    algorithm: 'Ed25519',
    canonicalization: 'RFC-8785-JCS',
    hash_function: 'SHA-256',
    public_key_b64: pubkey.public_key_b64,
    public_key_hex: pubkey.public_key_hex,
    key_id: pubkey.key_id,
    genesis_hash: GENESIS_HASH,
    head_hash: report.headHash,
    merkle_root: report.merkleRoot,
    entry_count: entries.length,
    verified: report.verified,
    entries: entries.map((e, idx) => ({
      ...e,
      client_verified: report.results[idx].verified,
      recomputed_canonical_payload_sha256: report.results[idx].recomputedPayloadHash,
      recomputed_entry_hash: report.results[idx].recomputedEntryHash,
    })),
    merkle_proofs: merkleProofs,
    ...(options?.checkpoints && options.checkpoints.length > 0
      ? { merkle_checkpoints: options.checkpoints }
      : {}),
  };
}
