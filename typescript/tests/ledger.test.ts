import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  AUDIT_BUNDLE_SCHEMA,
  buildCanonicalEnvelope,
  buildMerkleProofWebCrypto,
  canonicalizeJson,
  computeMerkleRootWebCrypto,
  createSignedAuditBundle,
  GENESIS_HASH,
  ISSUER_BRAND,
  type LedgerEntry,
  type LedgerPubkeyResponse,
  sha256Hex,
  verifyChainWebCrypto,
  verifyCheckpointWebCrypto,
  verifyMerkleProofWebCrypto,
} from '../src/index.ts';

async function generateTestChain(count: number): Promise<{
  pubkey: LedgerPubkeyResponse;
  entries: LedgerEntry[];
}> {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  );
  const rawPub = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey)
  );
  const pubB64 = Buffer.from(rawPub).toString('base64');
  const pubHex = Buffer.from(rawPub).toString('hex');
  const keyId = (await sha256Hex(rawPub)).slice(0, 16);

  const entries: LedgerEntry[] = [];
  let prevHash = GENESIS_HASH;

  for (let seq = 1; seq <= count; seq++) {
    const payload = {
      id: `evt_ts_test_${seq}`,
      type: 'checkout.session.completed',
      data: { amount_total: seq * 19900, currency: 'usd', nested: { z: 1, a: 2 } },
    };
    const payloadSha = await sha256Hex(canonicalizeJson(payload));
    const timestamp = `2026-12-06T02:00:0${seq}Z`;
    const envelopeStr = buildCanonicalEnvelope({
      seq,
      event_id: payload.id,
      event_type: payload.type,
      timestamp,
      prev_hash: prevHash,
      canonical_payload_sha256: payloadSha,
    });
    const entryHash = await sha256Hex(envelopeStr);
    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: 'Ed25519' },
      keyPair.privateKey,
      new TextEncoder().encode(envelopeStr)
    );

    entries.push({
      seq,
      event_id: payload.id,
      event_type: payload.type,
      timestamp,
      canonical_payload_sha256: payloadSha,
      prev_hash: prevHash,
      entry_hash: entryHash,
      signature_b64: Buffer.from(sigBuf).toString('base64'),
      key_id: keyId,
      payload,
    });
    prevHash = entryHash;
  }

  return {
    pubkey: {
      issuer: ISSUER_BRAND,
      algorithm: 'Ed25519',
      canonicalization: 'RFC-8785-JCS',
      public_key_b64: pubB64,
      public_key_hex: pubHex,
      key_id: keyId,
    },
    entries,
  };
}

test('W3C Web Crypto verifies a valid Ed25519 hash-chained receipt sequence', async () => {
  const { pubkey, entries } = await generateTestChain(5);
  const report = await verifyChainWebCrypto(entries, pubkey.public_key_b64);

  assert.equal(report.verified, true);
  assert.equal(report.checkedCount, 5);
  assert.equal(report.failureCount, 0);
  assert.equal(report.headHash, entries[4].entry_hash);
  for (const r of report.results) {
    assert.equal(r.verified, true);
    assert.equal(r.signatureValid, true);
    assert.equal(r.prevHashValid, true);
    assert.equal(r.payloadHashValid, true);
  }
});

test('Detects single-bit payload tampering client-side via canonical SHA-256 mismatch', async () => {
  const { pubkey, entries } = await generateTestChain(4);
  const tampered = structuredClone(entries);
  (tampered[2].payload.data as { amount_total: number }).amount_total ^= 1;

  const report = await verifyChainWebCrypto(tampered, pubkey.public_key_b64);
  assert.equal(report.verified, false);
  assert.equal(report.failureCount, 1);
  assert.equal(report.results[2].verified, false);
  assert.equal(report.results[2].payloadHashValid, false);
});

test('Detects broken prev_hash chain link and signature invalidation', async () => {
  const { pubkey, entries } = await generateTestChain(4);
  const broken = structuredClone(entries);
  const orig = broken[1].prev_hash;
  broken[1].prev_hash = (orig[0] === 'a' ? 'b' : 'a') + orig.slice(1);

  const report = await verifyChainWebCrypto(broken, pubkey.public_key_b64);
  assert.equal(report.verified, false);
  assert.equal(report.results[1].prevHashValid, false);
  assert.equal(report.results[1].entryHashValid, false);
  assert.equal(report.results[1].signatureValid, false);
});

test('Exports Signed Audit Bundle (.json) with offline-verifiable Merkle proofs and strict IMB Labs schema', async () => {
  const { pubkey, entries } = await generateTestChain(5);
  const bundle = await createSignedAuditBundle(entries, pubkey);

  assert.equal(bundle.schema_version, AUDIT_BUNDLE_SCHEMA);
  assert.equal(bundle.issuer, ISSUER_BRAND);
  assert.equal(bundle.algorithm, 'Ed25519');
  assert.equal(bundle.entry_count, 5);
  assert.equal(bundle.verified, true);
  assert.equal(bundle.merkle_proofs.length, 5);

  const recomputedRoot = await computeMerkleRootWebCrypto(entries.map((e) => e.entry_hash));
  assert.equal(bundle.merkle_root, recomputedRoot);

  for (let i = 0; i < bundle.merkle_proofs.length; i++) {
    const item = bundle.merkle_proofs[i];
    const ok = await verifyMerkleProofWebCrypto(
      item.entry_hash,
      item.merkle_proof,
      bundle.merkle_root
    );
    assert.equal(ok, true, `Merkle proof failed at index ${i}`);

    const directProof = await buildMerkleProofWebCrypto(
      entries.map((e) => e.entry_hash),
      i
    );
    assert.deepEqual(item.merkle_proof, directProof);
  }
});

test('Cross-language interoperability: Python OpenSSL Ed25519 receipts verify in TypeScript W3C Web Crypto', async () => {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(__dirname, '../..');
  const seedB64 = crypto.randomBytes(32).toString('base64');

  const pyScript = `
import json, tempfile
from pathlib import Path
from src.ed25519_crypto import Ed25519KeyPair
from src.ledger import LedgerService

with tempfile.TemporaryDirectory() as d:
    kp = Ed25519KeyPair.from_env_or_ephemeral(${JSON.stringify(seedB64)})
    svc = LedgerService(keypair=kp, strict_pg=False, jsonl_path=Path(d) / "l.jsonl")
    svc.append_event(event_id="evt_py_1", event_type="checkout.session.completed", payload={"id": "evt_py_1", "amount": 4800, "meta": {"b": [1, 2], "a": "ok"}})
    svc.append_event(event_id="evt_py_2", event_type="payment_intent.payment_failed", payload={"id": "evt_py_2", "amount": 9500, "unicode": "Receipt — Verified"})
    svc.create_merkle_checkpoint()
    print(json.dumps(svc.export_audit_bundle(limit=50)))
`;

  const stdout = execFileSync('python3', ['-c', pyScript], {
    cwd: repoRoot,
    env: { ...process.env, PYTHONPATH: path.join(repoRoot, 'python') },
    encoding: 'utf-8',
  });

  const pyBundle = JSON.parse(stdout.trim());
  const report = await verifyChainWebCrypto(pyBundle.entries, pyBundle.public_key_b64);
  assert.equal(report.verified, true);
  assert.equal(report.checkedCount, 2);
  assert.equal(report.merkleRoot, pyBundle.merkle_root);
  assert.equal(Array.isArray(pyBundle.merkle_checkpoints), true);
  assert.equal(pyBundle.merkle_checkpoints.length, 1);
  const ckptOk = await verifyCheckpointWebCrypto(
    pyBundle.merkle_checkpoints[0],
    pyBundle.public_key_b64
  );
  assert.equal(ckptOk, true);
});
