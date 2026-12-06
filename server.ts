import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';

import {
  AUDIT_BUNDLE_SCHEMA,
  buildCanonicalEnvelope,
  buildCheckpointCanonicalEnvelope,
  buildMerkleProofWebCrypto,
  canonicalizeJson,
  computeMerkleRootWebCrypto,
  GENESIS_HASH,
  ISSUER_BRAND,
  type LedgerEntry,
  type LedgerPubkeyResponse,
  type SignedMerkleCheckpoint,
  verifyChainWebCrypto,
  verifyCheckpointWebCrypto,
  verifyMerkleProofWebCrypto,
} from './typescript/src/index.ts';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;
const MAX_WEBHOOK_BYTES = 65_536;
const TENANT_SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,39}$/;

const ALLOWED_STRIPE_EVENTS = new Set<string>([
  'checkout.session.completed',
  'checkout.session.async_payment_succeeded',
  'checkout.session.async_payment_failed',
  'payment_intent.payment_failed',
]);

interface CommercialCatalogPlan {
  id: 'teardown_48h' | 'ledger_retainer_monthly';
  name: string;
  description: string;
  amount_cents: number;
  billing_mode: 'payment' | 'subscription';
}

const COMMERCIAL_CATALOG: Record<CommercialCatalogPlan['id'], CommercialCatalogPlan> = {
  teardown_48h: {
    id: 'teardown_48h',
    name: 'IMB Labs — 48-Hour Cryptographic Payment & AI Metering Teardown',
    description:
      'Fixed-fee 48-hour executive security audit, webhook race-condition teardown, and verifiable Signed Audit Bundle deliverable.',
    amount_cents: 350_000,
    billing_mode: 'payment',
  },
  ledger_retainer_monthly: {
    id: 'ledger_retainer_monthly',
    name: 'IMB Labs — Dedicated Multi-Tenant Ledger & Gateway Retainer',
    description:
      'Isolated tenant hash-chain, scoped imb_live API keys, signed Merkle root checkpoints, and white-label W3C Web Crypto audit portal.',
    amount_cents: 150_000,
    billing_mode: 'subscription',
  },
};

// Ed25519 PKCS#8 ASN.1 prefix for a 32-byte raw private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

interface ServerKeyMaterial {
  privateKey: crypto.KeyObject;
  publicKeyRaw: Buffer;
  publicKeyB64: string;
  publicKeyHex: string;
  keyId: string;
}

interface TenantRecord {
  tenant_id: string;
  display_name: string;
  created_at: string;
  api_key_prefix: string;
  api_key_sha256: string;
}

interface OperatorAuthRecord {
  salt_hex: string;
  hash_hex: string;
  claimed_at: string;
}

function validateTenantSlug(raw: unknown): string {
  const slug = typeof raw === 'string' ? raw.trim().toLowerCase() : 'default';
  if (slug === 'default') return 'default';
  if (!TENANT_SLUG_RE.test(slug)) {
    throw new Error('Invalid tenant_id: must match ^[a-z0-9][a-z0-9_-]{1,39}$');
  }
  return slug;
}

function loadOrCreateEd25519Key(): ServerKeyMaterial {
  const envSeedB64 = (process.env.LEDGER_ED25519_PRIVATE_KEY_B64 || '').trim();
  const strictPg = ['1', 'true', 'yes', 'on'].includes(
    (process.env.LEDGER_STRICT_PG || '').trim().toLowerCase()
  );
  let seed: Buffer;
  if (envSeedB64) {
    const decoded = Buffer.from(envSeedB64, 'base64');
    if (decoded.length !== 32) {
      if (strictPg) {
        throw new Error(
          `LEDGER_ED25519_PRIVATE_KEY_B64 must decode to 32 bytes, got ${decoded.length}`
        );
      }
      console.warn(
        `[imb-ledger] LEDGER_ED25519_PRIVATE_KEY_B64 decoded to ${decoded.length} bytes (expected 32); using ephemeral 32-byte key until corrected in Secrets.`
      );
      seed = crypto.randomBytes(32);
    } else {
      seed = decoded;
    }
  } else {
    seed = crypto.randomBytes(32);
  }

  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  const privateKey = crypto.createPrivateKey({
    key: pkcs8Der,
    format: 'der',
    type: 'pkcs8',
  });
  const publicKeyObj = crypto.createPublicKey(privateKey);
  const spkiDer = publicKeyObj.export({ format: 'der', type: 'spki' }) as Buffer;
  const publicKeyRaw = spkiDer.subarray(spkiDer.length - 32);
  const publicKeyB64 = publicKeyRaw.toString('base64');
  const publicKeyHex = publicKeyRaw.toString('hex');
  const keyId = crypto.createHash('sha256').update(publicKeyRaw).digest('hex').slice(0, 16);

  return {
    privateKey,
    publicKeyRaw,
    publicKeyB64,
    publicKeyHex,
    keyId,
  };
}

function sha256HexSync(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

class MultiTenantLedgerManager {
  private readonly baseDataDir: string;
  private readonly defaultJsonlPath: string;
  private readonly tenantsDir: string;
  private readonly registryPath: string;
  private readonly keyMaterial: ServerKeyMaterial;
  private readonly mutexMap = new Map<string, Promise<void>>();
  private tenants = new Map<string, TenantRecord>();

  constructor(defaultJsonlPath: string, keyMaterial: ServerKeyMaterial) {
    this.defaultJsonlPath = path.resolve(defaultJsonlPath);
    this.baseDataDir = path.dirname(this.defaultJsonlPath);
    this.tenantsDir = path.resolve(this.baseDataDir, 'tenants');
    this.registryPath = path.resolve(this.baseDataDir, 'tenants_registry.json');
    this.keyMaterial = keyMaterial;
    this.loadRegistry();
  }

  get pubkeyInfo(): LedgerPubkeyResponse {
    return {
      issuer: ISSUER_BRAND,
      algorithm: 'Ed25519',
      canonicalization: 'RFC-8785-JCS',
      public_key_b64: this.keyMaterial.publicKeyB64,
      public_key_hex: this.keyMaterial.publicKeyHex,
      key_id: this.keyMaterial.keyId,
    };
  }

  private loadRegistry(): void {
    fs.mkdirSync(this.tenantsDir, { recursive: true });
    if (fs.existsSync(this.registryPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.registryPath, 'utf-8')) as TenantRecord[];
        if (Array.isArray(parsed)) {
          for (const rec of parsed) {
            if (rec && typeof rec.tenant_id === 'string') {
              this.tenants.set(rec.tenant_id, rec);
            }
          }
        }
      } catch {
        // Ignore corrupted cache and rebuild cleanly
      }
    }
  }

  private saveRegistry(): void {
    fs.mkdirSync(this.baseDataDir, { recursive: true });
    const list = Array.from(this.tenants.values());
    fs.writeFileSync(this.registryPath, JSON.stringify(list, null, 2), 'utf-8');
  }

  ensureBuiltInTenant(tenantId: string, displayName: string): void {
    const clean = validateTenantSlug(tenantId);
    if (this.tenants.has(clean)) return;
    const syntheticKey = `imb_live_${crypto.randomBytes(24).toString('hex')}`;
    this.tenants.set(clean, {
      tenant_id: clean,
      display_name: displayName,
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      api_key_prefix: syntheticKey.slice(0, 15),
      api_key_sha256: sha256HexSync(syntheticKey),
    });
    this.saveRegistry();
  }

  provisionTenant(tenantIdRaw: string, displayNameRaw: string): {
    record: TenantRecord;
    rawApiKey: string;
  } {
    const clean = validateTenantSlug(tenantIdRaw);
    if (clean === 'default' || clean === 'public-sandbox') {
      throw new Error(`'${clean}' tenant is reserved for system chains`);
    }
    if (this.tenants.has(clean)) {
      throw new Error(`Tenant '${clean}' already exists`);
    }
    const displayName = displayNameRaw.trim().slice(0, 80) || clean;
    const rawApiKey = `imb_live_${crypto.randomBytes(24).toString('hex')}`;
    const record: TenantRecord = {
      tenant_id: clean,
      display_name: displayName,
      created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      api_key_prefix: rawApiKey.slice(0, 15),
      api_key_sha256: sha256HexSync(rawApiKey),
    };
    this.tenants.set(clean, record);
    this.saveRegistry();
    return { record, rawApiKey };
  }

  hasTenant(tenantIdRaw: string): boolean {
    try {
      const clean = validateTenantSlug(tenantIdRaw);
      return this.tenants.has(clean);
    } catch {
      return false;
    }
  }

  verifyTenantBearerKey(tenantIdRaw: string, bearerToken: string): boolean {
    const clean = validateTenantSlug(tenantIdRaw);
    const rec = this.tenants.get(clean);
    if (!rec || !bearerToken.startsWith('imb_live_')) return false;
    const candidateHash = Buffer.from(sha256HexSync(bearerToken), 'utf-8');
    const expectedHash = Buffer.from(rec.api_key_sha256, 'utf-8');
    return (
      candidateHash.length === expectedHash.length &&
      crypto.timingSafeEqual(candidateHash, expectedHash)
    );
  }

  listTenants(): Array<Omit<TenantRecord, 'api_key_sha256'>> {
    return Array.from(this.tenants.values()).map(
      ({ tenant_id, display_name, created_at, api_key_prefix }) => ({
        tenant_id,
        display_name,
        created_at,
        api_key_prefix,
      })
    );
  }

  resolveTenantPath(tenantIdRaw: string): string {
    const clean = validateTenantSlug(tenantIdRaw);
    if (clean === 'default') {
      return this.defaultJsonlPath;
    }
    const resolved = path.resolve(this.tenantsDir, `${clean}.jsonl`);
    if (!resolved.startsWith(this.tenantsDir + path.sep)) {
      throw new Error('Tenant path confinement check failed');
    }
    return resolved;
  }

  private resolveCheckpointPath(tenantIdRaw: string): string {
    const jsonl = this.resolveTenantPath(tenantIdRaw);
    return jsonl.replace(/\.jsonl$/, '.checkpoints.jsonl');
  }

  private async withTenantLock<T>(tenantId: string, fn: () => Promise<T> | T): Promise<T> {
    const clean = validateTenantSlug(tenantId);
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.mutexMap.get(clean) || Promise.resolve();
    this.mutexMap.set(clean, prev.then(() => next));
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private readJsonlSync<T>(filePath: string): T[] {
    if (!fs.existsSync(filePath)) return [];
    const content = fs.readFileSync(filePath, 'utf-8');
    const items: T[] = [];
    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (trimmed) {
        items.push(JSON.parse(trimmed) as T);
      }
    }
    return items;
  }

  async getEntries(limit = 50, tenantId = 'default'): Promise<LedgerEntry[]> {
    const clean = validateTenantSlug(tenantId);
    const bounded = Math.max(1, Math.min(limit, 500));
    return this.withTenantLock(clean, () => {
      const all = this.readJsonlSync<LedgerEntry>(this.resolveTenantPath(clean));
      return all.slice(0, bounded);
    });
  }

  async getAllEntries(tenantId = 'default'): Promise<LedgerEntry[]> {
    const clean = validateTenantSlug(tenantId);
    return this.withTenantLock(clean, () =>
      this.readJsonlSync<LedgerEntry>(this.resolveTenantPath(clean))
    );
  }

  async getCheckpoints(tenantId = 'default'): Promise<SignedMerkleCheckpoint[]> {
    const clean = validateTenantSlug(tenantId);
    return this.withTenantLock(clean, () =>
      this.readJsonlSync<SignedMerkleCheckpoint>(this.resolveCheckpointPath(clean))
    );
  }

  async createMerkleCheckpoint(tenantId = 'default'): Promise<SignedMerkleCheckpoint> {
    const clean = validateTenantSlug(tenantId);
    return this.withTenantLock(clean, async () => {
      const entries = this.readJsonlSync<LedgerEntry>(this.resolveTenantPath(clean));
      const ckptPath = this.resolveCheckpointPath(clean);
      fs.mkdirSync(path.dirname(ckptPath), { recursive: true });
      const existing = this.readJsonlSync<SignedMerkleCheckpoint>(ckptPath);

      const prevCheckpointHash =
        existing.length > 0
          ? existing[existing.length - 1].checkpoint_hash
          : GENESIS_HASH;
      const checkpointSeq =
        existing.length > 0 ? existing[existing.length - 1].checkpoint_seq + 1 : 1;
      const throughEntrySeq = entries.length > 0 ? entries[entries.length - 1].seq : 0;
      const headHash =
        entries.length > 0 ? entries[entries.length - 1].entry_hash : GENESIS_HASH;
      const merkleRoot =
        entries.length > 0
          ? await computeMerkleRootWebCrypto(entries.map((e) => e.entry_hash))
          : GENESIS_HASH;
      const anchoredAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

      const canonicalEnv = buildCheckpointCanonicalEnvelope({
        tenant_id: clean,
        checkpoint_seq: checkpointSeq,
        through_entry_seq: throughEntrySeq,
        head_hash: headHash,
        merkle_root: merkleRoot,
        prev_checkpoint_hash: prevCheckpointHash,
        anchored_at: anchoredAt,
      });
      const checkpointHash = sha256HexSync(canonicalEnv);
      const signature = crypto.sign(
        null,
        Buffer.from(canonicalEnv, 'utf-8'),
        this.keyMaterial.privateKey
      );
      const rfc3161Imprint = sha256HexSync(Buffer.from(merkleRoot, 'hex'));

      const checkpoint: SignedMerkleCheckpoint = {
        tenant_id: clean,
        checkpoint_seq: checkpointSeq,
        through_entry_seq: throughEntrySeq,
        head_hash: headHash,
        merkle_root: merkleRoot,
        prev_checkpoint_hash: prevCheckpointHash,
        checkpoint_hash: checkpointHash,
        rfc3161_message_imprint_sha256: rfc3161Imprint,
        anchored_at: anchoredAt,
        key_id: this.keyMaterial.keyId,
        signature_b64: signature.toString('base64'),
      };

      const fd = fs.openSync(ckptPath, 'a');
      try {
        fs.writeSync(fd, canonicalizeJson(checkpoint) + '\n', undefined, 'utf-8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      return checkpoint;
    });
  }

  async rotatePublicSandboxIfNeeded(maxItems = 50): Promise<void> {
    await this.withTenantLock('public-sandbox', () => {
      const targetPath = this.resolveTenantPath('public-sandbox');
      const ckptPath = this.resolveCheckpointPath('public-sandbox');
      const entries = this.readJsonlSync<LedgerEntry>(targetPath);
      const ckpts = this.readJsonlSync<SignedMerkleCheckpoint>(ckptPath);
      if (entries.length >= maxItems || ckpts.length >= maxItems) {
        if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
        if (fs.existsSync(ckptPath)) fs.unlinkSync(ckptPath);
      }
    });
  }

  async appendEvent(params: {
    eventId: string;
    eventType: string;
    payload: Record<string, unknown>;
    timestamp?: string;
    tenantId?: string;
  }): Promise<{ entry: LedgerEntry; created: boolean }> {
    const clean = validateTenantSlug(params.tenantId);
    return this.withTenantLock(clean, () => {
      const targetPath = this.resolveTenantPath(clean);
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const existing = this.readJsonlSync<LedgerEntry>(targetPath);

      for (const item of existing) {
        if (item.event_id === params.eventId) {
          return { entry: item, created: false };
        }
      }

      const prevHash =
        existing.length > 0 ? existing[existing.length - 1].entry_hash : GENESIS_HASH;
      const seq = existing.length > 0 ? existing[existing.length - 1].seq + 1 : 1;
      const timestamp =
        params.timestamp || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const canonicalPayload = canonicalizeJson(params.payload);
      const payloadHash = sha256HexSync(canonicalPayload);

      const canonicalEnvelope = buildCanonicalEnvelope({
        seq,
        event_id: params.eventId,
        event_type: params.eventType,
        timestamp,
        prev_hash: prevHash,
        canonical_payload_sha256: payloadHash,
      });
      const entryHash = sha256HexSync(canonicalEnvelope);
      const signature = crypto.sign(
        null,
        Buffer.from(canonicalEnvelope, 'utf-8'),
        this.keyMaterial.privateKey
      );

      const entry: LedgerEntry = {
        seq,
        event_id: params.eventId,
        event_type: params.eventType,
        timestamp,
        canonical_payload_sha256: payloadHash,
        prev_hash: prevHash,
        entry_hash: entryHash,
        signature_b64: signature.toString('base64'),
        key_id: this.keyMaterial.keyId,
        ...(clean !== 'default' ? { tenant_id: clean } : {}),
        payload: params.payload,
      };

      const fd = fs.openSync(targetPath, 'a');
      try {
        fs.writeSync(fd, canonicalizeJson(entry) + '\n', undefined, 'utf-8');
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }

      return { entry, created: true };
    });
  }
}

function computeStripeSignatureHeader(secret: string, rawBody: Buffer, ts: number): string {
  const signedPayload = Buffer.concat([Buffer.from(`${ts}.`, 'ascii'), rawBody]);
  const mac = crypto.createHmac('sha256', secret).update(signedPayload).digest('hex');
  return `t=${ts},v1=${mac}`;
}

function verifyStripeSignatureConstantTime(
  rawBody: Buffer,
  sigHeader: string | undefined,
  secret: string,
  toleranceSec = 300
): boolean {
  if (!secret || !sigHeader) return false;
  let timestampStr: string | null = null;
  const v1Candidates: string[] = [];

  for (const part of sigHeader.split(',')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key === 't' && timestampStr === null) {
      timestampStr = val;
    } else if (key === 'v1' && /^[0-9a-fA-F]{64}$/.test(val)) {
      v1Candidates.push(val.toLowerCase());
    }
  }

  if (!timestampStr || v1Candidates.length === 0) return false;
  const parsedTs = Number(timestampStr);
  if (!Number.isInteger(parsedTs)) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - parsedTs) > toleranceSec) {
    return false;
  }

  const expectedHex = crypto
    .createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(`${timestampStr}.`, 'ascii'), rawBody]))
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'utf-8');

  let matched = false;
  for (const candidate of v1Candidates) {
    const candBuf = Buffer.from(candidate, 'utf-8');
    if (
      candBuf.length === expectedBuf.length &&
      crypto.timingSafeEqual(expectedBuf, candBuf)
    ) {
      matched = true;
    }
  }
  return matched;
}

async function processWebhookStream(params: {
  stream: AsyncIterable<Buffer | Uint8Array | string>;
  contentLengthHeader?: string;
  stripeSignatureHeader?: string;
  webhookSecret: string;
  ledger: MultiTenantLedgerManager;
  tenantId?: string;
}): Promise<{ status: number; body: Record<string, unknown> }> {
  let cleanTenant = 'default';
  try {
    cleanTenant = validateTenantSlug(params.tenantId);
  } catch (err) {
    return {
      status: 400,
      body: {
        status: 'error',
        error: 'invalid_tenant_id',
        detail: err instanceof Error ? err.message : 'Invalid tenant_id',
      },
    };
  }

  if (params.contentLengthHeader !== undefined && params.contentLengthHeader.trim() !== '') {
    const declared = Number(params.contentLengthHeader.trim());
    if (!Number.isInteger(declared) || declared < 0) {
      return {
        status: 400,
        body: { status: 'error', error: 'invalid_content_length' },
      };
    }
    if (declared > MAX_WEBHOOK_BYTES) {
      return {
        status: 413,
        body: {
          status: 'error',
          error: 'payload_too_large',
          detail: `Declared Content-Length ${declared} exceeds ${MAX_WEBHOOK_BYTES} byte limit`,
        },
      };
    }
  }

  const chunks: Buffer[] = [];
  let cumulativeBytes = 0;
  for await (const chunk of params.stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    cumulativeBytes += buf.byteLength;
    if (cumulativeBytes > MAX_WEBHOOK_BYTES) {
      return {
        status: 413,
        body: {
          status: 'error',
          error: 'payload_too_large',
          detail: `Streamed payload aborted immediately at ${cumulativeBytes} bytes (limit ${MAX_WEBHOOK_BYTES})`,
        },
      };
    }
    chunks.push(buf);
  }

  const rawBody = Buffer.concat(chunks);

  const sigValid = verifyStripeSignatureConstantTime(
    rawBody,
    params.stripeSignatureHeader,
    params.webhookSecret
  );
  if (!sigValid) {
    return {
      status: 401,
      body: {
        status: 'error',
        error: 'invalid_signature',
        detail: 'Constant-time Stripe HMAC-SHA256 verification failed prior to JSON parse',
      },
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody.toString('utf-8'));
  } catch {
    return { status: 400, body: { status: 'error', error: 'invalid_json' } };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { status: 400, body: { status: 'error', error: 'event_must_be_object' } };
  }

  const eventObj = parsed as Record<string, unknown>;
  const eventId = typeof eventObj.id === 'string' ? eventObj.id.trim() : '';
  const eventType = typeof eventObj.type === 'string' ? eventObj.type.trim() : '';

  if (!eventId) {
    return { status: 400, body: { status: 'error', error: 'missing_event_id' } };
  }
  if (!eventType) {
    return { status: 400, body: { status: 'error', error: 'missing_event_type' } };
  }

  if (!ALLOWED_STRIPE_EVENTS.has(eventType)) {
    return {
      status: 422,
      body: {
        status: 'rejected',
        error: 'disallowed_event_type',
        event_type: eventType,
        detail: 'Event rejected by pre-lock allowlist gate',
      },
    };
  }

  if (!params.ledger.hasTenant(cleanTenant)) {
    return {
      status: 404,
      body: {
        status: 'error',
        error: 'unknown_tenant',
        detail: `Tenant '${cleanTenant}' is not provisioned`,
      },
    };
  }

  const { entry, created } = await params.ledger.appendEvent({
    eventId,
    eventType,
    payload: eventObj,
    tenantId: cleanTenant,
  });

  return {
    status: 200,
    body: {
      status: created ? 'recorded' : 'duplicate',
      deduplicated: !created,
      tenant_id: cleanTenant,
      entry,
    },
  };
}

async function seedInitialReceiptsIfEmpty(ledger: MultiTenantLedgerManager): Promise<void> {
  ledger.ensureBuiltInTenant('default', 'IMB Labs — Master Commercial Settlement Chain');
  ledger.ensureBuiltInTenant('imb-guard-gateway', 'IMB Guard Gateway — AI Token Metering Chain');
  ledger.ensureBuiltInTenant(
    'public-sandbox',
    'Public Interactive Demo Sandbox — Bounded 50-Receipt Ring'
  );

  for (const tenantSlug of ['default', 'imb-guard-gateway', 'public-sandbox']) {
    const tPath = ledger.resolveTenantPath(tenantSlug);
    const ckptPath = tPath.replace(/\.jsonl$/, '.checkpoints.jsonl');
    const existing = await ledger.getAllEntries(tenantSlug);
    if (existing.length > 0) {
      const onlyDemoReceipts = existing.every((e) => e.event_id.startsWith('evt_1QImb'));
      const keyRotated = existing[0].key_id !== ledger.pubkeyInfo.key_id;
      if (onlyDemoReceipts && keyRotated) {
        if (fs.existsSync(tPath)) fs.unlinkSync(tPath);
        if (fs.existsSync(ckptPath)) fs.unlinkSync(ckptPath);
      } else {
        continue;
      }
    }

    if (tenantSlug === 'default') {
      const defaultEvents = [
        {
          id: 'evt_1QImbLabsGenesis0001',
          type: 'checkout.session.completed',
          ts: '2026-12-06T08:15:00Z',
          amount: 350000,
          reference: 'ENT-AUDIT-48HR-001',
        },
        {
          id: 'evt_1QImbLabsAsyncOk0002',
          type: 'checkout.session.async_payment_succeeded',
          ts: '2026-12-06T08:42:19Z',
          amount: 150000,
          reference: 'ENT-LEDGER-RET-002',
        },
        {
          id: 'evt_1QImbLabsIntentFail03',
          type: 'payment_intent.payment_failed',
          ts: '2026-12-06T09:11:04Z',
          amount: 95000,
          reference: 'ENT-DECLINE-TEST-003',
        },
        {
          id: 'evt_1QImbLabsCompleted004',
          type: 'checkout.session.completed',
          ts: '2026-12-06T09:48:32Z',
          amount: 350000,
          reference: 'ENT-AUDIT-48HR-004',
        },
      ];
      for (const item of defaultEvents) {
        await ledger.appendEvent({
          eventId: item.id,
          eventType: item.type,
          timestamp: item.ts,
          tenantId: 'default',
          payload: {
            id: item.id,
            object: 'event',
            api_version: '2025-02-24.acacia',
            type: item.type,
            data: {
              object: {
                reference_code: item.reference,
                amount_total: item.amount,
                currency: 'usd',
                merchant_entity: ISSUER_BRAND,
              },
            },
          },
        });
      }
      await ledger.createMerkleCheckpoint('default');
    } else if (tenantSlug === 'imb-guard-gateway') {
      const gwEvents = [
        {
          id: 'evt_1QImbGuardBatch0001',
          type: 'checkout.session.completed',
          ts: '2026-12-06T09:05:00Z',
          amount: 150000,
          reference: 'GW-TOKEN-BLOCK-10M',
        },
        {
          id: 'evt_1QImbGuardBatch0002',
          type: 'checkout.session.completed',
          ts: '2026-12-06T09:35:12Z',
          amount: 150000,
          reference: 'GW-TOKEN-BLOCK-25M',
        },
      ];
      for (const item of gwEvents) {
        await ledger.appendEvent({
          eventId: item.id,
          eventType: item.type,
          timestamp: item.ts,
          tenantId: 'imb-guard-gateway',
          payload: {
            id: item.id,
            object: 'event',
            type: item.type,
            data: {
              object: {
                reference_code: item.reference,
                amount_total: item.amount,
                currency: 'usd',
                gateway: 'imb-guard-gateway',
                merchant_entity: ISSUER_BRAND,
              },
            },
          },
        });
      }
      await ledger.createMerkleCheckpoint('imb-guard-gateway');
    } else {
      await ledger.appendEvent({
        eventId: 'evt_1QImbPublicDemo0001',
        eventType: 'checkout.session.completed',
        timestamp: '2026-12-06T10:00:00Z',
        tenantId: 'public-sandbox',
        payload: {
          id: 'evt_1QImbPublicDemo0001',
          object: 'event',
          type: 'checkout.session.completed',
          data: {
            object: {
              reference_code: 'PUBLIC-SANDBOX-GENESIS',
              amount_total: 350000,
              currency: 'usd',
              sandbox_isolated: true,
              merchant_entity: ISSUER_BRAND,
            },
          },
        },
      });
      await ledger.createMerkleCheckpoint('public-sandbox');
    }
  }
}

async function buildB2BTeardownAssessment(input: {
  tenantId?: string;
  entries: LedgerEntry[];
  publicKeyB64: string;
  keyId?: string;
  claimedMerkleRoot?: string;
  merkleProofs?: Array<{
    seq: number;
    entry_hash: string;
    merkle_proof: Array<{ position: 'left' | 'right'; hash: string }>;
  }>;
  checkpoints?: SignedMerkleCheckpoint[];
}) {
  const chainReport = await verifyChainWebCrypto(input.entries, input.publicKeyB64);
  const validHashes = input.entries.every((e) => /^[0-9a-fA-F]{64}$/.test(e.entry_hash));
  const computedMerkleRoot =
    input.entries.length > 0 && validHashes
      ? await computeMerkleRootWebCrypto(input.entries.map((e) => e.entry_hash))
      : GENESIS_HASH;

  const findings: Array<{ seq: number | null; reason: string; detail: string }> = [];

  for (const r of chainReport.results) {
    if (!r.verified) {
      for (const reason of r.reasons) {
        findings.push({
          seq: r.seq,
          reason: 'cryptographic_verification_failure',
          detail: reason,
        });
      }
    }
  }

  if (
    input.claimedMerkleRoot &&
    input.claimedMerkleRoot.toLowerCase() !== computedMerkleRoot.toLowerCase()
  ) {
    findings.push({
      seq: null,
      reason: 'merkle_root_mismatch',
      detail: `Claimed Merkle root ${input.claimedMerkleRoot.slice(0, 16)}… does not match recomputed root ${computedMerkleRoot.slice(0, 16)}…`,
    });
  }

  if (Array.isArray(input.merkleProofs)) {
    for (const mp of input.merkleProofs) {
      const ok = await verifyMerkleProofWebCrypto(
        mp.entry_hash,
        mp.merkle_proof,
        computedMerkleRoot
      );
      if (!ok) {
        findings.push({
          seq: mp.seq,
          reason: 'invalid_merkle_inclusion_proof',
          detail: `Inclusion proof failed for entry ${mp.entry_hash.slice(0, 16)}…`,
        });
      }
    }
  }

  let verifiedCheckpointsCount = 0;
  if (Array.isArray(input.checkpoints)) {
    for (const ckpt of input.checkpoints) {
      const ok = await verifyCheckpointWebCrypto(ckpt, input.publicKeyB64);
      if (ok) {
        verifiedCheckpointsCount += 1;
      } else {
        findings.push({
          seq: ckpt.through_entry_seq,
          reason: 'invalid_merkle_checkpoint_signature',
          detail: `Checkpoint #${ckpt.checkpoint_seq} failed Ed25519 verification`,
        });
      }
    }
  }

  const eventBreakdown: Record<string, number> = {};
  for (const e of input.entries) {
    eventBreakdown[e.event_type] = (eventBreakdown[e.event_type] || 0) + 1;
  }

  const verdict = findings.length === 0 ? 'VERIFIED' : 'TAMPERED';
  const generatedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const tenantLabel = input.tenantId || 'default';

  const mdLines = [
    '# 48-Hour Cryptographic Payment Ledger Teardown',
    `**Prepared Exclusively By:** ${ISSUER_BRAND}`,
    `**Target Tenant Chain:** \`${tenantLabel}\``,
    `**Generated (UTC):** \`${generatedAt}\``,
    `**Executive Cryptographic Verdict:** **${verdict}**`,
    '',
    '## 1. Cryptographic Verification Scope',
    '- **Signature Suite:** `Ed25519 (RFC 8032 / W3C Web Crypto)`',
    '- **Payload Canonicalization:** `RFC 8785 (JCS)`',
    '- **Hash-Chain & Inclusion Structure:** `SHA-256 + RFC 6962 Merkle Tree`',
    `- **Signed Merkle Root Checkpoints Verified:** \`${verifiedCheckpointsCount}\``,
    `- **Verification Public Key (Base64):** \`${input.publicKeyB64}\``,
    `- **Receipts Audited:** \`${input.entries.length}\``,
    `- **Chain-Head Digest:** \`${chainReport.headHash}\``,
    `- **Merkle Root Digest:** \`${computedMerkleRoot}\``,
    '',
    '## 2. Allowlisted Event Distribution',
    ...(Object.keys(eventBreakdown).length > 0
      ? Object.entries(eventBreakdown)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([k, count]) => `- \`${k}\`: **${count}** receipt(s)`)
      : ['- Genesis state (`0` receipts recorded)']),
    '',
    '## 3. Deterministic Integrity Findings',
    ...(findings.length === 0
      ? [
          '- **Zero integrity anomalies detected.** Every receipt satisfied RFC 8785 payload canonicalization, unbroken SHA-256 `prev_hash` linkage from genesis, and Ed25519 signature verification.',
        ]
      : findings.map(
          (f, i) =>
            `${i + 1}. **${f.seq !== null ? `Seq #${f.seq}` : 'Chain-Level'}** — \`${f.reason}\`: ${f.detail}`
        )),
    '',
    '---',
    `*Confidential Commercial Audit Deliverable · ${ISSUER_BRAND}*`,
  ];

  return {
    report_type: '48-Hour Cryptographic Payment Ledger Teardown',
    prepared_by: ISSUER_BRAND,
    tenant_id: tenantLabel,
    generated_at: generatedAt,
    verdict,
    verified: verdict === 'VERIFIED',
    algorithm: 'Ed25519 (RFC 8032)',
    canonicalization: 'RFC 8785 (JCS)',
    hash_chain: 'SHA-256 + RFC 6962 Merkle Tree',
    public_key_b64: input.publicKeyB64,
    key_id: input.keyId || 'derived',
    checked_receipts: input.entries.length,
    verified_checkpoints: verifiedCheckpointsCount,
    head_hash: chainReport.headHash,
    merkle_root: computedMerkleRoot,
    event_breakdown: eventBreakdown,
    findings_count: findings.length,
    findings,
    markdown_summary: mdLines.join('\n'),
  };
}

function resolveSafeBaseUrl(req: Request): string {
  const envUrl = (process.env.APP_URL || '').trim();
  if (envUrl) {
    try {
      const parsed = new URL(envUrl);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.origin;
      }
    } catch {
      // Fallback below
    }
  }
  const protoHeader = req.headers['x-forwarded-proto'];
  const proto =
    typeof protoHeader === 'string' && protoHeader.split(',')[0].trim() === 'https'
      ? 'https'
      : 'http';
  const hostHeader = req.headers['x-forwarded-host'] || req.headers.host || `localhost:${PORT}`;
  const rawHost = Array.isArray(hostHeader) ? hostHeader[0] : hostHeader;
  const cleanHost = rawHost.replace(/[^a-zA-Z0-9.:-]/g, '');
  return `${proto}://${cleanHost}`;
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');

  const keyMaterial = loadOrCreateEd25519Key();
  const jsonlPath =
    (process.env.LEDGER_JSONL_PATH || '').trim() ||
    path.join(__dirname, 'data', 'runtime_ledger.jsonl');
  const webhookSecret =
    (process.env.STRIPE_WEBHOOK_SECRET || '').trim() ||
    crypto.randomBytes(32).toString('hex');

  const ledger = new MultiTenantLedgerManager(jsonlPath, keyMaterial);
  await seedInitialReceiptsIfEmpty(ledger);

  // Operator session manager (scrypt passcode verification + memory-only Bearer tokens)
  const operatorAuthPath = path.join(path.dirname(path.resolve(jsonlPath)), 'operator_auth.json');
  const activeOperatorTokens = new Map<string, number>();

  function isOperatorClaimed(): boolean {
    const envPass = (process.env.OPERATOR_ADMIN_PASSCODE || '').trim();
    if (envPass) return true;
    return fs.existsSync(operatorAuthPath);
  }

  function verifyOperatorPasscode(passcode: string): boolean {
    const envPass = (process.env.OPERATOR_ADMIN_PASSCODE || '').trim();
    if (envPass) {
      const a = Buffer.from(sha256HexSync(passcode), 'utf-8');
      const b = Buffer.from(sha256HexSync(envPass), 'utf-8');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    if (!fs.existsSync(operatorAuthPath)) return false;
    try {
      const stored = JSON.parse(fs.readFileSync(operatorAuthPath, 'utf-8')) as OperatorAuthRecord;
      const derived = crypto.scryptSync(passcode, Buffer.from(stored.salt_hex, 'hex'), 32);
      const expected = Buffer.from(stored.hash_hex, 'hex');
      return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
    } catch {
      return false;
    }
  }

  function issueOperatorToken(): string {
    const tok = crypto.randomBytes(32).toString('hex');
    activeOperatorTokens.set(tok, Date.now() + 8 * 60 * 60 * 1000);
    return tok;
  }

  function hasValidOperatorAuth(req: Request): boolean {
    const header = req.headers.authorization || '';
    if (!header.startsWith('Bearer ')) return false;
    const token = header.slice('Bearer '.length).trim();
    const exp = activeOperatorTokens.get(token);
    if (!exp || exp < Date.now()) {
      activeOperatorTokens.delete(token);
      return false;
    }
    return true;
  }

  function requireOperatorAuth(req: Request, res: Response, next: NextFunction): void {
    if (!hasValidOperatorAuth(req)) {
      res.status(401).json({ status: 'error', error: 'operator_auth_required' });
      return;
    }
    next();
  }

  function createIpRateLimiter(maxRequestsPerMinute: number) {
    const buckets = new Map<string, { count: number; resetAt: number }>();
    return (req: Request, res: Response, next: NextFunction): void => {
      const now = Date.now();
      if (buckets.size > 2048) {
        for (const [k, v] of buckets.entries()) {
          if (v.resetAt <= now) buckets.delete(k);
        }
      }
      const xff = req.headers['x-forwarded-for'];
      const clientIp =
        (typeof xff === 'string' ? xff.split(',')[0].trim() : '') ||
        req.socket.remoteAddress ||
        'unknown';
      const current = buckets.get(clientIp);
      if (!current || current.resetAt <= now) {
        buckets.set(clientIp, { count: 1, resetAt: now + 60_000 });
        next();
        return;
      }
      if (current.count >= maxRequestsPerMinute) {
        res.status(429).json({
          status: 'error',
          error: 'rate_limit_exceeded',
          detail: 'Too many requests; please wait a moment and try again.',
        });
        return;
      }
      current.count += 1;
      next();
    };
  }

  const operatorAuthLimiter = createIpRateLimiter(10);
  const publicDemoLimiter = createIpRateLimiter(25);

  // Raw streaming Stripe webhook routes BEFORE express.json() middleware
  app.post('/v1/webhooks/stripe', async (req: Request, res: Response) => {
    try {
      const contentLen =
        typeof req.headers['content-length'] === 'string'
          ? req.headers['content-length']
          : undefined;
      const stripeSig =
        typeof req.headers['stripe-signature'] === 'string'
          ? req.headers['stripe-signature']
          : undefined;

      const outcome = await processWebhookStream({
        stream: req,
        contentLengthHeader: contentLen,
        stripeSignatureHeader: stripeSig,
        webhookSecret,
        ledger,
        tenantId: 'default',
      });

      if (outcome.status === 413) req.resume();
      res.status(outcome.status).json(outcome.body);
    } catch {
      res.status(500).json({ status: 'error', error: 'internal_webhook_error' });
    }
  });

  app.post('/v1/tenants/:tenantId/webhooks/stripe', async (req: Request, res: Response) => {
    try {
      const contentLen =
        typeof req.headers['content-length'] === 'string'
          ? req.headers['content-length']
          : undefined;
      const stripeSig =
        typeof req.headers['stripe-signature'] === 'string'
          ? req.headers['stripe-signature']
          : undefined;

      const outcome = await processWebhookStream({
        stream: req,
        contentLengthHeader: contentLen,
        stripeSignatureHeader: stripeSig,
        webhookSecret,
        ledger,
        tenantId: String(req.params.tenantId || ''),
      });

      if (outcome.status === 413) req.resume();
      res.status(outcome.status).json(outcome.body);
    } catch {
      res.status(500).json({ status: 'error', error: 'internal_webhook_error' });
    }
  });

  app.use(express.json({ limit: '512kb' }));

  // Operator Auth status / first-run claim / sign-in
  app.get('/api/operator/status', (_req: Request, res: Response) => {
    res.status(200).json({
      claimed: isOperatorClaimed(),
      env_configured: Boolean((process.env.OPERATOR_ADMIN_PASSCODE || '').trim()),
    });
  });

  app.post('/api/operator/claim', operatorAuthLimiter, (req: Request, res: Response) => {
    if (isOperatorClaimed()) {
      res.status(409).json({
        status: 'error',
        error: 'already_claimed',
        detail: 'Operator passcode is already claimed; sign in with your passcode.',
      });
      return;
    }
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
    if (passcode.length < 8) {
      res.status(400).json({
        status: 'error',
        error: 'weak_passcode',
        detail: 'Passcode must be at least 8 characters.',
      });
      return;
    }
    const salt = crypto.randomBytes(16);
    const derived = crypto.scryptSync(passcode, salt, 32);
    fs.mkdirSync(path.dirname(operatorAuthPath), { recursive: true });
    const record: OperatorAuthRecord = {
      salt_hex: salt.toString('hex'),
      hash_hex: derived.toString('hex'),
      claimed_at: new Date().toISOString(),
    };
    fs.writeFileSync(operatorAuthPath, JSON.stringify(record, null, 2), {
      encoding: 'utf-8',
      flag: 'wx',
    });
    res.status(200).json({ token: issueOperatorToken() });
  });

  app.post('/api/operator/login', operatorAuthLimiter, (req: Request, res: Response) => {
    const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
    if (!passcode || !verifyOperatorPasscode(passcode)) {
      res.status(401).json({ status: 'error', error: 'invalid_passcode' });
      return;
    }
    res.status(200).json({ token: issueOperatorToken() });
  });

  // Public health & cryptographic verification routes
  app.get('/healthz', async (req: Request, res: Response) => {
    try {
      const tenant = validateTenantSlug(req.query.tenant);
      if (!ledger.hasTenant(tenant)) {
        res.status(404).json({ status: 'error', error: 'unknown_tenant' });
        return;
      }
      const entries = await ledger.getAllEntries(tenant);
      const report = await verifyChainWebCrypto(entries, ledger.pubkeyInfo.public_key_b64);
      res.status(report.verified ? 200 : 500).json({
        status: report.verified ? 'ok' : 'tampered',
        service: 'imb-ledger',
        issuer: ISSUER_BRAND,
        tenant_id: tenant,
        chain_verified: report.verified,
        entry_count: report.checkedCount,
        head_hash: report.headHash,
        merkle_root: report.merkleRoot,
        key_id: ledger.pubkeyInfo.key_id,
      });
    } catch {
      res.status(503).json({ status: 'degraded', service: 'imb-ledger', issuer: ISSUER_BRAND });
    }
  });

  app.get('/v1/ledger/pubkey', (_req: Request, res: Response) => {
    res.status(200).json(ledger.pubkeyInfo);
  });

  async function serveTenantEntries(tenantSlugRaw: unknown, req: Request, res: Response) {
    let cleanTenant: string;
    try {
      cleanTenant = validateTenantSlug(tenantSlugRaw);
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'invalid_tenant_id',
        detail: err instanceof Error ? err.message : 'Invalid tenant_id',
      });
      return;
    }
    if (!ledger.hasTenant(cleanTenant)) {
      res.status(404).json({ status: 'error', error: 'unknown_tenant' });
      return;
    }

    const rawLimit = typeof req.query.limit === 'string' ? req.query.limit : '50';
    const parsedLimit = Number(rawLimit);
    if (!Number.isInteger(parsedLimit)) {
      res.status(400).json({ status: 'error', error: 'invalid_limit' });
      return;
    }
    if (parsedLimit < 1 || parsedLimit > 500) {
      res.status(422).json({ status: 'error', error: 'limit_out_of_bounds' });
      return;
    }

    const entries = await ledger.getEntries(parsedLimit, cleanTenant);
    const headHash = entries.length > 0 ? entries[entries.length - 1].entry_hash : GENESIS_HASH;
    res.status(200).json({
      issuer: ISSUER_BRAND,
      tenant_id: cleanTenant,
      count: entries.length,
      limit: parsedLimit,
      genesis_hash: GENESIS_HASH,
      head_hash: headHash,
      public_key_b64: ledger.pubkeyInfo.public_key_b64,
      key_id: ledger.pubkeyInfo.key_id,
      entries,
    });
  }

  app.get('/v1/ledger/entries', async (req: Request, res: Response) => {
    await serveTenantEntries(req.query.tenant || 'default', req, res);
  });

  app.get('/v1/tenants/:tenantId/entries', async (req: Request, res: Response) => {
    await serveTenantEntries(req.params.tenantId, req, res);
  });

  app.get('/v1/tenants/:tenantId/checkpoints', async (req: Request, res: Response) => {
    try {
      const cleanTenant = validateTenantSlug(req.params.tenantId);
      if (!ledger.hasTenant(cleanTenant)) {
        res.status(404).json({ status: 'error', error: 'unknown_tenant' });
        return;
      }
      const checkpoints = await ledger.getCheckpoints(cleanTenant);
      res.status(200).json({
        issuer: ISSUER_BRAND,
        tenant_id: cleanTenant,
        count: checkpoints.length,
        checkpoints,
      });
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'invalid_tenant_id',
        detail: err instanceof Error ? err.message : 'Invalid tenant',
      });
    }
  });

  app.post('/v1/ledger/verify', async (req: Request, res: Response) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const cleanTenant = validateTenantSlug(body.tenant_id || req.query.tenant || 'default');
      if (!Array.isArray(body.entries) && !ledger.hasTenant(cleanTenant)) {
        res.status(404).json({ status: 'error', error: 'unknown_tenant' });
        return;
      }
      const entries: LedgerEntry[] = Array.isArray(body.entries)
        ? body.entries
        : await ledger.getAllEntries(cleanTenant);
      const pubB64 =
        typeof body.public_key_b64 === 'string' && body.public_key_b64.trim()
          ? body.public_key_b64.trim()
          : ledger.pubkeyInfo.public_key_b64;

      const report = await verifyChainWebCrypto(entries, pubB64);
      res.status(report.verified ? 200 : 409).json({
        issuer: ISSUER_BRAND,
        tenant_id: cleanTenant,
        verified: report.verified,
        checked_count: report.checkedCount,
        head_hash: report.headHash,
        merkle_root: report.merkleRoot,
        public_key_b64: pubB64,
        failure_count: report.failureCount,
        results: report.results,
      });
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'verification_input_invalid',
        detail: err instanceof Error ? err.message : 'Invalid verification request',
      });
    }
  });

  // Multi-Tenant Directory, Provisioning, Checkpoints & Authenticated Ingestion
  app.get('/api/tenants', async (_req: Request, res: Response) => {
    const list = ledger.listTenants();
    const enriched = await Promise.all(
      list.map(async (item) => {
        const entries = await ledger.getAllEntries(item.tenant_id);
        const checkpoints = await ledger.getCheckpoints(item.tenant_id);
        return {
          ...item,
          entry_count: entries.length,
          checkpoint_count: checkpoints.length,
          head_hash:
            entries.length > 0 ? entries[entries.length - 1].entry_hash : GENESIS_HASH,
        };
      })
    );
    res.status(200).json({ tenants: enriched });
  });

  app.post('/api/tenants', requireOperatorAuth, async (req: Request, res: Response) => {
    try {
      const slug = typeof req.body?.tenant_id === 'string' ? req.body.tenant_id : '';
      const displayName =
        typeof req.body?.display_name === 'string' ? req.body.display_name : slug;
      const { record, rawApiKey } = ledger.provisionTenant(slug, displayName);
      const ckpt = await ledger.createMerkleCheckpoint(record.tenant_id);
      res.status(201).json({
        tenant: {
          tenant_id: record.tenant_id,
          display_name: record.display_name,
          created_at: record.created_at,
          api_key_prefix: record.api_key_prefix,
        },
        one_time_api_key: rawApiKey,
        initial_checkpoint: ckpt,
      });
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'tenant_provision_failed',
        detail: err instanceof Error ? err.message : 'Unable to create tenant',
      });
    }
  });

  app.post(
    '/api/tenants/:tenantId/checkpoints',
    requireOperatorAuth,
    async (req: Request, res: Response) => {
      try {
        const cleanTenant = validateTenantSlug(req.params.tenantId);
        if (!ledger.hasTenant(cleanTenant)) {
          res.status(404).json({ status: 'error', error: 'unknown_tenant' });
          return;
        }
        const checkpoint = await ledger.createMerkleCheckpoint(cleanTenant);
        res.status(201).json({ status: 'anchored', checkpoint });
      } catch (err) {
        res.status(400).json({
          status: 'error',
          error: 'checkpoint_failed',
          detail: err instanceof Error ? err.message : 'Unable to create checkpoint',
        });
      }
    }
  );

  // Scoped imb_live_... API key ingestion route for multi-tenant SaaS clients
  app.post('/v1/tenants/:tenantId/ingest', async (req: Request, res: Response) => {
    try {
      const cleanTenant = validateTenantSlug(req.params.tenantId);
      const authHeader = req.headers.authorization || '';
      if (!authHeader.startsWith('Bearer ')) {
        res.status(401).json({ status: 'error', error: 'missing_bearer_api_key' });
        return;
      }
      const rawKey = authHeader.slice('Bearer '.length).trim();
      if (!ledger.verifyTenantBearerKey(cleanTenant, rawKey)) {
        res.status(401).json({ status: 'error', error: 'invalid_tenant_api_key' });
        return;
      }

      const eventId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
      const eventType = typeof req.body?.type === 'string' ? req.body.type.trim() : '';
      if (!eventId || !eventType) {
        res.status(400).json({ status: 'error', error: 'missing_id_or_type' });
        return;
      }
      if (!ALLOWED_STRIPE_EVENTS.has(eventType)) {
        res.status(422).json({
          status: 'rejected',
          error: 'disallowed_event_type',
          event_type: eventType,
        });
        return;
      }

      const { entry, created } = await ledger.appendEvent({
        eventId,
        eventType,
        payload: req.body as Record<string, unknown>,
        tenantId: cleanTenant,
      });

      res.status(200).json({
        status: created ? 'recorded' : 'duplicate',
        deduplicated: !created,
        tenant_id: cleanTenant,
        entry,
      });
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'ingest_failed',
        detail: err instanceof Error ? err.message : 'Ingest failed',
      });
    }
  });

  // Commercial Stripe Checkout ("Proof at Purchase") configuration & session endpoints
  app.get('/api/checkout/config', (_req: Request, res: Response) => {
    const stripeKey = (process.env.STRIPE_SECRET_KEY || '').trim();
    const isStripeKey = stripeKey.startsWith('sk_') || stripeKey.startsWith('rk_');
    res.status(200).json({
      stripe_live_configured: isStripeKey,
      issuer: ISSUER_BRAND,
      plans: Object.values(COMMERCIAL_CATALOG),
    });
  });

  app.post(
    '/api/checkout/audit-session',
    publicDemoLimiter,
    async (req: Request, res: Response) => {
      try {
        const planId = req.body?.plan_id as CommercialCatalogPlan['id'];
        const plan = COMMERCIAL_CATALOG[planId];
        if (!plan) {
          res.status(400).json({ status: 'error', error: 'invalid_plan_id' });
          return;
        }

        const requestedTenant = validateTenantSlug(req.body?.tenant_id || 'default');
        if (!ledger.hasTenant(requestedTenant)) {
          res.status(404).json({ status: 'error', error: 'unknown_tenant' });
          return;
        }
        const clientOrg =
          typeof req.body?.organization === 'string' && req.body.organization.trim()
            ? req.body.organization.trim().slice(0, 80)
            : 'Enterprise Audit Client';
        const executionMode =
          req.body?.execution_mode === 'sandbox_proof' ? 'sandbox_proof' : 'stripe_auto';

        const stripeSecretKey = (process.env.STRIPE_SECRET_KEY || '').trim();
        const isStripeKey =
          stripeSecretKey.startsWith('sk_') || stripeSecretKey.startsWith('rk_');

        if (executionMode === 'stripe_auto' && isStripeKey) {
          const baseUrl = resolveSafeBaseUrl(req);
          const form = new URLSearchParams();
          form.set('mode', plan.billing_mode);
          form.set(
            'success_url',
            `${baseUrl}/viewer?tenant=${encodeURIComponent(requestedTenant)}&checkout=success`
          );
          form.set('cancel_url', `${baseUrl}/#proof-checkout`);
          form.set('line_items[0][quantity]', '1');
          form.set('line_items[0][price_data][currency]', 'usd');
          form.set('line_items[0][price_data][unit_amount]', String(plan.amount_cents));
          form.set('line_items[0][price_data][product_data][name]', plan.name);
          form.set('line_items[0][price_data][product_data][description]', plan.description);
          if (plan.billing_mode === 'subscription') {
            form.set('line_items[0][price_data][recurring][interval]', 'month');
          }
          form.set('metadata[issuer]', ISSUER_BRAND);
          form.set('metadata[tenant_id]', requestedTenant);
          form.set('metadata[plan_id]', plan.id);
          form.set('metadata[client_organization]', clientOrg);

          const stripeRes = await fetch('https://api.stripe.com/v1/checkout/sessions', {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${stripeSecretKey}`,
              'Content-Type': 'application/x-www-form-urlencoded',
            },
            body: form.toString(),
          });

          const stripeJson = (await stripeRes.json()) as Record<string, unknown>;
          if (!stripeRes.ok || typeof stripeJson.url !== 'string') {
            const stripeErr =
              (stripeJson.error as { message?: string } | undefined)?.message ||
              `Stripe API returned HTTP ${stripeRes.status}`;
            res.status(502).json({
              status: 'error',
              error: 'stripe_checkout_creation_failed',
              detail: stripeErr,
            });
            return;
          }

          res.status(200).json({
            checkout_mode: 'stripe_live',
            session_id: stripeJson.id,
            checkout_url: stripeJson.url,
            plan,
            tenant_id: requestedTenant,
          });
          return;
        }

        // Isolate unauthenticated public demo simulations onto the bounded public-sandbox chain
        const isOperator = hasValidOperatorAuth(req);
        const targetTenant = isOperator ? requestedTenant : 'public-sandbox';
        if (targetTenant === 'public-sandbox') {
          await ledger.rotatePublicSandboxIfNeeded(50);
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const eventId = `evt_proof_${crypto.randomBytes(6).toString('hex')}`;
        const rawWebhook = Buffer.from(
          JSON.stringify({
            id: eventId,
            object: 'event',
            type: 'checkout.session.completed',
            data: {
              object: {
                plan_id: plan.id,
                engagement: plan.name,
                client_organization: clientOrg,
                amount_total: plan.amount_cents,
                currency: 'usd',
                merchant_entity: ISSUER_BRAND,
              },
            },
          }),
          'utf-8'
        );
        const sigHeader = computeStripeSignatureHeader(webhookSecret, rawWebhook, nowSec);

        const outcome = await processWebhookStream({
          stream: Readable.from([rawWebhook]),
          contentLengthHeader: String(rawWebhook.byteLength),
          stripeSignatureHeader: sigHeader,
          webhookSecret,
          ledger,
          tenantId: targetTenant,
        });

        const checkpoint = await ledger.createMerkleCheckpoint(targetTenant);

        res.status(200).json({
          checkout_mode: 'sandbox_proof',
          plan,
          tenant_id: targetTenant,
          sandbox_isolated: !isOperator && requestedTenant !== 'public-sandbox',
          webhook_http_status: outcome.status,
          receipt_entry: outcome.body.entry,
          checkpoint,
          viewer_url: `/viewer?tenant=${encodeURIComponent(targetTenant)}&event_id=${encodeURIComponent(eventId)}`,
        });
      } catch (err) {
        res.status(400).json({
          status: 'error',
          error: 'checkout_failed',
          detail: err instanceof Error ? err.message : 'Checkout initiation failed',
        });
      }
    }
  );

  // Server-side webhook hardening testbench
  app.post(
    '/api/testbench/dispatch',
    publicDemoLimiter,
    async (req: Request, res: Response) => {
      const scenario = typeof req.body?.scenario === 'string' ? req.body.scenario : '';
      let requestedTenant = 'default';
      try {
        requestedTenant = validateTenantSlug(req.body?.tenant_id || 'default');
      } catch (err) {
        res.status(400).json({
          status: 'error',
          error: 'invalid_tenant_id',
          detail: err instanceof Error ? err.message : 'Invalid tenant_id',
        });
        return;
      }
      if (!ledger.hasTenant(requestedTenant)) {
        res.status(404).json({ status: 'error', error: 'unknown_tenant' });
        return;
      }

      const isOperator = hasValidOperatorAuth(req);
      const isMutatingScenario = scenario === 'valid_completed' || scenario === 'valid_failed';
      const targetTenant = isMutatingScenario && !isOperator ? 'public-sandbox' : requestedTenant;
      if (targetTenant === 'public-sandbox' && isMutatingScenario) {
        await ledger.rotatePublicSandboxIfNeeded(50);
      }

      const nowSec = Math.floor(Date.now() / 1000);

      let chunks: Buffer[];
      let contentLengthHeader: string | undefined;
      let sigHeader: string | undefined;
      let description = '';

      if (scenario === 'valid_completed' || scenario === 'valid_failed') {
        const evType =
          scenario === 'valid_completed'
            ? 'checkout.session.completed'
            : 'payment_intent.payment_failed';
        const evId = `evt_live_${crypto.randomBytes(6).toString('hex')}`;
        const amount = scenario === 'valid_completed' ? 350000 : 89000;
        const raw = Buffer.from(
          JSON.stringify({
            id: evId,
            object: 'event',
            type: evType,
            data: {
              object: {
                amount_total: amount,
                currency: 'usd',
                tenant_id: targetTenant,
                merchant_entity: ISSUER_BRAND,
              },
            },
          }),
          'utf-8'
        );
        chunks = [raw];
        contentLengthHeader = String(raw.byteLength);
        sigHeader = computeStripeSignatureHeader(webhookSecret, raw, nowSec);
        description = `Signed ${evType} on '${targetTenant}' (${raw.byteLength} B)`;
      } else if (scenario === 'replay_duplicate') {
        const entries = await ledger.getEntries(1, targetTenant);
        const targetId = entries[0]?.event_id || 'evt_1QImbLabsGenesis0001';
        const raw = Buffer.from(
          JSON.stringify({
            id: targetId,
            object: 'event',
            type: 'checkout.session.completed',
            data: { object: { amount_total: 999999, replay_attempt: true } },
          }),
          'utf-8'
        );
        chunks = [raw];
        contentLengthHeader = String(raw.byteLength);
        sigHeader = computeStripeSignatureHeader(webhookSecret, raw, nowSec);
        description = `Signed duplicate replay of ${targetId} on '${targetTenant}'`;
      } else if (scenario === 'disallowed_event') {
        const raw = Buffer.from(
          JSON.stringify({
            id: `evt_disallowed_${crypto.randomBytes(4).toString('hex')}`,
            object: 'event',
            type: 'customer.subscription.created',
            data: { object: { plan: 'enterprise' } },
          }),
          'utf-8'
        );
        chunks = [raw];
        contentLengthHeader = String(raw.byteLength);
        sigHeader = computeStripeSignatureHeader(webhookSecret, raw, nowSec);
        description = 'Validly signed customer.subscription.created (not in allowlist)';
      } else if (scenario === 'invalid_hmac') {
        const raw = Buffer.from('{malformed-json-blocked-before-parse', 'utf-8');
        chunks = [raw];
        contentLengthHeader = String(raw.byteLength);
        sigHeader = `t=${nowSec},v1=${'deadbeef'.repeat(8)}`;
        description = 'Forged HMAC-SHA256 signature with malformed JSON body';
      } else if (scenario === 'oversized_64kb') {
        const c1 = Buffer.alloc(32_768, 'x');
        const c2 = Buffer.alloc(32_768, 'y');
        const c3 = Buffer.alloc(1_024, 'z');
        chunks = [c1, c2, c3];
        contentLengthHeader = undefined;
        sigHeader = `t=${nowSec},v1=${'0'.repeat(64)}`;
        description = 'Chunked 66,560-byte stream (>65,536 byte ceiling)';
      } else {
        res.status(400).json({ status: 'error', error: 'unknown_scenario' });
        return;
      }

      const startHr = process.hrtime.bigint();
      const outcome = await processWebhookStream({
        stream: Readable.from(chunks),
        contentLengthHeader,
        stripeSignatureHeader: sigHeader,
        webhookSecret,
        ledger,
        tenantId: targetTenant,
      });
      const elapsedMs = Number(process.hrtime.bigint() - startHr) / 1_000_000;

      res.status(200).json({
        scenario,
        tenant_id: targetTenant,
        sandbox_isolated: !isOperator && isMutatingScenario && requestedTenant !== 'public-sandbox',
        description,
        http_status: outcome.status,
        elapsed_ms: Number(elapsedMs.toFixed(2)),
        response: outcome.body,
      });
    }
  );

  // B2B 48-Hour Commercial Audit Teardown endpoint
  app.post('/api/audit-teardown', async (req: Request, res: Response) => {
    try {
      const mode = req.body?.mode === 'bundle' ? 'bundle' : 'live';
      if (mode === 'bundle') {
        const bundle = req.body?.bundle;
        if (!bundle || typeof bundle !== 'object' || !Array.isArray(bundle.entries)) {
          res.status(400).json({
            status: 'error',
            error: 'invalid_bundle_json',
            detail: `Expected ${AUDIT_BUNDLE_SCHEMA} JSON with entries[] and public_key_b64`,
          });
          return;
        }
        const pubKey =
          typeof bundle.public_key_b64 === 'string' && bundle.public_key_b64.trim()
            ? bundle.public_key_b64.trim()
            : ledger.pubkeyInfo.public_key_b64;

        const report = await buildB2BTeardownAssessment({
          tenantId: typeof bundle.tenant_id === 'string' ? bundle.tenant_id : 'bundle',
          entries: bundle.entries as LedgerEntry[],
          publicKeyB64: pubKey,
          keyId: typeof bundle.key_id === 'string' ? bundle.key_id : undefined,
          claimedMerkleRoot:
            typeof bundle.merkle_root === 'string' ? bundle.merkle_root : undefined,
          merkleProofs: Array.isArray(bundle.merkle_proofs)
            ? bundle.merkle_proofs
            : undefined,
          checkpoints: Array.isArray(bundle.merkle_checkpoints)
            ? bundle.merkle_checkpoints
            : undefined,
        });
        res.status(200).json(report);
        return;
      }

      const cleanTenant = validateTenantSlug(req.body?.tenant_id || 'default');
      if (!ledger.hasTenant(cleanTenant)) {
        res.status(404).json({ status: 'error', error: 'unknown_tenant' });
        return;
      }
      const entries = await ledger.getAllEntries(cleanTenant);
      const checkpoints = await ledger.getCheckpoints(cleanTenant);
      const hashes = entries.map((e) => e.entry_hash);
      const proofs = [];
      for (let i = 0; i < entries.length; i++) {
        proofs.push({
          seq: entries[i].seq,
          entry_hash: entries[i].entry_hash,
          merkle_proof: await buildMerkleProofWebCrypto(hashes, i),
        });
      }
      const report = await buildB2BTeardownAssessment({
        tenantId: cleanTenant,
        entries,
        publicKeyB64: ledger.pubkeyInfo.public_key_b64,
        keyId: ledger.pubkeyInfo.key_id,
        merkleProofs: proofs,
        checkpoints,
      });
      res.status(200).json(report);
    } catch (err) {
      res.status(400).json({
        status: 'error',
        error: 'teardown_failed',
        detail: err instanceof Error ? err.message : 'Unable to evaluate receipt bundle',
      });
    }
  });

  // Standalone zero-dependency browser audit viewer routes
  app.get('/viewer', (_req: Request, res: Response) => {
    res.sendFile(path.join(__dirname, 'typescript', 'public', 'index.html'));
  });
  app.get('/viewer/viewer.js', (_req: Request, res: Response) => {
    res.type('application/javascript');
    res.sendFile(path.join(__dirname, 'typescript', 'public', 'viewer.js'));
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`IMB Labs Cryptographic Ledger listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
