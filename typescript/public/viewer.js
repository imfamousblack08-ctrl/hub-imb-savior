// src/index.ts
var GENESIS_HASH = "0".repeat(64);
var AUDIT_BUNDLE_SCHEMA = "imb-ledger-audit-bundle/v1";
var ISSUER_BRAND = "IMB Labs / The Total Authority LLC";
function escapeJcsString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 34) {
      out += '\\"';
    } else if (code === 92) {
      out += "\\\\";
    } else if (code === 8) {
      out += "\\b";
    } else if (code === 9) {
      out += "\\t";
    } else if (code === 10) {
      out += "\\n";
    } else if (code === 12) {
      out += "\\f";
    } else if (code === 13) {
      out += "\\r";
    } else if (code < 32) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += str[i];
    }
  }
  out += '"';
  return out;
}
function compareUtf16CodeUnits(a, b) {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}
function canonicalizeJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    const num = value;
    if (!Number.isFinite(num)) {
      throw new Error("RFC 8785 canonical JSON forbids NaN and Infinity");
    }
    if (Object.is(num, -0) || num === 0) return "0";
    return JSON.stringify(num);
  }
  if (t === "string") {
    return escapeJcsString(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item)).join(",") + "]";
  }
  if (t === "object") {
    const obj = value;
    const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort(compareUtf16CodeUnits);
    return "{" + keys.map((k) => `${escapeJcsString(k)}:${canonicalizeJson(obj[k])}`).join(",") + "}";
  }
  throw new Error(`Unsupported value type in RFC 8785 canonicalizer: ${t}`);
}
function base64ToBytes(b64) {
  const normalized = b64.trim();
  if (typeof globalThis.atob === "function") {
    const binary = globalThis.atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  throw new Error("Base64 decoder unavailable in runtime");
}
function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}
function hexToBytes(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex digest");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
async function sha256Hex(input) {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const buf = new Uint8Array(data.byteLength);
  buf.set(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}
function buildCanonicalEnvelope(entry) {
  return canonicalizeJson({
    canonical_payload_sha256: entry.canonical_payload_sha256,
    event_id: entry.event_id,
    event_type: entry.event_type,
    prev_hash: entry.prev_hash,
    seq: entry.seq,
    timestamp: entry.timestamp
  });
}
function buildCheckpointCanonicalEnvelope(ckpt) {
  return canonicalizeJson({
    anchored_at: ckpt.anchored_at,
    checkpoint_seq: ckpt.checkpoint_seq,
    head_hash: ckpt.head_hash,
    merkle_root: ckpt.merkle_root,
    prev_checkpoint_hash: ckpt.prev_checkpoint_hash,
    tenant_id: ckpt.tenant_id,
    through_entry_seq: ckpt.through_entry_seq
  });
}
async function importEd25519PublicKey(publicKeyB64) {
  const rawBytes = base64ToBytes(publicKeyB64);
  if (rawBytes.byteLength !== 32) {
    throw new Error(`Ed25519 raw public key must be 32 bytes, got ${rawBytes.byteLength}`);
  }
  const keyBuf = new Uint8Array(32);
  keyBuf.set(rawBytes);
  return globalThis.crypto.subtle.importKey(
    "raw",
    keyBuf,
    { name: "Ed25519" },
    false,
    ["verify"]
  );
}
async function verifyCheckpointWebCrypto(checkpoint, publicKeyB64) {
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
      { name: "Ed25519" },
      cryptoKey,
      sigBuf,
      msgBuf
    );
  } catch {
    return false;
  }
}
async function merkleLeafHash(entryHashHex) {
  const raw = hexToBytes(entryHashHex);
  const prefixed = new Uint8Array(1 + raw.length);
  prefixed[0] = 0;
  prefixed.set(raw, 1);
  return sha256Hex(prefixed);
}
async function merkleNodeHash(leftHex, rightHex) {
  const left = hexToBytes(leftHex);
  const right = hexToBytes(rightHex);
  const combined = new Uint8Array(1 + left.length + right.length);
  combined[0] = 1;
  combined.set(left, 1);
  combined.set(right, 1 + left.length);
  return sha256Hex(combined);
}
async function computeMerkleRootWebCrypto(entryHashes) {
  if (entryHashes.length === 0) return GENESIS_HASH;
  let level = await Promise.all(entryHashes.map((h) => merkleLeafHash(h)));
  while (level.length > 1) {
    const next = [];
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
async function buildMerkleProofWebCrypto(entryHashes, targetIndex) {
  if (targetIndex < 0 || targetIndex >= entryHashes.length) {
    throw new RangeError("targetIndex out of bounds for Merkle proof");
  }
  let level = await Promise.all(entryHashes.map((h) => merkleLeafHash(h)));
  const proof = [];
  let idx = targetIndex;
  while (level.length > 1) {
    if (idx % 2 === 0) {
      if (idx + 1 < level.length) {
        proof.push({ position: "right", hash: level[idx + 1] });
      }
    } else {
      proof.push({ position: "left", hash: level[idx - 1] });
    }
    const next = [];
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
async function verifyEntryWebCrypto(entry, cryptoKey, expectedPrevHash, expectedSeq) {
  const reasons = [];
  const seqValid = entry.seq === expectedSeq;
  if (!seqValid) {
    reasons.push(`Sequence mismatch: expected ${expectedSeq}, got ${entry.seq}`);
  }
  const prevHashValid = entry.prev_hash.toLowerCase() === expectedPrevHash.toLowerCase();
  if (!prevHashValid) {
    reasons.push(`Broken prev_hash chain link at seq ${entry.seq}`);
  }
  const recomputedPayloadHash = await sha256Hex(canonicalizeJson(entry.payload));
  const payloadHashValid = recomputedPayloadHash.toLowerCase() === entry.canonical_payload_sha256.toLowerCase();
  if (!payloadHashValid) {
    reasons.push("Payload canonical SHA-256 mismatch (payload tampered)");
  }
  const canonicalEnvelope = buildCanonicalEnvelope(entry);
  const recomputedEntryHash = await sha256Hex(canonicalEnvelope);
  const entryHashValid = recomputedEntryHash.toLowerCase() === entry.entry_hash.toLowerCase();
  if (!entryHashValid) {
    reasons.push("Envelope SHA-256 digest does not match entry_hash");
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
        { name: "Ed25519" },
        cryptoKey,
        sigBuf,
        msgBuf
      );
    }
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    reasons.push("Ed25519 signature rejected by W3C Web Crypto");
  }
  return {
    seq: entry.seq,
    event_id: entry.event_id,
    event_type: entry.event_type,
    timestamp: entry.timestamp,
    verified: seqValid && prevHashValid && payloadHashValid && entryHashValid && signatureValid,
    signatureValid,
    payloadHashValid,
    prevHashValid,
    entryHashValid,
    seqValid,
    expectedPrevHash,
    recomputedPayloadHash,
    recomputedEntryHash,
    reasons
  };
}
async function verifyChainWebCrypto(entries, publicKeyB64, startPrevHash = GENESIS_HASH, startSeq = 1) {
  const cryptoKey = await importEd25519PublicKey(publicKeyB64);
  const results = [];
  let expectedPrev = startPrevHash;
  let expectedSeq = startSeq;
  for (const entry of entries) {
    const res = await verifyEntryWebCrypto(entry, cryptoKey, expectedPrev, expectedSeq);
    results.push(res);
    expectedPrev = entry.entry_hash;
    expectedSeq = entry.seq + 1;
  }
  const validHashes = entries.every((e) => /^[0-9a-fA-F]{64}$/.test(e.entry_hash));
  const merkleRoot = entries.length > 0 && validHashes ? await computeMerkleRootWebCrypto(entries.map((e) => e.entry_hash)) : GENESIS_HASH;
  const failureCount = results.filter((r) => !r.verified).length;
  return {
    verified: failureCount === 0,
    checkedCount: entries.length,
    headHash: entries.length > 0 ? entries[entries.length - 1].entry_hash : startPrevHash,
    merkleRoot,
    publicKeyB64,
    results,
    failureCount
  };
}
async function createSignedAuditBundle(entries, pubkey, options) {
  const report = await verifyChainWebCrypto(entries, pubkey.public_key_b64);
  const entryHashes = entries.map((e) => e.entry_hash);
  const merkleProofs = [];
  for (let i = 0; i < entries.length; i++) {
    const proof = await buildMerkleProofWebCrypto(entryHashes, i);
    merkleProofs.push({
      seq: entries[i].seq,
      entry_hash: entries[i].entry_hash,
      merkle_proof: proof
    });
  }
  return {
    schema_version: AUDIT_BUNDLE_SCHEMA,
    issuer: ISSUER_BRAND,
    tenant_id: options?.tenantId || "default",
    generated_at: (/* @__PURE__ */ new Date()).toISOString(),
    algorithm: "Ed25519",
    canonicalization: "RFC-8785-JCS",
    hash_function: "SHA-256",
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
      recomputed_entry_hash: report.results[idx].recomputedEntryHash
    })),
    merkle_proofs: merkleProofs,
    ...options?.checkpoints && options.checkpoints.length > 0 ? { merkle_checkpoints: options.checkpoints } : {}
  };
}

// src/viewer.ts
var latestBundle = null;
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== void 0) node.textContent = text;
  return node;
}
function getQueryContext() {
  const params = new URLSearchParams(window.location.search);
  const rawTenant = (params.get("tenant") || "default").trim().toLowerCase();
  const safeTenant = /^[a-z0-9][a-z0-9_-]{1,39}$/.test(rawTenant) ? rawTenant : "default";
  const highlightEventId = (params.get("event_id") || "").trim();
  return { tenant: safeTenant, highlightEventId };
}
function triggerBundleDownload(bundle) {
  const json = JSON.stringify(bundle, null, 2);
  const blob = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  const stamp = bundle.generated_at.replace(/[:.]/g, "-");
  anchor.download = `imb-labs-${bundle.tenant_id}-audit-bundle-${stamp}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}
async function runAuditVerification() {
  const statusBanner = document.getElementById("chain-verdict");
  const headDigestEl = document.getElementById("chain-head-digest");
  const merkleRootEl = document.getElementById("merkle-root-digest");
  const pubkeyHexEl = document.getElementById("pubkey-hex");
  const checkedCountEl = document.getElementById("checked-count");
  const tenantLabelEl = document.getElementById("tenant-label");
  const tbody = document.getElementById("entries-tbody");
  const exportBtn = document.getElementById("export-bundle-btn");
  if (!statusBanner || !headDigestEl || !merkleRootEl || !pubkeyHexEl || !checkedCountEl || !tbody) {
    return;
  }
  const { tenant, highlightEventId } = getQueryContext();
  if (tenantLabelEl) {
    tenantLabelEl.textContent = `Tenant Chain: ${tenant}`;
  }
  statusBanner.textContent = "Verifying via W3C Web Crypto...";
  statusBanner.className = "verdict-badge verdict-pending";
  tbody.replaceChildren();
  try {
    const entriesUrl = tenant === "default" ? "/v1/ledger/entries?limit=50" : `/v1/tenants/${encodeURIComponent(tenant)}/entries?limit=50`;
    const checkpointsUrl = `/v1/tenants/${encodeURIComponent(tenant)}/checkpoints`;
    const [pubRes, entriesRes, ckptRes] = await Promise.all([
      fetch("/v1/ledger/pubkey", { headers: { Accept: "application/json" } }),
      fetch(entriesUrl, { headers: { Accept: "application/json" } }),
      fetch(checkpointsUrl, { headers: { Accept: "application/json" } })
    ]);
    if (!pubRes.ok || !entriesRes.ok) {
      throw new Error(`Ledger endpoint returned HTTP ${pubRes.status}/${entriesRes.status}`);
    }
    const pubkey = await pubRes.json();
    const entriesPayload = await entriesRes.json();
    const entries = Array.isArray(entriesPayload.entries) ? entriesPayload.entries : [];
    let checkpoints = [];
    if (ckptRes.ok) {
      const ckptData = await ckptRes.json();
      if (Array.isArray(ckptData.checkpoints)) {
        checkpoints = ckptData.checkpoints;
      }
    }
    const report = await verifyChainWebCrypto(entries, pubkey.public_key_b64);
    let checkpointsOk = true;
    for (const ckpt of checkpoints) {
      const ok = await verifyCheckpointWebCrypto(ckpt, pubkey.public_key_b64);
      if (!ok) checkpointsOk = false;
    }
    latestBundle = await createSignedAuditBundle(entries, pubkey, {
      tenantId: tenant,
      checkpoints
    });
    headDigestEl.textContent = report.headHash;
    merkleRootEl.textContent = report.merkleRoot;
    pubkeyHexEl.textContent = `${pubkey.public_key_hex} (key_id: ${pubkey.key_id})`;
    checkedCountEl.textContent = `${report.checkedCount} receipts \xB7 ${checkpoints.length} anchored checkpoint(s)`;
    if (report.verified && checkpointsOk) {
      statusBanner.textContent = "VERIFIED \u2014 Ed25519 & SHA-256 Chain Intact";
      statusBanner.className = "verdict-badge verdict-verified";
    } else {
      statusBanner.textContent = `TAMPERED \u2014 Integrity Failure Detected`;
      statusBanner.className = "verdict-badge verdict-tampered";
    }
    if (exportBtn) {
      exportBtn.disabled = false;
    }
    if (entries.length === 0) {
      const emptyRow = el("tr");
      const emptyCell = el("td", "empty-cell", "Genesis state (0 entries recorded yet).");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      const res = report.results[i];
      const isHighlighted = highlightEventId !== "" && entry.event_id === highlightEventId;
      const row = el("tr", isHighlighted ? "highlighted-row" : void 0);
      const seqCell = el("td", "mono num-col", `#${entry.seq}`);
      const badgeCell = el("td");
      const badge = el(
        "span",
        res.verified ? "row-badge row-verified" : "row-badge row-tampered",
        res.verified ? "VERIFIED" : "TAMPERED"
      );
      badgeCell.appendChild(badge);
      const eventCell = el(
        "td",
        void 0,
        isHighlighted ? `${entry.event_type} \xB7 ${entry.event_id} (Your Receipt)` : `${entry.event_type} \xB7 ${entry.event_id}`
      );
      const prevCell = el("td", "mono hash-col", `${entry.prev_hash.slice(0, 16)}\u2026`);
      prevCell.title = entry.prev_hash;
      const hashCell = el("td", "mono hash-col", `${entry.entry_hash.slice(0, 16)}\u2026`);
      hashCell.title = entry.entry_hash;
      const tsCell = el("td", "mono", entry.timestamp);
      row.append(seqCell, badgeCell, eventCell, prevCell, hashCell, tsCell);
      tbody.appendChild(row);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Verification failed";
    statusBanner.textContent = `ERROR \u2014 ${msg}`;
    statusBanner.className = "verdict-badge verdict-tampered";
  }
}
function initViewer() {
  const brandNode = document.getElementById("issuer-brand");
  if (brandNode) brandNode.textContent = ISSUER_BRAND;
  const refreshBtn = document.getElementById("refresh-audit-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      void runAuditVerification();
    });
  }
  const exportBtn = document.getElementById("export-bundle-btn");
  if (exportBtn) {
    exportBtn.addEventListener("click", () => {
      if (latestBundle) {
        triggerBundleDownload(latestBundle);
      }
    });
  }
  void runAuditVerification();
}
if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initViewer);
  } else {
    initViewer();
  }
}
