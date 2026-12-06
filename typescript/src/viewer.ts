/**
 * IMB Labs / The Total Authority LLC
 * Standalone Zero-Dependency Browser Verification Portal (viewer.ts).
 * Supports ?tenant=<slug> & ?event_id=<evt_...> for Proof-at-Purchase receipt verification.
 */

import {
  createSignedAuditBundle,
  ISSUER_BRAND,
  type LedgerEntry,
  type LedgerPubkeyResponse,
  type SignedAuditBundle,
  type SignedMerkleCheckpoint,
  verifyChainWebCrypto,
  verifyCheckpointWebCrypto,
} from './index.ts';

interface EntriesApiResponse {
  tenant_id?: string;
  entries: LedgerEntry[];
  head_hash: string;
  count: number;
}

interface CheckpointsApiResponse {
  checkpoints: SignedMerkleCheckpoint[];
}

let latestBundle: SignedAuditBundle | null = null;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function getQueryContext(): { tenant: string; highlightEventId: string } {
  const params = new URLSearchParams(window.location.search);
  const rawTenant = (params.get('tenant') || 'default').trim().toLowerCase();
  const safeTenant = /^[a-z0-9][a-z0-9_-]{1,39}$/.test(rawTenant) ? rawTenant : 'default';
  const highlightEventId = (params.get('event_id') || '').trim();
  return { tenant: safeTenant, highlightEventId };
}

function triggerBundleDownload(bundle: SignedAuditBundle): void {
  const json = JSON.stringify(bundle, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  const stamp = bundle.generated_at.replace(/[:.]/g, '-');
  anchor.download = `imb-labs-${bundle.tenant_id}-audit-bundle-${stamp}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

async function runAuditVerification(): Promise<void> {
  const statusBanner = document.getElementById('chain-verdict');
  const headDigestEl = document.getElementById('chain-head-digest');
  const merkleRootEl = document.getElementById('merkle-root-digest');
  const pubkeyHexEl = document.getElementById('pubkey-hex');
  const checkedCountEl = document.getElementById('checked-count');
  const tenantLabelEl = document.getElementById('tenant-label');
  const tbody = document.getElementById('entries-tbody');
  const exportBtn = document.getElementById('export-bundle-btn') as HTMLButtonElement | null;

  if (!statusBanner || !headDigestEl || !merkleRootEl || !pubkeyHexEl || !checkedCountEl || !tbody) {
    return;
  }

  const { tenant, highlightEventId } = getQueryContext();
  if (tenantLabelEl) {
    tenantLabelEl.textContent = `Tenant Chain: ${tenant}`;
  }

  statusBanner.textContent = 'Verifying via W3C Web Crypto...';
  statusBanner.className = 'verdict-badge verdict-pending';
  tbody.replaceChildren();

  try {
    const entriesUrl =
      tenant === 'default'
        ? '/v1/ledger/entries?limit=50'
        : `/v1/tenants/${encodeURIComponent(tenant)}/entries?limit=50`;
    const checkpointsUrl = `/v1/tenants/${encodeURIComponent(tenant)}/checkpoints`;

    const [pubRes, entriesRes, ckptRes] = await Promise.all([
      fetch('/v1/ledger/pubkey', { headers: { Accept: 'application/json' } }),
      fetch(entriesUrl, { headers: { Accept: 'application/json' } }),
      fetch(checkpointsUrl, { headers: { Accept: 'application/json' } }),
    ]);

    if (!pubRes.ok || !entriesRes.ok) {
      throw new Error(`Ledger endpoint returned HTTP ${pubRes.status}/${entriesRes.status}`);
    }

    const pubkey = (await pubRes.json()) as LedgerPubkeyResponse;
    const entriesPayload = (await entriesRes.json()) as EntriesApiResponse;
    const entries = Array.isArray(entriesPayload.entries) ? entriesPayload.entries : [];

    let checkpoints: SignedMerkleCheckpoint[] = [];
    if (ckptRes.ok) {
      const ckptData = (await ckptRes.json()) as CheckpointsApiResponse;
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
      checkpoints,
    });

    headDigestEl.textContent = report.headHash;
    merkleRootEl.textContent = report.merkleRoot;
    pubkeyHexEl.textContent = `${pubkey.public_key_hex} (key_id: ${pubkey.key_id})`;
    checkedCountEl.textContent = `${report.checkedCount} receipts · ${checkpoints.length} anchored checkpoint(s)`;

    if (report.verified && checkpointsOk) {
      statusBanner.textContent = 'VERIFIED — Ed25519 & SHA-256 Chain Intact';
      statusBanner.className = 'verdict-badge verdict-verified';
    } else {
      statusBanner.textContent = `TAMPERED — Integrity Failure Detected`;
      statusBanner.className = 'verdict-badge verdict-tampered';
    }

    if (exportBtn) {
      exportBtn.disabled = false;
    }

    if (entries.length === 0) {
      const emptyRow = el('tr');
      const emptyCell = el('td', 'empty-cell', 'Genesis state (0 entries recorded yet).');
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      const res = report.results[i];
      const isHighlighted = highlightEventId !== '' && entry.event_id === highlightEventId;
      const row = el('tr', isHighlighted ? 'highlighted-row' : undefined);

      const seqCell = el('td', 'mono num-col', `#${entry.seq}`);
      const badgeCell = el('td');
      const badge = el(
        'span',
        res.verified ? 'row-badge row-verified' : 'row-badge row-tampered',
        res.verified ? 'VERIFIED' : 'TAMPERED'
      );
      badgeCell.appendChild(badge);

      const eventCell = el(
        'td',
        undefined,
        isHighlighted
          ? `${entry.event_type} · ${entry.event_id} (Your Receipt)`
          : `${entry.event_type} · ${entry.event_id}`
      );
      const prevCell = el('td', 'mono hash-col', `${entry.prev_hash.slice(0, 16)}…`);
      prevCell.title = entry.prev_hash;

      const hashCell = el('td', 'mono hash-col', `${entry.entry_hash.slice(0, 16)}…`);
      hashCell.title = entry.entry_hash;

      const tsCell = el('td', 'mono', entry.timestamp);

      row.append(seqCell, badgeCell, eventCell, prevCell, hashCell, tsCell);
      tbody.appendChild(row);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Verification failed';
    statusBanner.textContent = `ERROR — ${msg}`;
    statusBanner.className = 'verdict-badge verdict-tampered';
  }
}

function initViewer(): void {
  const brandNode = document.getElementById('issuer-brand');
  if (brandNode) brandNode.textContent = ISSUER_BRAND;

  const refreshBtn = document.getElementById('refresh-audit-btn');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      void runAuditVerification();
    });
  }

  const exportBtn = document.getElementById('export-bundle-btn');
  if (exportBtn) {
    exportBtn.addEventListener('click', () => {
      if (latestBundle) {
        triggerBundleDownload(latestBundle);
      }
    });
  }

  void runAuditVerification();
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initViewer);
  } else {
    initViewer();
  }
}
