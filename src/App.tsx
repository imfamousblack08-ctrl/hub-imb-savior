/**
 * IMB Labs / The Total Authority LLC
 * Multi-Tenant W3C Web Crypto Ledger Console, Proof-at-Purchase Stripe Checkout,
 * Signed Merkle Checkpoint Anchor, Webhook Hardening Testbench & 48-Hour B2B Teardown Kit.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCheck2,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';

import {
  buildMerkleProofWebCrypto,
  canonicalizeJson,
  createSignedAuditBundle,
  GENESIS_HASH,
  ISSUER_BRAND,
  type ChainVerificationReport,
  type LedgerEntry,
  type LedgerPubkeyResponse,
  type MerkleProofStep,
  type SignedMerkleCheckpoint,
  verifyChainWebCrypto,
  verifyCheckpointWebCrypto,
  verifyMerkleProofWebCrypto,
} from '../typescript/src/index.ts';

interface EntriesResponse {
  issuer: string;
  tenant_id: string;
  count: number;
  limit: number;
  genesis_hash: string;
  head_hash: string;
  public_key_b64: string;
  key_id: string;
  entries: LedgerEntry[];
}

interface TenantSummary {
  tenant_id: string;
  display_name: string;
  created_at: string;
  api_key_prefix: string;
  entry_count: number;
  checkpoint_count: number;
  head_hash: string;
}

interface CheckoutPlan {
  id: 'teardown_48h' | 'ledger_retainer_monthly';
  name: string;
  description: string;
  amount_cents: number;
  billing_mode: 'payment' | 'subscription';
}

interface CheckoutOutcome {
  checkout_mode: 'stripe_live' | 'sandbox_proof';
  checkout_url?: string;
  session_id?: string;
  viewer_url?: string;
  receipt_entry?: LedgerEntry;
  checkpoint?: SignedMerkleCheckpoint;
  plan: CheckoutPlan;
  tenant_id: string;
  sandbox_isolated?: boolean;
}

interface TestbenchResult {
  scenario: string;
  tenant_id?: string;
  sandbox_isolated?: boolean;
  description: string;
  http_status: number;
  elapsed_ms: number;
  response: Record<string, unknown>;
}

interface TeardownReport {
  report_type: string;
  prepared_by: string;
  tenant_id: string;
  generated_at: string;
  verdict: 'VERIFIED' | 'TAMPERED';
  verified: boolean;
  algorithm: string;
  canonicalization: string;
  hash_chain: string;
  public_key_b64: string;
  key_id: string;
  checked_receipts: number;
  verified_checkpoints: number;
  head_hash: string;
  merkle_root: string;
  event_breakdown: Record<string, number>;
  findings_count: number;
  findings: Array<{ seq: number | null; reason: string; detail: string }>;
  markdown_summary: string;
}

type SimulationMode = 'none' | 'payload_bit' | 'prev_hash' | 'signature_bit';

function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function flipBase64FirstBit(b64: string): string {
  const binary = window.atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  if (bytes.length > 0) {
    bytes[0] ^= 0x01;
  }
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return window.btoa(out);
}

export default function App() {
  const [activeTenant, setActiveTenant] = useState<string>('default');
  const [tenants, setTenants] = useState<TenantSummary[]>([]);

  const [pubkey, setPubkey] = useState<LedgerPubkeyResponse | null>(null);
  const [liveEntries, setLiveEntries] = useState<LedgerEntry[]>([]);
  const [checkpoints, setCheckpoints] = useState<SignedMerkleCheckpoint[]>([]);
  const [checkpointsVerified, setCheckpointsVerified] = useState<boolean>(true);

  const [simulationMode, setSimulationMode] = useState<SimulationMode>('none');
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [eventFilter, setEventFilter] = useState<'all' | 'completed' | 'failed'>('all');

  const [report, setReport] = useState<ChainVerificationReport | null>(null);
  const [selectedProof, setSelectedProof] = useState<{
    steps: MerkleProofStep[];
    valid: boolean;
  } | null>(null);

  const [loadingLedger, setLoadingLedger] = useState(true);
  const [ledgerError, setLedgerError] = useState<string | null>(null);
  const [mintingCheckpoint, setMintingCheckpoint] = useState(false);

  // Proof-at-Purchase Checkout state
  const [stripeLiveConfigured, setStripeLiveConfigured] = useState(false);
  const [clientOrgName, setClientOrgName] = useState('Acme AI Systems Inc.');
  const [checkoutBusyPlan, setCheckoutBusyPlan] = useState<string | null>(null);
  const [checkoutOutcome, setCheckoutOutcome] = useState<CheckoutOutcome | null>(null);
  const [checkoutError, setCheckoutError] = useState<string | null>(null);

  // Operator Memory-Only Auth + Multi-Tenant Provisioning state
  const [operatorClaimed, setOperatorClaimed] = useState<boolean>(false);
  const [operatorToken, setOperatorToken] = useState<string | null>(null);
  const [operatorPasscode, setOperatorPasscode] = useState('');
  const [operatorAuthError, setOperatorAuthError] = useState<string | null>(null);

  const [newTenantSlug, setNewTenantSlug] = useState('');
  const [newTenantName, setNewTenantName] = useState('');
  const [provisionedSecretKey, setProvisionedSecretKey] = useState<{
    tenant_id: string;
    api_key: string;
  } | null>(null);
  const [tenantActionMessage, setTenantActionMessage] = useState<string | null>(null);
  const [copiedText, setCopiedText] = useState<string | null>(null);

  // Webhook Testbench & B2B Teardown state
  const [dispatchingScenario, setDispatchingScenario] = useState<string | null>(null);
  const [testbenchLog, setTestbenchLog] = useState<TestbenchResult[]>([]);

  const [teardownMode, setTeardownMode] = useState<'live' | 'bundle'>('live');
  const [customBundleInput, setCustomBundleInput] = useState('');
  const [teardownReport, setTeardownReport] = useState<TeardownReport | null>(null);
  const [runningTeardown, setRunningTeardown] = useState(false);
  const [teardownError, setTeardownError] = useState<string | null>(null);

  const loadTenantsAndConfig = useCallback(async () => {
    try {
      const [tRes, cfgRes, opRes] = await Promise.all([
        fetch('/api/tenants'),
        fetch('/api/checkout/config'),
        fetch('/api/operator/status'),
      ]);
      if (tRes.ok) {
        const tData = (await tRes.json()) as { tenants: TenantSummary[] };
        setTenants(tData.tenants || []);
      }
      if (cfgRes.ok) {
        const cfgData = (await cfgRes.json()) as { stripe_live_configured: boolean };
        setStripeLiveConfigured(Boolean(cfgData.stripe_live_configured));
      }
      if (opRes.ok) {
        const opData = (await opRes.json()) as { claimed: boolean };
        setOperatorClaimed(Boolean(opData.claimed));
      }
    } catch {
      // Non-blocking metadata refresh
    }
  }, []);

  const fetchAndSyncLedger = useCallback(
    async (targetTenant = activeTenant) => {
      setLoadingLedger(true);
      setLedgerError(null);
      try {
        const entriesRoute =
          targetTenant === 'default'
            ? '/v1/ledger/entries?limit=50'
            : `/v1/tenants/${encodeURIComponent(targetTenant)}/entries?limit=50`;
        const ckptRoute = `/v1/tenants/${encodeURIComponent(targetTenant)}/checkpoints`;

        const [pubRes, entRes, ckptRes] = await Promise.all([
          fetch('/v1/ledger/pubkey', { headers: { Accept: 'application/json' } }),
          fetch(entriesRoute, { headers: { Accept: 'application/json' } }),
          fetch(ckptRoute, { headers: { Accept: 'application/json' } }),
        ]);

        if (!pubRes.ok || !entRes.ok) {
          throw new Error(`HTTP ${pubRes.status} / ${entRes.status} while fetching ledger state`);
        }

        const pubData = (await pubRes.json()) as LedgerPubkeyResponse;
        const entData = (await entRes.json()) as EntriesResponse;
        const ckptData = ckptRes.ok
          ? ((await ckptRes.json()) as { checkpoints: SignedMerkleCheckpoint[] })
          : { checkpoints: [] };

        setPubkey(pubData);
        setLiveEntries(entData.entries);
        setCheckpoints(ckptData.checkpoints || []);

        if (entData.entries.length > 0) {
          setSelectedSeq(entData.entries[entData.entries.length - 1].seq);
        } else {
          setSelectedSeq(null);
        }
      } catch (err) {
        setLedgerError(err instanceof Error ? err.message : 'Unable to load ledger endpoints');
      } finally {
        setLoadingLedger(false);
      }
    },
    [activeTenant]
  );

  useEffect(() => {
    void loadTenantsAndConfig();
  }, [loadTenantsAndConfig]);

  useEffect(() => {
    setSimulationMode('none');
    void fetchAndSyncLedger(activeTenant);
  }, [activeTenant, fetchAndSyncLedger]);

  // Apply non-destructive browser-memory tamper simulation when requested
  const activeEntries = useMemo<LedgerEntry[]>(() => {
    if (simulationMode === 'none' || liveEntries.length === 0) {
      return liveEntries;
    }
    const cloned = structuredClone(liveEntries);
    const targetIdx =
      selectedSeq !== null
        ? Math.max(
            0,
            cloned.findIndex((e) => e.seq === selectedSeq)
          )
        : cloned.length - 1;
    const target = cloned[targetIdx];

    if (simulationMode === 'payload_bit') {
      target.payload = {
        ...target.payload,
        _tampered_probe_delta: 1,
      };
    } else if (simulationMode === 'prev_hash') {
      const orig = target.prev_hash;
      target.prev_hash = (orig[0] === 'f' ? '0' : 'f') + orig.slice(1);
    } else if (simulationMode === 'signature_bit') {
      target.signature_b64 = flipBase64FirstBit(target.signature_b64);
    }
    return cloned;
  }, [liveEntries, simulationMode, selectedSeq]);

  // Execute real client-side W3C Web Crypto verification across receipts & checkpoints
  useEffect(() => {
    if (!pubkey) return;
    let cancelled = false;

    async function runBrowserVerification() {
      try {
        const res = await verifyChainWebCrypto(activeEntries, pubkey!.public_key_b64);
        let allCkptsOk = true;
        for (const ckpt of checkpoints) {
          const ok = await verifyCheckpointWebCrypto(ckpt, pubkey!.public_key_b64);
          if (!ok) allCkptsOk = false;
        }
        if (!cancelled) {
          setReport(res);
          setCheckpointsVerified(allCkptsOk);
        }
      } catch (err) {
        if (!cancelled) {
          setLedgerError(
            err instanceof Error ? err.message : 'W3C Web Crypto verification error'
          );
        }
      }
    }

    void runBrowserVerification();
    return () => {
      cancelled = true;
    };
  }, [activeEntries, checkpoints, pubkey]);

  const selectedEntryIndex = useMemo(() => {
    if (activeEntries.length === 0) return -1;
    if (selectedSeq === null) return activeEntries.length - 1;
    const idx = activeEntries.findIndex((e) => e.seq === selectedSeq);
    return idx >= 0 ? idx : activeEntries.length - 1;
  }, [activeEntries, selectedSeq]);

  const selectedEntry =
    selectedEntryIndex >= 0 ? activeEntries[selectedEntryIndex] : null;
  const selectedResult =
    selectedEntryIndex >= 0 && report ? report.results[selectedEntryIndex] : null;

  useEffect(() => {
    if (!report || selectedEntryIndex < 0 || activeEntries.length === 0) {
      setSelectedProof(null);
      return;
    }
    let cancelled = false;
    async function computeProof() {
      const hashes = activeEntries.map((e) => e.entry_hash);
      const steps = await buildMerkleProofWebCrypto(hashes, selectedEntryIndex);
      const valid = await verifyMerkleProofWebCrypto(
        activeEntries[selectedEntryIndex].entry_hash,
        steps,
        report!.merkleRoot
      );
      if (!cancelled) {
        setSelectedProof({ steps, valid });
      }
    }
    void computeProof();
    return () => {
      cancelled = true;
    };
  }, [activeEntries, report, selectedEntryIndex]);

  const filteredRows = useMemo(() => {
    return activeEntries
      .map((entry, idx) => ({
        entry,
        verification: report?.results[idx] ?? null,
      }))
      .filter(({ entry }) => {
        if (
          eventFilter === 'completed' &&
          !entry.event_type.includes('completed') &&
          !entry.event_type.includes('succeeded')
        ) {
          return false;
        }
        if (eventFilter === 'failed' && !entry.event_type.includes('failed')) {
          return false;
        }
        if (!searchQuery.trim()) return true;
        const q = searchQuery.trim().toLowerCase();
        return (
          entry.event_id.toLowerCase().includes(q) ||
          entry.event_type.toLowerCase().includes(q) ||
          entry.entry_hash.toLowerCase().includes(q) ||
          String(entry.seq) === q
        );
      });
  }, [activeEntries, report, eventFilter, searchQuery]);

  const handleExportAuditBundle = useCallback(async () => {
    if (!pubkey) return;
    const bundle = await createSignedAuditBundle(activeEntries, pubkey, {
      tenantId: activeTenant,
      checkpoints,
    });
    const stamp = bundle.generated_at.replace(/[:.]/g, '-');
    downloadTextFile(
      `imb-labs-${activeTenant}-audit-bundle-${stamp}.json`,
      JSON.stringify(bundle, null, 2),
      'application/json'
    );
  }, [activeEntries, activeTenant, checkpoints, pubkey]);

  const handleMintCheckpoint = useCallback(async () => {
    if (!operatorToken) {
      setLedgerError(
        'Unlock your Operator Passcode in Tenant Chains below to anchor manual Merkle checkpoints.'
      );
      document.getElementById('tenant-chains')?.scrollIntoView({ behavior: 'smooth' });
      return;
    }
    setMintingCheckpoint(true);
    setLedgerError(null);
    try {
      const res = await fetch(`/api/tenants/${encodeURIComponent(activeTenant)}/checkpoints`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${operatorToken}`,
        },
      });
      if (res.ok) {
        await fetchAndSyncLedger(activeTenant);
        await loadTenantsAndConfig();
      } else {
        const errBody = (await res.json().catch(() => ({}))) as { detail?: string; error?: string };
        setLedgerError(errBody.detail || errBody.error || 'Operator authentication required');
      }
    } finally {
      setMintingCheckpoint(false);
    }
  }, [activeTenant, fetchAndSyncLedger, loadTenantsAndConfig, operatorToken]);

  const handleStartCheckout = useCallback(
    async (
      planId: 'teardown_48h' | 'ledger_retainer_monthly',
      executionMode: 'stripe_auto' | 'sandbox_proof'
    ) => {
      setCheckoutBusyPlan(`${planId}:${executionMode}`);
      setCheckoutError(null);
      try {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (operatorToken) {
          headers.Authorization = `Bearer ${operatorToken}`;
        }
        const res = await fetch('/api/checkout/audit-session', {
          method: 'POST',
          headers,
          body: JSON.stringify({
            plan_id: planId,
            tenant_id: activeTenant,
            organization: clientOrgName,
            execution_mode: executionMode,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || data.error || 'Checkout session creation failed');
        }
        const outcome = data as CheckoutOutcome;
        setCheckoutOutcome(outcome);

        if (outcome.checkout_mode === 'sandbox_proof') {
          setSimulationMode('none');
          const resolvedTenant = outcome.tenant_id || activeTenant;
          if (resolvedTenant !== activeTenant) {
            setActiveTenant(resolvedTenant);
          }
          await fetchAndSyncLedger(resolvedTenant);
          await loadTenantsAndConfig();
          if (outcome.receipt_entry?.seq) {
            setSelectedSeq(outcome.receipt_entry.seq);
          }
        }
      } catch (err) {
        setCheckoutError(err instanceof Error ? err.message : 'Unable to initiate checkout');
      } finally {
        setCheckoutBusyPlan(null);
      }
    },
    [activeTenant, clientOrgName, fetchAndSyncLedger, loadTenantsAndConfig, operatorToken]
  );

  const handleOperatorAuthSubmit = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      setOperatorAuthError(null);
      const endpoint = operatorClaimed ? '/api/operator/login' : '/api/operator/claim';
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ passcode: operatorPasscode }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || data.error || 'Authentication failed');
        }
        setOperatorToken(data.token as string);
        setOperatorClaimed(true);
        setOperatorPasscode('');
      } catch (err) {
        setOperatorAuthError(err instanceof Error ? err.message : 'Operator login failed');
      }
    },
    [operatorClaimed, operatorPasscode]
  );

  const handleProvisionTenant = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (!operatorToken) return;
      setTenantActionMessage(null);
      try {
        const res = await fetch('/api/tenants', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${operatorToken}`,
          },
          body: JSON.stringify({
            tenant_id: newTenantSlug,
            display_name: newTenantName || newTenantSlug,
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.detail || data.error || 'Unable to provision tenant');
        }
        const createdSlug = data.tenant.tenant_id as string;
        setProvisionedSecretKey({
          tenant_id: createdSlug,
          api_key: data.one_time_api_key as string,
        });
        setNewTenantSlug('');
        setNewTenantName('');
        await loadTenantsAndConfig();
        setActiveTenant(createdSlug);
      } catch (err) {
        setTenantActionMessage(err instanceof Error ? err.message : 'Tenant creation failed');
      }
    },
    [loadTenantsAndConfig, newTenantName, newTenantSlug, operatorToken]
  );

  const handleTestBearerIngest = useCallback(async () => {
    if (!provisionedSecretKey) return;
    setTenantActionMessage(null);
    try {
      const eventId = `evt_api_${Math.random().toString(36).slice(2, 10)}`;
      const res = await fetch(
        `/v1/tenants/${encodeURIComponent(provisionedSecretKey.tenant_id)}/ingest`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${provisionedSecretKey.api_key}`,
          },
          body: JSON.stringify({
            id: eventId,
            object: 'event',
            type: 'checkout.session.completed',
            data: {
              object: {
                amount_total: 150000,
                currency: 'usd',
                ingested_via: 'imb_live_bearer_key',
              },
            },
          }),
        }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || data.error || 'Bearer ingestion failed');
      }
      setTenantActionMessage(
        `Authenticated receipt ${eventId} appended at Seq #${data.entry.seq} on '${provisionedSecretKey.tenant_id}'.`
      );
      setActiveTenant(provisionedSecretKey.tenant_id);
      await fetchAndSyncLedger(provisionedSecretKey.tenant_id);
      await loadTenantsAndConfig();
    } catch (err) {
      setTenantActionMessage(err instanceof Error ? err.message : 'Bearer ingestion failed');
    }
  }, [fetchAndSyncLedger, loadTenantsAndConfig, provisionedSecretKey]);

  const handleCopy = useCallback(async (label: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedText(label);
      setTimeout(() => setCopiedText(null), 1800);
    } catch {
      // Ignore clipboard permission blocks
    }
  }, []);

  const handleDispatchScenario = useCallback(
    async (scenario: string) => {
      setDispatchingScenario(scenario);
      try {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (operatorToken) {
          headers.Authorization = `Bearer ${operatorToken}`;
        }
        const res = await fetch('/api/testbench/dispatch', {
          method: 'POST',
          headers,
          body: JSON.stringify({ scenario, tenant_id: activeTenant }),
        });
        const data = (await res.json()) as TestbenchResult;
        setTestbenchLog((prev) => [data, ...prev].slice(0, 8));
        if (data.http_status === 200) {
          setSimulationMode('none');
          const resolvedTenant = data.tenant_id || activeTenant;
          if (resolvedTenant !== activeTenant) {
            setActiveTenant(resolvedTenant);
          }
          await fetchAndSyncLedger(resolvedTenant);
          await loadTenantsAndConfig();
        }
      } finally {
        setDispatchingScenario(null);
      }
    },
    [activeTenant, fetchAndSyncLedger, loadTenantsAndConfig, operatorToken]
  );

  const handleRunTeardown = useCallback(async () => {
    setRunningTeardown(true);
    setTeardownError(null);
    try {
      let bodyPayload: Record<string, unknown> = { mode: 'live', tenant_id: activeTenant };
      if (teardownMode === 'bundle') {
        const parsed = JSON.parse(customBundleInput);
        bodyPayload = { mode: 'bundle', bundle: parsed };
      }
      const res = await fetch('/api/audit-teardown', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyPayload),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || data.error || 'Audit teardown failed');
      }
      setTeardownReport(data as TeardownReport);
    } catch (err) {
      setTeardownError(
        err instanceof Error ? err.message : 'Invalid JSON bundle or teardown error'
      );
    } finally {
      setRunningTeardown(false);
    }
  }, [activeTenant, customBundleInput, teardownMode]);

  const handlePopulateCurrentBundleInTeardown = useCallback(async () => {
    if (!pubkey) return;
    const bundle = await createSignedAuditBundle(activeEntries, pubkey, {
      tenantId: activeTenant,
      checkpoints,
    });
    setTeardownMode('bundle');
    setCustomBundleInput(JSON.stringify(bundle, null, 2));
  }, [activeEntries, activeTenant, checkpoints, pubkey]);

  const latestCheckpoint =
    checkpoints.length > 0 ? checkpoints[checkpoints.length - 1] : null;

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100">
      {/* Top Bar Contract: strictly 3 zones separated by gap-8 */}
      <header className="sticky top-0 z-20 flex items-center justify-between gap-8 border-b border-slate-800 bg-[#0B1120]/95 px-6 py-4 backdrop-blur">
        <a
          href="#receipt-audit"
          className="text-lg font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0"
        >
          IMB Labs
        </a>

        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-400">
          <a
            href="#receipt-audit"
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Receipt Audit
          </a>
          <a
            href="#proof-checkout"
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Proof Checkout
          </a>
          <a
            href="#tenant-chains"
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Tenant Chains
          </a>
          <a
            href="#webhook-hardening"
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Webhook Gate
          </a>
          <a
            href="#b2b-teardown"
            className="hover:text-slate-100 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            B2B Teardown
          </a>
        </nav>

        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={() => void handleExportAuditBundle()}
            disabled={!pubkey || loadingLedger}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-slate-200 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export Signed Audit Bundle (.json)</span>
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-[1360px] px-6 py-10 space-y-14">
        {/* Section 1: Zero-Trust W3C Web Crypto Audit Console & Multi-Tenant Chain Switcher */}
        <section id="receipt-audit" className="space-y-6">
          <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-6">
            <div className="space-y-2 max-w-3xl">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span>{ISSUER_BRAND}</span>
                <span aria-hidden="true">·</span>
                <span>W3C Web Crypto Ed25519</span>
                <span aria-hidden="true">·</span>
                <span>RFC 8785 Canonical JSON</span>
                <span aria-hidden="true">·</span>
                <span>Per-Tenant PostgreSQL FOR UPDATE</span>
              </div>
              <h1
                className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-50"
                style={{ textWrap: 'balance' }}
              >
                Zero-Trust Payment Ledger &amp; Multi-Tenant Audit Infrastructure
              </h1>
              <p className="text-sm sm:text-base text-slate-400 leading-relaxed max-w-[72ch]">
                Verify isolated tenant settlement chains directly inside your browser via{' '}
                <code className="text-slate-200">globalThis.crypto.subtle</code>, anchor tamper-evident
                RFC 6962 Merkle root checkpoints, and issue verifiable Ed25519 receipts at purchase.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              {report && (
                <div
                  role="status"
                  className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2.5 text-xs font-semibold whitespace-nowrap shrink-0 ${
                    report.verified && checkpointsVerified
                      ? 'border-emerald-600/70 bg-emerald-950/60 text-emerald-300'
                      : 'border-red-600/80 bg-red-950/70 text-red-300'
                  }`}
                >
                  {report.verified && checkpointsVerified ? (
                    <>
                      <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                      <span>
                        VERIFIED · {report.checkedCount} Receipts · {checkpoints.length} Checkpoint(s)
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4 text-red-400" aria-hidden="true" />
                      <span>TAMPERED · {report.failureCount} Integrity Failure(s)</span>
                    </>
                  )}
                </div>
              )}

              <a
                href={`/viewer?tenant=${encodeURIComponent(activeTenant)}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <span>Standalone /viewer</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            </div>
          </div>

          {/* Active Tenant Chain Switcher + Checkpoint Anchor Bar */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 rounded-lg border border-slate-800 bg-[#111827] p-4">
            <div className="flex flex-wrap items-center gap-3">
              <label htmlFor="tenant-select" className="text-xs font-semibold text-slate-300">
                Active Tenant Chain:
              </label>
              <select
                id="tenant-select"
                value={activeTenant}
                onChange={(e) => setActiveTenant(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#0B1120] px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-slate-500 focus:outline-none"
              >
                {tenants.length === 0 ? (
                  <option value="default">default — Master Chain</option>
                ) : (
                  tenants.map((t) => (
                    <option key={t.tenant_id} value={t.tenant_id}>
                      {t.tenant_id} — {t.display_name} ({t.entry_count} receipts)
                    </option>
                  ))
                )}
              </select>
              <span className="text-xs text-slate-400 font-mono">
                Webhook: /v1/{activeTenant === 'default' ? 'webhooks/stripe' : `tenants/${activeTenant}/webhooks/stripe`}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={mintingCheckpoint}
                onClick={() => void handleMintCheckpoint()}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {mintingCheckpoint ? 'Anchoring Root…' : 'Anchor Signed Merkle Checkpoint'}
                </span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSimulationMode('none');
                  void fetchAndSyncLedger(activeTenant);
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Re-Verify</span>
              </button>
            </div>
          </div>

          {ledgerError && (
            <div className="rounded-lg border border-red-700 bg-red-950/60 p-4 text-sm text-red-200 flex items-center gap-3">
              <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
              <span>{ledgerError}</span>
            </div>
          )}

          {/* Cryptographic Digest Strip */}
          <div className="grid grid-cols-1 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-800 rounded-lg border border-slate-800 bg-[#111827]">
            <div className="p-4 space-y-1">
              <div className="text-xs font-medium text-slate-400">Chain-Head Digest (SHA-256)</div>
              <div className="font-mono text-xs text-slate-100 break-all">
                {report ? report.headHash : GENESIS_HASH}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs font-medium text-slate-400">Merkle Root (RFC 6962)</div>
              <div className="font-mono text-xs text-slate-100 break-all">
                {report ? report.merkleRoot : GENESIS_HASH}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs font-medium text-slate-400">
                Latest Anchored Checkpoint · #{latestCheckpoint?.checkpoint_seq ?? 0}
              </div>
              <div className="font-mono text-xs text-slate-100 break-all">
                {latestCheckpoint
                  ? `${latestCheckpoint.checkpoint_hash.slice(0, 32)}… (RFC 3161 Imprint Ready)`
                  : 'No checkpoint anchored yet'}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs font-medium text-slate-400">
                Ed25519 Verification Key · {pubkey?.key_id ?? '—'}
              </div>
              <div className="font-mono text-xs text-slate-100 break-all">
                {pubkey ? pubkey.public_key_hex : 'Loading public key…'}
              </div>
            </div>
          </div>

          {/* Interactive Filter & Browser Tamper Probe Toolbar */}
          <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by event_id, hash, or seq…"
                  aria-label="Filter receipts"
                  className="w-64 rounded-lg border border-slate-800 bg-[#111827] pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-slate-600 focus:outline-none"
                />
              </div>

              <div
                role="group"
                aria-label="Event status filter"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#111827] p-1"
              >
                {(
                  [
                    ['all', 'All Receipts'],
                    ['completed', 'Settled'],
                    ['failed', 'Failed'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setEventFilter(key)}
                    className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      eventFilter === key
                        ? 'bg-slate-800 text-slate-50'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-400 mr-1">
                Browser Tamper Probe (Seq #{selectedEntry?.seq ?? 1}):
              </span>
              <div className="inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#111827] p-1">
                <button
                  type="button"
                  onClick={() => setSimulationMode('none')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    simulationMode === 'none'
                      ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-700/60'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Live Untampered
                </button>
                <button
                  type="button"
                  onClick={() => setSimulationMode('payload_bit')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    simulationMode === 'payload_bit'
                      ? 'bg-red-950/80 text-red-300 border border-red-700/60'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Flip Payload Bit
                </button>
                <button
                  type="button"
                  onClick={() => setSimulationMode('prev_hash')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    simulationMode === 'prev_hash'
                      ? 'bg-red-950/80 text-red-300 border border-red-700/60'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Break Prev-Hash
                </button>
                <button
                  type="button"
                  onClick={() => setSimulationMode('signature_bit')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    simulationMode === 'signature_bit'
                      ? 'bg-red-950/80 text-red-300 border border-red-700/60'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Corrupt Ed25519 Sig
                </button>
              </div>
            </div>
          </div>

          {/* Master-Detail Receipt Grid + Cryptographic Proof Inspector */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-7 overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 px-4 font-semibold text-right">Seq</th>
                    <th className="py-3 px-4 font-semibold">Web Crypto Verdict</th>
                    <th className="py-3 px-4 font-semibold">Event Type &amp; ID</th>
                    <th className="py-3 px-4 font-semibold">Prev Hash</th>
                    <th className="py-3 px-4 font-semibold">Entry Hash</th>
                    <th className="py-3 px-4 font-semibold">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {loadingLedger ? (
                    Array.from({ length: 4 }).map((_, i) => (
                      <tr key={i} className="h-11">
                        <td colSpan={6} className="px-4 py-3 text-slate-500 font-mono">
                          Verifying ledger chain via Web Crypto…
                        </td>
                      </tr>
                    ))
                  ) : filteredRows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-6 py-10 text-center text-slate-400">
                        Genesis state — dispatch a purchase or webhook receipt to populate this tenant chain.
                      </td>
                    </tr>
                  ) : (
                    filteredRows.map(({ entry, verification }) => {
                      const isSelected = selectedEntry?.seq === entry.seq;
                      const isVerified = verification ? verification.verified : true;
                      return (
                        <tr
                          key={`${entry.seq}-${entry.event_id}`}
                          onClick={() => setSelectedSeq(entry.seq)}
                          className={`h-11 cursor-pointer transition-colors ${
                            isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="py-2.5 px-4 text-right font-mono text-slate-200 whitespace-nowrap">
                            #{entry.seq}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            {isVerified ? (
                              <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-400">
                                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>VERIFIED</span>
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-red-400">
                                <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>TAMPERED</span>
                              </span>
                            )}
                          </td>
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <div className="font-medium text-slate-100">{entry.event_type}</div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {entry.event_id}
                            </div>
                          </td>
                          <td
                            className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap"
                            title={entry.prev_hash}
                          >
                            {entry.prev_hash.slice(0, 12)}…
                          </td>
                          <td
                            className="py-2.5 px-4 font-mono text-slate-200 whitespace-nowrap"
                            title={entry.entry_hash}
                          >
                            {entry.entry_hash.slice(0, 12)}…
                          </td>
                          <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                            {entry.timestamp}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#111827] p-5 space-y-4">
              {selectedEntry && selectedResult ? (
                <>
                  <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
                    <div>
                      <div className="text-xs text-slate-400">
                        Tenant {activeTenant} · Seq #{selectedEntry.seq} · {selectedEntry.timestamp}
                      </div>
                      <h2 className="text-base font-semibold text-slate-50 mt-0.5">
                        {selectedEntry.event_id}
                      </h2>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-xs font-semibold whitespace-nowrap shrink-0 ${
                        selectedResult.verified
                          ? 'border-emerald-600/70 bg-emerald-950/60 text-emerald-300'
                          : 'border-red-600/80 bg-red-950/70 text-red-300'
                      }`}
                    >
                      {selectedResult.verified ? 'VERIFIED' : 'TAMPERED'}
                    </span>
                  </div>

                  {!selectedResult.verified && selectedResult.reasons.length > 0 && (
                    <div className="rounded border border-red-700/80 bg-red-950/50 p-3 text-xs text-red-200 space-y-1">
                      <div className="font-semibold text-red-300">
                        Client-Side Web Crypto Rejection Diagnostics:
                      </div>
                      {selectedResult.reasons.map((reason, idx) => (
                        <div key={idx}>• {reason}</div>
                      ))}
                    </div>
                  )}

                  <div className="space-y-2.5 text-xs">
                    <div className="flex items-center justify-between text-slate-300">
                      <span>RFC 8785 Payload SHA-256</span>
                      <span
                        className={`font-mono font-semibold ${
                          selectedResult.payloadHashValid ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {selectedResult.payloadHashValid ? 'MATCH' : 'MISMATCH'}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400 break-all">
                      {selectedResult.recomputedPayloadHash}
                    </div>

                    <div className="flex items-center justify-between text-slate-300 pt-1">
                      <span>Prev-Hash Chain Link</span>
                      <span
                        className={`font-mono font-semibold ${
                          selectedResult.prevHashValid ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {selectedResult.prevHashValid ? 'LINKED' : 'BROKEN'}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400 break-all">
                      {selectedEntry.prev_hash}
                    </div>

                    <div className="flex items-center justify-between text-slate-300 pt-1">
                      <span>Ed25519 Signature (64-Byte Raw)</span>
                      <span
                        className={`font-mono font-semibold ${
                          selectedResult.signatureValid ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {selectedResult.signatureValid ? 'VALID' : 'INVALID'}
                      </span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400 break-all">
                      {selectedEntry.signature_b64}
                    </div>

                    <div className="flex items-center justify-between text-slate-300 pt-1">
                      <span>RFC 6962 Merkle Inclusion Proof</span>
                      <span
                        className={`font-mono font-semibold ${
                          selectedProof?.valid ? 'text-emerald-400' : 'text-slate-400'
                        }`}
                      >
                        {selectedProof
                          ? `${selectedProof.steps.length} Sibling Step(s) · ${
                              selectedProof.valid ? 'VALID' : 'INVALID'
                            }`
                          : 'Computing…'}
                      </span>
                    </div>
                  </div>

                  <div className="space-y-1.5 pt-2 border-t border-slate-800">
                    <div className="text-xs font-medium text-slate-400">
                      Canonical JSON Payload (RFC 8785 JCS)
                    </div>
                    <pre className="max-h-40 overflow-auto rounded bg-[#0B1120] p-3 font-mono text-[11px] text-slate-300 border border-slate-800">
                      {JSON.stringify(selectedEntry.payload, null, 2)}
                    </pre>
                  </div>
                </>
              ) : (
                <div className="py-8 text-center text-xs text-slate-400">
                  Select any ledger receipt to inspect its Ed25519 signature and Merkle proof.
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Section 2: "Proof at Purchase" Commercial Engagement Checkout */}
        <section id="proof-checkout" className="space-y-6 pt-6 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="space-y-1.5 max-w-3xl">
              <div className="text-xs text-slate-400">
                Proof-at-Purchase Dogfooding · {ISSUER_BRAND} ·{' '}
                {stripeLiveConfigured
                  ? 'Live Stripe Checkout Enabled'
                  : 'Sandbox Proof Active (Set STRIPE_SECRET_KEY in Secrets for Live Stripe Redirect)'}
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-slate-50">
                Commercial Audit &amp; Multi-Tenant Ledger Checkout
              </h2>
              <p className="text-sm text-slate-400">
                Every commercial engagement settles directly through the hardened{' '}
                <code className="text-slate-200">checkout.session.completed</code> HMAC pipeline,
                minting an Ed25519-signed receipt and Merkle checkpoint verifiable by the buyer in{' '}
                <code className="text-slate-200">/viewer</code>.
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <label htmlFor="client-org-input" className="text-xs font-medium text-slate-400">
                Client Organization:
              </label>
              <input
                id="client-org-input"
                type="text"
                value={clientOrgName}
                onChange={(e) => setClientOrgName(e.target.value)}
                className="w-56 rounded-lg border border-slate-800 bg-[#111827] px-3 py-2 text-xs text-slate-100 focus:border-slate-600 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 items-stretch">
            {/* Tier 1: Fixed-Fee 48-Hour Teardown */}
            <div className="flex flex-col justify-between rounded-lg border border-slate-800 bg-[#111827] p-6 space-y-6">
              <div className="space-y-3">
                <div className="text-xs font-medium text-slate-400">
                  For FinTech, Marketplaces &amp; AI Gateway Teams
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-lg font-bold text-slate-50">
                    48-Hour Payment &amp; AI Metering Teardown
                  </h3>
                  <div className="font-mono text-2xl font-bold text-slate-50 whitespace-nowrap">
                    $3,500
                    <span className="text-xs font-normal text-slate-400"> / fixed</span>
                  </div>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Complete adversarial webhook audit, PostgreSQL concurrency &amp; replay race
                  remediation plan, and an executive Signed Audit Bundle deliverable in 48 hours.
                </p>
                <div className="border-t border-slate-800 pt-3 space-y-1.5 text-xs text-slate-300 font-mono">
                  <div>Turnaround SLA: 48 hours from checkout receipt</div>
                  <div>Scope: Up to 3 webhook pipelines + PostgreSQL lock audit</div>
                  <div>Deliverable: Executive Markdown + imb-ledger-audit-bundle/v1</div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                {stripeLiveConfigured && (
                  <button
                    type="button"
                    disabled={checkoutBusyPlan !== null}
                    onClick={() => void handleStartCheckout('teardown_48h', 'stripe_auto')}
                    className="rounded-lg bg-slate-50 px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-slate-200 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Create Live Stripe Checkout ($3,500)
                  </button>
                )}
                <button
                  type="button"
                  disabled={checkoutBusyPlan !== null}
                  onClick={() => void handleStartCheckout('teardown_48h', 'sandbox_proof')}
                  className={`rounded-lg px-4 py-2.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    stripeLiveConfigured
                      ? 'border border-slate-700 bg-slate-900 text-slate-100 hover:bg-slate-800'
                      : 'bg-slate-50 text-slate-950 hover:bg-slate-200'
                  }`}
                >
                  {checkoutBusyPlan === 'teardown_48h:sandbox_proof'
                    ? 'Minting Signed Receipt…'
                    : 'Run Proof-at-Purchase Settlement ($3,500)'}
                </button>
              </div>
            </div>

            {/* Tier 2: Recurring Multi-Tenant Retainer */}
            <div className="flex flex-col justify-between rounded-lg border border-slate-800 bg-[#111827] p-6 space-y-6">
              <div className="space-y-3">
                <div className="text-xs font-medium text-slate-400">
                  For Scaling B2B SaaS &amp; Regulated Settlement Operations
                </div>
                <div className="flex items-baseline justify-between gap-4">
                  <h3 className="text-lg font-bold text-slate-50">
                    Dedicated Multi-Tenant Ledger Retainer
                  </h3>
                  <div className="font-mono text-2xl font-bold text-slate-50 whitespace-nowrap">
                    $1,500
                    <span className="text-xs font-normal text-slate-400"> / month</span>
                  </div>
                </div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Isolated customer hash-chain (`WHERE tenant_id = $1 FOR UPDATE`), scoped{' '}
                  <code className="text-slate-200">imb_live_</code> ingestion keys, automated Merkle
                  root checkpoints, and hosted zero-trust customer receipt verification.
                </p>
                <div className="border-t border-slate-800 pt-3 space-y-1.5 text-xs text-slate-300 font-mono">
                  <div>Throughput: Isolated per-tenant row locks (zero cross-tenant wait)</div>
                  <div>Included Volume: Up to 250,000 signed Ed25519 receipts / month</div>
                  <div>Audit Portal: Dedicated /viewer?tenant=&lt;slug&gt; verification URL</div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                {stripeLiveConfigured && (
                  <button
                    type="button"
                    disabled={checkoutBusyPlan !== null}
                    onClick={() =>
                      void handleStartCheckout('ledger_retainer_monthly', 'stripe_auto')
                    }
                    className="rounded-lg bg-slate-50 px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-slate-200 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Create Live Stripe Subscription ($1,500/mo)
                  </button>
                )}
                <button
                  type="button"
                  disabled={checkoutBusyPlan !== null}
                  onClick={() =>
                    void handleStartCheckout('ledger_retainer_monthly', 'sandbox_proof')
                  }
                  className={`rounded-lg px-4 py-2.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    stripeLiveConfigured
                      ? 'border border-slate-700 bg-slate-900 text-slate-100 hover:bg-slate-800'
                      : 'bg-slate-50 text-slate-950 hover:bg-slate-200'
                  }`}
                >
                  {checkoutBusyPlan === 'ledger_retainer_monthly:sandbox_proof'
                    ? 'Minting Signed Receipt…'
                    : 'Run Proof-at-Purchase Settlement ($1,500/mo)'}
                </button>
              </div>
            </div>
          </div>

          {checkoutError && (
            <div className="rounded-lg border border-red-700 bg-red-950/60 p-4 text-xs text-red-200">
              {checkoutError}
            </div>
          )}

          {checkoutOutcome && (
            <div className="rounded-lg border border-emerald-700/70 bg-emerald-950/30 p-5 space-y-3">
              {checkoutOutcome.checkout_mode === 'stripe_live' && checkoutOutcome.checkout_url ? (
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-emerald-300">
                      Live Stripe Checkout Session Created ({checkoutOutcome.session_id})
                    </div>
                    <div className="text-xs text-slate-300">
                      Proceed to Stripe-hosted Checkout; upon completion, the webhook appends your
                      receipt to tenant <code className="text-slate-100">{checkoutOutcome.tenant_id}</code>.
                    </div>
                  </div>
                  <a
                    href={checkoutOutcome.checkout_url}
                    target="_top"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-300 transition-colors whitespace-nowrap shrink-0"
                  >
                    <span>Open Stripe Checkout</span>
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                  </a>
                </div>
              ) : (
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-emerald-300">
                      Proof-at-Purchase Receipt Minted &amp; Merkle Checkpoint Anchored on &apos;
                      {checkoutOutcome.tenant_id}&apos;
                    </div>
                    <div className="font-mono text-xs text-slate-200">
                      Seq #{checkoutOutcome.receipt_entry?.seq} · Event{' '}
                      {checkoutOutcome.receipt_entry?.event_id} · Checkpoint #
                      {checkoutOutcome.checkpoint?.checkpoint_seq}
                    </div>
                    {checkoutOutcome.sandbox_isolated && (
                      <div className="text-xs text-slate-400">
                        Public visitor demo automatically isolated to &apos;public-sandbox&apos; so
                        production tenant chains remain read-only.
                      </div>
                    )}
                  </div>
                  {checkoutOutcome.viewer_url && (
                    <a
                      href={checkoutOutcome.viewer_url}
                      className="inline-flex items-center gap-2 rounded-lg border border-emerald-600/70 bg-emerald-950/70 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-900/60 transition-colors whitespace-nowrap shrink-0"
                    >
                      <span>Verify Buyer Receipt in /viewer</span>
                      <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    </a>
                  )}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Section 3: Multi-Tenant Chain Partitioning & Scoped imb_live_ API Key Provisioning */}
        <section id="tenant-chains" className="space-y-6 pt-6 border-t border-slate-800/80">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs text-slate-400">
              Multi-Tenant Isolation · SHA-256 Hashed Bearer Keys · Per-Tenant Row Locks
            </div>
            <h2 className="text-2xl font-bold tracking-tight text-slate-50">
              Tenant Chain Registry &amp; Scoped API Key Provisioning
            </h2>
            <p className="text-sm text-slate-400">
              Provision isolated customer hash chains with zero cross-tenant lock contention. Raw{' '}
              <code className="text-slate-200">imb_live_</code> keys are returned once at creation and
              verified exclusively via constant-time SHA-256 digest comparison on the server.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Existing Tenants Table */}
            <div className="lg:col-span-7 overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-3 px-4 font-semibold">Tenant Slug</th>
                    <th className="py-3 px-4 font-semibold">Organization / Chain</th>
                    <th className="py-3 px-4 font-semibold">Key Prefix</th>
                    <th className="py-3 px-4 font-semibold text-right">Receipts</th>
                    <th className="py-3 px-4 font-semibold text-right">Checkpoints</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {tenants.map((t) => (
                    <tr
                      key={t.tenant_id}
                      onClick={() => setActiveTenant(t.tenant_id)}
                      className={`h-11 cursor-pointer transition-colors ${
                        activeTenant === t.tenant_id ? 'bg-slate-800/80' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono font-semibold text-slate-100 whitespace-nowrap">
                        {t.tenant_id}
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">
                        {t.display_name}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {t.api_key_prefix}…
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono text-slate-200 whitespace-nowrap">
                        {t.entry_count}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono text-slate-300 whitespace-nowrap">
                        {t.checkpoint_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Operator Claim / Sign-In + Tenant Provisioning Form */}
            <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#111827] p-5 space-y-4">
              {!operatorToken ? (
                <form onSubmit={(e) => void handleOperatorAuthSubmit(e)} className="space-y-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                    <KeyRound className="h-4 w-4 text-slate-300" aria-hidden="true" />
                    <span>
                      {operatorClaimed
                        ? 'Unlock Operator Provisioning'
                        : 'Claim First-Run Operator Passcode'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">
                    {operatorClaimed
                      ? 'Enter your operator passcode to provision new isolated tenant chains and mint imb_live API keys.'
                      : 'Set an initial operator passcode (minimum 8 characters, hashed with scrypt on the server) to lock tenant creation.'}
                  </p>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={operatorPasscode}
                    onChange={(e) => setOperatorPasscode(e.target.value)}
                    placeholder="Operator passcode (min 8 chars)…"
                    className="w-full rounded-lg border border-slate-800 bg-[#0B1120] px-3 py-2 text-xs text-slate-100 focus:border-slate-600 focus:outline-none"
                  />
                  {operatorAuthError && (
                    <div className="text-xs text-red-400">{operatorAuthError}</div>
                  )}
                  <button
                    type="submit"
                    className="w-full rounded-lg bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-slate-200 transition-colors cursor-pointer"
                  >
                    {operatorClaimed ? 'Unlock Tenant Provisioning' : 'Claim Operator Passcode'}
                  </button>
                </form>
              ) : (
                <form onSubmit={(e) => void handleProvisionTenant(e)} className="space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-slate-100">
                      Provision Isolated Tenant Chain
                    </span>
                    <span className="text-xs font-mono text-emerald-400">Operator Unlocked</span>
                  </div>
                  <div className="space-y-2">
                    <input
                      type="text"
                      required
                      pattern="^[a-z0-9][a-z0-9_-]{1,39}$"
                      value={newTenantSlug}
                      onChange={(e) => setNewTenantSlug(e.target.value.toLowerCase())}
                      placeholder="Tenant slug (e.g. acme-pay)"
                      className="w-full rounded-lg border border-slate-800 bg-[#0B1120] px-3 py-2 font-mono text-xs text-slate-100 focus:border-slate-600 focus:outline-none"
                    />
                    <input
                      type="text"
                      required
                      value={newTenantName}
                      onChange={(e) => setNewTenantName(e.target.value)}
                      placeholder="Client display name (e.g. Acme Payments LLC)"
                      className="w-full rounded-lg border border-slate-800 bg-[#0B1120] px-3 py-2 text-xs text-slate-100 focus:border-slate-600 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-slate-200 transition-colors cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Create Tenant &amp; Issue imb_live Key</span>
                  </button>
                </form>
              )}

              {provisionedSecretKey && (
                <div className="rounded border border-emerald-700/70 bg-emerald-950/30 p-3.5 space-y-2.5 text-xs">
                  <div className="font-semibold text-emerald-300">
                    One-Time Scoped API Key for &apos;{provisionedSecretKey.tenant_id}&apos;:
                  </div>
                  <div className="font-mono text-[11px] text-slate-100 break-all bg-[#0B1120] p-2 rounded border border-slate-800">
                    {provisionedSecretKey.api_key}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleCopy('api_key', provisionedSecretKey.api_key)}
                      className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                    >
                      <Copy className="h-3 w-3" aria-hidden="true" />
                      <span>{copiedText === 'api_key' ? 'Copied' : 'Copy Key'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTestBearerIngest()}
                      className="rounded bg-emerald-400 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-300 cursor-pointer"
                    >
                      Test Authenticated Ingest
                    </button>
                  </div>
                </div>
              )}

              {tenantActionMessage && (
                <div className="text-xs text-slate-300 font-mono">{tenantActionMessage}</div>
              )}
            </div>
          </div>
        </section>

        {/* Section 4: Hardened Stripe Webhook Edge Gate Testbench */}
        <section id="webhook-hardening" className="space-y-5 pt-6 border-t border-slate-800/80">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs text-slate-400">
              Streaming 64 KiB Ceiling · Constant-Time HMAC-SHA256 Before JSON Parse · Pre-Lock Event Allowlist
            </div>
            <h2 className="text-2xl font-bold tracking-tight text-slate-50">
              Stripe Webhook Edge Hardening Testbench ({activeTenant})
            </h2>
            <p className="text-sm text-slate-400">
              Dispatch live server-signed and adversarial webhook streams into{' '}
              <code className="text-slate-200">
                POST /v1/{activeTenant === 'default' ? 'webhooks/stripe' : `tenants/${activeTenant}/webhooks/stripe`}
              </code>{' '}
              to verify deterministic edge rejections and idempotent deduplication.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {[
              {
                id: 'valid_completed',
                title: 'Append checkout.session.completed',
                meta: 'Valid HMAC · Allowed Event · Expects HTTP 200',
              },
              {
                id: 'valid_failed',
                title: 'Append payment_intent.payment_failed',
                meta: 'Valid HMAC · Allowed Event · Expects HTTP 200',
              },
              {
                id: 'replay_duplicate',
                title: 'Replay Existing event_id',
                meta: 'Idempotent Deduplication · Expects HTTP 200 (duplicate)',
              },
              {
                id: 'disallowed_event',
                title: 'Send customer.subscription.created',
                meta: 'Pre-Lock Allowlist Gate · Expects HTTP 422',
              },
              {
                id: 'invalid_hmac',
                title: 'Send Forged Stripe-Signature',
                meta: 'Pre-JSON Constant-Time HMAC · Expects HTTP 401',
              },
              {
                id: 'oversized_64kb',
                title: 'Stream >64 KiB Chunked Body',
                meta: 'Immediate Stream Abort (>65,536 B) · Expects HTTP 413',
              },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                disabled={dispatchingScenario !== null}
                onClick={() => void handleDispatchScenario(item.id)}
                className="text-left rounded-lg border border-slate-800 bg-[#111827] p-4 hover:border-slate-600 disabled:opacity-50 transition-colors cursor-pointer space-y-1"
              >
                <div className="text-xs font-semibold text-slate-100">{item.title}</div>
                <div className="text-xs text-slate-400">{item.meta}</div>
              </button>
            ))}
          </div>

          {testbenchLog.length > 0 && (
            <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 px-4 font-semibold">Scenario</th>
                    <th className="py-2.5 px-4 font-semibold text-right">HTTP Status</th>
                    <th className="py-2.5 px-4 font-semibold text-right">Latency</th>
                    <th className="py-2.5 px-4 font-semibold">Deterministic Gate Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {testbenchLog.map((log, idx) => (
                    <tr key={idx} className="h-10">
                      <td className="py-2 px-4 text-slate-200 whitespace-nowrap">
                        {log.description}
                      </td>
                      <td className="py-2 px-4 text-right font-mono font-semibold whitespace-nowrap">
                        <span
                          className={
                            log.http_status === 200 ? 'text-emerald-400' : 'text-amber-300'
                          }
                        >
                          HTTP {log.http_status}
                        </span>
                      </td>
                      <td className="py-2 px-4 text-right font-mono text-slate-400 whitespace-nowrap">
                        {log.elapsed_ms.toFixed(2)} ms
                      </td>
                      <td className="py-2 px-4 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(log.response)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Section 5: 48-Hour Commercial B2B Audit Teardown Kit */}
        <section id="b2b-teardown" className="space-y-5 pt-6 border-t border-slate-800/80">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="space-y-1.5 max-w-3xl">
              <div className="text-xs text-slate-400">
                Commercial Audit Deliverable · {ISSUER_BRAND}
              </div>
              <h2 className="text-2xl font-bold tracking-tight text-slate-50">
                48-Hour Payment Ledger Teardown &amp; Verification Summary
              </h2>
              <p className="text-sm text-slate-400">
                Audit tenant <code className="text-slate-200">{activeTenant}</code> (including all
                anchored Merkle checkpoints) or paste an exported Signed Audit Bundle JSON to produce
                a client-ready executive deliverable.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <div className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-[#111827] p-1">
                <button
                  type="button"
                  onClick={() => setTeardownMode('live')}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    teardownMode === 'live'
                      ? 'bg-slate-800 text-slate-50'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Audit Active Chain
                </button>
                <button
                  type="button"
                  onClick={() => void handlePopulateCurrentBundleInTeardown()}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    teardownMode === 'bundle'
                      ? 'bg-slate-800 text-slate-50'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Ingest Receipt Bundle JSON
                </button>
              </div>

              <button
                type="button"
                disabled={runningTeardown}
                onClick={() => void handleRunTeardown()}
                className="inline-flex items-center gap-2 rounded-lg bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-slate-200 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {runningTeardown ? 'Evaluating Chain…' : 'Generate Teardown Summary'}
                </span>
              </button>
            </div>
          </div>

          {teardownMode === 'bundle' && (
            <div className="space-y-2">
              <label
                htmlFor="bundle-json-input"
                className="block text-xs font-medium text-slate-300"
              >
                Signed Audit Bundle JSON Payload (edit any field to test B2B tamper pinpointing):
              </label>
              <textarea
                id="bundle-json-input"
                rows={8}
                value={customBundleInput}
                onChange={(e) => setCustomBundleInput(e.target.value)}
                className="w-full rounded-lg border border-slate-800 bg-[#111827] p-4 font-mono text-xs text-slate-200 focus:border-slate-600 focus:outline-none"
              />
            </div>
          )}

          {teardownError && (
            <div className="rounded-lg border border-red-700 bg-red-950/60 p-4 text-xs text-red-200">
              {teardownError}
            </div>
          )}

          {teardownReport && (
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
                <div>
                  <div className="text-xs text-slate-400">
                    {teardownReport.prepared_by} · Tenant {teardownReport.tenant_id} · Generated{' '}
                    {teardownReport.generated_at}
                  </div>
                  <h3 className="text-lg font-semibold text-slate-50 mt-0.5">
                    {teardownReport.report_type} — {teardownReport.verdict}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    downloadTextFile(
                      `imb-labs-${teardownReport.tenant_id}-teardown-${teardownReport.generated_at.replace(/[:.]/g, '-')}.md`,
                      teardownReport.markdown_summary,
                      'text/markdown;charset=utf-8'
                    )
                  }
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-100 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Download Executive Markdown (.md)</span>
                </button>
              </div>

              <pre className="overflow-x-auto rounded bg-[#0B1120] p-4 font-mono text-xs text-slate-200 border border-slate-800 leading-relaxed whitespace-pre-wrap">
                {teardownReport.markdown_summary}
              </pre>
            </div>
          )}
        </section>
      </main>

      <footer className="border-t border-slate-800/80 mt-16 py-6 px-6">
        <div className="mx-auto max-w-[1360px] flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <div>{ISSUER_BRAND} · Multi-Tenant Cryptographic Payment Ledger</div>
          <div className="flex items-center gap-4">
            <a href="/healthz" className="hover:text-slate-300 transition-colors">
              /healthz
            </a>
            <a href="/v1/ledger/pubkey" className="hover:text-slate-300 transition-colors">
              /v1/ledger/pubkey
            </a>
            <a href="/v1/ledger/entries?limit=50" className="hover:text-slate-300 transition-colors">
              /v1/ledger/entries
            </a>
            <a
              href={`/viewer?tenant=${encodeURIComponent(activeTenant)}`}
              className="hover:text-slate-300 transition-colors"
            >
              /viewer
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
