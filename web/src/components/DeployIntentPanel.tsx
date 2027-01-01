import React, { useEffect, useMemo, useRef, useState } from "react";
import { sha3_256 } from "@noble/hashes/sha3";
import {
  AlertTriangle,
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  Rocket,
  ShieldCheck,
} from "lucide-react";
import { SubRouteHeader } from "./SubRouteHeader";
import { decodeFortAddress } from "libfortitude";
import { bytesToHex, hexToBytes, type DerivedWalletAccount } from "../crypto/bip";
import { formatTokenBalance } from "../crypto/evm";
import {
  buildFortShieldedContractCall,
  buildFortShieldedDeploy,
  ensureFortZkReady,
  fortShieldedCallFee,
  fortShieldedDeployFee,
  getFortShieldedContractTag,
  MAX_FORT_DEPLOY_CODE_BYTES,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import {
  ensureFortNotesForSpend,
  fetchFortConsistentMerklePaths,
  getFortitudeFinalityLatest,
  getFortitudeStatus,
  getFortitudeUnspentNotes,
  submitFortitudeTx,
  waitForFortitudeTxReceipt,
} from "../services/rpc";
import {
  formatAccountOptionLabel,
  resolveRequestedAccount,
} from "../services/accountSelection";
import { normalizeGenesisHash, resolveLiveFortitudeIdentity } from "../services/wcGuard";
import { decodeFrc20Calldata } from "../services/calldataDecoders";
import {
  assertDisclosureVerifiedForSigning,
  verifyGithubRationaleDisclosure,
  type PublicDisclosureInfo,
  type RationaleVerificationResult,
} from "../services/githubRationale";
import { RationaleVerificationCard } from "./RationaleVerificationCard";
import { simulateFortitudeWriteCall } from "../services/oracleBridge";
import {
  buildDeployCallbackHeaders,
  consumeCallbackSecretFromLocation,
} from "../services/deployCallback";

interface StagedDeployIntent {
  intent_id: string;
  status: string;
  chain_id: number;
  name: string;
  symbol?: string | null;
  description?: string | null;
  code_hash: string;
  code_size: number;
  estimated_fee_base_units: string;
  gas_limit: number;
  init_gas_limit?: number | null;
  deploy_salt_hex?: string | null;
  init_calldata_hex?: string | null;
  creator_only_init?: boolean;
  compiled_wasm_base64?: string;
  expires_at?: string;
  tx_hash?: string | null;
  contract_address?: string | null;
  tx_url?: string | null;
  contract_url?: string | null;
  requested_account?: string | null;
}

interface DeployBundleRef {
  byte_offset: number;
  ref: string;
}

interface DeployBundleScopedTagSlot {
  byte_offset: number;
  ref?: string | null;
  contract_address?: string | null;
}

interface StagedBundleStep {
  id: string;
  intent_id: string;
  name: string;
  symbol?: string | null;
  description?: string | null;
  code_hash: string;
  code_size: number;
  estimated_fee_base_units: string;
  gas_limit: number;
  init_gas_limit?: number | null;
  deploy_salt_hex?: string | null;
  init_calldata_hex?: string | null;
  creator_only_init?: boolean;
  init_refs?: DeployBundleRef[];
  status: "pending" | "deployed" | "initialized" | string;
  tx_hash?: string | null;
  contract_address?: string | null;
  init_tx_hash?: string | null;
}

interface StagedBundleCall {
  id: string;
  label: string;
  description?: string | null;
  target_ref?: string | null;
  target_address?: string | null;
  calldata_hex: string;
  call_refs?: DeployBundleRef[];
  scoped_tag_slots?: DeployBundleScopedTagSlot[];
  attached_value_base_units?: string | null;
  gas_limit: number;
  status: "pending" | "completed" | string;
  tx_hash?: string | null;
}

interface StagedDeployBundle {
  bundle_id: string;
  status: string;
  chain_id: number;
  name: string;
  description?: string | null;
  expires_at?: string;
  steps: StagedBundleStep[];
  calls: StagedBundleCall[];
  requested_account?: string | null;
}

export interface DeployIntentPanelProps {
  unlocked: boolean;
  activeAccount: DerivedWalletAccount | null;
  derivedAccounts: DerivedWalletAccount[];
  allNetworks: NetworkConfig[];
  onSelectAccount?: (accountId: string) => void;
  onAuthorizeAction: (actionLabel: string) => Promise<void>;
  onLock: () => void;
  onRecordActivity?: (entry: {
    chainKey: string;
    chainName: string;
    summary: string;
    amount: string;
    symbol: string;
    from: string;
    txHash?: string;
  }) => void;
  children?: React.ReactNode;
}

const PROD_ALLOWED_INTENT_SOURCES = new Set([
  "https://fortscan.grexie.com",
  "https://fortscan.solid.grexie.com",
]);

function isLocalDevHost(): boolean {
  const host = window.location.hostname.toLowerCase();
  return host === "localhost" || host === "127.0.0.1";
}

function resolveIntentSource(): string {
  const qs = new URLSearchParams(window.location.search);
  const raw = (qs.get("source") || "").trim().replace(/\/+$/, "");
  if (raw && PROD_ALLOWED_INTENT_SOURCES.has(raw)) return raw;
  if (
    raw &&
    isLocalDevHost() &&
    (raw === "http://127.0.0.1:18089" || raw === "http://localhost:8080")
  ) {
    return raw;
  }
  return "https://fortscan.grexie.com";
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const DeployIntentPanel: React.FC<DeployIntentPanelProps> = ({
  unlocked,
  activeAccount: globalActiveAccount,
  derivedAccounts,
  allNetworks,
  onAuthorizeAction,
  onLock,
  onRecordActivity,
  children,
}) => {
  const intentId = useMemo(
    () => (new URLSearchParams(window.location.search).get("intent") || "").trim(),
    []
  );
  const bundleId = useMemo(
    () => (new URLSearchParams(window.location.search).get("bundle") || "").trim(),
    []
  );
  const urlRequestedAccount = useMemo(
    () => (new URLSearchParams(window.location.search).get("account") || "").trim(),
    []
  );
  const sourceOrigin = useMemo(() => resolveIntentSource(), []);

  // FORTSCAN-003: Extract 256-bit `#cb=<secret>` from URL hash into module-level RAM cache BEFORE
  // scrubbing the URL bar so React 18 `<React.StrictMode>` double-renders/remounts never lose it!
  const cbCacheKey = intentId
    ? `intent:${intentId}`
    : bundleId
      ? `bundle:${bundleId}`
      : "__current__";
  const callbackSecretRef = useRef<string | null>(null);
  useEffect(() => {
    const secret = consumeCallbackSecretFromLocation(cbCacheKey);
    if (secret) {
      callbackSecretRef.current = secret;
    }
  }, [cbCacheKey]);
  const getCallbackSecret = () =>
    callbackSecretRef.current ?? consumeCallbackSecretFromLocation(cbCacheKey);

  const [intent, setIntent] = useState<StagedDeployIntent | null>(null);
  const [bundle, setBundle] = useState<StagedDeployBundle | null>(null);
  const [bytecode, setBytecode] = useState<Uint8Array | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [stepMsg, setStepMsg] = useState<string | null>(null);
  const [bundleRationaleLoading, setBundleRationaleLoading] = useState(false);
  const [bundleRationaleResults, setBundleRationaleResults] = useState<
    Record<string, RationaleVerificationResult>
  >({});
  const [bundleRationaleTick, setBundleRationaleTick] = useState(0);

  const bundleDisclosures = useMemo(() => {
    const out: Record<string, PublicDisclosureInfo> = {};
    if (!bundle) return out;
    for (const c of bundle.calls) {
      if (!c.calldata_hex) continue;
      const resolvedStepAddr = c.target_ref
        ? bundle.steps.find((st) => st.id === c.target_ref)?.contract_address
        : undefined;
      const decoded = decodeFrc20Calldata(c.calldata_hex, {
        chainId: bundle.chain_id,
        contractAddress: c.target_address || resolvedStepAddr || undefined,
      });
      if (decoded?.disclosure) {
        out[c.id] = decoded.disclosure;
      }
    }
    return out;
  }, [bundle]);

  const bundleDisclosuresKey = useMemo(
    () =>
      Object.entries(bundleDisclosures)
        .map(
          ([id, d]) =>
            `${id}:${d.rationaleUrl}|${d.rationaleHashHex}|${d.malformed ? "1" : "0"}`
        )
        .join(";"),
    [bundleDisclosures]
  );

  useEffect(() => {
    setBundleRationaleResults({});
    const entries = Object.entries(bundleDisclosures);
    if (entries.length === 0) {
      setBundleRationaleLoading(false);
      return;
    }
    let cancelled = false;
    setBundleRationaleLoading(true);
    void Promise.all(
      entries.map(async ([id, disc]) => [id, await verifyGithubRationaleDisclosure(disc)] as const)
    )
      .then((pairs) => {
        if (cancelled) return;
        const next: Record<string, RationaleVerificationResult> = {};
        for (const [id, res] of pairs) next[id] = res;
        setBundleRationaleResults(next);
      })
      .finally(() => {
        if (!cancelled) setBundleRationaleLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [bundleDisclosuresKey, bundleRationaleTick]);

  const bundleRationaleBlocked = useMemo(() => {
    const ids = Object.keys(bundleDisclosures);
    if (ids.length === 0) return false;
    if (bundleRationaleLoading) return true;
    return ids.some((id) => !bundleRationaleResults[id]?.ok);
  }, [bundleDisclosures, bundleRationaleLoading, bundleRationaleResults]);
  const [deployResult, setDeployResult] = useState<{
    txHash: string;
    contractAddress: string;
    initTxHash?: string;
    initConfirmed?: boolean;
    initBlockHeight?: number;
  } | null>(null);
  const [initBusy, setInitBusy] = useState(false);
  const [initStepMsg, setInitStepMsg] = useState<string | null>(null);
  const [initGasLimitInput, setInitGasLimitInput] = useState<string>("5000000");
  const [reportWarning, setReportWarning] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const fortAccounts = useMemo(
    () => derivedAccounts.filter((a) => Boolean(a.fortitude)),
    [derivedAccounts]
  );

  // Local deployer account choice when MCP did NOT explicitly specify an account — NEVER mutates Honeypot's active account!
  const [selectedAccountId, setSelectedAccountId] = useState<string>(
    () =>
      (globalActiveAccount?.fortitude ? globalActiveAccount.id : undefined) ||
      fortAccounts[0]?.id ||
      ""
  );
  useEffect(() => {
    if (!selectedAccountId || !fortAccounts.some((a) => a.id === selectedAccountId)) {
      const next =
        (globalActiveAccount?.fortitude ? globalActiveAccount.id : undefined) ||
        fortAccounts[0]?.id ||
        "";
      if (next) setSelectedAccountId(next);
    }
  }, [globalActiveAccount, fortAccounts, selectedAccountId]);

  const mcpRequestedAccountRef = useMemo(
    () =>
      (typeof bundle?.requested_account === "string" && bundle.requested_account.trim()) ||
      (typeof intent?.requested_account === "string" && intent.requested_account.trim()) ||
      urlRequestedAccount ||
      "",
    [bundle, intent, urlRequestedAccount]
  );

  const mcpAccountResolution = useMemo(
    () =>
      mcpRequestedAccountRef
        ? resolveRequestedAccount(derivedAccounts, mcpRequestedAccountRef)
        : null,
    [derivedAccounts, mcpRequestedAccountRef]
  );

  const mcpAccountMismatchErr = useMemo(() => {
    if (!mcpAccountResolution) return null;
    if (!mcpAccountResolution.ok) return mcpAccountResolution.error;
    if (!mcpAccountResolution.account.fortitude) {
      return `Requested deployer account "${mcpAccountResolution.account.label}" has no Fortitude key.`;
    }
    return null;
  }, [mcpAccountResolution]);

  const activeAccount = useMemo(() => {
    if (mcpAccountResolution) {
      return mcpAccountResolution.ok && mcpAccountResolution.account.fortitude
        ? mcpAccountResolution.account
        : null;
    }
    return (
      fortAccounts.find((a) => a.id === selectedAccountId) ??
      (globalActiveAccount?.fortitude ? globalActiveAccount : null) ??
      fortAccounts[0] ??
      null
    );
  }, [mcpAccountResolution, fortAccounts, selectedAccountId, globalActiveAccount]);

  useEffect(() => {
    let active = true;
    if (bundleId) {
      if (!/^bun_[0-9a-fA-F]{16,48}$/.test(bundleId)) {
        setError("Invalid Fortscan deploy bundle ID (?bundle=bun_...).");
        setLoading(false);
        return;
      }
      (async () => {
        setLoading(true);
        setError(null);
        try {
          const res = await fetch(
            `${sourceOrigin}/api/v1/deploy-bundles/${encodeURIComponent(bundleId)}`,
            { headers: { accept: "application/json" } }
          );
          const data = (await res.json().catch(() => ({}))) as StagedDeployBundle & { error?: string };
          if (!res.ok) {
            throw new Error(data.error || `Failed to load deploy bundle (HTTP ${res.status})`);
          }
          if (active) setBundle(data);
        } catch (err: any) {
          if (active) setError(err?.message || "Failed to load staged deploy bundle.");
        } finally {
          if (active) setLoading(false);
        }
      })();
      return () => {
        active = false;
      };
    }

    if (!intentId || !/^dep_[0-9a-fA-F]{16,48}$/.test(intentId)) {
      setError("Invalid or missing Fortscan deploy intent/bundle ID (?intent=dep_... or ?bundle=bun_...).");
      setLoading(false);
      return;
    }
    (async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(`${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intentId)}`, {
          headers: { accept: "application/json" },
        });
        const data = (await res.json().catch(() => ({}))) as StagedDeployIntent & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || `Failed to load deploy intent (HTTP ${res.status})`);
        }
        if (!active) return;
        setIntent(data);
        if (typeof data.init_gas_limit === "number" && data.init_gas_limit >= 100_000) {
          setInitGasLimitInput(String(Math.min(data.init_gas_limit, 10_000_000)));
        }
        if (data.status === "deployed" && data.tx_hash && data.contract_address) {
          setDeployResult({
            txHash: data.tx_hash,
            contractAddress: data.contract_address,
          });
        }
        if (data.compiled_wasm_base64) {
          const bytes = decodeBase64Bytes(data.compiled_wasm_base64);
          if (bytes.length > MAX_FORT_DEPLOY_CODE_BYTES) {
            throw new Error(
              `Contract bytecode (${bytes.length.toLocaleString()} bytes) exceeds Protocol V18 limit (${MAX_FORT_DEPLOY_CODE_BYTES.toLocaleString()} bytes / 128 KiB).`
            );
          }
          const computedHash = bytesToHex(sha3_256(bytes));
          if (computedHash.toLowerCase() !== data.code_hash.toLowerCase()) {
            throw new Error(
              `Bytecode integrity check failed! SHA3-256(${computedHash.slice(0, 12)}…) != expected (${data.code_hash.slice(0, 12)}…).`
            );
          }
          setBytecode(bytes);
        }
      } catch (err: any) {
        if (active) setError(err?.message || "Failed to load staged contract deployment.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [intentId, bundleId, sourceOrigin]);

  const targetNetwork = useMemo(() => {
    const cid = bundle?.chain_id ?? intent?.chain_id;
    if (!cid) return null;
    return (
      allNetworks.find((n) => n.kind === "fortitude" && n.chainId === cid && !n.isComingSoon) ??
      allNetworks.find((n) => n.kind === "fortitude" && n.chainId === cid) ??
      null
    );
  }, [allNetworks, intent, bundle]);

  const handleRunBundle = async () => {
    if (!bundle || !activeAccount?.fortitude || !targetNetwork) return;
    if (targetNetwork.isComingSoon) {
      setError("Fortitude Mainnet (Chain 4134) is coming soon — deploy on Maranaia Testnet (4314).");
      return;
    }
    setBusy(true);
    setError(null);
    setReportWarning(null);
    setStepMsg("Waiting for single-session Passkey confirmation...");
    try {
      await onAuthorizeAction(
        `Execute deploy bundle "${bundle.name}" (${bundle.steps.length} contracts, ${bundle.calls.length} calls)`
      );
      setStepMsg("Initializing post-quantum ZK-STARK prover...");
      await ensureFortZkReady();

      const [status, finality0] = await Promise.all([
        getFortitudeStatus(targetNetwork),
        getFortitudeFinalityLatest(targetNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality0);
      if (!identity.ok) throw new Error(identity.error);
      if (identity.chainId !== bundle.chain_id) {
        throw new Error(`RPC chain_id (${identity.chainId}) != bundle chain_id (${bundle.chain_id}).`);
      }
      if (targetNetwork.genesisHash) {
        const pinned = normalizeGenesisHash(targetNetwork.genesisHash);
        if (!pinned || pinned !== identity.genesisHash) {
          throw new Error("RPC genesis_hash mismatch with Honeypot pinned network.");
        }
      }

      // Fail closed BEFORE executing any deploy steps if ANY follow-up call carries an unverified disclosure!
      for (const [callId, disc] of Object.entries(bundleDisclosures)) {
        assertDisclosureVerifiedForSigning(disc, bundleRationaleResults[callId]);
      }

      const fetchSpends = async (needed: bigint) => {
        const prep = await ensureFortNotesForSpend({
          network: targetNetwork,
          account: activeAccount.fortitude!,
          needed,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
          onStatus: (m) => setStepMsg(m),
        });
        return fetchFortConsistentMerklePaths(
          targetNetwork,
          prep.selected,
          prep.finality,
          prep.commitments,
          prep.commitmentsByEpoch
        );
      };

      const reportProgress = async (payload: Record<string, unknown>) => {
        const rep = await fetch(
          `${sourceOrigin}/api/v1/deploy-bundles/${encodeURIComponent(bundle.bundle_id)}/progress`,
          {
            method: "POST",
            headers: buildDeployCallbackHeaders(getCallbackSecret()),
            body: JSON.stringify(payload),
          }
        );
        if (rep.ok) {
          const updated = (await rep.json().catch(() => null)) as StagedDeployBundle | null;
          if (updated && updated.bundle_id) setBundle(updated);
        }
      };

      // Build map of step.id -> deployed fort1... address (pre-seeded with already-completed steps for resume!)
      const deployedMap = new Map<string, string>();
      for (const s of bundle.steps) {
        if (s.contract_address) deployedMap.set(s.id, s.contract_address);
      }

      // Phase 1: Deploy + Constructor Init for each step in topological order
      for (let idx = 0; idx < bundle.steps.length; idx++) {
        const s = bundle.steps[idx];
        let contractAddr = s.contract_address || deployedMap.get(s.id) || "";
        let deployTxHash = s.tx_hash || "";

        if (!contractAddr || !deployTxHash) {
          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Fetching verified bytecode for "${s.name}"...`);
          const iRes = await fetch(
            `${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(s.intent_id)}`,
            { headers: { accept: "application/json" } }
          );
          const iData = (await iRes.json().catch(() => ({}))) as StagedDeployIntent & { error?: string };
          if (!iRes.ok || !iData.compiled_wasm_base64) {
            throw new Error(iData.error || `Failed to load bytecode for step "${s.id}"`);
          }
          const wasmBytes = decodeBase64Bytes(iData.compiled_wasm_base64);
          if (wasmBytes.length > MAX_FORT_DEPLOY_CODE_BYTES) {
            throw new Error(
              `Step "${s.id}" bytecode (${wasmBytes.length.toLocaleString()} bytes) exceeds Protocol V18 limit (${MAX_FORT_DEPLOY_CODE_BYTES.toLocaleString()} bytes / 128 KiB).`
            );
          }
          const computedHash = bytesToHex(sha3_256(wasmBytes));
          if (computedHash.toLowerCase() !== s.code_hash.toLowerCase()) {
            throw new Error(`Bytecode SHA3-256 mismatch on step "${s.id}"!`);
          }

          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Proving deployment for "${s.name}"...`);
          // Include +40 byte FORTDEP1 wrapper when creator_only_init is enabled (`WALLET-008`)
          const fee = fortShieldedDeployFee(wasmBytes.length + (s.creator_only_init ? 40 : 0));
          const { anchorRoot, spends } = await fetchSpends(fee);
          const { tx, contractAddress: predicted } = buildFortShieldedDeploy({
            account: activeAccount.fortitude,
            spends,
            bytecode: wasmBytes,
            deploySalt: s.deploy_salt_hex || undefined,
            creatorOnlyInit: Boolean(s.creator_only_init),
            fee,
            gasLimit: s.gas_limit || 5_000_000,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Broadcasting "${s.name}" deployment...`);
          const sub = await submitFortitudeTx(targetNetwork, tx);
          deployTxHash = sub.tx_hash;
          contractAddr =
            (sub as { tx_hash: string; deployed_contract?: string }).deployed_contract || predicted;
          deployedMap.set(s.id, contractAddr);

          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Confirming "${s.name}" deployment...`);
          await waitForFortitudeTxReceipt(targetNetwork, deployTxHash, 60_000, 2_000);
          await reportProgress({
            step_id: s.id,
            tx_hash: deployTxHash,
            contract_address: contractAddr,
          });
        }

        if (s.init_calldata_hex && !s.init_tx_hash) {
          const cleanInit = s.init_calldata_hex.trim().replace(/^0x/i, "").toLowerCase();
          if (!cleanInit.startsWith("00000000")) {
            throw new Error(`Step "${s.id}" init_calldata_hex must start with 0x00000000.`);
          }
          const initPayload = new Uint8Array(hexToBytes(cleanInit));
          for (const refSpec of s.init_refs || []) {
            const refAddr = deployedMap.get(refSpec.ref);
            if (!refAddr) {
              throw new Error(`Step "${s.id}" init_ref "${refSpec.ref}" has no deployed address.`);
            }
            const rawTag = decodeFortAddress(refAddr);
            if (
              !Number.isInteger(refSpec.byte_offset) ||
              refSpec.byte_offset < 4 ||
              refSpec.byte_offset + 32 > initPayload.length
            ) {
              throw new Error(`Step "${s.id}" init_ref byte_offset ${refSpec.byte_offset} out of bounds.`);
            }
            initPayload.set(rawTag, refSpec.byte_offset);
          }

          const initGas = Math.min(Math.max(s.init_gas_limit || 5_000_000, 100_000), 10_000_000);
          const initFee = fortShieldedCallFee(initGas);
          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Proving constructor init for "${s.name}"...`);
          const { anchorRoot, spends } = await fetchSpends(initFee);
          const initTx = buildFortShieldedContractCall({
            account: activeAccount.fortitude,
            spends,
            contractAddress: contractAddr,
            payload: initPayload,
            fee: initFee,
            gasLimit: initGas,
            scoped: true,
            anchorRoot,
            chainId: identity.chainId,
            genesisHash: identity.genesisHash,
          });
          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Broadcasting constructor init for "${s.name}"...`);
          const initSub = await submitFortitudeTx(targetNetwork, initTx);
          setStepMsg(`[${idx + 1}/${bundle.steps.length}] Confirming constructor init for "${s.name}"...`);
          await waitForFortitudeTxReceipt(targetNetwork, initSub.tx_hash, 60_000, 2_000);
          await reportProgress({
            step_id: s.id,
            tx_hash: deployTxHash,
            contract_address: contractAddr,
            init_tx_hash: initSub.tx_hash,
          });
        }
      }

      // Phase 2: Follow-up contract calls
      for (let cidx = 0; cidx < bundle.calls.length; cidx++) {
        const c = bundle.calls[cidx];
        if (c.status === "completed" && c.tx_hash) continue;
        const targetAddr = c.target_ref
          ? deployedMap.get(c.target_ref) || ""
          : c.target_address || "";
        if (!targetAddr) {
          throw new Error(`Follow-up call "${c.id}" target "${c.target_ref}" not deployed.`);
        }
        const callPayload = new Uint8Array(hexToBytes(c.calldata_hex));
        for (const refSpec of c.call_refs || []) {
          const refAddr = deployedMap.get(refSpec.ref);
          if (!refAddr) {
            throw new Error(`Call "${c.id}" call_ref "${refSpec.ref}" not deployed.`);
          }
          if (
            !Number.isInteger(refSpec.byte_offset) ||
            refSpec.byte_offset < 4 ||
            refSpec.byte_offset + 32 > callPayload.length
          ) {
            throw new Error(`Call "${c.id}" call_ref byte_offset ${refSpec.byte_offset} out of bounds.`);
          }
          callPayload.set(decodeFortAddress(refAddr), refSpec.byte_offset);
        }
        for (const tagSlot of c.scoped_tag_slots || []) {
          const slotContract = tagSlot.ref
            ? deployedMap.get(tagSlot.ref) || ""
            : tagSlot.contract_address || "";
          if (!slotContract) {
            throw new Error(`Call "${c.id}" scoped_tag_slot ref "${tagSlot.ref}" not resolved.`);
          }
          if (
            !Number.isInteger(tagSlot.byte_offset) ||
            tagSlot.byte_offset < 4 ||
            tagSlot.byte_offset + 32 > callPayload.length
          ) {
            throw new Error(
              `Call "${c.id}" scoped_tag_slot byte_offset ${tagSlot.byte_offset} out of bounds.`
            );
          }
          const derived = await getFortShieldedContractTag(activeAccount.fortitude, slotContract);
          callPayload.set(derived, tagSlot.byte_offset);
        }
        const postPatchDecoded = decodeFrc20Calldata(callPayload, {
          chainId: identity.chainId,
          contractAddress: targetAddr,
        });
        if (postPatchDecoded?.disclosure) {
          assertDisclosureVerifiedForSigning(
            postPatchDecoded.disclosure,
            bundleRationaleResults[c.id]
          );
        }
        const attached = c.attached_value_base_units ? BigInt(c.attached_value_base_units) : 0n;
        const gasLimit = Math.min(Math.max(c.gas_limit || 5_000_000, 100_000), 10_000_000);
        const callFee = fortShieldedCallFee(gasLimit);
        setStepMsg(
          `[Call ${cidx + 1}/${bundle.calls.length}] Dry-run simulating "${c.label}"...`
        );
        if (attached === 0n) {
          const callerTag = await getFortShieldedContractTag(activeAccount.fortitude, targetAddr);
          const sim = await simulateFortitudeWriteCall({
            network: targetNetwork,
            contractAddress: targetAddr,
            calldataHex: bytesToHex(callPayload),
            callerTagHex: bytesToHex(callerTag),
          });
          if (!sim.ok) {
            throw new Error(
              `Follow-up call "${c.label}" dry-run reverted (${sim.error || "failed"}). Aborting before signing.`
            );
          }
        }
        setStepMsg(
          `[Call ${cidx + 1}/${bundle.calls.length}] Proving "${c.label}"...`
        );
        const { anchorRoot, spends } = await fetchSpends(callFee + attached);
        const callTx = buildFortShieldedContractCall({
          account: activeAccount.fortitude,
          spends,
          contractAddress: targetAddr,
          payload: callPayload,
          attachedValue: attached,
          disclosedValue: attached > 0n ? attached : null,
          fee: callFee,
          gasLimit,
          scoped: true,
          anchorRoot,
          chainId: identity.chainId,
          genesisHash: identity.genesisHash,
        });
        setStepMsg(`[Call ${cidx + 1}/${bundle.calls.length}] Broadcasting "${c.label}"...`);
        const callSub = await submitFortitudeTx(targetNetwork, callTx);
        setStepMsg(`[Call ${cidx + 1}/${bundle.calls.length}] Confirming "${c.label}"...`);
        await waitForFortitudeTxReceipt(targetNetwork, callSub.tx_hash, 60_000, 2_000);
        await reportProgress({ call_id: c.id, tx_hash: callSub.tx_hash });
      }

      onRecordActivity?.({
        chainKey: targetNetwork.key,
        chainName: targetNetwork.shortName,
        summary: `Completed Bundle: ${bundle.name}`,
        amount: `${bundle.steps.length} contracts`,
        symbol: "FORT",
        from: activeAccount.fortitude.address,
      });
    } catch (err: any) {
      setError(
        `${err?.message || "Bundle step failed."} Completed steps are saved on Fortscan — click Resume to continue.`
      );
    } finally {
      setBusy(false);
      setStepMsg(null);
    }
  };

  const handleDeploy = async () => {
    if (!intent || !bytecode || !activeAccount?.fortitude || !targetNetwork) return;
    if (targetNetwork.isComingSoon) {
      setError("Fortitude Mainnet (Chain 4134) is coming soon — deploy on Maranaia Testnet (4314).");
      return;
    }
    setBusy(true);
    setError(null);
    setStepMsg("Waiting for Passkey confirmation...");
    try {
      await onAuthorizeAction(`Deploy contract "${intent.name}" on ${targetNetwork.name}`);
      setStepMsg("Initializing post-quantum ZK-STARK prover...");
      await ensureFortZkReady();

      setStepMsg("Scanning shielded FORT notes...");
      const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
        getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
        getFortitudeStatus(targetNetwork),
        getFortitudeFinalityLatest(targetNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      if (identity.chainId !== intent.chain_id) {
        throw new Error(
          `RPC chain_id (${identity.chainId}) does not match requested chain_id (${intent.chain_id}).`
        );
      }
      if (targetNetwork.genesisHash) {
        const pinned = normalizeGenesisHash(targetNetwork.genesisHash);
        if (!pinned || pinned !== identity.genesisHash) {
          throw new Error("RPC genesis_hash mismatch with Honeypot pinned network.");
        }
      }

      // Include +40 byte FORTDEP1 wrapper when creator_only_init is enabled (`WALLET-008`)
      const fee = fortShieldedDeployFee(bytecode.length + (intent.creator_only_init ? 40 : 0));
      const prep = await ensureFortNotesForSpend({
        network: targetNetwork,
        account: activeAccount.fortitude,
        needed: fee,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
        initialNotes: notes,
        initialFinality: finality,
        initialCommitments: commitments,
        initialCommitmentsByEpoch: commitmentsByEpoch,
        onStatus: (m) => setStepMsg(m),
      });
      setStepMsg("Fetching Merkle note proofs...");
      const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
        targetNetwork,
        prep.selected,
        prep.finality,
        prep.commitments,
        prep.commitmentsByEpoch
      );

      setStepMsg("Proving Plonky3 KoalaBear ZK-STARK anonymous deployment...");
      const { tx, contractAddress: predictedContractAddr } = buildFortShieldedDeploy({
        account: activeAccount.fortitude,
        spends,
        bytecode,
        deploySalt: intent.deploy_salt_hex || undefined,
        creatorOnlyInit: Boolean(intent.creator_only_init),
        fee,
        gasLimit: intent.gas_limit || 5_000_000,
        anchorRoot,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
      });

      setStepMsg("Broadcasting deployment transaction...");
      const submitRes = await submitFortitudeTx(targetNetwork, tx);
      const deployedAddr =
        (submitRes as { tx_hash: string; deployed_contract?: string }).deployed_contract ||
        predictedContractAddr;
      if (!submitRes.tx_hash || !deployedAddr) {
        throw new Error("Deployment submitted, but RPC did not return tx_hash & deployed_contract.");
      }

      // Report completion back to Fortscan so the AI agent can retrieve tx_hash & contract_address!
      setStepMsg("Waiting for deployment receipt...");
      try {
        await waitForFortitudeTxReceipt(targetNetwork, submitRes.tx_hash, 45_000, 2_000);
      } catch (waitErr: any) {
        if (String(waitErr?.message || "").includes("reverted")) {
          throw waitErr;
        }
        setReportWarning(
          `Deployment broadcast (tx 0x${submitRes.tx_hash.slice(0, 12)}…), but receipt confirmation timed out: ${waitErr?.message || "check Fortscan"}`
        );
      }

      setStepMsg("Reporting deployment receipt to Fortscan...");
      try {
        const rep = await fetch(
          `${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intent.intent_id)}/complete`,
          {
            method: "POST",
            headers: buildDeployCallbackHeaders(getCallbackSecret()),
            body: JSON.stringify({
              tx_hash: submitRes.tx_hash,
              contract_address: deployedAddr,
            }),
          }
        );
        if (!rep.ok) {
          const bodyTxt = await rep.text().catch(() => "");
          setReportWarning(
            `Deployed on-chain, but Fortscan callback returned HTTP ${rep.status}${bodyTxt ? `: ${bodyTxt.slice(0, 140)}` : ""}. Copy the contract address below.`
          );
        }
      } catch (repErr: any) {
        setReportWarning(
          `Deployed on-chain, but reporting back to Fortscan failed (${repErr?.message || "network error"}). Copy the contract address below.`
        );
      }

      setDeployResult({
        txHash: submitRes.tx_hash,
        contractAddress: deployedAddr,
      });
      onRecordActivity?.({
        chainKey: targetNetwork.key,
        chainName: targetNetwork.shortName,
        summary: `Deployed ${intent.name}`,
        amount: formatTokenBalance(fee, 18, 6),
        symbol: "FORT",
        from: activeAccount.fortitude.address,
        txHash: submitRes.tx_hash,
      });
    } catch (err: any) {
      setError(err?.message || "Contract deployment failed.");
    } finally {
      setBusy(false);
      setStepMsg(null);
    }
  };

  const handleRunConstructorInit = async () => {
    if (!intent?.init_calldata_hex || !deployResult || !activeAccount?.fortitude || !targetNetwork) {
      return;
    }
    const cleanInitHex = intent.init_calldata_hex.trim().replace(/^0x/i, "").toLowerCase();
    if (!cleanInitHex.startsWith("00000000")) {
      setError(
        "Invalid init_calldata_hex: constructor calldata must start with the 4-byte FIP-4 init selector 0x00000000."
      );
      return;
    }
    const parsedGas = Number(initGasLimitInput.trim());
    const gasLimit =
      Number.isSafeInteger(parsedGas) && parsedGas >= 100_000 && parsedGas <= 10_000_000
        ? parsedGas
        : Math.min(Math.max(intent.init_gas_limit || 5_000_000, 100_000), 10_000_000);

    setInitBusy(true);
    setInitStepMsg("Waiting for Passkey confirmation...");
    setError(null);
    setReportWarning(null);
    try {
      await onAuthorizeAction(`Run constructor init on "${intent.name}"`);
      setInitStepMsg("Initializing post-quantum ZK-STARK prover...");
      await ensureFortZkReady();
      setInitStepMsg("Scanning shielded FORT notes...");
      const [{ notes, commitments, commitmentsByEpoch }, status, finality] = await Promise.all([
        getFortitudeUnspentNotes(targetNetwork, activeAccount.fortitude),
        getFortitudeStatus(targetNetwork),
        getFortitudeFinalityLatest(targetNetwork),
      ]);
      const identity = resolveLiveFortitudeIdentity(status, finality);
      if (!identity.ok) throw new Error(identity.error);
      const fee = fortShieldedCallFee(gasLimit);
      const prep = await ensureFortNotesForSpend({
        network: targetNetwork,
        account: activeAccount.fortitude,
        needed: fee,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
        initialNotes: notes,
        initialFinality: finality,
        initialCommitments: commitments,
        initialCommitmentsByEpoch: commitmentsByEpoch,
        onStatus: (m) => setInitStepMsg(m),
      });
      setInitStepMsg("Fetching Merkle note proofs...");
      const { anchorRoot, spends } = await fetchFortConsistentMerklePaths(
        targetNetwork,
        prep.selected,
        prep.finality,
        prep.commitments,
        prep.commitmentsByEpoch
      );
      const payload = hexToBytes(cleanInitHex);
      setInitStepMsg("Proving ZK-STARK constructor init call...");
      const tx = buildFortShieldedContractCall({
        account: activeAccount.fortitude,
        spends,
        contractAddress: deployResult.contractAddress,
        payload,
        fee,
        gasLimit,
        scoped: true,
        anchorRoot,
        chainId: identity.chainId,
        genesisHash: identity.genesisHash,
      });
      setInitStepMsg("Broadcasting constructor init transaction...");
      const res = await submitFortitudeTx(targetNetwork, tx);
      setInitStepMsg("Waiting for on-chain finality & receipt verification...");
      const rcpt = await waitForFortitudeTxReceipt(targetNetwork, res.tx_hash, 45_000, 2_000);
      setDeployResult((prev) =>
        prev
          ? {
              ...prev,
              initTxHash: res.tx_hash,
              initConfirmed: rcpt.success,
              initBlockHeight: rcpt.blockHeight,
            }
          : prev
      );
      try {
        const rep = await fetch(
          `${sourceOrigin}/api/v1/deploy-intents/${encodeURIComponent(intent.intent_id)}/complete`,
          {
            method: "POST",
            headers: buildDeployCallbackHeaders(getCallbackSecret()),
            body: JSON.stringify({
              tx_hash: deployResult.txHash,
              contract_address: deployResult.contractAddress,
              init_tx_hash: res.tx_hash,
            }),
          }
        );
        if (!rep.ok) {
          setReportWarning(
            `Constructor init confirmed on-chain (block #${rcpt.blockHeight}), but reporting init_tx_hash to Fortscan returned HTTP ${rep.status}.`
          );
        }
      } catch (repErr: any) {
        setReportWarning(
          `Constructor init confirmed on-chain (block #${rcpt.blockHeight}), but reporting init_tx_hash to Fortscan failed (${repErr?.message || "network error"}).`
        );
      }
    } catch (err: any) {
      setError(err?.message || "Constructor init call failed.");
    } finally {
      setInitBusy(false);
      setInitStepMsg(null);
    }
  };

  const copyVal = async (key: string, val: string) => {
    await navigator.clipboard.writeText(val);
    setCopied(key);
    setTimeout(() => setCopied(null), 1800);
  };

  if (!unlocked) {
    return <>{children}</>;
  }

  return (
    <div className="hp-shell">
      <SubRouteHeader onLock={onLock} showOpenWallet />

      <main className="hp-main">
        <div className="hp-wallet-card ph-no-capture" data-pii="true" style={{ padding: 22 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 700, fontSize: "1.05rem" }}>
              <Rocket size={18} color="#9340ff" />
              Authorize Contract Deployment
            </div>
            <span className="hp-badge purple">ZK-STARK Shielded</span>
          </div>

          {error && (
            <div className="hp-alert error" style={{ marginBottom: 12 }}>
              <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
              {error}
            </div>
          )}

          {loading ? (
            <div className="hp-muted" style={{ padding: "28px 0", textAlign: "center" }}>
              Loading &amp; verifying staged contract deployment...
            </div>
          ) : bundle ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              {bundle.status === "completed" ? (
                <div className="hp-alert success">
                  <strong>
                    <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                    Deploy Bundle Completed!
                  </strong>
                  <div style={{ marginTop: 4, fontSize: "0.8rem" }}>
                    All {bundle.steps.length} contracts and {bundle.calls.length} follow-up calls
                    succeeded and were reported back to Fortscan.
                  </div>
                </div>
              ) : (
                <div className="hp-alert" style={{ fontSize: "0.8rem" }}>
                  Review all contracts and follow-up calls in <strong>{bundle.name}</strong>. One
                  Passkey approval runs the full sequence and auto-resolves dependent contract
                  addresses; progress is saved after every transaction for instant resume.
                </div>
              )}

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="hp-row">
                  <span style={{ fontWeight: 700 }}>{bundle.name}</span>
                  <span className="hp-badge purple">
                    {bundle.steps.length} Contracts · {bundle.calls.length} Calls
                  </span>
                </div>
                {bundle.description && (
                  <div className="hp-muted" style={{ fontSize: "0.78rem" }}>{bundle.description}</div>
                )}
                <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                  {bundle.steps.map((s, idx) => (
                    <div
                      key={s.id}
                      style={{
                        padding: "7px 9px",
                        borderRadius: 6,
                        background: "rgba(147, 64, 255, 0.06)",
                        fontSize: "0.74rem",
                      }}
                    >
                      <div className="hp-row">
                        <span style={{ fontWeight: 700 }}>
                          {idx + 1}. {s.name} (<code>{s.id}</code>)
                        </span>
                        <span
                          className={`hp-badge ${s.status === "initialized" ? "green" : ""}`}
                          style={{ fontSize: "0.68rem" }}
                        >
                          {s.status}
                        </span>
                      </div>
                      <div className="hp-muted hp-mono" style={{ fontSize: "0.69rem", marginTop: 2 }}>
                        {s.code_size.toLocaleString()}B · sha3 0x{s.code_hash.slice(0, 14)}…
                        {s.init_refs?.length
                          ? ` · init_refs: ${s.init_refs.map((r) => r.ref).join(", ")}`
                          : ""}
                      </div>
                      {s.contract_address && (
                        <div className="hp-mono" style={{ fontSize: "0.69rem", wordBreak: "break-all", marginTop: 2 }}>
                          Address: {s.contract_address}
                        </div>
                      )}
                      {s.init_calldata_hex && (
                        <div
                          className="hp-mono"
                          style={{
                            fontSize: "0.66rem",
                            wordBreak: "break-all",
                            marginTop: 3,
                            maxHeight: 60,
                            overflowY: "auto",
                            opacity: 0.85,
                          }}
                        >
                          Init Calldata: 0x{s.init_calldata_hex.replace(/^0x/i, "")}
                        </div>
                      )}
                    </div>
                  ))}
                  {bundle.calls.map((c, idx) => (
                    <div
                      key={c.id}
                      style={{
                        padding: "7px 9px",
                        borderRadius: 6,
                        background: "rgba(16, 185, 129, 0.07)",
                        fontSize: "0.74rem",
                      }}
                    >
                      <div className="hp-row">
                        <span style={{ fontWeight: 700 }}>
                          Call {idx + 1}: {c.label}
                        </span>
                        <span
                          className={`hp-badge ${c.status === "completed" ? "green" : ""}`}
                          style={{ fontSize: "0.68rem" }}
                        >
                          {c.status}
                        </span>
                      </div>
                      <div className="hp-muted hp-mono" style={{ fontSize: "0.69rem", marginTop: 2, wordBreak: "break-all" }}>
                        Target: {c.target_ref ? `ref:${c.target_ref}` : c.target_address}
                        {c.attached_value_base_units
                          ? ` · Attached: ${formatTokenBalance(BigInt(c.attached_value_base_units), 18, 6)} FORT`
                          : ""}
                      </div>
                      {c.scoped_tag_slots && c.scoped_tag_slots.length > 0 && (
                        <div className="hp-mono" style={{ fontSize: "0.66rem", marginTop: 2 }}>
                          Scoped Tag Slots: {c.scoped_tag_slots.map((t) => `@${t.byte_offset}:${t.ref || t.contract_address}`).join(", ")}
                        </div>
                      )}
                      {c.calldata_hex && (() => {
                        const resolvedStepAddr = c.target_ref
                          ? bundle.steps.find((st) => st.id === c.target_ref)?.contract_address
                          : undefined;
                        const targetContractAddr = c.target_address || resolvedStepAddr || undefined;
                        const decoded = decodeFrc20Calldata(c.calldata_hex, {
                          chainId: bundle.chain_id,
                          contractAddress: targetContractAddr,
                        });
                        const highRiskVisual = Boolean(decoded && (decoded.isHighRisk || decoded.isUnlimited));
                        return (
                          <>
                            {decoded?.criticalBanner && (
                              <div
                                style={{
                                  marginTop: 4,
                                  padding: "6px 8px",
                                  borderRadius: 6,
                                  border: "2px solid #ef4444",
                                  background: "rgba(239, 68, 68, 0.18)",
                                  color: "#fca5a5",
                                  fontWeight: 700,
                                  fontSize: "0.7rem",
                                }}
                              >
                                <AlertTriangle size={12} style={{ display: "inline", marginRight: 5 }} />
                                {decoded.criticalBanner}
                              </div>
                            )}
                            {decoded && (
                              <div
                                className="hp-mono"
                                style={{
                                  fontSize: "0.67rem",
                                  marginTop: 3,
                                  color: highRiskVisual ? "#f87171" : "var(--honey-bright)",
                                }}
                              >
                                Decoded: {decoded.action}
                                {decoded.summary ? ` · ${decoded.summary}` : ""}
                                {decoded.tag40 ? ` · tag40=${decoded.tag40}` : ""}
                                {decoded.targetAddress ? ` · target=${decoded.targetAddress}` : ""}
                                {decoded.rawAmount !== undefined
                                  ? ` · amount=${decoded.isUnlimited ? "UNLIMITED" : decoded.rawAmount.toString()}`
                                  : ""}
                                {decoded.riskMessage ? ` — ${decoded.riskMessage}` : ""}
                              </div>
                            )}
                            {decoded?.disclosure && (
                              <RationaleVerificationCard
                                disclosure={decoded.disclosure}
                                loading={bundleRationaleLoading}
                                result={bundleRationaleResults[c.id] ?? null}
                                onRetry={() => setBundleRationaleTick((n) => n + 1)}
                                compact
                              />
                            )}
                            <div
                              className="hp-mono"
                              style={{
                                fontSize: "0.66rem",
                                wordBreak: "break-all",
                                marginTop: 3,
                                maxHeight: 60,
                                overflowY: "auto",
                                opacity: 0.85,
                              }}
                            >
                              Calldata: 0x{c.calldata_hex.replace(/^0x/i, "")}
                            </div>
                          </>
                        );
                      })()}
                    </div>
                  ))}
                  {(() => {
                    const totalEst =
                      bundle.steps.reduce(
                        (acc, s) =>
                          acc +
                          fortShieldedDeployFee(s.code_size + (s.creator_only_init ? 40 : 0)) +
                          (s.init_calldata_hex
                            ? fortShieldedCallFee(s.init_gas_limit || 5_000_000)
                            : 0n),
                        0n
                      ) +
                      bundle.calls.reduce(
                        (acc, c) =>
                          acc +
                          fortShieldedCallFee(c.gas_limit || 5_000_000) +
                          (c.attached_value_base_units ? BigInt(c.attached_value_base_units) : 0n),
                        0n
                      );
                    return (
                      <div className="hp-row" style={{ marginTop: 4, fontSize: "0.75rem", fontWeight: 700 }}>
                        <span>Total Estimated FORT (Fees + Attached Value)</span>
                        <span className="hp-mono">{formatTokenBalance(totalEst, 18, 6)} FORT</span>
                      </div>
                    );
                  })()}
                </div>
              </div>

              {bundle.status !== "completed" && (
                <>
                  <div>
                    <label className="hp-label">
                      {mcpRequestedAccountRef
                        ? "Deployer Honeypot Account (Selected by MCP)"
                        : "Deployer Honeypot Account"}
                    </label>
                    {mcpRequestedAccountRef ? (
                      mcpAccountMismatchErr ? (
                        <div className="hp-alert error" style={{ marginBottom: 0 }}>
                          <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                          {mcpAccountMismatchErr}
                        </div>
                      ) : activeAccount ? (
                        <div
                          className="hp-card-box"
                          style={{
                            marginBottom: 0,
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            fontSize: "0.8rem",
                          }}
                        >
                          <span className="hp-mono" style={{ fontWeight: 600 }}>
                            {formatAccountOptionLabel(activeAccount, globalActiveAccount?.id, "fortitude")}
                          </span>
                          <span className="hp-badge" style={{ flexShrink: 0 }}>
                            Pinned by MCP
                          </span>
                        </div>
                      ) : null
                    ) : (
                      <>
                        <select
                          className="hp-select"
                          aria-label="Select deployer Honeypot account"
                          value={activeAccount?.id || ""}
                          onChange={(e) => setSelectedAccountId(e.target.value)}
                          disabled={busy}
                        >
                          {fortAccounts.map((a) => (
                            <option key={a.id} value={a.id}>
                              {formatAccountOptionLabel(a, globalActiveAccount?.id, "fortitude")}
                            </option>
                          ))}
                        </select>
                        {activeAccount && globalActiveAccount && activeAccount.id !== globalActiveAccount.id && (
                          <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 4 }}>
                            Deploying from <strong>{activeAccount.label}</strong> — your active Honeypot account ({globalActiveAccount.label}) stays unchanged.
                          </div>
                        )}
                      </>
                    )}
                  </div>

                  {stepMsg && (
                    <div className="hp-muted" style={{ fontSize: "0.8rem", textAlign: "center" }}>
                      {stepMsg}
                    </div>
                  )}

                  <button
                    className="hp-btn-primary"
                    disabled={
                      busy ||
                      !activeAccount?.fortitude ||
                      Boolean(mcpAccountMismatchErr) ||
                      bundleRationaleBlocked
                    }
                    onClick={() => void handleRunBundle()}
                  >
                    <Fingerprint size={16} />
                    {busy
                      ? "Executing Bundle..."
                      : bundle.status === "in_progress"
                        ? "Resume Remaining Bundle Steps with Passkey"
                        : "Authorize & Execute Full Bundle with Passkey"}
                  </button>
                </>
              )}
            </div>
          ) : !intent ? (
            <div className="hp-muted" style={{ padding: "20px 0", textAlign: "center" }}>
              No staged deployment found for this link.
            </div>
          ) : deployResult ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert success">
                <strong>
                  <ShieldCheck size={15} style={{ display: "inline", marginRight: 6 }} />
                  Contract Deployed On-Chain!
                </strong>
                <div style={{ marginTop: 4, fontSize: "0.82rem" }}>
                  Your shielded deployment transaction was broadcast and reported back to Fortscan.
                </div>
              </div>

              <div className="hp-card-box">
                <div className="hp-muted" style={{ fontSize: "0.74rem" }}>Contract Address</div>
                <div className="hp-row" style={{ marginTop: 4, gap: 8 }}>
                  <code className="hp-mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
                    {deployResult.contractAddress}
                  </code>
                  <button
                    className="hp-icon-btn"
                    onClick={() => void copyVal("addr", deployResult.contractAddress)}
                    title="Copy contract address"
                  >
                    {copied === "addr" ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                  </button>
                </div>

                <div className="hp-muted" style={{ fontSize: "0.74rem", marginTop: 10 }}>
                  Deployment Transaction Hash
                </div>
                <div className="hp-row" style={{ marginTop: 4, gap: 8 }}>
                  <code className="hp-mono" style={{ fontSize: "0.78rem", wordBreak: "break-all" }}>
                    0x{deployResult.txHash.replace(/^0x/i, "")}
                  </code>
                  <button
                    className="hp-icon-btn"
                    onClick={() => void copyVal("tx", deployResult.txHash)}
                    title="Copy tx hash"
                  >
                    {copied === "tx" ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
                  </button>
                </div>
              </div>

              {reportWarning && (
                <div className="hp-alert warn" style={{ fontSize: "0.8rem" }}>
                  <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                  {reportWarning}
                </div>
              )}

              {intent.init_calldata_hex && !deployResult.initConfirmed && (
                <div className="hp-card-box" style={{ borderColor: "#f59e0b" }}>
                  <div style={{ fontWeight: 600, fontSize: "0.85rem", marginBottom: 6 }}>
                    Step 2 Required: Creator Constructor Init (<code>0x00000000</code>)
                  </div>
                  <div className="hp-muted" style={{ fontSize: "0.76rem", marginBottom: 8 }}>
                    Contract code is deployed, but its constructor has not been initialized yet.
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
                    <label className="hp-muted" style={{ fontSize: "0.74rem", whiteSpace: "nowrap" }}>
                      Init Gas Limit
                    </label>
                    <input
                      className="hp-input hp-mono"
                      type="number"
                      min={100000}
                      max={10000000}
                      step={100000}
                      value={initGasLimitInput}
                      onChange={(e) => setInitGasLimitInput(e.target.value)}
                      disabled={initBusy}
                      style={{ padding: "5px 8px", fontSize: "0.78rem" }}
                    />
                  </div>
                  <button
                    className="hp-btn-primary"
                    style={{ width: "100%" }}
                    disabled={initBusy}
                    onClick={() => void handleRunConstructorInit()}
                  >
                    <Fingerprint size={15} />
                    {initBusy
                      ? initStepMsg || "Running Constructor Init..."
                      : "Sign & Confirm Constructor Init (0x00000000)"}
                  </button>
                </div>
              )}

              {deployResult.initTxHash && deployResult.initConfirmed && (
                <div className="hp-alert success" style={{ fontSize: "0.8rem" }}>
                  Constructor <code>init</code> confirmed on-chain
                  {deployResult.initBlockHeight ? ` (block #${deployResult.initBlockHeight})` : ""}! Tx:{" "}
                  <a
                    href={`${sourceOrigin}/${intent.chain_id === 4134 ? "mainnet" : "testnet-maranaia"}/tx/${deployResult.initTxHash.replace(/^0x/i, "")}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ textDecoration: "underline" }}
                  >
                    {deployResult.initTxHash.slice(0, 14)}…
                  </a>
                </div>
              )}

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                <a
                  className="hp-btn-primary"
                  href={`${sourceOrigin}/${intent.chain_id === 4134 ? "mainnet" : "testnet-maranaia"}/tx/${deployResult.txHash.replace(/^0x/i, "")}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Transaction <ExternalLink size={14} />
                </a>
                <a
                  className="hp-btn-secondary"
                  href={`${sourceOrigin}/${intent.chain_id === 4134 ? "mainnet" : "testnet-maranaia"}/contract/${deployResult.contractAddress}`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  View Contract <ExternalLink size={14} />
                </a>
              </div>
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="hp-alert">
                Review this contract deployment requested via link. Your private keys stay inside
                Honeypot and gas is paid anonymously from your shielded FORT notes.
              </div>

              <div className="hp-card-box" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Contract</span>
                  <span style={{ fontWeight: 700 }}>
                    {intent.name}
                    {intent.symbol ? ` (${intent.symbol})` : ""}
                  </span>
                </div>
                {intent.description && (
                  <div className="hp-muted" style={{ fontSize: "0.8rem" }}>{intent.description}</div>
                )}
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Network</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {targetNetwork ? `${targetNetwork.name} (${intent.chain_id})` : `Chain ${intent.chain_id}`}
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Bytecode Size</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {intent.code_size.toLocaleString()} bytes
                  </span>
                </div>
                <div className="hp-row">
                  <span className="hp-muted" style={{ fontSize: "0.78rem" }}>Deploy Fee (Local Calculation)</span>
                  <span className="hp-mono" style={{ fontSize: "0.82rem" }}>
                    {formatTokenBalance(
                      fortShieldedDeployFee(
                        (bytecode?.length ?? intent.code_size) + (intent.creator_only_init ? 40 : 0)
                      ),
                      18,
                      6
                    )}{" "}
                    FORT
                  </span>
                </div>
                <div>
                  <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                    Verified SHA3-256 Bytecode Hash
                  </div>
                  <div className="hp-mono" style={{ fontSize: "0.72rem", wordBreak: "break-all", marginTop: 2 }}>
                    0x{intent.code_hash}
                  </div>
                </div>
                {intent.creator_only_init && (
                  <span className="hp-badge green">FORTDEP1 Creator-Locked Init Protected</span>
                )}
                {intent.init_calldata_hex && (
                  <div>
                    <div className="hp-muted" style={{ fontSize: "0.74rem" }}>
                      Constructor Init Calldata (Full)
                    </div>
                    <div
                      className="hp-mono"
                      style={{
                        fontSize: "0.69rem",
                        wordBreak: "break-all",
                        marginTop: 2,
                        maxHeight: 88,
                        overflowY: "auto",
                        padding: "5px 7px",
                        borderRadius: 5,
                        background: "rgba(0,0,0,0.18)",
                      }}
                    >
                      0x{intent.init_calldata_hex.replace(/^0x/i, "")}
                    </div>
                  </div>
                )}
              </div>

              <div>
                <label className="hp-label">
                  {mcpRequestedAccountRef
                    ? "Deployer Honeypot Account (Selected by MCP)"
                    : "Deployer Honeypot Account"}
                </label>
                {mcpRequestedAccountRef ? (
                  mcpAccountMismatchErr ? (
                    <div className="hp-alert error" style={{ marginBottom: 0 }}>
                      <AlertTriangle size={14} style={{ display: "inline", marginRight: 6 }} />
                      {mcpAccountMismatchErr}
                    </div>
                  ) : activeAccount ? (
                    <div
                      className="hp-card-box"
                      style={{
                        marginBottom: 0,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        fontSize: "0.8rem",
                      }}
                    >
                      <span className="hp-mono" style={{ fontWeight: 600 }}>
                        {formatAccountOptionLabel(activeAccount, globalActiveAccount?.id, "fortitude")}
                      </span>
                      <span className="hp-badge" style={{ flexShrink: 0 }}>
                        Pinned by MCP
                      </span>
                    </div>
                  ) : null
                ) : (
                  <>
                    <select
                      className="hp-select"
                      aria-label="Select deployer Honeypot account"
                      value={activeAccount?.id || ""}
                      onChange={(e) => setSelectedAccountId(e.target.value)}
                      disabled={busy}
                    >
                      {fortAccounts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {formatAccountOptionLabel(a, globalActiveAccount?.id, "fortitude")}
                        </option>
                      ))}
                    </select>
                    {activeAccount && globalActiveAccount && activeAccount.id !== globalActiveAccount.id && (
                      <div className="hp-muted" style={{ fontSize: "0.72rem", marginTop: 4 }}>
                        Deploying from <strong>{activeAccount.label}</strong> — your active Honeypot account ({globalActiveAccount.label}) stays unchanged.
                      </div>
                    )}
                  </>
                )}
              </div>

              {stepMsg && (
                <div className="hp-muted" style={{ fontSize: "0.8rem", textAlign: "center" }}>
                  {stepMsg}
                </div>
              )}

              <button
                className="hp-btn-primary"
                disabled={busy || !bytecode || !activeAccount?.fortitude || Boolean(mcpAccountMismatchErr)}
                onClick={() => void handleDeploy()}
              >
                <Fingerprint size={16} />
                {busy ? "Deploying Contract..." : "Authorize & Deploy with Passkey"}
              </button>
            </div>
          )}
        </div>
      </main>
    </div>
  );
};
