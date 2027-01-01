import React, { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Check, Copy, QrCode, Shield, X } from "lucide-react";
import type { DerivedWalletAccount } from "../crypto/bip";
import {
  getFortShieldedAddressString,
  getFortShieldedContractTag40,
  isValidFortAddress,
  type DerivedContractTag40,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import { resolvePinnedFortFrc20Contract } from "../services/rpc";
import {
  DEFAULT_FORT_TFRC20_ADDR,
  FORT_ADVISORY_POOL_MAINNET_ADDR,
  FORT_ADVISORY_POOL_MARANAIA_ADDR,
  FORT_AUTHORITY_REGISTRY_MAINNET_ADDR,
  FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR,
  FORT_BUG_BOUNTY_MAINNET_ADDR,
  FORT_BUG_BOUNTY_MARANAIA_ADDR,
  FORT_GRANTS_DAO_MAINNET_ADDR,
  FORT_GRANTS_DAO_MARANAIA_ADDR,
  FORT_INVESTOR_POOL_MAINNET_ADDR,
  FORT_INVESTOR_POOL_MARANAIA_ADDR,
  FORT_LIQUIDITY_POOL_MAINNET_ADDR,
  FORT_LIQUIDITY_POOL_MARANAIA_ADDR,
  getKnownFortitudeContract,
  type TokenConfig,
} from "../services/tokens";

interface ReceiveModalProps {
  network: NetworkConfig;
  account: DerivedWalletAccount;
  tokens?: TokenConfig[];
  initialTab?: "evm" | "shielded" | "frc20tag";
  initialContractTargetId?: string;
  onClose: () => void;
}

export const ReceiveModal: React.FC<ReceiveModalProps> = ({
  network,
  account,
  tokens = [],
  initialTab: forcedInitialTab,
  initialContractTargetId,
  onClose,
}) => {
  const hasEvm = Boolean(account.evmAddress);
  const hasFort = Boolean(account.fortitude);
  const initialTab: "evm" | "shielded" | "frc20tag" =
    forcedInitialTab ??
    (network.kind === "fortitude" && hasFort
      ? "shielded"
      : hasEvm
        ? "evm"
        : "shielded");

  const defaultFortChainId: 4314 | 4134 =
    network.kind === "fortitude" && network.chainId === 4134 ? 4134 : 4314;

  const frc20Tokens = tokens.filter((t) => t.kind === "frc20");
  const tagTargets = [
    ...frc20Tokens.map((t) => ({
      id: `frc20:${t.address}`,
      label: `${t.symbol} · Chain ${defaultFortChainId} (${t.address.slice(0, 10)}…${t.address.slice(-6)})`,
      shortLabel: t.symbol,
      address: resolvePinnedFortFrc20Contract(network, t.address),
      chainId: defaultFortChainId as 4314 | 4134,
    })),
    ...(frc20Tokens.length === 0
      ? [
          {
            id: `frc20:${DEFAULT_FORT_TFRC20_ADDR}`,
            label: `tFRC20 · Maranaia 4314 (${DEFAULT_FORT_TFRC20_ADDR.slice(0, 10)}…${DEFAULT_FORT_TFRC20_ADDR.slice(-6)})`,
            shortLabel: "tFRC20",
            address: resolvePinnedFortFrc20Contract(network, DEFAULT_FORT_TFRC20_ADDR),
            chainId: 4314 as const,
          },
        ]
      : []),
    {
      id: "dao:maranaia",
      label: "Fortitude Grants DAO · Maranaia 4314",
      shortLabel: "Fortitude Grants DAO (Maranaia 4314)",
      address: FORT_GRANTS_DAO_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "dao:mainnet",
      label: "Fortitude Grants DAO · Mainnet 4134",
      shortLabel: "Fortitude Grants DAO (Mainnet 4134)",
      address: FORT_GRANTS_DAO_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "advisory:maranaia",
      label: "Grexie Advisory Pool · Maranaia 4314",
      shortLabel: "Grexie Advisory Pool (Maranaia 4314)",
      address: FORT_ADVISORY_POOL_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "advisory:mainnet",
      label: "Grexie Advisory Pool · Mainnet 4134",
      shortLabel: "Grexie Advisory Pool (Mainnet 4134)",
      address: FORT_ADVISORY_POOL_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "investor:maranaia",
      label: "Grexie Investor Pool · Maranaia 4314",
      shortLabel: "Grexie Investor Pool (Maranaia 4314)",
      address: FORT_INVESTOR_POOL_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "investor:mainnet",
      label: "Grexie Investor Pool · Mainnet 4134",
      shortLabel: "Grexie Investor Pool (Mainnet 4134)",
      address: FORT_INVESTOR_POOL_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "liquidity:maranaia",
      label: "Fortitude Liquidity Pool · Maranaia 4314",
      shortLabel: "Fortitude Liquidity Pool (Maranaia 4314)",
      address: FORT_LIQUIDITY_POOL_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "liquidity:mainnet",
      label: "Fortitude Liquidity Pool · Mainnet 4134",
      shortLabel: "Fortitude Liquidity Pool (Mainnet 4134)",
      address: FORT_LIQUIDITY_POOL_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "authority:maranaia",
      label: "Grexie Authority Registry · Maranaia 4314",
      shortLabel: "Grexie Authority Registry (Maranaia 4314)",
      address: FORT_AUTHORITY_REGISTRY_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "authority:mainnet",
      label: "Grexie Authority Registry · Mainnet 4134",
      shortLabel: "Grexie Authority Registry (Mainnet 4134)",
      address: FORT_AUTHORITY_REGISTRY_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "bounty:maranaia",
      label: "Fortitude Bug Bounty · Maranaia 4314",
      shortLabel: "Fortitude Bug Bounty (Maranaia 4314)",
      address: FORT_BUG_BOUNTY_MARANAIA_ADDR,
      chainId: 4314 as const,
    },
    {
      id: "bounty:mainnet",
      label: "Fortitude Bug Bounty · Mainnet 4134",
      shortLabel: "Fortitude Bug Bounty (Mainnet 4134)",
      address: FORT_BUG_BOUNTY_MAINNET_ADDR,
      chainId: 4134 as const,
    },
    {
      id: "custom",
      label: "Custom Contract (fort1…)",
      shortLabel: "Custom Contract",
      address: "",
      chainId: defaultFortChainId as 4314 | 4134,
    },
  ];

  const [selectedTargetId, setSelectedTargetId] = useState<string>(
    initialContractTargetId && tagTargets.some((t) => t.id === initialContractTargetId)
      ? initialContractTargetId
      : tagTargets[0].id
  );
  const [customContractAddr, setCustomContractAddr] = useState<string>("");
  const [customChainId, setCustomChainId] = useState<4314 | 4134>(defaultFortChainId);
  const [addrTab, setAddrTab] = useState<"evm" | "shielded" | "frc20tag">(initialTab);
  const [shieldedStr, setShieldedStr] = useState<string>("");
  const [derivedTag40, setDerivedTag40] = useState<DerivedContractTag40 | null>(null);
  const [zkError, setZkError] = useState<string | null>(null);
  const [retrySeq, setRetrySeq] = useState(0);
  const [qrUrl, setQrUrl] = useState<string>("");
  const [copied, setCopied] = useState(false);

  const selectedTarget =
    tagTargets.find((t) => t.id === selectedTargetId) ?? tagTargets[0];
  const resolvedContractAddr =
    selectedTarget.id === "custom"
      ? customContractAddr.trim().toLowerCase()
      : selectedTarget.address;
  const resolvedChainId: 4314 | 4134 =
    selectedTarget.id === "custom" ? customChainId : selectedTarget.chainId;
  const customAddrInvalid =
    selectedTarget.id === "custom" &&
    resolvedContractAddr.length > 0 &&
    !isValidFortAddress(resolvedContractAddr);
  const knownCustomContract =
    selectedTarget.id === "custom" && resolvedContractAddr && !customAddrInvalid
      ? getKnownFortitudeContract(resolvedContractAddr, resolvedChainId)
      : null;

  useEffect(() => {
    if (!account.fortitude) return;
    let cancelled = false;
    setZkError(null);
    getFortShieldedAddressString(account.fortitude)
      .then((s) => {
        if (!cancelled) setShieldedStr(s);
      })
      .catch((err: any) => {
        if (!cancelled) {
          setZkError(err instanceof Error ? err.message : "Failed to initialize fort_zk.wasm");
        }
      });
    if (!resolvedContractAddr || !isValidFortAddress(resolvedContractAddr)) {
      setDerivedTag40(null);
      return () => {
        cancelled = true;
      };
    }
    getFortShieldedContractTag40(account.fortitude, resolvedContractAddr, resolvedChainId)
      .then((res) => {
        if (!cancelled) setDerivedTag40(res);
      })
      .catch((err: any) => {
        if (!cancelled) {
          setDerivedTag40(null);
          setZkError((prev) =>
            prev ?? (err instanceof Error ? err.message : "Failed to derive contract tag40")
          );
        }
      });
    return () => {
      cancelled = true;
    };
  }, [account.fortitude, resolvedContractAddr, resolvedChainId, retrySeq]);

  const selectedTargetLabel =
    knownCustomContract
      ? `${knownCustomContract.name} (Chain ${resolvedChainId})`
      : selectedTarget.id === "custom"
        ? `Custom Contract (Chain ${resolvedChainId})`
        : selectedTarget.shortLabel;

  const activeValue =
    addrTab === "evm"
      ? account.evmAddress ?? ""
      : addrTab === "shielded"
        ? shieldedStr
        : derivedTag40?.tag40 ?? "";

  const qrSource = activeValue;

  useEffect(() => {
    if (!qrSource) {
      setQrUrl("");
      return;
    }
    QRCode.toDataURL(qrSource, {
      width: addrTab === "shielded" ? 260 : 220,
      margin: 1,
      errorCorrectionLevel: addrTab === "shielded" ? "L" : "M",
      color: { dark: "#160e02", light: "#fff8eb" },
    })
      .then(setQrUrl)
      .catch(() => setQrUrl(""));
  }, [qrSource, addrTab]);

  const copyAddr = async () => {
    if (!activeValue) return;
    try {
      await navigator.clipboard.writeText(activeValue);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setZkError("Clipboard access denied: please copy the value manually.");
    }
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div className="hp-modal ph-no-capture" data-pii="true" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <div className="hp-modal-header">
          <div className="hp-modal-title">
            <QrCode size={18} color="var(--honey)" />
            Receive to {account.label}
          </div>
          <button className="hp-icon-btn" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <div className="hp-modal-body" style={{ textAlign: "center" }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6, marginBottom: 14 }}>
            <button
              className={addrTab === "evm" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "8px 6px", fontSize: "0.78rem" }}
              disabled={!hasEvm}
              onClick={() => setAddrTab("evm")}
            >
              EVM (0x...)
            </button>
            <button
              className={addrTab === "shielded" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "8px 6px", fontSize: "0.78rem" }}
              disabled={!hasFort}
              onClick={() => setAddrTab("shielded")}
            >
              <Shield size={13} /> FORT (forts3:)
            </button>
            <button
              className={addrTab === "frc20tag" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "8px 6px", fontSize: "0.78rem" }}
              disabled={!hasFort}
              onClick={() => setAddrTab("frc20tag")}
            >
              Contract Tag
            </button>
          </div>

          {addrTab === "frc20tag" && (
            <div style={{ marginBottom: 12, textAlign: "left", display: "flex", flexDirection: "column", gap: 8 }}>
              <select
                className="hp-select"
                aria-label="Select Fortitude contract"
                value={selectedTargetId}
                onChange={(e) => setSelectedTargetId(e.target.value)}
              >
                {tagTargets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.label}
                  </option>
                ))}
              </select>
              {selectedTarget.id === "custom" && (
                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <input
                    className="hp-input hp-mono"
                    placeholder="fort1... contract address"
                    value={customContractAddr}
                    onChange={(e) => setCustomContractAddr(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                  />
                  <select
                    className="hp-select"
                    aria-label="Select Fortitude chain for custom contract tag40"
                    value={String(customChainId)}
                    onChange={(e) => setCustomChainId(e.target.value === "4134" ? 4134 : 4314)}
                  >
                    <option value="4314">Fortitude Maranaia Testnet (Chain 4314)</option>
                    <option value="4134">Fortitude Mainnet (Chain 4134)</option>
                  </select>
                </div>
              )}
              {resolvedContractAddr && !customAddrInvalid && (
                <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                  <div className="hp-mono hp-muted" style={{ fontSize: "0.71rem", wordBreak: "break-all" }}>
                    Contract: {resolvedContractAddr}
                  </div>
                  <div className="hp-muted" style={{ fontSize: "0.71rem" }}>
                    Scope: Chain {resolvedChainId} ({resolvedChainId === 4134 ? "Mainnet" : "Maranaia Testnet"}) · checksum-bound exclusively to this contract
                  </div>
                </div>
              )}
            </div>
          )}

          {qrUrl && (
            <div
              className="ph-no-capture"
              data-pii="true"
              data-qr="true"
              style={{
                display: "inline-block",
                padding: 12,
                borderRadius: 16,
                background: "#fff8eb",
                border: "1px solid var(--border)",
                marginBottom: 14,
              }}
            >
              <img
                src={qrUrl}
                alt="Address QR"
                className="ph-no-capture"
                data-pii="true"
                data-qr="true"
                width={addrTab === "shielded" ? 240 : 196}
                height={addrTab === "shielded" ? 240 : 196}
                style={{ display: "block" }}
              />
            </div>
          )}

          <div className="hp-card-box">
            <div className="hp-row" style={{ marginBottom: 6 }}>
              <span className="hp-muted" style={{ fontSize: "0.75rem" }}>
                {addrTab === "evm"
                  ? `Ethereum / BSC / Base / Polygon (${account.evmPath})`
                  : addrTab === "shielded"
                    ? `Fortitude Shielded Address (Checksummed forts3: · ML-KEM-1024 + KoalaBear STARK)`
                    : `${selectedTargetLabel} Tag40 (ft1… Base36 · Checksummed)`}
              </span>
            </div>
            <div
              className="hp-mono"
              style={{
                fontSize: "0.78rem",
                wordBreak: "break-all",
                maxHeight: 84,
                overflowY: "auto",
                color: "var(--addr-text)",
              }}
            >
              {activeValue ||
                (customAddrInvalid
                  ? "Enter a valid Bech32m fort1… contract address."
                  : selectedTarget.id === "custom" && addrTab === "frc20tag" && !resolvedContractAddr
                    ? "Enter a fort1… contract address above."
                    : zkError
                      ? `Error: ${zkError}`
                      : "Initializing fort_zk.wasm…")}
            </div>
            {addrTab === "frc20tag" && derivedTag40 && (
              <details style={{ marginTop: 8, textAlign: "left" }}>
                <summary className="hp-muted" style={{ cursor: "pointer", fontSize: "0.72rem" }}>
                  Hex details (tag40_hex &amp; raw_tag_hex)
                </summary>
                <div className="hp-mono hp-muted" style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 6 }}>
                  <div><strong>tag40_hex:</strong> {derivedTag40.tag40Hex}</div>
                  <div style={{ marginTop: 4 }}><strong>raw_tag_hex:</strong> {derivedTag40.rawTagHex}</div>
                </div>
              </details>
            )}
            {zkError && !activeValue && (
              <button
                className="hp-btn-secondary"
                style={{ marginTop: 10, padding: "6px 12px", fontSize: "0.78rem" }}
                onClick={() => setRetrySeq((n) => n + 1)}
              >
                Retry ZK Prover Load
              </button>
            )}
          </div>

          <button className="hp-btn-primary" onClick={copyAddr} disabled={!activeValue}>
            {copied ? <Check size={17} /> : <Copy size={17} />}
            {copied
              ? "Copied to Clipboard!"
              : addrTab === "shielded"
                ? "Copy forts3:... Shielded Address"
                : addrTab === "frc20tag"
                  ? `Copy ${selectedTargetLabel} Tag40`
                  : "Copy Address"}
          </button>
        </div>
      </div>
    </div>
  );
};
