import React, { useEffect, useState } from "react";
import QRCode from "qrcode";
import { Check, Copy, QrCode, Shield, X } from "lucide-react";
import { bytesToHex, type DerivedWalletAccount } from "../crypto/bip";
import {
  getFortShieldedAddressString,
  getFortShieldedContractTag,
} from "../crypto/fortitude";
import type { NetworkConfig } from "../services/networks";
import { resolvePinnedFortFrc20Contract } from "../services/rpc";
import { DEFAULT_FORT_TFRC20_ADDR } from "../services/tokens";

interface ReceiveModalProps {
  network: NetworkConfig;
  account: DerivedWalletAccount;
  onClose: () => void;
}

export const ReceiveModal: React.FC<ReceiveModalProps> = ({ network, account, onClose }) => {
  const hasEvm = Boolean(account.evmAddress);
  const hasFort = Boolean(account.fortitude);
  const initialTab: "evm" | "shielded" | "frc20tag" =
    network.kind === "fortitude" && hasFort
      ? "shielded"
      : hasEvm
        ? "evm"
        : "shielded";

  const [addrTab, setAddrTab] = useState<"evm" | "shielded" | "frc20tag">(initialTab);
  const [shieldedStr, setShieldedStr] = useState<string>("");
  const [frc20TagHex, setFrc20TagHex] = useState<string>("");
  const [qrUrl, setQrUrl] = useState<string>("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!account.fortitude) return;
    let cancelled = false;
    getFortShieldedAddressString(account.fortitude)
      .then((s) => {
        if (!cancelled) setShieldedStr(s);
      })
      .catch(() => {});
    const pinnedContract = resolvePinnedFortFrc20Contract(network, DEFAULT_FORT_TFRC20_ADDR);
    getFortShieldedContractTag(account.fortitude, pinnedContract)
      .then((tag) => {
        if (!cancelled) setFrc20TagHex(bytesToHex(tag));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [account.fortitude, network]);

  const activeValue =
    addrTab === "evm"
      ? account.evmAddress ?? ""
      : addrTab === "shielded"
        ? shieldedStr
        : frc20TagHex;

  const qrSource = activeValue;

  useEffect(() => {
    if (!qrSource) {
      setQrUrl("");
      return;
    }
    QRCode.toDataURL(qrSource, {
      width: 220,
      margin: 1,
      errorCorrectionLevel: addrTab === "shielded" ? "L" : "M",
      color: { dark: "#160e02", light: "#fff8eb" },
    })
      .then(setQrUrl)
      .catch(() => setQrUrl(""));
  }, [qrSource, addrTab]);

  const copyAddr = async () => {
    if (!activeValue) return;
    await navigator.clipboard.writeText(activeValue);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="hp-modal-backdrop" onClick={onClose}>
      <div className="hp-modal" onClick={(e) => e.stopPropagation()}>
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
              <Shield size={13} /> FORT (forts2:)
            </button>
            <button
              className={addrTab === "frc20tag" ? "hp-btn-primary" : "hp-btn-secondary"}
              style={{ padding: "8px 6px", fontSize: "0.78rem" }}
              disabled={!hasFort}
              onClick={() => setAddrTab("frc20tag")}
            >
              tFRC20 Tag
            </button>
          </div>

          {qrUrl && (
            <div
              style={{
                display: "inline-block",
                padding: 12,
                borderRadius: 16,
                background: "#fff8eb",
                border: "1px solid var(--border)",
                marginBottom: 14,
              }}
            >
              <img src={qrUrl} alt="Address QR" width={196} height={196} style={{ display: "block" }} />
            </div>
          )}

          <div className="hp-card-box">
            <div className="hp-row" style={{ marginBottom: 6 }}>
              <span className="hp-muted" style={{ fontSize: "0.75rem" }}>
                {addrTab === "evm"
                  ? `Ethereum / BSC / Base / Polygon (${account.evmPath})`
                  : addrTab === "shielded"
                    ? `Fortitude v0.5.2 Shielded Address (Checksummed forts2: + KoalaBear STARK)`
                    : "Anonymous tFRC20 Holder Tag (64-char hex tag32)"}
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
              {activeValue || "Initializing fort_zk.wasm…"}
            </div>
          </div>

          <button className="hp-btn-primary" onClick={copyAddr} disabled={!activeValue}>
            {copied ? <Check size={17} /> : <Copy size={17} />}
            {copied
              ? "Copied to Clipboard!"
              : addrTab === "shielded"
                ? "Copy forts2:... Shielded Address"
                : addrTab === "frc20tag"
                  ? "Copy Anonymous tFRC20 Tag"
                  : "Copy Address"}
          </button>
        </div>
      </div>
    </div>
  );
};
