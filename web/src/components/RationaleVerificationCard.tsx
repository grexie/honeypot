import React from "react";
import { AlertTriangle, CheckCircle2, ExternalLink, RefreshCw, ShieldAlert } from "lucide-react";
import type {
  PublicDisclosureInfo,
  RationaleVerificationResult,
} from "../services/githubRationale";

interface RationaleVerificationCardProps {
  disclosure: PublicDisclosureInfo;
  loading: boolean;
  result: RationaleVerificationResult | null;
  onRetry?: () => void;
  compact?: boolean;
}

export const RationaleVerificationCard: React.FC<RationaleVerificationCardProps> = ({
  disclosure,
  loading,
  result,
  onRetry,
  compact = false,
}) => {
  const isVerified = !loading && Boolean(result?.ok && result.status === "verified");
  const isMismatch = !loading && result?.status === "mismatch";

  const badgeStyle: React.CSSProperties = loading
    ? {
        background: "rgba(245, 166, 35, 0.14)",
        color: "#f5a623",
        border: "1px solid rgba(245, 166, 35, 0.4)",
      }
    : isVerified
      ? {
          background: "rgba(16, 185, 129, 0.16)",
          color: "#10b981",
          border: "1px solid rgba(16, 185, 129, 0.45)",
        }
      : {
          background: "rgba(248, 113, 113, 0.16)",
          color: "#f87171",
          border: "1px solid rgba(248, 113, 113, 0.45)",
        };

  const badgeLabel = loading
    ? "Verifying SHA3-256…"
    : isVerified
      ? "Verified Match"
      : isMismatch
        ? "Hash Mismatch"
        : "Unavailable / Invalid URL";

  return (
    <div
      style={{
        marginTop: 6,
        marginBottom: 6,
        padding: compact ? "7px 9px" : "9px 11px",
        borderRadius: 8,
        background: isVerified
          ? "rgba(16, 185, 129, 0.07)"
          : "rgba(248, 113, 113, 0.09)",
        border: isVerified
          ? "1px solid rgba(16, 185, 129, 0.35)"
          : "1px solid rgba(248, 113, 113, 0.45)",
        fontSize: compact ? "0.71rem" : "0.74rem",
        display: "flex",
        flexDirection: "column",
        gap: 5,
      }}
    >
      <div className="hp-row" style={{ gap: 6, flexWrap: "wrap" }}>
        <strong style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
          {isVerified ? (
            <CheckCircle2 size={13} color="#10b981" />
          ) : (
            <ShieldAlert size={13} color="#f87171" />
          )}
          Public Disclosure &amp; Rationale Verification
        </strong>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <span
            className="hp-badge"
            style={{ ...badgeStyle, fontSize: "0.68rem", fontWeight: 700 }}
          >
            {badgeLabel}
          </span>
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              disabled={loading}
              title="Re-verify GitHub rationale SHA3-256"
              style={{
                background: "none",
                border: "none",
                color: "var(--honey-bright)",
                cursor: loading ? "default" : "pointer",
                padding: 2,
                display: "inline-flex",
                alignItems: "center",
              }}
            >
              <RefreshCw size={12} />
            </button>
          )}
        </div>
      </div>

      {disclosure.venue && (
        <div className="hp-row" style={{ gap: 8, alignItems: "flex-start" }}>
          <span className="hp-muted" style={{ flexShrink: 0 }}>Venue / Category</span>
          <span style={{ fontWeight: 600, textAlign: "right", wordBreak: "break-word" }}>
            {disclosure.venue}
          </span>
        </div>
      )}

      <div className="hp-row" style={{ gap: 8, alignItems: "flex-start" }}>
        <span className="hp-muted" style={{ flexShrink: 0 }}>Recipient / Target</span>
        <span style={{ fontWeight: 600, textAlign: "right", wordBreak: "break-word" }}>
          {disclosure.recipientName || "(empty)"}
        </span>
      </div>

      <div>
        <div className="hp-muted" style={{ fontSize: "0.69rem" }}>Reason</div>
        <div style={{ wordBreak: "break-word", marginTop: 1 }}>
          {disclosure.reason || "(empty)"}
        </div>
      </div>

      <div>
        <div className="hp-muted" style={{ fontSize: "0.69rem" }}>Commit-Pinned Rationale URL</div>
        <div
          className="hp-mono"
          style={{ fontSize: "0.68rem", wordBreak: "break-all", marginTop: 1 }}
        >
          {disclosure.rationaleUrl ? (
            disclosure.rationaleUrl.startsWith("https://github.com/") ? (
              <a
                href={disclosure.rationaleUrl}
                target="_blank"
                rel="noopener noreferrer"
                style={{ color: "var(--honey-bright)", display: "inline-flex", alignItems: "center", gap: 3 }}
              >
                <span>{disclosure.rationaleUrl}</span>
                <ExternalLink size={10} style={{ flexShrink: 0 }} />
              </a>
            ) : (
              disclosure.rationaleUrl
            )
          ) : (
            "(missing)"
          )}
        </div>
      </div>

      <div>
        <div className="hp-muted" style={{ fontSize: "0.69rem" }}>
          Committed SHA3-256 Hash
          {result?.bytesLen !== undefined ? ` (${result.bytesLen.toLocaleString()} bytes)` : ""}
        </div>
        <div className="hp-mono" style={{ fontSize: "0.67rem", wordBreak: "break-all", marginTop: 1 }}>
          0x{disclosure.rationaleHashHex || "0".repeat(64)}
        </div>
        {isMismatch && result?.computedHashHex && (
          <div
            className="hp-mono"
            style={{ fontSize: "0.67rem", wordBreak: "break-all", color: "#f87171", marginTop: 2 }}
          >
            Fetched SHA3-256: 0x{result.computedHashHex}
          </div>
        )}
      </div>

      {result?.excerpt && (
        <div>
          <div className="hp-muted" style={{ fontSize: "0.69rem" }}>Document Excerpt</div>
          <pre
            className="hp-mono"
            style={{
              margin: "2px 0 0",
              padding: "5px 7px",
              borderRadius: 5,
              background: "rgba(0,0,0,0.18)",
              fontSize: "0.67rem",
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
              maxHeight: 96,
              overflowY: "auto",
            }}
          >
            {result.excerpt}
          </pre>
        </div>
      )}

      {!loading && !isVerified && (
        <div
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: 6,
            color: "#f87171",
            fontWeight: 600,
            fontSize: "0.71rem",
            marginTop: 2,
          }}
        >
          <AlertTriangle size={13} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>
            Signing BLOCKED (fail-closed):{" "}
            {result?.error || "GitHub rationale document could not be verified."}
          </span>
        </div>
      )}
    </div>
  );
};
