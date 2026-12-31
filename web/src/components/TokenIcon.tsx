import React, { useEffect, useMemo, useState } from "react";
import type { NetworkConfig } from "../services/networks";
import { getTokenIconCandidates, type TokenConfig } from "../services/tokens";

interface TokenIconProps {
  token: TokenConfig;
  network: NetworkConfig;
  size?: number;
}

export const TokenIcon: React.FC<TokenIconProps> = ({ token, network, size = 38 }) => {
  const [candidateIdx, setCandidateIdx] = useState(0);

  // Use local bundled icons / symbol monogram by default (`PRIVACY-001`) so displaying balances
  // never broadcasts token contract lists or holdings via third-party icon proxies / RPC probes.
  const candidates = useMemo(
    () => getTokenIconCandidates(token, network.chainId, null, { allowRemoteProxy: false }),
    [token, network.chainId]
  );

  useEffect(() => {
    setCandidateIdx(0);
  }, [token.chainKey, token.address, token.symbol]);

  const src = candidates[candidateIdx];

  return (
    <div
      className="hp-token-icon"
      style={{
        width: size,
        height: size,
        fontSize: `${Math.max(10, Math.round(size * 0.32))}px`,
        background: src
          ? "var(--bg-card)"
          : `linear-gradient(135deg, ${token.color}, rgba(20,16,12,0.85))`,
        border: src ? "1px solid var(--border)" : "none",
      }}
    >
      {src ? (
        <img
          src={src}
          alt={token.symbol}
          loading="lazy"
          onError={() => setCandidateIdx((i) => i + 1)}
        />
      ) : (
        token.symbol.slice(0, 4)
      )}
    </div>
  );
};
