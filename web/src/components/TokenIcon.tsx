import React, { useEffect, useMemo, useState } from "react";
import type { NetworkConfig } from "../services/networks";
import { getFortitudeFrc20IconUrl } from "../services/rpc";
import { getTokenIconCandidates, type TokenConfig } from "../services/tokens";

interface TokenIconProps {
  token: TokenConfig;
  network: NetworkConfig;
  size?: number;
}

export const TokenIcon: React.FC<TokenIconProps> = ({ token, network, size = 38 }) => {
  const [frc20IconUrl, setFrc20IconUrl] = useState<string | null>(null);
  const [candidateIdx, setCandidateIdx] = useState(0);

  useEffect(() => {
    setCandidateIdx(0);
    setFrc20IconUrl(null);
    if (token.kind !== "frc20" || network.kind !== "fortitude") return;
    let cancelled = false;
    void getFortitudeFrc20IconUrl(network, token.address).then((url) => {
      if (!cancelled && url) {
        setFrc20IconUrl(url);
        setCandidateIdx(0);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [token.address, token.kind, network.rpcUrl, network.kind]);

  const candidates = useMemo(
    () => getTokenIconCandidates(token, network.chainId, frc20IconUrl),
    [token, network.chainId, frc20IconUrl]
  );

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
