import React from "react";
import { Lock, Moon, Sun } from "lucide-react";
import { useTheme } from "../services/theme";

export interface SubRouteHeaderProps {
  onLock: () => void;
  showOpenWallet?: boolean;
}

/**
 * Unified Fortitude Ecosystem header used across all Honeypot sub-routes
 * (`/action`, `/deploy`, `/oauth/authorize`, `/?action=approve-address-requests`)
 * so navigation, theme toggle, spacing, and styling match the main wallet header identically.
 */
export const SubRouteHeader: React.FC<SubRouteHeaderProps> = ({
  onLock,
  showOpenWallet = true,
}) => {
  const theme = useTheme();
  return (
    <header className="hp-site-header">
      <div className="hp-site-header-inner">
        <div className="hp-header-left">
          <a className="hp-brand" href="/">
            <img src="/logo.png" alt="Honeypot" />
            <span className="hp-brand-name">Honeypot</span>
          </a>
          <nav className="hp-site-nav" aria-label="Fortitude ecosystem">
            <a href="https://fortitude.grexie.com/">Fortitude</a>
            <a href="https://fortscan.grexie.com/">Explorer</a>
            <a href="https://grants.fortitude.grexie.com/">Grants</a>
            <a href="https://vesting.fortitude.grexie.com/">Vesting</a>
          </nav>
        </div>

        <div className="hp-header-actions">
          {showOpenWallet && (
            <a className="hp-pill-btn" href="/">
              Open Wallet
            </a>
          )}
          <button
            type="button"
            className="hp-theme-btn"
            onClick={theme.toggle}
            title={theme.title}
            aria-label={theme.title}
          >
            {theme.resolved === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>
          <button
            type="button"
            className="hp-icon-btn"
            title="Lock Honeypot"
            onClick={onLock}
          >
            <Lock size={15} />
          </button>
        </div>
      </div>
    </header>
  );
};
