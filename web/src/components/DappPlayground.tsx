import React, { useRef, useState } from "react";
import { Check, ExternalLink, Link2, Lock, Send, ShieldCheck, Sparkles } from "lucide-react";
import { HoneypotWcDappClient, type WcActiveSession } from "../services/walletConnect";
import { useTheme } from "../services/theme";

/**
 * Interactive dApp tab (`/dapp`) demonstrating Honeypot's End-to-End Encrypted WalletConnect flow:
 * 1. Connects from THIS application tab by opening Honeypot Wallet in its own dedicated tab.
 * 2. Establishes X25519 ECDH + AES-256-GCM E2E encrypted session with matching safety code.
 * 3. Sends signing & transaction requests that are confirmed in the Wallet tab and returned E2E-encrypted!
 */
export const DappPlayground: React.FC = () => {
  useTheme();
  const clientRef = useRef<HoneypotWcDappClient | null>(null);
  const [session, setSession] = useState<WcActiveSession | null>(null);
  const [uri, setUri] = useState<string | null>(null);
  const [walletUrl, setWalletUrl] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  const pushLog = (line: string) => setLog((prev) => [`[${new Date().toLocaleTimeString()}] ${line}`, ...prev]);

  const handleConnect = async () => {
    setError(null);
    setBusy(true);
    try {
      const client = new HoneypotWcDappClient({
        name: "Honeypot Demo dApp",
        description: "End-to-End Encrypted Cross-Tab WalletConnect dApp Tester",
        url: window.location.href,
      });
      clientRef.current = client;
      pushLog("Generating ephemeral X25519 keypair + pairing symKey...");
      const s = await client.connectAndOpenWalletTab(
        ["eip155:1", "eip155:8453", "eip155:11155111", "fortitude:4314"],
        (wcUri, url) => {
          setUri(wcUri);
          setWalletUrl(url);
          pushLog("Opened Honeypot Wallet in its own tab. Approve the connection there.");
        }
      );
      setSession(s);
      pushLog(`E2E session established. Safety Code: ${s.safetyCode}, Accounts: ${s.accounts.length}`);
    } catch (e: any) {
      setError(e?.message || "Connection failed");
    } finally {
      setBusy(false);
    }
  };

  const handlePersonalSign = async () => {
    if (!clientRef.current || !session) return;
    setBusy(true);
    setError(null);
    try {
      const evmAcct = session.accounts.find((a) => a.startsWith("eip155:"))?.split(":")[2];
      const msg = `Hello from Honeypot E2E WalletConnect at ${new Date().toISOString()}`;
      pushLog("Sending E2E-encrypted personal_sign to Honeypot Wallet tab...");
      const sig = await clientRef.current.request<string>("eip155:1", "personal_sign", [msg, evmAcct]);
      pushLog(`Signature confirmed in Wallet tab: ${sig.slice(0, 26)}…`);
    } catch (e: any) {
      setError(e?.message || "Sign rejected");
    } finally {
      setBusy(false);
    }
  };

  const handleSendTxDemo = async () => {
    if (!clientRef.current || !session) return;
    setBusy(true);
    setError(null);
    try {
      const evmAcct = session.accounts.find((a) => a.startsWith("eip155:"))?.split(":")[2];
      pushLog("Sending E2E-encrypted eth_sendTransaction (Sepolia 0 ETH self-ping) to Wallet tab...");
      const txHash = await clientRef.current.request<string>("eip155:11155111", "eth_sendTransaction", [
        {
          from: evmAcct,
          to: evmAcct,
          value: "0x0",
          data: "0x",
        },
      ]);
      pushLog(`Transaction confirmed in Wallet tab! Hash: ${txHash}`);
    } catch (e: any) {
      setError(e?.message || "Transaction rejected");
    } finally {
      setBusy(false);
    }
  };

  const handleFortSignDemo = async () => {
    if (!clientRef.current || !session) return;
    setBusy(true);
    setError(null);
    try {
      const fortAcct = session.accounts.find((a) => a.startsWith("fortitude:"))?.split(":")[2];
      pushLog("Sending E2E-encrypted fort_signMessage (ML-DSA-65 PQ) to Wallet tab...");
      const res = await clientRef.current.request<any>("fortitude:4314", "fort_signMessage", [
        `Fortitude PQ Auth @ ${new Date().toISOString()}`,
        fortAcct,
      ]);
      pushLog(`Fortitude ML-DSA-65 signature confirmed! (${String(res).slice(0, 26)}…)`);
    } catch (e: any) {
      setError(e?.message || "Fortitude sign rejected");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="hp-shell">
      <div className="hp-wallet-card ph-no-capture" data-pii="true" style={{ maxWidth: 560, padding: 24 }}>
        <div className="hp-row" style={{ marginBottom: 16 }}>
          <div className="hp-brand">
            <img src="/logo.png" alt="Honeypot" />
            <div>
              <div className="hp-brand-name">Honeypot dApp Tab</div>
              <div className="hp-brand-tag">End-to-End Encrypted WalletConnect v2 Demo</div>
            </div>
          </div>
          <a href="/" className="hp-pill-btn">
            Open Wallet <ExternalLink size={13} />
          </a>
        </div>

        <div className="hp-alert" style={{ fontSize: "0.82rem" }}>
          <Lock size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
          Click <strong>Connect Honeypot Wallet</strong> below. This dApp tab opens your Honeypot
          Wallet in its own tab, negotiates an <strong>X25519 + AES-256-GCM</strong> session key,
          and routes every transaction confirmation straight to the Wallet tab.
        </div>

        {error && <div className="hp-alert error">{error}</div>}

        {!session ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <button className="hp-btn-primary" onClick={handleConnect} disabled={busy}>
              <Link2 size={17} />
              {busy ? "Waiting for Approval in Honeypot Tab..." : "Connect Honeypot Wallet (New Tab)"}
            </button>

            {uri && walletUrl && (
              <div className="hp-card-box" style={{ fontSize: "0.76rem" }}>
                <div className="hp-label">Popup blocked? Open Wallet tab directly or copy URI:</div>
                <div className="hp-mono" style={{ wordBreak: "break-all", marginBottom: 8 }}>
                  {uri}
                </div>
                <a href={walletUrl} target="honeypot-wallet-tab" rel="noopener noreferrer" className="hp-pill-btn">
                  Open Honeypot Wallet Tab <ExternalLink size={13} />
                </a>
              </div>
            )}
          </div>
        ) : (
          <>
            <div className="hp-card-box" style={{ borderColor: "rgba(52, 211, 153, 0.35)" }}>
              <div className="hp-row" style={{ marginBottom: 6 }}>
                <span className="hp-badge green">
                  <Check size={12} /> Connected to {session.peer.name}
                </span>
                <span className="hp-badge">
                  <ShieldCheck size={12} /> E2E Code: {session.safetyCode}
                </span>
              </div>
              <div className="hp-mono hp-muted" style={{ fontSize: "0.73rem", wordBreak: "break-all" }}>
                {session.accounts.map((a) => (
                  <div key={a}>{a}</div>
                ))}
              </div>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginBottom: 10 }}>
              <button className="hp-btn-primary" onClick={handlePersonalSign} disabled={busy}>
                <Sparkles size={15} />
                Sign Message (EVM)
              </button>
              <button className="hp-btn-secondary" onClick={handleFortSignDemo} disabled={busy}>
                <ShieldCheck size={15} color="#c084fc" />
                Sign ML-DSA-65 (FORT)
              </button>
            </div>
            <button className="hp-btn-secondary" onClick={handleSendTxDemo} disabled={busy}>
              <Send size={15} />
              Request Sepolia Tx Confirmation in Wallet Tab
            </button>
          </>
        )}

        {log.length > 0 && (
          <div className="hp-card-box" style={{ marginTop: 16 }}>
            <div className="hp-label">E2E Encrypted Relay Event Log</div>
            <div className="hp-mono" style={{ fontSize: "0.73rem", display: "flex", flexDirection: "column", gap: 5 }}>
              {log.map((l, i) => (
                <div key={i} style={{ color: "var(--text)", wordBreak: "break-all" }}>
                  {l}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
