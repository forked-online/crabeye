import { useState } from "react";

interface Props {
  defaultHubUrl: string;
  error?: string | null;
  onConnect(hubUrl: string, token: string): void;
}

/** Hub URL + UI bearer token (from `crabeye-hub ui-token create`). */
export function ConnectScreen({ defaultHubUrl, error, onConnect }: Props) {
  const [hubUrl, setHubUrl] = useState(defaultHubUrl);
  const [token, setToken] = useState("");
  return (
    <div className="connect">
      <form
        className="connect-card"
        onSubmit={(e) => {
          e.preventDefault();
          if (token.trim()) onConnect(hubUrl.trim(), token.trim());
        }}
      >
        <div className="brand">
          <div className="logo">CE</div>
          <div>
            <h1>Crabeye</h1>
            <span>Tailscale Fleet Command Center</span>
          </div>
        </div>
        {error && (
          <div className="restricted-alert" role="alert">
            {error}
          </div>
        )}
        <div className="field">
          <label htmlFor="hubUrl">Hub URL</label>
          <input id="hubUrl" value={hubUrl} onChange={(e) => setHubUrl(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="uiToken">UI bearer token</label>
          <input id="uiToken" type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder="ce_ui_…" />
        </div>
        <div className="modal-actions">
          <button type="submit" className="btn" disabled={!token.trim()}>
            Connect
          </button>
        </div>
      </form>
    </div>
  );
}
