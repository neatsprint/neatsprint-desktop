import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useCallback, useEffect, useState } from "react";

type AgentStatus = {
  version: string;
  apiBase: string;
  signedIn: boolean;
  timerState: string;
};

type DeviceStatus = {
  deviceId: string;
  publicKey: string;
  signedIn: boolean;
};

type DbStatus = {
  path: string;
  schemaVersion: number;
  tasks: number;
  pendingWorklogs: number;
  pendingScreenshots: number;
  bytes: number;
  encrypted: boolean;
};

export default function App() {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [device, setDevice] = useState<DeviceStatus | null>(null);
  const [email, setEmail] = useState("owner@acme-labs.com");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [store, setStore] = useState<DbStatus | null>(null);

  const load = useCallback(async () => {
    try {
      const [agent, identity, database] = await Promise.all([
        invoke<AgentStatus>("agent_status"),
        invoke<DeviceStatus>("device_status"),
        invoke<DbStatus>("db_status"),
      ]);
      setStatus(agent);
      setDevice(identity);
      setStore(database);
    } catch (reason) {
      setError(String(reason));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function connect(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const bound = await invoke<DeviceStatus>("connect", { email, password });
      setDevice(bound);
      setPassword("");
      setNotice("This device is registered and signed in.");
      await load();
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function probe() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const count = await invoke<number>("signed_probe");
      setNotice(`Signed request accepted. ${count} device(s) visible.`);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    await invoke("sign_out").catch((reason) => setError(String(reason)));
    setNotice("Signed out on this device.");
    await load();
  }

  async function hideToTray() {
    await getCurrentWindow().hide();
  }

  const signedIn = device?.signedIn ?? false;

  return (
    <main className="shell">
      <header className="brand">
        <span className="mark">N</span>
        <div>
          <h1>NeatSprint Agent</h1>
          <p>Time tracking that respects your privacy.</p>
        </div>
      </header>

      {error ? <p className="alert error">{error}</p> : null}
      {notice ? <p className="alert ok">{notice}</p> : null}

      <section className="card" aria-labelledby="account-heading">
        <h2 id="account-heading">This device</h2>
        {signedIn ? (
          <>
            <dl className="facts">
              <div>
                <dt>Device ID</dt>
                <dd className="mono">{device?.deviceId || "Not registered"}</dd>
              </div>
              <div>
                <dt>Status</dt>
                <dd>Signed in · requests are signed</dd>
              </div>
            </dl>
            <div className="row">
              <button type="button" onClick={() => void probe()} disabled={busy}>
                Test signed request
              </button>
              <button type="button" onClick={() => void signOut()} disabled={busy}>
                Sign out
              </button>
            </div>
          </>
        ) : (
          <form onSubmit={(event) => void connect(event)} className="stack">
            <p className="muted">
              Sign in to register this device. The key pair stays in Windows Credential Manager;
              only the public key reaches the server.
            </p>
            <label>
              <span>Email</span>
              <input
                type="email"
                value={email}
                autoComplete="username"
                onChange={(event) => setEmail(event.target.value)}
                required
              />
            </label>
            <label>
              <span>Password</span>
              <input
                type="password"
                value={password}
                autoComplete="current-password"
                onChange={(event) => setPassword(event.target.value)}
                required
              />
            </label>
            <button type="submit" className="primary" disabled={busy}>
              {busy ? "Connecting…" : "Connect this device"}
            </button>
          </form>
        )}
      </section>

      <section className="card" aria-labelledby="status-heading">
        <h2 id="status-heading">Agent status</h2>
        {status ? (
          <dl className="facts">
            <div>
              <dt>Version</dt>
              <dd>{status.version}</dd>
            </div>
            <div>
              <dt>API</dt>
              <dd className="mono">{status.apiBase}</dd>
            </div>
            <div>
              <dt>Timer</dt>
              <dd className="capitalize">{status.timerState}</dd>
            </div>
          </dl>
        ) : (
          <p className="muted">Reading status…</p>
        )}
      </section>

      <section className="card" aria-labelledby="db-heading">
        <h2 id="db-heading">Local database</h2>
        {store ? (
          <>
            <dl className="facts">
              <div>
                <dt>Path</dt>
                <dd className="mono">{store.path}</dd>
              </div>
              <div>
                <dt>Schema</dt>
                <dd>v{store.schemaVersion}</dd>
              </div>
              <div>
                <dt>Queued</dt>
                <dd>
                  {store.pendingWorklogs} worklogs · {store.pendingScreenshots} screenshots
                </dd>
              </div>
              <div>
                <dt>Cached tasks</dt>
                <dd>{store.tasks}</dd>
              </div>
              <div>
                <dt>At rest</dt>
                <dd>{store.encrypted ? "Encrypted (SQLCipher)" : "NOT encrypted"}</dd>
              </div>
            </dl>
          </>
        ) : (
          <p className="muted">Opening the encrypted store…</p>
        )}
      </section>

      <section className="card">
        <h2>Privacy</h2>
        <p className="muted">
          Screenshots only run while a timer is on, always with a visible indicator. You can review
          and delete each one before your team ever sees it.
        </p>
      </section>

      <footer className="actions">
        <button type="button" onClick={() => void hideToTray()}>
          Hide to tray
        </button>
        <span className="muted">Close keeps the agent running in the tray.</span>
      </footer>
    </main>
  );
}
