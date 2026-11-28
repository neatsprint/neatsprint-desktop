import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect, useState } from "react";

type AgentStatus = {
  version: string;
  apiBase: string;
  deviceRegistered: boolean;
  timerState: string;
};

export default function App() {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    invoke<AgentStatus>("agent_status")
      .then(setStatus)
      .catch((reason) => setError(String(reason)));
  }, []);

  async function hideToTray() {
    await getCurrentWindow().hide();
  }

  return (
    <main className="shell">
      <header className="brand">
        <span className="mark">N</span>
        <div>
          <h1>NeatSprint Agent</h1>
          <p>Time tracking that respects your privacy.</p>
        </div>
      </header>

      <section className="card" aria-labelledby="status-heading">
        <h2 id="status-heading">Agent status</h2>
        {error ? (
          <p className="error">Could not read agent status: {error}</p>
        ) : status ? (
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
              <dt>Device</dt>
              <dd>{status.deviceRegistered ? "Registered" : "Not registered yet"}</dd>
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

      <section className="card">
        <h2>Timer</h2>
        <p className="muted">
          Start, pause and stop arrive with the timer module. Until then the agent stays idle and
          captures nothing.
        </p>
        <button type="button" className="primary" disabled>
          Start timer
        </button>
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
