import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useRef, useState } from "react";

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
  email: string | null;
};

type ConnectResult = {
  status: "SIGNED_IN" | "MFA_REQUIRED";
  device: DeviceStatus | null;
  mfaToken: string | null;
};

type DeviceLinkSession = {
  linkId: string;
  userCode: string;
  verificationUrl: string;
  verificationUrlComplete: string;
  publicKeyFingerprint: string;
  expiresIn: number;
};

type DeviceLinkStatus = {
  status: "PENDING" | "SIGNED_IN" | "DENIED" | "EXPIRED";
  deviceId: string | null;
  email: string | null;
};

const TABS = [
  { id: "account", label: "Account" },
  { id: "track", label: "Track" },
  { id: "capture", label: "Capture" },
  { id: "sync", label: "Sync" },
  { id: "about", label: "About" },
] as const;

type Tab = (typeof TABS)[number]["id"];

type DbStatus = {
  path: string;
  schemaVersion: number;
  tasks: number;
  pendingWorklogs: number;
  pendingWorklogSeconds: number;
  pendingScreenshots: number;
  bytes: number;
  encrypted: boolean;
};

type TimerSnapshot = {
  state: "idle" | "running" | "paused";
  elapsedSeconds: number;
  idleSeconds: number;
  idleLoggedSeconds: number;
  idleNote: string | null;
  idleSegments: { startedAt: string; idleSeconds: number }[];
  itemId: string | null;
  queuedWorklogs: number;
  allowTimeWithoutSprint: boolean;
};

type CachedTask = {
  id: string;
  projectId: string;
  sprintId: string | null;
  key: string;
  title: string;
  status: string;
  updatedAt: string;
};

type CaptureStatus = {
  enabled: boolean;
  minSeconds: number;
  maxSeconds: number;
  lastCaptureAt: string | null;
  pending: number;
  monitored: number;
  monitors: { id: string; name: string; primary: boolean; width: number; height: number }[];
};

type CaptureItem = {
  id: string;
  capturedAt: string;
  bytes: number;
  remainingSeconds: number;
  expired: boolean;
  state: string;
};

type SyncStatus = {
  pendingWorklogs: number;
  pendingScreenshots: number;
  tasks: number;
  lastPushAt: string | null;
  lastPullAt: string | null;
  lastError: string | null;
};

type SyncReport = {
  pushed: number;
  skipped: number;
  failed: number;
  tasks: number;
  uploaded: number;
  error: string | null;
};

type TelemetryStatus = {
  optIn: boolean;
  dsnConfigured: boolean;
  crashLog: string;
  lastCrashAt: string | null;
};

type UpdateInfo = {
  available: boolean;
  current: string;
  latest: string | null;
  notes: string | null;
  reason: string | null;
};

function countdown(seconds: number): string {
  if (seconds <= 0) return "window closed";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return hours > 0 ? `${hours}h ${minutes}m left` : `${Math.max(minutes, 1)}m left`;
}

function fileSize(bytes: number): string {
  return bytes >= 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(1)} MB`
    : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

const STATUS_LABELS: Record<string, string> = {
  TODO: "To do",
  IN_PROGRESS: "In progress",
  IN_REVIEW: "In review",
  BLOCKED: "Blocked",
  DONE: "Done",
};

function statusLabel(status: string): string {
  return STATUS_LABELS[status] ?? status;
}

// The status offered under the stop comment: the next step in the workflow.
const NEXT_STATUS: Record<string, string> = {
  IN_PROGRESS: "IN_REVIEW",
  IN_REVIEW: "DONE",
};

function nextStatusFor(status: string): string | null {
  return NEXT_STATUS[status] ?? null;
}

function clock(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const pad = (value: number) => String(value).padStart(2, "0");
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return hours > 0
    ? `${hours}:${pad(minutes)}:${pad(seconds % 60)}`
    : `${pad(minutes)}:${pad(seconds % 60)}`;
}

function idleStart(startedAt: string): string {
  return new Date(startedAt).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

export default function App() {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [device, setDevice] = useState<DeviceStatus | null>(null);
  const signedIn = device?.signedIn ?? false;
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [link, setLink] = useState<DeviceLinkSession | null>(null);
  const [linking, setLinking] = useState(false);
  const [copied, setCopied] = useState(false);
  const linkPollId = useRef(0);
  const [tab, setTab] = useState<Tab>("account");
  const [showAllTasks, setShowAllTasks] = useState(false);
  const [stopOpen, setStopOpen] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{
    title: string;
    body: string;
    label: string;
    run: () => void;
  } | null>(null);
  const [stopComment, setStopComment] = useState("");
  const [moveOnStop, setMoveOnStop] = useState(false);
  const [startConfirm, setStartConfirm] = useState<CachedTask | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [store, setStore] = useState<DbStatus | null>(null);
  const [timer, setTimer] = useState<TimerSnapshot | null>(null);
  const [tasks, setTasks] = useState<CachedTask[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [capture, setCapture] = useState<CaptureStatus | null>(null);
  const [captures, setCaptures] = useState<CaptureItem[]>([]);
  const [previews, setPreviews] = useState<Record<string, string>>({});
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [transparency, setTransparency] = useState<string[]>([]);
  const [logPath, setLogPath] = useState<string | null>(null);
  const [deviceState, setDeviceState] = useState<"active" | "suspended" | "revoked">("active");
  const [diagnostics, setDiagnostics] = useState<string>("");
  const [telemetry, setTelemetry] = useState<TelemetryStatus | null>(null);
  const [dsnInput, setDsnInput] = useState("");
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [taskQuery, setTaskQuery] = useState("");
  const [toast, setToast] = useState<string | null>(null);
  const lastCapture = useRef<string | null>(null);
  const timerRef = useRef<TimerSnapshot | null>(null);
  const beginStopRef = useRef<() => void>(() => {});

  const load = useCallback(async () => {
    try {
      const [
        agent,
        identity,
        database,
        cached,
        capturesStatus,
        pending,
        syncStatus,
        log,
        path,
        state,
        diag,
        crashStatus,
      ] = await Promise.all([
        invoke<AgentStatus>("agent_status"),
        invoke<DeviceStatus>("device_status"),
        invoke<DbStatus>("db_status"),
        invoke<CachedTask[]>("cached_tasks"),
        invoke<CaptureStatus>("capture_status"),
        invoke<CaptureItem[]>("captures_list"),
        invoke<SyncStatus>("sync_status"),
        invoke<string[]>("transparency_tail", { limit: 6 }),
        invoke<string>("transparency_path"),
        invoke<"active" | "suspended" | "revoked">("device_state"),
        invoke<string>("diagnostics_text"),
        invoke<TelemetryStatus>("telemetry_status"),
      ]);
      setStatus(agent);
      setDevice(identity);
      setStore(database);
      setTasks(cached);
      setCapture(capturesStatus);
      setCaptures(pending);
      setSync(syncStatus);
      setTransparency(log);
      setLogPath(path);
      setDeviceState(state);
      setDiagnostics(diag);
      setTelemetry(crashStatus);
      setSelectedId((current) => current ?? cached[0]?.id ?? null);
    } catch (reason) {
      setError(String(reason));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  // Track, Capture and Sync require a signed-in account; a sign-out always returns to Account.
  useEffect(() => {
    if (!signedIn && (tab === "track" || tab === "capture" || tab === "sync")) {
      setTab("account");
    }
  }, [signedIn, tab]);

  useEffect(() => {
    let active = true;
    const tick = () => {
      invoke<TimerSnapshot>("timer_status")
        .then((value) => {
          if (active) setTimer(value);
        })
        .catch(() => null);
    };
    void tick();
    const interval = window.setInterval(tick, 1000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    let active = true;
    const refresh = () =>
      invoke<SyncStatus>("sync_status")
        .then((value) => {
          if (active) setSync(value);
        })
        .catch(() => null);
    const interval = window.setInterval(refresh, 30_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  useEffect(() => {
    void invoke<UpdateInfo>("update_check")
      .then(setUpdateInfo)
      .catch(() => null);
  }, []);

  // Refresh the privacy window and the idle threshold whenever a device signs in.
  useEffect(() => {
    if (!device?.signedIn) return;
    void invoke<number>("sync_policy").catch(() => null);
  }, [device?.signedIn]);

  // Keep the tray callbacks fresh without re-subscribing on every timer tick.
  useEffect(() => {
    timerRef.current = timer;
    beginStopRef.current = beginStop;
  });

  useEffect(() => {
    const stop = listen("tray-stop", () => {
      if (timerRef.current && timerRef.current.state !== "idle") {
        beginStopRef.current();
      }
    });
    const review = listen("tray-review", () => setTab("capture"));
    return () => {
      void stop.then((off) => off());
      void review.then((off) => off());
    };
  }, []);

  // A quiet toast when a capture lands (UI_UX_DESIGN.md §8.8), and a fresh status poll.
  useEffect(() => {
    let active = true;
    const poll = () =>
      invoke<CaptureStatus>("capture_status")
        .then((value) => {
          if (!active) return;
          setCapture(value);
          if (!value.lastCaptureAt) return;
          if (lastCapture.current === null) {
            lastCapture.current = value.lastCaptureAt;
            return;
          }
          if (value.lastCaptureAt !== lastCapture.current) {
            lastCapture.current = value.lastCaptureAt;
            setToast(
              `Screenshot taken · ${new Date(value.lastCaptureAt).toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit",
              })}`,
            );
            window.setTimeout(() => setToast(null), 2000);
          }
        })
        .catch(() => null);
    void poll();
    const interval = window.setInterval(poll, 10_000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, []);

  async function refreshTasks() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const count = await invoke<number>("sync_tasks");
      const cached = await invoke<CachedTask[]>("cached_tasks");
      setTasks(cached);
      setSelectedId((current) => current ?? cached[0]?.id ?? null);
      setNotice(`${count} assigned task${count === 1 ? "" : "s"} synced.`);
      setStore(await invoke<DbStatus>("db_status"));
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function timerAction(
    action: "start" | "pause" | "resume" | "stop",
    comment?: string,
    move?: { itemId: string; status: string } | null,
  ) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const args =
        action === "start"
          ? { itemId: selectedId }
          : action === "stop"
            ? { comment: comment?.trim() || null }
            : {};
      const next = await invoke<TimerSnapshot>(`timer_${action}`, args);
      setTimer(next);
      if (action === "start") {
        // The agent moves TODO, IN_REVIEW and DONE tasks to IN_PROGRESS.
        setTasks(await invoke<CachedTask[]>("cached_tasks"));
      }
      if (action === "stop") {
        setStopOpen(false);
        setStopComment("");
        setMoveOnStop(false);
        const base = comment?.trim()
          ? "Timer stopped; the entry and your comment are queued for sync."
          : "Timer stopped; the entry is queued for sync.";
        setNotice(base);
        setStore(await invoke<DbStatus>("db_status"));
        if (move) await moveTask(move, base);
      }
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  // Apply the stop dialog's optional "next status" once the entry is saved.
  async function moveTask(move: { itemId: string; status: string }, base: string) {
    try {
      await invoke<string>("task_transition", move);
      setTasks(await invoke<CachedTask[]>("cached_tasks"));
      setNotice(`${base} Task moved to ${statusLabel(move.status)}.`);
    } catch (reason) {
      setError(
        `Timer stopped, but the task could not move to ${statusLabel(move.status)}: ${String(reason)}`,
      );
    }
  }

  function requestStart() {
    if (selected && (selected.status === "IN_REVIEW" || selected.status === "DONE")) {
      setStartConfirm(selected);
      return;
    }
    void timerAction("start");
  }

  function beginStop() {
    if (!timer || timer.state === "idle") return;
    setError(null);
    setStopComment("");
    setMoveOnStop(false);
    setStopOpen(true);
  }

  function cancelStop() {
    if (busy) return;
    setStopOpen(false);
    setStopComment("");
    setMoveOnStop(false);
  }

  async function captureNow() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const frames = await invoke<{ id: string }[]>("capture_now");
      setNotice(
        frames.length === 1
          ? "1 encrypted frame captured."
          : `${frames.length} encrypted frames captured.`,
      );
      setCapture(await invoke<CaptureStatus>("capture_status"));
      setCaptures(await invoke<CaptureItem[]>("captures_list"));
      setStore(await invoke<DbStatus>("db_status"));
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function previewCapture(id: string) {
    if (previews[id]) {
      setPreviews((current) => {
        const next = { ...current };
        delete next[id];
        return next;
      });
      return;
    }
    setBusy(true);
    try {
      const data = await invoke<string>("capture_preview", { id });
      setPreviews((current) => ({ ...current, [id]: data }));
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  function requestDeleteCapture(id: string) {
    setConfirmAction({
      title: "Delete this screenshot?",
      body: "It cannot be recovered. Your manager will only see that it was deleted, never the image.",
      label: "Delete permanently",
      run: () => void performDeleteCapture(id),
    });
  }

  async function performDeleteCapture(id: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const remaining = await invoke<number>("capture_delete", { id });
      setPreviews((current) => {
        const next = { ...current };
        delete next[id];
        return next;
      });
      setCaptures(await invoke<CaptureItem[]>("captures_list"));
      setCapture(await invoke<CaptureStatus>("capture_status"));
      setStore(await invoke<DbStatus>("db_status"));
      setNotice(`Screenshot deleted. ${remaining} still pending.`);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function syncPolicy() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const hours = await invoke<number>("sync_policy");
      setCaptures(await invoke<CaptureItem[]>("captures_list"));
      setNotice(`Privacy window synced: ${hours}h.`);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function captureCleanup() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const [files, rows] = await invoke<[number, number]>("capture_cleanup");
      setNotice(`Cleanup removed ${rows} row(s) and ${files} orphan file(s).`);
      setCapture(await invoke<CaptureStatus>("capture_status"));
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function toggleCapture() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setCapture(
        await invoke<CaptureStatus>("capture_set_enabled", { enabled: !capture?.enabled }),
      );
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function refreshTransparency() {
    try {
      setTransparency(await invoke<string[]>("transparency_tail", { limit: 6 }));
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function checkUpdates() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const info = await invoke<UpdateInfo>("update_check");
      setUpdateInfo(info);
      setNotice(
        info.available
          ? `Version ${info.latest} is available.`
          : (info.reason ?? "You are up to date."),
      );
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  function requestInstallUpdate() {
    setConfirmAction({
      title: "Install the update and restart?",
      body: "The agent restarts on the new version and asks you to sign in again. Queued work is kept.",
      label: "Install and restart",
      run: () => void performInstallUpdate(),
    });
  }

  async function performInstallUpdate() {
    setBusy(true);
    try {
      await invoke("update_install");
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function toggleCrash(optIn: boolean) {
    setTelemetry(await invoke<TelemetryStatus>("telemetry_status").catch(() => null));
    try {
      await invoke("set_crash_opt_in", { enabled: optIn });
      setTelemetry(await invoke<TelemetryStatus>("telemetry_status"));
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function saveDsn() {
    try {
      await invoke("set_sentry_dsn", { dsn: dsnInput.trim() || null });
      setTelemetry(await invoke<TelemetryStatus>("telemetry_status"));
      setNotice("Crash reporting settings saved.");
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function sendTestReport() {
    try {
      await invoke("send_test_crash_report");
      setTelemetry(await invoke<TelemetryStatus>("telemetry_status"));
      setNotice(
        "Test crash report written locally" +
          (telemetry?.optIn && telemetry.dsnConfigured ? " and sent to Sentry." : "."),
      );
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function syncNow() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const report = await invoke<SyncReport>("sync_now");
      setSync(await invoke<SyncStatus>("sync_status"));
      setTasks(await invoke<CachedTask[]>("cached_tasks"));
      setStore(await invoke<DbStatus>("db_status"));
      setNotice(
        `Sync: ${report.pushed} pushed, ${report.skipped} already on server, ` +
          `${report.failed} failed, ${report.tasks} tasks pulled, ${report.uploaded} captures uploaded.`,
      );
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function finishPasswordSignIn(bound: DeviceStatus) {
    setDevice(bound);
    setPassword("");
    setMfaToken(null);
    setMfaCode("");
    setUseRecovery(false);
    setNotice("This device is registered and signed in.");
    await load();
  }

  async function connect(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const result = await invoke<ConnectResult>("connect", { email, password });
      if (result.status === "MFA_REQUIRED" && result.mfaToken) {
        setPassword("");
        setMfaToken(result.mfaToken);
        setMfaCode("");
        setUseRecovery(false);
        return;
      }
      if (!result.device) {
        throw new Error("The server returned no device status.");
      }
      await finishPasswordSignIn(result.device);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function verifyMfa(event: React.FormEvent) {
    event.preventDefault();
    if (!mfaToken) return;
    const code = mfaCode.trim();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const bound = await invoke<DeviceStatus>("connect_mfa", {
        mfaToken,
        code: useRecovery ? null : code,
        recoveryCode: useRecovery ? code : null,
      });
      await finishPasswordSignIn(bound);
    } catch (reason) {
      const message = String(reason);
      if (message.includes("mfa_token_expired")) {
        setMfaToken(null);
        setMfaCode("");
        setUseRecovery(false);
        setError("Your sign-in expired. Start again.");
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  }

  function cancelMfa() {
    if (busy) return;
    setMfaToken(null);
    setMfaCode("");
    setUseRecovery(false);
    setError(null);
  }

  async function startBrowserSignIn() {
    setBusy(true);
    setError(null);
    setNotice(null);
    setCopied(false);
    try {
      const session = await invoke<DeviceLinkSession>("device_link_start");
      setLink(session);
      setBusy(false);
      void pollLink();
      // A headless or remote host may have no system browser: keep the link panel usable.
      void invoke("device_link_open", { url: session.verificationUrl }).catch((reason) =>
        setError(`${String(reason)} Use "Copy link" instead.`),
      );
    } catch (reason) {
      setError(String(reason));
      setBusy(false);
    }
  }

  async function pollLink() {
    const token = ++linkPollId.current;
    setLinking(true);
    try {
      while (linkPollId.current === token) {
        const result = await invoke<DeviceLinkStatus>("device_link_poll");
        if (linkPollId.current !== token) return;
        if (result.status === "SIGNED_IN") {
          setLink(null);
          setNotice(
            result.email
              ? `Signed in as ${result.email}. This device is registered.`
              : "This device is registered and signed in.",
          );
          await load();
          return;
        }
        if (result.status === "DENIED") {
          setLink(null);
          setError("The sign-in request was denied.");
          return;
        }
        if (result.status === "EXPIRED") {
          setLink(null);
          setError("The code expired. Generate a new one.");
          return;
        }
      }
    } catch (reason) {
      if (linkPollId.current === token) setError(String(reason));
    } finally {
      if (linkPollId.current === token) setLinking(false);
    }
  }

  async function cancelLink() {
    linkPollId.current += 1;
    await invoke("device_link_cancel").catch(() => undefined);
    setLink(null);
    setLinking(false);
    setBusy(false);
    setNotice("Browser sign-in cancelled.");
  }

  async function copyLink() {
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link.verificationUrlComplete);
      setCopied(true);
    } catch {
      setError("Could not copy the link. Select and copy it manually.");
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
    setTab("account");
    setDevice((current) => (current ? { ...current, signedIn: false, email: null } : current));
    setTasks([]);
    setSelectedId(null);
    setCaptures([]);
    setCapture(null);
    setPreviews({});
    setSync(null);
    setTransparency([]);
    setTimer(null);
    setNotice("Signed out on this device.");
    await load();
  }

  function requestDiscardWorklogs() {
    setConfirmAction({
      title: "Discard queued time entries?",
      body: "This permanently deletes every unsynced time entry stored on this device. It cannot be undone.",
      label: "Discard entries",
      run: () => void discardWorklogs(),
    });
  }

  async function discardWorklogs() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const removed = await invoke<number>("discard_pending_worklogs");
      setStore(await invoke<DbStatus>("db_status"));
      setSync(await invoke<SyncStatus>("sync_status"));
      setTimer(await invoke<TimerSnapshot>("timer_status"));
      setNotice(
        removed === 1
          ? "1 queued time entry discarded."
          : `${removed} queued time entries discarded.`,
      );
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function hideToTray() {
    try {
      await invoke("hide_to_tray");
    } catch (reason) {
      setError(`Could not hide the window to the tray: ${String(reason)}`);
    }
  }

  const selected = tasks.find((task) => task.id === selectedId) ?? null;
  const trackedTask = timer?.itemId
    ? (tasks.find((task) => task.id === timer.itemId) ?? null)
    : null;
  const needsSprint = timer ? !timer.allowTimeWithoutSprint : false;
  const canStartTimer = !needsSprint || (selected?.sprintId ?? null) !== null;
  const canResumeTimer = !needsSprint || (trackedTask?.sprintId ?? null) !== null;
  const taskTerm = taskQuery.trim().toLowerCase();
  const filteredTasks = taskTerm
    ? tasks.filter((task) => `${task.key} ${task.title}`.toLowerCase().includes(taskTerm))
    : tasks;
  const stopNextStatus = trackedTask ? nextStatusFor(trackedTask.status) : null;
  const stopMove =
    moveOnStop && trackedTask && stopNextStatus
      ? { itemId: trackedTask.id, status: stopNextStatus }
      : null;
  const deviceAlert =
    deviceState === "suspended"
      ? "This device is suspended by your administrator. Tracking and capture are paused."
      : deviceState === "revoked"
        ? "This device was revoked or wiped. Local tracking data and keys have been removed."
        : null;
  const statusMessage = error ?? deviceAlert ?? notice;
  const statusIsError = Boolean(error ?? deviceAlert);
  const queued = (sync?.pendingWorklogs ?? 0) + (sync?.pendingScreenshots ?? 0);

  return (
    <main className="shell">
      <div className={`sticky-head${timer?.state === "paused" ? " paused" : ""}`}>
        <div className={`top-timer${timer?.state === "paused" ? " paused" : ""}`}>
          <div className="top-clock" aria-live="off">
            <span className="top-clock-time">{clock(timer?.elapsedSeconds ?? 0)}</span>
            <span className="top-clock-state">
              {timer === null
                ? "Reading timer…"
                : timer.state === "running"
                  ? `Running · idle ${timer.idleSeconds}s`
                  : timer.state === "paused"
                    ? "Paused · not recording"
                    : "Idle"}
            </span>
            {sync ? (
              <span
                className={`sync-badge${sync.lastError ? " warn" : queued > 0 ? " pending" : " ok"}`}
                title={
                  sync.lastError ??
                  (sync.lastPushAt
                    ? `Last push ${new Date(sync.lastPushAt).toLocaleTimeString()}`
                    : "No sync yet")
                }
              >
                <span aria-hidden="true" />
                {sync.lastError
                  ? `Sync issue${queued > 0 ? ` · ${queued} queued` : ""}`
                  : queued > 0
                    ? `${queued} queued`
                    : "Synced"}
              </span>
            ) : null}
          </div>
          <div className="top-actions">
            {timer?.state === "running" ? (
              <button type="button" onClick={() => void timerAction("pause")} disabled={busy}>
                Pause
              </button>
            ) : null}
            {timer?.state === "paused" ? (
              <button
                type="button"
                className="primary"
                onClick={() => void timerAction("resume")}
                disabled={busy}
              >
                Resume
              </button>
            ) : null}
            {timer && timer.state !== "idle" ? (
              <button type="button" onClick={beginStop} disabled={busy}>
                Stop and queue
              </button>
            ) : null}
          </div>
        </div>

        <nav className="tabs" role="tablist" aria-label="Sections">
          {TABS.map((item) => {
            const protectedTab = item.id === "track" || item.id === "capture" || item.id === "sync";
            return (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className={`tab${tab === item.id ? " active" : ""}`}
                onClick={() => setTab(item.id)}
                disabled={protectedTab && !signedIn}
                title={protectedTab && !signedIn ? "Sign in to use this tab." : undefined}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="content">
        {error ? <p className="alert error">{error}</p> : null}
        {notice ? <p className="alert ok">{notice}</p> : null}
        {deviceState === "suspended" ? (
          <p className="alert error">
            This device is suspended by your administrator. Tracking and capture are paused.
          </p>
        ) : null}
        {deviceState === "revoked" ? (
          <p className="alert error">
            This device was revoked or wiped. Local tracking data and keys have been removed.
          </p>
        ) : null}

        {updateInfo?.available ? (
          <div className="alert info update-banner" role="status">
            <span>Version {updateInfo.latest} is ready to install.</span>
            <button type="button" onClick={requestInstallUpdate} disabled={busy}>
              Restart to update
            </button>
          </div>
        ) : null}

        <section className="card" aria-labelledby="account-heading" hidden={tab !== "account"}>
          <h2 id="account-heading">This device</h2>
          {signedIn ? (
            <>
              <dl className="facts">
                <div>
                  <dt>Device ID</dt>
                  <dd className="mono">{device?.deviceId || "Not registered"}</dd>
                </div>
                {device?.email ? (
                  <div>
                    <dt>Account</dt>
                    <dd>{device.email}</dd>
                  </div>
                ) : null}
                <div>
                  <dt>Status</dt>
                  <dd>Signed in · requests are signed</dd>
                </div>
              </dl>
              <div className="row">
                <button type="button" onClick={() => void signOut()} disabled={busy}>
                  Sign out
                </button>
              </div>
            </>
          ) : link ? (
            <div className="stack">
              <p className="muted">Open the browser and approve this code:</p>
              <p className="mono link-code">{link.userCode}</p>
              <dl className="facts">
                <div>
                  <dt>Key fingerprint</dt>
                  <dd className="mono">{link.publicKeyFingerprint}</dd>
                </div>
                <div>
                  <dt>Expires</dt>
                  <dd>{Math.max(1, Math.round(link.expiresIn / 60))} minutes</dd>
                </div>
              </dl>
              <div className="row">
                <button
                  type="button"
                  onClick={() =>
                    void invoke("device_link_open", { url: link.verificationUrl }).catch((reason) =>
                      setError(String(reason)),
                    )
                  }
                >
                  Open browser again
                </button>
                <button type="button" onClick={() => void copyLink()}>
                  {copied ? "Link copied" : "Copy link"}
                </button>
                <button type="button" onClick={() => void cancelLink()}>
                  Cancel
                </button>
              </div>
              <p className="muted">
                Only approve the code if it matches this app. NeatSprint never calls or emails you
                to approve a device.
              </p>
              {linking ? <p className="muted">Waiting for approval…</p> : null}
            </div>
          ) : mfaToken ? (
            <form onSubmit={(event) => void verifyMfa(event)} className="stack">
              <div className="stack">
                <p className="muted">Two-factor authentication</p>
                <h2>Confirm it&apos;s you</h2>
                <p className="muted">
                  {useRecovery
                    ? "Enter one of the recovery codes you saved when you set up multi-factor."
                    : "Enter the 6-digit code from your authenticator app."}
                </p>
              </div>
              <label>
                <span>{useRecovery ? "Recovery code" : "Authentication code"}</span>
                <input
                  type="text"
                  inputMode={useRecovery ? "text" : "numeric"}
                  autoComplete="one-time-code"
                  autoFocus
                  maxLength={useRecovery ? 16 : 8}
                  value={mfaCode}
                  onChange={(event) => setMfaCode(event.target.value)}
                  required
                />
              </label>
              <button type="submit" className="primary" disabled={busy}>
                {busy ? "Verifying." : "Verify"}
              </button>
              <div className="row">
                <button
                  type="button"
                  onClick={() => {
                    setUseRecovery((current) => !current);
                    setMfaCode("");
                    setError(null);
                  }}
                  disabled={busy}
                >
                  {useRecovery ? "Use an authenticator code" : "Use a recovery code"}
                </button>
                <button type="button" onClick={cancelMfa} disabled={busy}>
                  Back to sign in
                </button>
              </div>
              <p className="muted">Lost your device? Contact your workspace administrator.</p>
            </form>
          ) : (
            <div className="stack">
              <p className="muted">
                Sign in with Google or another browser session, or use your email and password.
              </p>
              <button
                type="button"
                className="primary"
                onClick={() => void startBrowserSignIn()}
                disabled={busy}
              >
                {busy ? "Opening…" : "Sign in with your browser"}
              </button>
              <p className="muted">or email</p>
              <form onSubmit={(event) => void connect(event)} className="stack">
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
            </div>
          )}
        </section>

        <section className="card" aria-labelledby="status-heading" hidden={tab !== "about"}>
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
                <dd className="capitalize">{timer?.state ?? status.timerState}</dd>
              </div>
            </dl>
          ) : (
            <p className="muted">Reading status…</p>
          )}
        </section>

        <section
          className="card"
          aria-labelledby="tasks-heading"
          hidden={tab !== "track" || !signedIn}
        >
          <div className="card-head">
            <h2 id="tasks-heading">My tasks</h2>
            <button type="button" onClick={() => void refreshTasks()} disabled={busy}>
              {busy ? "Syncing…" : "Refresh"}
            </button>
          </div>
          {tasks.length > 0 ? (
            <>
              <input
                className="task-search"
                value={taskQuery}
                onChange={(event) => setTaskQuery(event.target.value)}
                placeholder="Search tasks"
                aria-label="Search tasks"
              />
              {filteredTasks.length > 0 ? (
                <>
                  <ul className="task-list">
                    {(showAllTasks ? filteredTasks : filteredTasks.slice(0, 3)).map((task) => (
                      <li key={task.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedId(task.id)}
                          aria-pressed={task.id === selectedId}
                          className={`task-row${task.id === selectedId ? " active" : ""}`}
                        >
                          <span className="mono task-key">{task.key}</span>
                          <span className="task-title">{task.title}</span>
                          <span className={`task-status status-${task.status.toLowerCase()}`}>
                            {statusLabel(task.status)}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                  {filteredTasks.length > 3 ? (
                    <button
                      type="button"
                      className="more-link"
                      onClick={() => setShowAllTasks((value) => !value)}
                    >
                      {showAllTasks ? "Show less" : `More (${filteredTasks.length - 3})`}
                    </button>
                  ) : null}
                </>
              ) : (
                <p className="muted">No tasks match “{taskQuery.trim()}”.</p>
              )}
            </>
          ) : (
            <p className="muted">
              {signedIn
                ? "Refresh to pull your assigned tasks."
                : "Connect this device to sync tasks."}
            </p>
          )}
        </section>

        <section
          className="card"
          aria-labelledby="timer-heading"
          hidden={tab !== "track" || !signedIn}
        >
          <h2 id="timer-heading">Timer</h2>
          {timer ? (
            <>
              <p className="muted">
                {selected ? `${selected.key} · ${selected.title}` : "No task selected"}
              </p>
              <p className="timer-clock">{clock(timer.elapsedSeconds)}</p>
              <p className="muted">
                {timer.state === "running"
                  ? `Running · idle ${timer.idleSeconds}s`
                  : timer.state === "paused"
                    ? "Paused — resume or stop to save the entry"
                    : "Stopped"}
              </p>
              <div className="row">
                {timer.state === "idle" ? (
                  <button
                    type="button"
                    className="primary"
                    onClick={requestStart}
                    disabled={busy || !signedIn || deviceState !== "active" || !canStartTimer}
                  >
                    Start timer
                  </button>
                ) : null}
                {timer.state === "running" ? (
                  <button type="button" onClick={() => void timerAction("pause")} disabled={busy}>
                    Pause
                  </button>
                ) : null}
                {timer.state === "paused" ? (
                  <button
                    type="button"
                    onClick={() => void timerAction("resume")}
                    disabled={busy || !signedIn || !canResumeTimer}
                  >
                    Resume
                  </button>
                ) : null}
                {timer.state !== "idle" ? (
                  <button type="button" onClick={beginStop} disabled={busy}>
                    Stop and queue
                  </button>
                ) : null}
              </div>
              {!signedIn ? (
                <p className="muted">Sign in from the Account tab to track work.</p>
              ) : null}
              {timer.state === "idle" && !canStartTimer ? (
                <p className="muted">
                  Choose a task in a sprint to log time. Ask an admin if you need to log time
                  without a sprint.
                </p>
              ) : null}
              {timer.state === "paused" && !canResumeTimer ? (
                <p className="muted">
                  This paused timer has no task in a sprint. Stop it and discard the queued entry on
                  the Sync tab, or ask an admin to allow logging time without a sprint.
                </p>
              ) : null}
              {timer.queuedWorklogs > 0 ? (
                <p className="muted">
                  {timer.queuedWorklogs} entr{timer.queuedWorklogs === 1 ? "y" : "ies"} waiting to
                  sync
                </p>
              ) : null}
            </>
          ) : (
            <p className="muted">Reading timer…</p>
          )}
        </section>

        <section
          className="card"
          aria-labelledby="today-heading"
          hidden={tab !== "track" || !signedIn}
        >
          <h2 id="today-heading">Today on this device</h2>
          <dl className="facts">
            <div>
              <dt>Current session</dt>
              <dd>{timer ? clock(timer.elapsedSeconds) : "—"}</dd>
            </div>
            <div>
              <dt>Waiting to sync</dt>
              <dd>
                {store
                  ? `${store.pendingWorklogs} entries · ${clock(store.pendingWorklogSeconds)}`
                  : "—"}
              </dd>
            </div>
            <div>
              <dt>Screenshots pending</dt>
              <dd>{store ? store.pendingScreenshots : "—"}</dd>
            </div>
          </dl>
          <p className="muted">Synced history lives in the web timesheet.</p>
        </section>

        <section
          className="card"
          aria-labelledby="capture-heading"
          hidden={tab !== "capture" || !signedIn}
        >
          <div className="card-head">
            <h2 id="capture-heading">Screenshots</h2>
            <button type="button" onClick={() => void toggleCapture()} disabled={busy}>
              {capture?.enabled ? "Pause capture" : "Resume capture"}
            </button>
          </div>
          {capture ? (
            <>
              <dl className="facts">
                <div>
                  <dt>Interval</dt>
                  <dd>
                    {Math.round(capture.minSeconds / 60)}–{Math.round(capture.maxSeconds / 60)} min,
                    randomised
                  </dd>
                </div>
                <div>
                  <dt>Monitors</dt>
                  <dd>{capture.monitored}</dd>
                </div>
                <div>
                  <dt>Last capture</dt>
                  <dd>
                    {capture.lastCaptureAt
                      ? new Date(capture.lastCaptureAt).toLocaleTimeString()
                      : "None yet"}
                  </dd>
                </div>
                <div>
                  <dt>Pending</dt>
                  <dd>{capture.pending}</dd>
                </div>
              </dl>
              <div className="row">
                <button
                  type="button"
                  onClick={() => void captureNow()}
                  disabled={busy || deviceState !== "active"}
                >
                  Capture now
                </button>
                <button type="button" onClick={() => void captureCleanup()} disabled={busy}>
                  Clean up
                </button>
              </div>
              <p className="muted">
                Only while the timer runs, with a visible indicator. Frames are encrypted before
                they reach disk.
              </p>
            </>
          ) : (
            <p className="muted">Reading capture status…</p>
          )}
        </section>

        <section
          className="card"
          aria-labelledby="review-heading"
          hidden={tab !== "capture" || !signedIn}
        >
          <div className="card-head">
            <h2 id="review-heading">Review pending screenshots</h2>
            <div className="card-head-actions">
              <button
                type="button"
                onClick={() => void syncNow()}
                disabled={busy || captures.length === 0}
                title="Upload the pending screenshots now instead of waiting for the review window."
              >
                Share now
              </button>
              <button type="button" onClick={() => void syncPolicy()} disabled={busy}>
                Sync window
              </button>
            </div>
          </div>
          {captures.length > 0 ? (
            <div className="capture-grid">
              {captures.map((item) => (
                <div key={item.id} className="capture-card">
                  {previews[item.id] ? (
                    <img src={previews[item.id]} alt="Screenshot preview" />
                  ) : null}
                  <p className="muted">
                    {countdown(item.remainingSeconds)} · {fileSize(item.bytes)}
                  </p>
                  <div className="row">
                    <button
                      type="button"
                      onClick={() => void previewCapture(item.id)}
                      disabled={busy}
                    >
                      {previews[item.id] ? "Hide" : "Preview"}
                    </button>
                    <button
                      type="button"
                      onClick={() => requestDeleteCapture(item.id)}
                      disabled={busy}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="muted">No pending screenshots.</p>
          )}
          <p className="muted">
            Previews are decrypted in memory; deleting destroys the encrypted file immediately.
          </p>
        </section>

        <section
          className="card"
          aria-labelledby="sync-heading"
          hidden={tab !== "sync" || !signedIn}
        >
          <div className="card-head">
            <h2 id="sync-heading">Sync</h2>
            <div className="card-head-actions">
              {sync && sync.pendingWorklogs > 0 ? (
                <button
                  type="button"
                  onClick={requestDiscardWorklogs}
                  disabled={busy}
                  title="Permanently discard the queued time entries on this device."
                >
                  Discard queued
                </button>
              ) : null}
              <button type="button" onClick={() => void syncNow()} disabled={busy}>
                {busy ? "Syncing…" : "Sync now"}
              </button>
            </div>
          </div>
          {sync ? (
            <>
              <dl className="facts">
                <div>
                  <dt>Queued</dt>
                  <dd>
                    {sync.pendingWorklogs} worklogs · {sync.pendingScreenshots} screenshots
                  </dd>
                </div>
                <div>
                  <dt>Cached tasks</dt>
                  <dd>{sync.tasks}</dd>
                </div>
                <div>
                  <dt>Last push</dt>
                  <dd>
                    {sync.lastPushAt ? new Date(sync.lastPushAt).toLocaleTimeString() : "Never"}
                  </dd>
                </div>
                <div>
                  <dt>Last task pull</dt>
                  <dd>
                    {sync.lastPullAt ? new Date(sync.lastPullAt).toLocaleTimeString() : "Never"}
                  </dd>
                </div>
              </dl>
              {sync.lastError ? <p className="alert error">{sync.lastError}</p> : null}
            </>
          ) : (
            <p className="muted">Reading sync status…</p>
          )}
          <p className="muted">
            Worklogs retry with backoff (30 s, 2 min, 10 min, then hourly); duplicates are removed
            once the server confirms them.
          </p>
        </section>

        <section
          className="card"
          aria-labelledby="transparency-heading"
          hidden={tab !== "sync" || !signedIn}
        >
          <div className="card-head">
            <h2 id="transparency-heading">Transparency log</h2>
            <button type="button" onClick={() => void refreshTransparency()} disabled={busy}>
              Refresh
            </button>
          </div>
          <p className="mono muted">{logPath ?? "…"}</p>
          {transparency.length > 0 ? (
            <pre className="log-tail">{transparency.join("\n")}</pre>
          ) : (
            <p className="muted">No events recorded yet.</p>
          )}
          <p className="muted">
            Every request sent to the server, and every capture created or deleted, is written here
            in plain text. No tokens, bodies or image data are recorded.
          </p>
        </section>

        <section
          className="card"
          aria-labelledby="diagnostics-heading"
          hidden={tab !== "about" || !signedIn}
        >
          <div className="card-head">
            <h2 id="diagnostics-heading">Diagnostics</h2>
            <div className="card-head-actions">
              <button type="button" onClick={() => void probe()} disabled={busy}>
                Test request
              </button>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(diagnostics).catch(() => null);
                }}
              >
                Copy
              </button>
            </div>
          </div>
          <pre className="log-tail">{diagnostics || "Collecting diagnostics…"}</pre>
          <p className="muted">
            Share this snapshot with support. The device id is masked and no tokens or screenshot
            data are included.
          </p>
        </section>

        <section
          className="card"
          aria-labelledby="crash-heading"
          hidden={tab !== "about" || !signedIn}
        >
          <h2 id="crash-heading">Crash reporting</h2>
          {telemetry ? (
            <>
              <label className="check">
                <input
                  type="checkbox"
                  checked={telemetry.optIn}
                  onChange={(event) => void toggleCrash(event.target.checked)}
                />
                <span>Send crash reports to my team (opt-in)</span>
              </label>
              <div className="stack">
                <label>
                  <span>Sentry-compatible DSN (optional)</span>
                  <input
                    value={dsnInput}
                    onChange={(event) => setDsnInput(event.target.value)}
                    placeholder="https://key@host/project"
                  />
                </label>
                <div className="row">
                  <button type="button" onClick={() => void saveDsn()} disabled={busy}>
                    Save DSN
                  </button>
                  <button type="button" onClick={() => void sendTestReport()} disabled={busy}>
                    Send test report
                  </button>
                </div>
              </div>
              <p className="muted">
                Emails, usernames and tokens are scrubbed before a report leaves this device. Local
                log: <span className="mono">{telemetry.crashLog}</span>
              </p>
              {telemetry.lastCrashAt ? (
                <p className="muted">
                  Last report: {new Date(telemetry.lastCrashAt).toLocaleString()}
                </p>
              ) : null}
            </>
          ) : (
            <p className="muted">Reading telemetry settings…</p>
          )}
        </section>

        <section className="card" aria-labelledby="update-heading" hidden={tab !== "about"}>
          <div className="card-head">
            <h2 id="update-heading">Updates</h2>
            <button type="button" onClick={() => void checkUpdates()} disabled={busy}>
              Check
            </button>
          </div>
          <p className="muted">
            Current version {status?.version ?? "…"}. Updates are signed and verified before
            install.
          </p>
          {updateInfo ? (
            <>
              <p className="muted">
                {updateInfo.available
                  ? `Latest signed release: ${updateInfo.latest}`
                  : (updateInfo.reason ?? "No update available.")}
              </p>
              {updateInfo.available ? (
                <div className="row">
                  <button
                    type="button"
                    className="primary"
                    onClick={requestInstallUpdate}
                    disabled={busy}
                  >
                    Install and restart
                  </button>
                </div>
              ) : null}
            </>
          ) : null}
        </section>

        <section
          className="card"
          aria-labelledby="db-heading"
          hidden={tab !== "about" || !signedIn}
        >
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

        <section className="card" hidden={tab !== "about" || signedIn}>
          <h2>Support tools</h2>
          <p className="muted">
            Sign in to view diagnostics, manage crash reporting and see local database details.
          </p>
        </section>

        <section className="card" hidden={tab !== "about"}>
          <h2>Privacy</h2>
          <p className="muted">
            Screenshots only run while a timer is on, always with a visible indicator. You can
            review and delete each one before your team ever sees it.
          </p>
        </section>
      </div>

      {toast ? (
        <div className="toast" role="status">
          {toast}
        </div>
      ) : null}

      <footer className="status-bar">
        <span
          className={`status-message${statusIsError ? " error" : ""}`}
          role="status"
          title={statusMessage ?? undefined}
        >
          {statusMessage}
        </span>
        <button
          type="button"
          className="status-action"
          onClick={() => void hideToTray()}
          title="Closing the window keeps the agent running in the tray."
        >
          Hide to tray
        </button>
      </footer>

      {confirmAction ? (
        <div
          className="modal-backdrop"
          role="presentation"
          onClick={() => {
            if (!busy) setConfirmAction(null);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="confirm-heading"
            onClick={(event) => event.stopPropagation()}
          >
            <h2 id="confirm-heading">{confirmAction.title}</h2>
            <p className="muted">{confirmAction.body}</p>
            <div className="row">
              <button
                type="button"
                className="primary"
                autoFocus
                disabled={busy}
                onClick={() => {
                  const { run } = confirmAction;
                  setConfirmAction(null);
                  run();
                }}
              >
                {confirmAction.label}
              </button>
              <button type="button" onClick={() => setConfirmAction(null)} disabled={busy}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {stopOpen ? (
        <div className="modal-backdrop" role="presentation" onClick={cancelStop}>
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="stop-heading"
            onClick={(event) => event.stopPropagation()}
          >
            <h2 id="stop-heading">Stop tracking</h2>
            <p className="muted">
              {clock(timer?.elapsedSeconds ?? 0)} on{" "}
              {trackedTask ? `${trackedTask.key} · ${trackedTask.title}` : "no task"}
              {timer && timer.idleLoggedSeconds > 0
                ? ` · ${clock(timer.idleLoggedSeconds)} idle logged separately`
                : ""}
            </p>
            {timer && timer.idleSegments.length > 0 ? (
              <ul className="idle-segments">
                {timer.idleSegments.map((segment, index) => (
                  <li key={`${segment.startedAt}-${index}`}>
                    {clock(segment.idleSeconds)} idle · IDLE at {idleStart(segment.startedAt)}
                  </li>
                ))}
              </ul>
            ) : null}
            <label>
              What did you work on? (optional)
              <textarea
                value={stopComment}
                onChange={(event) => setStopComment(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Escape") cancelStop();
                  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
                    void timerAction("stop", stopComment, stopMove);
                  }
                }}
                maxLength={2000}
                rows={3}
                autoFocus
                placeholder="Saved as the comment of this time entry."
              />
            </label>
            {trackedTask && stopNextStatus ? (
              <div className="status-step">
                <span className="muted">Task status</span>
                <div className="status-line">
                  <button
                    type="button"
                    className={`status-move${moveOnStop ? " active" : ""}`}
                    aria-pressed={moveOnStop}
                    onClick={() => setMoveOnStop((value) => !value)}
                    disabled={busy}
                    title={`Move the task to ${statusLabel(stopNextStatus)} when you stop`}
                  >
                    {statusLabel(trackedTask.status)}
                    <span aria-hidden="true">→</span>
                    {statusLabel(stopNextStatus)}
                  </button>
                  <span className="status-hint">
                    {moveOnStop ? "Will move when you stop." : "Click to move when you stop."}
                  </span>
                </div>
              </div>
            ) : null}
            <div className="row">
              <button
                type="button"
                className="primary"
                onClick={() => void timerAction("stop", stopComment, stopMove)}
                disabled={busy}
              >
                Stop and queue
              </button>
              <button type="button" onClick={cancelStop} disabled={busy}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {startConfirm ? (
        <div
          className="modal-backdrop"
          role="presentation"
          onClick={() => {
            if (!busy) setStartConfirm(null);
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="start-heading"
            onClick={(event) => event.stopPropagation()}
          >
            <h2 id="start-heading">Start this task?</h2>
            <p className="muted">
              {startConfirm.key} · {startConfirm.title}
            </p>
            <p>
              This task is {startConfirm.status === "DONE" ? "Done" : "In review"}. Starting the
              timer will move it to <strong>In progress</strong>.
            </p>
            <div className="row">
              <button
                type="button"
                className="primary"
                autoFocus
                onClick={() => {
                  setStartConfirm(null);
                  void timerAction("start");
                }}
                disabled={busy}
              >
                Start and move to In progress
              </button>
              <button type="button" onClick={() => setStartConfirm(null)} disabled={busy}>
                Cancel
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </main>
  );
}
