# neatsprint-desktop

NeatSprint desktop agent — the primary work surface for tracking time and capturing
privacy-controlled screenshots.

> **Status**: M3 complete (ADR-020). The agent ships the tray-first timer, encrypted capture
> queue, device-bound auth and the tabbed UI (Account, Track, Capture, Sync, About).

## Setup (Windows first)

Toolchain baseline:

| Component                      | Version                                                 |
| :----------------------------- | :------------------------------------------------------ |
| Rust                           | stable `x86_64-pc-windows-msvc` (+ `rustfmt`, `clippy`) |
| Visual Studio Build Tools 2022 | MSVC v143 workload + Windows 11 SDK                     |
| Node.js                        | 22 LTS (npm)                                            |
| WebView2                       | Evergreen                                               |
| SQLCipher build helpers        | NASM + Strawberry Perl (vendored OpenSSL)               |

Install steps, configuration, CI and troubleshooting live in the platform repository:
`docs/DESKTOP_AGENT_SETUP.md`. Verify a machine with:

```powershell
# from the neatsprint-platform repository root
./scripts/check-desktop-prereqs.ps1
```

## Develop

```powershell
npm install
npm run tauri dev      # Vite on :1420 plus the agent window, hot reload
npm run build          # type-check and production UI bundle
npm run lint           # ESLint
npm run format:check   # Prettier
npx tauri build --debug --no-bundle
```

Closing the window hides it to the tray; quit from the tray menu. On Windows, hiding to the tray
minimizes the window off the taskbar and syncs WebView2's visibility so restoring it never paints a
blank surface. The tray also shows and hides the window and re-focuses it when a second instance is
started.

```text
src/          React UI (TypeScript strict)
src-tauri/    Rust core: tray, IPC commands, device identity, SQLCipher store,
              timer, capture, sync, remote commands and the signed updater
```

Release builds need an updater signing key (see below); the plugin is otherwise configured.

## Debug

Full guide: `docs/DESKTOP_AGENT_DEBUG.md` in the platform repository.

```powershell
# API + web from the platform repository
docker compose up -d

# agent in dev (Vite :1420, hot reload)
npm run tauri dev

# debug binary (no installer)
npx tauri build --debug --no-bundle
$env:NEATSPRINT_API_BASE = "http://localhost:8000/api/v1"
$env:RUST_LOG = "neatsprint_agent=debug"
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = "--remote-debugging-port=9222"
& ".\src-tauri\target\debug\neatsprint-agent.exe"
```

- Demo login: `owner@acme-labs.com` / `NeatSprint!2026`; Google sign-in uses the browser flow.
- Logs: `%APPDATA%\NeatSprint\transparency.log` and `crashes.log`; Rust tracing goes to stderr.
- DevTools: connect over CDP at `http://127.0.0.1:9222` (Playwright `connectOverCDP`) and call
  `window.__TAURI_INTERNALS__.invoke("timer_status")`; see the guide for the command list.
- Local state: `%APPDATA%\NeatSprint\agent.db` (SQLCipher) and the `com.neatsprint.agent`
  credentials; the guide covers sign-out vs full reset.

## Runtime configuration

- **Release builds** default to the production TaskApp origin and ignore environment overrides:
  - `api_base`: `https://tasksapp.neatsprint.com/api/v1`
  - `web_base`: `https://tasksapp.neatsprint.com`
- **Debug/test builds** (including `npm run tauri dev`) honor `NEATSPRINT_API_BASE` and
  `NEATSPRINT_WEB_BASE` environment variables; without them the API defaults to
  `http://localhost:8000/api/v1` and no web base restriction is applied.
- **Optional administrator/installer override** (machine-level, HTTPS only): write
  `%ProgramData%\NeatSprint\agent.json` on Windows
  (`/Library/Application Support/NeatSprint/agent.json` on macOS, `/etc/neatsprint/agent.json`
  on Linux) from an elevated installer or IT tooling:

  ```json
  {
    "api_base": "https://tasksapp.neatsprint.com/api/v1",
    "web_base": "https://tasksapp.neatsprint.com"
  }
  ```

  `web_base` is derived from the `api_base` origin when omitted. Non-HTTPS, malformed or
  credential-bearing URLs are ignored and the compiled default is used. Release builds use this
  file (restart the app to apply changes); debug builds prefer environment overrides over it.
  Normal end users never need to set environment variables.

## Installers, signing and updates

```powershell
npx tauri build
# MSI:   src-tauri/target/release/bundle/msi/*.msi
# NSIS:  src-tauri/target/release/bundle/nsis/*-setup.exe
# .sig files for the signed updater
```

- **Updater keys**: `keys/updater.key` + `.pub` (git-ignored). Regenerate with
  `npx tauri signer generate -w keys/updater.key -p <password> --ci` and paste the public key into
  `tauri.conf.json` (`plugins.updater.pubkey`). Builds produce `.sig` files when
  `TAURI_SIGNING_PRIVATE_KEY` (or `..._PATH`) and `..._PASSWORD` are set.
- **Dev code-signing**: `./scripts/dev-sign.ps1 -File <artifact>` creates a self-signed
  `CN=NeatSprint Dev` certificate in `Cert:\CurrentUser\My`, exports the PFX to `keys/`, and signs
  the artifact with `signtool`. **Production code signing is deferred** by owner decision ADR-051
  (2026-12-20): Windows Authenticode and macOS Developer ID/notarisation are not yet configured
  and unsigned/development artifacts are for testing only, not official signed releases.
- **Signed resource manifest and watchdog**: `build.rs` hashes the files under
  `src-tauri/resources/` into a manifest. Set CI secret `INTEGRITY_SIGNING_KEY` (base64 32-byte
  Ed25519 seed) to sign it; the matching public key is embedded and the agent verifies the
  signature and resource hashes at startup and every five minutes in an in-process watchdog.
  Without the secret the build is a development build and reports `UNSIGNED_DEV`. This is
  best-effort defense-in-depth only: a local administrator can patch the binary or resources and
  bypass it, so it is not a tamper-proof control. The result is exposed to signed-in diagnostics
  via the `integrity_status` command.
- **macOS**: `.github/workflows/macos.yml` performs an unsigned debug build on `macos-latest`.
- **Update endpoint**: `tauri.conf.json` points at a local static server
  (`http://localhost:8080/updates/...`); point it at the release host when the update server exists.

## Stack

| Component      | Choice                                             |
| :------------- | :------------------------------------------------- |
| Shell          | Tauri v2 (Rust core + React/TypeScript UI)         |
| Local database | SQLite via SQLCipher (AES-256)                     |
| Key storage    | OS keychain / TPM where available                  |
| Capture        | OS APIs, multi-monitor and DPI aware               |
| Updates        | Signed Ed25519 update manifest                     |
| Platforms      | Windows 10/11 first, macOS next, Linux best-effort |

## Responsibilities

- Tray-first timer: start/stop/switch, idle detection, crash-safe resume.
- Randomised screenshots only while a timer runs; local encrypted queue.
- Review tray with countdown, preview, permanent delete.
- Offline sync with exponential backoff and no duplicates (UUIDv7 idempotency).
- Device registration and signed requests (ADR-010).
- Remote suspend/revoke/wipe commands, and `STOP_TIMER` from the phone (P2-T11) which stops the live timer with its idle segments intact.
- Readable local transparency log.

## Out of scope

Audio, video, camera, clipboard, keystroke content, browser history, hidden capture.

## Read first

1. Read `docs/SECURITY.md` §6 and §9, `docs/ARCHITECTURE.md` §6, `docs/DEVELOPMENT_PLAN.md` M3.
2. Confirm the Windows-first platform order (Q6) and the KMS model (ADR-005).
3. Toolchain, CI and code-signing notes: `docs/DESKTOP_AGENT_SETUP.md` in the platform repo.

## Licence

AGPL-3.0-or-later.
