# neatsprint-desktop

NeatSprint desktop agent — the primary work surface for tracking time and capturing
privacy-controlled screenshots.

> **Status**: planned for milestone **M3**. This repository contains scaffold notes only.

## Planned stack

| Component | Choice |
| :--- | :--- |
| Shell | Tauri v2 (Rust core + React/TypeScript UI) |
| Local database | SQLite via SQLCipher (AES-256) |
| Key storage | OS keychain / TPM where available |
| Capture | OS APIs, multi-monitor and DPI aware |
| Updates | Signed Ed25519 update manifest |
| Platforms | Windows 10/11 first, macOS next, Linux best-effort |

## Planned responsibilities

- Tray-first timer: start/stop/switch, idle detection, crash-safe resume.
- Randomised screenshots only while a timer runs; local encrypted queue.
- Review tray with countdown, preview, permanent delete.
- Offline sync with exponential backoff and no duplicates (UUIDv7 idempotency).
- Device registration and signed requests (ADR-010).
- Remote suspend/revoke/wipe commands.
- Readable local transparency log.

## Out of scope

Audio, video, camera, clipboard, keystroke content, browser history, hidden capture.

## Before starting M3

1. Read `docs/SECURITY.md` §6 and §9, `docs/ARCHITECTURE.md` §6, `docs/DEVELOPMENT_PLAN.md` M3.
2. Confirm the Windows-first platform order (Q6) and the KMS model (ADR-005).
3. Add the Rust toolchain to CI and a code-signing plan.

## Licence

AGPL-3.0-or-later.
