<div align="center">

<img src="Logo/Dclutr.png" alt="DCLUTR Logo" width="140" />

# DCLUTR

**Fast, accessible, privacy-first disk space analyzer, smart declutterer, and clean app uninstaller for Windows 11 (and Windows 10).**

Powered by Rust Core + WinUI 3 (.NET 9) • 100% Local & Offline (0 KB Network) • Native Fluent Design • Fully Reversible

</div>

---

## Screenshots

<div align="center">
  <img src="assets/screenshots/space-analyzer.png" alt="DCLUTR Space Analyzer — Storage Strata, Visual Breakdown, and Quick Preview Inspector" width="100%" />
</div>

| Smart Declutter | Clean Uninstaller |
| :---: | :---: |
| ![Smart Declutter](assets/screenshots/smart-declutter.png) | ![Clean Uninstaller](assets/screenshots/clean-uninstaller.png) |
| **Duplicates** | **Quarantine, Restore & Settings** |
| ![Duplicate Finder](assets/screenshots/duplicates.png) | ![Quarantine & Settings](assets/screenshots/quarantine-settings.png) |

---

## Features

- **Direct NTFS `$MFT` Space Analyzer & Fuzzy Global Search**: Reads the NTFS Master File Table directly for multi-second full-drive scans (with a fast parallel Win32 fallback), interactive Storage Strata & Visual Breakdown cards, proportional usage bars, and instant typo-tolerant Rust fuzzy search (`ext:iso`, `>100mb`, `type:dir`).
- **Smart Declutter**: Sweeps Windows Recycle Bin (all drives), `C:\Windows\Temp`, User Temp, Browser/App Caches, Crash Dumps, and Large Downloads — with an optional **All Drives** scope for secondary-drive dev caches (`node_modules`, Rust `target/`, temp folders).
- **Clean App Uninstaller**: Lists installed Win32 applications with reported sizes, detects matching `AppData` leftover folders, launches native Windows uninstallers, and safely quarantines leftovers while blocking protected OS components.
- **Hardware-Accelerated Duplicate Finder**: 3-stage pipeline (exact size → 3-point partial sample → multi-threaded Windows CNG hardware SHA-256) that skips OS folders, dev caches, NTFS hardlinks, and OneDrive cloud placeholders — with **Keep Newest Copies**, bulk Recycle/Quarantine/Permanent Delete, and visual `✓ Keeping` cues.
- **Two-Layer Reversibility & Hardcoded OS Safety**: Unconditional denylist protecting `C:\`, `C:\Windows`, `System32`, `WinSxS`, `Program Files`, etc., plus Windows Recycle Bin, a **14-Day Quarantine Vault** with One-Click Restore, and self-contained offline HTML/JSON reports with optional `<USER>` redaction.
- **Transparent Preferences**: Opt-in **Close to System Tray** (with native tray icon & Quit menu), opt-in **Start on Windows Startup**, and opt-in **Automatic Updates** checking GitHub Releases — all OFF by default.

## Supported Platforms

| Target | Support | Notes |
| :--- | :--- | :--- |
| **Windows 11 (x64)** | Primary | Native Mica backdrop, crisp PerMonitorV2 HiDPI, `Segoe Fluent Icons`. |
| **Windows 10 (1809+, x64)** | Supported | Self-contained build — no WebView2 or .NET pre-install required. |
| **ARM64** | Configured | Project supports `win-arm64`; `win-x64` is the primary release target. |

## Download & Install

Grab the latest release from **[GitHub Releases](https://github.com/Yeek-Ltd/DCLUTR/releases/latest)**:
- **`Dclutr-Setup-*-win-x64.exe`** — Standard Windows x64 installer (Start Menu + optional Desktop shortcut + uninstaller)
- **`Dclutr-Portable-*-win-x64.zip`** — Zero-install portable archive
- **`SHA256SUMS.txt`** — Cryptographic checksums for every release artifact

> **Winget** manifests for `v0.1.5` are included in [`winget/`](winget/) and prepared for submission to `microsoft/winget-pkgs` (`winget install YeekLtd.DCLUTR` once merged).

## Code Signing Policy

Free code signing is provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/) (pending onboarding / GitHub Actions CI activation).

- **Committers and reviewers**: [yeekcay](https://github.com/yeekcay) (repository maintainer & sole approver of signed release builds)
- **Build & verification**: Official Windows release binaries are intended to be built directly from this public repository via GitHub Actions with verifiable SHA-256 checksums (`SHA256SUMS.txt`).
- **Privacy guarantee**: DCLUTR runs 100% locally and offline (0 KB network traffic by default), with zero telemetry, no accounts, and strictly opt-in GitHub update checks.

## Building from Source

Prerequisites: **Rust (stable, MSVC toolchain)** and **.NET 9 SDK** on Windows x64.

```powershell
# 1. Build the native Rust engine (dclutr_core.dll)
cargo test --workspace
cargo build --release -p dclutr-ffi

# 2. Build the WinUI 3 Desktop shell
dotnet restore apps\Dclutr.Desktop\Dclutr.Desktop.csproj -r win-x64
dotnet build apps\Dclutr.Desktop\Dclutr.Desktop.csproj -c Release -p:Platform=x64 -p:RuntimeIdentifier=win-x64 --no-restore
```

The built app is output to `apps\Dclutr.Desktop\bin\x64\Release\net9.0-windows10.0.22621.0\win-x64\Dclutr.exe`.
