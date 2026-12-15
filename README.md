# pxd Crash Analyzer

Finds out why a PC blue-screens. It lists every blue screen with its date, stop code (name, number and what it means in plain English) and parameters, works out **the driver that caused it**, and ends with a verdict per culprit: "update or remove `rtwlane601.sys` from Realtek", "this is Windows' own driver, test the RAM", "the hardware reported this itself". Like BlueScreenView or WhoCrashed, without WinDbg or symbol downloads.

<p align="center">
  <img src="docs/screenshots/verdicts.png" width="760" alt="pxd Crash Analyzer under the dark pxd title bar: tiles with 7 blue screens, 4 live kernel events, 3 unexpected shutdowns and the main suspect rtwlane601.sys, then verdict cards: rtwlane601.sys from Realtek as a repeat offender found at the crash address, the NVIDIA graphics driver behind a blue screen and four graphics resets, and a Contoso filter driver found on the stack">
</p>

## Features

- **Every blue screen**, newest first, from all the places Windows records them, merged into one entry per crash:
  - **minidumps** in `C:\Windows\Minidump` and `C:\Windows\MEMORY.DMP`,
  - the **System log**: the BugCheck event (1001, WER-SystemErrorReporting) and **Kernel-Power 41**,
  - **Windows Error Reporting**: blue-screen and live-kernel-event reports (the Application log and the `ReportArchive` / `ReportQueue` folders).
- **The driver behind each crash**, read from the minidump itself: the stop code's crash-address parameter (for example parameter 4 of `DRIVER_IRQL_NOT_LESS_OR_EQUAL`), then the crashing thread's instruction pointer, then its stack, matched against the address ranges of the drivers that were loaded. Each answer says **how sure** it is: *crash address*, *likely* (on the stack, or named by Windows Error Reporting) or *best guess*. When nothing points at a driver it says so, and why.
- **Verdicts per culprit**, with **repeat offenders** grouped and listed first: what the driver is, who makes it, its version and file date on this PC, and what to do (newest driver from the maker's site, a clean graphics-driver install, uninstall the program that brought it).
- **Microsoft drivers are called out**: `ntoskrnl.exe`, `tcpip.sys`, `dxgkrnl.sys` and friends are rarely the real cause, so the verdict points at what usually is (RAM, network, storage or graphics drivers, the BIOS).
- **Hardware errors** (`WHEA_UNCORRECTABLE_ERROR`, machine checks) get a hardware verdict, not a driver one.
- **Live kernel events**: graphics resets (`VIDEO_TDR_TIMEOUT_DETECTED`, `VIDEO_ENGINE_TIMEOUT_DETECTED`) and other dumps Windows saved without crashing.
- **Unexpected shutdowns**: restarts without a blue screen, and whether the power button was held.
- **83 stop codes** explained in plain English, with names for the parameters of the common ones.
- **Drivers page**: every driver in the minidumps, with maker, version, file date and how often it was blamed.
- **Works without administrator rights** with what Windows lets a normal user read (the event logs and WER folder names), says clearly what needs admin, and offers **Restart as administrator** to read the minidumps.
- **Copy report** / **Save report** as plain text, for a ticket or a forum post.
- **Read-only:** it changes nothing on the PC.
- **Send feedback** from the sidebar: report a problem, ask a question or suggest an idea without leaving the app. You get a ticket number and a page to follow it, plus an answer by email if you leave an address. Diagnostic info (app version, system, whether it runs as administrator, and its settings) is included only if you leave it ticked, and you can read it first.
- **pxd standard:** dark pxd title bar, remembers its window, one copy at a time, installed and kept up to date by **[pxd Toolkit](https://github.com/pxdtek/pxdToolkit)**.

| A crash found on the stack | Graphics resets |
| --- | --- |
| <img src="docs/screenshots/stack-culprit.png" width="420" alt="The blue screens list with a SYSTEM_SERVICE_EXCEPTION selected: caused by ctxguard.sys (likely), found on the crashing thread's stack, its maker, version and file date, the parameters with the crash address inside ntoskrnl.exe, and the records it came from"> | <img src="docs/screenshots/live-events.png" width="420" alt="Live kernel events: four graphics timeouts, each blamed on nvlddmkm.sys as named by Windows Error Reporting"> |
| **Drivers** | **Without administrator rights** |
| <img src="docs/screenshots/drivers.png" width="420" alt="Every driver from the minidumps with how many dumps it was in, how often it was blamed, its maker, version and file date"> | <img src="docs/screenshots/not-admin.png" width="420" alt="A notice that only the event logs were read, with a Restart as administrator button"> |

## PowerShell edition (nothing to install)

```powershell
irm pxdtek.com/ca | iex
```

A console version in [cli/pxdCrashAnalyzer.ps1](cli/pxdCrashAnalyzer.ps1) that runs in memory on any PC, in Windows PowerShell 5.1 and PowerShell 7; it's written to work when run as SYSTEM too (remote-support consoles). It's also in the pxd Toolkit console (`irm pxdtek.com/tk | iex`). It reads the same records with the same rules, prints the verdicts and the crash list in colour, opens any crash by number, lists the drivers (D) and restarts itself as administrator (A). Nothing is saved unless you save a report (S).

With parameters:

```powershell
& ([scriptblock]::Create((irm pxdtek.com/ca))) -Report C:\Temp\crashes.txt   # write the analysis to a file and exit
& ([scriptblock]::Create((irm pxdtek.com/ca))) -List                         # print it and exit
& ([scriptblock]::Create((irm pxdtek.com/ca))) -Dump D:\dumps\a.dmp -DumpsOnly   # read dumps copied from another PC
```

## How the driver is found

A minidump starts with a `PAGEDU64` header that holds the stop code, its four parameters and the time. After it, a *triage* block holds the list of loaded drivers (name, load address, size), the crashing thread's saved context and a copy of its stack. pxd Crash Analyzer reads those directly and:

1. takes the parameter the stop code puts the crash address in (parameter 4 for `0xA`/`0xD1`, 2 for `0x1E`/`0x3B`/`0x7E`, 3 for `0x50`, 2 for `0x116`) and looks up the driver at that address: **crash address**;
2. otherwise the driver the crashing thread was running in, or the first driver on its stack that isn't part of Windows: **likely**;
3. otherwise, for graphics stop codes, the graphics driver that was loaded, or the first Windows driver on the stack: **best guess**.

Without a readable minidump it uses the driver Windows Error Reporting named (its bucket, such as `IMAGE_nvlddmkm.sys`), and for graphics resets the graphics driver installed on the PC. It never makes up a culprit: if none of that applies, the crash shows "driver not known" with the reason (no admin, no minidump saved, only a full memory dump).

Limits, honestly: this is not a debugger. Without symbols it can't walk the stack frame by frame, so a stack hit can be a stale value (that's why it's *likely*, not *certain*). Full and kernel memory dumps (`MEMORY.DMP`) only have their header read (stop code and parameters); their driver list needs kernel memory to be walked. User-mode dumps (`MDMP`) are recognised and skipped. 32-bit dumps give the stop code only.

## Supported systems

| System | Status | Notes |
| --- | --- | --- |
| Windows 11, x64 | **Tested** | |
| Windows 10, x64 | Should work, untested | Same dump format and event logs. |
| Windows Server 2016 and later | Should work, untested | |

## Install

- **With [pxd Toolkit](https://github.com/pxdtek/pxdToolkit)** (recommended): pick pxd Crash Analyzer and press Install. The Toolkit keeps it up to date.
- **By hand:** download `pxdCrashAnalyzer-<version>-win-x64.zip` from [Releases](https://github.com/pxdtek/pxdCrashAnalyzer/releases), unzip it anywhere and run `pxdCrashAnalyzer.exe`. It needs the [.NET 10 Runtime](https://dotnet.microsoft.com/download/dotnet/10.0).

The app opens as the user; reading the minidumps needs administrator rights, which **Restart as administrator** asks for. Each time it starts, it checks for a newer release (at pxdtek.com, or GitHub when pxdtek.com can't be reached) and installs it into its own folder before opening; it just opens when offline. Set `PXD_NO_UPDATE=1` to turn that off. Window placement is kept in `%APPDATA%\pxdCrashAnalyzer`.

`pxdCrashAnalyzer.exe --report crashes.txt [--dump file.dmp ...]` writes the analysis as text without opening a window.

## Build and test

```powershell
dotnet build -c Release
# the exe's icon (optional; a fresh clone builds without it)
bin\Release\net10.0-windows\pxdCrashAnalyzer.exe --write-icon Assets\pxdCrashAnalyzer.ico
```

Checks: `pxdCrashAnalyzer.exe --self-test <folder>` builds small synthetic minidumps and checks the parser on them (header, stop code, parameters, time, driver list, context and stack; the culprit by crash address, by stack and as a best guess; full, 32-bit, user-mode, cut-off and garbage files), the event and WER readers on canned records, merging and the verdicts. It then reads this PC's crash records read-only (`this-pc.txt`), renders the window to PNGs off-screen on the headless platform (nothing appears on screen) and checks window placement, single instance and updating. The synthetic dumps are left in `<folder>\dumps` so the PowerShell edition can be tested on the same files:

```powershell
powershell -NoProfile -Command "& ([scriptblock]::Create([IO.File]::ReadAllText('cli\pxdCrashAnalyzer.ps1'))) -DumpsOnly -Dump <folder>\dumps\wifi-d1.dmp,<folder>\dumps\guard-3b.dmp -Report out.txt"
```

Add `--sample` to the self-test for the made-up crash history used in the screenshots (`<folder>\screenshots`).
