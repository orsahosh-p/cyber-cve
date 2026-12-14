# cyber/cve for MacBook: plan

An ordinary Mac application for MacBooks with Apple silicon (M1 from 2020 and the late-2021 M1 Pro/Max through the
MacBook Neo): install it from a `.dmg`, open it, paste a CVE description, or select
text anywhere and choose **Extract with cyber/cve** from the right-click menu. **No registration, no sign-in, no
account**, and it runs entirely on the Mac: the model, the example index and the CVE base are inside the app, and it
makes no network connections. It handles one description at a time. Batches (hundreds or thousands of CVEs) stay on
the hosted service as part of Pro.

**Status:** a first working version (MVP) is in `desktop/` (see `desktop/README.md`): the window, one extraction at a
time with the model inside the app, the right-click Service, Recent, copy JSON / vector, PDF, local CVE lookup.
Measured on a MacBook Neo: 15–30 s per description, 1.9 GB of memory. Not done yet: Developer ID signing and
notarization, the App Sandbox, settings, unloading the model when idle, faster prompts.

## Target

Every MacBook with Apple silicon, from the first M1 models to the MacBook Neo:

| MacBook | Chip | Memory | Expected time per description* |
|---|---|---|---|
| MacBook Air / Pro 13" (late 2020) | M1 | 8–16 GB | 3–5 s |
| MacBook Pro 14" / 16" (late 2021) | M1 Pro / M1 Max | 16–64 GB | 2–3 s |
| MacBook Air / Pro (2022–2025) | M2, M3, M4, M5 | 8–32 GB and more | 1.5–3 s |
| MacBook Neo (2026) | A18 Pro, 5-core GPU | 8 GB | 3–5 s |

\* Estimates for `qwen3:1.7b` on the GPU (Metal), to be measured in step 1 on the oldest and smallest machines.

- **One build for all of them:** they are all `arm64` with Metal, so one `cyber-cve.app` runs on every model.
- **System:** macOS 13 Ventura or later (every M1 MacBook can run it; the Neo ships with a newer macOS).
- **8 GB is the design minimum:** the MacBook Neo and base M1/M2 models have 8 GB of memory that cannot be upgraded.
  The app needs about 2 GB while extracting (model ≈1.1 GB, embeddings ≈0.15 GB, index ≈0.1 GB, window and
  Python), so it fits next to a browser and Mail.
- **Disk:** about 2 GB, fine on a 256 GB MacBook Neo.
- **Intel MacBooks are left out:** 3–5 times slower on this model, no Metal acceleration for it, and no longer
  sold.

## How it is used

**From the window.** Open cyber/cve from Launchpad or the Dock. There is no login screen; it goes straight to the
main window:

```
┌─ ● ● ●  cyber/cve ────────────────────────────────────────────────────────┐
│ Recent              │  Paste a CVE description or a CVE ID                │
│ ─────────────────── │  ┌───────────────────────────────────────────────┐  │
│ CVE-2021-44228  10.0│  │ SQL injection in the login form of Acme       │  │
│ SQL injection…   9.8│  │ Portal before 4.2.1 allows remote attackers…  │  │
│ Buffer overflow… 7.5│  └───────────────────────────────────────────────┘  │
│                     │  [Paste & extract  ⌘⇧V]          [Extract  ⌘↵]      │
│                     │                                                     │
│                     │  9.8 CRITICAL      CWE-89  SQL Injection            │
│                     │  Vendor acme · Product portal · Version < 4.2.1     │
│                     │  AV N · AC L · PR N · UI N · S U · C H · I H · A H  │
│                     │  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H       │
│                     │                                                     │
│ [Clear history]     │  [Copy JSON] [Copy vector] [Save PDF]   2.6 s · local│
└───────────────────────────────────────────────────────────────────────────┘
```

**From any app (right-click).** Select a description in Safari, Chrome, Mail, Preview (PDF), Notes, Terminal,
Slack… → right-click → **Extract with cyber/cve**. The app comes to the front with the text in the field and the
extraction running. The same item has a keyboard shortcut, **⌘⇧E**, so selecting text and pressing it is enough.

This is a standard macOS **Service**: the app declares it in its `Info.plist` (`NSServices`, accepts text), and
macOS adds the item to the right-click menu of every app with selectable text. It needs no Accessibility permission,
no browser extension and no background helper.

**A CVE ID** (`CVE-2021-44228`) is looked up in the local CVE base that ships with the app: the 68 791 CVEs of the
example index, with their descriptions and NVD values. The app extracts from that description and marks where the
model and the NVD agree, all offline. An ID that is not in the local base gets a short message: "not in the local
base, paste the description instead".

## No registration

- No login page, no e-mail, no password, no 2FA, no API keys, no licence key.
- No plans or quotas: one description at a time is the only limit.
- All data belongs to the person at the Mac: Recent is kept in `~/Library/Application Support/cyber-cve/` and can be
  cleared with one button; moving the app to the Bin and that folder removes everything.

## Fully local

| What | Where it comes from | Network |
|---|---|---|
| Model `qwen3:1.7b` (GGUF, ≈1.1 GB) | inside `cyber-cve.app` | none |
| Embeddings `nomic-embed-text` (GGUF, ≈140 MB) | inside `cyber-cve.app` | none |
| Example index + CVE base (`examples.jsonl` + `embeddings.npy`, ≈150 MB) | inside `cyber-cve.app` | none |
| CWE names, CVSS calculation, PDF | the shared `engine/` code | none |
| Recent results | `recent.json` in Application Support (last 100) | none |
| New versions | the user downloads a new `.dmg` | done by the user, not the app |

- **No outbound connections at all:** no NVD calls, no update checks, no telemetry, no crash reports.
- **No local server or port:** the window talks to Python directly (pywebview's JS bridge on WKWebView) and the model
  runs inside the app's own process (`llama-cpp-python` with Metal), so other programs have nothing to connect to.
- **Enforced by macOS:** the app runs in the App Sandbox without the `com.apple.security.network.client`
  entitlement, so the system itself blocks any connection. A test in CI runs the app with sockets disabled and
  checks that every feature still works.
- **Works offline and on an air-gapped Mac:** copy the `.dmg` on a USB stick and install it there.

## Scope

| In the app | Only on the hosted service |
|---|---|
| One description or one CVE ID at a time | Batch jobs (CSV/TXT, up to 1000 CVEs) |
| Right-click "Extract with cyber/cve" and ⌘⇧E in every app | Pro plan, billing |
| Result card: 10 fields, CWE, CVSS score and vector | Accounts, e-mail, 2FA, API keys |
| Copy JSON / vector, save a PDF report | Server-side chat history, admin, analytics |
| Recent results (last 100), clear history | Live NVD lookup of new CVEs |
| CVE ID lookup in the local base | |

## Can it be done?

Yes. The app needs no web server, sign-in or database; it calls the extraction code directly.

| Part | On the server | In the Mac app |
|---|---|---|
| Window and page | FastAPI serves `index.html` | pywebview (WKWebView) opens one local page in the site's style |
| Page ↔ Python | HTTP + session cookie | pywebview JS bridge, no port |
| Right-click | — | `NSServices` in `Info.plist` + a PyObjC service provider |
| Model and embeddings | Ollama over HTTP | `llama-cpp-python` with Metal in the process, same weights as GGUF files |
| Answer format | Ollama `format` = JSON schema | llama.cpp grammar from the same JSON schema |
| Extraction | `LLMService.process()` behind FastAPI | `LLMService.process()` called directly |
| CVE ID lookup | `CveService` → NVD API | lookup by `cve_id` in `examples.jsonl` |
| CVSS score, CWE names, PDF | `report_service` | the same code |
| Packaging | Docker | `py2app` → `cyber-cve.app` → `.dmg` |

The one change in shared code is a small **model backend** interface in `LLMService` with two implementations:
`OllamaBackend` (server, as today) and `LlamaCppBackend` (Mac app). The extraction logic, prompts, voting and CVSS
rules stay in one place.

## Shape

```
cyber-cve.app
└── Contents/
    ├── Info.plist ................ NSServices: "Extract with cyber/cve" (text), ⌘⇧E
    ├── MacOS/cyber-cve ........... Python launcher (py2app)
    └── Resources/
        ├── ui/ ................... index.html, app.js, style.css (the site's look)
        ├── models/ ............... qwen3-1.7b.gguf, nomic-embed-text.gguf
        ├── knowledge/ ............ examples.jsonl, embeddings.npy
        └── lib/ .................. engine/ (shared) + desktop/ (window, bridge, service provider)
```

## Rules

1. **One description at a time.** While an extraction runs, the Extract button is disabled and shows the progress.
   Text from the right-click menu replaces the field and waits until the running extraction is done.
2. **Length limit as on the server** (4 000 characters), shown as a counter under the field. Longer selections or
   text that does not look like a vulnerability description open with a hint instead of running.
3. **Nothing leaves the Mac**, see "Fully local".

The code is on the user's Mac, so someone could still script it. That is acceptable: locally it is no faster than the
hosted service, and batch is a feature of the service, not something to unlock.

## First start

1. A short welcome screen (no sign-up): what the app does, that it works offline, and how to use the right-click item
   and ⌘⇧E (with a picture).
2. Load the model once to warm it up (3–5 s on Apple silicon), no downloads.
3. A sample description is filled in, ready for the first Extract.

## Settings (cyber/cve → Settings…, ⌘,)

Appearance (light / dark / system) · CWE candidates on/off · "copy JSON automatically after extraction" ·
how many Recent results to keep · Clear history. The right-click shortcut can be changed in System Settings →
Keyboard → Keyboard Shortcuts → Services, like any Service.

## Distribution

| Option | What the user sees | Needs |
|---|---|---|
| **`.dmg`, signed and notarized** (recommended) | opens without warnings | Apple Developer ID ($99 / year) |
| `.dmg`, unsigned | first open: right-click → Open, confirm once | nothing; fine for own use and a demo |
| Mac App Store (later) | install from the Store | the same Developer account; the sandbox without network already fits its rules |

The `.dmg` is about 1.5 GB, everything inside. Each release lists a SHA-256 checksum on the download page. "About"
shows the app version and the date of its CVE base.

## Work, in order

| Step | What | Estimate |
|---|---|---|
| 1 | Model backend interface in `LLMService`; `LlamaCppBackend` (Metal) with JSON-schema grammar and embeddings; check the accuracy matches Ollama on the evaluation set | 2 days |
| 2 | `desktop/core.py`: text or CVE ID (local lookup) → result, using `engine/` without FastAPI; `recent.json` | 1 day |
| 3 | Window: input, Paste & extract, result card, Recent list, copy buttons, save-PDF dialog, ⌘ shortcuts, menu bar | 2 days |
| 4 | Right-click Service: `NSServices`, the PyObjC provider, handing the text to the open window, ⌘⇧E | 1 day |
| 5 | First start, settings, App Sandbox without network, the no-socket test | 1 day |
| 6 | `py2app` build with models inside, signing, notarization, `.dmg`, a download page on the site | 1.5 days |

About **1.5 weeks** for one developer to a signed first release. Windows, Linux and the browser extension are not
needed: on the Mac the Service already covers browsers and every other app.

## Risks

- **Large app (≈1.5 GB):** the price of working offline. A "lite" build without the model could use an Ollama the
  user already has, still without internet.
- **Same answers as the server:** llama.cpp and Ollama use the same GGUF weights, but sampling and grammar differ
  slightly; step 1 runs the evaluation set on both and must reach the same accuracy (82%) before release.
- **8 GB MacBooks (Neo, base M1/M2):** the model and the index take about 2 GB of memory; fine, but the app frees
  the model after 10 minutes without use and reloads it (≈2 s) on the next extraction, so it does not hold memory
  in the background.
- **Test machines:** release checks run on an M1 (oldest chip) and a MacBook Neo (8 GB, 5-core GPU, lowest memory
  bandwidth); if those meet the times above, newer MacBooks will too.
- **Service not showing at once:** macOS sometimes needs a log-out or `/System/Library/CoreServices/pbs -update`
  after the first install; the welcome screen runs the refresh itself.
- **The local CVE base ages:** new CVEs are not in it until the next release; the app says when an ID is missing.
