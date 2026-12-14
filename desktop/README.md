# cyber/cve for the Mac

A separate desktop app: no server, no Docker, no sign-in, no network. The model (`qwen3:1.7b`), the embeddings
(`nomic-embed-text`) and the example index with 68 793 CVEs are inside `cyber-cve.app`. It extracts one description
at a time; batches stay on the hosted service.

The site is not changed by it: the app imports the shared extraction code from `engine/` as it is and answers its
two Ollama calls from the model inside the app (`local_session.py`).

## Use

- Paste a description or a CVE ID → **Extract** (⌘↵), or **Paste & extract** (⌘⇧V) straight from the clipboard.
- In any app: select text → right-click → **Extract with cyber/cve** (or ⌘⇧E).
- Result: CVSS score and vector, CWE, the 8 CVSS metrics, products; **Copy JSON**, **Copy vector**, **Save PDF**.
- A CVE ID from the local base is compared with its NVD values (✓ same, ≠ different).
- **Recent** keeps the last 100 results in `~/Library/Application Support/cyber-cve/recent.json`.

## Requirements

MacBook with Apple silicon (M1 or later, MacBook Neo), macOS 13+, 8 GB of memory, about 2 GB of disk.
On a MacBook Neo one description takes 15–30 s.

## Build

```bash
CMAKE_ARGS="-DGGML_METAL=on" .venv/bin/pip install -r desktop/requirements.txt
desktop/fetch_models.sh        # links the two GGUF models from Ollama into desktop/models
desktop/build.sh               # desktop/dist/cyber-cve.app and cyber-cve-0.1.0.dmg
```

Run from the source tree without building: `.venv/bin/python desktop/app.py`.

| File | What |
|---|---|
| `app.py` | the window (pywebview), the JS bridge, the right-click Service |
| `core.py` | one extraction at a time, local CVE lookup, Recent, PDF |
| `backend.py` | llama.cpp with Metal: the qwen3 prompt as Ollama builds it, JSON-schema grammar, embeddings |
| `local_session.py` | answers `/api/chat` and `/api/embed` of the shared code without HTTP |
| `ui/` | the page: `index.html`, `app.css`, `app.js` |
| `cyber-cve.spec`, `build.sh`, `make_icon.py` | the `.app`, the icon and the `.dmg` |

## Not in this version

Developer ID signing and notarization (the build is signed ad hoc: on another Mac the first start needs
right-click → Open), the App Sandbox without network, a settings window, unloading the model when idle.
