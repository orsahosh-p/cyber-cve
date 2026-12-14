# PyInstaller build of cyber-cve.app (run desktop/build.sh, not this file directly)
from pathlib import Path

from PyInstaller.utils.hooks import collect_all

ROOT = Path(SPECPATH).parent
DESKTOP = ROOT / "desktop"

datas = [
    (str(DESKTOP / "ui"), "desktop/ui"),
    (str(ROOT / "engine" / "knowledge"), "engine/knowledge"),
    (str(ROOT / "data" / "knowledge" / "examples.jsonl"), "data/knowledge"),
    (str(ROOT / "data" / "knowledge" / "embeddings.npy"), "data/knowledge"),
    # build.sh copies the real files here under their own names (desktop/models may hold links to Ollama's store)
    (str(DESKTOP / "build" / "models"), "models"),
]
binaries = []
hiddenimports = ["webview.platforms.cocoa"]

for package in ("llama_cpp", "webview"):
    d, b, h = collect_all(package)
    datas += d
    binaries += b
    hiddenimports += h

a = Analysis(
    [str(DESKTOP / "app.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["fastapi", "starlette", "uvicorn", "sqlalchemy", "alembic", "psycopg", "stripe", "pytest",
              "tkinter", "matplotlib", "IPython", "webview.platforms.qt", "webview.platforms.gtk"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="cyber-cve", console=False,
          target_arch="arm64", codesign_identity=None)

coll = COLLECT(exe, a.binaries, a.datas, name="cyber-cve")

app = BUNDLE(
    coll,
    name="cyber-cve.app",
    icon=str(DESKTOP / "build" / "cyber-cve.icns"),
    bundle_identifier="dev.cybercve.desktop",
    version="0.1.0",
    info_plist={
        "CFBundleName": "cyber-cve",
        "CFBundleDisplayName": "cyber/cve",
        "CFBundleShortVersionString": "0.1.0",
        "LSMinimumSystemVersion": "13.0",
        "LSApplicationCategoryType": "public.app-category.developer-tools",
        "NSHighResolutionCapable": True,
        "NSHumanReadableCopyright": "cyber/cve, runs locally",
        # right-click "Extract with cyber/cve" in every app with selected text, ⌘⇧E
        "NSServices": [{
            "NSMenuItem": {"default": "Extract with cyber/cve"},
            "NSMessage": "extractText",
            "NSPortName": "cyber-cve",
            "NSSendTypes": ["NSStringPboardType", "public.utf8-plain-text"],
            "NSKeyEquivalent": {"default": "E"},
            "NSRequiredContext": {},
        }],
    },
)
