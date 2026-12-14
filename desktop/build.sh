#!/bin/zsh
# Builds desktop/dist/cyber-cve.app and desktop/dist/cyber-cve-<version>.dmg
# Needs: the project .venv with desktop/requirements.txt, data/knowledge/ (the example index)
# and desktop/models/*.gguf (desktop/fetch_models.sh links them from Ollama).
set -euo pipefail

cd "$(dirname "$0")/.."
PY=.venv/bin/python
VERSION=0.1.0

for f in data/knowledge/examples.jsonl data/knowledge/embeddings.npy \
         desktop/models/qwen3-1.7b.gguf desktop/models/nomic-embed-text.gguf; do
  [[ -e "$f" ]] || { echo "missing $f"; exit 1; }
done

$PY desktop/make_icon.py
rm -rf desktop/build/models && mkdir -p desktop/build/models
cp -L desktop/models/qwen3-1.7b.gguf desktop/models/nomic-embed-text.gguf desktop/build/models/
$PY -m PyInstaller --noconfirm --clean \
  --distpath desktop/dist --workpath desktop/build/pyinstaller desktop/cyber-cve.spec

APP=desktop/dist/cyber-cve.app
# ad-hoc signature so macOS runs it on this Mac; a Developer ID signature is needed to publish
codesign --force --deep --sign - "$APP"

DMG=desktop/dist/cyber-cve-$VERSION.dmg
rm -f "$DMG"
STAGE=$(mktemp -d)
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
hdiutil create -volname "cyber/cve" -srcfolder "$STAGE" -format UDZO -fs HFS+ "$DMG" >/dev/null
rm -rf "$STAGE"
shasum -a 256 "$DMG" | tee "$DMG.sha256"
du -sh "$APP" "$DMG"
