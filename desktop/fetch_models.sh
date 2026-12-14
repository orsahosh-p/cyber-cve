#!/bin/zsh
# Links the two GGUF models from a local Ollama into desktop/models (the build copies the real files).
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p models

blob() {
  ollama show "$1" --modelfile | awk '/^FROM /{print $2; exit}'
}

ollama pull qwen3:1.7b >/dev/null
ollama pull nomic-embed-text >/dev/null
ln -sf "$(blob qwen3:1.7b)" models/qwen3-1.7b.gguf
ln -sf "$(blob nomic-embed-text)" models/nomic-embed-text.gguf
ls -lL models
