#!/bin/bash
# Starts the llm-trainer guest locally (run by llm-trainer.service). The trainer daemon (llm-trainer-host.service)
# runs beside it on the host; the attested proxy on 127.0.0.1:8310 is llm-trainer-connect.service.
#   LLM_TRAINER_ENCLAVE  enclave checkout with the local-run CLI (default ~/.cache/enclave-local-run)
#   LLM_TRAINER_WASM     the built app (default: this folder's release build)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
enclave="${LLM_TRAINER_ENCLAVE:-$HOME/.cache/enclave-local-run}"
wasm="${LLM_TRAINER_WASM:-$here/target/wasm32-wasip2/release/llm_trainer.wasm}"
[ -f "$wasm" ] || (cd "$here" && cargo build --release --target wasm32-wasip2)
cd "$enclave"
node cli/enclave.mjs local stop llm-trainer || true
exec node cli/enclave.mjs run "$wasm" --name llm-trainer --mem 2048 --vcpus 2 --forward "trainer:80=127.0.0.1:18800" -d
