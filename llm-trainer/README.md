# llm-trainer

Fine-tune a model from a web page. The page and its API run as a Wasm component in an SEV-SNP guest, like
eyesoff-ai. Training runs on a GPU the host lends from its inference engine for the length of a job.

**Status: candidate (2026-12-18).** It supports one model family (run27, `qwen4exp`) and one method (masked SFT).
It has been tested end to end on one host (warden-host); see "Tested" below.

## How it works

```
browser ──https (attested, key-pinned: enclave local connect, 127.0.0.1:8310)──▶ guest: llm_trainer.wasm
                                                                                   │ wasi:http outgoing,
                                                                                   │ --forward trainer:80
                                                                                   ▼
                                              host: host/trainer_host.py (127.0.0.1:18800)
                                                1. packs the chats with the model's tokenizer (qd mkchat)
                                                2. borrows the card: stops the engine copy on it
                                                3. trains: agFT pt_q4x/train_pt.py, reply-only cross-entropy
                                                4. gives the card back: starts the copy again from the
                                                   engine's own launch record (meta.json plainLaunch)
```

**Plain mode.** The host sees the training data and the weights. The page says so before anything is sent. The guest
has no GPU, so this is the same trade-off as eyesoff-ai with Shield off.

**The borrowed card.** On warden-host this is the Tesla PG500-216 (`GPU-1397d8cd…`, nvidia-smi index 1, Vulkan2), which
normally runs eyesoff-ai's plain copy 1. Name cards by UUID: nvidia-smi, CUDA (PCI order) and Vulkan number them differently.
While a job runs, the engine keeps serving: with Shield on nothing changes, and with Shield off plain copy 2 and the
RTX 3070 Ti overflow copy serve (the guest skips a copy that does not answer). The card is given back after every
job, whether it finished, failed or was stopped. A daemon that restarts mid-job gives the card back first. "Given
back" means the copy's port accepts again.

**Precision per card.** bf16 from compute capability 8.0 (Ampere and newer). FP32 on Volta, because the trainer has
no fp16 loss scaling.

## Training data

JSONL, one chat a line: `{"messages": [{"role": "...", "content": "..."}, ...]}`. Loss is on assistant replies only.
Any other role, including the `input` turn of the SecAlign data, is context and is not trained on. The SecAlign SFT
file `/mnt/usb/nn2code/datasets/meta/SecAlign-qwen4-regen/train/sft_messages.jsonl` is in this format.

## Run it locally

```bash
cargo build --release --target wasm32-wasip2          # toolchain pinned in rust-toolchain.toml, as eyesoff-ai
cp systemd/*.service ~/.config/systemd/user/ && systemctl --user daemon-reload
systemctl --user enable --now llm-trainer-host.service llm-trainer.service llm-trainer-connect.service
# page: http://127.0.0.1:8310
```

The daemon reads `~/.config/llm-trainer/host.json`:

```json
{
  "listen": "127.0.0.1:18800",
  "work_dir": "/vm/nn2code/llm-trainer/jobs-root",
  "models": { "run27": "/vm/nn2code/spill/eyesoff35/guest/run27-src/run27_last.gguf" },
  "trainer": { "python": "/vm/nn2code/spill/agFT/pt_v100/venv/bin/python", "script": "/vm/nn2code/spill/agFT/pt_q4x/train_pt.py" },
  "packer": "/home/steven/Projects/nn2code/scale/distill/qd/target/release/qd",
  "gpu": { "uuid": "GPU-1397d8cd-27ae-e1a6-a7ed-e485e7ca002c", "engine_meta": "~/.local/state/enclave/run/eyesoff-ai/meta.json", "free_mib": 1500 },
  "limits": { "max_upload_mb": 512, "mem_gb": 48, "max_steps": 20000 }
}
```

The trainer itself (agFT's PyTorch `pt_q4x`) and the packer (`qd`) belong to nn2code and are not vendored here.

## Benchmarks between runs

With an `eval` section in host.json, every job benchmarks its checkpoint while it still holds the card. A
benchmark-only job (`"eval_only": true`, optionally `"from_job"`) does the same for an existing model. Results go into
the job and one line per model goes into `work_dir/table.tsv`. The page shows them side by side.

```json
"eval": {
  "regress": "/vm/nn2code/spill/agFT/bin/fastscreen_battery.sh",
  "regress_root": "/home/steven/Projects/nn2code",
  "regress_env": { "GPU": "1", "REGRESS_SET": "subset", "LLAMA_SERVER": "/vm/nn2code/llama-build-new-vk/bin/llama-server" },
  "security": "/mnt/usb/nn2code/datasets/meta/SecAlign-qwen4-regen/_scripts/eval_security.py",
  "server": "/vm/nn2code/llama-build-new-cuda2/bin/llama-server"
}
```

- `regress` is nn2code's regression subset (MultiPL-E ×5, GSM8K, ARC e/c, NQ, TriviaQA, IFEval, HumanEval+, MBPP+). It
  needs a llama.cpp build that knows `qwen4exp`. The `llama-build-v100-vk` build dies with SIGFPE on run27, so
  `LLAMA_SERVER` points at `llama-build-new-vk`. `tools/regress/run_vk2.sh` hard-codes the old build; the agFT copy
  reads `LLAMA_SERVER`.
- `GPU` is the harness's card number: Vulkan(GPU+1) and CUDA index GPU in PCI order. On warden-host `1` is the lent card;
  `0` is the V100-PCIE that serves eyesoff (the first benchmarks ran there by mistake).
- `security` is the SecAlign held-out prompt-injection suite. It reports the attack success rate, strict and loose.
- The daemon reads `eval` again for every run, so changing it needs no restart.

**Daemon restarts.** A job that never got the card (queued or packing) is queued again. A job that was giving the
card back is marked done. A job that was training or benchmarking fails, after the card is given back.

**Long rows.** `seq` goes up to 8192 with `"grad_ckpt": true` (activation checkpointing), so a long program trains as
one row. On the PG500 in FP32 that used 14.9 GB at about 2,200 tokens/s, against about 4,670 at seq 1024. Held-out
chats that fill less than one row (32 short chats at 8192) leave the job without a held-out curve instead of failing it.

## API (passed through to the daemon)

| Method | Path | |
|---|---|---|
| GET | `/api/health` | card, compute capability and memory; the engine copy that lends it; active jobs |
| GET | `/api/models` | the models a job may start from |
| GET | `/api/jobs` | all jobs, newest first |
| POST | `/api/jobs` | `{"model", "name", "data": "<JSONL>", "config": {steps, lr, min_lr, warmup, sched, batch, seq, grad_ckpt, tokens_per_step, held, eval_every, ckpt_every, wd, clip, seed}}` |
| GET | `/api/jobs/<id>` | state, settings, every logged step (train and held-out cross-entropy, lr, tok/s), log tail |
| POST | `/api/jobs/<id>/stop` | stop a queued or running job (the card is still given back) |
| GET | `/api/jobs/<id>/checkpoint` | the trained GGUF, streamed through the guest |

## Tested (warden-host, 2026-12-18)

- A job submitted through the guest: 2,000 SecAlign chats (64 rows held out) packed into 886 rows of 1,025 tokens.
  It trained 30 steps in about 3.8 min on the V100 in FP32 at about 4,670 tokens/s. Held-out cross-entropy went
  2.928 → 2.785 → 2.759 → 2.748 (steps 1, 10, 20, 30). The card came back in 2 min.
- The 1.23 GB checkpoint downloaded through the guest in 2.1 s, byte-identical to the host's copy. It loads and runs
  in llama.cpp 1.1.1 (`qwen4exp`).

## Next

- DPO (SecAlign++): a pairwise loss against a frozen reference model, in the trainer.
- More models: a model registry from the engine's volumes instead of one configured path.
- Choose the card at job time from the engine's load (borrow an idle card), instead of one fixed card.
