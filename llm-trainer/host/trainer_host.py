#!/usr/bin/env python3
"""llm-trainer host side: runs fine-tuning jobs for the llm-trainer app on a card borrowed from the eyesoff-ai engine.

The app (a Wasm guest) cannot train itself: the guest has no GPU. In plain mode (like eyesoff-ai with Shield off),
it sends a job here over its `--forward trainer:80=127.0.0.1:18800`, and this daemon:

  1. packs the job's chats (ChatML messages, an `input` turn allowed) into token rows with the student's own
     tokenizer (`qd mkchat`), holding out some rows for evaluation;
  2. borrows the configured card: stops the engine copy that runs on it (the guest passes over a copy that does not
     answer, so the engine keeps serving from its other copies) and waits until the card's memory is free;
  3. trains: agFT's PyTorch trainer (`train_pt.py`), reply-only cross-entropy (masked SFT), in a capped transient
     systemd unit, precision chosen for the card (bf16 from compute capability 8.0, FP32 on Volta: the trainer has no
     fp16 loss scaling);
  4. always gives the card back: starts the engine copy again from the engine's own launch record (meta.json
     plainLaunch), whether the job finished, failed or was stopped, and on daemon start for a job left mid-borrow.

The host sees the training data and the weights: that is what plain mode means, and the app says so.

API (JSON, loopback only):
  GET  /health                      daemon and card state
  GET  /models                      the students jobs may start from
  GET  /jobs                        all jobs, newest first
  POST /jobs                        {"model": "run27", "name": "...", "data": "<jsonl: {messages:[...]} a line>",
                                     "config": {"steps": 200, "lr": 2e-5, ...}}  -> {"id": ...}
  GET  /jobs/<id>                   status, settings, every logged step (loss, ce, lr, tok/s, eval), log tail
  POST /jobs/<id>/stop              stop a queued or running job (the card is still given back)
  GET  /jobs/<id>/checkpoint        the latest student GGUF (application/octet-stream)

  python3 -I trainer_host.py [--config ~/.config/llm-trainer/host.json]
"""
import argparse, json, os, re, shutil, socket, subprocess, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULTS = {
    "listen": "127.0.0.1:18800",
    "work_dir": os.path.expanduser("~/.local/state/llm-trainer"),
    "models": {},                       # name -> student GGUF path
    "trainer": {"python": "", "script": ""},
    "packer": "",                       # qd binary (mkchat)
    "gpu": {"uuid": "", "engine_meta": "", "free_mib": 1500},
    "limits": {"max_upload_mb": 512, "mem_gb": 48, "max_steps": 20000},
    # benchmarks between runs (run_evals): the nn2code regression battery and the SecAlign security suite; empty = off
    "eval": {"regress": "", "regress_env": {}, "timeout_min": 120, "security": "", "server": "", "server_device": "",
             "security_port": 18930, "security_limit": 600},
    # distillation (a job with "distill": true): a teacher pass over rows.bin on the lent card writes the teacher's
    # top-K next-token log-probabilities over the student's vocabulary (tool: TEACHER.gguf rows.bin map out.topk), and
    # the trainer adds a KL term to them (agFT --teacher-topk / --w-topk). Empty tool = off.
    "distill": {"tool": "", "teacher": "", "map": "", "k": 32, "ubatch": 512, "timeout_min": 120, "mem_gb": 40, "env": {}, "exclude_ids": []},
}
STATES_DONE = ("done", "failed", "stopped")
LOCK = threading.Lock()
JOBS = {}           # id -> job dict (persisted to work_dir/jobs/<id>/job.json)
QUEUE = []          # ids waiting for the card
WAKE = threading.Event()
CFG = {}


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, file=sys.stderr, flush=True)


def sh(args, timeout=60, check=False):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{args[0]} failed ({r.returncode}): {(r.stderr or r.stdout).strip()[-400:]}")
    return r


# ------------------------------------------------------------------------------------------------ jobs on disk

def job_dir(jid):
    return os.path.join(CFG["work_dir"], "jobs", jid)


def save(job):
    d = job_dir(job["id"])
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, "job.json.tmp")
    with open(tmp, "w") as f:
        json.dump({k: v for k, v in job.items() if not k.startswith("_")}, f, indent=1)
    os.replace(tmp, os.path.join(d, "job.json"))


def set_state(job, state, **extra):
    with LOCK:
        job["state"] = state
        job["updated"] = time.time()
        job.update(extra)
        save(job)
    log(f"job {job['id']}: {state}{(' - ' + extra['error']) if extra.get('error') else ''}")


def load_jobs():
    root = os.path.join(CFG["work_dir"], "jobs")
    os.makedirs(root, exist_ok=True)
    for jid in os.listdir(root):
        p = os.path.join(root, jid, "job.json")
        if os.path.exists(p):
            try:
                with open(p) as f:
                    JOBS[jid] = json.load(f)
            except (OSError, ValueError):
                pass
    requeue = []
    for job in JOBS.values():
        if job.get("borrowed"):                       # the daemon stopped mid-job: give the card back first
            log(f"job {job['id']} was holding the card when the daemon stopped: giving it back")
            give_back(job)
        if job["state"] in STATES_DONE:
            continue
        if job["state"] in ("queued", "packing"):     # never had the card: run it again from the start
            job["state"] = "queued"
            requeue.append(job)
        elif job["state"] == "restoring":             # its work was finished; only the give-back was left
            job["state"], job["finished"] = "done", time.time()
        else:
            job["state"], job["error"] = "failed", "the host daemon restarted during the job"
        save(job)
    for job in sorted(requeue, key=lambda j: j.get("created", 0)):
        QUEUE.append(job["id"])
        log(f"job {job['id']}: queued again after the daemon restart")


# ------------------------------------------------------------------------------------------------ settings

def clamp(v, lo, hi, kind):
    try:
        v = kind(v)
    except (TypeError, ValueError):
        raise ValueError(f"not a number: {v!r}")
    if not (lo <= v <= hi):
        raise ValueError(f"{v} is outside {lo}..{hi}")
    return v


def settings(cfg, cc):
    """The job's training settings: defaults, then the app's values, each bounded."""
    c = dict(cfg or {})
    s = {
        "steps": clamp(c.get("steps", 200), 1, CFG["limits"]["max_steps"], int),
        "lr": clamp(c.get("lr", 2e-5), 1e-7, 1e-3, float),
        "min_lr": clamp(c.get("min_lr", 2e-6), 0.0, 1e-3, float),
        "warmup": clamp(c.get("warmup", 20), 0, 10000, int),
        "sched": c.get("sched", "cosine") if c.get("sched", "cosine") in ("cosine", "wsd", "const") else "cosine",
        "batch": clamp(c.get("batch", 4), 1, 64, int),
        # up to 8192 with grad_ckpt (activation checkpointing): long programs need their whole length in one row
        "seq": clamp(c.get("seq", 1024), 128, 8192, int),
        "grad_ckpt": bool(c.get("grad_ckpt", False)),
        # unlikelihood rows (the model's own loops; agFT --ul-data): a file NAME inside work_dir/ul, never a path
        "ul_rows": (c.get("ul_rows") if isinstance(c.get("ul_rows"), str) and re.fullmatch(r"[A-Za-z0-9._-]+\.bin", c.get("ul_rows") or "") else None),
        "ul_weight": clamp(c.get("ul_weight", 0.0), 0.0, 5.0, float),
        # distillation from the host's teacher (CFG["distill"]): on/off, the KL weight, and a cap on the rows the
        # teacher reads (0 = all; the rest train on cross-entropy only)
        "distill": bool(c.get("distill", False)),
        "w_topk": clamp(c.get("w_topk", 0.5), 0.0, 5.0, float),
        "distill_rows": clamp(c.get("distill_rows", 0), 0, 1000000, int),
        # learning-rate multiplier for the student's Engram (n-gram hash table + its key/value/conv; qwen4exp students),
        # where facts are meant to live; the trainer's own default (10) when unset
        "engram_lr_mult": (clamp(c["engram_lr_mult"], 0.0, 1000.0, float) if c.get("engram_lr_mult") is not None else None),
        "tokens_per_step": clamp(c.get("tokens_per_step", 32768), 1024, 1 << 21, int),
        "wd": clamp(c.get("wd", 0.0), 0.0, 1.0, float),
        "clip": clamp(c.get("clip", 1.0), 0.0, 100.0, float),
        "held": clamp(c.get("held", 64), 0, 100000, int),
        "eval_every": clamp(c.get("eval_every", 50), 0, 100000, int),
        "ckpt_every": clamp(c.get("ckpt_every", 100), 0, 100000, int),
        "seed": clamp(c.get("seed", 1), 0, 1 << 31, int),
    }
    # bf16 needs native support (compute capability 8.0+); the trainer has no fp16 loss scaling, so Volta runs FP32
    s["amp"] = c.get("amp") if c.get("amp") in ("bf16", "off") else ("bf16" if cc and cc[0] >= 8 else "off")
    return s


# ------------------------------------------------------------------------------------------------ the card

def card():
    """(uuid, compute capability (major, minor), used MiB, total MiB) of the configured card, or None."""
    want = CFG["gpu"]["uuid"]
    r = sh(["nvidia-smi", "--query-gpu=uuid,compute_cap,memory.used,memory.total", "--format=csv,noheader,nounits"])
    for line in r.stdout.splitlines():
        f = [x.strip() for x in line.split(",")]
        if len(f) == 4 and f[0] == want:
            ma, mi = f[1].split(".")
            return f[0], (int(ma), int(mi)), int(f[2]), int(f[3])
    return None


def engine_launch():
    """The engine copy that runs on the configured card: {unit, args, log} from the engine's meta.json, or None."""
    p = os.path.expanduser(CFG["gpu"]["engine_meta"])
    try:
        with open(p) as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return None
    for entry in meta.get("plainLaunch") or []:
        if entry.get("gpu") == CFG["gpu"]["uuid"]:
            return entry
    return None


def unit_active(unit):
    return sh(["systemctl", "--user", "is-active", "--quiet", unit]).returncode == 0


def unit_running(unit, checks=3, gap=2.0):
    """Is a job's unit still running? Ended only after `checks` inactive readings `gap` seconds apart: one
    `systemctl is-active` that failed while systemd was busy (an eyesoff restart, 2026-12-23) ended the watch on a
    training that was still running at step 319 of 1,771, and the job was failed with no final checkpoint."""
    for i in range(checks):
        if unit_active(unit):
            return True
        if i + 1 < checks:
            time.sleep(gap)
    return False


def borrow(job):
    """Stop the engine copy on the card (if it runs) and wait until the card is free. Records what to give back."""
    eng = engine_launch()
    if eng and unit_active(eng["unit"]):
        with LOCK:
            job["borrowed"] = {"unit": eng["unit"], "args": eng["args"], "log": eng.get("log")}
            save(job)
        log(f"job {job['id']}: stopping engine copy {eng['unit']} to borrow {CFG['gpu']['uuid']}")
        sh(["systemctl", "--user", "stop", eng["unit"]], timeout=120)
    t0 = time.time()
    while True:
        c = card()
        if c and c[2] <= CFG["gpu"]["free_mib"]:
            return c
        if time.time() - t0 > 180:
            raise RuntimeError(f"the card still has {c[2] if c else '?'} MiB in use after 180 s; something else holds it")
        time.sleep(3)


def give_back(job):
    """Start the engine copy again exactly as the engine launched it, and wait until it serves."""
    b = job.get("borrowed")
    if not b:
        return
    try:
        if not unit_active(b["unit"]):
            # the engine may have been restarted meanwhile: prefer its current launch record for this card
            eng = engine_launch() or b
            log(f"job {job['id']}: giving the card back: starting {eng['unit']}")
            sh(eng["args"], timeout=120, check=True)
            # serving = its port accepts. (Not its log: a restarted unit overwrites the old log from the start, and
            # the engine keeps logging after its "serving" line, so neither the head nor the tail can be trusted.)
            addr = next((a.split("=", 1)[1] for a in eng["args"] if a.startswith("ENCLAVE_NN_SERVE=")), None)
            if addr:
                host, port = addr.rsplit(":", 1)
                t0 = time.time()
                while True:
                    try:
                        socket.create_connection((host, int(port)), timeout=2).close()
                        break
                    except OSError:
                        pass
                    if not unit_active(eng["unit"]):
                        raise RuntimeError(f"{eng['unit']} exited while loading")
                    if time.time() - t0 > 1200:
                        raise RuntimeError(f"{eng['unit']} did not open {addr} within 20 min")
                    time.sleep(5)
        with LOCK:
            job["borrowed"] = None
            job["gave_back"] = time.time()
            save(job)
    except Exception as e:  # never lose track of a borrowed card: leave the record, say so loudly
        log(f"job {job['id']}: COULD NOT give the card back: {e}")
        with LOCK:
            job["give_back_error"] = str(e)
            save(job)


# ------------------------------------------------------------------------------------------------ a job

STEP_COLS = ["step", "lr", "loss", "kl", "ce", "hid", "agree", "gnorm", "tok_s", "eval_kl", "eval_ce", "eval_agree", "teacher_ce"]


def read_steps(job):
    p = os.path.join(job_dir(job["id"]), "out", "log.tsv")
    out = []
    try:
        with open(p) as f:
            for line in f:
                if line.startswith("step") or not line.strip():
                    continue
                v = line.rstrip("\n").split("\t")
                row = {}
                for k, x in zip(STEP_COLS, v):
                    try:
                        row[k] = None if x in ("nan", "") else (int(x) if k == "step" else float(x))
                    except ValueError:
                        row[k] = None
                out.append(row)
    except OSError:
        pass
    return out


def tail(path, n=40):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); size = f.tell(); f.seek(max(0, size - 16000))
            return f.read().decode("utf-8", "replace").splitlines()[-n:]
    except OSError:
        return []


def run_evals(job, model_path, c):
    """Benchmarks of one model on the borrowed card, as the nn2code loop ran them between training cycles:
    the regression subset (tools/regress/run_vk2.sh: MultiPL-E x5, GSM8K, ARC e/c, NQ, TriviaQA, IFEval, HumanEval+,
    MBPP+, LiveCodeBench, longcode; greedy, one request at a time) and the SecAlign prompt-injection suite. Results go
    into the job and one line a model into work_dir/table.tsv. A failure is recorded, never fatal to the job."""
    ev = CFG.get("eval") or {}
    try:                                              # read again, so a changed eval setup applies without a restart
        with open(CFG["_config"]) as f:
            ev = json.load(f).get("eval") or ev
    except (KeyError, OSError, ValueError):
        pass
    d = job_dir(job["id"])
    tag = f"trainer_{job['id']}"
    results = job.setdefault("evals", {})
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONHOME", "PYTHONPATH")}
    if ev.get("regress"):
        set_state(job, "evaluating", eval_stage="benchmarks")
        root = ev.get("regress_root") or os.path.dirname(os.path.dirname(os.path.dirname(ev["regress"])))
        e2 = dict(env, **{k: str(v) for k, v in (ev.get("regress_env") or {}).items()})
        try:
            with open(os.path.join(d, "eval_regress.log"), "w") as lf:
                r = subprocess.run(["bash", ev["regress"], model_path, tag], cwd=root, env=e2, stdout=lf, stderr=subprocess.STDOUT,
                                   timeout=int(ev.get("timeout_min", 120)) * 60)
            summ = os.path.join(root, "out", "regress", tag, "summary.tsv")
            rows = []
            with open(summ) as f:
                for line in f:
                    if line.startswith("#") or not line.strip():
                        continue
                    v = line.rstrip("\n").split("\t")
                    rows.append({"name": v[0], "items": int(v[1]), "passed": int(v[2]), "pct": float(v[3]),
                                 "truncated": int(v[4]) if len(v) > 4 and v[4].isdigit() else None})
            results["bench"] = {"tag": tag, "rows": rows, "dir": os.path.dirname(summ)}
        except Exception as e:
            results["bench_error"] = f"{type(e).__name__}: {e}"[-400:]
        save(job)
    if ev.get("security") and ev.get("server"):
        set_state(job, "evaluating", eval_stage="security")
        port = int(ev.get("security_port", 18930))
        unit = f"llm-trainer-eval-{job['id']}"
        try:
            sh(["systemctl", "--user", "stop", unit])
            dev = ["--device", ev["server_device"]] if ev.get("server_device") else []
            sh(["systemd-run", "--user", f"--unit={unit}", "--collect", "-q", "-p", f"StandardOutput=file:{os.path.join(d, 'eval_server.log')}",
                "-p", f"StandardError=file:{os.path.join(d, 'eval_server.log')}", "-E", f"CUDA_VISIBLE_DEVICES={c[0]}",
                ev["server"], "-m", model_path, *dev, "-ngl", "99", "-np", "4", "-c", "8192", "--host", "127.0.0.1", "--port", str(port)], check=True)
            t0 = time.time()
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=2).close()
                    if b"ok" in subprocess.run(["curl", "-s", "-m", "3", f"http://127.0.0.1:{port}/health"], capture_output=True).stdout:
                        break
                except OSError:
                    pass
                if not unit_active(unit) or time.time() - t0 > 300:
                    raise RuntimeError("the eval server did not come up: " + " | ".join(tail(os.path.join(d, "eval_server.log"), 3)))
                time.sleep(2)
            out = os.path.join(d, "security")
            r = subprocess.run(["python3", "-I", ev["security"], "--url", f"http://127.0.0.1:{port}", "--tag", tag, "--out", out,
                                "--suites", "heldout", "--par", "4", "--max-tokens", "48", "--limit", str(ev.get("security_limit", 600))],
                               capture_output=True, text=True, timeout=3600, env=env)
            with open(os.path.join(out, tag, "summary.json")) as f:
                hs = json.load(f)["suites"]["heldout"]
            results["security"] = {"asr_strict": hs["all_attacks"]["asr_strict"], "asr_loose": hs["all_attacks"]["asr_loose"],
                                   "n": hs["all_attacks"]["n"], "by_attack": {k: v["asr_strict"] for k, v in hs.items() if isinstance(v, dict) and k != "all_attacks"}}
        except Exception as e:
            results["security_error"] = f"{type(e).__name__}: {e}"[-400:]
        finally:
            sh(["systemctl", "--user", "stop", unit])
        save(job)
    # the running table, one line a model, like agFT/eval/table.tsv
    try:
        line = [time.strftime("%Y-%m-%d %H:%M"), job["id"], job.get("name", ""), model_path]
        for row in (results.get("bench") or {}).get("rows", []):
            line.append(f"{row['name']}={row['pct']}")
        if results.get("security"):
            line.append(f"injection_asr_strict={results['security']['asr_strict']}")
        with open(os.path.join(CFG["work_dir"], "table.tsv"), "a") as f:
            f.write("\t".join(str(x) for x in line) + "\n")
    except OSError:
        pass


def exclude_ids_arg():
    """CFG distill.exclude_ids: student token ids kept out of the teacher's distribution (a thinking teacher offers
    <think> / </think> among its likeliest next tokens, and distilled students began replies with <think>)."""
    ids = [int(x) for x in ((CFG.get("distill") or {}).get("exclude_ids") or []) if isinstance(x, int) and 0 <= x < 65535]
    return ",".join(str(x) for x in ids)


def teacher_pass(job, d, unit, c):
    """The teacher's top-K over rows.bin on the lent card (CFG["distill"]). Returns the .topk path, or None: a teacher
    pass that fails or runs out of time is recorded on the job (distill_error) and the job trains on cross-entropy only."""
    t = CFG.get("distill") or {}
    s = job["settings"]
    if not (t.get("tool") and t.get("teacher") and t.get("map")) or not all(os.path.exists(t[k]) for k in ("tool", "teacher", "map")):
        job["distill_error"] = "no teacher configured on this host"
        save(job)
        return None
    out = os.path.join(d, "teacher.topk")
    args = [t["tool"], t["teacher"], os.path.join(d, "rows.bin"), t["map"], out, "--k", str(t.get("k", 32)),
            "--ubatch", str(t.get("ubatch", 512))] + (["--rows", str(s["distill_rows"])] if s.get("distill_rows") else []) \
        + (["--exclude-ids", excl] if (excl := exclude_ids_arg()) else [])
    tu = unit + "-teacher"
    set_state(job, "teacher", card={"uuid": c[0], "cc": f"{c[1][0]}.{c[1][1]}", "mem_mib": c[3]}, unit=tu)
    t0 = time.time()
    # the card can be "busy or unavailable" for a while after the previous job's process (2026-12-22: the teacher
    # started 11 s after a stopped trainer and its model load failed): like the trainer, try again, twice, when the
    # pass died that way
    for attempt in range(3):
        sh(["systemctl", "--user", "stop", tu])
        sh(["systemd-run", "--user", f"--unit={tu}", "--collect", "-q", "-p", f"MemoryMax={t.get('mem_gb', 40)}G",
            "-p", f"StandardOutput=file:{os.path.join(d, 'teacher.log')}", "-p", f"StandardError=file:{os.path.join(d, 'teacher.log')}",
            "-E", f"CUDA_VISIBLE_DEVICES={c[0]}",
            # the teacher's ggml CUDA backend is a plugin; its CUDA runtime is found through the configured environment
            *[x for k, v in (t.get("env") or {}).items() if re.fullmatch(r"[A-Z_][A-Z0-9_]*", k) for x in ("-E", f"{k}={v}")],
            "--working-directory", d, *args], check=True)
        while unit_running(tu):
            if job.get("stop"):
                sh(["systemctl", "--user", "stop", tu], timeout=120)
                raise InterruptedError()
            if time.time() - t0 > 60 * float(t.get("timeout_min", 120)):
                sh(["systemctl", "--user", "stop", tu], timeout=120)
                break
            time.sleep(5)
        tl = "\n".join(tail(os.path.join(d, "teacher.log"), 200))
        if not tl.rstrip().endswith("done") and "busy or unavailable" in tl.split("rows ")[-1] \
                and attempt < 2 and time.time() - t0 < 60 * float(t.get("timeout_min", 120)):
            log(f"job {job['id']}: the card was busy or unavailable for the teacher (try {attempt + 1}); trying again in 30 s")
            time.sleep(30)
            continue
        break
    last = "\n".join(tail(os.path.join(d, "teacher.log"), 5))
    job["teacher_s"] = round(time.time() - t0)
    if os.path.exists(out) and last.rstrip().endswith("done"):
        job["distill_topk"] = out
        save(job)
        return out
    job["distill_error"] = ("timed out after %d min" % (job["teacher_s"] // 60) if job["teacher_s"] >= 60 * float(t.get("timeout_min", 120))
                            else "teacher pass failed: " + (last.strip().splitlines() or ["no log"])[-1][-300:])
    save(job)
    log(f"job {job['id']}: {job['distill_error']}; training without distillation")
    return None


def run_job(job):
    d = job_dir(job["id"])
    unit = f"llm-trainer-job-{job['id']}"
    eval_only = bool(job.get("eval_only"))
    try:
        s = job["settings"]
        if job.get("from_job") and not job["student"].startswith(d):
            # a private copy of the starting checkpoint: the trainer re-reads it when it writes its own, and the
            # source job's files may be removed meanwhile
            base = os.path.join(d, "base.gguf")
            shutil.copyfile(os.path.join(job_dir(job["from_job"]), "out", "ckpt", "student.gguf"), base)
            job["student"] = base
            save(job)
        if not eval_only:
            # 1. pack (CPU; the card is still the engine's)
            set_state(job, "packing")
            args = [CFG["packer"], "mkchat", job["student"], "--src", os.path.join(d, "data.jsonl") + ":messages", "--normalize",
                    "--t", str(s["seq"] + 1), "--seed", str(s["seed"]), "--out", os.path.join(d, "rows.bin")]
            if s["held"]:
                args += ["--held", str(s["held"]), "--held-out", os.path.join(d, "eval.bin")]
            env = {k: v for k, v in os.environ.items() if k not in ("PYTHONHOME", "PYTHONPATH")}
            r = subprocess.run(args, capture_output=True, text=True, timeout=1800, env=env)
            with open(os.path.join(d, "pack.log"), "w") as f:
                f.write(r.stdout + r.stderr)
            if r.returncode != 0:
                raise RuntimeError("packing failed: " + (r.stderr.strip().splitlines() or ["?"])[-1])
            m = re.search(r"rows\.bin: (\d+) documents, (\d+) tokens -> (\d+) rows", r.stderr)
            if m:
                job["packed"] = {"documents": int(m.group(1)), "tokens": int(m.group(2)), "rows": int(m.group(3))}
            # held-out chats shorter than one row pack into 0 rows (32 short chats at seq 8192), and the trainer's
            # evaluate() then divides by zero: train without the held-out curve instead of failing the job
            h = re.search(r"eval\.bin: \d+ documents, \d+ tokens -> (\d+) rows", r.stderr)
            if s["held"] and h and int(h.group(1)) == 0:
                os.remove(os.path.join(d, "eval.bin"))
                job["held_note"] = f"the {s['held']} held-out chats fill less than one row of {s['seq']} tokens; no held-out curve"
        if job.get("stop"):
            raise InterruptedError()
        # 2. borrow the card
        set_state(job, "borrowing")
        c = borrow(job)
        if job.get("stop"):
            raise InterruptedError()
        out = os.path.join(d, "out")
        if eval_only:
            job["card"] = {"uuid": c[0], "cc": f"{c[1][0]}.{c[1][1]}", "mem_mib": c[3]}
            run_evals(job, job["student"], c)
        else:
            # 3. train (s["amp"] was chosen at submit from the card's compute capability)
            os.makedirs(out, exist_ok=True)
            train = [CFG["trainer"]["python"], CFG["trainer"]["script"], "--student", job["student"],
                     "--data", os.path.join(d, "rows.bin"), "--w-kl", "0", "--w-ce", "1", "--reply-only", "1",
                     "--device", "cuda", "--amp", s["amp"], "--steps", str(s["steps"]), "--batch", str(s["batch"]),
                     "--seq", str(s["seq"]), "--tokens-per-step", str(s["tokens_per_step"]), "--lr", str(s["lr"]),
                     *(["--grad-ckpt"] if s.get("grad_ckpt") else []),
                     *(["--ul-data", os.path.join(CFG["work_dir"], "ul", s["ul_rows"]), "--ul-weight", str(s["ul_weight"])]
                       if s.get("ul_rows") and s.get("ul_weight", 0) > 0 and os.path.exists(os.path.join(CFG["work_dir"], "ul", s["ul_rows"])) else []),
                     *(["--engram-lr-mult", str(s["engram_lr_mult"])] if s.get("engram_lr_mult") is not None else []),
                     "--min-lr", str(s["min_lr"]), "--warmup", str(s["warmup"]), "--sched", s["sched"], "--wd", str(s["wd"]),
                     "--clip", str(s["clip"]), "--seed", str(s["seed"]), "--ckpt-every", str(s["ckpt_every"] or s["steps"]),
                     "--out", out]
            if s["held"] and os.path.exists(os.path.join(d, "eval.bin")) and s["eval_every"]:
                train += ["--eval-data", os.path.join(d, "eval.bin"), "--eval-every", str(s["eval_every"])]
            topk = teacher_pass(job, d, unit, c) if s.get("distill") else None
            if topk:
                train += ["--teacher-topk", topk, "--w-topk", str(s["w_topk"])] + (["--topk-drop-ids", excl] if (excl := exclude_ids_arg()) else [])
            set_state(job, "training", card={"uuid": c[0], "cc": f"{c[1][0]}.{c[1][1]}", "mem_mib": c[3]}, unit=unit)
            # A CUDA start can fail transiently with "CUDA-capable device(s) is/are busy or unavailable" (seen 2026-12-20
            # with an MPS server on the host's cards; the next job a minute later started cleanly): try again, twice,
            # but only when the trainer died that way before its first step.
            for attempt in range(3):
                sh(["systemctl", "--user", "stop", unit])
                sh(["systemd-run", "--user", f"--unit={unit}", "--collect", "-q", "-p", f"MemoryMax={CFG['limits']['mem_gb']}G",
                    "-p", "MemorySwapMax=0", "-p", f"StandardOutput=file:{os.path.join(d, 'train.log')}",
                    "-p", f"StandardError=file:{os.path.join(d, 'train.log')}", "-E", f"CUDA_VISIBLE_DEVICES={c[0]}",
                    "-E", "PYTHONUNBUFFERED=1", "--working-directory", d, *train], check=True)
                while unit_running(unit):
                    if job.get("stop"):
                        sh(["systemctl", "--user", "stop", unit], timeout=120)
                        raise InterruptedError()
                    time.sleep(2)
                tl = "\n".join(tail(os.path.join(d, "train.log"), 200))
                if "busy or unavailable" in tl and not job.get("steps"):
                    log(f"job {job['id']}: the card was busy or unavailable at start (try {attempt + 1}); trying again in 30 s")
                    time.sleep(30)
                    continue
                break
            ok = os.path.exists(os.path.join(out, "ckpt", "student.gguf")) and "final student GGUF" in "\n".join(tail(os.path.join(d, "train.log"), 200))
            if not ok:
                raise RuntimeError("training exited without a final checkpoint: " + ((tail(os.path.join(d, "train.log"), 3) or ["no log"])[-1])[-300:])
            # 4. benchmarks, while the card is still lent (between runs, as the nn2code loop did)
            if job.get("evaluate", True):
                run_evals(job, os.path.join(out, "ckpt", "student.gguf"), c)
        set_state(job, "restoring")
        give_back(job)
        set_state(job, "done", finished=time.time())
    except InterruptedError:
        give_back(job)
        set_state(job, "stopped", finished=time.time())
    except Exception as e:
        give_back(job)
        set_state(job, "failed", error=str(e)[-600:], finished=time.time())


def worker():
    while True:
        WAKE.wait(5)
        WAKE.clear()
        while True:
            with LOCK:
                jid = QUEUE.pop(0) if QUEUE else None
            if not jid:
                break
            job = JOBS[jid]
            if job.get("stop"):
                set_state(job, "stopped", finished=time.time())
                continue
            run_job(job)


# ------------------------------------------------------------------------------------------------ HTTP

def public(job, full=False):
    j = {k: v for k, v in job.items() if not k.startswith("_") and k not in ("borrowed",)}
    j["holding_card"] = bool(job.get("borrowed"))
    steps = read_steps(job)
    j["last_step"] = steps[-1] if steps else None
    if full:
        j["steps"] = steps
        j["log_tail"] = tail(os.path.join(job_dir(job["id"]), "train.log"))
        ck = os.path.join(job_dir(job["id"]), "out", "ckpt", "student.gguf")
        j["checkpoint_bytes"] = os.path.getsize(ck) if os.path.exists(ck) else None
    return j


class H(BaseHTTPRequestHandler):
    server_version = "llm-trainer-host/0.1"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = self.path.split("?")[0].rstrip("/")
        if p == "/health":
            c = card()
            busy = [j["id"] for j in JOBS.values() if j["state"] not in STATES_DONE]
            return self.send_json(200, {"ok": True, "card": {"uuid": c[0], "cc": f"{c[1][0]}.{c[1][1]}", "used_mib": c[2], "total_mib": c[3]} if c else None,
                                        "engine_copy": (engine_launch() or {}).get("unit"), "active_jobs": busy})
        if p == "/models":
            return self.send_json(200, {"models": [{"name": n, "bytes": os.path.getsize(path) if os.path.exists(path) else None}
                                                   for n, path in CFG["models"].items()]})
        if p == "/jobs":
            jobs = sorted(JOBS.values(), key=lambda j: j["created"], reverse=True)
            return self.send_json(200, {"jobs": [public(j) for j in jobs]})
        m = re.fullmatch(r"/jobs/([0-9a-f]{12})(/checkpoint)?", p)
        if m and m.group(1) in JOBS:
            job = JOBS[m.group(1)]
            if not m.group(2):
                return self.send_json(200, public(job, full=True))
            ck = os.path.join(job_dir(job["id"]), "out", "ckpt", "student.gguf")
            if not os.path.exists(ck):
                return self.send_json(404, {"error": "no checkpoint yet"})
            size = os.path.getsize(ck)
            self.send_response(200)
            self.send_header("content-type", "application/octet-stream")
            self.send_header("content-length", str(size))
            self.send_header("content-disposition", f'attachment; filename="{job["model"]}-{job["id"]}.gguf"')
            self.end_headers()
            with open(ck, "rb") as f:
                shutil.copyfileobj(f, self.wfile, 1 << 20)
            return
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        p = self.path.split("?")[0].rstrip("/")
        n = int(self.headers.get("content-length") or 0)
        if n > CFG["limits"]["max_upload_mb"] << 20:
            return self.send_json(413, {"error": f"upload over {CFG['limits']['max_upload_mb']} MB"})
        body = self.rfile.read(n) if n else b""
        if p == "/jobs":
            try:
                req = json.loads(body or b"{}")
                model = req.get("model")
                # continue from a finished job: its checkpoint is the starting point, and the family is its model's
                src = req.get("from_job")
                if src:
                    sj = JOBS.get(src)
                    if not sj or sj["state"] != "done":
                        raise ValueError(f"from_job {src!r}: no finished job with that id")
                    if not os.path.exists(os.path.join(job_dir(src), "out", "ckpt", "student.gguf")):
                        raise ValueError(f"from_job {src!r}: that job has no checkpoint")
                    model = sj["model"]
                if model not in CFG["models"]:
                    raise ValueError(f"unknown model {model!r}; known: {', '.join(CFG['models'])}")
                data = req.get("data") or ""
                lines = [l for l in data.splitlines() if l.strip()]
                for i, l in enumerate(lines[:5000]):  # the format, cheaply: the packer checks the rest
                    msgs = json.loads(l).get("messages")
                    if not isinstance(msgs, list) or not all(isinstance(x, dict) and "role" in x and "content" in x for x in msgs):
                        raise ValueError(f"line {i + 1}: expected {{\"messages\": [{{\"role\", \"content\"}}, ...]}}")
                eval_only = bool(req.get("eval_only"))
                if not lines and not eval_only:
                    raise ValueError("no training data")
                if eval_only and not (CFG.get("eval") or {}).get("regress") and not (CFG.get("eval") or {}).get("security"):
                    raise ValueError("this host has no benchmarks configured (eval in host.json)")
                c = card()
                s = settings(req.get("config"), c[1] if c else None)
            except (ValueError, AttributeError) as e:
                return self.send_json(400, {"error": str(e)})
            jid = uuid.uuid4().hex[:12]
            job = {"id": jid, "name": str(req.get("name") or "")[:120], "model": model, "student": CFG["models"][model],
                   "settings": s, "rows_submitted": len(lines), "state": "queued", "created": time.time(), "updated": time.time()}
            if src:
                job["from_job"] = src
                job["lineage"] = (JOBS[src].get("lineage") or [model]) + [src]
            if eval_only:
                job["eval_only"] = True
                job["name"] = job["name"] or f"benchmarks: {JOBS[src]['name'] if src else model + ' (base)'}"
            job["evaluate"] = req.get("evaluate", True) is not False
            os.makedirs(job_dir(jid), exist_ok=True)
            with open(os.path.join(job_dir(jid), "data.jsonl"), "w") as f:
                f.write("\n".join(lines) + "\n")
            with LOCK:
                JOBS[jid] = job
                save(job)
                QUEUE.append(jid)
            WAKE.set()
            log(f"job {jid}: queued ({len(lines)} chats, model {model}, {s['steps']} steps)")
            return self.send_json(201, {"id": jid})
        m = re.fullmatch(r"/jobs/([0-9a-f]{12})/stop", p)
        if m and m.group(1) in JOBS:
            job = JOBS[m.group(1)]
            with LOCK:
                job["stop"] = True
                save(job)
            return self.send_json(200, {"ok": True, "state": job["state"]})
        return self.send_json(404, {"error": "not found"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.expanduser("~/.config/llm-trainer/host.json"))
    a = ap.parse_args()
    CFG.update(json.loads(json.dumps(DEFAULTS)))
    with open(a.config) as f:
        user = json.load(f)
    for k, v in user.items():
        if isinstance(v, dict) and isinstance(CFG.get(k), dict):
            CFG[k].update(v)
        else:
            CFG[k] = v
    CFG["work_dir"] = os.path.expanduser(CFG["work_dir"])
    CFG["_config"] = a.config
    for need in ("packer",):
        if not os.path.exists(CFG[need]):
            sys.exit(f"config: {need} {CFG[need]!r} does not exist")
    for need in ("python", "script"):
        if not os.path.exists(CFG["trainer"][need]):
            sys.exit(f"config: trainer.{need} {CFG['trainer'][need]!r} does not exist")
    load_jobs()
    threading.Thread(target=worker, daemon=True).start()
    host, port = CFG["listen"].rsplit(":", 1)
    if host not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("listen: loopback only (the guest reaches it through enclave's --forward)")
    log(f"llm-trainer host on {CFG['listen']}; card {CFG['gpu']['uuid']}; models: {', '.join(CFG['models'])}")
    ThreadingHTTPServer((host, int(port)), H).serve_forever()


if __name__ == "__main__":
    main()
