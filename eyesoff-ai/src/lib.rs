//! eyesoff-ai: a general-purpose LLM service compiled into a wasm component,
//! running on Enclave's wasi-nn GPU interface. Ships NO weights - models
//! arrive as attached Modelwrap volumes, and every attached volume the
//! config's `models` catalog describes is servable, largest one the default
//! (see config.rs). Geometry, chat template, sampling defaults and the API
//! key are configuration, not code - a deployment can override any of it via
//! ENCLAVE_CONFIG (the platform passes the deployment's CID-verified
//! configCid JSON through the tenant environment).
//!
//! Routes:
//!   GET  /                    - chat playground (self-contained HTML).
//!   GET  /c/<chat>            - the SAME page: the open conversation is
//!                               addressed by path so a refresh or a bookmark
//!                               returns to it. The id is an IndexedDB key in
//!                               one browser profile, so the server neither
//!                               knows nor needs to know what it names.
//!   GET  /favicon.svg         - the brand mark, for whoever asks the SERVER for
//!   GET  /favicon.ico           an icon instead of reading the page's <link>
//!   GET  /apple-touch-icon.png  (crawlers, unfurlers, iOS home screens, a tab
//!                               opened straight onto a JSON route). The page
//!                               carries the mark inline, so these are never on
//!                               its own critical path.
//!   GET  /emoji.woff2         - color-emoji fallback font (Noto COLRv1): the
//!                               playground declares it with local() sources
//!                               first + unicode-range, so a browser only
//!                               downloads it when the system has no emoji
//!                               font AND a reply actually contains emoji.
//!   GET  /ping                - liveness, touches no wasi-nn.
//!   GET  /models              - the servable models (attached volumes the
//!                               config describes), largest first; the
//!                               largest is the default. Open, unlike
//!                               /v1/models - the playground dropdown reads it.
//!                               Also carries `gpu`: whether the platform gave
//!                               this deployment a GPU share (null = not
//!                               knowable here). False means the fleet had no
//!                               GPU enclave free and the app is serving in
//!                               CPU mode - the playground says so on load.
//!   GET  /warmup              - warm models before the first prompt. With
//!                               ?model=<name|volume>: that one (load + one
//!                               forward pass). BARE - the manager's boot
//!                               warmup and the playground's page load - it
//!                               is a LADDER: every servable model tried
//!                               SMALLEST-FIRST, one at a time; a model that
//!                               does not fit the share is reported unfit
//!                               and skipped, not fatal, so one published
//!                               app serves whatever the deployment can hold
//!                               (the playground disables the rest in its
//!                               menu). GPU-only unless ?target= says
//!                               otherwise.
//!   GET  /attestation         - THIS deployment's hardware attestation: the
//!                               SEV-SNP quote, its measurement, the GPU's CC
//!                               mode and nonce, relayed from the platform API
//!                               over the egress leg (attest.rs). Open, like
//!                               /models: what the hardware is has to be
//!                               readable before you decide to type into the
//!                               box. The playground's shield dialog renders it,
//!                               and re-fetches the signed document from the
//!                               enclave's own endpoint so the copy it parses
//!                               came over the BROWSER's connection.
//!   POST /title               - name a chat from its opening exchange, for a
//!                               history list. One short greedy generation,
//!                               deliberately AFTER the answer has streamed so
//!                               it is never in front of anything the user is
//!                               waiting for; a failure answers title: null and
//!                               the caller keeps its own fallback.
//!   GET  /search              - WEB SEARCH probe (503 unless the config has a
//!                               `search` block). ?q=<query> runs the provider
//!                               leg; ?url=<page> runs only the fetch+extract
//!                               leg. Two separate probes because "no results"
//!                               and "no egress" look identical from outside.
//!   GET  /v1/models           - OpenAI-compatible model list.
//!   POST /v1/keys             - derived personal API key for a signed-in
//!                               user (sso + api_key_seed both configured):
//!                               a valid sign-in token in, the caller's own
//!                               deterministic key out. See apikey.rs.
//!   POST /v1/chat/completions - OpenAI-compatible completions, stream and
//!                               non-stream. Point any OpenAI SDK at the
//!                               deployment URL. If the config sets api_key,
//!                               requires `Authorization: Bearer <key>`.
//!                               `enable_thinking: false` (top-level or in
//!                               chat_template_kwargs, the vLLM spelling)
//!                               turns off <think> reasoning on models whose
//!                               config marks them `thinking`. Thinking on
//!                               follows the qwen3.x templates: the prompt
//!                               force-opens the block and the server
//!                               re-emits `<think>\n` at the head of the
//!                               reply; history replays drop prior think
//!                               blocks. A config `think_budget` caps the
//!                               tokens a reply may spend in the block and
//!                               closes it if the model will not (see
//!                               ThinkGuard).
//!                               `web_search`: `"auto"` lets the MODEL decide
//!                               per turn what the question needs - a web
//!                               search, an IMAGE, or neither (one short
//!                               router generation, see route_web_search).
//!                               `true` searches every turn, absent never
//!                               does. `/search ` forces a search and
//!                               `/image ` forces a picture, regardless.
//!                               Sources come back on `enclave.search`, or as
//!                               an SSE comment `: enclave-search {...}`
//!                               streaming. Image generation needs the
//!                               config's `image` block (see image.rs) and is
//!                               delivered to /chat as an `{"image":{...}}`
//!                               event carrying a data: URI.
//!                               IMAGES IN: a message's `content` may be
//!                               OpenAI's array of parts, with attachments as
//!                               base64 data: URIs. They are read by the
//!                               MODEL, on models whose volume carries a
//!                               vision projector and whose config says
//!                               `vision` (see the vision section below).
//!                               TOOLS, two modes told apart by the `tools`
//!                               field's shape. `tools: true` lets the model
//!                               call the endpoints and MCP servers THIS
//!                               DEPLOYMENT configured (see tools.rs and the
//!                               config's `tools` block); what ran comes back
//!                               on `enclave.tools`, or as SSE comments
//!                               `: enclave-tool {...}` while streaming. An
//!                               OpenAI `tools: [...]` ARRAY is the
//!                               PASSTHROUGH: the client's own functions are
//!                               offered to the model INSTEAD of the
//!                               deployment's registry, its call comes back as
//!                               `tool_calls` with finish_reason
//!                               "tool_calls", and the CLIENT executes it -
//!                               nothing here runs a caller's tool. Send the
//!                               result as a `role: "tool"` message (agent
//!                               frameworks do this on their own). In both
//!                               modes `tool_choice: "none"` withholds the
//!                               lot; `"required"` and the named-function form
//!                               are honoured as an instruction in the prompt
//!                               (there is no grammar constraint here).
//!                               PICTURES are registry entries like any other
//!                               (docs/openai-api.md, "Picture tools"): a
//!                               `$image`/`$images` body template binds the
//!                               turn's attachments, so such an entry is only
//!                               offered on a turn that HAS one (a model with
//!                               local vision loses the readers and keeps the
//!                               transformers, which it cannot substitute
//!                               for), and a `result: {"image": ...}` entry
//!                               delivers what it made on `enclave.image`
//!                               like a routed picture: generate_image with
//!                               an optional `size` for the shape,
//!                               upscale_image with an optional `factor`
//!                               (ESRGAN keeps the aspect ratio, so there is
//!                               nothing to choose). An omitted optional
//!                               argument is PRUNED from the body rather than
//!                               sent as its "$name" hole. A picture the
//!                               model made only comes back within reach of
//!                               those tools if the client sends it back as
//!                               that assistant turn's image, which the
//!                               playground does.
//!   POST /chat                - legacy SSE endpoint used by the playground.
//!                               Same `web_search` switch; sources arrive as a
//!                               `{"search":{...}}` event before the first
//!                               token. Tool calls arrive as `{"tool":{...}}`
//!                               (before the round trip, carrying `n`/`of`
//!                               and the clock, `elapsed_s`/`max_seconds`) and
//!                               `{"tool_result":{...}}` (after it, with the
//!                               text the model read back as `result`, error
//!                               or not); the reply
//!                               regenerates from the result, so a `tool` event
//!                               resets the client's buffer the way a `notice`
//!                               does. `loop: true` on the request asks the
//!                               model to keep at a verifiable goal until its
//!                               check passes (tools.rs, Budget); the `wait`
//!                               builtin sleeps in the enclave, ticking
//!                               `status` every 5s; the done frame's `loop`
//!                               block says what the loop spent. SUBAGENTS
//!                               (config `tools.max_agents`, see AgentTree):
//!                               `spawn_agent` runs a fresh loop on one task
//!                               inside this request and returns its report;
//!                               the child narrates as `{"agent":{...}}`,
//!                               `{"agent_delta":{...}}`, `{"agent_note":..}`
//!                               and `{"agent_done":{...}}`, and its calls
//!                               carry an `agent` id. A call that
//!                               was attempted but ran
//!                               nothing (unparseable, or past the per-answer
//!                               limit) arrives as `{"callnote":"<why>"}`: the
//!                               client trims the raw block it streamed and
//!                               shows the reason instead.
//!   GET  /tools               - operator probe: resolve the registry (which
//!                               DIALS any MCP server) and show what a turn
//!                               would be offered, with `?call=<name>&args=<json>`
//!                               to run one. The counterpart of /search?q=.
//!
//! Generation: autoregressive decode with the model's KV cache. The trick
//! that makes this cheap through wasi-nn: `compute()` returns OWNED tensor
//! resources for the `present.*` KV tensors, and we hand those handles
//! straight back as the next step's `past_key_values.*` inputs - the cache
//! bytes never cross into guest memory. Only the logits are read out
//! (one vocab row per decode step).
//!
//! VISION (ggml, models whose volume pairs the weights with an *mmproj*.gguf
//! projector and whose catalog entry sets `vision`): a turn's attachments are
//! carried to the model as PICTURES, not as a description of one. The prompt
//! stops being a flat token list and becomes runs of text with images spliced
//! between them (PromptPart): the chat template renders as usual with a
//! private mark where each image goes, the rendered string is cut at those
//! marks, the text runs tokenize normally, and each image crosses to the host
//! as its raw FILE BYTES through the wasi-nn "image" verb. The host encodes it
//! and answers with the POSITIONS it consumed - which the guest cannot derive,
//! since a dynamic-resolution model prices an image by its own grid and M-RoPE
//! numbers image positions differently again. WebP is the one exception to
//! "raw file bytes": the host's encoder has no VP8, so a webp is decoded and
//! re-encoded as JPEG on the way in (see webp.rs).
//!
//! Nothing about any particular VLM lives here as a result: the marker tokens
//! that wrap an image, the non-causal mask some models want around it, the
//! 2-D position arithmetic - all of that is llama.cpp's, behind the host. What
//! this app owns is the parts that are its own: which requests are allowed to
//! carry pictures (check_images), what one costs against the context window,
//! and the fact that speculative decoding sits out any turn with an image in
//! it, because its bookkeeping counts one position per token.
//!
//! VISION BY DELEGATION (the config's `vision_service` block, see vision.rs):
//! the other way to answer a picture, for a deployment whose chat model is
//! bigger than any VLM it could afford to attach beside it. The image goes to a
//! sibling `image-reader` deployment and comes back as prose, which is folded into
//! the turn. What crosses is NOT the conversation: one image, and a QUESTION
//! that THIS deployment's model writes after reading the conversation - so the
//! detail the answer depends on ("the spec said two buttons") travels as part of
//! the question rather than as a transcript. Costs one extra short generation
//! and one round trip, and the look is single-shot: there is no tool-call loop
//! in the render path, so the question asks for the specific answer AND enough
//! surrounding description to survive the obvious follow-up.
//!
//! The two paths are exclusive per turn and vision_plan() decides: a request
//! that NAMES a vision model reads locally, everything else prefers the service
//! when one is configured. With a service configured, EVERY model in the
//! catalog can be sent a picture, which is what /models reports as
//! `vision.service` so the playground stops gating the attach button on the
//! selected model.
#[allow(warnings)]
mod bindings;

mod apikey;
mod attest;
mod config;
mod http;
mod image;
mod sampling;
mod search;
mod session;
mod sso;
mod tools;
mod vision;
mod webp;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tokenizers::Tokenizer;

use bindings::exports::wasi::http::incoming_handler::Guest;
use bindings::wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};
use bindings::wasi::io::streams::{OutputStream, StreamError};
use bindings::wasi::nn::graph::{load, load_by_name, ExecutionTarget, GraphEncoding};
use bindings::wasi::nn::inference::GraphExecutionContext;
use bindings::wasi::nn::tensor::{Tensor, TensorType};

use config::AppConfig;
use sampling::{pick_row, Rng, Row, SampleParams};

static CHAT_HTML: &str = include_str!("chat.html");
static LEGAL_HTML: &str = include_str!("legal.html");
static SSO_RETURN_HTML: &str = include_str!("sso-return.html");
/// The mobile shell's sign-in return (/sso-app, /sso-app/return): a path the
/// shell claims as a verified Android app link, shown in the browser only when
/// the hand-off to the app needs a tap (src/sso-app.html).
static SSO_APP_HTML: &str = include_str!("sso-app.html");
static EMOJI_WOFF2: &[u8] = include_bytes!("../assets/emoji.woff2");
/// The brand mark, for the consumers that ask the SERVER for an icon rather
/// than reading the page's <link>: browsers hitting a non-HTML route, crawlers,
/// link unfurlers, bookmark managers, and iOS adding a home-screen tile. The
/// page itself carries the mark inline, so none of these are on its critical
/// path. SVG for anything that will take it, a 32px PNG inside an ICO container
/// for /favicon.ico, and a 180px full-bleed PNG for iOS - which masks the icon
/// with its own squircle, so a transparent rounded corner would come out black.
static FAVICON_SVG: &str = include_str!("../assets/eyesoff.svg");
static FAVICON_ICO: &[u8] = include_bytes!("../assets/favicon.ico");
static TOUCH_ICON_PNG: &[u8] = include_bytes!("../assets/apple-touch-icon.png");
/// The installable-app shell: a manifest so browsers offer install, PNG icons
/// at the launcher sizes (plus a full-bleed maskable), and a service worker
/// that caches the whole static shell for offline. The worker's cache is keyed
/// on ASSET_REV (build.rs hashes every shell byte into it), which is what lets
/// a stable custom domain swap versions without serving a stale shell.
static MANIFEST_JSON: &[u8] = include_bytes!("../assets/manifest.webmanifest");
static SW_JS: &str = include_str!("sw.js");
static ICON_192_PNG: &[u8] = include_bytes!("../assets/icon-192.png");
static ICON_512_PNG: &[u8] = include_bytes!("../assets/icon-512.png");
static ICON_MASKABLE_PNG: &[u8] = include_bytes!("../assets/icon-maskable-512.png");
static ASSET_REV: &str = env!("ASSET_REV");

// ------------------------------------------------------------ model volumes --
// Weights + tokenizer arrive as ATTACHED MODEL VOLUMES (Tinfoil Modelwrap):
// the platform preopens each attached volume read-only at /models/<name> and
// lists the names in ENCLAVE_MODELS. The app embeds NO weights - the config's
// `models` catalog describes the volumes it can serve (see config.rs and
// available_models below), so ONE published wasm serves whatever the
// deployment mounts. The host caches the ORT session by graph bytes and
// preloads GGUF graphs at boot, so re-reading per request only pays real
// cost on the first load after a node boot.
const MODELS_ROOT: &str = "/models";

fn attached_volumes() -> Vec<String> {
    std::env::var("ENCLAVE_MODELS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// The volume names whose graphs the manager put on the wasmtime cmdline at
/// tenant boot (ENCLAVE_NN_PRELOADS). The graph registry is sealed at process
/// start, so this is the complete list of names load_by_name() can ever find:
/// a NotFound on a listed name means the boot preload FAILED (loudly, in the
/// tenant log); on an unlisted name the host never tried (volume mounted
/// late, over the VRAM budget, or no unambiguous file). None = the manager
/// predates the env - no signal, keep the generic diagnosis.
fn preloaded_graphs() -> Option<Vec<String>> {
    std::env::var("ENCLAVE_NN_PRELOADS").ok().map(|v| {
        v.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    })
}

/// Resolve a config path against the model volume: absolute paths are used
/// verbatim (cross-VOLUME reads - e.g. a tokenizer living in a sibling
/// volume when the weights repo carries none), everything else is
/// volume-relative.
fn volume_path(root: &PathBuf, rel: &str) -> PathBuf {
    if rel.starts_with('/') { PathBuf::from(rel) } else { root.join(rel) }
}

/// Read one file out of the configured model volume. The `explicit` config
/// path is tried first, then the conventional candidate names - a fallback,
/// not a replacement, so one catalog entry can serve both a volume that
/// carries the file and one that needs the explicit (possibly cross-volume)
/// location.
fn volume_file(
    cfg: &AppConfig,
    explicit: &Option<String>,
    candidates: &[&str],
    what: &str,
) -> Result<Vec<u8>, String> {
    let root = PathBuf::from(MODELS_ROOT).join(&cfg.model_volume);
    // an absolute explicit path names its file wherever it lives (a sibling volume): it needs no volume of this
    // entry's own, which a model generated outside the guest (backend "upstream") does not have
    if let Some(abs) = explicit.as_deref().filter(|r| r.starts_with('/')) {
        let p = PathBuf::from(abs);
        if p.is_file() {
            return std::fs::read(&p).map_err(|e| format!("reading {}: {e}", p.display()));
        }
    }
    if !root.is_dir() {
        let have = attached_volumes();
        return Err(format!(
            "model volume '{}' is not attached at {MODELS_ROOT}/{} (attached: {}) - \
             deploy with {{\"volumes\":[\"{}\"]}} in the config, or tick it in the console's volume picker",
            cfg.model_volume,
            cfg.model_volume,
            if have.is_empty() { "none".to_string() } else { have.join(", ") },
            cfg.model_volume,
        ));
    }
    let mut rels: Vec<String> = Vec::new();
    rels.extend(explicit.iter().cloned());
    rels.extend(candidates.iter().map(|s| s.to_string()));
    for rel in &rels {
        let p = volume_path(&root, rel);
        if p.is_file() {
            return std::fs::read(&p).map_err(|e| format!("reading {}: {e}", p.display()));
        }
    }
    Err(format!(
        "no {what} in volume '{}' (tried: {})",
        cfg.model_volume,
        rels.join(", ")
    ))
}

const ONNX_CANDIDATES: &[&str] =
    &["onnx/model_q4.onnx", "model_q4.onnx", "onnx/model.onnx", "model.onnx"];

fn read_model(cfg: &AppConfig) -> Result<Vec<u8>, String> {
    volume_file(cfg, &cfg.model_file, ONNX_CANDIDATES, "ONNX model")
}

fn read_tokenizer(cfg: &AppConfig) -> Result<Vec<u8>, String> {
    volume_file(cfg, &cfg.tokenizer_file, &["tokenizer.json"], "tokenizer.json")
}

/// The split-GGUF family covering `path` (llama.cpp's
/// "<prefix>-NNNNN-of-MMMMM.gguf" convention, forced on >50GB models by HF's
/// per-file cap), every part present - or None if `path` isn't a split part
/// or a sibling is missing. The host loads part 00001 and derives the sibling
/// paths from its name; the model's true size is the sum of its parts.
fn split_family(path: &Path) -> Option<Vec<PathBuf>> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".gguf")?;
    let (rest, count) = stem.rsplit_once("-of-")?;
    let (prefix, no) = rest.rsplit_once('-')?;
    if no.len() != 5 || count.len() != 5 || no.parse::<u32>().is_err() {
        return None;
    }
    let n = count.parse::<u32>().ok().filter(|n| *n >= 1)?;
    let dir = path.parent()?;
    let parts: Vec<PathBuf> = (1..=n)
        .map(|i| dir.join(format!("{prefix}-{i:05}-of-{count}.gguf")))
        .collect();
    parts.iter().all(|p| p.is_file()).then_some(parts)
}

/// Locate `cfg`'s weights file WITHOUT reading it: powers the availability
/// listing and the size ranking that picks the default model. Mirrors the
/// lookup the backends do for real. For ggml, `model_file` names the gguf in
/// a multi-quant volume (keep it in step with the host's MODEL_VOLUMES pick -
/// the host decides what actually preloads); otherwise the host's
/// model.gguf / single-*.gguf / one-split-family contract applies. A split
/// model reports the SUM of its parts - part 00001 alone is a header-sized
/// sliver, and this ranking picks the default model.
fn weights_size(cfg: &AppConfig) -> Option<u64> {
    let root = PathBuf::from(MODELS_ROOT).join(&cfg.model_volume);
    if cfg.backend == "ggml" {
        let path = if let Some(f) = &cfg.model_file {
            volume_path(&root, f)
        } else {
            let preferred = root.join("model.gguf");
            if preferred.is_file() {
                preferred
            } else {
                let mut ggufs: Vec<PathBuf> = std::fs::read_dir(&root)
                    .ok()?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().map(|x| x == "gguf").unwrap_or(false) && p.is_file())
                    // a vision volume's SECOND gguf is the projector, not a
                    // second model - the host tells them apart by this same
                    // name convention, and counting it here would make every
                    // vision volume look ambiguous and drop out of the listing
                    .filter(|p| !is_mmproj(p))
                    .collect();
                match ggufs.len() {
                    0 => return None,
                    1 => ggufs.pop()?,
                    n => {
                        // one complete split family covering every gguf, else ambiguous
                        let first = ggufs
                            .iter()
                            .find(|p| {
                                split_family(p).is_some_and(|fam| fam.len() == n)
                            })?
                            .clone();
                        first
                    }
                }
            }
        };
        let parts = split_family(&path);
        let files = parts.as_deref().unwrap_or(std::slice::from_ref(&path));
        let mut total = 0u64;
        for f in files {
            total += std::fs::metadata(f).ok()?.len();
        }
        return Some(total);
    }
    let mut rels: Vec<String> = Vec::new();
    rels.extend(cfg.model_file.iter().cloned());
    rels.extend(ONNX_CANDIDATES.iter().map(|s| s.to_string()));
    rels.iter()
        .map(|rel| volume_path(&root, rel))
        .find(|p| p.is_file())
        .and_then(|p| std::fs::metadata(&p).ok().map(|m| m.len()))
}

// ------------------------------------------------------------ model choice --

/// One servable model: an attached volume the config knows how to describe.
struct ModelEntry {
    volume: String,
    bytes: u64,
    cfg: AppConfig,
}

/// The servable models: every attached volume with a `models` catalog entry
/// (or equal to the top-level model_volume, which the top-level config
/// describes by itself). Sorted by weights size, LARGEST FIRST - index 0 is
/// the default, so a deployment that attaches several models serves the
/// biggest unless a request names another. Volumes that are attached but
/// undescribed (unknown geometry/template) or missing their weights file are
/// skipped - they cannot be served, only misserved.
fn available_models(raw: &serde_json::Value) -> Vec<ModelEntry> {
    let top_volume = raw.get("model_volume").and_then(|v| v.as_str()).unwrap_or("");
    let catalog = raw.get("models").and_then(|m| m.as_object());
    let mut out = Vec::new();
    for vol in attached_volumes() {
        let entry = match catalog.and_then(|m| m.get(&vol)) {
            Some(e) => e.clone(),
            None if vol == top_volume => serde_json::json!({}),
            None => continue,
        };
        let Ok(cfg) = config::resolve_entry(raw, &vol, entry) else { continue };
        if cfg.backend == "upstream" { continue } // listed below, by name
        let Some(bytes) = weights_size(&cfg) else { continue };
        out.push(ModelEntry { volume: vol, bytes, cfg });
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.volume.cmp(&b.volume)));
    // models an engine outside the guest generates for (backend "upstream"): keyed by name, no weights here, so they
    // come after every model this deployment holds and are never the default
    let mut upstream: Vec<ModelEntry> = catalog
        .into_iter()
        .flatten()
        .filter(|(_, e)| e.get("backend").and_then(|b| b.as_str()) == Some("upstream"))
        .filter_map(|(key, e)| config::resolve_entry(raw, key, e.clone()).ok().map(|cfg| (key, cfg)))
        .filter(|(_, cfg)| cfg.upstream.as_deref().is_some_and(|u| u.starts_with("http://") || u.starts_with("https://")))
        .map(|(key, cfg)| ModelEntry { volume: key.clone(), bytes: 0, cfg })
        .collect();
    upstream.sort_by(|a, b| a.volume.cmp(&b.volume));
    out.extend(upstream);
    out
}

/// The deployment's VRAM budget in bytes: ENCLAVE_VRAM_BYTES, set by the
/// platform from gpuShare x card VRAM - the same number the MPS cap
/// enforces on this process. None on CPU deployments and older managers.
fn vram_budget() -> Option<u64> {
    std::env::var("ENCLAVE_VRAM_BYTES")
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|b| *b > 0)
}

fn env_bytes(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.trim().parse::<u64>().ok().filter(|b| *b > 0)
}

/// What a MODEL must fit to be servable here, and whether that memory is a
/// card's or the node's. These are different questions from `vram_budget`, and
/// conflating them is what made a servable model unservable.
///
/// ENCLAVE_VRAM_BYTES means "your slice of a card". On a LOCAL GPU deployment
/// that is also the serve budget - the weights are resident in VRAM and a CUDA
/// OOM inside compute aborts the whole process, so the ceiling is hard. On a
/// SHIELDED deployment it is only the offload RESERVATION: there is no local
/// card, the weights are mmap'd in the CVM like any CPU tenant's, and the
/// worker is reached per matmul over the masked-offload protocol - where a
/// model bigger than the reservation is SLOW, not fatal (placement is a policy,
/// a refused reservation computes in the enclave, and with no calibration every
/// matmul stays inside anyway). Pricing against it there refused a 24 GB model
/// over a 2.3 GB reservation while 58 GB of node RAM sat free (eyesoff-ai on
/// metal0, 2026-08-31).
///
/// So the host now says which it means: ENCLAVE_NN_SERVE_BYTES is the budget a
/// ggml graph may actually occupy and ENCLAVE_NN_SERVE_KIND is "VRAM" or "RAM".
/// Falls back to ENCLAVE_VRAM_BYTES, so on an older manager this is exactly the
/// previous behaviour.
///
/// Returns (bytes, is_vram); None when nothing is known (a dev box).
fn serve_budget() -> Option<(u64, bool)> {
    if let Some(b) = env_bytes("ENCLAVE_NN_SERVE_BYTES") {
        let vram = std::env::var("ENCLAVE_NN_SERVE_KIND")
            .map(|k| k.trim().eq_ignore_ascii_case("vram"))
            .unwrap_or(true);
        return Some((b, vram));
    }
    vram_budget().map(|b| (b, true))
}

/// Whether this deployment holds GPU resources at all - the fact the
/// playground's CPU-mode notice is built on.
///
/// ENCLAVE_VRAM_BYTES is set from gpuShare x card VRAM on every GPU
/// deployment and left unset on a CPU one, so a value is PROOF of a share -
/// and its ABSENCE, inside a tenant environment, is the CPU signal. The one
/// guard is that a tenant environment exists at all: some ENCLAVE_*
/// variable must be present, or this is a dev box and nothing is known.
///
/// Deliberately does NOT consult ENCLAVE_NN_PRELOADS. It used to, reading a
/// preload as proof of a GPU node on the theory that only a GPU share can
/// put a GGUF in VRAM. The fleet's CPU-serving path preloads ggml graphs
/// too (into host RAM) - that is what makes CPU serving work - so the test
/// swallowed the exact case this exists for: metal0 served on CPU and
/// reported "unknown", and the playground said nothing. The residual risk
/// is the mirror image and much cheaper: a manager that sets no VRAM budget
/// on a GPU node shows an informational notice it did not need.
///
/// Some(true) = GPU share; Some(false) = tenant with no GPU, i.e. CPU mode;
/// None = not a platform tenant, and the playground stays quiet.
fn gpu_present() -> Option<bool> {
    if vram_budget().is_some() {
        return Some(true);
    }
    std::env::vars()
        .any(|(k, _)| k.starts_with("ENCLAVE_"))
        .then_some(false)
}

/// Bytes per KV-cache element, in SIXTEENTHS (q8_0 stores 34 bytes per
/// 32-element block = 17/16 bytes each; f16 = 32/16; and so on).
fn kv_elem_sixteenths(t: &str) -> u64 {
    match t {
        "f32" => 64,
        "q8_0" => 17,
        "q4_0" => 9,
        "q4_1" => 10,
        _ => 32, // f16 / bf16 / unknown
    }
}

/// Estimated VRAM to SERVE one ggml model beyond its resident weights: the
/// KV cache at the node's context window plus a flat working-set allowance
/// (compute buffers, FA workspace, CUDA context). llama.cpp allocates the
/// FULL window up front regardless of prompt length and does NOT clamp to
/// the model's training window, so the window term dominates. The node
/// tuning (ENCLAVE_GGML_N_CTX + KV cache types) is forwarded by the
/// manager; when absent (older managers, dev boxes) this returns 0 and the
/// budget gate degrades to weights-only, as before. Returns
/// (kv_bytes, working_set) - callers sum them.
const WORKING_SET: u64 = 3 << 29; // 1.5 GiB, deliberately round
fn serve_cost(cfg: &AppConfig) -> (u64, u64) {
    if cfg.backend != "ggml" {
        return (0, 0);
    }
    let Some(n_ctx) = std::env::var("ENCLAVE_GGML_N_CTX")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
    else {
        return (0, 0);
    };
    let tk = std::env::var("ENCLAVE_GGML_KV_CACHE_TYPE").unwrap_or_default();
    let tv = std::env::var("ENCLAVE_GGML_KV_CACHE_TYPE_V").unwrap_or_else(|_| tk.clone());
    let elems = cfg.kv_layers.unwrap_or(cfg.n_layers) as u64
        * cfg.n_kv_heads as u64
        * cfg.head_dim as u64;
    let kv = elems * n_ctx * (kv_elem_sixteenths(tk.trim()) + kv_elem_sixteenths(tv.trim())) / 16;
    // A VISION model's projector is resident VRAM too, once an image has been
    // sent: the encoder weights plus its own compute buffers. It is loaded
    // lazily, which is exactly why it has to be priced HERE - a deployment
    // that fits the language model and nothing else would load fine, serve
    // text fine, and then die on the first picture (a CUDA OOM inside compute
    // aborts the whole tenant, taking every model with it). The projector
    // file sits in the volume, so its real size is knowable rather than
    // guessed; the allowance on top covers the encode workspace.
    let vision = if cfg.vision { mmproj_size(cfg).unwrap_or(1 << 30) + (1 << 29) } else { 0 };
    if pooled_backend() {
        // Continuous-batching host: ONE shared KV pool of n_ctx tokens per
        // model serves every concurrent session - the pool prices once,
        // regardless of ENCLAVE_GGML_MAX_SESSIONS (that only caps sequences
        // sharing it).
        return (kv + vision, WORKING_SET);
    }
    // Pre-batching host: up to ENCLAVE_GGML_MAX_SESSIONS concurrent contexts,
    // EACH with its own full window + working set - price the worst case.
    // Absent env = 1, matching that host's gate default (and the pre-gate
    // reality only by assumption, which is what broke 2026-07-24).
    let sessions = std::env::var("ENCLAVE_GGML_MAX_SESSIONS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(1);
    (kv * sessions + vision, WORKING_SET * sessions)
}

/// Does this file name mark a vision projector rather than a model? The HOST
/// picks the projector out of a volume by exactly this convention, so the two
/// sides must agree or they will disagree about which gguf is the model.
fn is_mmproj(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase().contains("mmproj"))
        .unwrap_or(false)
}

/// The vision projector's size in the model volume, if it carries one. Same
/// name convention the host matches on (*mmproj*.gguf), so the two agree
/// about which file this is.
fn mmproj_size(cfg: &AppConfig) -> Option<u64> {
    let root = PathBuf::from(MODELS_ROOT).join(&cfg.model_volume);
    std::fs::read_dir(&root)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "gguf").unwrap_or(false) && is_mmproj(p))
        .filter_map(|p| std::fs::metadata(&p).ok().map(|m| m.len()))
        .max()
}

/// The manager sets ENCLAVE_GGML_POOLED on hosts whose ggml backend serves
/// all concurrent sessions from one shared KV pool per model (continuous
/// batching). It changes the serve-cost SHAPE: pools price once per model
/// and PERSIST once a model has served (the host keeps the server for the
/// graph's lifetime), instead of transient per-request windows.
fn pooled_backend() -> bool {
    std::env::var("ENCLAVE_GGML_POOLED")
        .map(|v| !v.trim().is_empty() && v.trim() != "0")
        .unwrap_or(false)
}

/// Which servable models CANNOT serve within the VRAM budget. Models claim
/// the budget smallest-first (the preload / warmup order, same tie-break as
/// the manager's emission), each needing its weights RESIDENT plus - while
/// a session is open - its KV cache at the node's window and a working-set
/// allowance (serve_cost). Refusing here is load-bearing, not cosmetic: a
/// CUDA OOM inside compute ABORTS the whole wasmtime process (ggml_abort -
/// no error reaches the guest, every model goes down with it), so a
/// too-big model must never be probed, let alone served. Serve cost covers
/// the host's whole concurrency model: pooled hosts (ENCLAVE_GGML_POOLED)
/// price one persistent KV pool per model and ACCUMULATE it across models,
/// pre-pooling hosts price ENCLAVE_GGML_MAX_SESSIONS transient windows for
/// the served model only; when the node env is unknown the estimate
/// degrades to weights-only. Returns volume -> reason, unfit models only.
fn over_budget(entries: &[ModelEntry]) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Some((budget, is_vram)) = serve_budget() else { return out };
    // What the operator can actually DO about it. More card is buyable; the
    // node's RAM pool is not - it is the box, shared with whatever the other
    // tenants hold resident - so telling someone to raise a share there sends
    // them to spend money on the wrong axis.
    let (mem, remedy) = if is_vram {
        ("GPU memory", " - a larger GPU share unlocks this model")
    } else {
        ("memory", " - this node cannot hold it alongside what is already resident")
    };
    let mut asc: Vec<&ModelEntry> = entries.iter().collect();
    asc.sort_by(|a, b| a.bytes.cmp(&b.bytes).then(a.volume.cmp(&b.volume)));
    let gb = |b: u64| b as f64 / (1u64 << 30) as f64;
    let mut claimed = 0u64;
    for e in asc {
        let (kv, ws) = serve_cost(&e.cfg);
        // what this model puts ON THE BUDGET: against card memory, not the
        // part of the file the engine keeps in host memory (config host_bytes)
        let weights = if is_vram { e.bytes.saturating_sub(e.cfg.host_bytes.unwrap_or(0)) } else { e.bytes };
        let e = &ModelEntry { volume: e.volume.clone(), bytes: weights, cfg: e.cfg.clone() };
        let fits = claimed + e.bytes + kv + ws <= budget;
        if fits {
            // weights stay resident once preloaded; on a pooled host the KV
            // pool and working set ALSO persist from the moment a model first
            // serves (the boot warmup ladder touches every fitting model), so
            // they claim budget from the next model too
            claimed += e.bytes + if pooled_backend() { kv + ws } else { 0 };
            continue;
        }
        {
            let need = e.bytes + kv + ws;
            out.insert(
                e.volume.clone(),
                if kv > 0 {
                    format!(
                        "needs ~{:.1} GB of {} ({:.1} GB model + {:.1} GB working \
                         memory) but only {:.1} GB of {:.1} GB is free{}",
                        gb(need),
                        mem,
                        gb(e.bytes),
                        gb(kv),
                        gb(budget.saturating_sub(claimed)),
                        gb(budget),
                        remedy
                    )
                } else {
                    format!(
                        "this {:.1} GB model cannot fit in the server's {:.1} GB of {}{}{}",
                        gb(e.bytes),
                        gb(budget),
                        mem,
                        if claimed > 0 {
                            format!(" ({:.1} GB already used by smaller models)", gb(claimed))
                        } else {
                            String::new()
                        },
                        remedy
                    )
                },
            );
        }
    }
    out
}

/// The AppConfig serving one request. `requested` (the OpenAI `model` field,
/// or ?model= on /warmup) matches a model name or volume name; an UNKNOWN
/// name falls back to the default model instead of erroring - OpenAI SDKs
/// require a model string and clients routinely send one this deployment
/// never heard of. A KNOWN name the VRAM budget cannot serve is REFUSED
/// with the reason (attempting it can abort the whole tenant - see
/// over_budget); the default pick is the largest attached model that FITS,
/// falling back to the plain largest when nothing fits or the budget is
/// unknown. No servable models at all falls back to the top-level config,
/// whose volume-not-attached error path tells the operator what to attach.
fn resolve_model(raw: &serde_json::Value, requested: Option<&str>) -> Result<AppConfig, String> {
    let entries = available_models(raw);
    let unfit = over_budget(&entries);
    if let Some(want) = requested {
        if let Some(e) = entries.iter().find(|e| e.cfg.name == want || e.volume == want) {
            if let Some(why) = unfit.get(&e.volume) {
                return Err(format!("model '{want}' cannot serve on this deployment: {why}"));
            }
            return Ok(e.cfg.clone());
        }
    }
    if let Some(e) = entries.iter().find(|e| !unfit.contains_key(&e.volume)) {
        return Ok(e.cfg.clone());
    }
    match entries.into_iter().next() {
        Some(e) => Ok(e.cfg),
        None => config::from_value(raw.clone()),
    }
}

/// How this generation's tokens get proposed for verification.
enum DraftPlan {
    /// no drafting - plain decode
    Plain,
    /// a same-tokenizer sibling model proposes (its resolved config)
    Model(AppConfig),
    /// the model's own MTP head proposes (host-side; no second model)
    Mtp,
    /// prompt-lookup: n-gram matches against the conversation itself propose
    /// (no model at all - free drafts; rounds without a match decode plain)
    Lookup,
}

/// A caller can opt out of the configured draft path for this request. It
/// cannot enable an unconfigured head/model or change other requests. Keeping
/// this decision outside resolve_draft also avoids opening a draft model just
/// to run a plain-decode comparison.
fn resolve_request_draft(
    raw: &serde_json::Value,
    cfg: &AppConfig,
    req: &ChatReq,
) -> (DraftPlan, Option<String>) {
    if req.speculative == Some(false) {
        (DraftPlan::Plain, Some("disabled for this request".into()))
    } else {
        resolve_draft(raw, cfg)
    }
}

/// The draft plan for speculative decoding, when `cfg` names one and it is
/// usable - else Plain plus the reason for a status line. "mtp" = the
/// model's own head (existence verified against the host at session open).
/// For a MODEL draft the tokenizer must be IDENTICAL (byte-equal
/// tokenizer.json): draft token ids are meaningless in a foreign
/// vocabulary, and differing merge tables corrupt silently. Two volumes
/// shipping cosmetically different copies of the same tokenizer can be
/// forced compatible by pointing the draft entry's tokenizer_file at the
/// target's copy (absolute /models/... paths work).
fn resolve_draft(raw: &serde_json::Value, cfg: &AppConfig) -> (DraftPlan, Option<String>) {
    let Some(want) = cfg.draft.as_deref() else { return (DraftPlan::Plain, None) };
    if cfg.backend != "ggml" {
        return (DraftPlan::Plain, Some("speculative decoding needs the ggml backend".into()));
    }
    if want == "mtp" {
        // whether the loaded GGUF actually carries a head is the host's
        // knowledge - probed via caps at session open, which falls back
        // with its own note if not
        return (DraftPlan::Mtp, None);
    }
    if want == "lookup" {
        // needs nothing beyond the ggml branch-verify verbs (any model,
        // no head, no second volume)
        return (DraftPlan::Lookup, None);
    }
    let entries = available_models(raw);
    let Some(e) = entries.iter().find(|e| e.cfg.name == want || e.volume == want) else {
        return (DraftPlan::Plain, Some(format!("draft model '{want}' is not attached (or not in the models catalog)")));
    };
    if e.cfg.backend != "ggml" {
        return (DraftPlan::Plain, Some(format!("draft '{want}' is not a ggml model")));
    }
    if e.cfg.vocab != cfg.vocab {
        return (DraftPlan::Plain, Some(format!(
            "draft '{want}' speaks a different vocabulary ({} vs {}) - a draft must share the              target's tokenizer exactly (qwen3.x models share one; qwen2.5-0.5b does not)",
            e.cfg.vocab, cfg.vocab
        )));
    }
    match (read_tokenizer(cfg), read_tokenizer(&e.cfg)) {
        (Ok(a), Ok(b)) if a == b => {}
        (Ok(_), Ok(_)) => {
            return (DraftPlan::Plain, Some(format!(
                "draft '{want}' ships a different tokenizer.json than the target - set the draft                  entry's tokenizer_file to the target's copy (an absolute /models/... path) if                  they are really the same tokenizer"
            )))
        }
        _ => return (DraftPlan::Plain, Some("couldn't read both tokenizers to verify draft compatibility".into())),
    }
    if over_budget(&entries).contains_key(&e.volume) {
        return (DraftPlan::Plain, Some(format!("draft '{want}' does not fit this deployment's share")));
    }
    (DraftPlan::Model(e.cfg.clone()), None)
}

const PREFILL_CHUNK: usize = 128;
/// How often a prefill reports progress between chunks: the bytes that keep
/// the stream alive through a long prompt (see prefill_text).
const PREFILL_TICK_MS: u128 = 10_000;

/// The chunk size prefill actually uses: the host's own ubatch cap when it
/// exports one (caps value 5), the historical 128 otherwise. Costs one
/// cheap caps probe per generation on ggml; onnx keeps the constant.
/// How long a prefill chunk should aim to take. The constraint is the proxy's
/// 180s idle cut: nothing can be emitted while a chunk is in flight, so a chunk
/// must finish well inside that. Everything under it is free, so the target
/// sits far enough below to absorb a chunk that runs long without gambling the
/// turn on it.
const PREFILL_TARGET_MS: u128 = 45_000;
/// Normal floor for a host slow enough that the opening chunk is a long wait.
/// An explicit smaller ceiling takes precedence, including GPU batch limits.
const PREFILL_MIN_CHUNK: usize = 32;

/// The NEXT prefill chunk, sized from how long the last one actually took.
///
/// The first cut only ever doubled, and only when a chunk returned in under two
/// seconds - which on a CPU-served 27B never happens, so it pinned at the
/// opening 128 for the whole prompt. That is the SAFE size, not the right one:
/// small batches have worse arithmetic intensity, so it bought liveness with a
/// slice of total throughput, on the one host where throughput was already the
/// problem.
///
/// Aiming at a target TIME instead converges on the largest batch that still
/// reports in: a fast host reaches the host's own cap within a few chunks and
/// pays nothing for having been measured, a slow one settles wherever 45s lands
/// and keeps talking. It can shrink as well as grow - a host that slows
/// mid-prompt (a neighbour waking up on a shared box) matters more for the
/// stream staying alive than for the batch staying big.
///
/// Damped to 4x per step in each direction: one anomalous measurement should
/// not send the next chunk somewhere the following one has to walk back.
fn next_chunk(chunk: usize, cap: usize, took_ms: u128) -> usize {
    let floor = PREFILL_MIN_CHUNK.min(cap);
    if took_ms == 0 { return (chunk * 4).min(cap); }        // too fast to measure
    let c = chunk as u128;
    let want = c.saturating_mul(PREFILL_TARGET_MS) / took_ms;
    let want = want.min(c.saturating_mul(4)).max(c / 4);
    (want as usize).clamp(floor, cap)
}

fn prefill_cap(host_batch: Option<usize>, configured: usize) -> usize {
    let host = host_batch.filter(|&n| n > 0).unwrap_or(PREFILL_CHUNK).min(2048);
    if configured == 0 { host } else { configured.min(host).max(1) }
}

fn prefill_chunk(sess: &mut Session, cfg: &AppConfig) -> usize {
    let host_batch = match sess {
        Session::Ggml { .. } => sess
            .caps()
            .ok()
            .and_then(|c| c.n_batch)
            .map(|n| n as usize),
        _ => None,
    };
    prefill_cap(host_batch, cfg.prefill_chunk)
}

/// Prefill a text-only prompt with the CHUNK as the unit of liveness, the
/// way the plain loop in generate() does it (its comment has the reasoning):
/// start small, size each chunk from how long the last one took
/// (next_chunk), and put a status line on the wire every PREFILL_TICK_MS
/// between chunks - the proxy cuts a stream silent for 180 s, and a guest can
/// say nothing while a host call is in flight. `feed` is the verb (plain or
/// MTP-aware) and gets the whole prompt beside the FIRST chunk (mm34, see
/// feed_declared). Returns the final position's row.
///
/// Every speculative path shares this. Until 2026-09-02 they each fed FIXED
/// n_batch (512) chunks with nothing between: on metal0's cores that is
/// ~40 s a chunk, so a prompt past ~2,300 tokens was >180 s of silence and
/// every such turn died at the cut, mid-prefill, with the model working fine
/// (9eb4e600, after its config grew the fixed prompt to ~2,900 tokens).
fn prefill_text(
    sess: &mut Session,
    cfg: &AppConfig,
    ids: &[u32],
    marks: &[usize],
    status: &dyn Fn(&str) -> bool,
    mut feed: impl FnMut(&mut Session, &[u32], bool, Option<Declare<'_>>) -> Result<Row, String>,
) -> Result<Row, String> {
    let cap = prefill_chunk(sess, cfg);
    let mut chunk = PREFILL_CHUNK.min(cap);
    let mut last_tick = now_ms();
    let mut done = 0usize;
    let mut logits = Row::dense(Vec::new());
    let t_wait0 = now_ms();
    while done < ids.len() {
        let end = (done + chunk).min(ids.len());
        let last = end == ids.len();
        let (l, took) = feed_waiting(|wait| {
            let declare = (done == 0).then_some(Declare { prompt: ids, marks, wait });
            feed(sess, &ids[done..end], last, declare)
        }, status, t_wait0, ids.len())?;
        if last {
            logits = l;
        }
        done = end;
        chunk = next_chunk(chunk, cap, took);
        if !last && now_ms() - last_tick >= PREFILL_TICK_MS {
            last_tick = now_ms();
            if !status(&format!("{PREFILL_STATUS}{done} of {} prompt tokens", ids.len())) {
                return Err("client disconnected".into());
            }
        }
    }
    Ok(logits)
}

/// mm34/mm36: what a prompt's FIRST chunk declares beside itself.
#[derive(Clone, Copy)]
struct Declare<'a> {
    /// the whole prompt's token ids (mm34: the host branches off the
    /// longest park that is a prefix of it)
    prompt: &'a [u32],
    /// where its shared prefixes end (mm35: parked as prefill crosses them)
    marks: &'a [usize],
    /// mm36: wait for another request already preparing the same prefix
    /// (PREFIX_WARMING_MARKER) instead of reading it concurrently
    wait: bool,
}

/// mm36: one prompt chunk's feed, waiting out a PREFIX_WARMING_MARKER
/// refusal. Another request is preparing this prompt's shared prefix: wait
/// for it HERE, outside any host call (the status bytes keep the stream
/// alive, and a reader that left ends the wait), then retry the SAME chunk
/// - nothing of it was fed, and the retry re-plans and branches off the
/// park once it stands. `feed(wait)` runs one attempt (`wait` = still
/// inside the budget measured from `t_wait0`, so a leader that outlasts it
/// is simply no longer waited for); `total` is the progress line's fallback
/// denominator. Returns the row and how long the successful attempt took.
fn feed_waiting(
    mut feed: impl FnMut(bool) -> Result<Row, String>,
    status: &dyn Fn(&str) -> bool,
    t_wait0: u128,
    total: usize,
) -> Result<(Row, u128), String> {
    loop {
        let t = now_ms();
        match feed(now_ms() - t_wait0 < PREFIX_WAIT_BUDGET_MS) {
            Ok(l) => return Ok((l, now_ms() - t)),
            Err(e) if e.contains(PREFIX_WARMING_MARKER) => {
                let (got, of) = prefix_wait_progress(&e).unwrap_or((0, total));
                if !status(&format!(
                    "{PREFILL_STATUS}{got} of {of} shared prefix tokens (another request is preparing them)"
                )) {
                    return Err("client disconnected".into());
                }
                sleep_ms(PREFIX_WAIT_POLL_MS);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Is this host error a refusal for ROOM - the shared pool or the MTP
/// head's context - that generate() steps aside for and resumes after?
fn pool_refused(e: &str) -> bool {
    e.contains(POOL_FULL_MARKER) || e.contains(MTP_HEAD_FULL)
}

/// Is this host error the MTP head losing step with its sequence - an observe
/// asked for rows the last harvest does not hold (`verify_rows < n`, or a row
/// the target's decode never produced)? Only the DRAFT head is out of step: the
/// target's own cache is intact, every token so far was verified by it, and
/// nothing about the answer is wrong. Measured 2026-12-18 on the plain 35B copy:
/// under KV-pool pressure, answers that had stepped aside and resumed ended with
/// `mtp observe failed (rc -1; harvested rows stale?)` 4 times in 16, each with
/// correct text up to the error. A pool refusal (rc 1) is not this.
fn mtp_desynced(e: &str) -> bool {
    e.contains("harvested rows stale") && !pool_refused(e)
}

const MTP_DESYNC_STATUS: &str =
    "the speculative draft head lost its place; continuing without it";

/// What generate() narrates while it waits for pool room. Opens with
/// BUSY_STATUS, so internal_status holds an internal pass (router verdict,
/// title, vision question) to its own busy allowance here exactly as in the
/// session queue.
fn pool_status(waited_ms: u128) -> String {
    format!(
        "{BUSY_STATUS} ({}s) - the model's memory is full, waiting for room to continue",
        waited_ms / 1000
    )
}

/// How an answer ends when the pool never drained.
fn pool_full_gave_up(waited_ms: u128) -> String {
    format!(
        "the model's memory stayed full for {}s: this deployment is holding more (or longer) \
         conversations than its context pool fits right now. Try again in a little while, \
         or continue in a new chat",
        waited_ms / 1000
    )
}

/// The pause before generate()'s `n`th reopen (0-based) since the answer
/// last made progress: POOL_REOPEN_MIN_MS doubling up to POOL_REOPEN_MAX_MS.
/// generate() adds up to half again (pool_jitter).
fn pool_reopen_delay(n: u32) -> u128 {
    POOL_REOPEN_MIN_MS
        .saturating_mul(1u128 << n.min(16))
        .min(POOL_REOPEN_MAX_MS)
}

/// 0..span ms, drawn from the wall clock's sub-second part: enough to pull
/// apart chats that were refused in the same instant, so they do not reopen
/// into each other again. Nothing here needs to be unpredictable.
fn pool_jitter(span: u128) -> u128 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    ((ns.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as u128) % span.max(1)
}

/// A refused GENERATION step (POOL_FULL_MARKER) waits a moment drawn per
/// call and tries once more before generate() steps the answer aside. An MTP
/// round takes the decode turn alone, so a pool that runs out refuses every
/// generating chat within milliseconds of each other; drawn apart, the first
/// to retry finds no room and steps aside, and the cells it hands back let
/// the others' retries through - one chat pauses instead of all of them.
/// `step(retry)`: the refused call changed nothing (llama.cpp leaves the
/// pool as it was, the engine advances no position), except that a fused
/// round's folded observe ran before its verify - so it has landed, and the
/// retry must not send it again. Never for a prompt chunk: the engine books
/// a chunk before decoding it, and the same chunk sent twice is refused or
/// desyncs its token shadow.
fn pool_retry<T>(step: impl FnMut(bool) -> Result<T, String>) -> Result<T, String> {
    pool_retry_with(step, &|ms| sleep_ms(ms))
}

fn pool_retry_with<T>(
    mut step: impl FnMut(bool) -> Result<T, String>,
    sleep: &dyn Fn(u64),
) -> Result<T, String> {
    match step(false) {
        Err(e) if e.contains(POOL_FULL_MARKER) => {
            sleep((POOL_RETRY_MIN_MS + pool_jitter(POOL_RETRY_SPAN_MS)) as u64);
            step(true)
        }
        r => r,
    }
}

/// A resumed answer's tokens so far (see Answer), fed behind its prompt;
/// returns the row the last of them leaves, which the next token is sampled
/// from. Fed as GENERATION - "all"-shaped passes in prefill-sized chunks -
/// and never as more prompt: the engine parks a prompt when its first
/// generation step arrives, and prompt-plus-half-an-answer is a park no later
/// turn branches off (the next prompt renders the answer through the
/// template) that would hold its cells for the park's whole TTL - the very
/// room the resume waited for. Measured 2026-10-05 on a 1024-token pool: two
/// resumed answers parked that way kept a third chat out for five minutes.
fn feed_answer(
    sess: &mut Session,
    cfg: &AppConfig,
    ids: &[u32],
    status: &dyn Fn(&str) -> bool,
) -> Result<Row, String> {
    if let Session::Onnx { .. } = sess {
        return sess.feed(cfg, ids, true); // no shared pool, no parks
    }
    feed_answer_chunks(sess, cfg, ids, status, |s, c, _| {
        s.feed_all(cfg, c).map(|mut rows| rows.pop().unwrap_or_else(|| Row::dense(Vec::new())))
    })
}

/// feed_answer for the MTP loop: each chunk's hidden rows are harvested for
/// the real sequence `t_seq` and its tokens observed into the head from
/// position `t_fed` on - exactly how a round's accepted tokens reach it - so
/// the head drafts from the answer as it stands.
fn feed_answer_mtp(
    sess: &mut Session,
    cfg: &AppConfig,
    ids: &[u32],
    t_seq: i32,
    t_fed: usize,
    status: &dyn Fn(&str) -> bool,
) -> Result<Row, String> {
    feed_answer_chunks(sess, cfg, ids, status, |s, c, done| {
        let mut rows = s.feed_all_mtp(cfg, c, t_seq)?;
        s.mtp_accept(t_fed + done, c)?;
        Ok(rows.pop().unwrap_or_else(|| Row::dense(Vec::new())))
    })
}

fn feed_answer_chunks(
    sess: &mut Session,
    cfg: &AppConfig,
    ids: &[u32],
    status: &dyn Fn(&str) -> bool,
    mut feed: impl FnMut(&mut Session, &[u32], usize) -> Result<Row, String>,
) -> Result<Row, String> {
    let chunk = prefill_chunk(sess, cfg);
    let (mut done, mut last_tick) = (0usize, now_ms());
    let mut row = Row::dense(Vec::new());
    for c in ids.chunks(chunk) {
        row = feed(sess, c, done)?;
        done += c.len();
        if done < ids.len() && now_ms() - last_tick >= PREFILL_TICK_MS {
            last_tick = now_ms();
            if !status(&format!(
                "{PREFILL_STATUS}the answer so far again: {done} of {} tokens",
                ids.len()
            )) {
                return Err("client disconnected".into());
            }
        }
    }
    if row.vals.is_empty() {
        return Err("the engine returned no row for the answer so far".into());
    }
    Ok(row)
}

/// The "(N of M tokens)" a PREFIX_WARMING_MARKER refusal carries: the
/// leader's progress toward the mark this request is waiting on.
fn prefix_wait_progress(e: &str) -> Option<(usize, usize)> {
    let at = e.find(PREFIX_WARMING_MARKER)?;
    let rest = &e[at..];
    let open = rest.find('(')?;
    let close = rest[open..].find(')')? + open;
    let (a, b) = rest[open + 1..close].split_once(" of ")?;
    let n: usize = a.trim().parse().ok()?;
    let m: usize = b.trim().strip_suffix("tokens")?.trim().parse().ok()?;
    Some((n, m))
}

#[cfg(test)]
mod prefix_wait_tests {
    use super::*;

    #[test]
    fn the_refusal_is_recognised_and_its_progress_read() {
        // the exact shape wasm/wasmtime-nn-ggml.patch's prefix_warming() builds,
        // wrapped the way nn_err() wraps every host error
        let e = "compute: RuntimeError: [prefix_warming] another request is preparing this \
                 prompt's shared prefix (512 of 3340 tokens); retry the same chunk shortly";
        assert!(e.contains(PREFIX_WARMING_MARKER));
        assert_eq!(prefix_wait_progress(e), Some((512, 3340)));
        assert_eq!(prefix_wait_progress("compute: something else (1 of 2 tokens)"), None);
        assert_eq!(prefix_wait_progress("[prefix_warming] no numbers"), None);
        assert_eq!(prefix_wait_progress("[prefix_warming] (x of y tokens)"), None);
    }
}

#[cfg(test)]
mod pool_wait_tests {
    use super::*;

    #[test]
    fn an_internal_pass_waits_only_its_own_busy_allowance() {
        // the wait narrates as a busy tick, so internal_status's budget
        // applies: spent at once here, and generate() is told to stop
        let relay = internal_status("naming the chat", &|_: &str| {}, 0);
        assert!(!relay(&pool_status(0)));
        let relay = internal_status("naming the chat", &|_: &str| {}, 60_000);
        assert!(relay(&pool_status(0)));
    }

    // the exact text wasm/wasmtime-nn-ggml.patch's decode_err(1) builds,
    // wrapped the way nn_err() wraps it (the 2026-10-04 eyesoff.ai report)
    const REFUSED: &str = "mtp_round: ErrorCode::RuntimeError: Failed while accessing backend: \
        [kv_pool_full] the shared KV pool cannot hold this step right now — too many (or too \
        long) concurrent chats; retry shortly, or redeploy with a larger share";

    #[test]
    fn a_refused_step_is_retried_once_after_a_drawn_pause_without_its_observe() {
        let slept = std::cell::RefCell::new(Vec::new());
        let sleep = |ms: u64| slept.borrow_mut().push(ms);
        // what mtp_round sends: the folded observe on the first try only
        let mut sent_obs = Vec::new();
        let r = pool_retry_with(|retry| {
            sent_obs.push(!retry);
            if retry { Ok(7) } else { Err(REFUSED.to_string()) }
        }, &sleep);
        assert_eq!(r, Ok(7));
        assert_eq!(sent_obs, vec![true, false]);
        let slept = slept.borrow();
        assert_eq!(slept.len(), 1);
        let lo = POOL_RETRY_MIN_MS as u64;
        assert!((lo..lo + POOL_RETRY_SPAN_MS as u64).contains(&slept[0]), "{slept:?}");
    }

    #[test]
    fn a_step_refused_twice_goes_up_to_generate_and_other_errors_pass_straight_through() {
        let calls = std::cell::Cell::new(0);
        let r: Result<(), String> = pool_retry_with(|_| {
            calls.set(calls.get() + 1);
            Err(REFUSED.to_string())
        }, &|_| {});
        assert!(r.unwrap_err().contains(POOL_FULL_MARKER), "generate() must see the refusal");
        assert_eq!(calls.get(), 2);
        let slept = std::cell::Cell::new(false);
        let r: Result<(), String> =
            pool_retry_with(|_| Err("mtp observe failed (rc 1)".into()), &|_| slept.set(true));
        assert_eq!(r.unwrap_err(), "mtp observe failed (rc 1)");
        assert!(!slept.get(), "no pause for an error that is not pool room");
    }

    #[test]
    fn a_full_mtp_head_is_room_too_but_a_stale_observe_is_a_fault() {
        assert!(pool_refused(REFUSED));
        // the 2026-10-05 run's exact error, and the fused round's own
        assert!(pool_refused("mtp_accept: ErrorCode::RuntimeError: Failed while accessing backend: \
            mtp observe failed (rc 1; harvested rows stale?)"));
        assert!(pool_refused("[mtp_obs_failed] fused observe failed (rc 1; harvested rows stale?)"));
        assert!(!pool_refused("mtp observe failed (rc -1; harvested rows stale?)"));
        // ...and that one IS a draft-head desync, which the answer survives on
        // plain decode; a refusal for room is not
        assert!(mtp_desynced("gpu: mtp_accept: ErrorCode::RuntimeError: Failed while accessing backend: \
                              mtp observe failed (rc -1; harvested rows stale?)"));
        assert!(!mtp_desynced(REFUSED));
        assert!(!mtp_desynced("[mtp_obs_failed] fused observe failed (rc 1; harvested rows stale?)"));
        assert!(!mtp_desynced("[plain_gpu] the connection to the host's plain engine was lost"));
        assert!(!pool_refused("mtp observe failed (rc 12; harvested rows stale?)"));
        // the in-place retry stays pool-only: a failed observe did not land,
        // and retrying without it would desync the head
        let calls = std::cell::Cell::new(0);
        let _ = pool_retry_with(|_| -> Result<(), String> {
            calls.set(calls.get() + 1);
            Err("[mtp_obs_failed] fused observe failed (rc 1; harvested rows stale?)".into())
        }, &|_| {});
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn the_sentence_an_answer_ends_with_is_not_a_refusal() {
        let e = pool_full_gave_up(301_000);
        assert!(!e.contains(POOL_FULL_MARKER), "{e}");
        assert!(e.contains("301s"), "{e}");
    }

    #[test]
    fn reopens_back_off_and_are_drawn_apart() {
        let d: Vec<u128> = (0..6).map(pool_reopen_delay).collect();
        assert_eq!(d, vec![4_000, 8_000, 16_000, 30_000, 30_000, 30_000]);
        assert_eq!(pool_reopen_delay(u32::MAX), POOL_REOPEN_MAX_MS);
        for _ in 0..1000 {
            assert!(pool_jitter(2_000) < 2_000);
        }
        assert_eq!(pool_jitter(0), 0);
        // the clock's sub-second part spreads the draws, not one value
        let draws: std::collections::HashSet<u128> = (0..64)
            .map(|_| {
                std::thread::sleep(std::time::Duration::from_micros(37));
                pool_jitter(15_000)
            })
            .collect();
        assert!(draws.len() > 8, "{draws:?}");
    }
}
/// Request-body ceiling. Generous because attachments arrive base64'd INSIDE
/// the JSON (~1.35x the file), and a vision turn can legitimately carry
/// several: max_images * max_image_bytes * 1.35 has to fit, plus the
/// conversation around it. The per-image and per-request limits in
/// check_images are the real policy; this is only the wall that stops a body
/// from being read into guest memory at all.
const MAX_BODY_BYTES: usize = 40 * 1024 * 1024;

/// The host's ggml session gate (ENCLAVE_GGML_MAX_SESSIONS) tags its
/// fail-fast error with this marker. Every llama context pre-allocates the
/// FULL n_ctx KV window, so the host caps live contexts and this app QUEUES
/// (wait-and-retry below) instead of stacking window allocations until the
/// share's VRAM dies — the 2026-07-24 many-users outage, which surfaced as
/// "cpu: llama.cpp context allocation failed (n_ctx too large for the
/// share?)" on every request.
const BUSY_MARKER: &str = "[sessions_busy]";
const BUSY_POLL_MS: u64 = 2000;
const BUSY_WAIT_BUDGET_MS: u128 = 300_000; // stop queueing after 5 minutes
/// generate()'s queue keepalive opens with this, and internal_status
/// prefix-matches it to tell the wait ticks from the load/ready lines
/// around them.
const BUSY_STATUS: &str = "busy with other chats";
/// generate()'s PREFILL keepalive opens with this, and internal_status
/// forwards it for the same reason it forwards the busy ticks: bytes are what
/// keep the stream alive, and a prefill slow enough to matter is slow enough
/// to trip the proxy's 180s idle cut on its own.
const PREFILL_STATUS: &str = "prefilling ";
/// mm36 shared warming: the host refuses a declared prompt's FIRST chunk with
/// this marker while another request is preparing the same shared prefix (it
/// carries "N of M tokens"); prefill_text waits OUTSIDE any host call and
/// retries the same chunk, so one warm-up serves every caller that starts the
/// same way - the page-load warm-up of every tab, the boot warm-up, a chat,
/// an API run - instead of each reading ~3,000 tokens on its own.
const PREFIX_WARMING_MARKER: &str = "[prefix_warming]";
const PREFIX_WAIT_POLL_MS: u64 = 2000;
/// Past this a waiter stops deferring and reads the prefix itself (the host
/// drops a leader that reports no progress for 300 s on its own; this is the
/// guest's outer bound against one that keeps reporting, slowly).
const PREFIX_WAIT_BUDGET_MS: u128 = 900_000;
/// Busy-queue allowance for the INTERNAL generations (the router verdict, the
/// vision question, the chat title): long enough to ride out a normal turn
/// finishing ahead, far short of the main leg's five minutes. An optional
/// pass that cannot start is dropped, so the queue allowance stays with the
/// answer the user is actually waiting for.
const INTERNAL_BUSY_BUDGET_MS: u128 = 30_000;
/// The host's shared KV pool (one per model: ENCLAVE_GGML_N_CTX tokens that
/// every concurrent chat, internal pass and parked prompt prefix draws from)
/// refuses a decode it cannot place with this marker. Until 2026-10-04 it
/// ended the answer - "gpu: mtp_round: ... [kv_pool_full] ..." mid-reply on
/// eyesoff.ai, behind a Retry button that read the whole prompt again into
/// the same full pool. generate() now steps aside and resumes instead.
///
/// Stepping aside, not waiting in place, because a pool with no room
/// refuses EVERY generating chat at once (each step needs a cell): chats
/// that each held their cells and waited would only wait on each other.
const POOL_FULL_MARKER: &str = "[kv_pool_full]";

thread_local! {
    /// how many times a generation stepped aside for pool room since the
    /// answer loop last looked (take_pool_step_asides): the one reading of
    /// the pool's REAL state the guest gets - its own prompt is only part of
    /// what fills it (other chats, parked prefixes)
    static POOL_STEP_ASIDES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn take_pool_step_asides() -> u32 {
    POOL_STEP_ASIDES.with(|c| c.replace(0))
}
/// The MTP head runs its own llama context, sized like the pool (n_ctx,
/// unified) and holding every sequence's mirrored positions, so it runs out
/// of room alongside it - and says so only as llama's no-slot code from an
/// observe: "[mtp_obs_failed] fused observe failed (rc 1; ...)" or
/// "mtp observe failed (rc 1; ...)". Seen 2026-10-05 on a 640-token pool, in
/// the answer that got through once its neighbour stepped aside. Other rc
/// values are real faults (stale rows), not room.
const MTP_HEAD_FULL: &str = "observe failed (rc 1;";
const POOL_POLL_MS: u64 = 2000;
/// The session queue's allowance, counted from the answer's last progress.
/// A pool that has not drained by then is not going to (one long chat, or
/// parked prefixes, fill it), and the answer ends with a sentence instead.
const POOL_WAIT_BUDGET_MS: u128 = 300_000;
/// Each reopen reads the prompt again from the longest park it still
/// matches, so reopens back off instead of polling: 4 s, 8 s, 16 s, then
/// every 30 s, each plus up to half again.
const POOL_REOPEN_MIN_MS: u128 = 4_000;
const POOL_REOPEN_MAX_MS: u128 = 30_000;
/// pool_retry's pause before its one retry in place: 0.5 s plus up to 2 s.
const POOL_RETRY_MIN_MS: u128 = 500;
const POOL_RETRY_SPAN_MS: u128 = 2_000;

/// Status relay for an internal generation (router verdict, vision question,
/// chat title). generate() narrates its busy queue through the status
/// callback, and these passes used to hand it a no-op - which held the turn
/// SILENT while they queued on a saturated node. Bytes are what keep a stream
/// alive: measured on this fleet 2026-07-31, ~180s without one and the
/// gateway cuts the response mid-turn, which the playground reports as "the
/// instance likely restarted" - and a retry meets the same queue. So the wait
/// ticks are forwarded under the leg's own label, and once the queue has
/// eaten `budget_ms` the relay returns false, which generate() already treats
/// as "stop waiting"; every caller of these passes falls back the way it does
/// on any other failure. The load/ready lines are swallowed: mid-leg they
/// would only garble the narration.
fn internal_status<'a>(
    label: &'static str,
    on_status: &'a dyn Fn(&str),
    budget_ms: u128,
) -> impl Fn(&str) -> bool + 'a {
    let t0 = now_ms();
    move |s: &str| {
        // a reader that left ends the leg: the answer it serves will never
        // be written, and generate() takes false as "stop"
        if client_gone() {
            return false;
        }
        // Prefill progress rides through under the leg's label, and NOT under
        // the busy budget: queueing is optional work that may be abandoned,
        // but a prefill already under way is the answer being computed. Cutting
        // it off would abandon the very work the bytes are reporting.
        if let Some(rest) = s.strip_prefix(PREFILL_STATUS) {
            on_status(&format!("{label} (prefilling {rest})"));
            return true;
        }
        if !s.starts_with(BUSY_STATUS) {
            return true;
        }
        let waited = now_ms() - t0;
        if waited >= budget_ms {
            return false;
        }
        on_status(&format!("{label} (waiting for a free slot, {}s)", waited / 1000));
        true
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Sleep on the monotonic clock's pollable — parks this request in the host's
/// poll loop (a spin wait would burn the share's cpu slice for nothing).
pub(crate) fn sleep_ms(ms: u64) {
    let p = bindings::wasi::clocks::monotonic_clock::subscribe_duration(ms * 1_000_000);
    bindings::wasi::io::poll::poll(&[&p]);
}

// ---------------------------------------------------------------- tensors --

fn i64_tensor(dims: &[u32], vals: &[i64]) -> Tensor {
    let bytes: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
    Tensor::new(dims, TensorType::I64, &bytes)
}

fn empty_past(cfg: &AppConfig) -> Vec<(String, Tensor)> {
    let mut past = Vec::with_capacity((cfg.n_layers * 2) as usize);
    for l in 0..cfg.n_layers {
        for kind in ["key", "value"] {
            past.push((
                format!("past_key_values.{l}.{kind}"),
                Tensor::new(&[1, cfg.n_kv_heads, 0, cfg.head_dim], TensorType::Fp32, &[]),
            ));
        }
    }
    past
}

fn nn_err(stage: &str, e: bindings::wasi::nn::errors::Error) -> String {
    format!("{stage}: {:?}: {}", e.code(), e.data())
}

/// Diagnose a failed ggml load_by_name(). A NotFound is NOT one condition -
/// the graph registry seals at process start, so it splits three ways, and
/// telling users the wrong one ("volume missing" for a model the platform is
/// about to load) was exactly the confusion seen live 2026-07-18:
///   volume dir absent        -> operator error: attach the volume
///   name in ENCLAVE_NN_PRELOADS -> the boot preload FAILED (tenant log)
///   name not in it           -> the host never tried: mounted late (the
///                               platform detects and restarts) or over the
///                               VRAM budget (the ladder marks it unfit)
/// The [code] marker rides in the message; json_err lifts it into the error
/// object's machine-readable `code` and strips it from the text.
fn ggml_load_err(cfg: &AppConfig, e: bindings::wasi::nn::errors::Error) -> String {
    use bindings::wasi::nn::errors::ErrorCode;
    let not_found = matches!(e.code(), ErrorCode::NotFound);
    let base = nn_err("load_by_name", e);
    let vol = &cfg.model_volume;
    if !not_found {
        return format!("{base} (loading \"{vol}\")");
    }
    if !PathBuf::from(MODELS_ROOT).join(vol).is_dir() {
        return format!(
            "[volume_not_attached] {base} - the \"{vol}\" volume is not attached; deploy \
             with {{\"volumes\":[\"{vol}\"]}} in the config, or tick it in the console's \
             volume picker"
        );
    }
    match preloaded_graphs() {
        Some(pre) if pre.iter().any(|p| p == vol) => format!(
            "[host_load_failed] {base} - the server tried to load \"{vol}\" when it \
             started and FAILED (the server log has the reason); if this persists, \
             the server cannot hold the model"
        ),
        Some(_) => format!(
            "[model_not_loaded] {base} - \"{vol}\" is attached but was not loaded when \
             this server started (the volume finished mounting later, or it does not \
             fit in GPU memory); the platform restarts the server to load it - \
             retry shortly"
        ),
        None => format!(
            "{base} (is the \"{vol}\" volume attached, and does it carry a GGUF? \
             ggml needs a GPU-share deployment - the host preloads the model)"
        ),
    }
}

// ------------------------------------------------------------- generation --

struct StepResult {
    logits: Vec<f32>,
    past: Vec<(String, Tensor)>,
}

/// One forward pass. `past` is consumed (the host drops the old cache).
fn step(
    cfg: &AppConfig,
    ctx: &GraphExecutionContext,
    ids: &[i64],
    past: Vec<(String, Tensor)>,
    past_len: usize,
    read_logits: bool,
) -> Result<StepResult, String> {
    let new_len = ids.len();
    let total = past_len + new_len;
    let mut inputs: Vec<(String, Tensor)> = Vec::with_capacity(3 + past.len());
    inputs.push(("input_ids".into(), i64_tensor(&[1, new_len as u32], ids)));
    inputs.push((
        "attention_mask".into(),
        i64_tensor(&[1, total as u32], &vec![1i64; total]),
    ));
    let positions: Vec<i64> = (past_len as i64..total as i64).collect();
    inputs.push((
        "position_ids".into(),
        i64_tensor(&[1, new_len as u32], &positions),
    ));
    inputs.extend(past);

    let outputs = ctx.compute(inputs).map_err(|e| nn_err("compute", e))?;

    let mut logits = Vec::new();
    let mut next_past = Vec::with_capacity((cfg.n_layers * 2) as usize);
    for (name, tensor) in outputs {
        if name == "logits" {
            if read_logits {
                let data = tensor.data();
                let row = cfg.vocab * 4;
                if data.len() < row {
                    return Err(format!("logits too short: {} bytes", data.len()));
                }
                let tail = &data[data.len() - row..];
                logits = tail
                    .chunks_exact(4)
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect();
            }
        } else if let Some(rest) = name.strip_prefix("present.") {
            next_past.push((format!("past_key_values.{rest}"), tensor));
        }
    }
    if next_past.len() != (cfg.n_layers * 2) as usize {
        return Err(format!(
            "expected {} KV outputs, got {} - do the config's n_layers/n_kv_heads match the model?",
            cfg.n_layers * 2,
            next_past.len()
        ));
    }
    if read_logits && logits.len() != cfg.vocab {
        return Err("model returned no logits (config vocab mismatch?)".into());
    }
    Ok(StepResult { logits, past: next_past })
}

/// A live inference session. The two backends differ in WHERE the KV cache
/// lives: ONNX shuttles past_key_values tensors through every call (the cache
/// crosses the guest boundary), while ggml keeps it host-side inside the
/// execution context - the guest feeds token ids and reads one logits row.
/// ggml models are HOST-PRELOADED (-S nn-graph=ggml::<volume dir>), so
/// load_by_name(model_volume) never pulls weights into guest memory and the
/// model size is bounded by the deployment's share, not wasm32.
enum Session {
    Onnx { ctx: GraphExecutionContext, past: Vec<(String, Tensor)>, total: usize },
    Ggml { ctx: GraphExecutionContext },
}

impl Session {
    fn open(cfg: &AppConfig, target: ExecutionTarget) -> Result<Session, String> {
        match cfg.backend.as_str() {
            "ggml" => {
                let graph = load_by_name(&cfg.model_volume).map_err(|e| ggml_load_err(cfg, e))?;
                let ctx = graph.init_execution_context().map_err(|e| nn_err("init", e))?;
                Ok(Session::Ggml { ctx })
            }
            "onnx" => {
                let model = read_model(cfg)?;
                let graph =
                    load(&[model], GraphEncoding::Onnx, target).map_err(|e| nn_err("load", e))?;
                let ctx = graph.init_execution_context().map_err(|e| nn_err("init", e))?;
                Ok(Session::Onnx { ctx, past: empty_past(cfg), total: 0 })
            }
            other => Err(format!("unknown backend \"{other}\" (expected \"onnx\" or \"ggml\")")),
        }
    }

    /// Feed `ids`; with `want_logits`, return the LAST token's logits row.
    /// Generation steps only - a refused feed gets pool_retry's one retry,
    /// which a prompt chunk must not (prefill goes through feed_declared).
    fn feed(&mut self, cfg: &AppConfig, ids: &[u32], want_logits: bool) -> Result<Row, String> {
        pool_retry(|_| self.feed_declared(cfg, ids, want_logits, None))
    }

    /// feed(), plus the mm34 prefix-cache declaration on a prompt's FIRST
    /// chunk: `prompt` is the WHOLE prompt's token ids (text only - a picture
    /// or a clip in the prompt has no ids to declare, and such prompts go
    /// undeclared). The engine matches it against its parked prompts right
    /// there and branches off the longest one that is a prefix, so every
    /// later chunk costs at most its own tokens - the chunk stays the unit of
    /// liveness. Engines predating mm34 ignore the input. (mm32/mm33 tried to
    /// reach the same win from the {"more":1} marker alone by HOLDING chunks
    /// and replaying them in one call on divergence; a new chat diverges at
    /// its user message, the last chunk, so that call was the whole prompt -
    /// 210 s on a CPU node, cut by the proxy at 180 s. 2026-09-02.)
    fn feed_declared(
        &mut self,
        cfg: &AppConfig,
        ids: &[u32],
        want_logits: bool,
        prompt: Option<Declare<'_>>,
    ) -> Result<Row, String> {
        alive()?; // no forward pass for a reader that left
        match self {
            Session::Onnx { ctx, past, total } => {
                let ids64: Vec<i64> = ids.iter().map(|&t| t as i64).collect();
                let r = step(cfg, ctx, &ids64, std::mem::take(past), *total, want_logits)?;
                *past = r.past;
                *total += ids.len();
                Ok(Row::dense(r.logits))
            }
            Session::Ggml { ctx } => {
                let bytes: Vec<u8> = ids.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
                let mut inputs = vec![(
                    "tokens".to_string(),
                    Tensor::new(&[1, ids.len() as u32], TensorType::I32, &bytes),
                )];
                // topk rides EVERY feed, even when the logits are discarded
                // (early prefill chunks): a device-top-k-armed engine (mm26,
                // nnDevTopk) refuses dense requests outright - the full row
                // never leaves the device - and the discarded top-K costs
                // ~2 KB. Unarmed engines behave identically either way.
                inputs.push(topk_input());
                inputs.push(timing_input());
                // mm32 prefix cache: a non-final prefill chunk (the caller
                // discards its row) says so, which is what licenses the host
                // to defer the feed against a parked prompt and answer a
                // zero row. The FINAL chunk stays unmarked - its row is what
                // the first generation token is sampled from, so the host
                // must resolve it for real. Engines predating mm32 ignore
                // the input entirely.
                if !want_logits {
                    inputs.push(("more".to_string(),
                        Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())));
                }
                if let Some(Declare { prompt: all, marks, wait }) = prompt {
                    let pb: Vec<u8> = all.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
                    inputs.push(("prompt".to_string(),
                        Tensor::new(&[1, all.len() as u32], TensorType::I32, &pb)));
                    if !marks.is_empty() {
                        let mb: Vec<u8> = marks.iter().flat_map(|&m| (m as i32).to_le_bytes()).collect();
                        inputs.push(("marks".to_string(),
                            Tensor::new(&[marks.len() as u32], TensorType::I32, &mb)));
                    }
                    // mm36: rather wait for a warm-up of this prefix already under
                    // way than read it concurrently (engines predating it ignore this)
                    if wait {
                        inputs.push(("prefix_wait".to_string(),
                            Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())));
                    }
                }
                let outs = ctx.compute(inputs).map_err(|e| nn_err("compute", e))?;
                note_timing(if ids.len() > 1 { "feed_batch" } else { "feed" }, &outs);
                if !want_logits {
                    return Ok(Row::dense(Vec::new()));
                }
                let mut rows = rows_from_outs(&outs, 1, cfg.vocab)?;
                Ok(rows.pop().unwrap())
            }
        }
    }
}

impl Session {
    /// mm33: hand ONE video file to the host, which samples up to `frames`
    /// frames through the projector and splices them in at the current
    /// position. Returns the positions consumed, like feed_image.
    fn feed_video(&mut self, bytes: &[u8], frames: usize) -> Result<usize, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("video needs the ggml backend".into());
        };
        let frames = (frames.max(1).min(64)) as i32;
        let outs = ctx
            .compute(vec![
                ("video".to_string(), Tensor::new(&[bytes.len() as u32], TensorType::U8, bytes)),
                ("video_max_frames".to_string(),
                 Tensor::new(&[1], TensorType::I32, &frames.to_le_bytes())),
            ])
            .map_err(|e| {
                let e = nn_err("video", e);
                const KNOWN: &[&str] = &[
                    "[video_undecodable]", "[video_unavailable]", "[video_too_large]",
                    "[image_too_wide]", "[vision_unavailable]", "[kv_pool_full]",
                ];
                if KNOWN.iter().any(|m| e.contains(m)) {
                    e
                } else {
                    format!(
                        "[video_unsupported] this deployment's node cannot read video: its \
                         engine predates the video verb, so the model never saw the clip \
                         (host said: {e})"
                    )
                }
            })?;
        let pos = outs
            .iter()
            .find(|(n, _)| n == "video_pos")
            .ok_or("host returned no video_pos")?;
        let d = pos.1.data();
        if d.len() < 4 {
            return Err("host returned a malformed video_pos".into());
        }
        Ok(i32::from_le_bytes([d[0], d[1], d[2], d[3]]).max(0) as usize)
    }
}

/// candidates per row the host keeps when asked to reduce logits (the
/// "topk" verb); 256 comfortably covers the sampler's top_k <= 256 bound
const HOST_TOPK: i32 = 256;

fn topk_input() -> (String, Tensor) {
    ("topk".to_string(), Tensor::new(&[1], TensorType::I32, &HOST_TOPK.to_le_bytes()))
}

// Per-request wasi-nn verb timing: every compute call asks the host for its
// wall time ({"timing":1} -> "elapsed_us"), accumulated per verb label and
// reported in the /chat done frame as "verb_us". Hosts that predate the
// verb return nothing and the frame omits the block. One instance serves
// one request, so a plain thread_local needs no reset discipline.
thread_local! {
    static VERB_TIMING: std::cell::RefCell<std::collections::BTreeMap<String, (u64, u64)>> =
        std::cell::RefCell::new(std::collections::BTreeMap::new());
    /// label prefix for the current phase ("router_" during the routing
    /// pass), so the done-frame decomposition separates the classifier's
    /// verbs from the answer's
    static VERB_PHASE: std::cell::RefCell<&'static str> = const { std::cell::RefCell::new("") };
    /// set the moment the client is known to be gone: a write failed, or
    /// the probe below found the stream closed. Work that only exists to be
    /// streamed - a wait, above all - reads it and stops, instead of running
    /// out its clock on nobody. The generation legs stop on the same fact
    /// through their status callback's return value and through the session
    /// verbs (alive); this is the same fact for code that has no return path.
    static CLIENT_GONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// this request came in while Shield is off (shield_header_off)
    static SHIELD_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// the handle of the response stream a chat answer is written to, so
    /// liveness can be ASKED (check-write) instead of learned from a failed
    /// write. Warm-up prefix work uses the same check so a closed/reloaded
    /// page cannot leave a long prefill competing with its next request.
    static CLIENT_STREAM: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Watch this request's response stream: from here on client_gone() asks it.
fn watch_client(stream: &OutputStream) {
    CLIENT_STREAM.with(|c| c.set(Some(stream.handle())));
}

/// Is this request's client gone? True once a write has failed, or once the
/// watched response stream reports itself closed - which wasmtime's outgoing
/// body does the moment the connection behind it is torn down (the stop
/// button, a closed tab, an aborted request), whether or not anything has
/// been written since. The probe is one cheap host call, so it is asked
/// before every forward pass and every tool call: the turn then ends at the
/// next boundary instead of grinding on until its next status line fails.
pub(crate) fn client_gone() -> bool {
    if CLIENT_GONE.with(|c| c.get()) {
        return true;
    }
    let Some(h) = CLIENT_STREAM.with(|c| c.get()) else {
        return false;
    };
    // a second view of the handle the answer owns - never dropped here,
    // since dropping it would drop the stream out from under the writer
    let stream = std::mem::ManuallyDrop::new(unsafe { OutputStream::from_handle(h) });
    if matches!(stream.check_write(), Err(StreamError::Closed)) {
        note_client_gone();
        return true;
    }
    false
}

/// client_gone(), as the error the generation legs already stop on.
fn alive() -> Result<(), String> {
    if client_gone() {
        Err("client disconnected".into())
    } else {
        Ok(())
    }
}

fn note_client_gone() {
    CLIENT_GONE.with(|c| c.set(true));
}

/// The model's tokenizer, from whichever side has it cheapest. Local =
/// parsed tokenizer.json, the historical path: every fresh instance pays the
/// multi-MB JSON parse (~535ms of TTFT measured in-fleet). Host = the GGUF's
/// own tokenizer through the session verbs: prompts encode via "tokenize" on
/// a short-lived session that lives only through prompt building, and
/// decoding uses the vocabulary piece table fetched once per request -
/// detokenization becomes an array lookup. Selected by config `tokenizer`
/// ("local" default; "host" falls back to Local on any failure).
enum Tok {
    Local(Tokenizer),
    Host {
        /// encode-side session; drop_enc() empties it before generation so
        /// the slot frees (all prompt building happens first)
        enc: std::cell::RefCell<Option<Session>>,
        /// piece i = pieces[offsets[i] as usize..offsets[i+1] as usize]
        pieces: Vec<u8>,
        offsets: Vec<u32>,
        /// THINK_CLOSE_TEXT ids, precomputed while the enc session lives
        think_close: Vec<u32>,
        /// ASSISTANT_OPEN_TEXT ids, the same: turn_ids_for needs them AFTER generation, when the session is gone
        /// (asking then failed, so a finished answer never carried its ids and mm37's end parks went unused)
        assistant_open: Vec<u32>,
        /// the model volume, to open an encode session again when a tool step re-encodes after generation took it
        volume: String,
    },
}

thread_local! {
    /// ONE SLOT A CHAT. The encode session has tokenized and decoded nothing, so it is a fresh sequence: drop_enc()
    /// leaves it here and the generation that follows takes it (generate_attempt) instead of opening a second
    /// session. A host caps live sessions, and a chat that held its encode session for the whole request (tools and
    /// search deployments, so a tool step could re-encode) plus its generation session plus an idle scratch branch
    /// held three - 16 slots then ran 5 chats while the rest waited at "Preparing".
    static SPARE_SESSION: std::cell::RefCell<Option<Session>> = const { std::cell::RefCell::new(None) };
}
fn take_spare_session() -> Option<Session> {
    SPARE_SESSION.with(|s| s.borrow_mut().take())
}

impl Tok {
    fn encode_ids(&self, text: &str, add_special: bool) -> Result<Vec<u32>, String> {
        match self {
            Tok::Local(t) => t
                .encode(text, add_special)
                .map(|e| e.get_ids().to_vec())
                .map_err(|e| format!("tokenize: {e}")),
            Tok::Host { enc, volume, .. } => {
                let mut b = enc.borrow_mut();
                if b.is_none() {
                    // the generation took the encode session (or it was dropped): a tool step re-encoding its
                    // rebuilt prompt gets one back - the spare if nothing took it, else a fresh one, waiting out a
                    // full engine like any other open
                    *b = Some(match take_spare_session() {
                        Some(s) => s,
                        None => open_encode_session(volume)?,
                    });
                }
                b.as_mut().unwrap().tokenize(text)
            }
        }
    }
    fn think_close_ids(&self) -> Vec<u32> {
        match self {
            Tok::Local(t) => t
                .encode(THINK_CLOSE_TEXT, false)
                .map(|e| e.get_ids().to_vec())
                .unwrap_or_default(),
            Tok::Host { think_close, .. } => think_close.clone(),
        }
    }
    /// the ids of the assistant opener the chat template writes ("<|im_start|>assistant\n")
    fn assistant_open_ids(&self) -> Vec<u32> {
        match self {
            Tok::Local(t) => t
                .encode(ASSISTANT_OPEN_TEXT, false)
                .map(|e| e.get_ids().to_vec())
                .unwrap_or_default(),
            Tok::Host { assistant_open, .. } => assistant_open.clone(),
        }
    }
    /// prompt building is over: hand the encode session to the generation that follows (SPARE_SESSION), so the
    /// chat holds one session slot, not two
    fn drop_enc(&self) {
        if let Tok::Host { enc, .. } = self {
            if let Some(s) = enc.borrow_mut().take() {
                SPARE_SESSION.with(|sp| *sp.borrow_mut() = Some(s));
            }
        }
    }
}

/// an encode-only session on the model, waiting while every engine slot is taken
fn open_encode_session(volume: &str) -> Result<Session, String> {
    let t0 = now_ms();
    loop {
        let r = load_by_name(volume)
            .map_err(|e| format!("host tokenizer: {e:?}"))
            .and_then(|g| g.init_execution_context().map_err(|e| nn_err("init", e)));
        match r {
            Ok(ctx) => return Ok(Session::Ggml { ctx }),
            Err(e) if e.contains(BUSY_MARKER) && now_ms() - t0 < BUSY_WAIT_BUDGET_MS => sleep_ms(BUSY_POLL_MS),
            Err(e) => return Err(e),
        }
    }
}

/// Build the request's tokenizer per config `tokenizer`. "host" opens a
/// session, checks caps, pulls the piece table and precomputes the think
/// close - any failure falls back to the parsed tokenizer.json.
fn make_tok(cfg: &AppConfig, mode: &str, since: u128) -> Result<Tok, String> {
    if cfg.tokenizer == "host" {
        if let Some(&(target, _)) = targets_for(cfg, mode).first() {
            if let Ok(mut sess) = Session::open(cfg, target) {
                let r = (|| -> Result<(Vec<u8>, Vec<u32>, Vec<u32>, Vec<u32>), String> {
                    let caps = sess.caps()?;
                    if !caps.host_tok {
                        return Err("host predates the tokenizer verbs".into());
                    }
                    let (pieces, offsets) = sess.vocab_pieces()?;
                    let think_close = sess.tokenize(THINK_CLOSE_TEXT)?;
                    let assistant_open = sess.tokenize(ASSISTANT_OPEN_TEXT)?;
                    Ok((pieces, offsets, think_close, assistant_open))
                })();
                if let Ok((pieces, offsets, think_close, assistant_open)) = r {
                    let _ = init_note("tok_host", since);
                    return Ok(Tok::Host {
                        enc: std::cell::RefCell::new(Some(sess)),
                        pieces,
                        offsets,
                        think_close,
                        assistant_open,
                        volume: cfg.model_volume.clone(),
                    });
                }
            }
        }
        // fall through: local
    }
    let bytes = read_tokenizer(cfg)?;
    let t2 = init_note("tok_read", since);
    let t = Tokenizer::from_bytes(&bytes).map_err(|e| format!("tokenizer: {e}"))?;
    let _ = init_note("tok_parse", t2);
    Ok(Tok::Local(t))
}

thread_local! {
    /// pre-generation phase costs (ms), reported as "init_ms" in the done
    /// frame: where the TTFT that is neither prefill nor decode goes
    static INIT_MS: std::cell::RefCell<Vec<(&'static str, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// per-generation CUDA stream-sync delta [ms, calls] (mm20 engines,
    /// caps[8]/[9]): the direct measurement of the CVM's per-decode fixed
    /// cost. (-1,-1) = engine predates the instrument; unset = path not
    /// instrumented. Reported as "sync_ms"/"sync_calls" in the done frame.
    static SYNC_DELTA: std::cell::Cell<Option<(i64, i64)>> =
        const { std::cell::Cell::new(None) };
    /// per-generation llama decode-stage deltas (ms) from the mm21/22
    /// "gperf" verb: [build, alloc, input, slot, mem-init, compute-call,
    /// output, out-get]. Reported as "gperf_ms" in the done frame.
    static GPERF_DELTA: std::cell::Cell<Option<[i64; 8]>> =
        const { std::cell::Cell::new(None) };
}
/// snapshot the host's cumulative llama decode-stage millis (mm21 "gperf"
/// verb) at generation start; the closing call stores per-stage deltas
fn gperf_note(sess: &mut Session, start: Option<[i32; 8]>) -> Option<[i32; 8]> {
    let now = sess.gperf().ok()?;
    if let Some(s0) = start {
        let mut d = [0i64; 8];
        for i in 0..8 {
            d[i] = (now[i] as i64) - (s0[i] as i64);
        }
        GPERF_DELTA.with(|s| s.set(Some(d)));
    }
    Some(now)
}

/// snapshot caps' cumulative sync counters at generation start; the closing
/// call stores the delta for the done frame
fn sync_note(sess: &mut Session, start: Option<(i64, i64)>) -> Option<(i64, i64)> {
    let c = sess.caps().ok()?;
    if c.sync_ms < 0 {
        SYNC_DELTA.with(|s| s.set(Some((-1, -1))));
        return None;
    }
    let now = (c.sync_ms as i64, c.sync_calls as i64);
    if let Some((m0, c0)) = start {
        SYNC_DELTA.with(|s| s.set(Some((now.0 - m0, now.1 - c0))));
    }
    Some(now)
}
fn init_note(label: &'static str, since: u128) -> u128 {
    let t = now_ms();
    INIT_MS.with(|v| v.borrow_mut().push((label, (t - since) as u64)));
    t
}

struct PhaseGuard;
fn timing_phase(p: &'static str) -> PhaseGuard {
    VERB_PHASE.with(|v| *v.borrow_mut() = p);
    PhaseGuard
}
impl Drop for PhaseGuard {
    fn drop(&mut self) {
        VERB_PHASE.with(|v| *v.borrow_mut() = "");
    }
}

fn timing_input() -> (String, Tensor) {
    ("timing".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes()))
}

fn note_timing(label: &'static str, outs: &[(String, Tensor)]) {
    // mm9 engines return "phase_us" [gate, alloc, turn, decode, harvest,
    // topk] on the verify verb - fold each slot into its own bucket so the
    // done frame names where the multi-token pass spends its time.
    if let Some(t) = outs.iter().find(|(n, _)| n == "phase_us") {
        let d = t.1.data();
        const PH: [&str; 11] = ["gate", "alloc", "turn", "decode", "harvest", "topk", "gbuild", "galloc", "ginput", "slot", "draft"];
        for (i, ph) in PH.iter().enumerate() {
            if d.len() >= (i + 1) * 4 {
                let us = i32::from_le_bytes([d[i * 4], d[i * 4 + 1], d[i * 4 + 2], d[i * 4 + 3]]).max(0) as u64;
                VERB_TIMING.with(|m| {
                    let mut m = m.borrow_mut();
                    let e = m.entry(format!("{label}#{ph}")).or_insert((0, 0));
                    e.0 += 1;
                    e.1 += us;
                });
            }
        }
    }
    if let Some(t) = outs.iter().find(|(n, _)| n == "elapsed_us") {
        let d = t.1.data();
        if d.len() >= 4 {
            let us = i32::from_le_bytes([d[0], d[1], d[2], d[3]]).max(0) as u64;
            let phase = VERB_PHASE.with(|v| *v.borrow());
            VERB_TIMING.with(|m| {
                let mut m = m.borrow_mut();
                // the first few decode steps go to their own bucket: if the
                // engine's CUDA-graph warmup is real, feed_warm's mean sits
                // visibly above feed's; if the two match, capture never
                // engaged and the whole launch-latency budget is headroom
                let key = if label == "feed" {
                    let cold = m.get("feed_cold").map(|e| e.0).unwrap_or(0);
                    let warm = m.get("feed_warm").map(|e| e.0).unwrap_or(0);
                    let done = m.get("feed").map(|e| e.0).unwrap_or(0);
                    // the FIRST single-token step alone: before it, no CUDA
                    // graph exists for this shape, so it measures the true
                    // un-graphed pass cost. feed_warm (the next 3) mixes cold
                    // and replayed steps and understates it - which is what
                    // made the graph-replay saving look like 5-8ms instead of
                    // its real value.
                    if phase.is_empty() && cold == 0 && warm == 0 && done == 0 {
                        "feed_cold".to_string()
                    } else if phase.is_empty() && warm < 3 && done == 0 {
                        "feed_warm".to_string()
                    } else {
                        format!("{phase}{label}")
                    }
                } else if label == "feed_all" || label == "feed_all_mtp" {
                    // first two verify passes bucket separately: if CUDA-graph
                    // capture engages on the batched shape, warm >> rest; if
                    // warm == rest, capture never engages for batch>1 and the
                    // whole verify tax is the un-graphed launch path.
                    let wkey = format!("{label}_warm");
                    let warm = m.get(wkey.as_str()).map(|e| e.0).unwrap_or(0);
                    let done = m.get(label).map(|e| e.0).unwrap_or(0);
                    if phase.is_empty() && warm < 2 && done == 0 {
                        wkey
                    } else {
                        format!("{phase}{label}")
                    }
                } else {
                    format!("{phase}{label}")
                };
                let e = m.entry(key).or_insert((0, 0));
                e.0 += 1;
                e.1 += us;
            });
        }
    }
}

fn timing_snapshot() -> Vec<(String, u64, u64)> {
    VERB_TIMING.with(|m| m.borrow().iter().map(|(k, v)| (k.clone(), v.0, v.1)).collect())
}

/// Parse a compute()'s logits outputs into Rows: sparse "topk_ids"/
/// "topk_logits" when the host knows the topk verb, dense "logits" from
/// hosts that predate it (the request input is simply ignored there).
fn rows_from_outs(
    outs: &[(String, Tensor)],
    n_rows: usize,
    vocab: usize,
) -> Result<Vec<Row>, String> {
    if let (Some(ti), Some(tv)) = (
        outs.iter().find(|(n, _)| n == "topk_ids"),
        outs.iter().find(|(n, _)| n == "topk_logits"),
    ) {
        return sparse_rows(&ti.1.data(), &tv.1.data(), n_rows);
    }
    let logits = outs
        .iter()
        .find(|(n, _)| n == "logits")
        .ok_or("ggml backend returned no \"logits\" output")?;
    dense_rows(&logits.1.data(), n_rows, vocab)
}

/// byte-level core of the sparse parse (see rows_from_outs), split out so
/// the contract is testable without wit-binding Tensors (whose host-target
/// constructors abort outside wasm)
fn sparse_rows(idata: &[u8], vdata: &[u8], n_rows: usize) -> Result<Vec<Row>, String> {
    if n_rows == 0 || idata.len() != vdata.len() || idata.len() % (n_rows * 4) != 0 {
        return Err("host returned malformed topk rows".into());
    }
    let per = idata.len() / n_rows;
    let mut rows = Vec::with_capacity(n_rows);
    for r in 0..n_rows {
        let ids: Vec<u32> = idata[r * per..(r + 1) * per]
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u32)
            .collect();
        let vals: Vec<f32> = vdata[r * per..(r + 1) * per]
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        rows.push(Row { ids: Some(ids), vals });
    }
    Ok(rows)
}

/// byte-level core of the dense fallback (see rows_from_outs)
fn dense_rows(data: &[u8], n_rows: usize, vocab: usize) -> Result<Vec<Row>, String> {
    let row = vocab * 4;
    if data.len() != row * n_rows {
        return Err(format!(
            "expected {} logit rows of {} bytes, got {} bytes - wrong model_volume \
             for this config, or the host predates per-position logits?",
            n_rows, row, data.len()
        ));
    }
    Ok(data
        .chunks_exact(row)
        .map(|r| {
            Row::dense(
                r.chunks_exact(4)
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        })
        .collect())
}

impl Session {
    /// ggml only: hand ONE image to the host, which encodes it and splices the
    /// result into this sequence at the current position. Returns the POSITIONS
    /// it consumed - not a token count, and not something the guest can derive:
    /// a dynamic-resolution model prices an image by its own grid, and M-RoPE
    /// numbers image positions differently again.
    ///
    /// The bytes cross as the file, not as pixels. Decoding, resizing, the
    /// vision encoder and the model's marker tokens all live behind the host's
    /// projector, so this app carries no image code at all.
    fn feed_image(&mut self, bytes: &[u8]) -> Result<usize, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("vision needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![(
                "image".to_string(),
                Tensor::new(&[bytes.len() as u32], TensorType::U8, bytes),
            )])
            .map_err(|e| {
                let e = nn_err("image", e);
                // A host that KNOWS the verb tags what went wrong with one of
                // its own markers. Anything else came from a host that does
                // not know it at all - and what such a host says ("missing
                // \"tokens\" input", "unknown input") is not a sentence anyone
                // can act on, so name the real condition instead.
                const KNOWN: &[&str] = &[
                    "[image_undecodable]", "[image_too_wide]", "[vision_unavailable]",
                    "[kv_pool_full]",
                ];
                if KNOWN.iter().any(|m| e.contains(m)) {
                    e
                } else {
                    format!(
                        "[vision_unsupported] this deployment's node cannot read images: its \
                         llama.cpp toolchain predates vision support, so the model never got \
                         the picture (host said: {e})"
                    )
                }
            })?;
        let n = outs
            .iter()
            .find(|(n, _)| n == "image_pos")
            .ok_or("[vision_unsupported] host returned no \"image_pos\" output")?;
        let data = n.1.data();
        if data.len() < 4 {
            return Err("host returned a malformed image_pos".into());
        }
        let pos = i32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if pos <= 0 {
            return Err("the model consumed no positions for this image".into());
        }
        Ok(pos as usize)
    }

    /// ggml only: feed `ids` and get EVERY position's logits row back
    /// (dims [n, vocab]) - the speculative verify pass: the target consumes
    /// the draft's proposals in ONE forward pass.
    fn feed_all(&mut self, cfg: &AppConfig, ids: &[u32]) -> Result<Vec<Row>, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let bytes: Vec<u8> = ids.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
        let outs = pool_retry(|_| {
            ctx.compute(vec![
                ("tokens".to_string(), Tensor::new(&[1, ids.len() as u32], TensorType::I32, &bytes)),
                ("all".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
                topk_input(),
                timing_input(),
            ])
            .map_err(|e| nn_err("compute", e))
        })?;
        note_timing("feed_all", &outs);
        rows_from_outs(&outs, ids.len(), cfg.vocab)
    }

    /// ggml only: this session's capabilities - (seq_id, recurrent, mtp,
    /// vision). seq_id is the handle another session on the SAME graph names
    /// to branch from it (`copy_from`); mtp = the loaded GGUF carries a
    /// multi-token-prediction head; vision = the volume carries a projector
    /// AND the node can drive it. Errors on hosts that predate the
    /// speculative toolchain, which is the capability probe: no caps, no
    /// speculative decode. The list has only grown, so an older host simply
    /// returns fewer values and each missing one reads as "no".
    /// {"d2h_probe": size_mb} -> [pinned_ok, pinned_us, pageable_us]. The
    /// engine times a real device->host copy into pinned and pageable memory
    /// (mm8 instrumentation; the CVM-side answer to where multi-row logits
    /// copies spend their ~20ms). Errors on engines without the verb.
    fn d2h_probe(&mut self, size_mb: i32) -> Result<[i32; 3], String> {
        let Session::Ggml { ctx } = self else {
            return Err("the d2h probe needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![(
                "d2h_probe".to_string(),
                Tensor::new(&[1], TensorType::I32, &size_mb.to_le_bytes()),
            )])
            .map_err(|e| nn_err("d2h_probe", e))?;
        let d2h = outs
            .iter()
            .find(|(n, _)| n == "d2h")
            .ok_or("host returned no \"d2h\" output (engine predates mm8)")?;
        let data = d2h.1.data();
        if data.len() < 12 {
            return Err("d2h output too short".into());
        }
        let v = |i: usize| {
            i32::from_le_bytes([data[i * 4], data[i * 4 + 1], data[i * 4 + 2], data[i * 4 + 3]])
        };
        Ok([v(0), v(1), v(2)])
    }

    /// ggml only: the host's cumulative llama decode-stage millis (mm21
    /// "gperf" verb) - [build, alloc, input, slot, mem-init, compute-call,
    /// output]. Monotonic; callers report start/end deltas.
    fn gperf(&mut self) -> Result<[i32; 8], String> {
        let Session::Ggml { ctx } = self else {
            return Err("gperf needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![(
                "gperf".to_string(),
                Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes()),
            )])
            .map_err(|e| nn_err("gperf", e))?;
        let g = outs
            .iter()
            .find(|(n, _)| n == "gperf")
            .ok_or("host returned no \"gperf\" output (engine predates mm21)")?;
        let data = g.1.data();
        if data.len() < 32 {
            return Err("gperf output too short".into());
        }
        let mut out = [0i32; 8];
        for (i, o) in out.iter_mut().enumerate() {
            *o = i32::from_le_bytes([data[i * 4], data[i * 4 + 1], data[i * 4 + 2], data[i * 4 + 3]]);
        }
        Ok(out)
    }

    fn caps(&mut self) -> Result<Caps, String> {
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![(
                "caps".to_string(),
                Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes()),
            )])
            .map_err(|e| nn_err("caps", e))?;
        let caps = outs
            .iter()
            .find(|(n, _)| n == "caps")
            .ok_or("host returned no \"caps\" output")?;
        let data = caps.1.data();
        if data.len() < 8 {
            return Err("caps output too short".into());
        }
        let v = |i: usize| {
            i32::from_le_bytes([data[i * 4], data[i * 4 + 1], data[i * 4 + 2], data[i * 4 + 3]])
        };
        Ok(Caps {
            seq: v(0),
            recurrent: v(1) != 0,
            mtp: data.len() >= 12 && v(2) != 0,
            vision: data.len() >= 16 && v(3) != 0,
            n_batch: if data.len() >= 20 && v(4) > 0 { Some(v(4) as u32) } else { None },
            host_tok: data.len() >= 24 && v(5) != 0,
            rewind_depth: if data.len() >= 28 { v(6).max(0) } else { 0 },
            mtp_fold: data.len() >= 32 && v(7) != 0,
            sync_ms: if data.len() >= 36 { v(8) } else { -1 },
            sync_calls: if data.len() >= 40 { v(9) } else { -1 },
            mtp_round: data.len() >= 44 && v(10) != 0,
            prefix_parks: data.len() >= 56 && v(13) > 0,
            prefix_wait: data.len() >= 60 && v(14) > 0,
            warming: if data.len() >= 64 { v(15).max(0) } else { 0 },
            parks: if data.len() >= 68 { v(16).max(0) } else { 0 },
            // the engine's array (ggml.rs "caps"): 16 protocol, 17 claims,
            // 18 parks, 19 end parks
            park_end: data.len() >= 80 && v(19) != 0,
        })
    }

    /// ggml only: MTP-aware feed of this sequence - the host runs an
    /// all-positions pass, mirrors every position into the model's own MTP
    /// head, and returns only the LAST logits row. The speculative prefill.
    fn feed_mtp(&mut self, cfg: &AppConfig, ids: &[u32]) -> Result<Row, String> {
        self.feed_mtp_declared(cfg, ids, None)
    }

    /// feed_mtp(), plus the mm34 prompt declaration beside a prompt's first
    /// chunk (see feed_declared).
    fn feed_mtp_declared(
        &mut self,
        cfg: &AppConfig,
        ids: &[u32],
        prompt: Option<Declare<'_>>,
    ) -> Result<Row, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let bytes: Vec<u8> = ids.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
        let mut inputs = vec![
            ("tokens".to_string(), Tensor::new(&[1, ids.len() as u32], TensorType::I32, &bytes)),
            ("mtp".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
            topk_input(),
            timing_input(),
        ];
        if let Some(Declare { prompt: all, marks, wait }) = prompt {
            let pb: Vec<u8> = all.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
            inputs.push(("prompt".to_string(),
                Tensor::new(&[1, all.len() as u32], TensorType::I32, &pb)));
            if !marks.is_empty() {
                let mb: Vec<u8> = marks.iter().flat_map(|&m| (m as i32).to_le_bytes()).collect();
                inputs.push(("marks".to_string(),
                    Tensor::new(&[marks.len() as u32], TensorType::I32, &mb)));
            }
            // mm36: rather wait for a warm-up of this prefix already under
            // way than read it concurrently (engines predating it ignore this)
            if wait {
                inputs.push(("prefix_wait".to_string(),
                    Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())));
            }
        }
        let outs = ctx.compute(inputs).map_err(|e| nn_err("compute", e))?;
        note_timing("feed_mtp", &outs);
        let mut rows = rows_from_outs(&outs, 1, cfg.vocab)?;
        Ok(rows.pop().unwrap())
    }

    /// ggml only: verify pass that ALSO harvests the target's MTP hidden
    /// rows for `real_seq` (the verify runs on a scratch branch, but the
    /// head state belongs to the real sequence).
    fn feed_all_mtp(
        &mut self,
        cfg: &AppConfig,
        ids: &[u32],
        real_seq: i32,
    ) -> Result<Vec<Row>, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let bytes: Vec<u8> = ids.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
        let outs = pool_retry(|_| {
            ctx.compute(vec![
                ("tokens".to_string(), Tensor::new(&[1, ids.len() as u32], TensorType::I32, &bytes)),
                ("all".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
                ("mtp_for".to_string(), Tensor::new(&[1], TensorType::I32, &real_seq.to_le_bytes())),
                topk_input(),
                timing_input(),
            ])
            .map_err(|e| nn_err("compute", e))
        })?;
        note_timing("feed_all_mtp", &outs);
        rows_from_outs(&outs, ids.len(), cfg.vocab)
    }

    /// ggml only: the model's own MTP head proposes up to k tokens (greedy,
    /// stops when its confidence drops below p_min). May return fewer or none.
    /// `obs`: fold the previous round's accepted tokens into the same call
    /// (mm19 engines, caps mtp_fold) - saves the mtp_accept round trip AND
    /// an arbiter grant per round. Only pass it when the host reports the
    /// capability; older hosts ignore unknown inputs at best.
    fn mtp_draft(&mut self, id_last: u32, k: usize, p_min_milli: i32,
                 obs: Option<(usize, &[u32])>) -> Result<Vec<u32>, String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let mut bytes = Vec::with_capacity(12);
        bytes.extend_from_slice(&(id_last as i32).to_le_bytes());
        bytes.extend_from_slice(&(k as i32).to_le_bytes());
        bytes.extend_from_slice(&p_min_milli.to_le_bytes());
        let mut inputs = vec![
            ("mtp_draft".to_string(), Tensor::new(&[3], TensorType::I32, &bytes)),
            timing_input(),
        ];
        if let Some((pos0, toks)) = obs {
            let mut ob = Vec::with_capacity((toks.len() + 1) * 4);
            ob.extend_from_slice(&(pos0 as i32).to_le_bytes());
            for t in toks {
                ob.extend_from_slice(&(*t as i32).to_le_bytes());
            }
            inputs.push((
                "mtp_obs".to_string(),
                Tensor::new(&[(toks.len() + 1) as u32], TensorType::I32, &ob),
            ));
        }
        let outs = ctx
            .compute(inputs)
            .map_err(|e| nn_err("mtp_draft", e))?;
        note_timing("mtp_draft", &outs);
        let draft = outs
            .iter()
            .find(|(n, _)| n == "draft")
            .ok_or("host returned no \"draft\" output")?;
        Ok(draft
            .1
            .data()
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u32)
            .collect())
    }

    /// ggml only: the FUSED speculative round (mm25 hosts, caps mtp_round) -
    /// the deferred observe, the head's k-draft chain, and the verify of
    /// [pending.., drafts..] in ONE call under one arbiter grant. Rewind
    /// mode only: the verify runs on THIS sequence with rows harvested for
    /// it. Returns the drafts and one Row per fed position. An error
    /// containing "[mtp_obs_failed]" means the folded observe failed BEFORE
    /// any decode - the harvest rows are intact, so recover exactly like
    /// the standalone path: explicit mtp_accept, then retry without obs.
    fn mtp_round(&mut self, cfg: &AppConfig, id_last: u32, k: usize,
                 p_min_milli: i32, obs: Option<(usize, &[u32])>,
                 pending: &[u32]) -> Result<(Vec<u32>, Vec<Row>), String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let mut bytes = Vec::with_capacity(12);
        bytes.extend_from_slice(&(id_last as i32).to_le_bytes());
        bytes.extend_from_slice(&(k as i32).to_le_bytes());
        bytes.extend_from_slice(&p_min_milli.to_le_bytes());
        let pbytes: Vec<u8> =
            pending.iter().flat_map(|&t| (t as i32).to_le_bytes()).collect();
        let outs = pool_retry(|retry| {
            let mut inputs = vec![
                ("mtp_round".to_string(), Tensor::new(&[3], TensorType::I32, &bytes)),
                ("tokens".to_string(),
                 Tensor::new(&[1, pending.len() as u32], TensorType::I32, &pbytes)),
                topk_input(),
                timing_input(),
                // mm31 opt-in: while another chat is generating on this engine the host may refuse the round
                // ([mtp_shared]); generate_mtp then finishes on plain steps, which the host merges into one batch
                // with the other chats' steps instead of taking the decode turn alone
                ("shared_ok".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
            ];
            // a round refused for pool room ran its observe before the
            // verify: it has landed, and must not be sent twice (pool_retry)
            if let (Some((pos0, toks)), false) = (obs, retry) {
                let mut ob = Vec::with_capacity((toks.len() + 1) * 4);
                ob.extend_from_slice(&(pos0 as i32).to_le_bytes());
                for t in toks {
                    ob.extend_from_slice(&(*t as i32).to_le_bytes());
                }
                inputs.push((
                    "mtp_obs".to_string(),
                    Tensor::new(&[(toks.len() + 1) as u32], TensorType::I32, &ob),
                ));
            }
            ctx.compute(inputs).map_err(|e| nn_err("mtp_round", e))
        })?;
        note_timing("mtp_round", &outs);
        let drafts: Vec<u32> = outs
            .iter()
            .find(|(n, _)| n == "draft")
            .ok_or("host returned no \"draft\" output")?
            .1
            .data()
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u32)
            .collect();
        let rows = rows_from_outs(&outs, pending.len() + drafts.len(), cfg.vocab)?;
        Ok((drafts, rows))
    }

    /// A batched step that keeps the draft head fed: one token, merged by the host with the other chats' steps, its
    /// row kept for this sequence's head (`fresh` starts the kept rows over). Returns the row, the rows kept so far
    /// (None when the host could not keep this one, or predates keeping: the head then cannot be caught up), and
    /// whether another chat is still generating on the engine.
    fn feed_keep(&mut self, cfg: &AppConfig, id: u32, fresh: bool) -> Result<(Row, Option<usize>, bool), String> {
        alive()?;
        let Session::Ggml { ctx } = self else {
            return Err("batched decoding needs the ggml backend".into());
        };
        let outs = pool_retry(|_| {
            ctx.compute(vec![
                ("tokens".to_string(), Tensor::new(&[1, 1], TensorType::I32, &(id as i32).to_le_bytes())),
                ("mtp_keep".to_string(), Tensor::new(&[1], TensorType::I32, &(if fresh { 2i32 } else { 1i32 }).to_le_bytes())),
                topk_input(),
                timing_input(),
            ]).map_err(|e| nn_err("feed", e))
        })?;
        note_timing("feed", &outs);
        let int = |name: &str| outs.iter().find(|(n, _)| n == name).and_then(|(_, t)| t.data().get(0..4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]])));
        let kept = int("kept").filter(|&k| k > 0).map(|k| k as usize);
        let shared = int("shared").map(|v| v != 0).unwrap_or(true);
        let mut rows = rows_from_outs(&outs, 1, cfg.vocab)?;
        Ok((rows.pop().unwrap(), kept, shared))
    }

    /// Feed the rows kept by batched steps (from position `pos0`) into the draft head: it stands on the latest
    /// position again and speculative rounds can resume. Returns the rows fed.
    fn mtp_catchup(&mut self, pos0: usize) -> Result<usize, String> {
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![("mtp_catchup".to_string(), Tensor::new(&[1], TensorType::I32, &(pos0 as i32).to_le_bytes())), timing_input()])
            .map_err(|e| nn_err("mtp_catchup", e))?;
        note_timing("mtp_catchup", &outs);
        let n = outs.iter().find(|(n, _)| n == "observed").and_then(|(_, t)| t.data().get(0..4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))).unwrap_or(0);
        Ok(n.max(0) as usize)
    }

    /// ggml only: mirror a verify round's accepted tokens into the MTP head
    /// (pairs them with the rows harvested by the last mtp-flagged pass).
    fn mtp_accept(&mut self, pos0: usize, tokens: &[u32]) -> Result<(), String> {
        let Session::Ggml { ctx } = self else {
            return Err("speculative decoding needs the ggml backend".into());
        };
        let mut bytes = Vec::with_capacity(4 + tokens.len() * 4);
        bytes.extend_from_slice(&(pos0 as i32).to_le_bytes());
        for &t in tokens {
            bytes.extend_from_slice(&(t as i32).to_le_bytes());
        }
        let outs = ctx
            .compute(vec![
                ("mtp_accept".to_string(), Tensor::new(&[(1 + tokens.len()) as u32], TensorType::I32, &bytes)),
                timing_input(),
            ])
            .map_err(|e| nn_err("mtp_accept", e))?;
        note_timing("mtp_accept", &outs);
        Ok(())
    }

    /// ggml only: the GGUF's own tokenizer (parse_special on - template
    /// markers map to their single special ids)
    fn tokenize(&mut self, text: &str) -> Result<Vec<u32>, String> {
        let Session::Ggml { ctx } = self else {
            return Err("host tokenization needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![
                ("tokenize".to_string(), Tensor::new(&[text.len() as u32], TensorType::U8, text.as_bytes())),
                timing_input(),
            ])
            .map_err(|e| nn_err("tokenize", e))?;
        note_timing("tokenize", &outs);
        let ids = outs
            .iter()
            .find(|(n, _)| n == "ids")
            .ok_or("host returned no \"ids\" output (toolchain predates the host tokenizer)")?;
        Ok(ids
            .1
            .data()
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u32)
            .collect())
    }

    /// ggml only: the whole vocabulary's raw byte pieces (one ~2-3MB copy
    /// per request replaces the guest tokenizer for decoding entirely)
    fn vocab_pieces(&mut self) -> Result<(Vec<u8>, Vec<u32>), String> {
        let Session::Ggml { ctx } = self else {
            return Err("host tokenization needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![
                ("vocab_pieces".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
                timing_input(),
            ])
            .map_err(|e| nn_err("vocab_pieces", e))?;
        note_timing("vocab_pieces", &outs);
        let bytes = outs
            .iter()
            .find(|(n, _)| n == "bytes")
            .ok_or("host returned no \"bytes\" output")?
            .1
            .data()
            .to_vec();
        let offsets: Vec<u32> = outs
            .iter()
            .find(|(n, _)| n == "offsets")
            .ok_or("host returned no \"offsets\" output")?
            .1
            .data()
            .chunks_exact(4)
            .map(|c| i32::from_le_bytes([c[0], c[1], c[2], c[3]]).max(0) as u32)
            .collect();
        if offsets.len() < 2 || offsets.last().copied().unwrap_or(0) as usize != bytes.len() {
            return Err("host returned a malformed piece table".into());
        }
        Ok((bytes, offsets))
    }

    /// ggml only: make THIS session an exact branch of `src_seq` (a sibling
    /// session on the same graph, at `src_fed` fed tokens). Attention KV is
    /// shared cells; recurrent state is copy-on-write - branching is free
    /// until this branch decodes. The speculative primitive that replaces
    /// rewind: verify draft tokens on a branch, adopt the branch on full
    /// accept, re-feed only the accepted tokens on partial accept.
    /// ggml only (mm37): ask the engine to park this sequence whole when the
    /// session ends - prompt plus answer - so the conversation's next turn,
    /// which replays the answer as its ids, branches off its end. Best
    /// effort: an engine without it (caps[17] = 0) is simply not asked.
    fn request_end_park(&mut self) {
        if !self.caps().map(|c| c.park_end).unwrap_or(false) {
            return;
        }
        let Session::Ggml { ctx } = self else { return };
        let _ = ctx.compute(vec![
            ("park_end".to_string(), Tensor::new(&[1], TensorType::I32, &1i32.to_le_bytes())),
            timing_input(),
        ]);
    }

    fn copy_from(&mut self, src_seq: i32, src_fed: usize) -> Result<(), String> {
        let Session::Ggml { ctx } = self else {
            return Err("copy_from needs the ggml backend".into());
        };
        let mut bytes = Vec::with_capacity(8);
        bytes.extend_from_slice(&src_seq.to_le_bytes());
        bytes.extend_from_slice(&(src_fed as i32).to_le_bytes());
        let outs = ctx
            .compute(vec![
                ("copy_from".to_string(), Tensor::new(&[2], TensorType::I32, &bytes)),
                timing_input(),
            ])
            .map_err(|e| nn_err("copy_from", e))?;
        note_timing("copy_from", &outs);
        Ok(())
    }

    /// ggml only: drop this session's tokens from `n_keep` onward. Plain
    /// attention models always honor it; recurrent/hybrid models only when
    /// caps' rewind_depth covers the tail being dropped (host recurrent
    /// snapshots) - never call it deeper than that. The no-branch
    /// speculative primitive: verify the draft on THIS session, rewind the
    /// rejected tail, and the sequence id and batch shape the engine sees
    /// never change.
    fn rewind_to(&mut self, n_keep: usize) -> Result<(), String> {
        let Session::Ggml { ctx } = self else {
            return Err("rewind needs the ggml backend".into());
        };
        let outs = ctx
            .compute(vec![
                ("rewind".to_string(), Tensor::new(&[1], TensorType::I32, &(n_keep as i32).to_le_bytes())),
                timing_input(),
            ])
            .map_err(|e| nn_err("rewind", e))?;
        note_timing("rewind", &outs);
        Ok(())
    }
}

/// Vet a request's attachments against the model and the deployment's limits,
/// BEFORE any of the expensive machinery starts. Returns how many images the
/// turn carries.
///
/// Everything here fails with a sentence naming the thing to change, because
/// every one of these is a mistake someone can only fix if they know which of
/// four different reasons stopped them: this model cannot see, this backend
/// cannot see, too many pictures, or one picture too large.
/// The newest message, when the request ends with one from the user, may
/// take at most max_message_tokens of text. Older ones got in under whatever
/// limit stood then, and refusing them now would end the chat for good.
fn check_message_tokens(cfg: &AppConfig, tok: &Tok, messages: &[ChatMsg]) -> Result<(), String> {
    let max = cfg.max_message_tokens;
    let Some(m) = messages.last().filter(|m| max > 0 && m.role == "user") else {
        return Ok(());
    };
    let n = tok.encode_ids(&m.content, false)?.len();
    if n > max {
        return Err(format!(
            "[message_too_long] this message is {n} tokens, and one message may be at most {max} \
             (about {} words). Shorten it, or send it in parts.",
            max * 3 / 4
        ));
    }
    Ok(())
}

fn check_images(
    raw: &serde_json::Value,
    cfg: &AppConfig,
    messages: &[ChatMsg],
) -> Result<usize, String> {
    let n: usize = messages.iter().map(|m| m.images.len()).sum();
    if n == 0 {
        return Ok(0);
    }
    // A configured vision service reads for EVERY model, so the serving
    // model's own inability is no longer a reason to refuse the turn - the
    // picture goes to the sibling deployment instead (see apply_vision).
    if (!cfg.vision || cfg.backend != "ggml") && cfg.vision_service.is_none() {
        let others: Vec<String> = available_models(raw)
            .iter()
            .filter(|e| e.cfg.vision && e.cfg.backend == "ggml")
            .map(|e| e.cfg.name.clone())
            .collect();
        return Err(format!(
            "[no_vision] {} cannot read images{}",
            cfg.name,
            if others.is_empty() {
                ". No model attached to this deployment can; attach a vision model volume \
                 (weights plus an mmproj projector) and add it to the config's catalog, or \
                 point the config's vision_service at an image-reader deployment and every \
                 model here gains the capability"
                    .to_string()
            } else {
                format!(", but this deployment also serves {} - select it and resend", others.join(", "))
            }
        ));
    }
    if n > cfg.max_images {
        return Err(format!(
            "[too_many_images] {n} images in one request; this deployment allows {} \
             (each one costs about {} tokens of the context window)",
            cfg.max_images, cfg.image_tokens
        ));
    }
    if let Some(big) = messages
        .iter()
        .flat_map(|m| m.images.iter())
        .find(|b| b.len() > cfg.max_image_bytes)
    {
        return Err(format!(
            "[image_too_large] an image is {} KB; the limit is {} KB - resize it before \
             sending (the playground does this in the browser)",
            big.len() / 1024,
            cfg.max_image_bytes / 1024
        ));
    }
    Ok(n)
}

/// mm33: turn linked videos into bytes. The fetch happens HERE, inside the
/// enclave over the deployment's egress, never in the browser: the linked
/// host learns that some enclave fetched its file, nothing about who asked.
/// Direct files only (mp4/mov, webm/mkv, avi by magic); a page that embeds
/// a player is not a file and is refused with that sentence. Bounded by the
/// same byte cap as an upload, so a link cannot buy more than an upload can.
fn resolve_video_links(cfg: &AppConfig, messages: &mut [ChatMsg]) -> Result<(), String> {
    if messages.iter().all(|m| m.video_links.is_empty()) {
        return Ok(());
    }
    if !cfg.remote_media {
        return Err("[remote_media_off] this deployment does not fetch linked videos - upload the file instead".into());
    }
    for m in messages.iter_mut() {
        for link in std::mem::take(&mut m.video_links) {
            let mut url = link.clone();
            let mut resp = None;
            for _ in 0..4 {
                let r = http::request(
                    http::HttpReq::get(&url).timeout(90).max_bytes(cfg.max_video_bytes + 1),
                )
                .map_err(|e| format!("[video_fetch_failed] could not fetch the linked video: {e}"))?;
                if (301..=308).contains(&r.status) {
                    if let Some(next) = r.location.clone() {
                        let next = http::resolve_url(&url, &next);
                        if !(next.starts_with("http://") || next.starts_with("https://")) {
                            return Err("[video_fetch_failed] the link redirected somewhere that is not http(s)".into());
                        }
                        url = next;
                        continue;
                    }
                }
                resp = Some(r);
                break;
            }
            let r = resp.ok_or("[video_fetch_failed] the link redirected too many times")?;
            if r.status != 200 {
                return Err(format!("[video_fetch_failed] the linked host answered HTTP {}", r.status));
            }
            if r.truncated || r.body.len() > cfg.max_video_bytes {
                return Err(format!(
                    "[video_too_large] the linked video is over this deployment's {} MB limit",
                    cfg.max_video_bytes >> 20
                ));
            }
            if video_kind(&r.body).is_none() {
                return Err("[video_undecodable] the link did not return a video file (mp4, mov, webm, mkv or avi) - \
                            a page with a player, a YouTube link or a playlist is not a file; link the file itself".into());
            }
            m.videos.push(r.body);
        }
    }
    Ok(())
}

/// mm33: vet video attachments BEFORE the stream opens, like check_images:
/// the serving model must accept video, one clip per turn, within the byte cap.
fn check_videos(raw: &serde_json::Value, cfg: &AppConfig, messages: &[ChatMsg]) -> Result<usize, String> {
    let n: usize = messages.iter().map(|m| m.videos.len()).sum();
    if n == 0 {
        return Ok(0);
    }
    if !(cfg.video && cfg.vision && cfg.backend == "ggml") {
        let others: Vec<String> = available_models(raw)
            .iter()
            .filter(|e| e.cfg.video && e.cfg.vision && e.cfg.backend == "ggml")
            .map(|e| e.cfg.name.clone())
            .collect();
        return Err(format!(
            "[no_video] {} cannot watch video{}",
            cfg.name,
            if others.is_empty() {
                ". No model on this deployment can; a video-capable entry needs a vision \
                 volume (weights plus mmproj) with \"video\": true in its catalog entry"
                    .to_string()
            } else {
                format!(", but this deployment also serves {} - select it and resend", others.join(", "))
            }
        ));
    }
    if messages.iter().any(|m| m.videos.len() > 1) {
        return Err("[too_many_videos] one video per message (each one costs video_frames encoder \
                    passes and video_frames * image_tokens of the context window)".into());
    }
    if let Some(big) = messages.iter().flat_map(|m| m.videos.iter()).find(|b| b.len() > cfg.max_video_bytes) {
        return Err(format!(
            "[video_too_large] the video is {} MB; the limit is {} MB - trim or re-encode it before sending",
            big.len() >> 20,
            cfg.max_video_bytes >> 20
        ));
    }
    Ok(n)
}

/// What the host says this session can do (see Session::caps).
struct Caps {
    seq: i32,
    #[allow(dead_code)] // read through the tuple destructuring in open_spec
    recurrent: bool,
    mtp: bool,
    vision: bool,
    /// the host's real ubatch cap; None on hosts that predate its export.
    /// Prefill chunks size to it, so a fleet ENCLAVE_GGML_N_BATCH re-save
    /// delivers fewer, bigger prefill passes with no app change.
    n_batch: Option<u32>,
    /// the host exports its GGUF tokenizer ("tokenize"/"vocab_pieces")
    host_tok: bool,
    /// recurrent-snapshot rewind depth: > 0 means "rewind" of up to that
    /// many trailing tokens of the LAST decode works even on recurrent/
    /// hybrid models (the host context keeps per-token state snapshots).
    /// The lookup loop then verifies on the REAL sequence and rewinds the
    /// rejected tail - stable sequence and shape keep the engine's graph
    /// caches hot - instead of branch-verify. 0 on hosts that predate the
    /// export or contexts without snapshots: branch via copy_from.
    rewind_depth: i32,
    /// mtp observe-fold: "mtp_draft" accepts a companion "mtp_obs" input
    /// (mm19+), replacing the per-round mtp_accept trip and its arbiter
    /// grant. false on older hosts: keep the explicit accept.
    mtp_fold: bool,
    /// cumulative CUDA stream-sync ms / call count since process start
    /// (mm20 sync-instr; -1 = engine predates it). Generations report the
    /// DELTA as "sync_ms"/"sync_calls" - the per-decode fixed-cost probe.
    sync_ms: i32,
    sync_calls: i32,
    /// fused speculative round: "mtp_round" runs the deferred observe, the
    /// head's draft chain and the verify in ONE call under one arbiter
    /// grant (mm25+). false on older hosts: keep the two-call loop.
    mtp_round: bool,
    /// mm35: the engine parks a declared prefix at the positions a guest
    /// marks beside its prompt declaration (see Prompt::marks). false on
    /// older hosts, where the marks are ignored.
    prefix_parks: bool,
    /// mm36: the engine refuses a first chunk sent with "prefix_wait" while
    /// another context prepares the same prefix (PREFIX_WARMING_MARKER).
    /// Informational - the input is harmless on engines predating it.
    #[allow(dead_code)]
    prefix_wait: bool,
    /// mm36: prefixes being prepared right now, and parks standing - both
    /// are compute that already happened in this very process, the proof
    /// warm_one's probe feed exists to obtain
    warming: i32,
    parks: i32,
    /// mm37: the engine parks a finished sequence whole when asked
    /// ({"park_end": [1]}), so the next turn branches off the answer's end
    park_end: bool,
}

/// Everything speculative decoding needs beyond the target session: the
/// draft session plus one scratch branch per model, with the sequence ids
/// to branch from / adopt into. Opened non-retrying: a busy slot or a host
/// without the speculative verbs degrades to plain decode - drafting is an
/// accelerator, never a dependency.
struct SpecRig {
    dsess: Session,
    tscr: Session,
    dscr: Session,
    t_seq: i32,
    d_seq: i32,
    tscr_seq: i32,
    dscr_seq: i32,
}

fn open_spec(
    cfg: &AppConfig,
    dcfg: &AppConfig,
    target: ExecutionTarget,
    sess: &mut Session,
) -> Result<SpecRig, String> {
    let t_seq = sess.caps()?.seq; // also the host capability probe
    let mut dsess = Session::open(dcfg, target)?;
    let d_seq = dsess.caps()?.seq;
    let mut tscr = Session::open(cfg, target)?;
    let tscr_seq = tscr.caps()?.seq;
    let mut dscr = Session::open(dcfg, target)?;
    let dscr_seq = dscr.caps()?.seq;
    Ok(SpecRig { dsess, tscr, dscr, t_seq, d_seq, tscr_seq, dscr_seq })
}

/// The MTP rig: just the target scratch branch - the model drafts for
/// itself through the host's head context, so no draft model, no draft
/// sessions, half the slot cost of a model-draft rig.
struct MtpRig {
    /// the scratch branch for branch-commit rounds; None when the host keeps recurrent snapshots deep enough to
    /// rewind on the real sequence (rewind-commit never touches the branch, and an idle branch still held one of the
    /// engine's session slots for the whole answer - a third of a chat's slots, so a third of the chats that could run)
    tscr: Option<Session>,
    t_seq: i32,
    tscr_seq: i32,
}
/// the scratch branch, for the branch-commit paths that use it
fn scratch(t: &mut Option<Session>) -> Result<&mut Session, String> {
    t.as_mut().ok_or_else(|| "internal: a branch-commit round without its scratch branch".to_string())
}
/// open the scratch branch only for a host that cannot rewind on the real sequence (rewind_depth 0)
fn open_scratch(cfg: &AppConfig, target: ExecutionTarget, rewind_depth: i32) -> Result<(Option<Session>, i32), String> {
    if rewind_depth > 0 {
        return Ok((None, -1));
    }
    let mut t = Session::open(cfg, target)?;
    let seq = t.caps()?.seq;
    Ok((Some(t), seq))
}

fn open_mtp(
    cfg: &AppConfig,
    target: ExecutionTarget,
    sess: &mut Session,
) -> Result<MtpRig, String> {
    let caps = sess.caps()?; // also the host capability probe
    if !caps.mtp {
        return Err("this model volume carries no MTP head (use an *-mtp volume, or name a draft model)".into());
    }
    // DEPTH GUARD (2026-08-03, mm18): MTP under a recurrent-snapshot
    // context works (locally proven: depth 1 on CUDA, rewind-commit,
    // +50% over plain) but the head context adds its own full-window
    // attention KV on top of the snapshot groups' VRAM, and at depth 4 on
    // a 27b/25%-share at the 256K node window the sum sits AT the MPS
    // pinned-memory limit - where an over-limit allocation BLOCKS instead
    // of failing, wedging the decode turn forever. Depths 3-4 are allowed
    // when the deployment shrank its pool (nnCtx <= 128K, forwarded to the
    // guest as ENCLAVE_GGML_N_CTX) - that frees several GB, which is the
    // knob's whole point. Deeper than 4 stays refused with MTP.
    if caps.rewind_depth > 2 {
        let n_ctx: u64 = std::env::var("ENCLAVE_GGML_N_CTX")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(u64::MAX);
        if caps.rewind_depth > 4 || n_ctx > 131072 {
            return Err(
                "[mtp_snapshots] this deployment's nnRsSeq depth plus the MTP head's KV \
                 can exceed the share's pinned-VRAM limit, which wedges instead of \
                 failing (seen at depth 4 on a 27b at 256K). With MTP use nnRsSeq <= 2, \
                 or nnRsSeq <= 4 with nnCtx <= 131072; draft:\"lookup\" has no depth cap"
                    .into(),
            );
        }
    }
    let t_seq = caps.seq;
    let (tscr, tscr_seq) = open_scratch(cfg, target, caps.rewind_depth)?;
    Ok(MtpRig { tscr, t_seq, tscr_seq })
}

/// Prompt-lookup uses the same rig shape as MTP (target + one scratch
/// branch) but needs no head - only the branch-verify verbs, so any ggml
/// model qualifies.
fn open_lookup(
    cfg: &AppConfig,
    target: ExecutionTarget,
    sess: &mut Session,
) -> Result<MtpRig, String> {
    let caps = sess.caps()?; // also the host capability probe
    let (tscr, tscr_seq) = open_scratch(cfg, target, caps.rewind_depth)?;
    Ok(MtpRig { tscr: tscr, t_seq: caps.seq, tscr_seq })
}

#[derive(Clone)]
struct GenParams {
    max_new: usize,
    sample: SampleParams,
    stop_strings: Vec<String>,
    /// tokens the reply may spend inside its <think> block before the block
    /// is forced shut (0 = uncapped).
    think_budget: usize,
    /// did the prompt force-open a <think> block? Tracked SEPARATELY from the
    /// budget, because "no cap on the block" and "there is no block" are not
    /// the same thing: the reply-is-looping rescue below has to know it is
    /// inside a reasoning block even when nothing caps it.
    think_open: bool,
    /// identical consecutive token blocks that end a degenerate reply
    /// (0 = off). Unlike think_budget this applies to the whole reply.
    loop_reps: usize,
    /// mm37: this generation is a chat turn whose answer the client keeps as
    /// ids - ask the engine to park the finished sequence (request_end_park)
    park_end: bool,
}

struct GenStats {
    target: String,
    prompt_tokens: usize,
    tokens: usize,
    /// mm37: the generated token ids themselves (`tokens` of them)
    ids: Vec<u32>,
    load_ms: u128,
    prefill_ms: u128,
    decode_ms: u128,
    finish_reason: &'static str,
    text: String,
    /// speculative decoding counters (0/0 on the plain path): how many
    /// tokens the draft proposed and how many the target accepted
    drafted: usize,
    accepted: usize,
    /// the think budget ran out and the server closed the block (see ThinkGuard)
    think_forced: bool,
    /// images the host encoded into this prompt, and the positions they
    /// actually cost (0/0 on a text turn). The positions are the host's own
    /// figure, not the config's budget estimate, so a deployment can see what
    /// its window is really being spent on.
    images: usize,
    image_pos: usize,
}


/// The incremental text pipeline shared by the plain and speculative decode
/// loops: push sampled tokens one at a time; it detokenizes the sequence,
/// holds back the longest stop string so one is never partially emitted,
/// sends stable deltas, and reports a stop-string hit.
enum Pushed {
    More,        // keep generating
    Stopped,     // a stop string landed; text is truncated at the match
    Gone,        // client disconnected mid-emit
}
/// The tokenizer's incremental decoder: one per generation. Replaces the
/// old whole-history re-decode (tok.decode(&generated) EVERY token - O(n^2)
/// over a reply, and a full-text stop-string scan on top). The stream hands
/// back each token's text the moment its bytes complete a character;
/// partial UTF-8 is withheld by the stream itself, so the old U+FFFD tail
/// check is gone with the quadratic work.
type TokStream<'a> = tokenizers::tokenizer::DecodeStream<
    'a,
    tokenizers::ModelWrapper,
    tokenizers::NormalizerWrapper,
    tokenizers::PreTokenizerWrapper,
    tokenizers::PostProcessorWrapper,
    tokenizers::DecoderWrapper,
>;

/// The decode side of a Tok: an incremental tokenizer stream (Local) or the
/// piece table with UTF-8 withholding done by hand (Host - a piece can end
/// mid-character; bytes wait in `pending` until they complete one).
enum Detok<'a> {
    Stream(TokStream<'a>),
    Table { pieces: &'a [u8], offsets: &'a [u32], pending: Vec<u8> },
}

impl<'a> Detok<'a> {
    fn step(&mut self, next: u32) -> Option<String> {
        match self {
            Detok::Stream(st) => match st.step(next) {
                Ok(Some(d)) if !d.is_empty() => Some(d),
                _ => None,
            },
            Detok::Table { pieces, offsets, pending } => {
                let i = next as usize;
                if i + 1 < offsets.len() {
                    let (a, b) = (offsets[i] as usize, offsets[i + 1] as usize);
                    pending.extend_from_slice(&pieces[a..b]);
                }
                let valid = match std::str::from_utf8(pending) {
                    Ok(_) => pending.len(),
                    Err(e) => e.valid_up_to(),
                };
                if valid == 0 {
                    return None;
                }
                let out = String::from_utf8_lossy(&pending[..valid]).into_owned();
                pending.drain(..valid);
                Some(out)
            }
        }
    }
}

struct TextOut<'a> {
    detok: Detok<'a>,
    emit: &'a dyn Fn(&str) -> bool,
    stops: &'a [String],
    holdback: usize,
    generated: Vec<u32>,
    emitted: usize,
    text: String,
}
impl<'a> TextOut<'a> {
    fn new(tok: &'a Tok, emit: &'a dyn Fn(&str) -> bool, stops: &'a [String]) -> TextOut<'a> {
        let detok = match tok {
            Tok::Local(t) => Detok::Stream(t.decode_stream(true)),
            Tok::Host { pieces, offsets, .. } => {
                Detok::Table { pieces, offsets, pending: Vec::new() }
            }
        };
        TextOut {
            detok, emit, stops,
            holdback: stops.iter().map(|s| s.len()).max().unwrap_or(0),
            generated: Vec::new(), emitted: 0, text: String::new(),
        }
    }
    fn push(&mut self, next: u32) -> Pushed {
        self.generated.push(next);
        let delta = match self.detok.step(next) {
            Some(d) => d,
            None => return Pushed::More, // withheld partial char, special token, or a decoder hiccup
        };
        // a stop string can only COMPLETE inside (old holdback tail + delta):
        // scan that window, not the whole reply (backed off to a char boundary)
        let mut sf = self.text.len().saturating_sub(self.holdback);
        self.text.push_str(&delta);
        while sf > 0 && !self.text.is_char_boundary(sf) {
            sf -= 1;
        }
        if let Some(pos) = self
            .stops
            .iter()
            .filter_map(|s| self.text[sf..].find(s.as_str()).map(|p| p + sf))
            .min()
        {
            self.text.truncate(pos);
            if pos > self.emitted {
                if !(self.emit)(&self.text[self.emitted..pos]) { return Pushed::Gone; }
                self.emitted = pos;
            }
            return Pushed::Stopped;
        }
        let visible = self.text.len().saturating_sub(self.holdback);
        if visible > self.emitted {
            if let Some(delta) = self.text.get(self.emitted..visible) {
                if !(self.emit)(delta) { return Pushed::Gone; }
                self.emitted = visible;
            }
        }
        Pushed::More
    }
    /// send whatever the holdback was withholding (end of generation)
    fn flush(&mut self) {
        if self.text.len() > self.emitted {
            if let Some(delta) = self.text.get(self.emitted..) {
                let _ = (self.emit)(delta);
            }
        }
    }
    /// Push a run of tokens the SERVER chose rather than the model (the
    /// think-budget close). They are ordinary tokens in every other respect -
    /// visible, counted, part of the rep-penalty window. Stop strings cannot
    /// occur inside a run this short and fixed, so the only outcome worth
    /// reporting is a client disconnect: false = gone.
    fn push_forced(&mut self, ids: &[u32]) -> bool {
        for &t in ids {
            if matches!(self.push(t), Pushed::Gone) {
                return false;
            }
        }
        true
    }
    /// the repetition-penalty window: the freshest `w` sampled tokens,
    /// falling back to the prompt tail before anything is generated
    fn recent(&self, prompt_ids: &[u32], w: usize) -> Vec<u32> {
        if self.generated.is_empty() {
            prompt_ids[prompt_ids.len().saturating_sub(w)..].to_vec()
        } else {
            self.generated[self.generated.len().saturating_sub(w)..].to_vec()
        }
    }
}

const THINK_CLOSE: &str = "</think>";
/// What the server writes into the reply to force the block shut. The leading
/// newline lands the tag on its own line even when the budget cut the model
/// off mid-word; the trailing pair matches how the qwen3.x templates end a
/// think block, so the answer starts exactly where the model expects it to.
const THINK_CLOSE_TEXT: &str = "\n</think>\n\n";

/// The think-budget watchdog: it keeps a reasoning model from spending a
/// whole reply inside <think>. Left alone, a model that loops in the block -
/// re-deriving the same step, second-guessing the same answer - runs to
/// max_new and the user gets a wall of reasoning and no answer at all.
///
/// At the budget the block is FORCE-CLOSED: THINK_CLOSE_TEXT is pushed into
/// the visible reply and fed to the model as real tokens on the real
/// sequence, so the model's own context says the reasoning is over and it
/// writes the answer with what it has. Every decode path does the feed its
/// own way (plain, speculative, MTP) but they all inject the same tokens at
/// the same point: right after a sampled token is pushed and before it is
/// fed, where the sequence is in a known state.
///
/// The block is open from the very first generated token whenever the prompt
/// force-opened it (ThinkTurn::Open - the only way these templates start
/// one), so the in-block count IS out.generated.len(). A model that opens a
/// block by itself mid-reply is not tracked; nothing in the qwen3.x family
/// does that, because the template already wrote the opening tag.
/// Stops a reply that has collapsed into a loop.
///
/// This exists because ThinkGuard does NOT cover the case: it only arms on a
/// turn whose prompt force-opened a `<think>` block, so a model that reasons
/// in ordinary prose - "Thinking Process:" as literal text, which is exactly
/// what fable-fusion does with thinking off - has no guard at all. Observed
/// live 2026-07-29 on "write a haiku about secure enclaves": the reply
/// repeated one seven-token phrase until it hit max_new_cap, 80k tokens of
/// the same line.
///
/// Sampling settings reduce the odds (top_k especially) but cannot promise
/// anything: a degenerate loop is always reachable, so the decoder needs a
/// hard stop and not just better odds.
///
/// Detection is exact-block, not fuzzy: the tail must be one identical run of
/// tokens repeated N times. That will not catch a drifting near-repeat, but
/// it also cannot fire on prose that merely rhymes or a list with a shared
/// prefix - and a false stop truncates someone's real answer, which is worse
/// than a loop that runs a little longer before tripping.
struct LoopGuard {
    /// identical consecutive blocks that end the reply; 0 = off
    reps: usize,
    /// longest repeating unit considered, in tokens
    max_period: usize,
}

impl LoopGuard {
    fn new(reps: usize) -> LoopGuard {
        // 512, not 64. The unit a stuck model repeats is not a phrase, it is a
        // PARAGRAPH: measured 2026-08-15, qwen3.8 spent ~18k tokens restating
        // the same 200-token plan ("Let me write the game now. I'll create the
        // HTML file...") after its think block was force-closed. At 64 the
        // repeating unit was longer than anything the detector could see, so
        // the guard scanned the whole reply and found nothing.
        LoopGuard { reps, max_period: 512 }
    }

    /// Short blocks need more evidence: a couple of repeated newlines or a
    /// run of dashes in a table is ordinary text, while the same twelve
    /// tokens four times over is not.
    ///
    /// Long blocks are the other extreme and need LESS. Prose does not restate
    /// a whole paragraph word for word, so three of them is already proof;
    /// demanding the full `reps` there means a 200-token paragraph has to
    /// repeat forty times - eight thousand tokens - before anything notices.
    fn required(&self, period: usize) -> usize {
        match period {
            1 => self.reps * 6,
            2..=4 => self.reps * 3,
            5..=63 => self.reps,
            _ => self.reps.min(3),
        }
    }

    fn tripped(&self, g: &[u32]) -> bool {
        if self.reps == 0 {
            return false;
        }
        for period in 1..=self.max_period {
            let need = self.required(period);
            let span = period * need;
            // NOT `break`: required() demands extra repeats of short blocks,
            // so span does not grow monotonically with period (period 3 wants
            // 36 tokens, period 7 only 28). Bailing at the first period that
            // does not fit skipped every longer one - which is to say, the
            // whole class of failure this guard exists for.
            if g.len() < span {
                continue;
            }
            // O(1) reject before the O(span) walk: if the last token does not
            // match the one a period back, this period cannot be the unit.
            // Scanning to 512 without it costs ~400k comparisons per token,
            // which is the reason the ceiling was low in the first place.
            if g[g.len() - 1] != g[g.len() - 1 - period] {
                continue;
            }
            let tail = &g[g.len() - span..];
            let first = &tail[..period];
            if tail.chunks(period).all(|c| c == first) {
                return true;
            }
        }
        false
    }
}

/// Why a reasoning block was closed for the model: what the reader sees in the status line.
fn think_close_note(by_loop: bool, budget: usize) -> String {
    if by_loop {
        return "the reasoning block was repeating itself - closing it so the answer can \
                start, instead of ending the reply with nothing but thinking in it"
            .to_string();
    }
    format!(
        "the think budget of {} tokens is spent and the reasoning block is still open - \
         closing it so the answer can start",
        budget
    )
}

struct ThinkGuard {
    budget: usize, // 0 = uncapped; the block is still TRACKED
    open: bool,
    scanned: usize, // bytes of out.text already searched for the closing tag
    close: Vec<u32>,
    forced: bool,
    /// close on the next check whatever the budget says (the loop rescue)
    force_now: bool,
    /// the rescue has been spent; a reply only gets one
    by_loop: bool,
}

impl ThinkGuard {
    fn new(budget: usize, think_open: bool, tok: &Tok) -> ThinkGuard {
        // a tokenizer that cannot produce the closing tag leaves the guard
        // off: a close we cannot write is better than a mangled reply
        let close = if think_open { tok.think_close_ids() } else { Vec::new() };
        ThinkGuard {
            budget,
            open: !close.is_empty(),
            scanned: 0,
            close,
            forced: false,
            force_now: false,
            by_loop: false,
        }
    }

    /// The reply has collapsed into a loop. If that is happening INSIDE the
    /// reasoning block then the BLOCK is what is stuck, and ending the reply
    /// there is how a user gets a page of thinking and no answer at all - the
    /// worst outcome available, since the model had not yet written a word
    /// meant for them. So the block is force-closed instead and the answer
    /// generates outside it, exactly as when the budget runs out.
    ///
    /// Once per reply. A model that loops AGAIN after the block is shut is
    /// genuinely degenerate, and then stopping is right.
    fn take_loop(&mut self) -> bool {
        if !self.open || self.by_loop {
            return false;
        }
        self.by_loop = true;
        self.force_now = true;
        true
    }

    /// Called after each pushed token: is the budget spent with the block
    /// still open? The guard falls silent for the rest of the reply either
    /// way - once the model closes the block on its own, or once we have.
    fn over(&mut self, out: &TextOut) -> bool {
        if !self.open {
            return false;
        }
        // the tag can straddle two pushes, so re-read its own length of
        // already-scanned text; incremental detokenization can also rewrite
        // the tail (a replacement char completing into a shorter char), hence
        // the clamp and the walk back to a char boundary
        let mut from = self.scanned.saturating_sub(THINK_CLOSE.len()).min(out.text.len());
        while from > 0 && !out.text.is_char_boundary(from) {
            from -= 1;
        }
        if out.text[from..].contains(THINK_CLOSE) {
            self.open = false;
            return false;
        }
        self.scanned = out.text.len();
        // budget 0 is UNCAPPED, not "close immediately": only a rescue closes
        // a block that nothing caps
        if !self.force_now && (self.budget == 0 || out.generated.len() < self.budget) {
            return false;
        }
        self.open = false;
        self.forced = true;
        true
    }

    fn note(&self) -> String {
        think_close_note(self.by_loop, self.budget)
    }
}

/// Run the full completion; `emit` receives text deltas as they stabilize,
/// `status` receives progress lines. Both return false when the client is
/// gone. Status events double as keepalive bytes during the one long silence
/// (cold session init; the host caches sessions). With `draft` set (a
/// same-tokenizer catalog sibling), decoding is SPECULATIVE: the draft
/// proposes draft_tokens ahead, the target verifies them in one pass, and
/// every accepted token skips a full target step; any draft-side failure
/// falls back to plain decode with a status note.
///
/// A full KV pool (pool_refused) does not end the answer. A refused
/// step first gets one short retry in place (pool_retry); still refused, the
/// attempt steps aside - its session goes with it, handing every cell it
/// held back to the pool - and once there may be room again a fresh attempt
/// picks the answer up where it stopped: the prompt is prefilled (branched
/// off the turn's own park when it still stands), the tokens already
/// generated are fed behind it (feed_answer), and decoding continues through
/// the same Answer, so the reader sees one unbroken reply.
fn generate(
    cfg: &AppConfig,
    tok: &Tok,
    prompt: &Prompt,
    target: ExecutionTarget,
    tname: &str,
    p: &GenParams,
    draft: &DraftPlan,
    emit: &dyn Fn(&str) -> bool,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    if cfg.backend == "upstream" {
        return generate_upstream(cfg, tok, prompt, tname, p, emit, status);
    }
    if let Some(fast) = shield_off_cfg(cfg, prompt, SHIELD_OFF.with(|s| s.get())) {
        let q = shield_off_params(cfg, p);
        let began = std::cell::Cell::new(false);
        let emit_fast = |t: &str| {
            began.set(true);
            emit(t)
        };
        match generate_upstream(&fast, tok, prompt, "the engine outside the enclave", &q, &emit_fast, status) {
            Ok(s) => return Ok(s),
            // it does not answer or is busy: the model runs as it does without it. A reply that has begun is not begun again
            Err(e) if !began.get() && !CLIENT_GONE.with(|c| c.get()) => {
                eprintln!("[shield_off_engine] {e}; the request stays with the deployment's own engine");
            }
            Err(e) => return Err(e),
        }
    }
    let mut ans = Answer {
        out: TextOut::new(tok, emit, &p.stop_strings),
        think: ThinkGuard::new(p.think_budget, p.think_open, tok),
        guard_from: 0,
        drafted: 0,
        accepted: 0,
    };
    // the wait is counted from the first refusal since the answer last grew:
    // a long answer that steps aside more than once is not cut off for the
    // time it spent making progress in between
    let (mut since, mut reopens, mut grown) = (None::<u128>, 0u32, 0usize);
    // the draft path this attempt uses: the configured one, until the MTP head
    // desyncs (mtp_desynced), after which the answer finishes on plain decode
    let plain = DraftPlan::Plain;
    let mut draft = draft;
    loop {
        match generate_attempt(cfg, prompt, target, tname, p, draft, &mut ans, status) {
            Ok(s) => return Ok(s),
            // resume exactly as after a step-aside (re-prefill, the answer so far
            // fed behind it, the same Answer decoding on), without the head
            Err(e) if mtp_desynced(&e) && !matches!(draft, DraftPlan::Plain) => {
                draft = &plain;
                if !status(MTP_DESYNC_STATUS) {
                    return Err("client disconnected".into());
                }
            }
            Err(e) if pool_refused(&e) => {
                POOL_STEP_ASIDES.with(|c| c.set(c.get() + 1));
                if ans.out.generated.len() > grown {
                    grown = ans.out.generated.len();
                    (since, reopens) = (None, 0);
                }
                let t0 = *since.get_or_insert_with(now_ms);
                let pause = pool_reopen_delay(reopens);
                let reopen_at = now_ms() + pause + pool_jitter(pause / 2);
                reopens += 1;
                loop {
                    let waited = now_ms().saturating_sub(t0);
                    if waited >= POOL_WAIT_BUDGET_MS {
                        return Err(pool_full_gave_up(waited));
                    }
                    if !status(&pool_status(waited)) {
                        return Err("client disconnected".into());
                    }
                    let left = reopen_at.saturating_sub(now_ms());
                    if left == 0 {
                        break;
                    }
                    sleep_ms((left as u64).min(POOL_POLL_MS));
                }
                if !ans.out.generated.is_empty() && !status(&format!(
                    "picking the answer up again where it stopped ({} tokens in)",
                    ans.out.generated.len()
                )) {
                    return Err("client disconnected".into());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// The prompt's text, special tokens spelled out: what an engine outside the guest tokenizes again (`raw`).
fn tok_text(tok: &Tok, ids: &[u32]) -> Result<String, String> {
    match tok {
        Tok::Local(t) => t.decode(ids, false).map_err(|e| format!("detokenize: {e}")),
        Tok::Host { pieces, offsets, .. } => {
            let mut b = Vec::new();
            for &id in ids {
                let i = id as usize;
                let (Some(&a), Some(&z)) = (offsets.get(i), offsets.get(i + 1)) else {
                    return Err(format!("token {id} is outside the piece table"));
                };
                b.extend_from_slice(&pieces[a as usize..z as usize]);
            }
            Ok(String::from_utf8_lossy(&b).into_owned())
        }
    }
}

/// Where the last `n` bytes of `s` start, walked back to a char boundary: slicing at a raw byte offset panics inside
/// a multi-byte character.
fn tail_start(s: &str, n: usize) -> usize {
    let mut from = s.len().saturating_sub(n);
    while !s.is_char_boundary(from) {
        from -= 1;
    }
    from
}

/// What to do after a piece of an upstream reply.
#[derive(Debug, PartialEq)]
enum Watch {
    Go,
    /// end the reasoning block here and let the answer start; `by_loop`: it was repeating itself
    CloseThink { by_loop: bool },
    /// the reply has collapsed into a loop: it ends here
    Stop,
}

/// ThinkGuard and LoopGuard for a reply that arrives as TEXT (generate_upstream). An engine may cut its pieces anywhere:
/// several tokens in one when it drafts, or in the middle of a word. So neither the number of pieces nor the tokens of
/// each piece say how long the reply is, and a loop's repeats arrive cut differently each time. The text so far is
/// tokenized whole instead, which gives the engine's own ids, every CHECK_BYTES rather than on every piece.
struct UpstreamWatch {
    budget: usize, // 0 = uncapped
    /// inside an open reasoning block
    reasoning: bool,
    /// the block was closed for the model (once a reply, by the budget or a loop)
    forced: bool,
    /// where in the text this stream began: the start, or past a forced close (the loop before it does not condemn the
    /// answer, as Answer::guard_from)
    from: usize,
    /// how much of the text the last check saw
    checked: usize,
    /// pieces of this stream: the count when there is no tokenizer here to do better
    pieces: usize,
    guard: LoopGuard,
}

impl UpstreamWatch {
    /// about 24 tokens of prose: how far past the budget, or into a loop's last repeat, a reply can run unseen
    const CHECK_BYTES: usize = 96;
    /// longer than the longest loop LoopGuard looks for (three blocks of 512 tokens)
    const TAIL_BYTES: usize = 12 * 1024;

    fn new(p: &GenParams) -> UpstreamWatch {
        UpstreamWatch { budget: p.think_budget, reasoning: p.think_open, forced: false, from: 0, checked: 0, pieces: 0,
                        guard: LoopGuard::new(p.loop_reps) }
    }

    /// None with the host tokenizer: it would open a session on the model for this.
    fn ids(tok: &Tok, text: &str) -> Option<Vec<u32>> {
        if let Tok::Local(_) = tok { tok.encode_ids(text, false).ok() } else { None }
    }

    /// The tokens this stream has produced.
    fn tokens(&self, tok: &Tok, text: &str) -> usize {
        Self::ids(tok, &text[self.from..]).map_or(self.pieces, |v| v.len())
    }

    /// `text` is the reply so far, `piece` its newest part.
    fn after(&mut self, tok: &Tok, text: &str, piece: &str) -> Watch {
        self.pieces += 1;
        if self.reasoning && text[tail_start(text, piece.len() + THINK_CLOSE.len())..].contains(THINK_CLOSE) {
            self.reasoning = false;
        }
        if text.len() - self.checked < Self::CHECK_BYTES {
            return Watch::Go;
        }
        self.checked = text.len();
        let can_close = self.reasoning && !self.forced;
        if self.guard.reps > 0 {
            let tail = &text[self.from.max(tail_start(text, Self::TAIL_BYTES))..];
            // the last token may be cut short by where the piece ended: the ones before it are settled
            if Self::ids(tok, tail).is_some_and(|v| self.guard.tripped(&v[..v.len().saturating_sub(1)])) {
                return if can_close { Watch::CloseThink { by_loop: true } } else { Watch::Stop };
            }
        }
        if can_close && self.budget > 0 && self.tokens(tok, text) >= self.budget {
            return Watch::CloseThink { by_loop: false };
        }
        Watch::Go
    }

    /// The block was closed: `text` now ends in the closing tag, and a new stream starts behind it.
    fn closed(&mut self, text: &str) {
        self.forced = true;
        self.reasoning = false;
        self.from = text.len();
        self.checked = text.len();
        self.pieces = 0;
    }
}

/// The upstream engine's model list (GET /v1/models): that it answers, and that it serves this entry's model.
fn upstream_models(cfg: &AppConfig) -> Result<Vec<String>, String> {
    let base = cfg.upstream.as_deref().ok_or("this model names no upstream engine")?.trim_end_matches('/');
    let url = format!("{base}/v1/models");
    let r = http::request(http::HttpReq::get(&url).timeout(20))?;
    if r.status != 200 {
        return Err(format!("the engine outside the enclave answered {} on /v1/models", r.status));
    }
    let v: serde_json::Value = serde_json::from_slice(&r.body).map_err(|e| format!("the engine's model list: {e}"))?;
    let ids: Vec<String> = v["data"].as_array().into_iter().flatten().filter_map(|m| m["id"].as_str().map(str::to_string)).collect();
    let want = cfg.upstream_model.as_deref().unwrap_or(&cfg.name);
    if !ids.iter().any(|i| i == want) {
        return Err(format!("the engine outside the enclave serves {ids:?}, not {want}"));
    }
    Ok(ids)
}

/// The entry as a backend "upstream" one, when this request may go to its shield_off_engine (config.rs): Shield is off
/// by the word of the guest's own front, and the prompt is all text.
fn shield_off_cfg(cfg: &AppConfig, prompt: &Prompt, off: bool) -> Option<AppConfig> {
    let e = cfg.shield_off_engine.as_ref().filter(|_| off && prompt.text_only().is_some())?;
    let mut c = cfg.clone();
    c.backend = "upstream".into();
    c.upstream = Some(e.url.clone());
    c.upstream_model = e.model.clone();
    Some(c)
}

/// The request's parameters with that engine's sampling defaults where the request left the entry's in place.
fn shield_off_params(cfg: &AppConfig, p: &GenParams) -> GenParams {
    let mut q = p.clone();
    if let Some(e) = &cfg.shield_off_engine {
        if let Some(v) = e.rep_penalty.filter(|_| p.sample.rep_penalty == cfg.rep_penalty) { q.sample.rep_penalty = v; }
        if let Some(v) = e.top_k.filter(|_| p.sample.top_k == cfg.top_k) { q.sample.top_k = v; }
    }
    q
}

/// Did the guest's front say Shield is off for this request? It stamps the header itself on every request and drops what
/// a client sent; anything but "off" is on.
fn shield_header_off(values: &[Vec<u8>]) -> bool {
    matches!(values, [v] if v == b"off")
}

/// One answer from an engine outside the guest (backend "upstream", see config.rs): the prompt this app built,
/// special tokens and all, goes to its Ollama-style `/api/generate` with `raw: true`, and the reply streams back as
/// text into the same `emit` every other path feeds, so tool calls, reasoning and the stop strings are read exactly
/// as they are from a model in the guest. The engine samples (temperature, top-p, top-k, the stop strings, the
/// token cap) and ends on the model's own end-of-turn token.
///
/// The think budget and the loop guard are kept as the guest's own decode keeps them (UpstreamWatch): once the reply
/// has spent `think_budget` tokens inside an open reasoning block, or repeats itself there, the stream is cut,
/// THINK_CLOSE_TEXT is written after what came, and a second request continues from the prompt plus everything so far,
/// so the answer starts. A loop outside the block ends the reply. Not done here: speculative decoding by this app (the
/// engine drafts on its own) and images (text only).
fn generate_upstream(
    cfg: &AppConfig,
    tok: &Tok,
    prompt: &Prompt,
    tname: &str,
    p: &GenParams,
    emit: &dyn Fn(&str) -> bool,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    let base = cfg.upstream.as_deref().ok_or("this model names no upstream engine")?.trim_end_matches('/');
    let ids = prompt
        .text_only()
        .ok_or("this model runs on an engine outside the enclave and takes text only: attach no picture")?;
    let prompt_text = tok_text(tok, ids)?;
    if !status("sending the conversation to the engine outside the enclave - unmasked, as with Shield off") {
        return Err("client disconnected".into());
    }
    let model = cfg.upstream_model.clone().unwrap_or_else(|| cfg.name.clone());
    let url = format!("{base}/api/generate");
    let t0 = now_ms();
    // everything the reply has produced, emitted as it came: the continuation after a forced close starts from it
    let mut text_out = String::new();
    let (mut first_ms, mut tokens, mut prompt_tokens, mut done_reason) = (None::<u128>, 0usize, ids.len(), String::new());
    let mut watch = UpstreamWatch::new(p);
    loop {
        let mut options = serde_json::json!({
            "num_predict": p.max_new.saturating_sub(tokens).max(1), "temperature": p.sample.temperature,
            "top_p": p.sample.top_p, "top_k": p.sample.top_k, "stop": p.stop_strings,
        });
        // only a penalty that changes something: the engine drafts (MTP) only with plain sampling
        if p.sample.rep_penalty != 1.0 {
            options["repeat_penalty"] = serde_json::json!(p.sample.rep_penalty);
            options["repeat_last_n"] = serde_json::json!(p.sample.rep_window);
        }
        let body = serde_json::json!({"model": model, "prompt": format!("{prompt_text}{text_out}"), "raw": true,
                                      "stream": true, "options": options});
        let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let (mut line, mut failed, cut, mut sep_think) = (Vec::<u8>::new(), None::<String>, std::cell::Cell::new(None::<Watch>), false);
        let mut on_line = |l: &[u8], out: &mut String| -> bool {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(l) else { return true };
            if let Some(e) = v["error"].as_str() {
                failed = Some(e.chars().take(300).collect());
                return false;
            }
            if first_ms.is_none() {
                first_ms = Some(now_ms() - t0);
            }
            let mut piece = String::new();
            if let Some(th) = v["thinking"].as_str().filter(|t| !t.is_empty()) {
                // the engine hands its reasoning back apart
                sep_think = true;
                watch.reasoning = true;
                piece.push_str(th);
            }
            if let Some(r) = v["response"].as_str().filter(|t| !t.is_empty()) {
                if sep_think {
                    // the engine split the reasoning off: close it where the model did
                    sep_think = false;
                    piece.push_str(THINK_CLOSE_TEXT);
                }
                piece.push_str(r);
            }
            if !piece.is_empty() {
                out.push_str(&piece);
                if !emit(&piece) { return false; }
                match watch.after(tok, out, &piece) {
                    Watch::Go => {}
                    w => {
                        cut.set(Some(w));
                        return false;
                    }
                }
            }
            if v["done"].as_bool() == Some(true) {
                tokens += v["eval_count"].as_u64().unwrap_or(0) as usize;
                if let Some(n) = v["prompt_eval_count"].as_u64() { prompt_tokens = n as usize; }
                done_reason = v["done_reason"].as_str().unwrap_or("stop").to_string();
            }
            true
        };
        let res = http::request_stream(
            http::HttpReq::post(&url, &bytes).header("content-type", b"application/json").timeout(600),
            &mut |chunk| {
                for &b in chunk {
                    if b == b'\n' {
                        let l = std::mem::take(&mut line);
                        if !l.is_empty() && !on_line(&l, &mut text_out) { return false; }
                    } else {
                        line.push(b);
                    }
                }
                true
            },
        );
        let was_cut = cut.take();
        if !line.is_empty() && was_cut.is_none() {
            let l = std::mem::take(&mut line);
            on_line(&l, &mut text_out);
        }
        if let Some(e) = failed {
            return Err(format!("the engine outside the enclave: {e}"));
        }
        if let Some(w) = was_cut.or_else(|| cut.take()) {
            // a cut stream has no final line with the engine's own count
            tokens += watch.tokens(tok, &text_out);
            let Watch::CloseThink { by_loop } = w else {
                done_reason = "repetition".into();
                break;
            };
            let _ = status(&think_close_note(by_loop, p.think_budget));
            text_out.push_str(THINK_CLOSE_TEXT);
            watch.closed(&text_out);
            if !emit(THINK_CLOSE_TEXT) {
                return Err("client disconnected".into());
            }
            if tokens >= p.max_new {
                done_reason = "length".into();
                break;
            }
            continue;
        }
        res?;
        break;
    }
    let prefill_ms = first_ms.unwrap_or(0);
    Ok(GenStats {
        target: tname.to_string(), prompt_tokens, tokens, ids: Vec::new(), load_ms: 0, prefill_ms,
        decode_ms: now_ms() - t0 - prefill_ms,
        finish_reason: match done_reason.as_str() { "length" => "length", "repetition" => "repetition", _ => "stop" },
        text: text_out, drafted: 0, accepted: 0, think_forced: watch.forced, images: 0, image_pos: 0,
    })
}

/// What an answer has produced so far. generate() owns it and lends it to
/// each attempt, so an attempt that steps aside for pool room leaves it
/// exactly where the reader's view of the answer is, and the next attempt
/// decodes on through it: nothing sent twice, nothing in the stop-string
/// holdback lost, the think budget and the repetition check where they were.
struct Answer<'a> {
    out: TextOut<'a>,
    think: ThinkGuard,
    /// where the repetition check starts: moved past a force-closed
    /// reasoning block so the answer is not condemned for the loop that
    /// preceded it
    guard_from: usize,
    drafted: usize,
    accepted: usize,
}

/// One generate() attempt on a fresh session: prefill `prompt`, feed the
/// answer so far behind it when resuming (feed_answer), and decode on
/// through `ans`.
#[allow(clippy::too_many_arguments)]
fn generate_attempt(
    cfg: &AppConfig,
    prompt: &Prompt,
    target: ExecutionTarget,
    tname: &str,
    p: &GenParams,
    draft: &DraftPlan,
    ans: &mut Answer<'_>,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    // The repetition window and the RNG seed read the text side of the
    // prompt; images contribute no token ids to look back at.
    let prompt_ids: &[u32] = &prompt.text_ids;
    if !status(&format!(
        "loading the model on {tname} - the first request after a node boot initializes the session and can take a while"
    )) {
        return Err("client disconnected".into());
    }
    let t0 = now_ms();
    // The host caps live inference sessions (each pre-allocates the full
    // context window's KV in the share's VRAM) and fails fast when they are
    // all taken - queue politely: status keepalives out, poll every couple of
    // seconds, give up only after a real wait or when the client hangs up.
    let spare = if cfg.backend == "ggml" { take_spare_session() } else { None };
    let mut sess = loop {
        if let Some(s) = spare { break s; }
        match Session::open(cfg, target) {
            Ok(s) => break s,
            Err(e) if e.contains(BUSY_MARKER) => {
                if now_ms() - t0 > BUSY_WAIT_BUDGET_MS {
                    return Err(format!(
                        "every inference session stayed busy for {}s - this deployment is at \
                         its concurrent-chat capacity right now; try again in a little while",
                        BUSY_WAIT_BUDGET_MS / 1000
                    ));
                }
                if !status(&format!(
                    "{BUSY_STATUS} ({}s) - waiting for a free slot",
                    (now_ms() - t0) / 1000
                )) {
                    return Err("client disconnected".into());
                }
                sleep_ms(BUSY_POLL_MS);
            }
            Err(e) => return Err(e),
        }
    };
    let load_ms = now_ms() - t0;
    if p.park_end {
        sess.request_end_park();
    }

    // speculative path: the rig opening non-retrying - busy slots, an unfit
    // share, a headless volume, or a host predating the speculative verbs
    // all quietly downgrade to plain decode. Drafting is an accelerator,
    // never a dependency.
    // The config said this model can see; ask the HOST, which is the half that
    // actually has to (the volume's projector, and a node new enough to drive
    // it). Doing it here, before the prefill, means a deployment whose node
    // predates vision fails in a sentence instead of after a minute of encode
    // work. A host too old to answer `caps` at all is not judged: the image
    // feed itself will say so, and that path already has the better message.
    if prompt.images > 0 {
        if let Ok(caps) = sess.caps() {
            if !caps.vision {
                return Err(format!(
                    "[no_vision] the \"{}\" volume on this node cannot read images: the \
                     model is configured for vision, but the node reports no projector \
                     (is the mmproj gguf in the volume, and is this node's llama.cpp \
                     toolchain new enough?)",
                    cfg.model_volume
                ));
            }
        }
    }

    // Speculative decode counts POSITIONS in tokens (a branch is adopted at a
    // token offset, a partial accept re-feeds a token count). An image does not
    // occupy one position per token, so a prompt carrying one takes the plain
    // path - correctness first, and the drafting was only ever an accelerator.
    match (draft, prompt.text_only()) {
        (DraftPlan::Model(dc), Some(ids)) => match open_spec(cfg, dc, target, &mut sess) {
            Ok(rig) => {
                if !status(&format!("session ready ({load_ms} ms); speculative decode via {} - prefilling {} prompt tokens", dc.name, ids.len())) {
                    return Err("client disconnected".into());
                }
                return generate_spec(cfg, dc, ids, &prompt.marks, tname, p, sess, rig, load_ms, ans, status);
            }
            Err(e) => {
                let _ = status(&format!("draft model unavailable ({}); plain decode", strip_code(&e)));
            }
        },
        (DraftPlan::Mtp, Some(ids)) => match open_mtp(cfg, target, &mut sess) {
            Ok(rig) => {
                if !status(&format!("session ready ({load_ms} ms); speculative decode via the model's MTP head - prefilling {} prompt tokens", ids.len())) {
                    return Err("client disconnected".into());
                }
                return generate_mtp(cfg, ids, &prompt.marks, tname, p, sess, rig, load_ms, ans, status);
            }
            Err(e) => {
                let _ = status(&format!("MTP drafting unavailable ({}); plain decode", strip_code(&e)));
            }
        },
        (DraftPlan::Lookup, Some(ids)) => match open_lookup(cfg, target, &mut sess) {
            Ok(rig) => {
                if !status(&format!("session ready ({load_ms} ms); speculative decode via prompt lookup - prefilling {} prompt tokens", ids.len())) {
                    return Err("client disconnected".into());
                }
                return generate_lookup(cfg, ids, &prompt.marks, tname, p, sess, rig, load_ms, ans, status);
            }
            Err(e) => {
                let _ = status(&format!("prompt-lookup drafting unavailable ({}); plain decode", strip_code(&e)));
            }
        },
        (DraftPlan::Model(_) | DraftPlan::Mtp | DraftPlan::Lookup, None) => {
            let _ = status("speculative decode off for this turn: the prompt carries an image");
        }
        (DraftPlan::Plain, _) => {}
    }
    if !status(&format!(
        "session ready ({load_ms} ms); prefilling {} prompt tokens{}",
        prompt_ids.len(),
        match prompt.images {
            0 => String::new(),
            1 => " and 1 image".into(),
            n => format!(" and {n} images"),
        }
    )) {
        return Err("client disconnected".into());
    }

    // Prefill is chunked, and the response emits nothing while a chunk is in
    // flight: a guest is single-threaded, so it cannot say anything until the
    // host call returns. The proxy cuts a mid-response tenant idle for 180s
    // (it is how a wedged one is caught), which makes the CHUNK the real unit
    // of liveness - a keepalive between chunks is worth nothing if one chunk
    // outlasts the budget on its own.
    //
    // It never mattered on a card, where prefill is seconds. On cores a token
    // costs ~2*params FLOPs, and a 27B at the host's own n_batch of 512 took
    // longer than 180s for ONE chunk: the turn died with the model working
    // fine, mid-prefill, having emitted its opening line and nothing since
    // (2026-08-31, eyesoff-ai on metal0).
    //
    // So START small and GROW. The first chunk is the historical 128 - small
    // enough that even a slow host returns inside the budget - and each chunk
    // that comes back quickly doubles, up to the host's own cap. A fast host
    // pays a handful of extra calls on the first prompt and is at the cap
    // within microseconds of work; a slow one keeps emitting. Sizing this off
    // a measurement beats guessing a rate, because the range is enormous: the
    // same prompt is milliseconds on an H200 and minutes on a CPU share.
    let chunk_cap = prefill_chunk(&mut sess, cfg);
    let mut chunk = PREFILL_CHUNK.min(chunk_cap);
    let mut last_tick = now_ms();
    let sync0 = sync_note(&mut sess, None); // mm20: per-generation sync delta
    let gperf0 = gperf_note(&mut sess, None); // mm21: decode-stage deltas
    // -- prefill. Text goes in chunks so no single logits tensor gets huge;
    // an image goes whole, to the host, which encodes it and splices the
    // result into the sequence at the position the text left off.
    let t1 = now_ms();
    let mut logits = Row::dense(Vec::new());
    let mut image_pos = 0usize;
    let mut fed = 0usize;                    // text tokens prefilled so far, across parts
    let last_part = prompt.parts.len().saturating_sub(1);
    for (i, part) in prompt.parts.iter().enumerate() {
        match part {
            PromptPart::Text(ids) => {
                let mut done = 0usize;
                while done < ids.len() {
                    let end = (done + chunk).min(ids.len());
                    // only the very last token of the whole prompt needs logits
                    let last = i == last_part && end == ids.len();
                    // the whole prompt rides beside its first chunk (mm34),
                    // waiting out a warm-up of its prefix already under way (mm36)
                    let (l, took) = feed_waiting(|wait| {
                        let declare = if fed == 0 && done == 0 {
                            prompt.declared().map(|(t, marks)| Declare { prompt: t, marks, wait })
                        } else { None };
                        sess.feed_declared(cfg, &ids[done..end], last, declare)
                    }, status, t1, prompt_ids.len())?;
                    if last {
                        logits = l;
                    }
                    fed += end - done;
                    done = end;
                    chunk = next_chunk(chunk, chunk_cap, took);
                    if now_ms() - last_tick >= PREFILL_TICK_MS {
                        last_tick = now_ms();
                        // against the whole prompt, which is the number the
                        // opening line already gave the reader
                        if !status(&format!(
                            "{PREFILL_STATUS}{} of {} prompt tokens",
                            fed,
                            prompt_ids.len()
                        )) {
                            return Err("client disconnected".into());
                        }
                    }
                }
            }
            PromptPart::Image(bytes) => {
                if !status(&format!(
                    "reading the image ({} KB) - the vision encoder runs on the same share as the model",
                    bytes.len() / 1024
                )) {
                    return Err("client disconnected".into());
                }
                image_pos += sess.feed_image(bytes)?;
            }
            PromptPart::Video(bytes) => {
                if !status(&format!(
                    "reading the video ({} KB) - up to {} frames through the vision encoder on the same share as the model",
                    bytes.len() / 1024, cfg.video_frames
                )) {
                    return Err("client disconnected".into());
                }
                image_pos += sess.feed_video(bytes, cfg.video_frames)?;
            }
        }
    }
    if logits.vals.is_empty() {
        // A prompt whose last part is an image: nothing sampled a row yet. The
        // templates all end an assistant turn's opening with text, so this
        // means the render went wrong rather than the model.
        return Err("prompt ended without a text turn to answer from".into());
    }
    // a resumed answer: its tokens so far go in behind the prompt
    if !ans.out.generated.is_empty() {
        logits = feed_answer(&mut sess, cfg, &ans.out.generated, status)?;
    }
    let prefill_ms = now_ms() - t1;

    // -- decode
    let t2 = now_ms();
    let mut rng = Rng::new(now_ms() as u64 ^ (prompt_ids.len() as u64) << 17);
    let Answer { out, think, guard_from, drafted, accepted } = ans;
    let loop_guard = LoopGuard::new(p.loop_reps);
    let mut finish: &'static str = "stop";
    loop {
        let recent = out.recent(prompt_ids, p.sample.rep_window);
        let next = pick_row(&mut logits, &recent, &p.sample, &mut rng);
        if cfg.eos.contains(&next) {
            break;
        }
        if out.generated.len() >= p.max_new {
            finish = "length";
            break;
        }
        match out.push(next) {
            Pushed::More => {}
            Pushed::Stopped => {
                let decode_ms = now_ms() - t2;
                return Ok(GenStats {
                    target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                    tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                    finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
                    think_forced: think.forced, images: prompt.images, image_pos,
                });
            }
            Pushed::Gone => break, // client disconnected
        }
        // a reply that has collapsed into a loop is finished, whatever it
        // thinks it is doing - checked here so it covers plain prose, which
        // the think budget below never sees. Inside the reasoning block it is
        // the BLOCK that ends instead of the reply (take_loop), because a reply
        // that stops there has nothing in it the user asked for.
        if loop_guard.tripped(&out.generated[*guard_from..]) && !think.take_loop() {
            finish = "repetition";
            break;
        }
        // budget spent (or the rescue above): close the block in the same pass
        // that feeds `next`, so the model's next sample is already outside it
        if think.over(&out) {
            let _ = status(&think.note());
            if !out.push_forced(&think.close) {
                break;
            }
            // the answer is judged for repetition on ITS OWN tokens: the loop
            // that just ended is still in `generated` and would trip the guard
            // again on the next token
            *guard_from = out.generated.len();
            let mut ids = vec![next];
            ids.extend_from_slice(&think.close);
            logits = sess.feed(cfg, &ids, true)?;
            continue;
        }
        logits = sess.feed(cfg, &[next], true)?;
    }
    out.flush();
    let decode_ms = now_ms() - t2;
    sync_note(&mut sess, sync0);
    gperf_note(&mut sess, gperf0);
    Ok(GenStats {
        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
        finish_reason: finish, text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
        think_forced: think.forced, images: prompt.images, image_pos,
    })
}

/// Speculative decode: EXACT-MATCH verification. Every emitted token is
/// sampled by the TARGET's own sampler on the target's logits (identical
/// distribution to plain decode - at temperature 0, identical tokens); the
/// draft only predicts what that sampler will say, and each correct
/// prediction folds a full target step into the shared verify pass. Per
/// round: the draft proposes k tokens one cheap step at a time, the target
/// consumes [pending, d1..dk] in ONE pass returning every position's row,
/// and acceptance walks the rows until the target's sample disagrees - the
/// disagreeing sample itself becomes the next token (nothing is wasted).
///
/// BRANCH-COMMIT, not rewind: proposals and the verify pass run on SCRATCH
/// branches (copy_from - shared attention cells, copy-on-write recurrent
/// state), never on the real sequences. A full accept ADOPTS the branch
/// (free); a partial accept re-feeds only the accepted tokens on the real
/// sequence (one batched pass) and abandons the branch. The real sequences
/// never contain a rejected token, so nothing ever needs removal - which is
/// what makes speculation work on hybrid-SSM models (qwen3.5/3.6), whose
/// recurrent state keeps no per-token history and cannot rewind. The
/// alternative (llama.cpp n_rs_seq state snapshots) would cost
/// n_seq_max * state_size per token of depth - ~1.2 GB per token on the
/// 27b at 8 slots - where branching costs zero.
#[allow(clippy::too_many_arguments)]
fn generate_spec(
    cfg: &AppConfig,
    dcfg: &AppConfig,
    prompt_ids: &[u32],
    marks: &[usize],
    tname: &str,
    p: &GenParams,
    mut sess: Session,
    rig: SpecRig,
    load_ms: u128,
    ans: &mut Answer<'_>,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    let SpecRig { mut dsess, mut tscr, mut dscr, t_seq, d_seq, tscr_seq, dscr_seq } = rig;
    let k = dcfg.draft_tokens.clamp(1, 16).min(cfg.draft_tokens.clamp(1, 16));
    let t1 = now_ms();
    // prefill BOTH models on the prompt (chunked and narrated, see
    // prefill_text); only the target's last row is needed
    let mut t_logits = prefill_text(&mut sess, cfg, prompt_ids, marks, status, |s, ids, last, declare| {
        s.feed_declared(cfg, ids, last, declare)
    })?;
    let draft_status = |st: &str| status(&format!("draft model: {st}"));
    prefill_text(&mut dsess, dcfg, prompt_ids, marks, &draft_status, |s, ids, _last, declare| {
        s.feed_declared(dcfg, ids, false, declare)
    })?;
    // a resumed answer: its tokens so far go in behind the prompt, on both
    if !ans.out.generated.is_empty() {
        t_logits = feed_answer(&mut sess, cfg, &ans.out.generated, status)?;
        feed_answer(&mut dsess, dcfg, &ans.out.generated, &draft_status)?;
    }
    let prefill_ms = now_ms() - t1;

    let t2 = now_ms();
    let mut rng = Rng::new(now_ms() as u64 ^ (prompt_ids.len() as u64) << 17);
    let Answer { out, think, guard_from, drafted, accepted } = ans;
    let loop_guard = LoopGuard::new(p.loop_reps);
    let mut finish: &'static str = "stop";
    // fed-token cursors, so rewinds land on absolute positions (a resumed
    // answer's tokens so far are fed already)
    let mut t_fed = prompt_ids.len() + out.generated.len();
    let mut d_fed = t_fed;
    let mut d_behind: Vec<u32> = Vec::new(); // target-fed tokens the draft hasn't seen yet

    // the first token comes straight off the target's prefill row
    let recent = out.recent(prompt_ids, p.sample.rep_window);
    let mut pending = pick_row(&mut t_logits, &recent, &p.sample, &mut rng);
    'outer: loop {
        if cfg.eos.contains(&pending) { break; }
        if out.generated.len() >= p.max_new { finish = "length"; break; }
        match out.push(pending) {
            Pushed::More => {}
            Pushed::Stopped => {
                let decode_ms = now_ms() - t2;
                return Ok(GenStats {
                    target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                    tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                    finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
                    think_forced: think.forced, images: 0, image_pos: 0,
                });
            }
            Pushed::Gone => break 'outer,
        }
        // -- degenerate loop: stop, unless it is the reasoning block that is
        //    stuck, in which case the block ends and the answer goes on (see
        //    the plain loop). Speculative decode makes this MORE likely to run
        //    long, not less - a looping target accepts its own drafts almost
        //    perfectly, so the repetition arrives faster.
        if loop_guard.tripped(&out.generated[*guard_from..]) && !think.take_loop() {
            finish = "repetition";
            break 'outer;
        }
        // -- budget spent: force the block shut on the REAL target sequence
        //    (one plain pass, no speculation to unwind) and resample from the
        //    row it returns. The draft sees the whole run as ordinary history
        //    through next round's catchup, so both models stay in step.
        if think.over(&out) {
            let _ = status(&think.note());
            if !out.push_forced(&think.close) {
                break 'outer;
            }
            *guard_from = out.generated.len();
            let mut ids = vec![pending];
            ids.extend_from_slice(&think.close);
            let mut row = sess.feed(cfg, &ids, true)?;
            t_fed += ids.len();
            d_behind.extend_from_slice(&ids);
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            pending = pick_row(&mut row, &recent, &p.sample, &mut rng);
            continue 'outer;
        }
        // -- catch the draft's REAL sequence up on accepted history (its
        //    branch only ever carries proposals), then branch it
        let mut catchup = std::mem::take(&mut d_behind);
        catchup.push(pending);
        let mut d_row = dsess.feed(dcfg, &catchup, true)?;
        d_fed += catchup.len();
        dscr.copy_from(d_seq, d_fed)?;
        let mut dscr_fed = d_fed;
        // -- k proposals, one cheap step each, on the draft BRANCH
        let mut drafts: Vec<u32> = Vec::with_capacity(k);
        for i in 0..k {
            let mut rec = out.recent(prompt_ids, p.sample.rep_window);
            rec.extend_from_slice(&drafts);
            let rec = rec[rec.len().saturating_sub(p.sample.rep_window)..].to_vec();
            let d = pick_row(&mut d_row, &rec, &p.sample, &mut rng);
            drafts.push(d);
            if i + 1 < k {
                d_row = dscr.feed(dcfg, &[d], true)?;
                dscr_fed += 1;
            }
        }
        *drafted += drafts.len();
        // -- ONE verify pass over [pending, d1..dk] on the target BRANCH:
        //    k+1 rows, the real sequence untouched
        tscr.copy_from(t_seq, t_fed)?;
        let mut feed: Vec<u32> = Vec::with_capacity(k + 1);
        feed.push(pending);
        feed.extend_from_slice(&drafts);
        let mut rows = tscr.feed_all(cfg, &feed)?;
        let tscr_fed = t_fed + feed.len();
        // -- verify: accept while the target's own sample agrees. On every
        //    exit below the generation is OVER - the real sequences are
        //    simply dropped, so no cleanup of the branch is ever needed.
        let mut acc = 0usize;
        let mut replacement: Option<u32> = None;
        for (i, &d) in drafts.iter().enumerate() {
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let expect = pick_row(&mut rows[i], &recent, &p.sample, &mut rng);
            if expect != d {
                replacement = Some(expect);
                break;
            }
            // the draft predicted the target's sample exactly - it is the
            // target's token in every sense; run it through the same gates
            if cfg.eos.contains(&d) {
                *accepted += acc;
                break 'outer;
            }
            if out.generated.len() >= p.max_new {
                finish = "length";
                *accepted += acc;
                break 'outer;
            }
            match out.push(d) {
                Pushed::More => {}
                Pushed::Stopped => {
                    let decode_ms = now_ms() - t2;
                    return Ok(GenStats {
                        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                        finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted + acc + 1,
                        think_forced: think.forced, images: 0, image_pos: 0,
                    });
                }
                Pushed::Gone => { *accepted += acc + 1; break 'outer; }
            }
            acc += 1;
        }
        *accepted += acc;
        if let Some(r) = replacement {
            // partial round: commit ONLY the accepted tokens to the real
            // target (one batched pass, logits unread) and abandon both
            // branches - they are re-branched fresh next round. The draft's
            // real sequence gets the accepted drafts via next round's
            // catchup.
            sess.feed(cfg, &feed[..acc + 1], false)?;
            t_fed += acc + 1;
            d_behind = drafts[..acc].to_vec();
            pending = r;
        } else {
            // full acceptance: ADOPT both branches (attention cells shared,
            // recurrent state referenced - zero decode cost), bonus token
            // from the last row; the draft still owes itself d_k
            sess.copy_from(tscr_seq, tscr_fed)?;
            t_fed = tscr_fed;
            dsess.copy_from(dscr_seq, dscr_fed)?;
            d_fed = dscr_fed;
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let last = rows.len() - 1;
            pending = pick_row(&mut rows[last], &recent, &p.sample, &mut rng);
            d_behind.push(drafts[drafts.len() - 1]);
        }
    }
    out.flush();
    let decode_ms = now_ms() - t2;
    Ok(GenStats {
        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
        finish_reason: finish, text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
        think_forced: think.forced, images: 0, image_pos: 0,
    })
}

/// MTP speculative decode: the branch-commit loop of generate_spec with the
/// model's OWN multi-token-prediction head as the proposer - no draft
/// sessions, no second model. Per round the host's head proposes up to k
/// tokens at near-zero cost (it rides hidden state harvested from prior
/// passes), the target verifies them on a scratch branch in one pass, and
/// only ACCEPTED tokens are mirrored back into the head, so its state stays
/// clean. Verification is EXACT-MATCH on the target's own sampler - output
/// is byte-for-byte plain decode, the head only changes speed.
#[allow(clippy::too_many_arguments)]
fn generate_mtp(
    cfg: &AppConfig,
    prompt_ids: &[u32],
    marks: &[usize],
    tname: &str,
    p: &GenParams,
    mut sess: Session,
    rig: MtpRig,
    load_ms: u128,
    ans: &mut Answer<'_>,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    let MtpRig { mut tscr, t_seq, tscr_seq } = rig;
    // same two-strategy split as generate_lookup (see its doc): rewind-commit
    // when the host keeps recurrent snapshots deep enough for a whole round,
    // branch-commit otherwise. MTP drafts EVERY round (no n-gram luck), so
    // the stable (seq, shape) rewind mode buys replay on every verify.
    let gcaps = sess.caps().ok();
    let depth = gcaps.as_ref().map(|c| c.rewind_depth.max(0)).unwrap_or(0) as usize;
    // observe-fold (mm19 hosts): the round's accepted tokens ride the NEXT
    // draft call instead of their own mtp_accept trip. The deferred tokens
    // stay valid because verify_h rows are only rewritten by the next
    // mtp-flagged pass, which the fold always precedes.
    let fold = gcaps.as_ref().map(|c| c.mtp_fold).unwrap_or(false);
    // fused round (mm25 hosts): the whole draft/verify sequence in one call
    // under one arbiter grant. Needs rewind mode (the verify runs on the
    // real sequence) and the fold (the observe rides the same call); the
    // knob exists so an A/B can pin the two-call loop on a fused host.
    let fused = depth > 0
        && fold
        && gcaps.as_ref().map(|c| c.mtp_round).unwrap_or(false)
        && cfg.draft_fused.unwrap_or(true);
    let mut pending_obs: Option<(usize, Vec<u32>)> = None;
    let k = cfg.draft_tokens.clamp(1, 16).min(if depth > 0 { depth } else { usize::MAX });
    let p_min_milli = (cfg.draft_p_min.clamp(0.0, 0.95) * 1000.0) as i32;
    // -- prefill through the MTP-aware feed: every chunk's positions are
    //    mirrored into the head, only last-row logits cross to the guest
    let t1 = now_ms();
    let mut t_logits = prefill_text(&mut sess, cfg, prompt_ids, marks, status, |s, ids, _last, declare| {
        s.feed_mtp_declared(cfg, ids, declare)
    })?;
    // a resumed answer: its tokens so far go in behind the prompt, mirrored
    // into the head like any accepted round
    if !ans.out.generated.is_empty() {
        t_logits = feed_answer_mtp(&mut sess, cfg, &ans.out.generated, t_seq, prompt_ids.len(), status)?;
    }
    let prefill_ms = now_ms() - t1;

    let t2 = now_ms();
    let mut rng = Rng::new(now_ms() as u64 ^ (prompt_ids.len() as u64) << 17);
    let Answer { out, think, guard_from, drafted, accepted } = ans;
    let loop_guard = LoopGuard::new(p.loop_reps);
    let mut finish: &'static str = "stop";
    let mut t_fed = prompt_ids.len() + out.generated.len(); // resumed: fed already

    let recent = out.recent(prompt_ids, p.sample.rep_window);
    let mut pending = pick_row(&mut t_logits, &recent, &p.sample, &mut rng);
    // BATCHED: set once the host refused a round because another chat is generating on the same engine. A speculative
    // round takes the decode turn alone, so beside other chats it costs everyone time; a plain step merges with theirs
    // into one pass over the weights. Each batched step keeps its row for the draft head; once this chat is alone again
    // (two steps running), the head catches up on those rows and drafting resumes. A step whose row could not be kept
    // (an older host, a batch mixed with a prefill) leaves the rest of the answer batched.
    let mut batched = false;
    let mut keep_from: Option<usize> = None; // position of the first kept row (None = cannot catch up)
    let mut kept_rows = 0usize;
    let mut alone = 0u32;
    'outer: loop {
        if cfg.eos.contains(&pending) { break; }
        if out.generated.len() >= p.max_new { finish = "length"; break; }
        match out.push(pending) {
            Pushed::More => {}
            Pushed::Stopped => {
                let decode_ms = now_ms() - t2;
                return Ok(GenStats {
                    target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                    tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                    finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
                    think_forced: think.forced, images: 0, image_pos: 0,
                });
            }
            Pushed::Gone => break 'outer,
        }
        // -- degenerate loop: stop, or end just the reasoning block if that is
        //    what is stuck (see the plain loop; the MTP head predicts a
        //    repeating tail near-perfectly, so this path reaches the cap
        //    fastest of the three)
        if loop_guard.tripped(&out.generated[*guard_from..]) && !think.take_loop() {
            finish = "repetition";
            break 'outer;
        }
        // -- budget spent: force the block shut. The close rides exactly the
        //    path a fully-accepted round takes - verified on the branch with
        //    head rows harvested for the real sequence, mirrored into the
        //    head, branch adopted - so the MTP head never goes stale on
        //    tokens the server chose rather than the model.
        if think.over(&out) {
            // a forced close mirrors straight into the head; kept rows from before it could no longer be lined up
            if batched { keep_from = None; }
            let _ = status(&think.note());
            if !out.push_forced(&think.close) {
                break 'outer;
            }
            *guard_from = out.generated.len();
            // a deferred observe must land BEFORE the forced pass below
            // overwrites the harvest rows it pairs with
            if let Some((op, ot)) = pending_obs.take() {
                sess.mtp_accept(op, &ot)?;
            }
            let mut ids = vec![pending];
            ids.extend_from_slice(&think.close);
            // every id is force-accepted, so rewind mode needs no rewind -
            // just run the pass on the real sequence
            let mut rows;
            if depth > 0 {
                rows = sess.feed_all_mtp(cfg, &ids, t_seq)?;
                sess.mtp_accept(t_fed, &ids)?;
                t_fed += ids.len();
            } else {
                scratch(&mut tscr)?.copy_from(t_seq, t_fed)?;
                rows = scratch(&mut tscr)?.feed_all_mtp(cfg, &ids, t_seq)?;
                let tscr_fed = t_fed + ids.len();
                sess.mtp_accept(t_fed, &ids)?;
                sess.copy_from(tscr_seq, tscr_fed)?;
                t_fed = tscr_fed;
            }
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let last = rows.len() - 1;
            pending = pick_row(&mut rows[last], &recent, &p.sample, &mut rng);
            continue 'outer;
        }
        // -- sharing the engine: one plain step, merged by the host with the other chats' steps, its row kept for the head
        if batched {
            if let (Some(from), true) = (keep_from, alone >= 2) {
                // alone again: bring the head up to date on everything decoded batched, then draft from here
                if sess.mtp_catchup(from).map(|n| n == kept_rows && n > 0).unwrap_or(false) {
                    batched = false;
                    keep_from = None;
                    alone = 0;
                    let _ = status("alone on the engine again: drafting resumed");
                } else {
                    keep_from = None; // the head could not catch up: finish batched
                }
            }
        }
        if batched {
            let fresh = kept_rows == 0;
            let (mut row, kept, shared) = sess.feed_keep(cfg, pending, fresh)?;
            match kept {
                Some(n) if keep_from.is_some() && n == kept_rows + 1 => kept_rows = n,
                _ => keep_from = None,
            }
            alone = if shared { 0 } else { alone + 1 };
            t_fed += 1;
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            pending = pick_row(&mut row, &recent, &p.sample, &mut rng);
            continue 'outer;
        }
        // -- the head proposes (0..=k tokens; an empty draft still verifies
        //    [pending] alone, which adopts as a plain step)
        let obs_now = pending_obs.take();
        let t_fed0 = t_fed; // mtp_accept mirrors at the PRE-round position
        let mut tscr_fed = 0usize;
        let drafts: Vec<u32>;
        let feed: Vec<u32>;
        let mut rows: Vec<Row>;
        if fused {
            // -- fused round (mm25): observe + draft + verify in ONE host
            //    call under one arbiter grant; rows come back for
            //    [pending, drafts..] exactly as the two-call path built them
            let (d, r) = match sess.mtp_round(
                cfg, pending, k, p_min_milli,
                obs_now.as_ref().map(|(p, t)| (*p, t.as_slice())),
                &[pending],
            ) {
                Ok(v) => v,
                // refused before anything ran: the observe it carried did not land, which no longer matters (the
                // head is not used again this answer); this token goes in as the first plain, merged step
                Err(e) if e.contains("[mtp_shared]") => {
                    batched = true;
                    let _ = status("another chat is generating: decoding together with it (batched) instead of drafting alone");
                    // the round carried the last round's observe and did not land it: land it now, so the head has
                    // everything before this point and the kept rows start exactly here
                    keep_from = Some(t_fed);
                    if let Some((op, ot)) = obs_now.as_ref() {
                        if sess.mtp_accept(*op, ot).is_err() { keep_from = None; }
                    }
                    kept_rows = 0;
                    // `pending` is already in the answer (pushed at the top of the loop): it must be FED here, as the
                    // first batched step, before the loop goes round again - going round without it repeats the token
                    let (mut row, kept, shared) = sess.feed_keep(cfg, pending, true)?;
                    match kept {
                        Some(1) if keep_from.is_some() => kept_rows = 1,
                        _ => keep_from = None,
                    }
                    alone = if shared { 0 } else { 1 };
                    t_fed += 1;
                    let recent = out.recent(prompt_ids, p.sample.rep_window);
                    pending = pick_row(&mut row, &recent, &p.sample, &mut rng);
                    continue 'outer;
                }
                Err(e) if e.contains("[mtp_obs_failed]") => {
                    // the observe failed BEFORE any decode ran, so the
                    // harvest rows are intact: land it explicitly
                    // (idempotent - same rows, same positions), then retry
                    // the round without the fold
                    if let Some((op, ot)) = obs_now.as_ref() {
                        sess.mtp_accept(*op, ot)?;
                    }
                    sess.mtp_round(cfg, pending, k, p_min_milli, None, &[pending])?
                }
                Err(e) => return Err(e),
            };
            drafts = d;
            let mut f: Vec<u32> = Vec::with_capacity(drafts.len() + 1);
            f.push(pending);
            f.extend_from_slice(&drafts);
            feed = f;
            rows = r;
            t_fed += feed.len();
        } else {
            let mut d = sess.mtp_draft(
                pending, k, p_min_milli,
                obs_now.as_ref().map(|(p, t)| (*p, t.as_slice())),
            )?;
            if d.is_empty() {
                if let Some((op, ot)) = obs_now {
                    // a folded call returning nothing is ambiguous: the observe
                    // may have failed before drafting. Re-observe explicitly
                    // (idempotent - same rows, same positions) so the head never
                    // silently desyncs, then draft once more without the fold.
                    sess.mtp_accept(op, &ot)?;
                    d = sess.mtp_draft(pending, k, p_min_milli, None)?;
                }
            }
            drafts = d;
            let mut f: Vec<u32> = Vec::with_capacity(drafts.len() + 1);
            f.push(pending);
            f.extend_from_slice(&drafts);
            feed = f;
            // -- ONE verify pass harvesting head rows for the REAL sequence: on
            //    that sequence itself in rewind mode, on the branch otherwise
            if depth > 0 {
                rows = sess.feed_all_mtp(cfg, &feed, t_seq)?;
                t_fed += feed.len();
            } else {
                scratch(&mut tscr)?.copy_from(t_seq, t_fed)?;
                rows = scratch(&mut tscr)?.feed_all_mtp(cfg, &feed, t_seq)?;
                tscr_fed = t_fed + feed.len();
            }
        }
        *drafted += drafts.len();
        // mm37: every exit from the verify below ends the generation
        // mid-round. In rewind mode the real sequence still holds this
        // round's unchecked drafts: drop them exactly as a partial accept
        // does (within the snapshot depth), so the engine's end park is the
        // answer's own prefix and the next turn can branch off it.
        let settle = |sess: &mut Session, acc: usize| {
            if depth > 0 {
                let _ = sess.rewind_to(t_fed0 + acc + 1);
            }
        };
        // -- verify: accept while the target's own sample agrees
        let mut acc = 0usize;
        let mut replacement: Option<u32> = None;
        for (i, &d) in drafts.iter().enumerate() {
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let expect = pick_row(&mut rows[i], &recent, &p.sample, &mut rng);
            if expect != d {
                replacement = Some(expect);
                break;
            }
            if cfg.eos.contains(&d) {
                *accepted += acc;
                settle(&mut sess, acc);
                break 'outer;
            }
            if out.generated.len() >= p.max_new {
                finish = "length";
                *accepted += acc;
                settle(&mut sess, acc);
                break 'outer;
            }
            match out.push(d) {
                Pushed::More => {}
                Pushed::Stopped => {
                    settle(&mut sess, acc);
                    let decode_ms = now_ms() - t2;
                    return Ok(GenStats {
                        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                        finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted + acc + 1,
                        think_forced: think.forced, images: 0, image_pos: 0,
                    });
                }
                Pushed::Gone => { *accepted += acc + 1; settle(&mut sess, acc); break 'outer; }
            }
            acc += 1;
        }
        *accepted += acc;
        // -- the head learns ONLY the accepted tokens (its KV never holds a
        //    rejected proposal), then the target commits them. On fold-aware
        //    hosts the observe rides the NEXT round's draft call instead of
        //    paying its own trip (and arbiter grant) here.
        if fold {
            pending_obs = Some((t_fed0, feed[..acc + 1].to_vec()));
        } else {
            sess.mtp_accept(t_fed0, &feed[..acc + 1])?;
        }
        if let Some(r) = replacement {
            if depth > 0 {
                // rewind-commit: drop the rejected tail (m - acc <= k <=
                // depth trailing tokens of the pass that just ran); no
                // re-feed decode
                sess.rewind_to(t_fed0 + acc + 1)?;
                t_fed = t_fed0 + acc + 1;
            } else {
                sess.feed(cfg, &feed[..acc + 1], false)?;
                t_fed += acc + 1;
            }
            pending = r;
        } else {
            // full acceptance (also the empty-draft case): rewind-commit
            // already ran on the real sequence; branch-commit adopts
            if depth == 0 {
                sess.copy_from(tscr_seq, tscr_fed)?;
                t_fed = tscr_fed;
            }
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let last = rows.len() - 1;
            pending = pick_row(&mut rows[last], &recent, &p.sample, &mut rng);
        }
    }
    out.flush();
    let decode_ms = now_ms() - t2;
    Ok(GenStats {
        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
        finish_reason: finish, text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
        think_forced: think.forced, images: 0, image_pos: 0,
    })
}

/// Prompt-lookup n-gram proposer: find the most recent PRIOR occurrence of
/// the sequence's last `ng` tokens and propose up to `k` tokens of what
/// followed it. The "model" is the conversation itself - names, phrases,
/// quoted code and structure recur constantly in chat - so proposals cost
/// nothing. A proposal may run into the current tail (self-overlapping
/// repetition), which correctly predicts a repeating pattern continuing.
fn lookup_propose(prompt: &[u32], gen: &[u32], ng: usize, k: usize) -> Vec<u32> {
    let total = prompt.len() + gen.len();
    if total < ng + 1 {
        return Vec::new();
    }
    let at = |i: usize| if i < prompt.len() { prompt[i] } else { gen[i - prompt.len()] };
    let key_start = total - ng;
    // bounded most-recent-first: the scan runs on EVERY no-match token, so
    // unbounded it becomes O(history) guest cpu per token by a few thousand
    // tokens of context (see LOOKUP_WINDOW)
    let scan_floor = key_start.saturating_sub(LOOKUP_WINDOW);
    for i in (scan_floor..key_start).rev() {
        let mut m = true;
        for j in 0..ng {
            if at(i + j) != at(key_start + j) {
                m = false;
                break;
            }
        }
        if !m {
            continue;
        }
        let mut prop = Vec::with_capacity(k);
        let mut p = i + ng;
        while p < total && prop.len() < k {
            prop.push(at(p));
            p += 1;
        }
        if !prop.is_empty() {
            return prop;
        }
    }
    Vec::new()
}

/// tokens of trailing context that must match history before lookup proposes
/// (tried longest-first from LOOKUP_NGRAM_MAX down to LOOKUP_NGRAM). The
/// 2026-08-01 GPU matrix put 3-gram misfire acceptance at ~6-7%, pure round
/// tax - only well-anchored matches are worth a verify round.
/// 2026-08-03, mm18 rewind economics: a misfired verify round no longer
/// pays a re-feed decode - it costs ~14ms over a plain step and still
/// emits the round's replacement token - so the anchor can afford one
/// step looser than the branch-era 5 (3-gram stays out: 6-7% acceptance
/// was waste even at half tax).
const LOOKUP_NGRAM: usize = 4;
const LOOKUP_NGRAM_MAX: usize = 6;
/// how far back lookup_propose scans (most-recent-first). Unbounded, the
/// scan is O(history) GUEST cpu on EVERY no-match token - measurable drag
/// by 1-2k tokens of context under SNP. Recency is also where the
/// predictive matches live.
const LOOKUP_WINDOW: usize = 2048;

/// Rolling drafting-quality gate (2026-08-03): on long novel prose the
/// 1024-token fleet leg measured 36% acceptance and lookup NET-LOST ~2.6
/// tok/s - mediocre rounds (verify ~31ms for ~2.4 tokens) plus scan drag
/// beat the parity floor out of "floor by construction". Track an
/// acceptance EMA; demand longer anchors when quality sags, stop
/// proposing entirely when it collapses, and re-probe periodically so a
/// quote-heavy stretch turns drafting back on.
struct LookupGate {
    ema: f32,
    paused_until: usize, // out.generated.len() threshold to resume at
    pause_len: usize,    // exponential backoff on consecutive failed probes
    floor: usize,        // shortest anchor allowed (config draft_min_ngram)
    enabled: bool,       // false = never pause, never escalate (config draft_gate)
}

impl LookupGate {
    fn with(floor: usize, enabled: bool) -> Self {
        Self { ema: 0.6, paused_until: 0, pause_len: 64, floor: floor.clamp(2, LOOKUP_NGRAM_MAX), enabled }
    }
    // (hot-streak k escalation was tried 2026-08-03 and measured a soft
    // NEGATIVE on the fleet - quote 60.7 vs 63.1 baseline - consistent
    // with fixed k=6's clean negative: deeper lookup drafts do not pay on
    // this model's ~3.5 ms/token in-batch scan cost. k stays flat.)

    /// minimum anchor length to propose with right now; None = don't
    fn min_anchor(&mut self, generated: usize) -> Option<usize> {
        if !self.enabled {
            return Some(self.floor);
        }
        if generated < self.paused_until {
            return None;
        }
        if self.ema < 0.30 {
            // collapsed: pause, then re-probe (the probe round's own
            // acceptance updates the ema and decides what happens next).
            // Backoff doubles while probes keep failing - on hostile
            // content the 1024-token fleet leg showed 64-token probing
            // still buys ~15 break-even rounds per generation.
            self.paused_until = generated + self.pause_len;
            self.pause_len = (self.pause_len * 2).min(512);
            self.ema = 0.35; // probe optimism: one clean round reopens
            return None;
        }
        self.pause_len = 64; // quality recovered: probes get eager again
        if self.ema < 0.45 {
            return Some(self.floor + 1); // well-anchored matches only
        }
        Some(self.floor)
    }
    fn observe(&mut self, accepted: usize, drafted: usize) {
        if drafted == 0 {
            return;
        }
        let r = accepted as f32 / drafted as f32;
        self.ema = 0.8 * self.ema + 0.2 * r;
    }
}

/// Prompt-lookup speculative decode: n-gram matches against the
/// conversation as the proposer - no draft model, no MTP head, so it runs
/// on ANY ggml model. Rounds WITHOUT a match are literally plain decode
/// (one step on the real sequence): the scheme can only spend the k extra
/// verify rows on rounds where history actually matched, which is what
/// bounds its downside. Exact-match verification as always - output is
/// byte-for-byte the target's own.
///
/// TWO commit strategies, picked by the host's caps at generation start:
///  - rewind-commit (caps rewind_depth >= 1, mm18+ engines): the verify
///    pass runs on the REAL sequence and a partial accept rewinds the
///    rejected tail, restored host-side from per-token recurrent
///    snapshots. Every round then hands the engine the same sequence id
///    and (for full-length drafts) the same batch shape, which is what
///    lets llama's graph slots and CUDA-graph capture REPLAY instead of
///    rebuilding - and a partial accept costs no re-feed decode at all.
///    Draft length is capped at the depth so a zero-accept round can
///    always roll all the way back.
///  - branch-commit (depth 0, the historical contract): proposals verify
///    on a scratch branch (copy_from), full accept adopts the branch,
///    partial accept re-feeds only the accepted tokens on the real
///    sequence. Works on any architecture, no snapshots, but the branch
///    churn is exactly what kept the engine's graphs from replaying.
#[allow(clippy::too_many_arguments)]
fn generate_lookup(
    cfg: &AppConfig,
    prompt_ids: &[u32],
    marks: &[usize],
    tname: &str,
    p: &GenParams,
    mut sess: Session,
    rig: MtpRig,
    load_ms: u128,
    ans: &mut Answer<'_>,
    status: &dyn Fn(&str) -> bool,
) -> Result<GenStats, String> {
    let MtpRig { mut tscr, t_seq, tscr_seq } = rig;
    // one cheap caps probe decides the round-commit strategy for the whole
    // generation (see the function doc); 0 = branch-commit, unchanged
    let depth = sess.caps().map(|c| c.rewind_depth.max(0)).unwrap_or(0) as usize;
    let sync0 = sync_note(&mut sess, None); // mm20: per-generation sync delta
    let gperf0 = gperf_note(&mut sess, None); // mm21: decode-stage deltas
    let k = cfg.draft_tokens.clamp(1, 16).min(if depth > 0 { depth } else { usize::MAX });
    let t1 = now_ms();
    let mut t_logits = prefill_text(&mut sess, cfg, prompt_ids, marks, status, |s, ids, last, declare| {
        s.feed_declared(cfg, ids, last, declare)
    })?;
    // a resumed answer: its tokens so far go in behind the prompt
    if !ans.out.generated.is_empty() {
        t_logits = feed_answer(&mut sess, cfg, &ans.out.generated, status)?;
    }
    let prefill_ms = now_ms() - t1;

    let t2 = now_ms();
    let mut rng = Rng::new(now_ms() as u64 ^ (prompt_ids.len() as u64) << 17);
    let Answer { out, think, guard_from, drafted, accepted } = ans;
    let loop_guard = LoopGuard::new(p.loop_reps);
    let mut finish: &'static str = "stop";
    let mut t_fed = prompt_ids.len() + out.generated.len(); // resumed: fed already
    let mut gate = LookupGate::with(
        cfg.draft_min_ngram.unwrap_or(LOOKUP_NGRAM),
        cfg.draft_gate.unwrap_or(true),
    );

    let recent = out.recent(prompt_ids, p.sample.rep_window);
    let mut pending = pick_row(&mut t_logits, &recent, &p.sample, &mut rng);
    'outer: loop {
        if cfg.eos.contains(&pending) { break; }
        if out.generated.len() >= p.max_new { finish = "length"; break; }
        match out.push(pending) {
            Pushed::More => {}
            Pushed::Stopped => {
                let decode_ms = now_ms() - t2;
                return Ok(GenStats {
                    target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                    tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                    finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
                    think_forced: think.forced, images: 0, image_pos: 0,
                });
            }
            Pushed::Gone => break 'outer,
        }
        // -- degenerate loop: same policy as the other loops; lookup makes a
        //    stuck repetition ACCELERATE (its own tail matches perfectly), so
        //    this guard earns its keep here
        if loop_guard.tripped(&out.generated[*guard_from..]) && !think.take_loop() {
            finish = "repetition";
            break 'outer;
        }
        // -- budget spent: force the block shut on the real sequence (one
        //    plain pass), same as the model-draft loop
        if think.over(&out) {
            let _ = status(&think.note());
            if !out.push_forced(&think.close) {
                break 'outer;
            }
            *guard_from = out.generated.len();
            let mut ids = vec![pending];
            ids.extend_from_slice(&think.close);
            let mut row = sess.feed(cfg, &ids, true)?;
            t_fed += ids.len();
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            pending = pick_row(&mut row, &recent, &p.sample, &mut rng);
            continue 'outer;
        }
        // -- history proposes, longest context first (a 5-gram match predicts
        //    its continuation far better than a bare 3-gram); no match at any
        //    length = one ordinary plain step. The gate decides the minimum
        //    anchor worth a round right now - or that none is (sustained low
        //    acceptance: drafting off, re-probed periodically).
        let mut drafts = Vec::new();
        if let Some(min_ng) = gate.min_anchor(out.generated.len()) {
            for ng in (min_ng..=LOOKUP_NGRAM_MAX).rev() {
                drafts = lookup_propose(prompt_ids, &out.generated, ng, k);
                if !drafts.is_empty() {
                    break;
                }
            }
        }
        if drafts.is_empty() {
            let mut row = sess.feed(cfg, &[pending], true)?;
            t_fed += 1;
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            pending = pick_row(&mut row, &recent, &p.sample, &mut rng);
            continue 'outer;
        }
        *drafted += drafts.len();
        let m = drafts.len();
        let mut feed: Vec<u32> = Vec::with_capacity(m + 1);
        feed.push(pending);
        feed.extend_from_slice(&drafts);
        // -- ONE verify pass over [pending, d1..dm]: on the REAL sequence
        //    when the host can rewind the tail (rewind-commit), on the
        //    target BRANCH otherwise (branch-commit; the real sequence
        //    stays clean of rejects)
        let mut rows;
        let mut tscr_fed = 0usize;
        if depth > 0 {
            rows = sess.feed_all(cfg, &feed)?;
            t_fed += feed.len();
        } else {
            scratch(&mut tscr)?.copy_from(t_seq, t_fed)?;
            rows = scratch(&mut tscr)?.feed_all(cfg, &feed)?;
            tscr_fed = t_fed + feed.len();
        }
        // -- verify: accept while the target's own sample agrees
        let mut acc = 0usize;
        let mut replacement: Option<u32> = None;
        for (i, &d) in drafts.iter().enumerate() {
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let expect = pick_row(&mut rows[i], &recent, &p.sample, &mut rng);
            if expect != d {
                replacement = Some(expect);
                break;
            }
            if cfg.eos.contains(&d) {
                *accepted += acc;
                break 'outer;
            }
            if out.generated.len() >= p.max_new {
                finish = "length";
                *accepted += acc;
                break 'outer;
            }
            match out.push(d) {
                Pushed::More => {}
                Pushed::Stopped => {
                    let decode_ms = now_ms() - t2;
                    return Ok(GenStats {
                        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
                        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
                        finish_reason: "stop", text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted + acc + 1,
                        think_forced: think.forced, images: 0, image_pos: 0,
                    });
                }
                Pushed::Gone => { *accepted += acc + 1; break 'outer; }
            }
            acc += 1;
        }
        *accepted += acc;
        gate.observe(acc, m);
        if let Some(r) = replacement {
            if depth > 0 {
                // partial round, rewind-commit: drop the rejected tail off
                // the real sequence (m - acc <= k <= depth trailing tokens
                // of the pass that just ran - the host restores recurrent
                // state from its snapshots). No re-feed decode at all.
                sess.rewind_to(t_fed - (m - acc))?;
                t_fed -= m - acc;
            } else {
                // partial round, branch-commit: commit only the accepted
                // tokens to the real sequence, abandon the branch
                // (re-branched fresh next round)
                sess.feed(cfg, &feed[..acc + 1], false)?;
                t_fed += acc + 1;
            }
            pending = r;
        } else {
            // full acceptance: rewind-commit already ran on the real
            // sequence - nothing to move; branch-commit adopts the branch.
            // Bonus token from the last row either way.
            if depth == 0 {
                sess.copy_from(tscr_seq, tscr_fed)?;
                t_fed = tscr_fed;
            }
            let recent = out.recent(prompt_ids, p.sample.rep_window);
            let last = rows.len() - 1;
            pending = pick_row(&mut rows[last], &recent, &p.sample, &mut rng);
        }
    }
    out.flush();
    let decode_ms = now_ms() - t2;
    sync_note(&mut sess, sync0);
    gperf_note(&mut sess, gperf0);
    Ok(GenStats {
        target: tname.to_string(), prompt_tokens: prompt_ids.len(),
        tokens: out.generated.len(), ids: out.generated.clone(), load_ms, prefill_ms, decode_ms,
        finish_reason: finish, text: std::mem::take(&mut out.text), drafted: *drafted, accepted: *accepted,
        think_forced: think.forced, images: 0, image_pos: 0,
    })
}

// -------------------------------------------------------------------- http --

#[derive(Clone, Default)]
struct ChatMsg {
    role: String,
    content: String,
    /// attachments on THIS turn, as the raw file bytes the client uploaded.
    /// They are placed at the head of the turn when the prompt is rendered,
    /// which is how every VLM chat template puts them: picture first, then
    /// the question about it.
    images: Vec<Vec<u8>>,
    /// mm33: video attachments on this turn (file bytes). Rendered ahead of
    /// the turn's images, each as one media mark, and handed to the host's
    /// "video" verb, which samples frames through the same projector.
    videos: Vec<Vec<u8>>,
    /// mm33: http(s) video links on this turn, resolved into `videos` by
    /// resolve_video_links (an in-enclave fetch) before the prompt is built
    video_links: Vec<String>,
    /// OpenAI tool history (the /v1 passthrough): calls an assistant turn
    /// carried, as (id, name, arguments). Held here until fold_tool_history
    /// renders them into the trained text form - build_prompt itself never
    /// looks at them.
    tool_calls: Vec<(Option<String>, String, serde_json::Value)>,
    /// role:"tool" only: the call this result answers, and (deprecated in
    /// OpenAI's schema but still widely sent) the function's own name
    tool_call_id: Option<String>,
    tool_name: Option<String>,
    /// mm37: an assistant turn's exact token ids, as this server returned
    /// them ("tok" on the finished reply): the opener it was generated
    /// behind and every token it generated. build_prompt replays the turn AS
    /// these ids when they pass valid_turn_ids, so the prompt extends the
    /// engine's end park of that turn token for token; otherwise the text.
    tok: Option<Vec<u32>>,
}

impl ChatMsg {
    fn text(role: &str, content: impl Into<String>) -> ChatMsg {
        ChatMsg { role: role.into(), content: content.into(), ..ChatMsg::default() }
    }
}

/// OpenAI's message content is either a string or an array of typed parts.
/// The array form is how images arrive, and there are three spellings of it
/// in the wild; all three are accepted, because the alternative is a user
/// whose SDK "supports vision" getting a 400 for reasons they cannot see:
///   {"type":"image_url","image_url":{"url":"data:image/png;base64,..."}}
///   {"type":"input_image","image_url":"data:..."}            (Responses API)
///   {"type":"image","source":{"type":"base64","data":"..."}} (Anthropic)
#[derive(Deserialize)]
#[serde(untagged)]
enum RawContent {
    Text(String),
    Parts(Vec<ContentPart>),
}

#[derive(Deserialize)]
struct ContentPart {
    /// the OpenAI part tag ("text", "image_url", "input_image", "video_url",
    /// ...), kept only so an UNSUPPORTED part can be refused by name
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    image_url: Option<ImageRef>,
    #[serde(default)]
    source: Option<ImageSource>,
    /// mm33: {"type":"video_url","video_url":{"url":"data:video/mp4;base64,..."}}
    /// (and the bare-string spelling), data: URIs only, like images
    #[serde(default)]
    video_url: Option<ImageRef>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ImageRef {
    Url(String),
    Obj { url: String },
}

#[derive(Deserialize)]
struct ImageSource {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

impl<'de> Deserialize<'de> for ChatMsg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<ChatMsg, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            role: String,
            #[serde(default)]
            content: Option<RawContent>,
            // OpenAI tool history: an assistant turn that called tools carries
            // them here (content is usually null beside them), and a
            // role:"tool" turn names the call it answers
            #[serde(default)]
            tool_calls: Vec<WireToolCall>,
            #[serde(default)]
            tool_call_id: Option<String>,
            #[serde(default)]
            name: Option<String>,
            // mm37: base64 of the turn's u32 LE token ids
            #[serde(default)]
            tok: Option<String>,
        }
        #[derive(Deserialize)]
        struct WireToolCall {
            #[serde(default)]
            id: Option<String>,
            function: WireFunction,
        }
        #[derive(Deserialize)]
        struct WireFunction {
            name: String,
            // the spec says a JSON-encoded STRING; a client that sends the
            // object itself is accepted rather than corrected
            #[serde(default)]
            arguments: Option<serde_json::Value>,
        }
        let w = Wire::deserialize(d)?;
        let mut msg = ChatMsg { role: w.role, ..Default::default() };
        msg.tool_call_id = w.tool_call_id;
        msg.tool_name = w.name;
        // an unreadable "tok" is ignored, never an error: the turn's text is
        // always there to replay instead
        msg.tok = w.tok.as_deref().filter(|_| msg.role == "assistant").and_then(turn_ids_from_b64);
        for c in w.tool_calls {
            let args = match c.function.arguments {
                Some(serde_json::Value::String(s)) => {
                    serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s))
                }
                Some(a) => a,
                None => serde_json::json!({}),
            };
            msg.tool_calls.push((c.id, c.function.name, args));
        }
        match w.content {
            None => {}
            Some(RawContent::Text(t)) => msg.content = t,
            Some(RawContent::Parts(parts)) => {
                let mut text = String::new();
                for p in parts {
                    let had_text = p.text.is_some();
                    if let Some(t) = p.text {
                        if !text.is_empty() && !t.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&t);
                    }
                    let src = match (&p.image_url, &p.source) {
                        (Some(ImageRef::Url(u)), _) => Some(u.clone()),
                        (Some(ImageRef::Obj { url }), _) => Some(url.clone()),
                        (None, Some(s)) => s.url.clone().or_else(|| s.data.clone()),
                        (None, None) => None,
                    };
                    if let Some(src) = src {
                        msg.images.push(decode_image_src(&src).map_err(serde::de::Error::custom)?);
                    }
                    let vsrc = match &p.video_url {
                        Some(ImageRef::Url(u)) => Some(u.clone()),
                        Some(ImageRef::Obj { url }) => Some(url.clone()),
                        None => None,
                    };
                    if let Some(vsrc) = vsrc {
                        let t = vsrc.trim();
                        if t.starts_with("http://") || t.starts_with("https://") {
                            msg.video_links.push(t.to_string());
                        } else {
                            msg.videos.push(decode_video_src(&vsrc).map_err(serde::de::Error::custom)?);
                        }
                    }
                    // A part this app cannot read is REFUSED, not dropped. Dropping
                    // it (what the shipped 1.0.48 did with a video_url part) left
                    // the model answering "what is in this video?" from nothing -
                    // a confident description of a clip it never saw. An audio
                    // part, a file part, a misspelled image part: same rule.
                    if !had_text && p.image_url.is_none() && p.source.is_none() && p.video_url.is_none() {
                        return Err(serde::de::Error::custom(format!(
                            "unsupported content part{}: this app reads text, image_url/input_image/image and video_url parts",
                            p.kind.as_deref().map(|k| format!(" \"{k}\"")).unwrap_or_default()
                        )));
                    }
                }
                msg.content = text;
            }
        }
        Ok(msg)
    }
}

/// Turn one `image_url` into file bytes. Data URIs (and bare base64, which is
/// what the Anthropic shape sends) only: a remote URL is REFUSED rather than
/// fetched, on both counts that matter here. Fetching would tell a third-party
/// host what this deployment is looking at, which is the whole thing the app
/// exists to avoid, and the fleet's egress is IPv6-only anyway, so most such
/// URLs would fail in a way nobody could diagnose from the outside.
fn decode_image_src(src: &str) -> Result<Vec<u8>, String> {
    let s = src.trim();
    let b64 = if let Some(rest) = s.strip_prefix("data:") {
        let (meta, payload) = rest
            .split_once(',')
            .ok_or("malformed data: URI (no comma before the payload)")?;
        if !meta.contains("base64") {
            return Err("only base64 data: URIs are supported for images".into());
        }
        payload
    } else if s.starts_with("http://") || s.starts_with("https://") {
        return Err(
            "image URLs are not fetched: send the image inline as a base64 data: URI. \
             This app never resolves an attachment against a third-party host - that \
             request would leak what you are looking at, which is the point of running \
             the model in an enclave."
                .into(),
        );
    } else {
        s
    };
    let bytes = b64_decode(b64)?;
    match image_kind(&bytes) {
        // The vision encoder decodes through stb_image, which has no VP8, so a
        // webp is transcoded to JPEG here rather than refused at the door - the
        // playground's canvas already does this for uploads, and this covers
        // everyone else (SDKs, pasted data URIs, the vision-service leg).
        Some("webp") => webp::to_jpeg(&bytes),
        Some(_) => Ok(bytes),
        None => Err(
            "attachment is not a recognisable image (png, jpeg, webp, gif or bmp)".into(),
        ),
    }
}

/// mm33: one `video_url` into file bytes. Same rules as images: data: URIs
/// (base64) only, never a fetch; sniffed by container magic so a mislabelled
/// upload fails here with a sentence instead of inside ffprobe.
fn decode_video_src(src: &str) -> Result<Vec<u8>, String> {
    let s = src.trim();
    let b64 = if let Some(rest) = s.strip_prefix("data:") {
        let (meta, payload) = rest
            .split_once(',')
            .ok_or("malformed data: URI (no comma before the payload)")?;
        if !meta.contains("base64") {
            return Err("only base64 data: URIs are supported for videos".into());
        }
        payload
    } else if s.starts_with("http://") || s.starts_with("https://") {
        return Err("video_url must be a data: URI; this app never fetches remote URLs".into());
    } else {
        s
    };
    let bytes = b64_decode(b64)?;
    match video_kind(&bytes) {
        Some(_) => Ok(bytes),
        None => Err("attachment is not a recognisable video (mp4, mov, webm, mkv or avi)".into()),
    }
}

/// The video container, by magic bytes: ISO BMFF (mp4/mov/m4v) carries
/// "ftyp" at offset 4, Matroska/WebM starts with the EBML header, AVI is a
/// RIFF form. ffprobe decides what it can actually decode; this only keeps
/// obvious non-videos out of the encoder's way.
fn video_kind(b: &[u8]) -> Option<&'static str> {
    if b.len() < 12 {
        return None;
    }
    if &b[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if b.starts_with(&[0x1a, 0x45, 0xdf, 0xa3]) {
        return Some("webm");
    }
    if b.starts_with(b"RIFF") && &b[8..12] == b"AVI " {
        return Some("avi");
    }
    None
}

/// The image format, by magic bytes. Sniffing here rather than trusting the
/// data: URI's own mime type means a mislabelled upload fails in this app with
/// a sentence a user can act on, instead of inside the vision encoder.
fn image_kind(b: &[u8]) -> Option<&'static str> {
    if b.len() < 12 {
        return None;
    }
    if b.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        return Some("png");
    }
    if b.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("jpeg");
    }
    if b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
        return Some("webp");
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        return Some("gif");
    }
    if b.starts_with(b"BM") {
        return Some("bmp");
    }
    None
}

/// mm37: a turn's token ids for the client to keep (u32 LE, standard base64).
fn turn_ids_b64(ids: &[u32]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = ids.iter().flat_map(|t| t.to_le_bytes()).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { A[n as usize & 63] as char } else { '=' });
    }
    out
}

/// mm37: the ids a client sent back for a turn - well-formed only; what they
/// may contain is valid_turn_ids' call (it needs the config).
fn turn_ids_from_b64(s: &str) -> Option<Vec<u32>> {
    let b = b64_decode(s).ok()?;
    if b.len() % 4 != 0 || b.len() / 4 > MAX_TURN_IDS {
        return None;
    }
    Some(b.chunks(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect())
}

/// The longest turn replayed as ids (a whole 64K window of one turn).
const MAX_TURN_IDS: usize = 65536;

/// mm37: client-kept ids for a replayed answer may say no more than its text
/// could: ordinary vocabulary plus the think block's own two markers - no
/// turn boundary, tool response or image pad rides in on them. Qwen-family
/// vocabularies hold every added token at and above the lowest end-of-turn
/// id (248044.. on the 0.8B and the 27B alike), so that id is the floor.
/// the chatml assistant opener a prompt ends in (see turn_ids_for)
const ASSISTANT_OPEN_TEXT: &str = "<|im_start|>assistant\n";

fn valid_turn_ids(cfg: &AppConfig, tok: &Tok, ids: &[u32]) -> bool {
    let Some(&floor) = cfg.eos.iter().min() else { return false };
    if ids.is_empty() || ids.len() > MAX_TURN_IDS {
        return false;
    }
    let one = |t: &str| match tok.encode_ids(t, false) {
        Ok(v) if v.len() == 1 => Some(v[0]),
        _ => None,
    };
    let (open, close) = (one("<think>"), one("</think>"));
    ids.iter().all(|&t| t < floor || Some(t) == open || Some(t) == close)
}

/// mm37: a finished turn's ids as the engine holds them: the opener its prompt
/// ended in (everything after the last "<|im_start|>assistant\n") and every
/// token generated, without the stop token the template writes back itself.
fn turn_ids_for(tok: &Tok, prompt: &[u32], generated: &[u32], eos: &[u32]) -> Option<Vec<u32>> {
    let open = tok.assistant_open_ids();
    if open.is_empty() || prompt.len() < open.len() {
        return None;
    }
    let at = (0..=prompt.len() - open.len()).rev().find(|&i| prompt[i..i + open.len()] == open[..])?;
    let mut gen = generated;
    while let Some((last, rest)) = gen.split_last() {
        if !eos.contains(last) {
            break;
        }
        gen = rest;
    }
    if gen.is_empty() {
        return None;
    }
    let mut ids = prompt[at + open.len()..].to_vec();
    ids.extend_from_slice(gen);
    Some(ids)
}

/// Standard base64, tolerating whitespace and missing padding (both are
/// common in hand-assembled requests). No dependency for this: the crate
/// carries a tokenizer and serde and nothing else, and a decoder is 20 lines.
fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return Err("image payload is not valid base64".into()),
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if out.is_empty() {
        return Err("image payload is empty".into());
    }
    Ok(out)
}

/// Request shape shared by /chat (legacy) and /v1/chat/completions (OpenAI).
/// OpenAI fields we don't implement are accepted and ignored.
#[derive(Deserialize)]
struct ChatReq {
    messages: Vec<ChatMsg>,
    /// the account behind this request's credential (a verified sign-in
    /// token or a derived API key), established from the HEADERS before the
    /// body was read and handed to the tool registry as `$user`. Never part
    /// of the body, so no client can claim an identity by writing one.
    #[serde(skip)]
    caller: Option<String>,
    /// this chat's Enclave session (session.rs), from the x-enclave-session
    /// HEADER of a signed-in request - never the body. Handed to the tool
    /// registry only (Builtins::session), never to the prompt.
    #[serde(skip)]
    session: Option<session::ChatSession>,
    #[serde(default)]
    model: Option<String>, // OpenAI field: a model name or volume from /models; absent (or unknown) = the largest
    #[serde(default)]
    target: Option<String>, // Enclave extension: cpu | gpu | auto
    #[serde(default)]
    max_tokens: Option<usize>,
    #[serde(default)]
    max_completion_tokens: Option<usize>, // newer OpenAI name
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    top_p: Option<f32>,
    #[serde(default)]
    top_k: Option<usize>, // extension (common in OSS servers)
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    stop: Option<serde_json::Value>, // string or [string]
    #[serde(default)]
    enable_thinking: Option<bool>, // extension: false turns off <think> reasoning (thinking models only)
    /// Extension for controlled decode comparisons: false bypasses the
    /// deployment's draft path for this request and its answer/tool loop.
    /// True or absent retains the deployment's choice and capability checks.
    #[serde(default)]
    speculative: Option<bool>,
    #[serde(default)]
    chat_template_kwargs: Option<ChatTemplateKwargs>, // vLLM/SGLang spelling of the same switch
    /// extension (needs config.search): `true` searches every turn, `"auto"`
    /// asks the MODEL whether this turn needs the web, absent/false never
    /// searches. Accepts both shapes so an existing `true` client keeps its
    /// meaning.
    #[serde(default)]
    web_search: Option<serde_json::Value>,
    /// extension (needs config.image): whether the model may decide this turn
    /// wants a PICTURE. Absent takes the deployment's `image.default_on`, which
    /// is true - see ImageConfig. Separate from `web_search` on purpose: the
    /// two send different things to different places, so one switch could only
    /// ever be wrong about one of them.
    #[serde(default)]
    image_gen: Option<serde_json::Value>,
    /// Two meanings, told apart by shape. The boolean is an extension (needs
    /// config.tools): `true` lets the model call the tools this DEPLOYMENT
    /// configured, `false` withholds them, absent takes the deployment's
    /// `default_on`. OpenAI's ARRAY is the PASSTHROUGH (see client_tools):
    /// the client's own functions are rendered into the prompt, the model's
    /// call comes back as `tool_calls`, and the CLIENT executes it.
    #[serde(default)]
    tools: Option<serde_json::Value>,
    /// OpenAI's switch: "none" withholds the tools, anything else is the
    /// default. A client that already speaks OpenAI turns them off the way it
    /// knows how.
    #[serde(default)]
    tool_choice: Option<serde_json::Value>,
    /// extension: the LOOP. `true` tells the model to keep working at a
    /// verifiable goal - run the check, read the failure, fix, run again -
    /// until it passes, instead of answering at its first opportunity; the
    /// object form `{"max_calls", "max_seconds", "persist"}` also LOWERS the
    /// deployment's budgets for this one answer (never raises them). Needs
    /// config.tools and `tools` on; see tools::Budget.
    #[serde(default, rename = "loop")]
    loop_: Option<serde_json::Value>,
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum WebMode {
    Off,
    /// the model decides, per turn
    Auto,
    /// search unconditionally
    Always,
}

#[derive(Deserialize, Default)]
struct ChatTemplateKwargs {
    #[serde(default)]
    enable_thinking: Option<bool>,
}

impl ChatReq {
    /// The request's thinking switch: top-level `enable_thinking` wins over
    /// `chat_template_kwargs.enable_thinking`; absent means on. Only models
    /// whose config marks them `thinking` act on it (see build_prompt).
    fn thinking(&self) -> bool {
        self.enable_thinking
            .or(self.chat_template_kwargs.as_ref().and_then(|k| k.enable_thinking))
            .unwrap_or(true)
    }

    /// Does this request want the deployment's tools? `tool_choice: "none"`
    /// wins over everything, then the explicit `tools` boolean, then the
    /// deployment's default.
    fn tools_on(&self, default_on: bool) -> bool {
        if self.tool_choice.as_ref().and_then(|v| v.as_str()) == Some("none") {
            return false;
        }
        match self.tools.as_ref() {
            Some(v) if v.is_boolean() => v.as_bool().unwrap_or(default_on),
            // the GROUP form (see group_on): the loop is armed, and the
            // registry is what is left after the groups switched off are
            // withheld - an `on` list that names nothing arms nothing
            Some(v) if v.is_object() => match v.get("on").and_then(|a| a.as_array()) {
                Some(on) => !on.is_empty(),
                None => true,
            },
            _ => default_on,
        }
    }

    /// TOOL GROUPS: `tools` may be an object instead of a boolean -
    /// `{"off": ["notebook"]}` withholds the named groups and leaves the rest
    /// at the deployment's default; `{"on": ["search", "vm"]}` offers exactly
    /// the named groups. Group names are what /models lists under `groups`
    /// (tools::GROUP_SEARCH and friends). The two legacy switches keep their
    /// meaning and WIN for their own group when present: `web_search` is the
    /// "search" group, `image_gen` the "images" group, so an OpenAI-style
    /// client that never learned the group form still turns them off.
    fn group_on(&self, group: &str, default_on: bool) -> bool {
        if group == tools::GROUP_SEARCH && self.web_search.is_some() {
            return self.web_mode(default_on) != WebMode::Off;
        }
        if group == tools::GROUP_IMAGES && self.image_gen.is_some() {
            return self.image_on(default_on);
        }
        if self.tool_choice.as_ref().and_then(|v| v.as_str()) == Some("none") {
            return false;
        }
        let Some(v) = self.tools.as_ref() else { return default_on };
        if let Some(b) = v.as_bool() {
            return b;
        }
        let Some(o) = v.as_object() else { return default_on };
        let names = |k: &str| -> Option<Vec<&str>> {
            o.get(k)?.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        };
        if names("off").is_some_and(|off| off.iter().any(|g| *g == group)) {
            return false;
        }
        match names("on") {
            Some(on) => on.iter().any(|g| *g == group),
            None => default_on,
        }
    }

    /// The groups this deployment has that this request switched off, by
    /// name - what the registry withholds this turn. "search" is carried by
    /// web_withheld on the builtins instead (it also gates the search leg).
    fn off_groups(&self, cfg: &AppConfig) -> Vec<String> {
        let Some(tc) = cfg.tools.as_ref() else { return Vec::new() };
        let image_default = cfg.image.as_ref().map(|i| i.default_on).unwrap_or(tc.default_on);
        tc.groups(None, Some(image_default))
            .into_iter()
            .filter_map(|g| {
                let name = g["name"].as_str()?.to_string();
                let d = g["default_on"].as_bool().unwrap_or(tc.default_on);
                (!self.group_on(&name, d)).then_some(name)
            })
            .collect()
    }

    /// The client-declared tool array (OpenAI `tools: [...]`), as a registry
    /// the prompt can render. This is the PASSTHROUGH mode tools.rs describes:
    /// the model is offered the CLIENT's functions, its call comes back on the
    /// reply as `tool_calls`, and the client executes it - nothing here ever
    /// runs one of THESE.
    ///
    /// They are offered alongside the deployment's own registry, not instead of
    /// it (tools::merge_registries). The model still sees ONE list; what decides
    /// who executes an entry is its `src`, never its name. A client-supplied
    /// name still cannot select a server-executed capability that merely shares
    /// it, because the client's entry WINS the collision and the server's twin
    /// is dropped from the list entirely.
    ///
    /// Err when the array is present but not a shape this side can name a
    /// function from - a client waiting for `tool_calls` has to hear why it
    /// will never get one, not receive prose.
    fn client_tools(&self) -> Result<Option<Vec<tools::Tool>>, String> {
        if self.tool_choice.as_ref().and_then(|v| v.as_str()) == Some("none") {
            return Ok(None);
        }
        let Some(arr) = self.tools.as_ref().and_then(|v| v.as_array()) else { return Ok(None) };
        if arr.is_empty() {
            return Ok(None);
        }
        let mut out = Vec::with_capacity(arr.len());
        for (i, t) in arr.iter().enumerate() {
            // OpenAI nests the function under "function"; a flat
            // {"name": ...} entry (the Anthropic/Responses spelling) works too
            let f = t.get("function").unwrap_or(t);
            let name = f.get("name").and_then(|n| n.as_str()).unwrap_or("").trim();
            if name.is_empty() {
                return Err(format!(
                    "tools[{i}] names no function: expected \
                     {{\"type\": \"function\", \"function\": {{\"name\": ...}}}}"
                ));
            }
            out.push(tools::Tool {
                name: name.to_string(),
                description: f
                    .get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string(),
                parameters: tools::object_schema(
                    f.get("parameters").or_else(|| f.get("input_schema")).cloned(),
                ),
                src: tools::ToolSrc::Client,
                // a client's own tool carries no deployment facts: it is
                // rendered into the prompt and run by the client
                meta: tools::ToolMeta::default(),
            });
        }
        Ok(Some(out))
    }

    /// OpenAI's `tool_choice` when it FORCES a call: Some("") for
    /// `"required"` (any tool), Some(name) for
    /// `{"type": "function", "function": {"name": ...}}`. `"auto"`, `"none"`
    /// and absent are all None - only the forcing forms need words in the
    /// prompt.
    fn tool_must_call(&self) -> Option<String> {
        let v = self.tool_choice.as_ref()?;
        if v.as_str() == Some("required") {
            return Some(String::new());
        }
        v.get("function")?.get("name")?.as_str().map(str::to_string)
    }

    /// Does this request let the router reach for an image? `false`/`"off"`
    /// withholds it, `true`/`"auto"` allows it, absent takes the deployment's
    /// default. There is no "always": an image on every turn is not a mode
    /// anyone wants, and `/image ` already forces one.
    fn image_on(&self, default_on: bool) -> bool {
        match &self.image_gen {
            Some(v) if v.as_bool() == Some(true) => true,
            Some(v) if v.as_bool() == Some(false) => false,
            Some(v) if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("auto")) => true,
            Some(v) if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("off")) => false,
            // no legacy switch: the "images" group decides (see group_on)
            _ => self.group_on(tools::GROUP_IMAGES, default_on),
        }
    }

    /// `true` forces a search, `"auto"` lets the router/model decide,
    /// `"off"`/`false` withholds the web, and an ABSENT field takes the
    /// deployment's `search.default_on` - the same contract as tools_on and
    /// image_on. It did not always: absent used to hard-default to Off, which
    /// silently disarmed search AND the web_search/fetch_url builtins for
    /// every API caller (and every UI whose stored switch predated the
    /// default) no matter what the deployment configured (found live
    /// 2026-08-04: a default_on deployment that never cited because nothing
    /// ever searched).
    fn web_mode(&self, default_on: bool) -> WebMode {
        match &self.web_search {
            Some(v) if v.as_bool() == Some(true) => WebMode::Always,
            Some(v) if v.as_bool() == Some(false) => WebMode::Off,
            Some(v) if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("auto")) => WebMode::Auto,
            Some(v) if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("off")) => WebMode::Off,
            Some(_) => WebMode::Off,
            // no legacy switch: the "search" group decides (see group_on)
            None => if self.group_on(tools::GROUP_SEARCH, default_on) { WebMode::Auto } else { WebMode::Off },
        }
    }
}

/// The router pass: ask the model whether answering the last turn needs the
/// web, and if so for what query.
///
/// This is what makes search behave the way people expect from a chat app -
/// "what changed in Rust 1.90" searches, "rewrite that shorter" does not -
/// without the user having to operate a switch. It is a SEPARATE, tiny
/// generation rather than tool-calling in the main pass, for two reasons:
/// this app renders chatml by hand and has no tools template to hang a
/// tool_call off, and a decision made before the answer starts means the
/// results are in the prompt the answer is actually generated from, instead
/// of being stitched in after the model has already committed to an opening.
///
/// Deliberately cheap: thinking OFF, greedy, a few dozen tokens, no drafting.
/// Every failure - a bad decode, a model that ignores the format, a session
/// that will not open - returns None and the turn proceeds WITHOUT search.
/// Routing is an optimisation; it must never be the reason an answer fails.
/// What this turn wants out of the router pass, and what it got back. Both are
/// structs rather than a pile of bools and out-params because the pass answers
/// two independent questions and either half can be switched off.
#[derive(Clone, Copy)]
struct RouterAsk {
    /// SEARCH is one of the verdicts this turn may come back with. False when
    /// the deployment gave the MODEL a web_search tool: the point of the tool
    /// is that the decision happens after it has thought about the question,
    /// so a classifier guessing beforehand would only get in the way (and
    /// would spend a provider round trip the model never asked for).
    search: bool,
    /// ...and IMAGE. Independent of `search`, because a deployment can hand
    /// the model search as a tool while keeping image generation on the router.
    image: bool,
    /// rate how much reasoning the turn needs
    effort: bool,
}

#[derive(Default)]
struct RouterOut {
    verdict: Option<RouterVerdict>,
    effort: Option<Effort>,
}

fn route_web_search(
    cfg: &AppConfig,
    tok: &Tok,
    messages: &[ChatMsg],
    mode: &str,
    ask: RouterAsk,
    on_status: &dyn Fn(&str),
) -> RouterOut {
    let (want_search, want_image, want_effort) = (ask.search, ask.image, ask.effort);
    // the routing half runs when EITHER verdict is on offer
    let want_route = want_search || want_image;
    // The instructions are assembled from the capabilities this deployment
    // ACTUALLY has: offering the model a tool that is not configured is how
    // you get an IMAGE verdict on a deployment with no image service, and a
    // turn that does nothing while the user waits.
    // WHY THIS DEMANDS A PLAIN PICTURE REQUEST, and why the old wording did
    // not. It used to fire on "asks to see, draw, render, design or
    // illustrate something" - a verb list, and technical chat uses every one
    // of those verbs without wanting a picture ("show me how", "design a
    // REST API", "illustrate the difference with an example"). Reported live
    // 2026-08-05 as images firing constantly; reproduced against the live
    // deployment (this pass exactly: same model, greedy, thinking off):
    // "illustrate the difference between TCP and UDP", "make a flowchart of
    // the login flow" and "[attached photo] make this brighter" all routed
    // IMAGE. The rule now says what IMAGE does, requires the picture to be
    // the turn's PRODUCT, and names the verb families that are not picture
    // requests. Measured 2026-08-05: old wording 22/26, this one 26/26 on a
    // battery of 6 positives + 12 traps + the search/NO regression set (the
    // follow-up-tweak positive also needed the opener below).
    let image_rule = if want_image {
        "\nIMAGE sends a prompt to an image generator and shows the user the \
picture. Choose it only when the user plainly wants a picture as this turn's \
product - draw / paint / generate / make me an image, picture, photo, logo, \
icon, poster, wallpaper or artwork - or asks to change an image you generated \
earlier in this conversation. Words like show, see, look like, design, render, \
sketch, draw up, illustrate or visualize usually ask you to explain, give an \
example, or write code or text: that is NOT a picture request. Never IMAGE for \
diagrams, charts, flowcharts or graphs (answer those in text), for questions \
about an existing image or artwork, or for edits to a photo the user attached. \
When unsure, it is not IMAGE.\n"
    } else {
        ""
    };
    let image_option = if want_image {
        "IMAGE: <a vivid, self-contained description of the picture to make>\nor\n"
    } else {
        ""
    };
    // The rating and the routing decision share ONE pass. They are asked
    // together because the expensive part is prefilling the conversation tail,
    // not the dozen tokens that come back - two passes would double the cost of
    // the cheap half to keep the prompts tidy.
    // WHY THIS DEFAULTS TO SEARCHING, and why the old wording did not work.
    //
    // The rule used to read "search when the answer depends on information a
    // language model would not reliably know ... or an obscure named entity",
    // which asks the model to predict its own recall. It cannot. Reported live
    // 2026-07-30: "What happened to Omar in the Wire?" routed to NO, and the
    // answer that came back named the wrong season, the wrong killer and a
    // character who had died four seasons earlier - fluently, with no hedge.
    // The Wire is not obscure, so the rule read as "you know this"; the model
    // was certain and wrong, which is the whole failure mode.
    //
    // So the question is no longer "do you know it" but "is it checkable". A
    // fact about a person, work, product or event goes to the provider whether
    // or not the model believes it remembers, and the NO list is what carries
    // the exceptions - the cheap turns that must never spend a round trip.
    //
    // MEASURED against the fable-fusion 27b on a live deployment, 2026-07-30,
    // reproducing this pass exactly (same model, greedy, thinking off): the old
    // wording scored 5/8 on a mixed battery, this one 8/8, and then 7/7 on a
    // second battery written to catch over-searching (thanks / haiku /
    // translate / write a function / opinion / follow-up all still NO). The
    // cost of the change is real and worth stating: more turns now spend a
    // provider round trip, and with fetch_pages set, page fetches too.
    let search_rules = if want_search {
        "DEFAULT TO SEARCHING. If answering involves any specific fact about the world - a \
person, place, work, product, organisation or event, real or fictional; a date, number, name, \
outcome, plot point, credit or biography - then SEARCH, even when you are certain you remember \
it. Model recall of these details is wrong often enough, and confidently enough, that the reader \
cannot tell. Mechanical test: if the answer could be looked up on a reference site, SEARCH.

Search too whenever the answer depends on information that changes: current events, news, \
prices, weather, sports results, release versions, live status, or anything dated after your \
training.

Answer NO only for: chit-chat, greetings and thanks, translation, summarising \
or rewriting text already in the conversation, arithmetic, code the model can \
simply write, definitions of well-established concepts, opinions, creative \
writing, and follow-ups answerable from what was already said.
"
    } else {
        ""
    };
    let route_rules = format!("{search_rules}{image_rule}");
    let effort_rules = if want_effort {
        "Rate how much step-by-step REASONING the last message needs before it can be \
answered well:
low = greetings, thanks, chit-chat, rewriting or translating text already here, \
a fact you simply know, a one-line answer.
medium = ordinary explanation, short code, familiar multi-step work.
high = proofs and derivations, tricky debugging, careful comparison of several \
options, anything where a wrong intermediate step ruins the answer.
"
    } else {
        ""
    };
    // only the verdicts actually on offer are named: a model shown a SEARCH
    // line it must not use will eventually use it
    let search_option = if want_search { "SEARCH: <the query to run>\nor\n" } else { "" };
    let route_line = if want_route {
        format!("{search_option}{image_option}NO")
    } else {
        String::new()
    };
    let reply_form = match (want_route, want_effort) {
        // both: one line, rating first, so a truncated reply still carries it
        (true, true) => format!(
            "Reply with EXACTLY ONE line and nothing else, in this form:\n\
             EFFORT: <low|medium|high> | <one of the following>\n{route_line}"
        ),
        (true, false) => format!("Reply with EXACTLY ONE line and nothing else:\n{route_line}"),
        (false, true) => "Reply with EXACTLY ONE line and nothing else:\n\
                          EFFORT: <low|medium|high>"
            .to_string(),
        (false, false) => return RouterOut::default(),
    };
    // The opener is a ROLE sentence, not a nicety. Shown a transcript that
    // ends mid-flow ("Want any tweaks?" / "love it, but make it night time"),
    // a model told only "you decide what is needed" kept CONTINUING the chat
    // - answered the user, format gone - so a follow-up tweak to a generated
    // image silently did nothing, on the very turn the reply invited
    // (run_image says "offer to adjust it"). Naming it a classifier reading
    // a transcript ends that: the tweak now routes IMAGE with the full
    // amended description (measured live 2026-08-05, alongside image_rule's
    // battery above).
    let router_system = format!(
        "You are a routing classifier reading a conversation transcript. You never \
answer the user's message or continue the conversation yourself - you only \
decide what is needed to handle the last user message.

{route_rules}{effort_rules}
{reply_form}"
    );
    let router_system = router_system.as_str();

    // Only the tail of the conversation matters for this decision, and a long
    // history would dominate the router's own budget. The budget is PREFILL
    // TIME: this prompt is prefilled from scratch every turn (its prefix is the
    // parked router system prompt, and a sliding window of turns never extends
    // the previous turn's sequence), on the enclave's cores, before the real
    // answer's own prefill starts. Four turns at 1,500 characters each
    // measured 1,781 router tokens and ~130 s of TTFT on the 27B (2026-09-06)
    // - the classifier alone costing more than the answer. So: the message
    // being routed in full (up to 1,500 characters), and just enough of the
    // two turns before it to resolve a follow-up ("and for 2024?"), 400
    // characters each. Worst case ~600 tokens instead of ~1,800.
    let mut router_msgs: Vec<ChatMsg> = vec![ChatMsg::text("system", router_system)];
    let tail: Vec<&ChatMsg> = messages
        .iter()
        .filter(|m| m.role == "user" || m.role == "assistant")
        .rev()
        .take(3)
        .collect();
    let n_tail = tail.len();
    for (i, m) in tail.into_iter().rev().enumerate() {
        // TEXT ONLY, deliberately: the router is a cheap classifier and
        // re-encoding every attached picture for it would cost more than the
        // answer it is routing. An image turn with no words still says
        // something useful here, so it is announced rather than dropped.
        let budget = if i + 1 == n_tail { 1500 } else { 400 };
        let mut c = truncate_for_msg_n(&m.content, budget);
        if !m.images.is_empty() {
            let note = if m.images.len() == 1 {
                "[the user attached an image]".to_string()
            } else {
                format!("[the user attached {} images]", m.images.len())
            };
            c = if c.trim().is_empty() { note } else { format!("{note}\n{c}") };
        }
        router_msgs.push(ChatMsg::text(&m.role, c));
    }

    // thinking off: this is a classifier, not a reasoning task
    let Ok((ids, stops, _)) = build_prompt(cfg, tok, &router_msgs, false, Capabilities::Internal) else {
        return RouterOut::default();
    };
    let params = GenParams {
        max_new: 48,
        sample: SampleParams {
            temperature: 0.0, // greedy: the same question routes the same way
            top_p: 1.0,
            top_k: 0,
            rep_penalty: 1.0,
            rep_window: 0,
        },
        stop_strings: {
            let mut s = stops;
            s.push("\n".into()); // one line, then stop
            s
        },
        think_budget: 0,
        think_open: false,
        // the router emits one short line; a loop there is still a loop
        loop_reps: 4,
        park_end: false,
    };
    let Some(&(target, tname)) = targets_for(cfg, mode).first() else {
        return RouterOut::default();
    };
    let noop_emit = |_: &str| true;
    let status = internal_status(
        if want_route { "deciding what this needs…" } else { "sizing the reasoning budget…" },
        on_status,
        INTERNAL_BUSY_BUDGET_MS,
    );
    let _phase = timing_phase("router_");
    let Ok(stats) = generate(
        cfg, tok, &ids, target, tname, &params, &DraftPlan::Plain, &noop_emit, &status,
    ) else {
        return RouterOut::default();
    };
    drop(_phase);
    RouterOut {
        // a rating the model did not give leaves the flat budget in place
        effort: want_effort.then(|| parse_effort(&stats.text)).flatten(),
        verdict: want_route
            .then(|| parse_router_verdict(&stats.text, want_search, want_image))
            .flatten(),
    }
}

/// A reply that is really a fabricated tool call, and the query inside it.
///
/// Models under a "call a search tool" instruction emit these in half a dozen
/// dialects: `<tool_code>`, ```tool_code fences, `<tool_call>` with JSON, a bare
/// `search_tool(query="…")`. This app has no tool API, so nothing executes any
/// of them and the user is left looking at the call. Rather than argue with the
/// prompt that caused it, take the query the model asked for and run the search
/// it wanted (see the /chat path).
///
/// STRICT on purpose. It fires only when the call is essentially the WHOLE
/// reply, because a legitimate answer may quote tool syntax - someone asking
/// "how do I write a tool_code block?" must get their answer, not a web search.
fn fabricated_tool_query(text: &str) -> Option<String> {
    let body = strip_think(text);
    let t = body.trim();
    if t.is_empty() || t.len() > 600 {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    // the call has to OPEN the reply, not appear somewhere inside a real answer
    let opens = ["<tool_code", "<tool_call", "```tool", "```json", "<function", "{\"name\":"];
    let starts_with_call = opens.iter().any(|p| lower.starts_with(p));
    let bare_call = lower.starts_with("search") && t.contains('(') && t.contains(')');
    if !starts_with_call && !bare_call {
        return None;
    }
    // and it has to look like a SEARCH, not some other invented tool
    if !lower.contains("search") && !lower.contains("browse") && !lower.contains("web") {
        return None;
    }
    // the query: the first quoted string long enough to be one
    let mut q = None;
    for quote in ['"', '\''] {
        let mut parts = t.split(quote);
        parts.next(); // before the first quote
        while let Some(cand) = parts.next() {
            let c = cand.trim();
            // skip the argument NAMES that sit in quotes in JSON dialects
            if c.len() >= 3 && !matches!(c.to_ascii_lowercase().as_str(),
                "query" | "q" | "search" | "name" | "arguments" | "parameters" | "web_search"
                | "search_tool" | "type" | "function")
            {
                q = Some(c.to_string());
                break;
            }
            parts.next(); // the text between this closing quote and the next opening one
        }
        if q.is_some() {
            break;
        }
    }
    let q = q?;
    if q.chars().count() < 3 || q.chars().count() > 300 {
        return None;
    }
    Some(q)
}

/// Arm the ONE retry after a fabricated tool call with something the model
/// cannot read past: it just wrote a call, nothing ran it, and the answer has
/// to come from what it knows. Written into the SYSTEM turn rather than as a
/// user message, because it is a fact about the deployment and not something
/// the person at the keyboard said.
fn no_tools_nudge(cfg: &AppConfig, messages: &mut Vec<ChatMsg>, have_results: bool) {
    const NO_WEB: &str = "IMPORTANT: you just wrote a tool call. Nothing executed it, because this \
deployment gives you no tools at all. Do not write another one. Answer the question now, in prose, \
from your own knowledge, and say plainly at the end that the answer is unverified.";
    const HAVE_WEB: &str = "IMPORTANT: you just wrote a tool call. Nothing executed it, because \
this deployment gives you no tools at all - the search already ran and its results are in the \
user's message. Do not write another call. Answer the question now, in prose, from those results, \
citing them as [1], [2].";
    let nudge = if have_results { HAVE_WEB } else { NO_WEB };
    match messages.iter_mut().find(|m| m.role == "system") {
        Some(sys) => sys.content = format!("{}\n\n{nudge}", sys.content.trim_end()),
        // no system turn in the request means build_prompt falls back to the
        // deployment's own prompt, so carry that across rather than dropping it
        None => messages.insert(
            0,
            ChatMsg::text("system", format!("{}\n\n{nudge}", cfg.system_prompt.trim_end())),
        ),
    }
}

// -------------------------------------------------------------- subagents --

/// The subagents ONE answer has spawned, shared by every loop in the tree.
/// The count is per answer, not per agent: a limit of eight is eight in
/// total however they nest, because what it bounds is cost - each child is
/// a whole loop of generations on the same share - and cost is the answer's.
struct AgentTree {
    spawned: u32,
    limit: u32,
    max_depth: u32,
}

impl AgentTree {
    /// How many more a loop at `depth` could spawn right now: none past the
    /// depth limit, else what is left of the count.
    fn slots(&self, depth: u32) -> u32 {
        if depth + 1 > self.max_depth {
            0
        } else {
            self.limit.saturating_sub(self.spawned)
        }
    }

    /// Claim the next id for a child of a loop at `parent_depth`, or the
    /// reason there is none - worded for the model, since the refusal goes
    /// back as the call's result.
    fn try_spawn(&mut self, parent_depth: u32) -> Result<u32, String> {
        if self.spawned >= self.limit {
            return Err(format!(
                "This call was NOT run: this answer's limit of {} subagent{} is reached, so no \
                 more can be spawned. Do the task yourself with the calls you have.",
                self.limit,
                if self.limit == 1 { "" } else { "s" }
            ));
        }
        if parent_depth + 1 > self.max_depth {
            return Err(format!(
                "This call was NOT run: subagents nest at most {} deep and you are at depth {}. \
                 Do the task yourself with the calls you have.",
                self.max_depth, parent_depth
            ));
        }
        self.spawned += 1;
        Ok(self.spawned)
    }
}

/// What a loop hands its leg to run a child: the brief, the child's budget,
/// and the tree it joins.
struct AgentSpawn {
    id: u32,
    parent: u32,
    depth: u32,
    task: String,
    context: String,
    expect: String,
    budget: tools::Budget,
    tree: std::rc::Rc<std::cell::RefCell<AgentTree>>,
}

/// What comes back: the child's final message, or why there is none.
struct AgentReport {
    id: u32,
    ok: bool,
    text: String,
    ms: u64,
    calls: usize,
    /// the child's final reply hit its token limit: `text` is a marked
    /// head-and-tail of the attempt, not a report (see cut_report)
    cut: bool,
    /// the child's own call log, for the parent's stats
    log: Vec<serde_json::Value>,
}

/// How a leg runs a child. Recursive by construction: the closure a leg
/// hands its root loop builds the same closure for every child it runs.
type Spawn<'a> = &'a dyn Fn(AgentSpawn) -> AgentReport;

/// Everything a child needs from the leg that spawned it, so it runs the
/// same generation path as the answer it serves - the same model, sampling
/// and narration - and only its conversation is its own.
struct AgentEnv<'a> {
    cfg: &'a AppConfig,
    tok: &'a Tok,
    creq: &'a ChatReq,
    mode: &'a str,
    draft: &'a DraftPlan,
    builtins: tools::Builtins<'a>,
    /// the answer's effective system prompt; a child's is built on it
    system: String,
    /// the leg's status line; false means the client is gone
    status: &'a dyn Fn(&str) -> bool,
    formatter: &'a dyn Fn(&str, &str) -> Option<String>,
    /// one event to the client, by kind: the /chat leg sends `{kind: v}`,
    /// streaming /v1 an `: enclave-<kind>` comment, buffered /v1 nothing.
    /// A child's tool calls, live text and notes all reach the client this
    /// way, each carrying the agent's id.
    event: &'a dyn Fn(&str, serde_json::Value) -> bool,
}

/// `v` with the agent's id on it, so the client can file the event under
/// the right card.
fn with_agent(v: &serde_json::Value, id: u32) -> serde_json::Value {
    let mut v = v.clone();
    v["agent"] = serde_json::json!(id);
    v
}

/// The answer's system prompt as the model sees it: the request's system
/// message if it sent one, else the deployment's.
fn system_of(cfg: &AppConfig, messages: &[ChatMsg]) -> String {
    messages
        .iter()
        .find(|m| m.role == "system")
        .map(|m| strip_marks(&m.content))
        .unwrap_or_else(|| cfg.system_prompt.clone())
}

/// A child's system prompt: the answer's, plus who it is and what its final
/// message is for. The report format is spelled out because the parent
/// reads NOTHING but that message: a child that ends on "let me know if you
/// want me to continue" has told its parent nothing.
fn subagent_system(parent: &str, s: &AgentSpawn, max_chars: usize) -> String {
    format!(
        "{}\n\n# Subagent\n\nYou are subagent #{} (depth {}), spawned by another agent to carry \
         out ONE task, given in the user turn. You share its tools and its machine, not its \
         conversation: everything you need is in the task and its context, and everything it \
         will learn from you is your FINAL message. Work the task to completion, then write a \
         self-contained report: what you did, what you found, what passes and what does not, \
         exact file paths and commands. Keep it under {} characters - the parent reads nothing \
         past that.{} Do not ask questions; nobody answers - make a reasonable assumption and \
         say which. Do not spawn a subagent for work you can do yourself in a few calls.",
        parent.trim_end(),
        s.id,
        s.depth,
        max_chars,
        if s.expect.is_empty() {
            String::new()
        } else {
            format!(" The parent asked to be told: {}.", s.expect.trim_end_matches('.'))
        },
    )
}

/// The child's opening user turn: the task, and the parent's context under it.
fn task_turn(s: &AgentSpawn) -> String {
    if s.context.is_empty() {
        s.task.clone()
    } else {
        format!("{}\n\n## Context from the parent\n\n{}", s.task, s.context)
    }
}

/// Run one subagent to completion: a fresh conversation, the same tool loop,
/// its final message as the report. Recursive through the spawn closure it
/// hands its own loop, which is how a child spawns a grandchild; the tree
/// (count and depth) is what ends the recursion.
fn run_agent(env: &AgentEnv, s: AgentSpawn) -> AgentReport {
    let t0 = now_ms();
    let Some(tc) = env.cfg.tools.as_ref() else {
        return AgentReport {
            id: s.id,
            ok: false,
            text: "subagents need the deployment's tools block".into(),
            ms: 0,
            calls: 0,
            cut: false,
            log: Vec::new(),
        };
    };
    let spawn = |s2: AgentSpawn| run_agent(env, s2);
    let mut b = env.builtins;
    // a child starts with no pictures: the answer's attachments are not in
    // its conversation, so a tool that takes them would have nothing to see
    b.images_present = false;
    let on_status = |st: &str| {
        let _ = (env.status)(st);
    };
    let mut tl = ToolLoop::open_child(
        tc,
        b,
        s.budget.clone(),
        s.tree.clone(),
        s.depth,
        s.id,
        &on_status,
        env.formatter,
        Some(&spawn),
    );
    {
        let tree = s.tree.borrow();
        let _ = (env.event)(
            "agent",
            serde_json::json!({
                "id": s.id, "parent": s.parent, "depth": s.depth, "task": s.task,
                "n": tree.spawned, "of": tree.limit,
                "max_calls": s.budget.max_calls, "max_seconds": s.budget.max_seconds,
            }),
        );
    }
    let mut messages = vec![
        ChatMsg::text("system", subagent_system(&env.system, &s, tc.max_chars)),
        ChatMsg::text("user", task_turn(&s)),
    ];
    let mut last_err = String::new();
    let mut cut = false;
    let text = 'answer: loop {
        let caps = if tl.armed() {
            Capabilities::Tools(tl.tools(), &tl.budget)
        } else {
            Capabilities::Note
        };
        let (prompt_ids, stops, think_open) =
            match build_prompt(env.cfg, env.tok, &messages, env.creq.thinking(), caps) {
                Ok(v) => v,
                Err(e) => {
                    last_err = e;
                    break 'answer None;
                }
            };
        tl.note_prompt(prompt_cost(&prompt_ids, env.cfg), kv_pool(), env.cfg.max_prompt_tokens);
        let effort =
            resolve_effort(env.cfg, env.tok, &messages, env.mode, think_open, None, &on_status);
        let params = gen_params(env.cfg, env.creq, stops, think_open, effort);
        let mut finished: Option<String> = None;
        for (target, tname) in targets_for(env.cfg, env.mode).iter() {
            if client_gone() {
                last_err = "client disconnected".into();
                break;
            }
            let opened = std::cell::Cell::new(!think_open);
            let gate = std::cell::RefCell::new(CallGate::new(tl.armed(), think_open));
            // the child's text streams as its own event, never as the
            // answer's: the client shows it inside the agent's card, and the
            // bytes keep the stream alive through a long child generation
            // when the child's last byte went out: a held call writes nothing
            // while it is composed (see STREAM_TICK_MS)
            let last_tx = std::cell::Cell::new(now_ms());
            let emit = |delta: &str| {
                let Some(out) = gate.borrow_mut().push(delta) else {
                    // a held call: nothing to show, but the reader may have
                    // left, and the stream still has to stay alive
                    if client_gone() {
                        return false;
                    }
                    if now_ms().saturating_sub(last_tx.get()) < STREAM_TICK_MS {
                        return true;
                    }
                    last_tx.set(now_ms());
                    return (env.status)(&format!("agent #{}: writing a tool call…", s.id));
                };
                last_tx.set(now_ms());
                if !opened.replace(true)
                    && !(env.event)("agent_delta", serde_json::json!({ "id": s.id, "delta": "<think>\n" }))
                {
                    return false;
                }
                (env.event)("agent_delta", serde_json::json!({ "id": s.id, "delta": out }))
            };
            let status = |st: &str| (env.status)(&format!("agent #{}: {st}", s.id));
            match generate(env.cfg, env.tok, &prompt_ids, *target, tname, &params, env.draft, &emit, &status) {
                Ok(g) => {
                    // finished for nobody: the call it may hold does not run
                    if client_gone() {
                        last_err = "client disconnected".into();
                        break;
                    }
                    let on_call = |c: &serde_json::Value| {
                        let _ = (env.event)("tool", with_agent(c, s.id));
                    };
                    let on_result = |r: &serde_json::Value| {
                        let _ = (env.event)("tool_result", with_agent(r, s.id));
                        if let Some(src) = r.get("sources") {
                            let _ = (env.event)(
                                "search",
                                serde_json::json!({
                                    "provider": env.cfg.search_cfg()
                                        .map(|c| c.provider.clone()).unwrap_or_default(),
                                    "sources": src,
                                    "ms": r.get("ms").cloned().unwrap_or(serde_json::json!(0)),
                                    "agent": s.id,
                                }),
                            );
                        }
                    };
                    let on_note = |n: &str| {
                        let _ = (env.event)("agent_note", serde_json::json!({ "id": s.id, "text": n }));
                    };
                    if tl.step(&g.text, &mut messages, &on_call, &on_result, &on_note) {
                        if let Some(img) = tl.image_out.take() {
                            let _ = (env.event)(
                                "image",
                                serde_json::json!({
                                    "data_uri": img.data_uri(), "prompt": img.prompt,
                                    "model": img.model, "seed": img.seed, "ms": img.ms,
                                    "agent": s.id,
                                }),
                            );
                        }
                        continue 'answer;
                    }
                    // the reply is final. A call that ran nothing is not a
                    // report: it is cut, and the reason stands in its place
                    let mut text = strip_think(&g.text).trim().to_string();
                    if let Some(note) = tl.refused.take() {
                        gate.borrow_mut().drop_call();
                        if let Some(i) = text.find("<tool_call>") {
                            text.truncate(i);
                        }
                        text = format!("{}\n({note})", text.trim_end()).trim().to_string();
                    }
                    // a reply the token limit ended is not a report either:
                    // the parent is told so, and reads the attempt's head
                    // and tail rather than mistaking its last line for a
                    // conclusion (the salvage step of the ledger papers,
                    // without a second generation to pay for)
                    if g.finish_reason == "length" {
                        cut = true;
                        text = cut_report(&text, tc.max_chars);
                    }
                    if let Some(rest) = gate.borrow_mut().flush() {
                        if !opened.replace(true) {
                            let _ = (env.event)("agent_delta", serde_json::json!({ "id": s.id, "delta": "<think>\n" }));
                        }
                        let _ = (env.event)("agent_delta", serde_json::json!({ "id": s.id, "delta": rest }));
                    }
                    finished = Some(text);
                    break;
                }
                Err(e) => {
                    last_err = e;
                    if client_gone() || last_err.contains("client disconnected") {
                        break;
                    }
                    let _ = (env.event)(
                        "agent_note",
                        serde_json::json!({
                            "id": s.id,
                            "text": format!("{tname} failed ({}); retrying on the next target",
                                            strip_code(&last_err)),
                        }),
                    );
                }
            }
        }
        break 'answer finished;
    };
    let calls = tl.calls;
    let log = std::mem::take(&mut tl.log);
    let ms = (now_ms().saturating_sub(t0)) as u64;
    let rep = match text {
        Some(text) => AgentReport { id: s.id, ok: true, text, ms, calls, cut, log },
        None => AgentReport {
            id: s.id,
            ok: false,
            text: format!("the subagent could not finish: {}", strip_code(&last_err)),
            ms,
            calls,
            cut: false,
            log,
        },
    };
    let _ = (env.event)(
        "agent_done",
        serde_json::json!({
            "id": s.id, "ok": rep.ok, "cut": rep.cut, "ms": rep.ms, "calls": rep.calls,
            "chars": rep.text.chars().count(),
            "agents": s.tree.borrow().spawned,
        }),
    );
    rep
}

// ------------------------------------------------------------- tool calls --

/// The tool-calling loop, shared by the playground and both /v1 shapes.
///
/// Each transport narrates differently - SSE events on /chat, SSE comments on
/// streaming /v1, nothing at all on buffered /v1 - so the loop keeps the STATE
/// and the decisions, and the caller keeps the writing. One `step` per finished
/// generation: it returns true when it has appended a call and its result to
/// the conversation and the answer should be generated again.
struct ToolLoop<'a> {
    cfg: &'a tools::ToolsConfig,
    /// what the built-in tools are wired to (the deployment's search, image
    /// and vision legs)
    builtins: tools::Builtins<'a>,
    reg: tools::Registry,
    /// the status narrator, kept for the calls themselves: the slow builtins
    /// (an image generation is minutes) must tick the client stream while
    /// they wait, or every idle timeout between here and the browser fires
    status: &'a dyn Fn(&str),
    /// runs an entry's config-supplied `format` prompt over a result
    /// (format_tool_result, closed over the leg's generation context). None
    /// from it keeps the raw text: formatting must never cost the answer.
    formatter: &'a dyn Fn(&str, &str) -> Option<String>,
    /// the attached pictures, taken OUT of the messages when the model holds
    /// view_image (this model cannot see, and the prompt refuses image turns
    /// on blind models) and held here for the tool to look at
    images: Vec<Vec<u8>>,
    /// what a generate_image call produced, for the leg to deliver: the legs
    /// already know how to hand an image to their client
    image_out: Option<image::GeneratedImage>,
    /// what this answer may spend: the config's ceilings after the request
    /// lowered them, and whether the model was asked to PERSIST (the `loop`
    /// field). The prompt's rules are written from it and every check in
    /// `step` reads it, never the config directly.
    budget: tools::Budget,
    /// when the loop opened, for the wall-clock budget. Registry resolution
    /// (MCP discovery) counts: it is time the user is waiting through.
    t0: u128,
    calls: usize,
    /// the model was already told the wall-clock budget is spent; the second
    /// offence ends the turn, exactly as limit_told does for the call count
    time_told: bool,
    /// the results this loop put into the conversation - (index of the
    /// response turn, tool name, full text, condensed already) - so older
    /// ones can be condensed once the model has acted on them (compact)
    results: Vec<(usize, String, String, bool)>,
    /// the response turns carrying a picture this loop attached for the model
    /// (a `result.see` screenshot), oldest first: past ToolsConfig::
    /// keep_images, or past the model's image ceiling, the oldest are taken
    /// back out (trim_pictures)
    pictures: Vec<usize>,
    /// the subagent tree this loop belongs to, shared by every loop in the
    /// answer, and this loop's place in it: id 0 at depth 0 for the answer
    /// itself, else the child's
    tree: std::rc::Rc<std::cell::RefCell<AgentTree>>,
    id: u32,
    depth: u32,
    /// how the leg runs a child. None where no leg is attached (tests, the
    /// /tools probe), and then no spawn_agent tool is offered at all.
    spawn: Option<Spawn<'a>>,
    /// the model was already told it has run out of calls. Without this a model
    /// that keeps calling would loop forever: told, calls again, told again.
    limit_told: bool,
    /// how many times the model has been told its call could not be parsed.
    /// A COUNT, not a flag: one correction was enough when a malformed call
    /// meant a confused model, but this family writes four different call
    /// spellings at temperature 0.6 and picks between them per turn, so a
    /// single bad draft was ending turns the very next attempt would have got
    /// right. Observed live 2026-08-14: the model reasoned its way to "I must
    /// search the web for the maze layout", searched, judged the result wrong,
    /// and its retry died on one unparseable call.
    malformed_tries: usize,
    /// the calls already questioned for an unfilled argument, canonical form.
    /// A LIST of what was asked rather than a flag, because the question is
    /// "did you mean this" and the answer is the call coming back: an identical
    /// resend runs, so a model that really did want to search for the word
    /// "placeholder" loses one generation and nothing else.
    stub_asked: Vec<String>,
    /// why the finished reply's call ran nothing, when one was attempted: the
    /// legs deliver this readable reason in place of the raw block
    refused: Option<&'static str>,
    /// what ran, for the reply's stats
    log: Vec<serde_json::Value>,
    /// LEDGER MODE (Budget::ledger): how long the conversation was before
    /// this loop appended anything - every step truncates back to it, so
    /// the prompt is always the original turns plus ONE call and ONE result
    base_len: Option<usize>,
    /// the model's own state block, as it last wrote it under `### LEDGER`;
    /// shown back under every result in ledger mode
    ledger: String,
    /// COMPACTION (ToolsConfig::compact_at): how many tokens the newest
    /// prompt took, as the leg built it (note_prompt)...
    prompt_tokens: usize,
    /// ...what it is measured against (the KV pool, else the prompt cap),
    /// and where the model is told to compact and where nothing else runs
    /// until it has, in tokens (compact_marks; zeros = off)
    compact_window: usize,
    compact_tell: usize,
    compact_force: usize,
    /// the model was refused a call for not compacting; a second one is
    /// compacted for it (compact_auto)
    compact_told: bool,
    /// the first prompt after a compaction, once measured: a prompt still
    /// over the marks then (a huge system prompt or request, which nothing
    /// can drop) is not nagged again until the loop has added a quarter of
    /// the tell mark on top of it
    compact_floor: Option<usize>,
    compact_pending: bool,
    /// a generation in this loop stepped aside because the shared pool was
    /// full: the model is told to compact even below the tell mark, while
    /// its conversation holds a real share of the pool
    pool_pressed: bool,
    /// the call the force mark held back, which the compaction drops along
    /// with everything else: its result names it, so the model can make it
    held: Option<String>,
    /// how many times this loop compacted, and the newest summary - the
    /// page keeps it, so the next request does not resend what it replaced
    compactions: usize,
    summary: Option<String>,
    /// the ledger is in force: from the start under Ledger::Always, from
    /// the result that re-ran a check under Ledger::Checks, never under Off
    ledger_on: bool,
    /// Ledger::Checks' evidence, until it switches on: every call that ran
    /// that was not a wait or a load_tools, counted, and per call (canonical
    /// form) its latest good run (see reruns_a_check)
    acts: usize,
    checks: std::collections::HashMap<String, CheckRuns>,
    /// ToolsConfig::max_repeat_calls: the newest call (canonical form) and
    /// how many times in a row it has run (1 for a call new here). Any
    /// different call resets it - a wait or a subagent too, so polling a log
    /// between waits is never a repeat. `repeat_told` is the call whose
    /// over-the-limit repeat was already answered "not run": asking for it
    /// once more ends the answer.
    last_call: Option<String>,
    repeats: usize,
    repeat_told: Option<String>,
    /// ToolsConfig::max_failed_calls: calls in a row that failed. Any call
    /// that succeeds resets it; waits neither count nor reset it. At the
    /// limit the model is told once to answer, then refused, exactly as the
    /// call count does.
    failed_run: usize,
    failed_told: bool,
    /// when each count last went up (now_ms), for the cooldown
    /// (ToolsConfig::limit_cooldown_s, see cool_down)
    failed_at: u128,
    repeat_at: u128,
    /// ToolsConfig::max_calls under a cooldown: the calls since the last
    /// break of limit_cooldown_s between two calls, and when the last call
    /// ended. Without a cooldown it is every call of the answer, as `calls`.
    counted: usize,
    call_at: u128,
    /// the verify gate (Budget::verify): whether the check has run in this
    /// answer, whether its latest result passed, and whether an unverified
    /// answer was already bounced once - told once, then accepted, exactly
    /// as the limits do
    verify_seen: bool,
    verify_ok: bool,
    verify_told: bool,
}

/// The reasons a call that WAS in the reply ran nothing. Shown to the user in
/// place of the dead JSON, so the wording has to stand alone.
const REFUSED_MALFORMED: &str =
    "the model wrote a tool call this app could not parse, so it was not run";
/// How many unparseable calls in one answer get a rewrite before the turn
/// ends. Each costs a re-prefill and a generation, so it is not free; the
/// alternative is losing a turn the model was one draft away from finishing.
const MALFORMED_RETRIES: usize = 3;
const REFUSED_LIMIT: &str =
    "the model wrote another tool call after the per-answer limit, so it was not run";
const REFUSED_TIME: &str =
    "the model wrote another tool call after the per-answer time budget ran out, so it was not run";
/// How much of a condensed result survives at each end. Enough to say what
/// the call was and how it ended (a test run's summary line is at the tail),
/// too little to be worth re-reading - the point of condensing.
const CONDENSE_EDGE: usize = 240;
/// What a result carrying a picture for the model says about it: attached,
/// not shown because this model cannot see, or taken back out of the prompt
/// since (ToolLoop::trim_pictures swaps the first for the third).
const PICTURE_ATTACHED: &str =
    "\n[The picture this call returned is attached to this result; you can see it.]";
const PICTURE_BLIND: &str =
    "\n[This call returned a picture, but the model answering cannot see images, so it was left out.]";
const PICTURE_NO_ROOM: &str =
    "\n[This call returned a picture, but this request already carries as many pictures as the model \
     takes, so it was left out.]";
const PICTURE_GONE: &str =
    "\n[The picture was shown to you at the time; it has been removed since. Take a new one to look again.]";
const REFUSED_STUB: &str =
    "the model kept writing tool calls with arguments it had not filled in, so none were run";
const REFUSED_GONE: &str =
    "the client disconnected before the model's tool call could run, so it was not run";
const REFUSED_REPEAT: &str =
    "the model kept asking for the same tool call after it had been repeated too many times \
     in a row, so it was not run again";
const REFUSED_FAILING: &str =
    "the model wrote another tool call after too many calls in a row had failed, so it was \
     not run";
/// Ledger::Checks switches on at the call's THIRD good run with other calls
/// before it and a different answer from the run before - two passes of
/// run, change, run again. Two runs would be one re-read of a file after
/// editing it, which is not a test loop and would cost the model what it
/// read before; three is a loop, and in one of thirty passes, one more
/// step with the whole history is nothing.
const CHECK_RUNS: usize = 3;

/// One call's record for Ledger::Checks (ToolLoop::reruns_a_check): the hash
/// of its latest good result, `acts` when it ran, and how many of its runs
/// so far count (the first, then each one that came back changed after
/// something else ran).
struct CheckRuns {
    hash: u64,
    at: usize,
    runs: usize,
}

/// The heading a ledger-mode reply writes its state under (see
/// tools::ToolsConfig::ledger). Matched case-insensitively, at any heading
/// depth, so `## Ledger` counts too.
const LEDGER_HEAD: &str = "ledger";
/// How many DISTINCT unfilled calls one answer may ask about. Each costs a
/// re-prefill and a generation, and the answer loop has no bound of its own -
/// without this a model that stubs a different argument every round spins it
/// forever. Three is the same allowance a malformed call gets, for the same
/// reason: one bad draft is a slip, three is a model that is not going to
/// author the value.
const STUB_RETRIES: usize = 3;
/// The most of a call's result text its live event carries, so the person
/// can open the call and read it. A result is already cut to its tool's
/// max_chars (load_tools' 24k is the largest built in), but an error is not,
/// and neither is a tool that raised its own max_chars.
const RESULT_EVENT_CHARS: usize = 32_000;

impl<'a> ToolLoop<'a> {
    /// Resolve the registry for this turn. MCP discovery happens HERE, before
    /// the prompt exists, because the schemas have to be in it.
    fn open(
        cfg: &'a tools::ToolsConfig,
        builtins: tools::Builtins<'a>,
        budget: tools::Budget,
        on_status: &'a dyn Fn(&str),
        formatter: &'a dyn Fn(&str, &str) -> Option<String>,
        spawn: Option<Spawn<'a>>,
    ) -> ToolLoop<'a> {
        // the tree is the answer's: a fresh count, the budget's limits, and
        // no limit at all where nothing could run a child
        let tree = std::rc::Rc::new(std::cell::RefCell::new(AgentTree {
            spawned: 0,
            limit: if spawn.is_some() { budget.max_agents } else { 0 },
            max_depth: budget.max_agent_depth,
        }));
        Self::open_child(cfg, builtins, budget, tree, 0, 0, on_status, formatter, spawn)
    }

    /// A loop inside the tree: a child's, or the answer's own at depth 0.
    /// The registry is built with the tree's say on spawning, so a loop
    /// that cannot spawn is never shown the tool.
    #[allow(clippy::too_many_arguments)]
    fn open_child(
        cfg: &'a tools::ToolsConfig,
        builtins: tools::Builtins<'a>,
        budget: tools::Budget,
        tree: std::rc::Rc<std::cell::RefCell<AgentTree>>,
        depth: u32,
        id: u32,
        on_status: &'a dyn Fn(&str),
        formatter: &'a dyn Fn(&str, &str) -> Option<String>,
        spawn: Option<Spawn<'a>>,
    ) -> ToolLoop<'a> {
        let t0 = now_ms();
        let ledger_on = budget.ledger == tools::Ledger::Always;
        let mut builtins = builtins;
        {
            let t = tree.borrow();
            builtins.agent_limit = t.limit;
            builtins.agent_slots = t.slots(depth);
        }
        ToolLoop {
            cfg,
            builtins,
            reg: tools::build(cfg, builtins, on_status),
            status: on_status,
            formatter,
            images: Vec::new(),
            image_out: None,
            budget,
            t0,
            calls: 0,
            time_told: false,
            results: Vec::new(),
            pictures: Vec::new(),
            tree,
            id,
            depth,
            spawn,
            limit_told: false,
            malformed_tries: 0,
            stub_asked: Vec::new(),
            refused: None,
            log: Vec::new(),
            base_len: None,
            ledger: String::new(),
            prompt_tokens: 0,
            compact_window: 0,
            compact_tell: 0,
            compact_force: 0,
            compact_told: false,
            compact_floor: None,
            compact_pending: false,
            pool_pressed: false,
            held: None,
            compactions: 0,
            summary: None,
            ledger_on,
            acts: 0,
            checks: std::collections::HashMap::new(),
            last_call: None,
            repeats: 0,
            repeat_told: None,
            failed_run: 0,
            failed_told: false,
            failed_at: 0,
            repeat_at: 0,
            counted: 0,
            call_at: 0,
            verify_seen: false,
            verify_ok: false,
            verify_told: false,
        }
    }

    /// Seconds since the loop opened.
    fn elapsed_s(&self) -> u64 {
        (now_ms().saturating_sub(self.t0) / 1000) as u64
    }

    /// Seconds of the wall-clock budget still unspent.
    fn left_s(&self) -> u64 {
        self.budget.max_seconds.saturating_sub(self.elapsed_s())
    }

    /// The loop's progress, for the stats and the client's step counter.
    fn progress(&self) -> serde_json::Value {
        serde_json::json!({
            "calls": self.calls,
            "max_calls": self.budget.max_calls,
            "elapsed_s": self.elapsed_s(),
            "max_seconds": self.budget.max_seconds,
            "agents": self.tree.borrow().spawned,
            "max_agents": self.tree.borrow().limit,
            "compactions": self.compactions,
        })
    }

    /// The leg reports every prompt it built: its size in tokens (pictures
    /// at their budgeted cost), the KV pool (ENCLAVE_GGML_N_CTX, 0 when the
    /// host does not say) and the prompt cap. The next result reads it.
    fn note_prompt(&mut self, tokens: usize, pool: usize, cap: usize) {
        self.prompt_tokens = tokens;
        let (window, tell, force) = compact_marks(self.cfg, pool, cap);
        self.compact_window = window;
        self.compact_tell = tell;
        self.compact_force = force;
        if std::mem::take(&mut self.compact_pending) {
            self.compact_floor = Some(tokens);
        }
    }

    /// The prompt is past `mark` and compacting could still bring it down:
    /// right after a compaction the prompt is what it cannot drop, so it
    /// has to grow a quarter of the tell mark past that first.
    fn over(&self, mark: usize) -> bool {
        self.reg.find(tools::COMPACT_TOOL).is_some_and(|t| t.is_builtin(tools::Builtin::Compact))
            && mark > 0
            && self.prompt_tokens >= mark
            && self.compact_floor.is_none_or(|f| self.prompt_tokens >= f + self.compact_tell / 4)
    }

    /// Where the context stands, under a result once it is past the tell
    /// mark: a fact the model reads, with what to do about it.
    fn compact_note(&self) -> String {
        if !self.over(self.compact_tell) {
            // the pool ran out under it: the window's arithmetic says there
            // is room, the engine says there is not, and the engine is right
            if self.pool_pressed && self.compact_window > 0
                && self.over(self.compact_window / 8)
            {
                return format!(
                    "\n\n[context: the memory this model shares with other chats ran out during \
                     your last step, and this conversation holds {} of its {} tokens. Call {} \
                     now, before anything else, with a summary that lets you carry on without \
                     the rest.]",
                    self.prompt_tokens,
                    self.compact_window,
                    tools::COMPACT_TOOL,
                );
            }
            return String::new();
        }
        format!(
            "\n\n[context: {}% full - this conversation takes {} of the {} tokens the model's \
             memory holds. Call {} now, before anything else, with a summary that lets you carry \
             on without the rest; at {} tokens nothing else runs until you have.]",
            self.prompt_tokens * 100 / self.compact_window.max(1),
            self.prompt_tokens,
            self.compact_window,
            tools::COMPACT_TOOL,
            self.compact_force,
        )
    }

    /// Replace everything but the system prompt and the user's latest
    /// message with the compact call and its result. Returns how many
    /// messages went. Every index the loop holds into the conversation
    /// points past the new end, so they go too, and the ledger's base moves
    /// to just after the request.
    fn replace_history(&mut self, messages: &mut Vec<ChatMsg>, call: String, result: &str) -> usize {
        let base = (*self.base_len.get_or_insert(messages.len())).min(messages.len());
        let req = messages[..base].iter().rposition(|m| m.role == "user");
        let before = messages.len();
        let mut i = 0;
        messages.retain(|m| {
            let keep = m.role == "system" || Some(i) == req;
            i += 1;
            keep
        });
        let gone = before - messages.len();
        self.base_len = Some(messages.len());
        self.results.clear();
        self.pictures.clear();
        messages.push(ChatMsg::text("assistant", call));
        messages.push(ChatMsg::text("user", tools::response_turn(tools::COMPACT_TOOL, result)));
        self.compactions += 1;
        self.compact_told = false;
        self.compact_pending = true;
        self.pool_pressed = false;
        gone
    }

    /// A `compact` call: the model's summary replaces the conversation. An
    /// empty or overlong summary changes nothing and says why.
    fn compact_with(
        &mut self,
        c: &tools::ToolCall,
        messages: &mut Vec<ChatMsg>,
        on_call: &dyn Fn(&serde_json::Value),
        on_result: &dyn Fn(&serde_json::Value),
        on_note: &dyn Fn(&str),
    ) -> bool {
        self.calls += 1;
        on_call(&serde_json::json!({
            "name": c.name, "arguments": c.args, "n": self.calls,
            "of": self.budget.max_calls,
            "elapsed_s": self.elapsed_s(), "max_seconds": self.budget.max_seconds,
        }));
        let summary = c.args.get("summary").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let max = self.cfg.compact_max_chars.max(1000);
        let chars = summary.chars().count();
        let refused = if summary.is_empty() {
            Some("Not compacted: `summary` was empty. Call compact again with the summary written \
                  out in full.".to_string())
        } else if chars > max {
            Some(format!(
                "Not compacted: the summary is {chars} characters and compact takes at most {max}. \
                 Shorten it - keep the goal, the exact current state and the next steps - and call \
                 compact again."
            ))
        } else {
            None
        };
        let (ok, text) = match refused {
            Some(t) => {
                messages.push(ChatMsg::text("assistant", canonical_call(c, self.budget.format)));
                messages.push(ChatMsg::text("user", tools::response_turn(&c.name, &t)));
                (false, t)
            }
            None => {
                let was = self.prompt_tokens;
                // the summary is the result, so it reads as text rather than
                // as one escaped JSON string inside the call
                let call = canonical_call_fmt(self.budget.format, &tools::ToolCall {
                    name: c.name.clone(),
                    args: serde_json::json!({ "summary": "(in the result below)" }),
                });
                let held = self.held.take();
                // the count is only known once the messages are gone
                let gone = self.replace_history(messages, call, "");
                let t = format!(
                    "Compacted. The conversation was {was} tokens; {gone} earlier messages are gone, \
                     and this summary, which you wrote, is now the only record of them:\n\n{summary}\n\n\
                     [Carry on from the summary. What it lists as done IS done - do not repeat any of \
                     it; go on with its next step.{}]",
                    held.map_or(String::new(), |h| format!(
                        " The call you were stopped from making until you compacted was {h} - make it \
                         now if it is still the next step."
                    )),
                );
                if let Some(m) = messages.last_mut() {
                    m.content = tools::response_turn(&c.name, &t);
                }
                on_note(&format!(
                    "the model compacted its context: {gone} earlier messages replaced by its summary"
                ));
                self.summary = Some(summary);
                (true, t)
            }
        };
        let entry = serde_json::json!({
            "name": c.name, "arguments": c.args, "n": self.calls,
            "ok": ok, "ms": 0, "chars": text.chars().count(),
        });
        let mut live = entry.clone();
        live["result"] = serde_json::json!(tools::truncate(&text, RESULT_EVENT_CHARS));
        on_result(&live);
        self.log.push(entry);
        self.call_at = now_ms();
        true
    }

    /// Past the force mark, the model's next call is not run until it has
    /// compacted - asked once; asked and still calling something else, it
    /// is compacted for it (compact_auto) and the call goes ahead. Returns
    /// Some(regenerate) when the call was answered here.
    fn hold_for_compaction(
        &mut self,
        c: &tools::ToolCall,
        messages: &mut Vec<ChatMsg>,
        on_note: &dyn Fn(&str),
    ) -> Option<bool> {
        if !self.over(self.compact_force) {
            return None;
        }
        if self.compact_told {
            self.compact_auto(messages, on_note);
            return None;
        }
        self.compact_told = true;
        self.held = Some(serde_json::json!({ "name": c.name, "arguments": c.args }).to_string());
        on_note("the context is nearly full; the model was asked to compact it before calling anything else");
        messages.push(ChatMsg::text("assistant", canonical_call(c, self.budget.format)));
        messages.push(ChatMsg::text(
            "user",
            tools::response_turn(
                &c.name,
                &format!(
                    "This call was NOT run: the conversation takes {} of the {} tokens the model's \
                     memory holds, so the context must be compacted first. Call {} now with your \
                     summary, then make this call again. Calling anything else compacts the \
                     context without your summary.",
                    self.prompt_tokens,
                    self.compact_window,
                    tools::COMPACT_TOOL,
                ),
            ),
        ));
        Some(true)
    }

    /// The model would not summarize, so the loop does it from what it
    /// has: the conversation's turns, each cut short, the calls with their
    /// results condensed. Worse than the model's own summary - it cannot
    /// say what mattered - but it keeps the request and the trail, where
    /// the prompt cap would drop the oldest turns, the request first.
    fn compact_auto(&mut self, messages: &mut Vec<ChatMsg>, on_note: &dyn Fn(&str)) {
        let base = (*self.base_len.get_or_insert(messages.len())).min(messages.len());
        let req = messages[..base].iter().rposition(|m| m.role == "user");
        let max = self.cfg.compact_max_chars.max(1000);
        let mut lines: Vec<String> = Vec::new();
        for (i, m) in messages.iter().enumerate() {
            if m.role == "system" || Some(i) == req {
                continue;
            }
            let text = strip_think(&m.content);
            // the app's own nudges to compact are not part of the record
            // (inside a result it is JSON-escaped: its newlines are "\\n")
            let text = match text.find("[context: ") {
                Some(at) => format!(
                    "{}{}",
                    text[..at].trim_end_matches("\\n").trim_end_matches('\n'),
                    text[at..].find(".]").map_or("", |e| &text[at + e + 2..])
                ),
                None => text,
            };
            let text = text.trim();
            if text.contains("so the context must be compacted first") {
                lines.push("  -> not run: the context had to be compacted first".into());
                continue;
            }
            let line = if i >= base && m.role == "assistant" {
                format!("- {}", tools::truncate(text, 400))
            } else if i >= base {
                format!("  -> {}", condense(text).unwrap_or_else(|| text.to_string()))
            } else {
                format!("{}: {}", m.role, tools::truncate(text, 600))
            };
            lines.push(line);
        }
        // the newest lines matter most: keep the tail that fits
        let mut kept: Vec<String> = Vec::new();
        let mut used = 0;
        for l in lines.into_iter().rev() {
            used += l.chars().count() + 1;
            if used > max {
                break;
            }
            kept.push(l);
        }
        kept.reverse();
        let summary = format!(
            "[Compacted automatically: you did not summarize when asked, so this is the \
             conversation so far, each part cut short, oldest first.]\n{}",
            kept.join("\n")
        );
        let was = self.prompt_tokens;
        let gone = self.replace_history(
            messages,
            canonical_call_fmt(self.budget.format, &tools::ToolCall {
                name: tools::COMPACT_TOOL.to_string(),
                args: serde_json::json!({ "summary": "(written by the app, in the result below)" }),
            }),
            "",
        );
        if let Some(m) = messages.last_mut() {
            m.content = tools::response_turn(
                tools::COMPACT_TOOL,
                &format!("The conversation was {was} tokens; {gone} earlier messages are gone.\n\n{summary}"),
            );
        }
        on_note(&format!(
            "the model did not compact a nearly full context, so the app did: {gone} earlier \
             messages replaced by a cut-down record of them"
        ));
        self.summary = Some(summary);
    }

    /// Run a subagent for a `spawn_agent` call and hand its report back as
    /// the call's result. The tree says whether one may be spawned at all
    /// (the count is the answer's, the depth is this loop's); the child's
    /// budget is its own call count, whatever is LEFT of this answer's
    /// clock - a child never outlives the answer - and the answer's
    /// persistence.
    fn spawn_child(&mut self, args: &serde_json::Value) -> tools::ToolResult {
        let t0 = now_ms() as u64;
        let done = |text: String, is_error: bool| tools::ToolResult {
            text,
            is_error,
            ms: (now_ms() as u64).saturating_sub(t0),
            sources: Vec::new(),
            image: None,
            seen: None,
        };
        let Some(spawn) = self.spawn else {
            return done("subagents are not available here".into(), true);
        };
        let arg = |k: &str| {
            args.get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let Some(task) = arg("task") else {
            return done(
                "spawn_agent needs a non-empty `task`: the brief the subagent works from".into(),
                true,
            );
        };
        let id = match self.tree.borrow_mut().try_spawn(self.depth) {
            Ok(id) => id,
            Err(why) => return done(why, true),
        };
        let budget = tools::Budget {
            max_calls: self.cfg.agent_max_calls.unwrap_or(self.cfg.max_calls),
            max_seconds: self.left_s().max(1),
            ..self.budget.clone()
        };
        (self.status)(&format!("spawning subagent #{id}…"));
        let rep = spawn(AgentSpawn {
            id,
            parent: self.id,
            depth: self.depth + 1,
            task,
            context: arg("context").unwrap_or_default(),
            expect: arg("expect").unwrap_or_default(),
            budget,
            tree: self.tree.clone(),
        });
        // the child's calls join this loop's log, marked as its own
        for mut e in rep.log {
            e["agent"] = serde_json::json!(rep.id);
            self.log.push(e);
        }
        let calls = format!("{} call{}", rep.calls, if rep.calls == 1 { "" } else { "s" });
        let took = tools::human_secs(rep.ms / 1000);
        if rep.ok && rep.cut {
            done(
                format!(
                    "Subagent #{} was CUT OFF at its token limit ({calls}, {took}). {}",
                    rep.id,
                    tools::truncate(&rep.text, self.cfg.max_chars)
                ),
                false,
            )
        } else if rep.ok {
            done(
                format!(
                    "Subagent #{} finished ({calls}, {took}). Its report:\n\n{}",
                    rep.id,
                    tools::truncate(&rep.text, self.cfg.max_chars)
                ),
                false,
            )
        } else {
            done(format!("Subagent #{} failed after {calls} ({took}): {}", rep.id, rep.text), true)
        }
    }

    /// Condense every result but the newest `keep_results`, once. A loop
    /// re-prefills the whole conversation each step, so the results the
    /// model has already acted on are the bulk of what it pays for and reads
    /// past; what stays is the head (what was run) and the tail (how it
    /// ended), which is what it would look back for.
    fn compact(&mut self, messages: &mut [ChatMsg]) {
        let keep = self.cfg.keep_results.max(1);
        if self.results.len() <= keep {
            return;
        }
        let cut = self.results.len() - keep;
        for (idx, name, text, done) in &mut self.results[..cut] {
            // loaded signatures are what later calls are written from: a
            // schema cut to its head and tail is one the model cannot follow
            if *done || name.as_str() == tools::LOAD_TOOLS {
                continue;
            }
            *done = true;
            if let (Some(m), Some(short)) = (messages.get_mut(*idx), condense(text)) {
                m.content = tools::response_turn(name, &short);
            }
        }
    }

    /// The model owns the search decision this turn, so the router must not
    /// also make it.
    fn owns_search(&self) -> bool {
        self.reg.find("web_search").is_some()
    }

    /// The model owns the picture decision this turn (some armed tool has an
    /// image result), so the router's image verdict stands down the same way
    /// its search verdict does.
    fn owns_image(&self) -> bool {
        self.reg.makes_image(self.cfg)
    }

    /// Keep image-tool inputs available without taking pictures away from a
    /// local VLM or a configured vision service. Return whether a tool owns
    /// image reading and the delegated pre-pass should stand down.
    fn prepare_images(
        &mut self,
        cfg: &AppConfig,
        requested: Option<&str>,
        messages: &mut [ChatMsg],
    ) -> bool {
        let (reader, transformer) = self.reg.image_tool_names(self.cfg);
        let (images, tool_vision) = prepare_tool_images(
            messages, reader, transformer,
            images_read_locally(cfg, requested), cfg.vision_service.is_some(),
        );
        self.images = images;
        tool_vision
    }

    fn armed(&self) -> bool {
        !self.reg.is_empty()
    }

    fn tools(&self) -> &[tools::Tool] {
        &self.reg.tools
    }

    /// Handle one finished generation. `on_call` fires before the round trip
    /// (so a slow tool is visible while it runs) and `on_result` after.
    /// `on_note` narrates a decision that ran NOTHING but regenerates the
    /// answer anyway, so the client knows why its buffer is about to restart.
    /// Returns true when the answer should be regenerated.
    fn step(
        &mut self,
        text: &str,
        messages: &mut Vec<ChatMsg>,
        on_call: &dyn Fn(&serde_json::Value),
        on_result: &dyn Fn(&serde_json::Value),
        on_note: &dyn Fn(&str),
    ) -> bool {
        if !self.armed() {
            return false;
        }
        if take_pool_step_asides() > 0 {
            self.pool_pressed = true;
        }
        // LEDGER MODE: the reply's state block replaces the last one, and
        // the conversation goes back to where this loop found it before
        // the step appends its one call and one result. A reply with no
        // block keeps the previous ledger: losing state is the one thing
        // this mode must never do by accident - which is also why a ledger
        // that switched on mid-answer drops nothing until the model has
        // written one.
        let base = *self.base_len.get_or_insert(messages.len());
        if self.ledger_on {
            if let Some(l) = ledger_of(text) {
                self.ledger = tools::truncate(&l, self.cfg.ledger_chars.max(200));
            }
            if self.dropping() {
                messages.truncate(base);
                self.pictures.retain(|&i| i < base);
                self.results.retain(|r| r.0 < base);
            }
        }
        let again = self.step_inner(text, messages, on_call, on_result, on_note);
        if again && self.ledger_on {
            if let Some(m) = messages.last_mut() {
                m.content.push_str(&self.ledger_turn());
            }
        }
        again
    }

    /// Whether a step drops the history: from the first under
    /// Ledger::Always, and under Checks once the model has a ledger for the
    /// history to be dropped INTO.
    fn dropping(&self) -> bool {
        self.ledger_on && (self.budget.ledger == tools::Ledger::Always || !self.ledger.is_empty())
    }

    /// Ledger::Checks: does this result come from RE-RUNNING A CHECK? That
    /// is the shape of a test loop - run it, change something, run it
    /// again - and the call's CHECK_RUNS-th run of that shape is the one
    /// that says so. A run only counts when something other than a wait
    /// ran since the last one and it answered differently: re-reading what
    /// has not changed answers the same, and polling has only waits in
    /// between. A call that failed outright (the machine down, a 409) is
    /// not a check that ran, so it never counts, though it is still
    /// something that ran in between. Every call is recorded until the
    /// ledger switches on; nothing is after.
    fn reruns_a_check(&mut self, name: &str, key: &str, r: &tools::ToolResult) -> bool {
        if name == "wait" || name == tools::LOAD_TOOLS {
            return false;
        }
        self.acts += 1;
        // a child's report is never the same twice, and spawning one is
        // handing work off, not checking it
        if r.is_error || name == tools::AGENT_TOOL {
            return false;
        }
        let h = fnv1a(&r.text);
        let acts = self.acts;
        let c = self.checks.entry(key.to_string()).or_insert(CheckRuns { hash: h, at: acts, runs: 0 });
        if c.runs == 0 || (c.at + 1 < acts && c.hash != h) {
            c.runs += 1;
        }
        c.hash = h;
        c.at = acts;
        c.runs >= CHECK_RUNS
    }

    /// The ledger as the model reads it back: under every result, exactly
    /// as it last wrote it, with the instruction to rewrite it whole. A
    /// ledger that switched on mid-answer has no rules in the system
    /// prompt, so until the model has written one, this is where it learns
    /// what the ledger is and that the history goes once it exists.
    fn ledger_turn(&self) -> String {
        if self.budget.ledger == tools::Ledger::Checks && self.ledger.is_empty() {
            return format!(
                "\n\n### LEDGER (none yet - write it now)\nThis loop is re-running a check after \
                 each change, so from here on it keeps NO history: once you have written a \
                 ledger, everything before the newest result is gone except that block. Start \
                 your next reply with a `### LEDGER` heading line, before any call, and put \
                 under it: the goal in one line, what you have established (copy out any fact \
                 from earlier results you will still need - those results will be gone), what \
                 failed and why, the exact state of files and commands (paths, what was run, \
                 what it said), and the next step. Keep it under {} characters. It is shown \
                 back to you under every result; rewrite it WHOLE each time, since whatever \
                 you leave out is lost.",
                self.cfg.ledger_chars.max(200),
            );
        }
        format!(
            "\n\n### LEDGER (your state, exactly as you last wrote it. Rewrite it WHOLE under a \
             `### LEDGER` heading at the top of your next reply, before any call; under {} \
             characters; whatever you leave out is gone)\n{}",
            self.cfg.ledger_chars.max(200),
            if self.ledger.is_empty() {
                "(none yet: write the first one now)"
            } else {
                self.ledger.as_str()
            }
        )
    }

    /// The check the verify gate waits on, when the deployment named one
    /// AND this loop's registry really offers it; a name that resolves to
    /// nothing gates nothing, since the model could never satisfy it.
    fn verify_name(&self) -> Option<String> {
        self.budget
            .verify
            .as_deref()
            .filter(|n| self.reg.find(n).is_some())
            .map(str::to_string)
    }

    /// A prose answer in a persisting loop whose check has not passed is
    /// sent back once with the reason. Once: a check that cannot pass must
    /// still let the turn end, and the rules already told the model to say
    /// what fails. Returns true when the answer was bounced.
    fn bounce_unverified(
        &mut self,
        text: &str,
        messages: &mut Vec<ChatMsg>,
        on_note: &dyn Fn(&str),
    ) -> bool {
        if !self.budget.persist || self.verify_ok || self.verify_told {
            return false;
        }
        let Some(name) = self.verify_name() else {
            return false;
        };
        if self.budget.calls_spent(self.counted) || self.elapsed_s() >= self.budget.max_seconds {
            return false;
        }
        self.verify_told = true;
        let why = if self.verify_seen {
            "its latest result did not pass, or something ran after it"
        } else {
            "it has not been run in this answer"
        };
        on_note(&format!(
            "the answer was not accepted: the loop's check ({name}) has not passed; asking the \
             model to run it"
        ));
        messages.push(ChatMsg::text("assistant", strip_think(text).trim().to_string()));
        messages.push(ChatMsg::text(
            "user",
            tools::response_turn(
                &name,
                &format!(
                    "This answer was NOT accepted: the goal is checked by `{name}`, and {why}. \
                     Run `{name}` now, as the last thing before you answer, and keep working \
                     until it passes. If it truly cannot pass, run it once more so its output \
                     is on record, then answer and say exactly what fails."
                ),
            ),
        ));
        true
    }

    /// Count one call that ran against the two limits on calls that do no
    /// work, and return what the result should say about them: the failure
    /// streak from its second failure on, and a repeat from the first. The
    /// model reads where it stands while it can still change course; the
    /// limits themselves are enforced in step_inner, before a call runs.
    fn note_waste(&mut self, name: &str, key: &str, tracked: bool, failed: bool) -> String {
        self.cool_down();
        let now = now_ms();
        let mut out = String::new();
        if name != "wait" {
            self.failed_run = if failed { self.failed_run + 1 } else { 0 };
            if failed {
                self.failed_at = now;
            }
            let max = self.budget.max_failed;
            if failed && max != 0 && self.failed_run >= 2 {
                out.push_str(&if self.failed_run >= max {
                    format!(
                        "\n\n[That is {max} failed calls in a row, the limit for one answer: do not \
                         call anything else. Answer now - say what you tried, what failed and why, \
                         and what would unblock it.]"
                    )
                } else {
                    format!(
                        "\n\n[{} calls in a row have failed; after {max} this answer stops calling \
                         tools. Change the approach, not just the command.]",
                        self.failed_run
                    )
                });
            }
        }
        if !tracked {
            self.last_call = None;
            self.repeats = 0;
            return out;
        }
        if self.last_call.as_deref() == Some(key) {
            self.repeats += 1;
        } else {
            self.last_call = Some(key.to_string());
            self.repeats = 1;
        }
        self.repeat_at = now;
        let max = self.budget.max_repeats;
        if self.repeats > 1 && max != 0 {
            out.push_str(&format!(
                "\n\n[This is the same call as the one before it, {} times in a row now; one call \
                 runs at most {max} times in a row. Do something different, or use the result you \
                 have.]",
                self.repeats,
            ));
        }
        out
    }

    /// THE COOLDOWN (ToolsConfig::limit_cooldown_s): a count that has not
    /// gone up for that long starts again from zero, and the "answer now"
    /// or "not run" it earned goes with it - a burst of failures ends the
    /// burst, not the answer, once things have been quiet that long.
    fn cool_down(&mut self) {
        let cd = u128::from(self.budget.cooldown_s) * 1000;
        if cd == 0 {
            return;
        }
        let now = now_ms();
        if self.counted > 0 && now.saturating_sub(self.call_at) >= cd {
            self.counted = 0;
            self.limit_told = false;
        }
        if self.failed_run > 0 && now.saturating_sub(self.failed_at) >= cd {
            self.failed_run = 0;
            self.failed_told = false;
        }
        if self.repeats > 0 && now.saturating_sub(self.repeat_at) >= cd {
            self.repeats = 0;
            self.repeat_told = None;
        }
    }

    fn step_inner(
        &mut self,
        text: &str,
        messages: &mut Vec<ChatMsg>,
        on_call: &dyn Fn(&serde_json::Value),
        on_result: &dyn Fn(&serde_json::Value),
        on_note: &dyn Fn(&str),
    ) -> bool {
        // the loop's OWN registry, so a call that wrote only its arguments
        // (`<function={"command": ..}`) can still be matched to its tool
        let Some(c) = tools::parse_calls_for(text, self.tools()).into_iter().next() else {
            // No call parsed - but was one ATTEMPTED? Left alone it reaches
            // the user as raw JSON, which the next turn then copies back out
            // of history (seen live 2026-08-05: {"arguments":{"url":...}}
            // with no name at all). Correct it up to MALFORMED_RETRIES times,
            // then refuse with a reason: a bad draft must not end a turn the
            // next draft would finish.
            if attempted_call(text) {
                if self.malformed_tries >= MALFORMED_RETRIES {
                    self.refused = Some(REFUSED_MALFORMED);
                } else {
                    self.malformed_tries += 1;
                    on_note(&format!(
                        "the model wrote a tool call this app could not parse; asking it \
                         to rewrite the call. It wrote: {}",
                        call_excerpt(text)
                    ));
                    messages.push(ChatMsg::text("assistant", strip_think(text).trim().to_string()));
                    messages.push(ChatMsg::text(
                        "user",
                        tools::response_turn("tool_call", tools::malformed_hint(self.budget.format)
                        ),
                    ));
                    return true;
                }
            }
            if self.refused.is_some() {
                return false;
            }
            // the reply is the answer - unless the loop's check says it
            // is not yet
            return self.bounce_unverified(text, messages, on_note);
        };
        // a call parsed: the malformed count is of drafts IN A ROW. Counted
        // over the whole answer, three slips across a 30-call task ended it
        // mid-investigation with no answer at all (2026-12-18, T1 / T2).
        self.malformed_tries = 0;
        // Out of calls: say so once and let it write the answer. Saying it
        // twice is a loop, so the second offence ends the turn - refused, so
        // the legs deliver the reason rather than a visible fake call. Under
        // a cooldown the count is of calls with no break that long between
        // them, so a break first starts it - and the three others - again.
        self.cool_down();
        if self.budget.calls_spent(self.counted) {
            if self.limit_told {
                self.refused = Some(REFUSED_LIMIT);
                return false;
            }
            self.limit_told = true;
            on_note("the tool-call limit for one answer was reached; the model will finish with what it has");
            messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
            messages.push(ChatMsg::text(
                "user",
                tools::response_turn(
                    &c.name,
                    "This call was NOT run: the limit on tool calls for one answer has been \
                     reached. Do not call anything else. Answer now from what you already have, \
                     and say plainly what you could not check.",
                ),
            ));
            return true;
        }
        // Out of time: the same once-then-refuse rule as the call count. The
        // clock is what bounds a loop that waits - the call count alone would
        // let thirty ten-minute waits through.
        if self.elapsed_s() >= self.budget.max_seconds {
            if self.time_told {
                self.refused = Some(REFUSED_TIME);
                return false;
            }
            self.time_told = true;
            on_note("the time budget for one answer ran out; the model will finish with what it has");
            messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
            messages.push(ChatMsg::text(
                "user",
                tools::response_turn(
                    &c.name,
                    "This call was NOT run: the wall-clock budget for one answer is spent. Do \
                     not call anything else. Answer now from what you already have: say \
                     exactly what passes, what does not, and where any files you made are.",
                ),
            ));
            return true;
        }
        // An argument the model never filled in. Running it is worse than not
        // running it: a stubbed `generate_image` costs half a minute of a GPU
        // deployment's time and puts a picture the user never asked for above
        // the answer, then folds a note about that picture into the context the
        // rest of the turn is written from. So ASK - once per distinct call, and
        // the identical call coming back runs, because the only thing this can
        // be wrong about is a model that genuinely meant the literal string.
        if let Some((arg, val)) = tools::stub_arg(&c.args) {
            let key = canonical_call(&c, self.budget.format);
            if !self.stub_asked.iter().any(|k| k == &key) {
                if self.stub_asked.len() >= STUB_RETRIES {
                    self.refused = Some(REFUSED_STUB);
                    return false;
                }
                self.stub_asked.push(key);
                on_note(
                    "the model wrote a tool call with an argument it had not filled in; \
                     asking it what the call is actually for",
                );
                messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
                messages.push(ChatMsg::text(
                    "user",
                    tools::response_turn(
                        &c.name,
                        &format!(
                            "This call was NOT run: its \"{arg}\" argument is \"{val}\", which \
                             is a placeholder, not a value - nothing decided what it should be. \
                             Either work out what this call actually needs and write the \
                             argument out in full, or do not call anything and answer the user \
                             directly. If \"{val}\" is genuinely the value you meant, send the \
                             identical call again and it will run."
                        ),
                    ),
                ));
                return true;
            }
        }
        // The stop button, seen from here: nothing runs for a reader that
        // left - not a command on the machine, not a subagent, not a wait.
        // The answer loops ask the same question before calling in, so this
        // catches a client that left while the reply was being finished.
        if client_gone() {
            self.refused = Some(REFUSED_GONE);
            return false;
        }
        // COMPACTION: the model's own call to compact is bookkeeping, never
        // a failure or a repeat; past the force mark, any other call waits
        // for it
        if c.name == tools::COMPACT_TOOL
            && self.reg.find(&c.name).is_some_and(|t| t.is_builtin(tools::Builtin::Compact))
        {
            return self.compact_with(&c, messages, on_call, on_result, on_note);
        }
        if let Some(again) = self.hold_for_compaction(&c, messages, on_note) {
            return again;
        }
        // Failing: the last max_failed calls all failed, and the result of
        // the last one said this was the limit. Out of budget the way the
        // count and the clock are: told once, then refused - unless the
        // cooldown has passed since, which starts both counts again.
        self.cool_down();
        let max = self.budget.max_failed;
        if max != 0 && self.failed_run >= max {
            if self.failed_told {
                self.refused = Some(REFUSED_FAILING);
                return false;
            }
            self.failed_told = true;
            on_note(&format!(
                "{max} tool calls in a row failed; the model will finish with what it has"
            ));
            messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
            messages.push(ChatMsg::text(
                "user",
                tools::response_turn(
                    &c.name,
                    &format!(
                        "This call was NOT run: the last {max} calls all failed, which is the limit \
                         for one answer. Do not call anything else. Answer now: say what you tried, \
                         what failed and why, and what would unblock it."
                    ),
                ),
            ));
            return true;
        }
        // Repeating: the same call as the one before it, already run as
        // many times in a row as it may be. Not run, and told so; a
        // different call is the way on, and resets the count. Asking for
        // this one yet again ends the answer.
        let key = canonical_call(&c, self.budget.format);
        let tracked = c.name != "wait" && c.name != tools::AGENT_TOOL;
        let max = self.budget.max_repeats;
        if tracked && max != 0 && self.repeats >= max && self.last_call.as_deref() == Some(key.as_str()) {
            if self.repeat_told.as_deref() == Some(key.as_str()) {
                self.refused = Some(REFUSED_REPEAT);
                return false;
            }
            self.repeat_told = Some(key.clone());
            on_note(&format!(
                "the model asked for the same tool call a {} time in a row; it was not run",
                ordinal(max + 1)
            ));
            messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
            messages.push(ChatMsg::text(
                "user",
                tools::response_turn(
                    &c.name,
                    &format!(
                        "This call was NOT run: it is the same call (same function, same \
                         arguments) as the last {max} calls, and one call runs at most {max} times \
                         in a row. Running it again would only return what you already have. Do \
                         something different, or answer with what you have; asking for this same \
                         call again ends this answer."
                    ),
                ),
            ));
            return true;
        }
        self.calls += 1;
        self.counted += 1;
        on_call(&serde_json::json!({
            "name": c.name, "arguments": c.args, "n": self.calls,
            "of": self.budget.max_calls,
            "elapsed_s": self.elapsed_s(), "max_seconds": self.budget.max_seconds,
        }));
        let r = if c.name == tools::AGENT_TOOL && self.reg.find(&c.name).is_some() {
            // a child runs through the leg, not through tools::call: it is
            // a whole answer loop of its own, and only the leg can generate
            self.spawn_child(&c.args)
        } else {
            // a wait may sleep at most the config's cap, and never past the
            // end of the answer's budget - the clock check above would only
            // refuse the call AFTER it
            let mut b = self.builtins;
            b.turn_left_s = self.left_s();
            b.wait_cap_s = self.cfg.wait_max_s.min(b.turn_left_s);
            tools::call(
                &mut self.reg,
                self.cfg,
                b,
                &c.name,
                &c.args,
                &self.images,
                || now_ms() as u64,
                self.status,
            )
        };
        self.take_result(&c, &key, tracked, r, messages, on_result, on_note)
    }

    /// Everything a call's RESULT does to the loop, once the call has run:
    /// the format pass, the picture, the events, the verify gate, the stuck
    /// detector, and the two turns appended to the conversation. Split from
    /// step_inner so a test can hand it a result without a network.
    #[allow(clippy::too_many_arguments)]
    fn take_result(
        &mut self,
        c: &tools::ToolCall,
        key: &str,
        tracked: bool,
        mut r: tools::ToolResult,
        messages: &mut Vec<ChatMsg>,
        on_result: &dyn Fn(&serde_json::Value),
        on_note: &dyn Fn(&str),
    ) -> bool {
        // the break before the next call runs from here, the call's end
        self.call_at = now_ms();
        // judged on what the tool said, before a format pass rewrites it
        let failed = r.is_error || tools::reports_failure(&r.text);
        // the tool's own format prompt, applied before anything downstream
        // sees the result. It rides the tool's facts rather than the http
        // array, so an entry moved into an api-mcp-adapter (which reports
        // it on the tool's `_meta`) is still shaped the same way here.
        if !r.is_error {
            if let Some(instr) = self.reg.find(&c.name).and_then(|t| t.meta.format.clone()) {
                if let Some(f) = (self.formatter)(&instr, &r.text) {
                    r.text = f;
                }
            }
        }
        if let Some(img) = r.image.take() {
            self.image_out = Some(img);
        }
        // A picture for the MODEL (result.see): it rides this result's turn
        // into the next prompt when the serving model reads pictures itself,
        // and a blind one is told what it missed rather than left to guess
        // why the result talks about a screenshot it cannot find.
        let picture = r.seen.take();
        let shown = picture.is_some() && self.picture_room(messages) > 0;
        if picture.is_some() {
            r.text.push_str(match (shown, self.builtins.image_slots > 0) {
                (true, _) => PICTURE_ATTACHED,
                (false, true) => PICTURE_NO_ROOM,
                (false, false) => PICTURE_BLIND,
            });
        }
        let mut entry = serde_json::json!({
            "name": c.name, "arguments": c.args, "n": self.calls,
            "ok": !r.is_error, "ms": r.ms,
            "chars": r.text.chars().count(),
        });
        // a search the MODEL asked for gets the same numbered source list a
        // routed one does, so its [1] and [2] resolve to something
        if !r.sources.is_empty() {
            // the SAME shape search_meta_json emits, so the playground's
            // existing source list renders it without knowing where it came from
            entry["sources"] = serde_json::json!(r
                .sources
                .iter()
                .map(|(t, u)| serde_json::json!({ "title": t, "url": u }))
                .collect::<Vec<_>>());
        }
        // the live event carries what the model was shown, so the person
        // watching sees the same screen; the answer's stats do not, since
        // they persist with the chat and a run of screenshots is megabytes.
        // The same goes for the result's TEXT, error or not: the person can
        // open the call and read what came back, which is the only way to
        // see why a call failed.
        let mut live = entry.clone();
        live["result"] = serde_json::json!(tools::truncate(&r.text, RESULT_EVENT_CHARS));
        if let Some(b) = picture.as_ref().filter(|_| shown) {
            live["picture"] = serde_json::json!(vision::to_data_uri(b));
        }
        on_result(&live);
        self.log.push(entry);
        // the verify gate reads the check's latest result - and only the
        // latest thing run: a call after a passing check (a wait aside) is
        // a change the check has not seen, so the answer needs it again
        if self.budget.verify.as_deref() == Some(c.name.as_str()) {
            self.verify_seen = true;
            self.verify_ok = verify_passed(&r, self.cfg.verify_pass.as_deref());
        } else if c.name != "wait" {
            self.verify_ok = false;
        }
        let stuck = self.note_waste(&c.name, key, tracked, failed);
        if self.budget.ledger == tools::Ledger::Checks && !self.ledger_on {
            self.ledger_on = self.reruns_a_check(&c.name, key, &r);
            if self.ledger_on {
                on_note(&format!(
                    "the loop is re-running a check ({}) after each change; from here on it keeps \
                     the model's ledger instead of the whole history",
                    c.name
                ));
            }
        }
        // A persisting loop is told where it stands with every result, so
        // "the budget is nearly spent" is a fact it can read rather than a
        // count it has to keep. Outside the loop the rules already said the
        // limit once, and a running tally would only invite calls.
        let text = if self.budget.persist {
            format!(
                "{}{}\n\n[loop: call {}{}; {} elapsed of {}]",
                r.text,
                stuck,
                self.calls,
                match (self.budget.max_calls, self.budget.cooldown_s) {
                    (0, _) => String::new(),
                    (n, 0) => format!(" of {n}"),
                    (n, cd) => format!(
                        "; {} of {n} with no break of {} between them",
                        self.counted,
                        tools::human_secs(cd)
                    ),
                },
                tools::human_secs(self.elapsed_s()),
                self.budget.time(),
            )
        } else {
            format!("{}{stuck}", r.text)
        };
        let text = format!("{text}{}", self.compact_note());
        // The model's own call goes back in as the assistant turn it was, so
        // the next pass sees what it asked for beside what came back.
        messages.push(ChatMsg::text("assistant", canonical_call(&c, self.budget.format)));
        let mut turn = ChatMsg::text("user", tools::response_turn(&c.name, &text));
        if let Some(b) = picture.filter(|_| shown) {
            turn.images.push(b);
        }
        let pictured = !turn.images.is_empty();
        messages.push(turn);
        // in ledger mode there is never an older result to condense: the
        // step wrapper drops it whole
        if !self.dropping() {
            self.results.push((messages.len() - 1, c.name.clone(), text, false));
            self.compact(messages);
        }
        if pictured {
            self.pictures.push(messages.len() - 1);
            self.trim_pictures(messages);
        }
        true
    }

    /// How many of this loop's pictures the prompt can hold: keep_images,
    /// within what the model takes once the request's own media are counted.
    fn picture_room(&self, messages: &[ChatMsg]) -> usize {
        let theirs: usize = messages
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.pictures.contains(i))
            .map(|(_, m)| m.images.len() + m.videos.len())
            .sum();
        self.builtins.image_slots.saturating_sub(theirs).min(self.cfg.keep_images)
    }

    /// Keep the prompt's pictures within bounds: the newest keep_images of
    /// this loop's own, and never more in all than the model takes (the
    /// request's attachments are counted first - they are the user's, and
    /// a screenshot is the one that can be taken again). An older picture
    /// leaves the prompt with a line saying it was there, so the result
    /// still reads as what it was.
    fn trim_pictures(&mut self, messages: &mut [ChatMsg]) {
        let room = self.picture_room(messages);
        while self.pictures.len() > room {
            let idx = self.pictures.remove(0);
            let Some(m) = messages.get_mut(idx) else { continue };
            m.images.clear();
            match self.results.iter_mut().find(|r| r.0 == idx) {
                Some(r) => {
                    r.2 = r.2.replace(PICTURE_ATTACHED, PICTURE_GONE);
                    let shown = if r.3 { condense(&r.2).unwrap_or_else(|| r.2.clone()) } else { r.2.clone() };
                    m.content = tools::response_turn(&r.1, &shown);
                }
                // ledger mode keeps no results list; the turn's text is its
                // own record, the note in it JSON-escaped like the rest
                None => {
                    let esc = |t: &str| t.replace('\n', "\\n");
                    m.content = m.content.replace(&esc(PICTURE_ATTACHED), &esc(PICTURE_GONE));
                }
            }
        }
    }
}

/// Did the check pass? A non-error result, containing the configured
/// marker when there is one (tools::ToolsConfig::verify_pass).
fn verify_passed(r: &tools::ToolResult, pass: Option<&str>) -> bool {
    !r.is_error && pass.map_or(true, |p| r.text.contains(p))
}

/// The state block of a ledger-mode reply: what follows a heading line
/// naming the ledger (`### LEDGER`, `## Ledger`, `LEDGER:`), up to the tool
/// call or the end of the reply. None when the reply carries no block, so
/// the last one stands.
fn ledger_of(text: &str) -> Option<String> {
    let body = strip_think(text);
    let mut lines = body.lines();
    let is_head = |l: &str| {
        let t = l.trim().trim_start_matches('#').trim().trim_end_matches(':').trim();
        t.eq_ignore_ascii_case(LEDGER_HEAD)
            || t.to_ascii_lowercase().starts_with(&format!("{LEDGER_HEAD} ("))
    };
    lines.find(|l| is_head(l))?;
    let mut out = String::new();
    for l in lines {
        if l.trim_start().starts_with("<tool_call>") || l.trim_start().starts_with("{\"name\"") {
            break;
        }
        out.push_str(l);
        out.push('\n');
    }
    let out = out.trim().to_string();
    (!out.is_empty()).then_some(out)
}

/// FNV-1a over the text, for telling identical results apart cheaply.
/// "3rd", "4th": how a note counts.
fn ordinal(n: usize) -> String {
    let suffix = match (n % 10, n % 100) {
        (1, 11) | (2, 12) | (3, 13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// A subagent's final reply that its token limit ended, as the parent
/// should read it: labelled as an attempt, not a result, with the head and
/// tail kept (what it set out to do, and where it stopped) and the middle
/// elided to fit the parent's result cap.
fn cut_report(text: &str, max_chars: usize) -> String {
    let edge = (max_chars / 2).saturating_sub(160).max(200);
    let n = text.chars().count();
    let body = if n <= 2 * edge {
        text.to_string()
    } else {
        let head: String = text.chars().take(edge).collect();
        let tail: String = text.chars().skip(n - edge).collect();
        format!(
            "{}\n[... {} characters of the cut-off attempt omitted ...]\n{}",
            head.trim_end(),
            n - 2 * edge,
            tail.trim_start()
        )
    };
    format!(
        "Its reply hit the token limit before it finished, so nothing below is a complete \
         result: brief a smaller task or a different approach rather than building on it. \
         The attempt, head and tail:\n\n{body}"
    )
}

/// A result the model has already acted on, cut to its head and tail. None
/// when it is short enough that cutting would save nothing.
/// The KV pool every chat on this model shares, in tokens: the node's
/// context window, forwarded as ENCLAVE_GGML_N_CTX. 0 when the host does
/// not say.
fn kv_pool() -> usize {
    std::env::var("ENCLAVE_GGML_N_CTX")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

/// What a built prompt costs the KV pool: its text, and each picture at the
/// cost it was budgeted at when the prompt was fitted.
fn prompt_cost(p: &Prompt, cfg: &AppConfig) -> usize {
    p.text_ids.len() + p.images * cfg.image_tokens
}

/// Compaction's marks, in tokens: (window, tell, force). The shares are of
/// the KV POOL - what runs out - falling back to the prompt cap where the
/// host does not say; neither mark may sit past the cap's own edge, since
/// beyond max_prompt_tokens build_prompt drops the oldest turns unread and
/// compacting after that is too late. Zeros when compaction is off.
fn compact_marks(tc: &tools::ToolsConfig, pool: usize, cap: usize) -> (usize, usize, usize) {
    if !(tc.compact_at > 0.0) {
        return (0, 0, 0);
    }
    let window = if pool > 0 { pool } else { cap };
    let share = |f: f64| (window as f64 * f.clamp(0.05, 1.0)) as usize;
    let tell = share(tc.compact_at).min(cap / 100 * 85);
    let force = share(tc.compact_force_at.max(tc.compact_at)).min(cap / 100 * 95).max(tell);
    (window, tell, force)
}

fn condense(text: &str) -> Option<String> {
    let n = text.chars().count();
    if n <= CONDENSE_EDGE * 3 {
        return None;
    }
    let head: String = text.chars().take(CONDENSE_EDGE).collect();
    let tail: String = text.chars().skip(n - CONDENSE_EDGE).collect();
    Some(format!(
        "{}\n[... {} characters of this earlier result elided: you already acted on it, and \
         the newest results are shown in full ...]\n{}",
        head.trim_end(),
        n - 2 * CONDENSE_EDGE,
        tail.trim_start(),
    ))
}

/// Holds back the beginning of an answer just long enough to tell whether it
/// is a tool call this app is about to execute itself.
///
/// Without it every call flashes on screen as raw JSON before the client is
/// told to drop it, and on /v1 - whose protocol has no "ignore that" event at
/// all - the JSON simply stays in the content. Reasoning is NOT held: the
/// decision point is the first thing written after the think block closes, so
/// a model that reasons for thirty seconds still streams for thirty seconds.
///
/// The gate holds only while what it has could still BECOME an opener, so the
/// worst case is a dozen characters of latency on an ordinary answer.
struct CallGate {
    /// the answer has been judged: everything from here on flows (or is
    /// dropped, if it was a call)
    decided: bool,
    suppress: bool,
    /// the prompt force-opened a think block, so the body starts after the
    /// closing tag rather than at the first token
    thinking: bool,
    held: String,
}

/// What an answer looks like when it is really a call. A model that opens with
/// either of these is asking for a tool, not writing prose.
const CALL_OPENERS: [&str; 2] = ["<tool_call>", "{\"name\""];

/// How long a streamed response may go without writing a byte before the
/// gateway gives up on it, minus a wide margin. The gateway drops a stream
/// roughly 180s after its last byte, and a SUPPRESSED call writes nothing at
/// all while the model composes it: a /v1 client that passes its own tools can
/// ask for a whole source file as one argument, which is minutes of silence.
const STREAM_TICK_MS: u128 = 15_000;

impl CallGate {
    fn new(armed: bool, think_open: bool) -> CallGate {
        CallGate { decided: !armed, suppress: false, thinking: think_open, held: String::new() }
    }

    /// Feed one delta; returns what should go out to the client now.
    fn push(&mut self, delta: &str) -> Option<String> {
        if self.decided {
            // a suppressed call keeps accumulating, because it still has to be
            // deliverable if it turns out nothing executed it
            if self.suppress {
                self.held.push_str(delta);
                return None;
            }
            return Some(delta.to_string());
        }
        self.held.push_str(delta);
        if self.thinking {
            // inside the reasoning block nothing is held back
            let Some(i) = self.held.find("</think>") else {
                return Some(std::mem::take(&mut self.held));
            };
            let head = self.held[..i + "</think>".len()].to_string();
            self.held = self.held[i + "</think>".len()..].to_string();
            self.thinking = false;
            return match self.judge() {
                Some(rest) => Some(format!("{head}{rest}")),
                None => (!head.is_empty()).then_some(head),
            };
        }
        self.judge()
    }

    /// Look at the body written so far and decide, or keep waiting.
    fn judge(&mut self) -> Option<String> {
        let trimmed = self.held.trim_start();
        if trimmed.is_empty() {
            return None;
        }
        if CALL_OPENERS.iter().any(|o| trimmed.starts_with(o)) {
            self.decided = true;
            self.suppress = true;
            return None;
        }
        // still ambiguous: what we have could yet grow into an opener
        if CALL_OPENERS.iter().any(|o| o.starts_with(trimmed)) {
            return None;
        }
        self.decided = true;
        Some(std::mem::take(&mut self.held))
    }

    /// Generation ended with text still held - either an ordinary answer too
    /// short to have been judged, or a call nothing executed. Either way it
    /// belongs to the user now: silence would be the worse failure.
    fn flush(&mut self) -> Option<String> {
        self.decided = true;
        let held = std::mem::take(&mut self.held);
        // held as a call and nothing ran it: if it was only an imitation of
        // the protocol, the user gets the answer inside it, not the tags
        let out = match std::mem::take(&mut self.suppress) {
            true => unrun_markup_removed(&held).unwrap_or(held),
            false => held,
        };
        (!out.is_empty()).then_some(out)
    }

    /// The held text is a call that leaves some other way: as structured
    /// `tool_calls` (the /v1 passthrough), or as a refusal note (a call that
    /// was attempted but ran nothing). Drop it. A gate that was not
    /// suppressing holds prose, which the flush after this still delivers.
    fn drop_call(&mut self) {
        if self.suppress {
            self.suppress = false;
            self.held.clear();
        }
    }
}

/// The call, rewritten in the trained form. The raw reply may carry a
/// half-open tag (the stop string ate the closer) or a fence, and feeding that
/// back would teach the model its own malformed output was acceptable.
/// A call as it goes back into the history: in the syntax the model was taught
/// (tools::render_call). Writing the 35B's XML calls back as JSON is what
/// taught it to mix the two (2026-12-18).
fn canonical_call(c: &tools::ToolCall, fmt: tools::CallFormat) -> String {
    tools::render_call(c, fmt)
}

fn canonical_call_fmt(fmt: tools::CallFormat, c: &tools::ToolCall) -> String {
    tools::render_call(c, fmt)
}

// ------------------------------------------- client tools (the passthrough) --

/// Rewrite OpenAI tool history into the trained chatml text forms: an
/// assistant `tool_calls` array becomes `<tool_call>` blocks in that turn's
/// content, a `role:"tool"` result becomes a `<tool_response>` block in a
/// USER turn (Qwen's own template renders it exactly there), and consecutive
/// results share one turn the way that template merges them. The result names
/// itself by matching its `tool_call_id` against the calls already seen,
/// because OpenAI's schema stopped sending the function name alongside.
///
/// Runs on every /v1 request - a turn with none of these shapes passes
/// through untouched - and never on /chat, whose client is the playground.
fn fold_tool_history(messages: &mut Vec<ChatMsg>) {
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut out: Vec<ChatMsg> = Vec::with_capacity(messages.len());
    for mut m in messages.drain(..) {
        if m.role == "assistant" && !m.tool_calls.is_empty() {
            let mut content = m.content.trim_end().to_string();
            for (id, name, args) in std::mem::take(&mut m.tool_calls) {
                if let Some(id) = id {
                    names.insert(id, name.clone());
                }
                if !content.is_empty() {
                    content.push('\n');
                }
                content.push_str(&canonical_call(&tools::ToolCall { name, args }, tools::CallFormat::Hermes));
            }
            m.content = content;
            out.push(m);
        } else if m.role == "tool" {
            let name = m
                .tool_name
                .clone()
                .or_else(|| m.tool_call_id.as_ref().and_then(|id| names.get(id).cloned()))
                .unwrap_or_default();
            let block = tools::response_turn(&name, &m.content);
            match out.last_mut() {
                Some(prev) if prev.role == "user" && prev.content.starts_with("<tool_response>") =>
                {
                    prev.content.push('\n');
                    prev.content.push_str(&block);
                }
                _ => out.push(ChatMsg::text("user", block)),
            }
        } else {
            out.push(m);
        }
    }
    *messages = out;
}

/// The parsed calls in OpenAI's reply shape. `arguments` is a JSON-encoded
/// STRING - that is the spec, and every SDK parses it back. Ids are
/// synthesized from `seed` (the clock): this side never saw an id, the client
/// only needs them to pair results with calls, and a deterministic input
/// keeps this testable.
fn openai_tool_calls(calls: &[tools::ToolCall], seed: u128, streaming: bool) -> serde_json::Value {
    serde_json::Value::Array(
        calls
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut v = serde_json::json!({
                    "id": format!("call_{seed:x}_{i}"),
                    "type": "function",
                    "function": { "name": c.name, "arguments": c.args.to_string() },
                });
                // the chunk schema addresses calls by index; the buffered
                // message schema has no such field, so it is not invented there
                if streaming {
                    v["index"] = serde_json::json!(i);
                }
                v
            })
            .collect(),
    )
}

/// What of a reply that ended in a call is still CONTENT: the reasoning and
/// any prose before it. With the trained form that is everything before the
/// first `<tool_call>` of the BODY (a call discussed inside <think> is
/// reasoning, not a call - same rule as parse_calls); with the bare-object
/// form the whole body was the call, so only the think block survives.
fn visible_before_call(text: &str) -> &str {
    let body = text.rfind("</think>").map_or(0, |i| i + "</think>".len());
    let cut = match text[body..].find("<tool_call>") {
        Some(i) => body + i,
        None => body,
    };
    text[..cut].trim_end()
}

/// A `<tool_call>` tag with an object after it in the reply BODY: a call was
/// ATTEMPTED, whatever the parser made of it. The object requirement is what
/// separates a failed call from an answer that merely mentions the tag.
///
/// The brace is looked for ANYWHERE after the tag rather than immediately
/// after it. Requiring it to OPEN the block missed every call whose wrapper
/// was junk - `<tool_call>\n<function": {"name": ...}}` from qwen3.8 on
/// 2026-09-03 - and a miss here is the expensive kind: the rewrite below
/// never runs, so `step` reports no call, the turn ENDS, and the gate flushes
/// the raw block into the answer. A false positive costs one regeneration
/// that the model is told to spend on prose; a false negative costs the turn.
fn attempted_call(text: &str) -> bool {
    let body = text.rfind("</think>").map_or(0, |i| i + "</think>".len());
    text[body..]
        .find("<tool_call>")
        .is_some_and(|i| text[body + i + "<tool_call>".len()..].contains('{'))
}

/// The tags a model writes when it IMITATES the tool protocol instead of
/// using it. Only the server writes a `<tool_response>`, and a `<tool_call>`
/// with no object after it called nothing (see attempted_call).
const UNRUN_TAGS: [&str; 4] = ["<tool_call>", "</tool_call>", "<tool_response>", "</tool_response>"];

/// An answer that opens like a call but called nothing, with the imitation
/// taken out. qwen2.5-0.5b, offered the search tools, answered every turn
/// (2026-12-22) as `<tool_call>\n<tool_response>\nThe fastest land animal is
/// the cheetah...\n</tool_response>`: an empty call, then a result it wrote
/// itself around its own answer. Nothing parses or runs, so the gate flushed
/// the whole thing onto the page. What is left once the tags go is the answer.
///
/// None (leave the text alone) unless the body OPENS with one of the tags and
/// no call was attempted - the same test the gate holds on, so an answer that
/// explains the tags somewhere in its prose is never edited, and an attempted
/// call keeps its own path (the rewrite request, then the refusal note).
fn unrun_markup_removed(body: &str) -> Option<String> {
    let t = body.trim_start();
    if !UNRUN_TAGS.iter().any(|tag| t.starts_with(tag)) || attempted_call(body) {
        return None;
    }
    let mut out = t.to_string();
    for tag in UNRUN_TAGS {
        out = out.replace(tag, "");
    }
    Some(out.trim().to_string())
}

/// The whole reply, think block included, with unrun_markup_removed applied
/// to the part after the block.
fn reply_without_unrun_markup(text: &str) -> String {
    let body = text.rfind("</think>").map_or(0, |i| i + "</think>".len());
    match unrun_markup_removed(&text[body..]) {
        Some(clean) if body == 0 => clean,
        Some(clean) => format!("{}\n\n{clean}", text[..body].trim_end()),
        None => text.to_string(),
    }
}

/// How much of an unparseable call a note carries. Long enough to show the
/// SHAPE of the mistake, which is always in the opening characters, and short
/// enough that a `write` argument carrying 29 KB of HTML does not land in the
/// transcript.
const EXCERPT_CHARS: usize = 200;

/// What the model actually wrote, for the note the user reads when a call
/// could not be parsed.
///
/// Without this the note says only THAT parsing failed, which is unactionable:
/// the block never reaches the transcript (the refusal replaces it) and the
/// retries overwrite each other, so nobody - user or author - can see the
/// shape that needs fixing. Reported unusable for exactly that reason on
/// 2026-09-03. Whitespace is collapsed so a multi-line call stays one line,
/// and the text is inert wherever it lands: the playground sets it with
/// textContent, never innerHTML.
fn call_excerpt(text: &str) -> String {
    let body = text.rfind("</think>").map_or(0, |i| i + "</think>".len());
    let from = text[body..].find("<tool_call>").map_or(body, |i| body + i);
    let mut out = String::new();
    let mut space = false;
    for c in text[from..].trim().chars() {
        if out.chars().count() >= EXCERPT_CHARS {
            out.push('…');
            break;
        }
        if c.is_whitespace() {
            if !space && !out.is_empty() {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    }
    out.trim_end().to_string()
}

/// A transformer needs the same bytes as vision, but cannot replace it.
/// Copy the latest attachment for tools when another path reads the image;
/// only remove image parts when the tool loop is responsible for them.
fn prepare_tool_images(
    messages: &mut [ChatMsg],
    reader: Option<&str>,
    transformer: Option<&str>,
    local_vision: bool,
    delegated_vision: bool,
) -> (Vec<Vec<u8>>, bool) {
    if reader.is_none() && transformer.is_none() {
        return (Vec::new(), false);
    }
    if local_vision || (reader.is_none() && delegated_vision) {
        let images = messages.iter().rev().find(|m| !m.images.is_empty())
            .map(|m| m.images.clone()).unwrap_or_default();
        return (images, false);
    }
    (stash_images_for_tool(messages, reader, transformer), true)
}

/// When the model holds an image-reading tool, the pictures must leave the
/// prompt - this model cannot see, and build_prompt refuses image turns on
/// blind models - but the bytes stay reachable for the tool. The turn the
/// request is about (the LAST one carrying pictures, same rule as
/// apply_vision) gets a note naming the tool to call; older image turns get
/// the same note apply_vision leaves.
/// `reader` answers questions about pictures (view_image); `transformer`
/// turns one into another (upscale_image). The note only ever promises what
/// an armed tool can actually do. An assistant message carrying images is one
/// whose GENERATED picture the client folded back into the history, so
/// "upscale the tiger you just made" has bytes to bind to.
fn stash_images_for_tool(
    messages: &mut [ChatMsg],
    reader: Option<&str>,
    transformer: Option<&str>,
) -> Vec<Vec<u8>> {
    let Some(idx) = messages.iter().rposition(|m| !m.images.is_empty()) else {
        return Vec::new();
    };
    let stash = std::mem::take(&mut messages[idx].images);
    for (i, m) in messages.iter_mut().enumerate() {
        if m.images.is_empty() && i != idx {
            continue;
        }
        let note = if i == idx {
            let (noun, pron) = if stash.len() == 1 { ("an image", "it") } else { ("images", "them") };
            let carrier = if m.role == "assistant" {
                format!("[this reply of yours produced {noun}")
            } else {
                format!("[the user attached {noun} to this message")
            };
            let abilities = match (reader, transformer) {
                (Some(r), Some(t)) => format!(
                    "call {r} with a specific question to look at {pron}, or {t} to produce \
                     a new image from {pron}"
                ),
                (Some(r), None) => format!("call {r} with a specific question to look at {pron}"),
                (None, Some(t)) => format!(
                    "you have no tool to view {pron} this turn, but {t} can produce a new \
                     image from {pron}"
                ),
                (None, None) => "no armed tool can take {pron} this turn".replace("{pron}", pron),
            };
            format!("{carrier}. You cannot see {pron} directly; {abilities}.]")
        } else if m.role == "assistant" && m.images.len() == 1 {
            "[an image generated earlier in this conversation]".to_string()
        } else if m.images.len() == 1 {
            "[an image the user attached earlier in this conversation]".to_string()
        } else {
            "[images attached earlier in this conversation]".to_string()
        };
        m.content = if m.content.trim().is_empty() {
            note
        } else {
            format!("{note}\n{}", m.content.trim())
        };
        m.images.clear();
    }
    stash
}

/// The reply with its unrun call replaced by the refusal, for the /v1 legs,
/// whose protocol has no side channel: the reasoning and prose survive, the
/// dead JSON does not.
fn note_for_unrun(text: &str, note: &str) -> String {
    let head = visible_before_call(text).trim_end();
    if head.is_empty() {
        format!("[{note}]")
    } else {
        format!("{head}\n\n[{note}]")
    }
}

/// Whether this request gets the deployment's tools: the config has some, the
/// model's template is one tool calling was trained into, and the client did
/// not opt out (nor is it a client that has not opted IN, when the deployment
/// leaves `default_on` false).
/// Everything the built-ins could be wired to. Used by the /tools probe, which
/// answers "what does this deployment have", not "what may this turn use".
fn builtins_of(cfg: &AppConfig) -> tools::Builtins<'_> {
    let tc = cfg.tools.as_ref();
    tools::Builtins {
        search: cfg.search_cfg(),
        web_withheld: false,
        off: &[],
        // the probe answers "what does this deployment have"; a turn without
        // a picture is a per-turn fact, not a capability
        images_present: true,
        images_local: false,
        image_slots: 0,
        // a probe wait sleeps the config's cap at most; the loop narrows it
        // per call from what is left of the answer
        wait_cap_s: tc.map_or(0, |t| t.wait_max_s),
        turn_left_s: tc.map_or(0, |t| t.max_seconds),
        // the probe lists spawn_agent when the deployment allows any; a loop
        // sets its own slots from the tree at open
        agent_slots: tc.map_or(0, |t| t.max_agents),
        agent_limit: tc.map_or(0, |t| t.max_agents),
        // the probe answers for no one in particular
        user: None,
        session: None,
    }
}

/// ...and what THIS turn may use. The web_search and request tools are still
/// the web, so the user's search switch governs them exactly as it governs
/// the router: off means the tool is not in the registry and the model is
/// never told it exists. Without this, turning the router off would hand the
/// same capability straight back through the tools switch, which is the
/// opposite of what either control says on the tin. The image facts gate the
/// http tools that read pictures: none attached, or a serving model that
/// reads them itself, and those entries are not offered.
/// `off` is the request's off_groups(), computed once per turn by the caller
/// (the registry is rebuilt per leg and the list must outlive every build).
fn builtins_for<'a>(cfg: &'a AppConfig, creq: &'a ChatReq, off: &'a [String]) -> tools::Builtins<'a> {
    let withheld = creq.web_mode(cfg.search_cfg().is_some_and(|sc| sc.default_on)) == WebMode::Off;
    let tc = cfg.tools.as_ref();
    tools::Builtins {
        search: if withheld { None } else { cfg.search_cfg() },
        web_withheld: withheld,
        off,
        images_present: creq.messages.iter().any(|m| !m.images.is_empty()),
        images_local: images_read_locally(cfg, creq.model.as_deref()),
        image_slots: if images_read_locally(cfg, creq.model.as_deref()) { cfg.max_images } else { 0 },
        wait_cap_s: tc.map_or(0, |t| t.wait_max_s),
        turn_left_s: tc.map_or(0, |t| t.max_seconds),
        agent_slots: 0,
        agent_limit: tc.map_or(0, |t| t.max_agents),
        user: creq.caller.as_deref(),
        session: creq.session.as_ref(),
    }
}

/// Whether THIS turn's pictures are read by the serving model itself, in
/// which case delegating them to a tool would be absurd. Mirrors vision_plan,
/// except that a deployment with no vision_service at all still answers
/// honestly: local if the model can see, otherwise nobody reads them.
fn images_read_locally(cfg: &AppConfig, requested: Option<&str>) -> bool {
    let can_local = cfg.vision && cfg.backend == "ggml";
    if !can_local {
        return false;
    }
    match &cfg.vision_service {
        None => true,
        Some(_) => vision_plan(cfg, requested) == VisionPlan::Local,
    }
}

/// The calls in a finished reply that belong to the CLIENT.
///
/// `merged` is the one list the model was actually shown. When the deployment's
/// own loop is live beside it, ownership is read off each entry's `src` - so a
/// call naming a server tool is left alone for the loop to run, and only the
/// client's own come back as `tool_calls`. When the loop is not live this is the
/// plain passthrough and every call the parser finds goes back, including one
/// naming a tool the client never declared: the client can report that far
/// better than this side can, and silently swallowing it would leave the turn
/// looking like prose.
fn client_calls_in(
    text: &str,
    merged: Option<&[tools::Tool]>,
    loop_live: bool,
) -> Vec<tools::ToolCall> {
    let Some(all) = merged else { return Vec::new() };
    let found = tools::parse_calls_for(text, all);
    if !loop_live {
        return found;
    }
    found
        .into_iter()
        .filter(|c| {
            all.iter()
                .any(|t| t.name == c.name && matches!(t.src, tools::ToolSrc::Client))
        })
        .collect()
}

/// The one list the model is shown, and the block that renders it. `None` when
/// the request declared no tools of its own, which leaves every existing path
/// exactly as it was.
fn merge_client_tools(
    client_reg: Option<&Vec<tools::Tool>>,
    tl: Option<&ToolLoop>,
    must_call: Option<&str>,
) -> (Option<Vec<tools::Tool>>, Option<String>) {
    let Some(cl) = client_reg else { return (None, None) };
    match tl {
        // ONE list, TWO executors. A client that brought its own tools used to
        // lose the deployment's registry outright, which is why an agent on
        // this endpoint could not search: it held the caller's file tools and
        // nothing else, while web_search sat in a registry it was never shown.
        Some(t) => {
            let all = tools::merge_registries(t.tools(), cl);
            let block = tools::merged_system_block(&all, &t.budget, must_call);
            (Some(all), Some(block))
        }
        // nothing of ours is armed this turn: the passthrough, unchanged
        None => (Some(cl.clone()), Some(tools::client_system_block(cl, must_call))),
    }
}

fn tools_enabled<'a>(cfg: &'a AppConfig, creq: &ChatReq) -> Option<&'a tools::ToolsConfig> {
    let tc = cfg.tools.as_ref()?;
    if tc.is_empty() || !tools::template_supported(&cfg.template) {
        return None;
    }
    creq.tools_on(tc.default_on).then_some(tc)
}

/// Name a conversation from its opening exchange, for the history list.
///
/// The playground has always had a title: the first message, cut at 64
/// characters. That is free and it is bad - "can you help me figure out why my
/// dock" is not a name, it is a fragment. This asks the model for one instead.
///
/// EFFICIENCY, which is the whole design: the pass runs AFTER the answer has
/// streamed, from a route of its own, so it is never in front of anything the
/// user is waiting for. The reply is on screen; the sidebar entry renames
/// itself a moment later. It costs one short greedy generation over a short
/// prompt - the question plus the first few lines of the answer, not the
/// conversation - and it happens ONCE per chat, on the first exchange only.
///
/// The answer is included because it is what rescues a vague opener: "help me
/// with this error" names nothing, and the reply that follows names it exactly.
fn make_title(
    cfg: &AppConfig,
    tok: &Tok,
    question: &str,
    answer: &str,
    mode: &str,
) -> Option<String> {
    let system = "You name conversations for a chat history list, like a file name.

Rules:
- 3 to 6 words, under 48 characters.
- Name the SUBJECT, not the interaction: \"Rust mutex deadlock\", never \"User asks for help\".
- No quotes, no trailing period, no markdown, no emoji.
- Sentence case, keeping the capitalisation of names and code (Rust, useEffect, K8s).
- If the opening message is only a greeting, name it Greeting.

Reply with EXACTLY ONE line: the title and nothing else.";

    let mut msgs: Vec<ChatMsg> = vec![ChatMsg::text("system", system)];
    let q = truncate_for_msg_n(question, 600);
    let a = truncate_for_msg_n(strip_think(answer).trim(), 300);
    let opening = if a.is_empty() {
        format!("Conversation opens with:\n{q}")
    } else {
        format!("Conversation opens with:\n{q}\n\nThe reply began:\n{a}")
    };
    msgs.push(ChatMsg::text("user", opening));

    // thinking off: naming a thing is not a reasoning task
    let (prompt, stops, _) = build_prompt(cfg, tok, &msgs, false, Capabilities::Internal).ok()?;
    let params = GenParams {
        max_new: 24,
        sample: SampleParams {
            temperature: 0.0, // greedy: the same chat gets the same name
            top_p: 1.0,
            top_k: 0,
            rep_penalty: 1.0,
            rep_window: 0,
        },
        stop_strings: {
            let mut s = stops;
            s.push("\n".into());
            s
        },
        think_budget: 0,
        think_open: false,
        loop_reps: 4,
        park_end: false,
    };
    let (target, tname) = *targets_for(cfg, mode).first()?;
    let noop_emit = |_: &str| true;
    // no stream to narrate to (the client fires-and-forgets titles), but the
    // budget still applies: a name is never worth five minutes in the queue
    let status = internal_status("naming the chat", &|_: &str| {}, INTERNAL_BUSY_BUDGET_MS);
    let stats = generate(
        cfg, tok, &prompt, target, tname, &params, &DraftPlan::Plain, &noop_emit, &status,
    )
    .ok()?;
    clean_title(&stats.text)
}

/// Make a model's line usable as a title, or reject it. Models wrap titles in
/// quotes, prefix them with "Title:", bold them, and add a full stop; a title
/// list is one place where that noise is glaring, and none of it is worth a
/// retry when trimming is deterministic.
fn clean_title(raw: &str) -> Option<String> {
    let line = strip_think(raw)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .to_string();
    let mut t = line.trim().to_string();
    // peel the wrappers in a loop: `**"Title: x"**` needs several passes, and
    // one pass of each leaves the others' leftovers behind
    loop {
        let before = t.clone();
        t = t.trim().trim_matches(['"', '\'', '`', '*', '#', '_']).trim().to_string();
        for p in ["Title:", "title:", "TITLE:", "Chat title:"] {
            if let Some(rest) = t.strip_prefix(p) {
                t = rest.trim().to_string();
            }
        }
        t = t.trim_end_matches(['.', ',', ';', ':', '!']).trim().to_string();
        if t == before {
            break;
        }
    }
    // collapse any internal whitespace, including a stray newline the stop
    // string did not catch
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() || t.chars().count() > 80 {
        return None; // a paragraph is not a title; keep the client's fallback
    }
    // hard cap on a word boundary, so a long-winded title truncates readably
    let t = if t.chars().count() > 48 {
        let mut cut = t
            .char_indices()
            .take_while(|(i, _)| *i <= 48)
            .map(|(i, _)| i)
            .last()
            .unwrap_or(48);
        if let Some(sp) = t[..cut].rfind(' ') {
            if sp > 20 {
                cut = sp;
            }
        }
        t[..cut].trim_end().to_string()
    } else {
        t
    };
    Some(t)
}

/// What the router decided.
#[derive(PartialEq, Debug)]
enum RouterVerdict {
    Search(String),
    Image(String),
}

/// How much reasoning the turn was rated to need. Three classes, not a 0-100
/// score: a model asked for a number produces a confident-looking one it cannot
/// actually calibrate, while "is this chit-chat, ordinary work, or hard?" is a
/// judgement it makes well and a human can check.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Effort {
    Low,
    Medium,
    High,
}

impl Effort {
    fn parse(s: &str) -> Option<Effort> {
        let s = s.trim().trim_matches(['"', '\'', '`', '*', '.']).trim();
        match s.to_ascii_lowercase().as_str() {
            "low" | "simple" | "easy" => Some(Effort::Low),
            "medium" | "moderate" | "normal" => Some(Effort::Medium),
            "high" | "hard" | "complex" => Some(Effort::High),
            _ => None,
        }
    }

    /// The reasoning ceiling for a turn of this class. Clamped BOTH ways: never
    /// above the model's own think_budget (effort scaling only ever spends
    /// less), never below the floor (a misrating must not cost real reasoning),
    /// and 0 anywhere still means uncapped, so a deployment that left
    /// think_budget at 0 does not silently gain a cap it never asked for.
    fn budget(self, cfg: &AppConfig) -> usize {
        let Some(e) = &cfg.effort else {
            return cfg.think_budget;
        };
        let want = match self {
            Effort::Low => e.low,
            Effort::Medium => e.medium,
            Effort::High => e.high,
        };
        if want == 0 {
            return cfg.think_budget; // "no reduction for this class"
        }
        let want = want.max(e.floor);
        if cfg.think_budget == 0 {
            return want;
        }
        want.min(cfg.think_budget)
    }

    fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
        }
    }
}

/// Drop a leading `EFFORT: <class> |` from a router line, leaving the verdict
/// half untouched - including any `|` inside a query.
fn strip_effort_prefix(line: &str) -> &str {
    let l = line.trim_start().trim_start_matches(['-', '*', '#', '>', ' ']);
    let l = l.trim_start_matches("**").trim_start();
    if !l.get(..7).is_some_and(|h| h.eq_ignore_ascii_case("effort:")) {
        return line;
    }
    match l.split_once('|') {
        Some((_, rest)) => rest,
        None => line,
    }
}

/// Pull `EFFORT: <class>` out of the router's reply. Separate from the verdict
/// parse because the two travel on the same line and either can be missing: a
/// model that answers the search question and ignores the rating is still worth
/// listening to about search.
fn parse_effort(text: &str) -> Option<Effort> {
    let cleaned = strip_think(text);
    for line in cleaned.lines() {
        for seg in line.split('|') {
            let s = seg.trim().trim_start_matches(['-', '*', '#', '>', ' ']).trim();
            let s = s.trim_start_matches("**").trim();
            // `continue`, never `?`: the verdict rides the same line, so most
            // segments are not the rating and finding one is the exception
            let Some(head) = s.get(..7) else { continue };
            if !head.eq_ignore_ascii_case("effort:") {
                continue;
            }
            if let Some(e) = Effort::parse(&s[7..]) {
                return Some(e);
            }
        }
    }
    None
}

/// Pull the verdict out of the router's reply. Tolerant of the usual model
/// noise (a stray think block, markdown bold, quotes, a leading bullet)
/// because the cost of a false NO is silently skipping work the user wanted,
/// and the cost of a false positive is one wasted call.
///
/// `allow_search` / `allow_image` gate the verdicts rather than trusting the
/// prompt: a model that hallucinates a capability the deployment never
/// configured should be ignored, not obeyed. Search is gated for a second
/// reason too - when the MODEL holds a web_search tool, a router that
/// pre-fetched anyway would spend a round trip on a decision it no longer owns.
fn parse_router_verdict(text: &str, allow_search: bool, allow_image: bool) -> Option<RouterVerdict> {
    let cleaned = strip_think(text);
    // With effort scaling on the rating shares the line (`EFFORT: high |
    // SEARCH: …`), so a line-anchored match would find the rating, fail, and
    // silently skip a search the user wanted. Only the RATING prefix is split
    // off: splitting the whole line on `|` would truncate a query that
    // contains one.
    for line in cleaned.lines().map(strip_effort_prefix) {
        let l = line.trim().trim_start_matches(['-', '*', '#', '>', ' ']).trim();
        let l = l.trim_start_matches("**").trim();
        let (rest, is_image) = match find_verdict_prefix(l) {
            Some(v) => v,
            None => continue,
        };
        if (is_image && !allow_image) || (!is_image && !allow_search) {
            continue;
        }
        // markers and whitespace interleave (`**SEARCH:** "q"`), so one pass
        // of each leaves the other's leftovers behind - alternate to a fixed
        // point instead
        let mut q = rest;
        loop {
            let next = q.trim().trim_matches(['"', '\'', '`', '*']);
            if next == q {
                break;
            }
            q = next;
        }
        if !q.is_empty() {
            // an image prompt carries detail and deserves more room than a
            // search query, which engines truncate anyway
            let q = truncate_for_msg_n(q, if is_image { 1000 } else { 300 });
            return Some(if is_image {
                RouterVerdict::Image(q)
            } else {
                RouterVerdict::Search(q)
            });
        }
    }
    None
}

/// `(payload, is_image)` for a verdict line, case-insensitively.
///
/// Compared as BYTES: `line[..tag.len()]` panics when a multibyte char spans
/// the cut ("Here’s…" puts the apostrophe across byte 6, and models answer
/// the routing question conversationally often enough that this killed live
/// instances). A byte-wise ASCII match needs no boundary check, and a prefix
/// that matched an all-ASCII tag ends ON a boundary, so the payload slice
/// after it is safe.
fn find_verdict_prefix(line: &str) -> Option<(&str, bool)> {
    for (tag, is_image) in [("SEARCH:", false), ("IMAGE:", true)] {
        if line.len() >= tag.len()
            && line.as_bytes()[..tag.len()].eq_ignore_ascii_case(tag.as_bytes())
        {
            return Some((&line[tag.len()..], is_image));
        }
    }
    None
}

fn truncate_for_msg_n(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// What a completed search leg reports back to the client.
// ------------------------------------------------------ vision (images IN) --

/// Who reads the picture on this turn.
#[derive(PartialEq, Debug)]
enum VisionPlan {
    /// the SERVING model reads it itself: its volume carries a projector, and
    /// the image goes into its own prompt (the path in build_prompt/generate)
    Local,
    /// a sibling vision deployment reads it and this app folds the answer in
    Delegate,
}

/// Decide it once, here, so both request paths agree.
///
/// An explicitly NAMED vision model always keeps the picture local: a request
/// that said `"model": "qwen3-vl-8b"` asked for that model to look, and a
/// deployment default has no business overriding it. Everything else prefers
/// the service when one is configured, because that is what configuring one
/// means - the sibling exists so the chat model does not have to be a VLM.
fn vision_plan(cfg: &AppConfig, requested: Option<&str>) -> VisionPlan {
    let Some(vcfg) = &cfg.vision_service else { return VisionPlan::Local };
    let can_local = cfg.vision && cfg.backend == "ggml";
    let named_this = requested
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .is_some_and(|r| r == cfg.name || r == cfg.model_volume);
    if can_local && (named_this || vcfg.prefer_local) {
        return VisionPlan::Local;
    }
    VisionPlan::Delegate
}

/// What the delegated look cost and what was asked, for the reply's metadata.
/// Only ever produced for a DELEGATED turn: when the serving model reads the
/// picture itself there is no second party to report on, and the per-image
/// position count already comes back in the generation stats.
struct VisionMeta {
    model: Option<String>,
    question: String,
    images: usize,
    image_tokens: usize,
    ms: u64,
}

fn vision_meta_json(m: &VisionMeta) -> serde_json::Value {
    serde_json::json!({
        "model": m.model,
        // the question this app's own model wrote on the user's behalf. Shown,
        // not hidden: a user is entitled to know what was asked about their
        // picture, and it is also the first thing to look at when an answer
        // comes back about the wrong detail.
        "question": m.question,
        "images": m.images,
        "image_tokens": m.image_tokens,
        "ms": m.ms,
    })
}

/// Have THIS deployment's model write the question for the vision model.
///
/// This is the step that makes delegation more than a caption sidecar. The
/// vision model sees only the image and this one line - it has no access to the
/// conversation - so the line has to CARRY whatever from the conversation the
/// answer depends on: the spec the user pasted, the value they expect, the
/// thing they said was wrong last time. A model that has read the conversation
/// can write that; a fixed "describe this image" cannot, because it has to
/// choose what matters before anyone has said.
///
/// Returns None on any failure, and the caller falls back to the user's own
/// words - one cheap generation is worth a better question, but never worth
/// losing the turn.
fn author_vision_query(
    cfg: &AppConfig,
    tok: &Tok,
    messages: &[ChatMsg],
    mode: &str,
    on_status: &dyn Fn(&str),
) -> Option<String> {
    let system = "A vision model is about to look at the image the user just attached. It sees \
ONLY the image and the one question you write - it cannot see this conversation, and it will \
not be asked again on this turn.

Write the question. Rules:
- Self-contained: name any detail from the conversation the answer depends on (a value to check \
against, a spec to compare with, what the user said was wrong).
- Ask for what the user actually needs, AND for a short description of the rest of the image, so \
an obvious follow-up does not need a second look.
- Ask for exact transcription when text, numbers or labels matter.
- Never answer it yourself, never refer to \"the user\" or \"the conversation\".

Reply with EXACTLY ONE line and nothing else:
ASK: <the question>";

    let mut msgs: Vec<ChatMsg> = vec![ChatMsg::text("system", system)];
    // Only the tail matters, and a long history would dominate this small
    // generation's own budget.
    let tail: Vec<&ChatMsg> = messages
        .iter()
        .filter(|m| m.role == "user" || m.role == "assistant")
        .rev()
        .take(4)
        .collect();
    for m in tail.into_iter().rev() {
        // TEXT ONLY: re-encoding the picture for the model that is delegating
        // BECAUSE it cannot see would be absurd. The attachment is announced.
        let mut c = truncate_for_msg_n(&m.content, 1500);
        if !m.images.is_empty() {
            let note = if m.images.len() == 1 {
                "[the user attached an image here]".to_string()
            } else {
                format!("[the user attached {} images here]", m.images.len())
            };
            c = if c.trim().is_empty() { note } else { format!("{note}\n{c}") };
        }
        msgs.push(ChatMsg::text(&m.role, c));
    }

    // thinking off: this is a one-line writing task, not a reasoning one
    let (prompt, stops, _) = build_prompt(cfg, tok, &msgs, false, Capabilities::Internal).ok()?;
    let params = GenParams {
        max_new: 120,
        sample: SampleParams {
            temperature: 0.0, // greedy: the same turn asks the same question
            top_p: 1.0,
            top_k: 0,
            rep_penalty: 1.0,
            rep_window: 0,
        },
        stop_strings: {
            let mut s = stops;
            s.push("\n".into()); // one line, then stop
            s
        },
        think_budget: 0,
        think_open: false,
        loop_reps: 4,
        park_end: false,
    };
    let (target, tname) = *targets_for(cfg, mode).first()?;
    let noop_emit = |_: &str| true;
    let status = internal_status(
        "working out what to ask about the image…",
        on_status,
        INTERNAL_BUSY_BUDGET_MS,
    );
    let stats = generate(
        cfg, tok, &prompt, target, tname, &params, &DraftPlan::Plain, &noop_emit, &status,
    )
    .ok()?;
    parse_ask_line(&stats.text)
}

/// Pull the question out of the authoring generation. Tolerant of the usual
/// model noise (a think block, markdown bold, a leading bullet, a missing
/// prefix) because the cost of being strict is falling back to a worse question
/// for no reason.
fn parse_ask_line(text: &str) -> Option<String> {
    let cleaned = strip_think(text);
    for line in cleaned.lines() {
        let l = line.trim().trim_start_matches(['-', '*', '#', '>', ' ']).trim();
        let l = l.trim_start_matches("**").trim();
        let body = match l.strip_prefix("ASK:").or_else(|| l.strip_prefix("ask:")) {
            Some(rest) => rest.trim(),
            // a model that just wrote the question without the prefix has still
            // done the job, as long as the line looks like a question and not
            // like commentary about the task
            None if l.len() > 12 && l.ends_with('?') => l,
            None => continue,
        };
        // a model that bolded the prefix leaves the closing `**` on the body
        let body = body.trim().trim_start_matches("**").trim().trim_matches('"').trim();
        if body.len() >= 8 {
            return Some(body.chars().take(600).collect());
        }
    }
    None
}

/// Run the delegated vision leg, if this turn carries images and the deployment
/// configured a service, and fold the answer into the turn it belongs to.
///
/// The report goes in the USER turn rather than the system prompt for the same
/// reason search results do: it is data about one question, not standing
/// instruction, and build_prompt's overflow trimming drops the OLDEST turns -
/// so the report can never be evicted while the question it belongs to stays.
///
/// After this returns, NO message carries image bytes any more. That is the
/// point: the serving model is (usually) not a VLM, and an image left on a turn
/// would either be refused or fed to a model that cannot use it. Older turns
/// that carried pictures keep a one-line marker, so the model does not read a
/// bare "what about this one?" as a reference to nothing.
fn apply_vision(
    cfg: &AppConfig,
    creq: &ChatReq,
    messages: &mut [ChatMsg],
    tok: &Tok,
    target_mode: &str,
    on_status: &dyn Fn(&str),
) -> Result<Option<VisionMeta>, String> {
    let Some(vcfg) = cfg.vision_service.clone() else { return Ok(None) };
    // the LAST turn carrying pictures is the one this request is about
    let Some(idx) = messages.iter().rposition(|m| !m.images.is_empty()) else { return Ok(None) };
    if vision_plan(cfg, creq.model.as_deref()) == VisionPlan::Local {
        return Ok(None);
    }

    let user_text = messages[idx].content.trim().to_string();
    let question = if vcfg.author_query {
        on_status("working out what to ask about the image…");
        author_vision_query(cfg, tok, messages, target_mode, on_status).unwrap_or_else(|| {
            if user_text.is_empty() {
                "Describe this image in detail, and transcribe any text exactly as it appears."
                    .to_string()
            } else {
                user_text.clone()
            }
        })
    } else if user_text.is_empty() {
        "Describe this image in detail, and transcribe any text exactly as it appears.".to_string()
    } else {
        user_text.clone()
    };

    let images = messages[idx].images.clone();
    on_status(&format!(
        "looking at the {} with the vision model…",
        if images.len() == 1 { "image" } else { "images" }
    ));
    let answer = vision::describe(&vcfg, &images, &question, None, || now_ms() as u64, on_status)?;

    // Drop every picture: nothing downstream can use the bytes now.
    for (i, m) in messages.iter_mut().enumerate() {
        if m.images.is_empty() || i == idx {
            continue;
        }
        let note = if m.images.len() == 1 {
            "[an image the user attached earlier in this conversation]"
        } else {
            "[images the user attached earlier in this conversation]"
        };
        m.content = if m.content.trim().is_empty() {
            note.to_string()
        } else {
            format!("{note}\n{}", m.content.trim())
        };
        m.images.clear();
    }
    messages[idx].images.clear();
    messages[idx].content = if user_text.is_empty() {
        format!(
            "{}\nThe user sent the image with no message. Tell them what it shows, in your own \
             words.",
            vision::render_context(&answer)
        )
    } else {
        format!("{}\nQuestion: {user_text}", vision::render_context(&answer))
    };

    Ok(Some(VisionMeta {
        model: answer.model,
        question: answer.question,
        images: answer.images,
        image_tokens: answer.image_tokens,
        ms: answer.ms,
    }))
}

struct SearchMeta {
    provider: String,
    /// (title, url) per hit, in the order the model was shown them, so the
    /// UI can render a citation list that matches the [n] markers
    sources: Vec<(String, String)>,
    ms: u64,
}

/// Run the web-search leg, if this request asked for one and the deployment
/// configured a provider, and fold the results into the LAST user turn.
///
/// The results go in the user turn rather than the system prompt on purpose.
/// Retrieved text is data about one question, not standing instruction: it
/// belongs next to the question it was fetched for, and putting it there also
/// means build_prompt's overflow trimming (which drops the OLDEST turns) can
/// never evict the results while keeping the question they belong to.
///
/// The query is the user's message verbatim. A model-written query would read
/// better, but it costs a whole extra generate() round trip in front of every
/// searched turn, and search engines are already built for the messy phrasing
/// people type. Worth revisiting if hit quality disappoints.
#[allow(clippy::too_many_arguments)]
fn apply_web_search(
    cfg: &AppConfig,
    creq: &ChatReq,
    messages: &mut Vec<ChatMsg>,
    tok: &Tok,
    target_mode: &str,
    image_out: &mut Option<image::GeneratedImage>,
    // the reasoning rating, when this turn wants one: it rides OUT of here
    // because the router pass that decides about search answers both questions
    // at once, and paying for that pass twice would be the whole saving gone
    effort_out: &mut Option<Effort>,
    want_effort: bool,
    // the search decision is already SOMEONE ELSE'S this turn, so the router
    // must not take it: either the MODEL holds a web_search tool, or the
    // client declared its own `tools` array and brought its own retrieval
    // loop with it. Image routing is independent (see RouterAsk) and has the
    // same rule via model_images.
    model_searches: bool,
    // same, for pictures: the MODEL holds generate_image, or the client's own
    // tools own the turn. An explicit /image is untouched - a typed command
    // beats every decider.
    model_images: bool,
    on_status: &dyn Fn(&str),
) -> Result<Option<SearchMeta>, String> {
    let web_mode = creq.web_mode(cfg.search_cfg().is_some_and(|sc| sc.default_on));
    let Some(last) = messages.iter().rposition(|m| m.role == "user") else {
        if web_mode == WebMode::Always {
            return Err("no user message to search for".into());
        }
        return Ok(None);
    };
    // A `/search ` or `/image ` prefix is a per-turn request, independent of
    // any client-side switch: it travels with the ONE message that wanted it,
    // so it cannot leak into the next turn the way a sticky toggle does, and
    // it works for API clients that have no UI to toggle.
    let stripped = strip_search_prefix(&messages[last].content);
    let asked_inline = stripped.is_some();
    let inline_image = strip_image_prefix(&messages[last].content);
    // TWO capabilities, TWO gates. They used to share one switch, so a user who
    // did not want their questions going to a search provider also lost image
    // generation - a service this operator runs themselves, with an entirely
    // different disclosure. `image_configured` is the DEPLOYMENT'S gate, which
    // an explicit /image answers to alone because typing the command is the
    // consent; `image_live` is this turn's, and it is what the router sees.
    let image_configured = cfg.image.is_some();
    let image_live = image_configured
        && creq.image_on(cfg.image.as_ref().map(|i| i.default_on).unwrap_or(false))
        && !model_images;

    // an explicit /image bypasses the router entirely
    if let Some(prompt) = inline_image {
        messages[last].content = prompt.clone();
        if !image_configured {
            return Ok(None); // no service: answer normally rather than fail
        }
        on_status("generating the image…");
        return run_image(cfg, &prompt, messages, last, image_out, on_status).map(|()| None);
    }

    if let Some(rest) = stripped {
        // the model must never see the command word - it is UI, not content
        messages[last].content = rest;
    }
    // ONE router pass, asked only about the capabilities live for this turn:
    // two passes would be two generations of latency to answer one question,
    // and offering a verdict the turn cannot act on is how you get an IMAGE
    // back on a turn whose user switched images off.
    let router_search = web_mode == WebMode::Auto && !model_searches;
    // `want_effort` belongs in this gate on its own. The pass answers TWO
    // questions and route_web_search already handles either half being absent
    // (it has an effort-only reply form), but the gate used to admit it only
    // alongside a routing verdict - so on a deployment where the model owns
    // both search and images, which is every tools-on deployment, the rating
    // never ran and think_budget silently stayed flat for every turn no matter
    // how hard. That is the same flat budget that force-closed a block mid-plan
    // in the 2026-08-16 trace behind tools::stub_arg.
    if !asked_inline && web_mode != WebMode::Always && (router_search || image_live || want_effort)
    {
        // same words route_web_search uses, so an effort-only pass does not
        // announce a decision it is not making
        on_status(if router_search || image_live {
            "deciding what this needs…"
        } else {
            "sizing the reasoning budget…"
        });
        let ask = RouterAsk { search: router_search, image: image_live, effort: want_effort };
        let out = route_web_search(cfg, tok, messages, target_mode, ask, on_status);
        *effort_out = out.effort;
        match out.verdict {
            Some(RouterVerdict::Image(prompt)) => {
                on_status("generating the image…");
                return run_image(cfg, &prompt, messages, last, image_out, on_status).map(|()| None);
            }
            Some(RouterVerdict::Search(q)) => {
                if cfg.search_cfg().is_none() {
                    return Ok(None);
                }
                on_status("searching the web…");
                return finish_search(cfg, messages, last, q, web_mode, asked_inline, on_status);
            }
            None => return Ok(None),
        }
    }
    // nothing left to do unless the turn asked for a search outright
    if !asked_inline && web_mode != WebMode::Always {
        return Ok(None);
    }
    let Some(_) = cfg.search_cfg() else {
        // no provider configured: an inline /search should not eat the turn.
        // Only an explicit web_search:true, which asked for something we
        // cannot do, is an error.
        if web_mode != WebMode::Always {
            return Ok(None);
        }
        return Err("web search is not enabled on this deployment".into());
    };
    let query = messages[last].content.trim().to_string();
    on_status("searching the web…");
    finish_search(cfg, messages, last, query, web_mode, asked_inline, on_status)
}

/// Generate an image and fold a note about it into the user's turn, so the
/// model writes a reply that acknowledges the picture it cannot see.
///
/// A failure here is returned to the caller only when the user ASKED for an
/// image; the auto path treats it the way it treats a dead search provider.
fn run_image(
    cfg: &AppConfig,
    prompt: &str,
    messages: &mut [ChatMsg],
    last: usize,
    image_out: &mut Option<image::GeneratedImage>,
    on_status: &dyn Fn(&str),
) -> Result<(), String> {
    let icfg = cfg.image.as_ref().ok_or("image generation is not enabled on this deployment")?;
    let img = image::generate(icfg, prompt, || now_ms() as u64, on_status)?;
    // The model never sees the bytes - it is a text model. It is told the
    // image exists and what was asked for, which is enough to write "here is
    // the fox you asked for" instead of describing a picture it invented.
    messages[last].content = format!(
        "{}\n\n[An image has ALREADY been generated for this request and is \
         displayed to the user directly above your reply. It was generated from \
         the prompt: \"{}\". Do not describe the image in detail - you cannot \
         see it. Acknowledge it briefly and naturally, and offer to adjust it.]",
        messages[last].content.trim(),
        img.prompt
    );
    *image_out = Some(img);
    Ok(())
}

/// Tell the model a search the user wanted did not happen, in the turn it
/// belongs to. Same bracketed-note pattern as run_image: a fact about this
/// request, travelling with the message rather than rewriting the system
/// prompt. Without it the model answers as if the web had never been in play,
/// and the user who flipped the switch is misled by an answer that LOOKS
/// checked.
fn note_failed_search(messages: &mut [ChatMsg], last: usize) {
    messages[last].content = format!(
        "{}\n\n[Web search was attempted for this request but FAILED: no results were \
         retrieved. Answer from your own knowledge, and say plainly that you could not \
         check the web and the answer is unverified. Do not invent sources or citations.]",
        messages[last].content.trim()
    );
}

/// Run an entry's config-supplied `format` prompt over its result: the
/// shaping the bespoke search leg does in code, expressed as configuration.
/// One short greedy pass; the instruction is the operator's, the response is
/// data. Any failure returns None and the caller keeps the raw text, because
/// formatting must never cost the answer.
fn format_tool_result(
    cfg: &AppConfig,
    tok: &Tok,
    mode: &str,
    instruction: &str,
    raw: &str,
    on_status: &dyn Fn(&str),
) -> Option<String> {
    let system = format!(
        "You reformat one API response for another assistant to read. Follow this \
         instruction exactly and output ONLY the reformatted content - never answer it, \
         comment on it, or add anything of your own:\n{instruction}"
    );
    let msgs = vec![ChatMsg::text("system", system), ChatMsg::text("user", raw)];
    // thinking off: this is transcription work, not a reasoning task
    let (ids, stops, _) = build_prompt(cfg, tok, &msgs, false, Capabilities::Internal).ok()?;
    let params = GenParams {
        max_new: 1024,
        sample: SampleParams {
            temperature: 0.0, // greedy: the same response formats the same way
            top_p: 1.0,
            top_k: 0,
            rep_penalty: 1.0,
            rep_window: 0,
        },
        stop_strings: stops,
        think_budget: 0,
        think_open: false,
        loop_reps: 4,
        park_end: false,
    };
    let &(target, tname) = targets_for(cfg, mode).first()?;
    let status = internal_status("formatting the result…", on_status, INTERNAL_BUSY_BUDGET_MS);
    let noop_emit = |_: &str| true;
    let stats =
        generate(cfg, tok, &ids, target, tname, &params, &DraftPlan::Plain, &noop_emit, &status)
            .ok()?;
    let out = strip_think(&stats.text).trim().to_string();
    (!out.is_empty()).then_some(out)
}

/// One classifier line into (service, input): "searchweb: rust 1.90 changes".
/// The name must match a routable entry; NO, or anything else, is a no.
fn parse_routed(text: &str, names: &[&str]) -> Option<(String, String)> {
    let body = strip_think(text);
    let line = body.trim();
    let (name, rest) = line.split_once(':')?;
    let name = name.trim().trim_start_matches('-').trim();
    let rest = rest.trim();
    if rest.is_empty() || !names.contains(&name) {
        return None;
    }
    Some((name.to_string(), rest.to_string()))
}

/// The generic pre-pass: config-supplied ROUTE prompts, for turns where the
/// tool loop is not armed - most commonly a model without the trained call
/// format, which this hands the same capabilities. One classifier pass reads
/// the conversation tail and the route lines, picks a service or NONE, runs
/// it through the same executor an armed turn uses (format prompt included),
/// and folds the result into the last user turn the way a routed search
/// always has been. The user's tools switch still governs it: the route
/// prompt is the deployment's, consent is the client's. Failures fold a note
/// and cost the turn nothing.
/// The routing classifier's system text (apply_tool_routes): the fixed
/// instructions plus one line per routable service. None when the turn has
/// no routable service. Shared with warm_prefix, which parks this prompt's
/// system prefix at boot: the classifier pass runs BEFORE the main prefill
/// of every tools-on chat, and cold it read its ~250 tokens for ~20 s on
/// metal0 (2026-09-06) - parked, the pass costs only the conversation tail.
fn router_system(cfg: &AppConfig, creq: &ChatReq, b: &tools::Builtins<'_>) -> Option<String> {
    let tc = cfg.tools.as_ref()?;
    if !creq.tools_on(tc.default_on) {
        return None;
    }
    let routable: Vec<&tools::HttpTool> = tc
        .http
        .iter()
        .filter(|t| t.route.is_some() && t.route_binding().is_some())
        .filter(|t| !t.wants_images() || (b.images_present && !b.images_local))
        .collect();
    if routable.is_empty() {
        return None;
    }
    let mut system = String::from(
        "You are a routing classifier reading a conversation transcript. You never answer \
         the user's message or continue the conversation yourself - you only decide \
         whether handling the last user message needs one of these services, and with \
         what input:\n",
    );
    for t in &routable {
        system.push_str(&format!("- {}: {}\n", t.name, t.route.as_deref().unwrap_or("")));
    }
    system.push_str(
        "\nReply with EXACTLY ONE line and nothing else:\n\
         <service name>: <the input to send it>\nor\nNO",
    );
    Some(system)
}

fn apply_tool_routes(
    cfg: &AppConfig,
    creq: &ChatReq,
    messages: &mut Vec<ChatMsg>,
    tok: &Tok,
    mode: &str,
    image_out: &mut Option<image::GeneratedImage>,
    on_status: &dyn Fn(&str),
) -> Option<SearchMeta> {
    let tc = cfg.tools.as_ref()?;
    if !creq.tools_on(tc.default_on) {
        return None;
    }
    let off = creq.off_groups(cfg);
    let b = builtins_for(cfg, creq, &off);
    let routable: Vec<(usize, &tools::HttpTool)> = tc
        .http
        .iter()
        .enumerate()
        .filter(|(_, t)| t.route.is_some() && t.route_binding().is_some())
        .filter(|(_, t)| !t.wants_images() || (b.images_present && !b.images_local))
        .collect();
    if routable.is_empty() {
        return None;
    }
    let last = messages.iter().rposition(|m| m.role == "user")?;

    // the same classifier shape route_web_search uses, with the offer list
    // written by the config instead of by this file (router_system, shared
    // with the warm-up so this prompt's prefix is parked at boot)
    let system = router_system(cfg, creq, &b)?;
    let mut router_msgs: Vec<ChatMsg> = vec![ChatMsg::text("system", system)];
    let tail: Vec<&ChatMsg> = messages
        .iter()
        .filter(|m| m.role == "user" || m.role == "assistant")
        .rev()
        .take(4)
        .collect();
    for m in tail.into_iter().rev() {
        let mut c = truncate_for_msg_n(&m.content, 1500);
        if !m.images.is_empty() {
            let note = if m.images.len() == 1 {
                "[the user attached an image]".to_string()
            } else {
                format!("[the user attached {} images]", m.images.len())
            };
            c = if c.trim().is_empty() { note } else { format!("{note}\n{c}") };
        }
        router_msgs.push(ChatMsg::text(&m.role, c));
    }
    let (ids, stops, _) = build_prompt(cfg, tok, &router_msgs, false, Capabilities::Internal).ok()?;
    let params = GenParams {
        max_new: 96,
        sample: SampleParams {
            temperature: 0.0,
            top_p: 1.0,
            top_k: 0,
            rep_penalty: 1.0,
            rep_window: 0,
        },
        stop_strings: {
            let mut s = stops;
            s.push("\n".into());
            s
        },
        think_budget: 0,
        think_open: false,
        loop_reps: 4,
        park_end: false,
    };
    let &(target, tname) = targets_for(cfg, mode).first()?;
    let noop_emit = |_: &str| true;
    let status = internal_status("deciding what this needs…", on_status, INTERNAL_BUSY_BUDGET_MS);
    let stats =
        generate(cfg, tok, &ids, target, tname, &params, &DraftPlan::Plain, &noop_emit, &status)
            .ok()?;
    let names: Vec<&str> = routable.iter().map(|(_, t)| t.name.as_str()).collect();
    let (name, input) = parse_routed(&stats.text, &names)?;
    let (i, t) = *routable.iter().find(|(_, t)| t.name == name)?;
    let input = input.to_string();

    on_status(&format!("calling {name}…"));
    let mut argmap = serde_json::Map::new();
    argmap.insert(t.route_binding()?, serde_json::json!(input));
    let args = serde_json::Value::Object(argmap);
    let images: Vec<Vec<u8>> = messages
        .iter()
        .rev()
        .find(|m| !m.images.is_empty())
        .map(|m| m.images.clone())
        .unwrap_or_default();
    let mut r = tools::call_http_entry(tc, i, &args, &images, || now_ms() as u64, on_status);

    // pictures a routed tool consumed leave the prompt, exactly as the
    // vision pre-pass leaves them
    if t.wants_images() {
        for m in messages.iter_mut() {
            if m.images.is_empty() {
                continue;
            }
            let note = if m.images.len() == 1 {
                "[an image the user attached here]"
            } else {
                "[images the user attached here]"
            };
            m.content = if m.content.trim().is_empty() {
                note.to_string()
            } else {
                format!("{note}\n{}", m.content.trim())
            };
            m.images.clear();
        }
    }
    if r.is_error {
        // same contract as a failed search: the model is told, the user is
        // not misled by an answer that LOOKS checked
        messages[last].content = format!(
            "{}\n\n[{name} was attempted for this request but FAILED: {}. Answer from what \
             you have, and say plainly what you could not check.]",
            messages[last].content.trim(),
            r.text
        );
        return None;
    }
    if let Some(instr) = t.format.as_deref() {
        if let Some(f) = format_tool_result(cfg, tok, mode, instr, &r.text, on_status) {
            r.text = f;
        }
    }
    if let Some(img) = r.image.take() {
        messages[last].content = format!(
            "{}\n\n[An image has ALREADY been generated for this request and is displayed \
             to the user directly above your reply. It was made by {name} from: \
             \"{input}\". Do not describe the image in detail - you cannot see it. \
             Acknowledge it briefly and naturally, and offer to adjust it.]",
            messages[last].content.trim()
        );
        *image_out = Some(img);
        return None;
    }
    messages[last].content = format!(
        "[Context from {name}, fetched for this question:]\n{}\n\nQuestion: {}",
        r.text,
        messages[last].content.trim()
    );
    (!r.sources.is_empty()).then(|| SearchMeta {
        provider: name.to_string(),
        sources: std::mem::take(&mut r.sources),
        ms: r.ms,
    })
}

fn finish_search(
    cfg: &AppConfig,
    messages: &mut [ChatMsg],
    last: usize,
    query: String,
    web_mode: WebMode,
    asked_inline: bool,
    on_status: &dyn Fn(&str),
) -> Result<Option<SearchMeta>, String> {
    let scfg = cfg.search_cfg().ok_or("web search is not enabled on this deployment")?;
    let t0 = now_ms();
    let hits = match search::search(scfg, &query) {
        Ok(h) => h,
        // A retrieval that failed must not take the answer down with it - in
        // ANY mode. Auto never asked, so it degrades silently; a turn that DID
        // ask (the switch, /search) gets the model told instead, so the reply
        // says plainly that the web could not be checked rather than the whole
        // request dying on a flaky egress. The real error goes to the log and
        // the /search?q= probe still surfaces it for the operator.
        Err(e) => {
            eprintln!("[eyesoff-ai] web search failed, answering without it: {e}");
            if web_mode != WebMode::Auto || asked_inline {
                on_status("search failed; answering from model knowledge…");
                note_failed_search(messages, last);
            }
            return Ok(None);
        }
    };
    if hits.is_empty() {
        if web_mode != WebMode::Auto || asked_inline {
            on_status("no results; answering from model knowledge…");
            note_failed_search(messages, last);
        }
        return Ok(None);
    }
    let sources = hits.iter().map(|h| (h.title.clone(), h.url.clone())).collect();
    // The question put back to the model is the USER'S, not the router's
    // search query - those differ in auto mode, and answering the query
    // instead of the question is how you get a reply about the wrong thing.
    let question = messages[last].content.trim().to_string();
    messages[last].content = format!(
        "{}\nQuestion: {question}",
        search::render_context(scfg, &query, &hits)
    );
    Ok(Some(SearchMeta {
        provider: scfg.provider.clone(),
        sources,
        ms: now_ms().saturating_sub(t0) as u64,
    }))
}

/// `/search <query>` or `/web <query>` at the head of a message: returns the
/// message with the command removed. Case-insensitive, and the command must
/// be followed by whitespace and something to search for, so a message that
/// merely BEGINS with the word (or asks about "/search" itself) is untouched.
fn strip_image_prefix(content: &str) -> Option<String> {
    strip_cmd_prefix(content, &["/image", "/img", "/draw"])
}

fn strip_search_prefix(content: &str) -> Option<String> {
    strip_cmd_prefix(content, &["/search", "/web"])
}

fn strip_cmd_prefix(content: &str, cmds: &[&str]) -> Option<String> {
    let t = content.trim_start();
    for cmd in cmds {
        // bytes, not a str slice: a message opening with multibyte text
        // ("😀😀…") panics `t[..cmd.len()]`; see find_verdict_prefix
        if t.len() > cmd.len() && t.as_bytes()[..cmd.len()].eq_ignore_ascii_case(cmd.as_bytes()) {
            let rest = &t[cmd.len()..];
            if rest.starts_with(char::is_whitespace) && !rest.trim().is_empty() {
                return Some(rest.trim().to_string());
            }
        }
    }
    None
}

fn search_meta_json(m: &SearchMeta) -> serde_json::Value {
    serde_json::json!({
        "provider": m.provider,
        "ms": m.ms,
        "sources": m.sources.iter()
            .map(|(t, u)| serde_json::json!({ "title": t, "url": u }))
            .collect::<Vec<_>>(),
    })
}

fn read_body(req: &IncomingRequest) -> Result<Vec<u8>, String> {
    let body = req.consume().map_err(|_| "request has no body")?;
    let stream = body.stream().map_err(|_| "cannot read request body")?;
    let mut out = Vec::new();
    loop {
        match stream.blocking_read(64 * 1024) {
            Ok(chunk) => {
                out.extend_from_slice(&chunk);
                if out.len() > MAX_BODY_BYTES {
                    return Err("request body too large".into());
                }
            }
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("body read error: {e:?}")),
        }
    }
    Ok(out)
}

/// Reasoning is per-turn scratch: a replayed assistant turn keeps only what
/// followed its think block, exactly as the qwen3.x templates render history
/// (split on the last `</think>`, strip leading newlines).
fn strip_think(content: &str) -> String {
    match content.rfind("</think>") {
        Some(i) => content[i + "</think>".len()..].trim_start_matches('\n').to_string(),
        None => content.to_string(),
    }
}

/// One run of a prompt: either tokens, or a picture the HOST has to encode.
enum PromptPart {
    Text(Vec<u32>),
    /// raw image file bytes, handed to the host's "image" verb verbatim
    Image(Vec<u8>),
    /// mm33: raw video file bytes, handed to the host's "video" verb, which
    /// samples frames through the projector
    Video(Vec<u8>),
}

/// mm33: one attachment in the order it is rendered into the turn
enum Media {
    Image(Vec<u8>),
    Video(Vec<u8>),
}

/// A prompt ready to feed: its parts in order, plus the flat token stream for
/// everything that IS text. A text-only prompt is exactly what it always was,
/// which is what lets every existing path (speculative decode, the repetition
/// window, the token stats) keep working untouched.
struct Prompt {
    parts: Vec<PromptPart>,
    text_ids: Vec<u32>,
    images: usize,
    /// mm35: token positions where a SHARED prefix of this prompt ends -
    /// the system text, then the end of the system message (the tool block
    /// included) - each verified to be a token-exact prefix of `text_ids`.
    /// Declared to the engine beside the prompt, which parks the state there
    /// as prefill crosses it, so every prompt that starts the same way (every
    /// new chat at this deployment, on the same settings) branches off it.
    marks: Vec<usize>,
}

impl Prompt {
    /// The whole prompt as tokens, or None when a picture is in the way. The
    /// paths that cannot express an image (speculative decode: its position
    /// bookkeeping counts tokens, and an image advances positions by its own
    /// arithmetic) ask for this and fall back to the plain path on None.
    fn text_only(&self) -> Option<&[u32]> {
        (self.images == 0).then_some(self.text_ids.as_slice())
    }

    /// What the engine is told this prompt is (mm34), and the marks inside
    /// it: the whole token stream when it is all text; with a picture in it,
    /// the text BEFORE the first picture. That run is plain text - the system
    /// message and tool block, the turns before - so the engine can branch
    /// it off a standing park and park the system marks as prefill crosses
    /// them, and its plan simply ends where the declaration does: the engine
    /// treats a guest that feeds past it as served, and the picture and what
    /// follows go in as they always did. Without this, every step of a loop
    /// that is looking at a screenshot re-prefilled the whole system prompt
    /// (~1.6k tokens, about a minute on a CPU node) before the picture.
    fn declared(&self) -> Option<(&[u32], &[usize])> {
        if self.images == 0 {
            return Some((self.text_ids.as_slice(), self.marks.as_slice()));
        }
        let Some(PromptPart::Text(head)) = self.parts.first() else { return None };
        // marks are ascending (marks_from); keep those inside the head
        let n = self.marks.iter().take_while(|&&m| m <= head.len()).count();
        (head.len() >= 2).then_some((head.as_slice(), &self.marks[..n]))
    }

}

/// Render + tokenize the conversation; drops oldest turns until it fits.
/// A `system` message in the request overrides the configured default.
/// The returned bool is Rendered::think_open: the prompt force-opened a
/// think block that the caller must re-emit in the visible output.
///
/// IMAGES: an attachment leaves a MEDIA_MARK in its turn's text, the template
/// renders the conversation as usual, and the result is split back apart on
/// those marks. So the model receives its own chat format exactly as it was
/// trained on it, with the pictures sitting where the marks were, and this
/// function needs to know nothing about how any particular VLM wraps an image
/// (the host's projector adds whatever tokens the model expects around it).
/// State the model's ACTUAL capabilities at the end of the system prompt.
///
/// This app has no tool-calling API. Web search is a decision made BEFORE the
/// answer starts (see route_web_search) and the results arrive inside the user's
/// turn, so a model instructed to "call a web search tool" has no way to comply
/// and does the only thing left: it writes something that looks like a tool
/// call. Reported 2026-07-30 as a reply of nothing but
/// `<tool_code>search_tool(query="…")</tool_code>`, which is not a bug in the
/// model so much as an unanswered question about what it can do.
///
/// So the prompt answers it. Appended rather than prepended: a deployment's own
/// system prompt is what sets the assistant's character, and this is a footnote
/// about the machinery, not a competing instruction. Only when the deployment
/// actually has a search leg - a model told about a capability nobody
/// configured would be worse off than one told nothing.
/// What the system prompt tells the model about what it can do this turn.
#[derive(Clone, Copy)]
enum Capabilities<'a> {
    /// this app's own internal passes (router, title, vision query): say
    /// nothing. A pass asked to rate a turn does not need to be told it cannot
    /// browse, and a tools block would invite it to answer with a call.
    Internal,
    /// the answer at a deployment with no tools: the "you cannot call anything"
    /// note, which is what stops a model from writing a fake tool call
    Note,
    /// the answer with a tool registry: the real signatures, the budget the
    /// rules quote, and the stop string that ends generation the moment a
    /// call is complete
    Tools(&'a [tools::Tool], &'a tools::Budget),
    /// the answer with CLIENT-declared tools (the /v1 passthrough), and with
    /// this deployment's own merged in beside them when any are armed. The
    /// block is pre-rendered by the handler (client_system_block for the
    /// client's alone, merged_system_block for both), and the same stop string
    /// arms either way - what differs is only what happens to a completed call,
    /// which the handler decides from the tool's source, not from this variant
    Client(&'a str),
}

fn with_capability_note(cfg: &AppConfig, system: &str) -> String {
    if cfg.search_cfg().is_none() {
        return system.to_string();
    }
    let note = "How this app works, which overrides any instruction to the contrary: you have NO \
tools and cannot call one. You cannot search, browse, run code, or fetch a URL yourself. When a \
turn needs the web, this app decides that BEFORE you are asked and the results are already in the \
user's message under \"Web results\", with numbered sources to cite as [1], [2]. If there are no \
results in the message, none were fetched: answer from your own knowledge and say plainly that it \
is unverified. NEVER write a tool call, a function call, or a code block that pretends to search - \
nothing executes it, and the user sees the fake call instead of an answer.";
    if system.trim().is_empty() {
        return note.to_string();
    }
    format!("{}\n\n{note}", system.trim_end())
}

fn build_prompt(
    cfg: &AppConfig,
    tok: &Tok,
    messages: &[ChatMsg],
    thinking: bool, // the request's switch; only cfg.thinking models act on it
    caps: Capabilities,
) -> Result<(Prompt, Vec<String>, bool), String> {
    let base = system_of(cfg, messages);
    let block_added = matches!(caps, Capabilities::Tools(..) | Capabilities::Client(_));
    let system = match caps {
        Capabilities::Internal => base.clone(),
        Capabilities::Note => with_capability_note(cfg, &base),
        // the tools block REPLACES the note rather than joining it: the note
        // says "you have no tools and cannot call one", which is a lie at a
        // deployment that just handed the model three of them
        Capabilities::Tools(list, budget) => {
            format!("{}{}", base.trim_end(), tools::system_block(list, budget))
        }
        Capabilities::Client(block) => format!("{}{}", base.trim_end(), block),
    };
    // (role, text) per turn, with the turn's images kept alongside by INDEX.
    // Marks are stripped from incoming text FIRST: they are our own private
    // punctuation, and a message that arrived carrying one must not be able to
    // claim an image slot.
    let mut msgs: Vec<(String, String)> = Vec::new();
    let mut turn_images: Vec<&[Vec<u8>]> = Vec::new();
    let mut turn_videos: Vec<&[Vec<u8>]> = Vec::new();
    // mm37: per turn, the ids it is replayed as (Some) or None for its text
    let mut turn_toks: Vec<Option<&[u32]>> = Vec::new();
    for m in messages.iter().filter(|m| m.role == "user" || m.role == "assistant") {
        // mm33: video is opt-in per model (it is priced per frame)
        if !m.videos.is_empty() && !cfg.video {
            return Err("this deployment does not accept video attachments".into());
        }
        for v in &m.videos {
            if v.len() > cfg.max_video_bytes {
                return Err(format!(
                    "video attachment is {} MB; this deployment accepts up to {} MB",
                    v.len() >> 20, cfg.max_video_bytes >> 20
                ));
            }
        }
        // mm37: an answer whose exact ids the client kept is replayed AS them
        // (think block and all): the engine parked that whole turn, so the
        // prompt then extends the park instead of re-reading the answer
        let ids = m.tok.as_deref().filter(|ids| {
            m.role == "assistant" && cfg.template == "chatml" && m.images.is_empty()
                && m.videos.is_empty() && valid_turn_ids(cfg, tok, ids)
        });
        if ids.is_some() {
            msgs.push((m.role.clone(), config::TOK_MARK.to_string()));
            turn_images.push(&m.images);
            turn_videos.push(&m.videos);
            turn_toks.push(ids);
            continue;
        }
        let content = if cfg.thinking && m.role == "assistant" {
            strip_think(&m.content)
        } else {
            m.content.clone()
        };
        let mut content = strip_marks(&content);
        // Pictures lead the turn, then the words about them. An image-only
        // turn still gets a sentence: a bare image with no instruction is
        // out of distribution for chat-tuned VLMs, and "describe it" is
        // what a user who typed nothing meant.
        if !m.images.is_empty() || !m.videos.is_empty() {
            // videos lead, then pictures, then the words about them
            let marks = config::MEDIA_MARK.repeat(m.videos.len() + m.images.len());
            content = if content.trim().is_empty() {
                let what = if m.videos.is_empty() { "image" } else { "video" };
                format!("{marks}\nDescribe this {what} in detail.")
            } else {
                format!("{marks}\n{content}")
            };
        }
        msgs.push((m.role.clone(), content));
        turn_images.push(&m.images);
        turn_videos.push(&m.videos);
        turn_toks.push(None);
    }
    if msgs.is_empty() {
        return Err("no user/assistant messages".into());
    }
    let think = if !cfg.thinking {
        config::ThinkTurn::Plain
    } else if thinking {
        config::ThinkTurn::Open
    } else {
        config::ThinkTurn::Closed
    };
    loop {
        let rendered = config::render_template(&cfg.template, &system, &msgs, think)?;
        // The picture bytes are cloned ONCE, for the render that actually
        // fits: a trim round that is about to be thrown away has no business
        // copying several megabytes to find that out.
        let images: usize = turn_images.iter().map(|im| im.len()).sum();
        let videos: usize = turn_videos.iter().map(|v| v.len()).sum();
        let spliced: Vec<&[u32]> = turn_toks.iter().flatten().copied().collect();
        let total = tokens_of(tok, &rendered.prompt)?
            + spliced.iter().map(|ids| ids.len()).sum::<usize>()
            + images * cfg.image_tokens
            + videos * cfg.video_frames * cfg.image_tokens;
        if total <= cfg.max_prompt_tokens || msgs.len() <= 1 {
            if total > cfg.max_prompt_tokens {
                return Err(format!(
                    "message too long: {total} tokens (limit {}){}",
                    cfg.max_prompt_tokens,
                    if images > 0 {
                        format!(" - {images} image(s) are budgeted at {} tokens each",
                                cfg.image_tokens)
                    } else {
                        String::new()
                    }
                ));
            }
            // media in render order: each turn's videos, then its images
            let media: Vec<Media> = turn_videos.iter().zip(turn_images.iter())
                .flat_map(|(vs, ims)| vs.iter().cloned().map(Media::Video)
                    .chain(ims.iter().cloned().map(Media::Image)))
                .collect();
            let mut prompt = split_rendered(tok, &rendered.prompt, media, &spliced)?;
            // the shared prefixes worth parking (mm35): the system text on
            // its own when a tool block follows it (every settings
            // combination shares that much), and the whole system message.
            // chatml only - the boundaries below are its markers. A prompt
            // with media gets them too: what the engine is told about it is
            // the text before its first picture (Prompt::declared), and the
            // system message is always in that text.
            if cfg.template == "chatml" {
                let mut cands = Vec::new();
                if block_added {
                    cands.push(tok.encode_ids(
                        &format!("<|im_start|>system\n{}", base.trim_end()), true)?);
                }
                if let Capabilities::Tools(list, budget) = caps {
                    cands.push(tok.encode_ids(&format!("<|im_start|>system\n{}{}",
                        base.trim_end(), tools::system_block_prefix(list, budget)), true)?);
                }
                cands.push(tok.encode_ids(
                    &format!("<|im_start|>system\n{system}<|im_end|>\n"), true)?);
                prompt.marks = marks_from(&prompt.text_ids, &cands);
            }
            let mut stops = rendered.stop_strings;
            // A completed call is the end of the turn: stopping here saves the
            // model from narrating past its own call, and the parser accepts
            // the unterminated form the stop string leaves behind.
            if matches!(caps, Capabilities::Tools(..) | Capabilities::Client(_)) {
                stops.push("</tool_call>".into());
            }
            return Ok((prompt, stops, rendered.think_open));
        }
        msgs.remove(0); // drop the oldest turn and retry
        turn_images.remove(0); // ...and the pictures that were part of it
        turn_videos.remove(0);
        turn_toks.remove(0);
    }
}

/// How many tokens a rendered prompt costs, media marks excluded (they are
/// punctuation for the splitter, not text for the model).
fn tokens_of(tok: &Tok, rendered: &str) -> Result<usize, String> {
    let text = rendered.replace(config::MEDIA_MARK, "").replace(config::TOK_MARK, "");
    Ok(tok.encode_ids(text.as_str(), true)?.len())
}

/// Cut the rendered prompt at its media marks and tokenize the text between
/// them. Only the FIRST run gets the tokenizer's special-token treatment, the
/// same as a whole prompt would: later runs continue a sequence that already
/// began, so re-adding a BOS at each image would corrupt it.
/// mm37: a TOK_MARK is a replayed turn's ids, spliced in verbatim. The text
/// either side is cut at "<|im_start|>assistant\n" / "<|im_end|>", where the
/// tokenizer splits anyway, so the runs tokenize exactly as the whole prompt
/// of the turn that generated those ids did.
fn split_rendered(
    tok: &Tok,
    rendered: &str,
    media: Vec<Media>,
    spliced: &[&[u32]],
) -> Result<Prompt, String> {
    let marks = rendered.matches(config::MEDIA_MARK).count();
    if marks != media.len() {
        return Err(format!("prompt has {marks} media slots but {} attachments", media.len()));
    }
    if rendered.matches(config::TOK_MARK).count() != spliced.len() {
        return Err("prompt has a replayed-turn slot without its ids".into());
    }
    let mut parts: Vec<PromptPart> = Vec::with_capacity(2 * (marks + spliced.len()) + 1);
    let mut text_ids = Vec::new();
    let mut imgs = media.into_iter();
    let mut turns = spliced.iter();
    let text = |parts: &mut Vec<PromptPart>, text_ids: &mut Vec<u32>, ids: &[u32]| {
        if ids.is_empty() {
            return;
        }
        text_ids.extend_from_slice(ids);
        // adjacent text runs (a spliced turn between two) feed as one
        if let Some(PromptPart::Text(prev)) = parts.last_mut() {
            prev.extend_from_slice(ids);
        } else {
            parts.push(PromptPart::Text(ids.to_vec()));
        }
    };
    let mut rest = rendered;
    let mut run = 0usize;
    loop {
        let next = [config::MEDIA_MARK, config::TOK_MARK]
            .iter()
            .filter_map(|m| rest.find(m).map(|i| (i, *m)))
            .min_by_key(|(i, _)| *i);
        let (cut, mark) = match next {
            Some((i, m)) => (i, Some(m)),
            None => (rest.len(), None),
        };
        let chunk = &rest[..cut];
        if !chunk.is_empty() {
            let ids = tok.encode_ids(chunk, run == 0)?;
            text(&mut parts, &mut text_ids, &ids);
        }
        run += 1;
        match mark {
            None => break,
            Some(m) if m == config::MEDIA_MARK => {
                parts.push(match imgs.next() {
                    Some(Media::Image(b)) => PromptPart::Image(b),
                    Some(Media::Video(b)) => PromptPart::Video(b),
                    None => return Err("media slot without an attachment".into()),
                });
            }
            Some(_) => {
                let ids = turns.next().ok_or("replayed-turn slot without its ids")?;
                text(&mut parts, &mut text_ids, ids);
            }
        }
        rest = &rest[cut + mark.map_or(0, |m| m.len())..];
    }
    // `images` is the MEDIA count: every path that asks text_only() cares
    // whether anything non-text sits in the prompt, not which kind
    let images = parts.iter().filter(|p| matches!(p, PromptPart::Image(_) | PromptPart::Video(_))).count();
    Ok(Prompt { parts, text_ids, images, marks: Vec::new() })
}

/// The boundary marks a prompt can declare (see Prompt::marks): each
/// candidate prefix's own tokenization, kept only where it is a token-exact
/// prefix of the whole prompt - a join that the tokenizer merges across
/// (a newline that fused with what follows) disqualifies that mark rather
/// than parking a state no later prompt could match. Ascending, deduped,
/// nothing shorter than the engine's minimum worth a slot.
fn marks_from(text_ids: &[u32], candidates: &[Vec<u32>]) -> Vec<usize> {
    let mut out: Vec<usize> = candidates
        .iter()
        .filter(|c| c.len() >= 64 && text_ids.starts_with(c))
        .map(|c| c.len())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}


/// Remove media marks from text that came from outside.
fn strip_marks(s: &str) -> String {
    if s.contains(config::MEDIA_MARK) || s.contains(config::TOK_MARK) {
        return s.replace(config::MEDIA_MARK, "").replace(config::TOK_MARK, "");
    }
    s.to_string()
}

/// The reasoning rating for this turn, and the pass that produces one when the
/// web router did not already run. Returns None when the deployment has not
/// configured effort scaling, when the turn opens no reasoning block, or when
/// the model declines to rate it - each of which leaves the flat think_budget
/// in charge, which is the behaviour every deployment had before this existed.
fn resolve_effort(
    cfg: &AppConfig,
    tok: &Tok,
    messages: &[ChatMsg],
    mode: &str,
    think_open: bool,
    from_router: Option<Effort>,
    on_status: &dyn Fn(&str),
) -> Option<Effort> {
    if cfg.effort.is_none() || !think_open {
        return None;
    }
    if from_router.is_some() {
        return from_router; // already paid for, in the router's own pass
    }
    on_status("sizing the reasoning budget…");
    route_web_search(
        cfg,
        tok,
        messages,
        mode,
        RouterAsk { search: false, image: false, effort: true },
        on_status,
    )
    .effort
}

/// `think_open` is build_prompt's: the think budget only arms on a turn whose
/// prompt actually force-opened a reasoning block, which is what makes it
/// inert for non-thinking models and for enable_thinking=false turns.
///
/// `effort` is the turn's rating, when the deployment scales the budget by it.
fn gen_params(
    cfg: &AppConfig,
    creq: &ChatReq,
    extra_stops: Vec<String>,
    think_open: bool,
    effort: Option<Effort>,
) -> GenParams {
    let mut stops = extra_stops;
    match &creq.stop {
        Some(serde_json::Value::String(s)) if !s.is_empty() => stops.push(s.clone()),
        Some(serde_json::Value::Array(a)) => {
            for v in a.iter().take(4) {
                if let Some(s) = v.as_str() {
                    stops.push(s.to_string());
                }
            }
        }
        _ => {}
    }
    GenParams {
        max_new: creq
            .max_tokens
            .or(creq.max_completion_tokens)
            .unwrap_or(cfg.default_max_new)
            .min(cfg.max_new_cap)
            .max(1),
        sample: SampleParams {
            temperature: creq.temperature.unwrap_or(cfg.temperature).clamp(0.0, 2.0),
            top_p: creq.top_p.unwrap_or(cfg.top_p).clamp(0.05, 1.0),
            top_k: creq.top_k.unwrap_or(cfg.top_k),
            rep_penalty: cfg.rep_penalty,
            rep_window: cfg.rep_window,
        },
        stop_strings: stops,
        think_budget: match effort {
            Some(e) => e.budget(cfg),
            None => cfg.think_budget,
        },
        think_open,
        loop_reps: cfg.repeat_guard,
        park_end: false,
    }
}

fn targets_for(cfg: &AppConfig, mode: &str) -> Vec<(ExecutionTarget, &'static str)> {
    // the engine outside the guest picks its own devices; one attempt, named for what it is
    if cfg.backend == "upstream" {
        return vec![(ExecutionTarget::Gpu, "the engine outside the enclave")];
    }
    // ggml ignores the execution target entirely (the model is host-preloaded,
    // device offload is the node env's call), so auto mode's CPU retry would
    // just repeat the SAME failed attempt relabeled "cpu:" — the misleading
    // "cpu: llama.cpp context allocation failed…" users saw live 2026-07-24.
    // One attempt, honestly labeled - and the LABEL follows the deployment:
    // with no GPU share there is nothing to offload to, so the host runs the
    // graph on CPU and saying "gpu" would be a lie in the status line.
    if cfg.backend == "ggml" {
        let label = if gpu_present() == Some(false) { "cpu" } else { "gpu" };
        return vec![(ExecutionTarget::Gpu, label)];
    }
    match mode {
        "cpu" => vec![(ExecutionTarget::Cpu, "cpu")],
        "gpu" => vec![(ExecutionTarget::Gpu, "gpu")],
        _ => vec![(ExecutionTarget::Gpu, "gpu"), (ExecutionTarget::Cpu, "cpu")],
    }
}

fn respond_bytes(out: ResponseOutparam, status: u16, ctype: &str, body_bytes: &[u8]) {
    respond_with_cache(out, status, ctype, body_bytes, None)
}

/// A JSON answer whose work outlasts the proxy's idle cut (180 s): the
/// headers go out at once, a space is written while the work runs (JSON
/// parsers skip leading whitespace, so the document that follows is read
/// as if it had come alone), and the document closes the body. The status
/// is 200 by construction - a caller that may still fail must say so in the
/// document (`ok: false`), which is what /warmup's readers look at anyway.
struct JsonStream {
    body: OutgoingBody,
    stream: OutputStream,
    progress: bool,
}

fn open_json(out: ResponseOutparam, progress: bool) -> JsonStream {
    let headers = Fields::new();
    let ctype = if progress { "application/x-ndjson" } else { "application/json" };
    let _ = headers.set(&"content-type".to_string(), &[ctype.as_bytes().to_vec()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(200);
    let body = resp.body().unwrap();
    ResponseOutparam::set(out, Ok(resp));
    let stream = body.write().unwrap();
    watch_client(&stream);
    JsonStream { body, stream, progress }
}

impl JsonStream {
    /// Opt-in progress for the GUI; legacy callers still receive plain JSON.
    /// Both forms stop work once the reader is gone.
    fn tick(&self, status: &str) -> bool {
        let bytes = warmup_frame(self.progress, status, None);
        self.stream.blocking_write_and_flush(bytes.as_bytes()).is_ok()
    }

    fn finish(self, v: &serde_json::Value) {
        let bytes = warmup_frame(self.progress, "", Some(v));
        for chunk in bytes.as_bytes().chunks(4000) {
            if self.stream.blocking_write_and_flush(chunk).is_err() {
                break;
            }
        }
        drop(self.stream);
        let _ = OutgoingBody::finish(self.body, None);
    }
}

fn warmup_frame(progress: bool, status: &str, result: Option<&serde_json::Value>) -> String {
    match (progress, result) {
        (false, None) => " ".into(),
        (false, Some(v)) => v.to_string(),
        (true, None) => format!("{}\n", serde_json::json!({ "status": status })),
        (true, Some(v)) => format!("{}\n", serde_json::json!({ "result": v })),
    }
}

#[cfg(test)]
mod warm_caller_tests {
    use super::*;

    #[test]
    fn unsigned_warmup_lists_as_signed_in_only_where_sign_in_is_required() {
        let required = serde_json::json!({ "sso": { "signer": "0x3394b4d24250F1657cB547975e77117454b3Cc6D",
            "audience": "0x9eb4e60063aa079cebed355f96b2d049457ae77bdbcd49086040282e1e4b871c", "required": true } });
        let optional = serde_json::json!({ "sso": { "signer": "0x3394b4d24250F1657cB547975e77117454b3Cc6D",
            "audience": "0x9eb4e60063aa079cebed355f96b2d049457ae77bdbcd49086040282e1e4b871c", "required": false } });
        assert_eq!(warm_caller(&required, None).as_deref(), Some(WARM_LISTING_CALLER));
        assert_eq!(warm_caller(&optional, None), None, "an open deployment's boot warm-up stays anonymous");
        assert_eq!(warm_caller(&serde_json::json!({}), None), None, "no sso at all: anonymous");
        assert_eq!(warm_caller(&required, Some("acct_real".into())).as_deref(), Some("acct_real"),
            "a verified caller is never replaced");
        // the stand-in passes the adapters' identity check (api-mcp-adapter / enclave-cron canonical_sub)
        assert!(WARM_LISTING_CALLER.len() == 42 && WARM_LISTING_CALLER[2..].chars().all(|c| c == '0'));
    }
}

#[cfg(test)]
mod warmup_stream_tests {
    use super::*;

    #[test]
    fn legacy_warmup_remains_one_json_document() {
        let result = serde_json::json!({ "ok": true, "prefix": { "parked": false } });
        let wire = warmup_frame(false, "preparing", None) + &warmup_frame(false, "", Some(&result));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&wire).unwrap(), result);
    }

    #[test]
    fn progress_and_completion_are_independent_json_lines() {
        let status = "prefilling 4 of 100 prompt tokens\n\"quoted\"";
        let result = serde_json::json!({ "ok": true, "prefix": { "parked": true } });
        let wire = warmup_frame(true, status, None) + &warmup_frame(true, "", Some(&result));
        let lines: Vec<serde_json::Value> = wire.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["status"], status);
        assert_eq!(lines[1]["result"], result);
    }
}

/// Static assets get a long immutable cache: the font never changes within a
/// published version, and a redeploy serves from a new origin anyway.
fn respond_asset(out: ResponseOutparam, ctype: &str, body_bytes: &[u8]) {
    respond_with_cache(out, 200, ctype, body_bytes, Some("public, max-age=31536000, immutable"))
}

/// Public, cross-origin-readable JSON. The attestation document and the
/// /.well-known files exist for OTHER parties' verifiers - the mobile shell's
/// bundled splash, Google/Apple link validators, anyone's monitor - so they
/// carry an open CORS header; no-cache because both are how a stable custom
/// domain announces its CURRENT state.
fn respond_public_json(out: ResponseOutparam, status: u16, body_bytes: &[u8]) {
    respond_full(out, status, "application/json", body_bytes, Some("no-cache"), true)
}

fn respond_with_cache(
    out: ResponseOutparam,
    status: u16,
    ctype: &str,
    body_bytes: &[u8],
    cache: Option<&str>,
) {
    respond_full(out, status, ctype, body_bytes, cache, false)
}

fn respond_full(
    out: ResponseOutparam,
    status: u16,
    ctype: &str,
    body_bytes: &[u8],
    cache: Option<&str>,
    cors: bool,
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[ctype.as_bytes().to_vec()]);
    if let Some(c) = cache {
        let _ = headers.set(&"cache-control".to_string(), &[c.as_bytes().to_vec()]);
    }
    if cors {
        let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    }
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let body = resp.body().unwrap();
    ResponseOutparam::set(out, Ok(resp));
    let stream = body.write().unwrap();
    // the platform caps a single body write at 4096 bytes
    for chunk in body_bytes.chunks(4000) {
        if stream.blocking_write_and_flush(chunk).is_err() {
            break;
        }
    }
    drop(stream);
    let _ = OutgoingBody::finish(body, None);
}

/// Machine-readable conditions ggml_load_err() tags inside its messages (as
/// "[code] "); json_err lifts the tag into `error.code` so the playground can
/// render the right state instead of pattern-matching prose.
const ERR_CODES: &[&str] = &[
    "model_not_loaded", "host_load_failed", "volume_not_attached", "sessions_busy",
    // vision: the first three are the user's to fix (wrong model, too many,
    // too big), the rest describe the deployment or its node
    "no_vision", "too_many_images", "image_too_large", "vision_unsupported",
    "vision_unavailable", "image_undecodable", "image_too_wide",
    // sign-in gate: the playground opens its sign-in dialog on this one
    "sso_required",
    // one message over max_message_tokens: the user's to shorten
    "message_too_long",
];

/// Drop the "[code] " marker from a message bound for a payload without a
/// code field of its own (the chat stream / SSE error lines).
fn strip_code(msg: &str) -> String {
    let mut m = msg.to_string();
    for c in ERR_CODES {
        m = m.replacen(&format!("[{c}] "), "", 1);
    }
    m
}

fn json_err(out: ResponseOutparam, status: u16, msg: &str) {
    let code = ERR_CODES.iter().copied().find(|c| msg.contains(&format!("[{c}] ")));
    let msg = strip_code(msg);
    let mut err = serde_json::json!({ "message": msg, "type": "invalid_request_error" });
    if let Some(c) = code {
        err["code"] = serde_json::json!(c);
    }
    respond_bytes(
        out,
        status,
        "application/json",
        serde_json::json!({ "error": err }).to_string().as_bytes(),
    );
}

/// The request's bearer credential: `Authorization: Bearer <v>`, or the
/// same value as `x-api-key: <v>` (see below for why both spellings exist).
fn bearer_token(req: &IncomingRequest) -> Option<String> {
    let headers = req.headers();
    for v in headers.get(&"authorization".to_string()) {
        if let Ok(s) = String::from_utf8(v) {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                return Some(tok.trim().to_string());
            }
        }
    }
    // The fleet's inbound TLS proxy has been observed EATING Authorization
    // (proven on e64f7cba, 2026-08-17: correct Bearer answered 401 while the
    // same value as X-Api-Key answered 200), so the same credential - api_key
    // or sign-in token - is taken from x-api-key too. The playground sends
    // both spellings; a client may send either.
    for v in headers.get(&"x-api-key".to_string()) {
        if let Ok(s) = String::from_utf8(v) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Bearer check for /v1/*: the deployment's api_key, a platform sign-in
/// token when `sso` is configured, or a derived personal key when
/// `api_key_seed` is - one API, any of the three credentials. Neither gate
/// configured = open (gate with a private deployment instead when that is the
/// intent), and sso with required=false leaves /v1 open too: optional sign-in
/// exists to name the visitor, not to close the API on everyone else.
fn authorized(cfg: &AppConfig, req: &IncomingRequest) -> bool {
    let tok = bearer_token(req);
    if let (Some(key), Some(t)) = (&cfg.api_key, &tok) {
        if t == key {
            return true;
        }
    }
    if let (Some(s), Some(t)) = (&cfg.sso, &tok) {
        if sso::verify(s, t, (now_ms() / 1000) as u64).is_ok() {
            return true;
        }
    }
    if let (Some(seed), Some(t)) = (cfg.key_seed(), &tok) {
        if apikey::verify(seed, t).is_ok() {
            return true;
        }
    }
    cfg.api_key.is_none() && !cfg.sso.as_ref().map_or(false, |s| s.required)
}

/// The account behind a request's credential, when the credential names
/// one: a sign-in token's `sub`, or the `sub` a derived API key was minted
/// for. The deployment's static api_key names nobody. Read from the headers
/// (so it must run before the body is consumed) and handed to the tool
/// registry, where an http entry may ask for it as `$user`.
fn caller_identity(cfg: &AppConfig, req: &IncomingRequest) -> Option<String> {
    let tok = bearer_token(req)?;
    if let Some(s) = &cfg.sso {
        if let Ok(c) = sso::verify(s, &tok, (now_ms() / 1000) as u64) {
            return Some(c.sub);
        }
    }
    if let Some(seed) = cfg.key_seed() {
        if let Ok(sub) = apikey::verify(seed, &tok) {
            return Some(sub);
        }
    }
    None
}

/// The chat's Enclave session, from the x-enclave-session header (see
/// session.rs). Read from the headers like the caller, so before the body.
/// Only a SIGNED-IN request may bring one: the session acts for a wallet,
/// and an anonymous turn is nobody's to act for. A header that is refused
/// or malformed is treated as no session at all, and the log line says why
/// in words - never the value, which carries the private key.
fn chat_session(req: &IncomingRequest, caller: Option<&str>) -> Option<session::ChatSession> {
    let raw = req
        .headers()
        .get(&session::HEADER.to_string())
        .into_iter()
        .find_map(|v| String::from_utf8(v).ok().filter(|s| !s.trim().is_empty()));
    session::accept(raw.as_deref(), caller.is_some()).unwrap_or_else(|e| {
        eprintln!("[eyesoff-ai] {} ignored: {e}", session::HEADER);
        None
    })
}

/// POST /v1/keys - hand a signed-in user their derived API key. The identity
/// comes from a verified sign-in token, never from the request body: whoever
/// can sign in as an account is exactly who may hold its key. Deterministic
/// (see apikey.rs), so this is as much "show me my key" as "make me one",
/// and calling it twice is harmless.
fn handle_keys(raw: &serde_json::Value, req: IncomingRequest, out: ResponseOutparam) {
    let base = match config::from_value(raw.clone()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    let Some(seed) = base.key_seed() else {
        return json_err(
            out,
            404,
            "this deployment does not offer derived API keys; its config sets no api_key_seed",
        );
    };
    let Some(sso_cfg) = &base.sso else {
        return json_err(
            out,
            404,
            "derived API keys need sign-in: this deployment's config sets api_key_seed but no sso block, so there is no identity to derive from",
        );
    };
    let Some(tok) = bearer_token(&req) else {
        return json_err(
            out,
            401,
            "[sso_required] sign in with your Enclave account to derive your API key",
        );
    };
    // an EST1 token only: a static api_key names no identity, and a derived
    // key must not mint itself a fresh copy forever - the sign-in, with its
    // expiry, stays the root of this chain
    let claims = match sso::verify(sso_cfg, &tok, (now_ms() / 1000) as u64) {
        Ok(c) => c,
        Err(e) => return json_err(out, 401, &format!("[sso_required] {e}")),
    };
    let Some(key) = apikey::derive(seed, &claims.sub) else {
        // unreachable for any sub sso::verify admits, but never panic on it
        return json_err(out, 500, "sign-in identity has no derivable key");
    };
    let body = serde_json::json!({
        "object": "api_key",
        "key": key,
        "sub": claims.sub,
        // stated in the payload because clients script against this: the same
        // identity always derives the same key, and nothing was stored
        "deterministic": true,
    });
    respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
}

/// The playground's sign-in gate (POST /chat and /title): nothing unless the
/// deployment configured `sso` with `required`, then a valid token or a 401.
/// Runs BEFORE the handler takes the request, because IncomingRequest moves
/// into the body-reading handlers and headers must be read first. Only the
/// generation routes are gated: GET / must serve the page that CARRIES the
/// sign-in button, /models is how that page learns where to send people, and
/// /attestation stays readable because deciding whether to trust this app
/// with a login is exactly when someone verifies it.
fn require_user(raw: &serde_json::Value, req: &IncomingRequest) -> Result<(), String> {
    let Some(cfg) = sso::SsoConfig::from_raw(raw) else { return Ok(()) };
    if !cfg.required {
        return Ok(());
    }
    match bearer_token(req) {
        Some(t) => sso::verify(&cfg, &t, (now_ms() / 1000) as u64)
            .map(|_| ())
            .map_err(|e| format!("[sso_required] {e}")),
        None => Err("[sso_required] this deployment asks you to sign in with your Enclave account".into()),
    }
}

// ------------------------------------------------- legacy /chat (playground) --

/// Name a chat from its opening exchange. Takes the same body shape as /chat
/// (a `messages` array) and reads only the first question and the first reply.
///
/// Open, like /chat and /models: it is the playground naming its own sidebar
/// entry, and it can do nothing a /chat turn could not already do.
///
/// A failure is not an error here - it is a 200 with `title: null`, and the
/// caller keeps whatever placeholder it already showed. Nothing about naming a
/// conversation is worth an error message in front of a user.
fn handle_title(raw: &serde_json::Value, req: IncomingRequest, out: ResponseOutparam) {
    let parsed: Result<ChatReq, String> = read_body(&req)
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("bad JSON: {e}")));
    let creq = match parsed {
        Ok(c) => c,
        Err(e) => return json_err(out, 400, &e),
    };
    let cfg = &match resolve_model(raw, creq.model.as_deref()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    let question = creq
        .messages
        .iter()
        .find(|m| m.role == "user")
        .map(|m| {
            // a picture-only opener still names something
            if m.content.trim().is_empty() && !m.images.is_empty() {
                format!("[{} image(s), no question]", m.images.len())
            } else {
                m.content.clone()
            }
        })
        .unwrap_or_default();
    if question.trim().is_empty() {
        return json_err(out, 400, "no user message to name the chat from");
    }
    let answer = creq
        .messages
        .iter()
        .find(|m| m.role == "assistant")
        .map(|m| m.content.clone())
        .unwrap_or_default();
    let title = make_tok(cfg, "auto", now_ms())
        .ok()
        .and_then(|tok| make_title(cfg, &tok, &question, &answer, "auto"));
    let body = serde_json::json!({ "title": title });
    respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
}

fn handle_chat(raw: &serde_json::Value, req: IncomingRequest, out: ResponseOutparam) {
    let t0 = now_ms();
    // who is asking, from the headers, before the body is taken
    let caller = config::from_value(raw.clone()).ok().and_then(|base| caller_identity(&base, &req));
    let session = chat_session(&req, caller.as_deref());
    let parsed: Result<ChatReq, String> = read_body(&req)
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("bad JSON: {e}")));
    let mut creq = match parsed {
        Ok(c) => c,
        Err(e) => return json_err(out, 400, &e),
    };
    creq.caller = caller;
    creq.session = session;
    let t1 = init_note("body", t0);
    let cfg = &match resolve_model(raw, creq.model.as_deref()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    // Attachments are vetted BEFORE the stream opens: this is the one class of
    // failure where a plain HTTP status is better than an error event, because
    // the client can then keep the picture and let the user pick another model
    // rather than treating it as a failed turn.
    if let Err(e) = check_images(raw, cfg, &creq.messages) {
        return json_err(out, 400, &e);
    }
    if let Err(e) = resolve_video_links(cfg, &mut creq.messages) {
        return json_err(out, 400, &e);
    }
    if let Err(e) = check_videos(raw, cfg, &creq.messages) {
        return json_err(out, 400, &e);
    }
    // The SSE stream opens BEFORE the search leg, because in auto mode that
    // leg can run a router generation and then a provider round trip - several
    // seconds in which a silent "Preparing…" is all the user would see. With
    // the stream open first, each step narrates itself, which is the whole
    // difference between "thinking about it" and "apparently hung". The cost
    // is that failures here are error EVENTS rather than HTTP status codes;
    // the playground renders both the same way, and /v1 keeps the status codes.
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"text/event-stream".to_vec()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    let resp = OutgoingResponse::new(headers);
    let body = resp.body().unwrap();
    ResponseOutparam::set(out, Ok(resp));
    let stream = body.write().unwrap();
    watch_client(&stream);
    let send = |v: serde_json::Value| -> bool {
        let msg = format!("data: {v}\n\n");
        for chunk in msg.as_bytes().chunks(4000) {
            if stream.blocking_write_and_flush(chunk).is_err() {
                note_client_gone();
                return false;
            }
        }
        true
    };

    // The host tokenizer opens the engine and may cold-load the model.
    // Flush a response before that call so the relay's header timeout cannot
    // turn a healthy, slow initialization into a 502 and a duplicate retry.
    if !send(serde_json::json!({ "status": "preparing the model…" })) {
        drop(stream);
        let _ = OutgoingBody::finish(body, None);
        return;
    }
    let tok = match make_tok(cfg, "auto", t1) {
        Ok(t) => t,
        Err(e) => {
            let _ = send(serde_json::json!({ "error": strip_code(&e) }));
            drop(stream);
            let _ = OutgoingBody::finish(body, None);
            return;
        }
    };
    if let Err(e) = check_message_tokens(cfg, &tok, &creq.messages) {
        let _ = send(serde_json::json!({ "error": strip_code(&e) }));
        drop(stream);
        let _ = OutgoingBody::finish(body, None);
        return;
    }

    let mode = creq.target.as_deref().unwrap_or("auto");

    // --- web search leg, narrated ---
    let mut messages = creq.messages.clone();
    let mut generated_image: Option<image::GeneratedImage> = None;
    let status_cb = |s: &str| {
        let _ = send(serde_json::json!({ "status": s }));
    };
    // Effort scaling, when the deployment configured it: the rating comes out
    // of the router pass below if that runs, and from its own short pass later
    // if it does not. `want_effort` gates BOTH, so a deployment without the
    // block pays for neither.
    let mut router_effort: Option<Effort> = None;
    let want_effort = cfg.effort.is_some() && cfg.thinking && creq.thinking();
    // --- tools, resolved FIRST. Two reasons for the order: the schemas have to
    // be in the prompt, and a deployment that gave the model a web_search tool
    // must stop the router deciding about search, or the turn pays for a
    // provider round trip the model never asked for and then gets the tool too.
    let formatter = |instr: &str, raw: &str| format_tool_result(cfg, &tok, mode, instr, raw, &status_cb);
    let (ref draft_cfg, draft_note) = resolve_request_draft(raw, cfg, &creq);
    // Subagents run through this same leg: every event a child makes is one
    // of this stream's own events, carrying the agent's id, so the client
    // files it under the right card and the bytes keep the stream alive.
    let event = |kind: &str, v: serde_json::Value| {
        let mut m = serde_json::Map::new();
        m.insert(kind.to_string(), v);
        send(serde_json::Value::Object(m))
    };
    let agent_status = |s: &str| send(serde_json::json!({ "status": s }));
    let off = creq.off_groups(cfg);
    let agent_env = AgentEnv {
        cfg,
        tok: &tok,
        creq: &creq,
        mode,
        draft: draft_cfg,
        builtins: builtins_for(cfg, &creq, &off),
        system: system_of(cfg, &creq.messages),
        status: &agent_status,
        formatter: &formatter,
        event: &event,
    };
    let spawn = |s: AgentSpawn| run_agent(&agent_env, s);
    let mut tl = tools_enabled(cfg, &creq)
        .map(|tc| ToolLoop::open(tc, builtins_for(cfg, &creq, &off), tc.budget(creq.loop_.as_ref()), &status_cb, &formatter, Some(&spawn)));
    if let Some(t) = &tl {
        for n in &t.reg.notes {
            let _ = send(serde_json::json!({ "notice": format!("tools: {n}") }));
        }
    }
    if tl.as_ref().is_some_and(|t| !t.armed()) {
        tl = None;
    }
    let model_searches = tl.as_ref().is_some_and(|t| t.owns_search());
    let model_images = tl.as_ref().is_some_and(|t| t.owns_image());
    let search_meta = match apply_web_search(
        cfg,
        &creq,
        &mut messages,
        &tok,
        mode,
        &mut generated_image,
        &mut router_effort,
        want_effort,
        model_searches,
        model_images,
        &status_cb,
    ) {
        Ok(m) => m,
        Err(e) => {
            let _ = send(serde_json::json!({ "error": format!("{e}") }));
            drop(stream);
            let _ = OutgoingBody::finish(body, None);
            return;
        }
    };
    // tell the client what was read so the sources can be shown while the
    // model is still working through them
    if let Some(m) = &search_meta {
        let _ = send(serde_json::json!({ "search": search_meta_json(m) }));
    }
    // --- vision leg, narrated. AFTER the search leg so a "/search ..." prefix
    // is still at the head of the message where strip_search_prefix looks for
    // it; the report is prepended to whatever that leg left behind. When the
    // MODEL holds view_image the pre-pass stands down: the pictures leave the
    // prompt and wait for the tool instead.
    let vision_meta = if tl.as_mut().is_some_and(|t| {
            t.prepare_images(cfg, creq.model.as_deref(), &mut messages)
        }) {
        None
    } else {
        match apply_vision(cfg, &creq, &mut messages, &tok, mode, &status_cb) {
            Ok(m) => m,
            Err(e) => {
                let _ = send(serde_json::json!({ "error": format!("{e}") }));
                drop(stream);
                let _ = OutgoingBody::finish(body, None);
                return;
            }
        }
    };
    if let Some(m) = &vision_meta {
        let _ = send(serde_json::json!({ "vision": vision_meta_json(m) }));
    }
    // the generic route pre-pass, for turns where the tool loop is not armed:
    // config-supplied ROUTE prompts pick a service, its result folds in like
    // a routed search, and its sources ride the same event
    let route_meta = if tl.is_none() {
        apply_tool_routes(cfg, &creq, &mut messages, &tok, mode, &mut generated_image, &status_cb)
    } else {
        None
    };
    if let Some(m) = &route_meta {
        let _ = send(serde_json::json!({ "search": search_meta_json(m) }));
    }
    // the image lands BEFORE the reply, so it is on screen while the model
    // writes its sentence about it
    if let Some(img) = &generated_image {
        let _ = send(serde_json::json!({
            "image": {
                "data_uri": img.data_uri(),
                "prompt": img.prompt,
                "model": img.model,
                "seed": img.seed,
                "ms": img.ms,
            }
        }));
    }
    if let Some(n) = &draft_note {
        let _ = send(serde_json::json!({ "status": format!("speculative decode off: {n}") }));
    }
    // One retry in hand for a fabricated tool call: a model told to "call a
    // search tool" can write one anyway, and this app has no tool to call. If
    // the turn is allowed to reach the web, the search it asked for is run for
    // real and the answer regenerates from the results. Only with the user's
    // web switch on: a fake tool call is not consent to send their question to
    // a provider. See fabricated_tool_query.
    // Two remedies, each usable once: fetch what it asked for, and then, if
    // it writes ANOTHER call with the results already in front of it, tell it
    // plainly that there are no tools. A prompt emphatic enough to keep
    // faking calls is the user's to fix; two passes is where this app stops.
    let (mut tool_searched, mut tool_nudged) = (false, false);
    let may_search = cfg.search_cfg().is_some() && creq.web_mode(cfg.search_cfg().is_some_and(|sc| sc.default_on)) != WebMode::Off;
    let last_user = messages.iter().rposition(|m| m.role == "user");
    let mut last_err = String::new();
    let mut ok = false;
    // mm37: generation legs this turn took (a tool step or a search rerun
    // adds one); only a one-leg answer is handed back as its ids
    let mut legs = 0usize;
    'answer: loop {
        legs += 1;
        let caps = match &tl {
            Some(t) => Capabilities::Tools(t.tools(), &t.budget),
            None => Capabilities::Note,
        };
        let (prompt_ids, stops, think_open) = match build_prompt(cfg, &tok, &messages, creq.thinking(), caps) {
            Ok(v) => v,
            Err(e) => {
                let _ = send(serde_json::json!({ "error": e }));
                drop(stream);
                let _ = OutgoingBody::finish(body, None);
                return;
            }
        };
        if let Some(t) = tl.as_mut() {
            t.note_prompt(prompt_cost(&prompt_ids, cfg), kv_pool(), cfg.max_prompt_tokens);
        }
        let effort = resolve_effort(cfg, &tok, &messages, mode, think_open, router_effort, &status_cb);
        let mut params = gen_params(cfg, &creq, stops, think_open, effort);
        // the page keeps this turn's answer as ids (mm37): park its end
        params.park_end = true;
        // free the encode slot ONLY when nothing can re-enter this loop: a
        // tool call (or the tools-less search remedy) appends messages and
        // rebuilds the prompt, which must re-encode - a dropped host-tokenizer
        // session made that a hard error ("encode requested after the prompt
        // phase", live 2026-08-04). Holding it costs one extra session slot
        // for the request's lifetime; tools deployments run MAX_SESSIONS >= 2.
        // a tool call or the search remedy that rebuilds the prompt re-encodes through a session opened again on
        // demand (Tok::encode_ids), so the encode session is handed to the generation in every case
        tok.drop_enc(); // prompt building is over; the generation takes this session
        for (i, (target, tname)) in targets_for(cfg, mode).iter().enumerate() {
            if i > 0 && !send(serde_json::json!({ "notice": format!("gpu failed ({last_err}); retrying on cpu") })) {
                break;
            }
            // the prompt force-opened the think block; re-emit the tag ahead of
            // the first real delta so the client sees a complete block. Lazy,
            // per attempt: a retry notice resets the client's reply buffer, and
            // an attempt that dies before producing output must not leak a tag.
            let opened = std::cell::Cell::new(!think_open);
            // a call is held back rather than shown and then retracted
            let gate = std::cell::RefCell::new(CallGate::new(tl.is_some(), think_open));
            // when the last byte reached the client: a held call writes
            // nothing while the model composes it, and the proxy cuts a
            // stream silent for 180 s (see STREAM_TICK_MS)
            let last_tx = std::cell::Cell::new(now_ms());
            let emit = |delta: &str| {
                let Some(out) = gate.borrow_mut().push(delta) else {
                    // the gate is holding a call: nothing legible can go out
                    // yet, but the reader may have left (the stop button),
                    // and the connection still has to prove it is alive
                    if client_gone() {
                        return false;
                    }
                    if now_ms().saturating_sub(last_tx.get()) < STREAM_TICK_MS {
                        return true;
                    }
                    last_tx.set(now_ms());
                    return send(serde_json::json!({ "status": "writing a tool call…" }));
                };
                if !opened.replace(true) && !send(serde_json::json!({ "delta": "<think>\n" })) {
                    return false;
                }
                last_tx.set(now_ms());
                send(serde_json::json!({ "delta": out }))
            };
            let status = |s: &str| send(serde_json::json!({ "status": s }));
            match generate(cfg, &tok, &prompt_ids, *target, tname, &params, draft_cfg, &emit, &status) {
                Ok(s) => {
                    // finished for nobody: the call it may hold does not run,
                    // and the turn ends here
                    if client_gone() {
                        last_err = "client disconnected".into();
                        break;
                    }
                    // the model asked for a tool this deployment actually has:
                    // run it, put the result in the conversation, answer again
                    if let Some(t) = &mut tl {
                        let on_call = |c: &serde_json::Value| {
                            let _ = send(serde_json::json!({ "tool": c }));
                        };
                        let on_result = |r: &serde_json::Value| {
                            let _ = send(serde_json::json!({ "tool_result": r }));
                            // a web_search the MODEL asked for feeds the same
                            // numbered source list a routed search does, so the
                            // citations in its answer resolve to something
                            if let Some(src) = r.get("sources") {
                                let _ = send(serde_json::json!({ "search": {
                                    "provider": cfg.search_cfg()
                                        .map(|s| s.provider.clone()).unwrap_or_default(),
                                    "sources": src,
                                    "ms": r.get("ms").cloned().unwrap_or(serde_json::json!(0)),
                                } }));
                            }
                        };
                        let on_note = |n: &str| {
                            // a notice resets the client's reply buffer, which
                            // is right: the answer is about to regenerate
                            let _ = send(serde_json::json!({ "notice": n }));
                        };
                        if t.step(&s.text, &mut messages, &on_call, &on_result, &on_note) {
                            // a generate_image call produced a picture: it
                            // lands NOW, so it is on screen while the model
                            // writes its sentence about it
                            if let Some(img) = t.image_out.take() {
                                let _ = send(serde_json::json!({
                                    "image": {
                                        "data_uri": img.data_uri(),
                                        "prompt": img.prompt,
                                        "model": img.model,
                                        "seed": img.seed,
                                        "ms": img.ms,
                                    }
                                }));
                            }
                            continue 'answer;
                        }
                    }
                    // a call that was attempted but ran nothing must not reach
                    // the screen as raw JSON: hold it back and say why instead
                    if let Some(note) = tl.as_mut().and_then(|t| t.refused.take()) {
                        gate.borrow_mut().drop_call();
                        let _ = send(serde_json::json!({ "callnote": note }));
                    }
                    // nothing ran: whatever the gate is still holding is the
                    // answer, and the user has been waiting for it
                    if let Some(rest) = gate.borrow_mut().flush() {
                        if !opened.replace(true) {
                            let _ = send(serde_json::json!({ "delta": "<think>\n" }));
                        }
                        let _ = send(serde_json::json!({ "delta": rest }));
                    }
                    // the model wrote a tool call at a deployment with no tools:
                    // run the search it wanted, then answer again from the results
                    if tl.is_none() {
                    if let Some(q) = fabricated_tool_query(&s.text) {
                        // the web is open and this is the first call: run the
                        // search it asked for, answer again from the results
                        if may_search && !tool_searched {
                            if let Some(li) = last_user {
                                tool_searched = true;
                                let _ = send(serde_json::json!({ "notice": format!(
                                    "the model asked to search the web for \"{}\"; running that \
                                     search and answering again",
                                    truncate_for_msg_n(&q, 120)) }));
                                let _ = send(serde_json::json!({ "status": "searching the web…" }));
                                // Always, not Auto: the model asked for this one
                                // by name, so a provider that fails must be
                                // owned up to - finish_search folds the
                                // could-not-check note into the turn and the
                                // regenerated answer says so
                                let leg = |s: &str| {
                                    let _ = send(serde_json::json!({ "status": s }));
                                };
                                match finish_search(cfg, &mut messages, li, q, WebMode::Always, true, &leg) {
                                    Ok(Some(m)) => {
                                        let _ = send(serde_json::json!({ "search": search_meta_json(&m) }));
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        let _ = send(serde_json::json!({ "notice": format!(
                                            "that search failed ({e}); answering without it") }));
                                    }
                                }
                                continue 'answer;
                            }
                        }
                        // either the web is closed to this turn - a fabricated
                        // call is not consent to send someone's question to a
                        // provider - or the results are already in front of it
                        // and it faked a call anyway. Say so and make it answer.
                        if !tool_nudged {
                            tool_nudged = true;
                            let _ = send(serde_json::json!({ "notice": if tool_searched {
                                "the model wrote another tool call with the results already in \
                                 front of it; answering from those results".to_string()
                            } else {
                                "the model tried to call a search tool, which this deployment does \
                                 not give it; answering from the model's own knowledge (turn on web \
                                 search to let it look things up)".to_string()
                            } }));
                            no_tools_nudge(cfg, &mut messages, tool_searched);
                            continue 'answer;
                        }
                    }
                    }
                    let gen_s = (s.decode_ms as f64) / 1000.0;
                    let tok_per_s = if gen_s > 0.0 { s.tokens as f64 / gen_s } else { 0.0 };
                    let mut done = serde_json::json!({
                        "done": true, "target": s.target,
                        "prompt_tokens": s.prompt_tokens, "tokens": s.tokens,
                        "load_ms": s.load_ms as u64, "prefill_ms": s.prefill_ms as u64,
                        "decode_ms": s.decode_ms as u64,
                        "finish_reason": s.finish_reason,
                        "tok_per_s": (tok_per_s * 10.0).round() / 10.0,
                    });
                    if s.drafted > 0 {
                        done["draft_tokens"] = serde_json::json!(s.drafted);
                        done["draft_accepted"] = serde_json::json!(s.accepted);
                    }
                    if s.think_forced {
                        done["think_forced"] = serde_json::json!(true);
                    }
                    // mm37: the answer as the exact ids the engine parked, for
                    // the page to replay next turn - only a one-leg answer:
                    // a tool step or a search rerun rebuilt this turn from
                    // messages the page never sends back
                    if legs == 1 && tl.as_ref().map_or(true, |t| t.calls == 0) && !tool_searched && !tool_nudged {
                        if let Some(ids) = turn_ids_for(&tok, &prompt_ids.text_ids, &s.ids, &cfg.eos) {
                            done["tok"] = serde_json::json!(turn_ids_b64(&ids));
                        }
                    }
                    // what the loop spent, when it ran at all: the client
                    // shows it on the finished reply's meta line
                    if let Some(t) = tl.as_ref().filter(|t| t.calls > 0) {
                        done["loop"] = t.progress();
                    }
                    // a compacted answer: the page sends this summary in
                    // place of the turns before its question from now on
                    if let Some(sm) = tl.as_ref().and_then(|t| t.summary.as_ref()) {
                        done["compact"] = serde_json::json!({ "summary": sm });
                    }
                    let im = INIT_MS.with(|v| v.borrow().clone());
                    if !im.is_empty() {
                        let mut m = serde_json::Map::new();
                        for (label, ms) in im {
                            m.insert(label.to_string(), serde_json::json!(ms));
                        }
                        done["init_ms"] = serde_json::Value::Object(m);
                    }
                    // mm20 sync-instr: per-generation CUDA stream-sync delta
                    // (plain + lookup paths). take() clears between requests.
                    if let Some((sm, sc)) = SYNC_DELTA.with(|s| s.take()) {
                        if sm >= 0 {
                            done["sync_ms"] = serde_json::json!(sm);
                            done["sync_calls"] = serde_json::json!(sc);
                        }
                    }
                    // mm21: llama decode-stage deltas (plain + lookup paths)
                    if let Some(g) = GPERF_DELTA.with(|s| s.take()) {
                        done["gperf_ms"] = serde_json::json!({
                            "build": g[0], "alloc": g[1], "input": g[2],
                            "mem": g[4], "comp": g[5], "out": g[6],
                            "out_get": g[7],
                        });
                    }
                    let vt = timing_snapshot();
                    if !vt.is_empty() {
                        let mut m = serde_json::Map::new();
                        for (label, n, us) in vt {
                            m.insert(label, serde_json::json!({ "n": n, "us": us }));
                        }
                        done["verb_us"] = serde_json::Value::Object(m);
                    }
                    if let Some(e) = effort {
                        done["effort"] = serde_json::json!(e.as_str());
                        done["think_budget"] = serde_json::json!(params.think_budget);
                    }
                    if s.images > 0 {
                        done["images"] = serde_json::json!(s.images);
                        // what the pictures REALLY cost, from the host - the
                        // config's per-image budget is only for admission control
                        done["image_tokens"] = serde_json::json!(s.image_pos);
                    }
                    if let Some(t) = &tl {
                        if !t.log.is_empty() {
                            done["tools"] = serde_json::json!(t.log);
                        }
                    }
                    send(done);
                    ok = true;
                    break;
                }
                Err(e) => last_err = format!("{tname}: {e}"),
            }
        }
        break 'answer;
    }
    if !ok && !last_err.is_empty() {
        send(serde_json::json!({ "error": strip_code(&last_err) }));
    }
    drop(stream);
    let _ = OutgoingBody::finish(body, None);
}

// --------------------------------------- OpenAI-compatible /v1 endpoints --

fn completion_id() -> String {
    format!("chatcmpl-enclave{:x}", now_ms())
}

fn handle_completions(raw: &serde_json::Value, req: IncomingRequest, out: ResponseOutparam) {
    // auth is deployment policy (top-level api_key), not per-model
    let base = match config::from_value(raw.clone()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    if !authorized(&base, &req) {
        return json_err(out, 401, "missing or invalid API key");
    }
    // who is asking, from the headers, before the body is taken
    let caller = caller_identity(&base, &req);
    let session = chat_session(&req, caller.as_deref());
    let parsed: Result<ChatReq, String> = read_body(&req)
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("bad JSON: {e}")));
    let mut creq = match parsed {
        Ok(c) => c,
        Err(e) => return json_err(out, 400, &e),
    };
    creq.caller = caller;
    creq.session = session;
    // A client-declared `tools` array is the PASSTHROUGH (see client_tools):
    // the model is offered the client's functions and its call goes back on
    // the reply as `tool_calls`, for the CLIENT to execute. The deployment's
    // own registry is offered BESIDE them rather than sitting the turn out -
    // see the merge each leg builds once its tool loop is open.
    let client_reg = match creq.client_tools() {
        Ok(r) => r,
        Err(e) => return json_err(out, 400, &e),
    };
    let cfg = &match resolve_model(raw, creq.model.as_deref()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    if let Err(e) = check_images(raw, cfg, &creq.messages) {
        return json_err(out, 400, &e);
    }
    if let Err(e) = resolve_video_links(cfg, &mut creq.messages) {
        return json_err(out, 400, &e);
    }
    if let Err(e) = check_videos(raw, cfg, &creq.messages) {
        return json_err(out, 400, &e);
    }
    // `"web_search": true` is an Enclave extension to the OpenAI body, so API
    // clients get the same retrieval the built-in UI does. Sources come back
    // on the response's `enclave.search` field (streaming: an SSE comment
    // before the first chunk, since the chunk schema has nowhere to put them).
    let mode = creq.target.as_deref().unwrap_or("auto");
    let mut messages = creq.messages.clone();
    // OpenAI tool history (assistant `tool_calls`, role:"tool" results) into
    // the trained text forms, whether or not THIS request declares tools - an
    // agent's final wrap-up turn still carries the transcript
    fold_tool_history(&mut messages);
    let mut generated_image: Option<image::GeneratedImage> = None;
    let id = completion_id();
    let created = (now_ms() / 1000) as u64;
    let model = cfg.name.clone();

    if creq.stream.unwrap_or(false) {
        // ---- streaming: OpenAI chunk protocol over SSE.
        //
        // The response opens BEFORE the search/image/vision legs run. Those
        // legs can hold a turn for minutes (a diffusion job queued behind
        // other tenants, a big picture on a busy share), and response headers
        // held back that long are how proxy response timeouts and SDK read
        // timeouts kill the request before its first byte. Open first, and
        // the legs heartbeat as SSE comments, which conforming OpenAI parsers
        // are required to ignore. The trade: a leg failure now arrives as an
        // in-stream error event on a 200 rather than a 502 status - the same
        // trade /chat makes, with the same error text. Non-streaming keeps
        // its status codes below; it has no stream to keep warm.
        let headers = Fields::new();
        let _ = headers.set(&"content-type".to_string(), &[b"text/event-stream".to_vec()]);
        let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
        let resp = OutgoingResponse::new(headers);
        let body = resp.body().unwrap();
        ResponseOutparam::set(out, Ok(resp));
        let stream = body.write().unwrap();
        watch_client(&stream);
        let send_raw = |s: &str| -> bool {
            for chunk in s.as_bytes().chunks(4000) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    note_client_gone();
                    return false;
                }
            }
            true
        };
        let chunk = |delta: serde_json::Value, finish: Option<&str>| -> String {
            format!(
                "data: {}\n\n",
                serde_json::json!({
                    "id": id, "object": "chat.completion.chunk", "created": created,
                    "model": model,
                    "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
                })
            )
        };
        // leg progress as SSE comments: the OpenAI protocol has no status
        // events, and a comment both narrates and keeps the connection warm
        let leg_status = |s: &str| {
            let _ = send_raw(&format!(": {s}\n\n"));
        };
        let send_err = |e: &str| {
            let _ = send_raw(&format!(
                "data: {}\n\n",
                serde_json::json!({ "error": { "message": strip_code(e), "type": "server_error" } })
            ));
        };
        if !send_raw(": preparing the model\n\n") {
            drop(stream);
            let _ = OutgoingBody::finish(body, None);
            return;
        }
        let tok = match make_tok(cfg, "auto", now_ms()) {
            Ok(t) => t,
            Err(e) => {
                send_err(&e);
                drop(stream);
                let _ = OutgoingBody::finish(body, None);
                return;
            }
        };
        if let Err(e) = check_message_tokens(cfg, &tok, &creq.messages) {
            send_err(&e);
            drop(stream);
            let _ = OutgoingBody::finish(body, None);
            return;
        }
        // Effort scaling, when the deployment configured it: the rating comes out
        // of the router pass below if that runs, and from its own short pass later
        // if it does not. `want_effort` gates BOTH, so a deployment without the
        // block pays for neither.
        let mut router_effort: Option<Effort> = None;
        let want_effort = cfg.effort.is_some() && cfg.thinking && creq.thinking();
        let formatter =
            |instr: &str, raw: &str| format_tool_result(cfg, &tok, mode, instr, raw, &leg_status);
        let (ref draft_cfg, _) = resolve_request_draft(raw, cfg, &creq);
        // subagents narrate as SSE comments like everything else on this
        // leg: `: enclave-agent`, `: enclave-agent-delta`, `: enclave-agent-done`
        let event = |kind: &str, v: serde_json::Value| {
            send_raw(&format!(": enclave-{} {v}\n\n", kind.replace('_', "-")))
        };
        let agent_status = |s: &str| send_raw(&format!(": {s}\n\n"));
        let off = creq.off_groups(cfg);
        let agent_env = AgentEnv {
            cfg,
            tok: &tok,
            creq: &creq,
            mode,
            draft: draft_cfg,
            builtins: builtins_for(cfg, &creq, &off),
            system: system_of(cfg, &creq.messages),
            status: &agent_status,
            formatter: &formatter,
            event: &event,
        };
        let spawn = |s: AgentSpawn| run_agent(&agent_env, s);
        let mut tl = tools_enabled(cfg, &creq)
            .map(|tc| ToolLoop::open(tc, builtins_for(cfg, &creq, &off), tc.budget(creq.loop_.as_ref()), &leg_status, &formatter, Some(&spawn)));
        if let Some(t) = &tl {
            for n in &t.reg.notes {
                let _ = send_raw(&format!(": enclave-tools {n}\n\n"));
            }
        }
        if tl.as_ref().is_some_and(|t| !t.armed()) {
            tl = None;
        }
        let (merged, client_block) = merge_client_tools(
            client_reg.as_ref(),
            tl.as_ref(),
            creq.tool_must_call().as_deref(),
        );
        // A client that declared its OWN tools brought its own retrieval loop,
        // so the pre-pass router stands down: rewriting that client's user turn
        // with search results is this deployment competing with the agent it is
        // serving. Measured 2026-08-14 against opencode on "build a pacman clone
        // in this folder": the router searched, pasted ~5 KB of Pac-Man articles
        // into the turn, and the prompt went 304 -> 5439 tokens. The model then
        // spent its whole think budget reasoning about the ARTICLES and never
        // called the client's `list` - a coding request answered as trivia. With
        // the router disarmed the same request calls `list(".")` in 70 tokens.
        // An explicit `web_search: true` or a `/search ` prefix still searches:
        // that is the caller asking for it, not the deployment deciding.
        let router_yields = client_reg.is_some();
        let model_searches = router_yields || tl.as_ref().is_some_and(|t| t.owns_search());
        let model_images = router_yields || tl.as_ref().is_some_and(|t| t.owns_image());
        let search_meta = match apply_web_search(
            cfg,
            &creq,
            &mut messages,
            &tok,
            mode,
            &mut generated_image,
            &mut router_effort,
            want_effort,
            model_searches,
            model_images,
            &leg_status,
        ) {
            Ok(m) => m,
            Err(e) => {
                send_err(&e);
                drop(stream);
                let _ = OutgoingBody::finish(body, None);
                return;
            }
        };
        // the delegated vision leg (see apply_vision); a deployment with no
        // vision_service, or a serving model reading the picture itself,
        // no-ops here. When the MODEL holds view_image the pre-pass stands
        // down and the pictures wait for the tool.
        let vision_meta = if tl.as_mut().is_some_and(|t| {
            t.prepare_images(cfg, creq.model.as_deref(), &mut messages)
        }) {
            None
        } else {
            match apply_vision(cfg, &creq, &mut messages, &tok, mode, &leg_status) {
                Ok(m) => m,
                Err(e) => {
                    send_err(&e);
                    drop(stream);
                    let _ = OutgoingBody::finish(body, None);
                    return;
                }
            }
        };
        // the generic route pre-pass (config-supplied ROUTE prompts), for
        // turns where the tool loop is not armed; its sources ride the same
        // comment a routed search uses
        let route_meta = if tl.is_none() {
            apply_tool_routes(cfg, &creq, &mut messages, &tok, mode, &mut generated_image, &leg_status)
        } else {
            None
        };
        let search_meta = search_meta.or(route_meta);
        // Sources first, as an SSE COMMENT: the chunk schema has no field for
        // them and inventing one would break strict OpenAI clients, while a
        // comment line is required to be ignored by every conforming parser.
        if let Some(m) = &search_meta {
            let _ = send_raw(&format!(": enclave-search {}\n\n", search_meta_json(m)));
        }
        // same trick for the delegated vision look: what was asked about the
        // picture and what it cost, where a strict OpenAI parser will ignore it
        if let Some(m) = &vision_meta {
            let _ = send_raw(&format!(": enclave-vision {}\n\n", vision_meta_json(m)));
        }
        // ...and for a router-generated picture, which used to be generated
        // and then never delivered on this leg at all
        if let Some(img) = &generated_image {
            let _ = send_raw(&format!(
                ": enclave-image {}\n\n",
                serde_json::json!({
                    "data_uri": img.data_uri(),
                    "prompt": img.prompt,
                    "model": img.model,
                    "seed": img.seed,
                    "ms": img.ms,
                })
            ));
        }
        // role preamble chunk (OpenAI clients expect it)
        let _ = send_raw(&chunk(serde_json::json!({ "role": "assistant" }), None));

        let mut last_err = String::new();
        let mut done_stats: Option<GenStats> = None;
        let mut client_calls: Vec<tools::ToolCall> = Vec::new();
        'answer: loop {
        let caps = match (&client_block, &tl) {
            (Some(b), _) => Capabilities::Client(b),
            (None, Some(t)) => Capabilities::Tools(t.tools(), &t.budget),
            (None, None) => Capabilities::Note,
        };
        let (prompt_ids, stops, think_open) = match build_prompt(cfg, &tok, &messages, creq.thinking(), caps) {
            Ok(v) => v,
            Err(e) => {
                send_err(&e);
                drop(stream);
                let _ = OutgoingBody::finish(body, None);
                return;
            }
        };
        if let Some(t) = tl.as_mut() {
            t.note_prompt(prompt_cost(&prompt_ids, cfg), kv_pool(), cfg.max_prompt_tokens);
        }
        let effort =
            resolve_effort(cfg, &tok, &messages, mode, think_open, router_effort, &leg_status);
        let params = gen_params(cfg, &creq, stops, think_open, effort);
        tok.drop_enc(); // prompt building is over; the generation takes this session (a tool step re-encodes on a reopened one)
        for (target, tname) in targets_for(cfg, mode).iter() {
            // re-emit the prompt-side think opening ahead of the first real
            // delta (see handle_chat) so clients receive a complete block
            let opened = std::cell::Cell::new(!think_open);
            let gate = std::cell::RefCell::new(CallGate::new(
                tl.is_some() || client_block.is_some(),
                think_open,
            ));
            // when the last byte reached the client, so a long silence can be
            // broken before the gateway mistakes it for a dead stream
            let last_tx = std::cell::Cell::new(now_ms());
            let emit = |delta: &str| {
                let Some(out) = gate.borrow_mut().push(delta) else {
                    // the gate is holding a call: nothing legible can go out
                    // yet, but the reader may have left, and the connection
                    // still has to prove it is alive. A comment is invisible
                    // to every OpenAI SDK.
                    if client_gone() {
                        return false;
                    }
                    if now_ms().saturating_sub(last_tx.get()) < STREAM_TICK_MS {
                        return true;
                    }
                    last_tx.set(now_ms());
                    return send_raw(": generating\n\n");
                };
                if !opened.replace(true)
                    && !send_raw(&chunk(serde_json::json!({ "content": "<think>\n" }), None))
                {
                    return false;
                }
                last_tx.set(now_ms());
                send_raw(&chunk(serde_json::json!({ "content": out }), None))
            };
            // OpenAI protocol has no status events; SSE comments keep the
            // connection warm through cold session init without confusing SDKs
            let status = |s: &str| send_raw(&format!(": {s}\n\n"));
            match generate(cfg, &tok, &prompt_ids, *target, tname, &params, draft_cfg, &emit, &status) {
                Ok(s) => {
                    // finished for nobody: the call it may hold does not run,
                    // and the turn ends here
                    if client_gone() {
                        last_err = "client disconnected".into();
                        break;
                    }
                    // Whose call is this? Read off the merged list's entries,
                    // never guessed from the name: a client's tool ends the
                    // turn and travels back as `tool_calls`, and anything else
                    // falls through to the loop below and runs here, which the
                    // client never sees.
                    let client_now =
                        client_calls_in(&s.text, merged.as_deref(), tl.is_some());
                    let ours = client_now.is_empty();
                    if let Some(t) = tl.as_mut().filter(|_| ours) {
                        // the call and its result travel as comments, for the
                        // same reason the sources do
                        let on_call = |c: &serde_json::Value| {
                            let _ = send_raw(&format!(": enclave-tool {c}\n\n"));
                        };
                        let on_result = |r: &serde_json::Value| {
                            let _ = send_raw(&format!(": enclave-tool-result {r}\n\n"));
                        };
                        let on_note = |n: &str| {
                            let _ = send_raw(&format!(": enclave-tool-note {n}\n\n"));
                        };
                        if t.step(&s.text, &mut messages, &on_call, &on_result, &on_note) {
                            // a generated picture leaves as an SSE comment,
                            // like the sources: the chunk schema has no field
                            // for it and strict parsers must ignore comments
                            if let Some(img) = t.image_out.take() {
                                let _ = send_raw(&format!(
                                    ": enclave-image {}\n\n",
                                    serde_json::json!({
                                        "data_uri": img.data_uri(),
                                        "prompt": img.prompt,
                                        "model": img.model,
                                        "seed": img.seed,
                                        "ms": img.ms,
                                    })
                                ));
                            }
                            continue 'answer;
                        }
                    }
                    // an attempted call that ran nothing: the raw block is
                    // held back and the reason goes out as content, because
                    // this protocol has no side channel a client must read
                    let note_text = tl.as_mut().and_then(|t| t.refused.take()).map(|note| {
                        let bare = gate.borrow().suppress; // the whole answer was the call
                        gate.borrow_mut().drop_call();
                        if bare { format!("[{note}]") } else { format!("\n\n[{note}]") }
                    });
                    if !client_now.is_empty() {
                        // the held call leaves as structured `tool_calls`
                        // below, not as content
                        client_calls = client_now;
                        gate.borrow_mut().drop_call();
                    }
                    if let Some(rest) = gate.borrow_mut().flush() {
                        if !opened.replace(true) {
                            let _ = send_raw(&chunk(serde_json::json!({ "content": "<think>\n" }), None));
                        }
                        let _ = send_raw(&chunk(serde_json::json!({ "content": rest }), None));
                    }
                    if let Some(n) = note_text {
                        if !opened.replace(true) {
                            let _ = send_raw(&chunk(serde_json::json!({ "content": "<think>\n" }), None));
                        }
                        let _ = send_raw(&chunk(serde_json::json!({ "content": n }), None));
                    }
                    done_stats = Some(s);
                    break;
                }
                Err(e) => last_err = format!("{tname}: {e}"),
            }
        }
        break 'answer;
        }
        if let Some(t) = &tl {
            if !t.log.is_empty() {
                let _ = send_raw(&format!(": enclave-tools-ran {}\n\n", serde_json::json!(t.log)));
            }
        }
        match done_stats {
            Some(s) => {
                if client_calls.is_empty() {
                    let _ = send_raw(&chunk(serde_json::json!({}), Some(s.finish_reason)));
                } else {
                    // the whole call in one delta - the protocol allows
                    // argument fragments, but nothing here is gained by
                    // slicing what is already complete
                    let _ = send_raw(&chunk(
                        serde_json::json!({
                            "tool_calls": openai_tool_calls(&client_calls, now_ms(), true)
                        }),
                        None,
                    ));
                    let _ = send_raw(&chunk(serde_json::json!({}), Some("tool_calls")));
                }
                let _ = send_raw("data: [DONE]\n\n");
            }
            None => {
                let _ = send_raw(&format!(
                    "data: {}\n\n",
                    serde_json::json!({ "error": { "message": strip_code(&last_err), "type": "server_error" } })
                ));
            }
        }
        drop(stream);
        let _ = OutgoingBody::finish(body, None);
    } else {
        // ---- non-streaming: run to completion, one JSON response. The legs
        // run before the response by necessity - there is no stream to
        // heartbeat - so this path keeps real HTTP status codes and keeps the
        // standing advice: a request that can take minutes (image generation,
        // a big vision read) belongs on stream:true, because the buffered
        // path has a proxy-hop timeout budget it cannot influence.
        let tok = match make_tok(cfg, "auto", now_ms()) {
            Ok(t) => t,
            Err(e) => return json_err(out, 500, &e),
        };
        if let Err(e) = check_message_tokens(cfg, &tok, &creq.messages) {
            return json_err(out, 400, &e);
        }
        let no_status = |_: &str| {};
        // Effort scaling, when the deployment configured it: the rating comes out
        // of the router pass below if that runs, and from its own short pass later
        // if it does not. `want_effort` gates BOTH, so a deployment without the
        // block pays for neither.
        let mut router_effort: Option<Effort> = None;
        let want_effort = cfg.effort.is_some() && cfg.thinking && creq.thinking();
        let formatter =
            |instr: &str, raw: &str| format_tool_result(cfg, &tok, mode, instr, raw, &no_status);
        let (ref draft_cfg, _) = resolve_request_draft(raw, cfg, &creq);
        // a buffered reply has nothing to narrate to; children still run,
        // and their calls reach the client on enclave.tools
        let event = |_: &str, _: serde_json::Value| true;
        let agent_status = |_: &str| true;
        let off = creq.off_groups(cfg);
        let agent_env = AgentEnv {
            cfg,
            tok: &tok,
            creq: &creq,
            mode,
            draft: draft_cfg,
            builtins: builtins_for(cfg, &creq, &off),
            system: system_of(cfg, &creq.messages),
            status: &agent_status,
            formatter: &formatter,
            event: &event,
        };
        let spawn = |s: AgentSpawn| run_agent(&agent_env, s);
        let mut tl = tools_enabled(cfg, &creq)
            .map(|tc| ToolLoop::open(tc, builtins_for(cfg, &creq, &off), tc.budget(creq.loop_.as_ref()), &no_status, &formatter, Some(&spawn)));
        if tl.as_ref().is_some_and(|t| !t.armed()) {
            tl = None;
        }
        let (merged, client_block) = merge_client_tools(
            client_reg.as_ref(),
            tl.as_ref(),
            creq.tool_must_call().as_deref(),
        );
        // A client that declared its OWN tools brought its own retrieval loop,
        // so the pre-pass router stands down: rewriting that client's user turn
        // with search results is this deployment competing with the agent it is
        // serving. Measured 2026-08-14 against opencode on "build a pacman clone
        // in this folder": the router searched, pasted ~5 KB of Pac-Man articles
        // into the turn, and the prompt went 304 -> 5439 tokens. The model then
        // spent its whole think budget reasoning about the ARTICLES and never
        // called the client's `list` - a coding request answered as trivia. With
        // the router disarmed the same request calls `list(".")` in 70 tokens.
        // An explicit `web_search: true` or a `/search ` prefix still searches:
        // that is the caller asking for it, not the deployment deciding.
        let router_yields = client_reg.is_some();
        let model_searches = router_yields || tl.as_ref().is_some_and(|t| t.owns_search());
        let model_images = router_yields || tl.as_ref().is_some_and(|t| t.owns_image());
        let search_meta = match apply_web_search(
            cfg,
            &creq,
            &mut messages,
            &tok,
            mode,
            &mut generated_image,
            &mut router_effort,
            want_effort,
            model_searches,
            model_images,
            &no_status,
        ) {
            Ok(m) => m,
            Err(e) => return json_err(out, 502, &e),
        };
        let vision_meta = if tl.as_mut().is_some_and(|t| {
            t.prepare_images(cfg, creq.model.as_deref(), &mut messages)
        }) {
            None
        } else {
            match apply_vision(cfg, &creq, &mut messages, &tok, mode, &no_status) {
                Ok(m) => m,
                Err(e) => return json_err(out, 502, &e),
            }
        };
        // the generic route pre-pass, for turns where the tool loop is not
        // armed; its sources land in enclave.search like a routed search's
        let route_meta = if tl.is_none() {
            apply_tool_routes(cfg, &creq, &mut messages, &tok, mode, &mut generated_image, &no_status)
        } else {
            None
        };
        let search_meta = search_meta.or(route_meta);
        let sink = |_: &str| true;
        let mut last_err = String::new();
        let mut result: Option<GenStats> = None;
        let (mut think_open, mut effort, mut params);
        'answer: loop {
        let caps = match (&client_block, &tl) {
            (Some(b), _) => Capabilities::Client(b),
            (None, Some(t)) => Capabilities::Tools(t.tools(), &t.budget),
            (None, None) => Capabilities::Note,
        };
        let (prompt_ids, stops, opened) = match build_prompt(cfg, &tok, &messages, creq.thinking(), caps) {
            Ok(v) => v,
            Err(e) => return json_err(out, 400, &e),
        };
        if let Some(t) = tl.as_mut() {
            t.note_prompt(prompt_cost(&prompt_ids, cfg), kv_pool(), cfg.max_prompt_tokens);
        }
        think_open = opened;
        effort = resolve_effort(cfg, &tok, &messages, mode, think_open, router_effort, &no_status);
        params = gen_params(cfg, &creq, stops, think_open, effort);
        tok.drop_enc(); // prompt building is over; the generation takes this session (a tool step re-encodes on a reopened one)
        for (target, tname) in targets_for(cfg, mode).iter() {
            match generate(cfg, &tok, &prompt_ids, *target, tname, &params, draft_cfg, &sink, &sink) {
                Ok(s) => {
                    // ownership before execution, exactly as the streaming leg
                    let ours =
                        client_calls_in(&s.text, merged.as_deref(), tl.is_some()).is_empty();
                    if let Some(t) = tl.as_mut().filter(|_| ours) {
                        let quiet = |_: &serde_json::Value| {};
                        if t.step(&s.text, &mut messages, &quiet, &quiet, &|_| {}) {
                            continue 'answer;
                        }
                    }
                    result = Some(s);
                    break;
                }
                Err(e) => last_err = format!("{tname}: {e}"),
            }
        }
        break 'answer;
        }
        match result {
            Some(s) => {
                let client_calls = client_calls_in(&s.text, merged.as_deref(), tl.is_some());
                let refused = tl.as_mut().and_then(|t| t.refused.take());
                let (message, finish) = if client_calls.is_empty() {
                    // an attempted call that ran nothing is replaced by its
                    // refusal; raw dead JSON is not an answer
                    let text = match refused {
                        Some(n) => note_for_unrun(&s.text, n),
                        None => reply_without_unrun_markup(&s.text),
                    };
                    // the prompt force-opened the think block; restore the tag
                    // so the reply carries a complete one
                    let content =
                        if think_open { format!("<think>\n{text}") } else { text };
                    (
                        serde_json::json!({ "role": "assistant", "content": content }),
                        s.finish_reason,
                    )
                } else {
                    // the reasoning stays as content, the call leaves as
                    // structured `tool_calls`; null content when there was
                    // nothing but the call, which is what SDKs expect
                    let visible = visible_before_call(&s.text);
                    let content = if visible.is_empty() {
                        serde_json::Value::Null
                    } else if think_open {
                        serde_json::json!(format!("<think>\n{visible}"))
                    } else {
                        serde_json::json!(visible)
                    };
                    (
                        serde_json::json!({
                            "role": "assistant", "content": content,
                            "tool_calls": openai_tool_calls(&client_calls, now_ms(), false),
                        }),
                        "tool_calls",
                    )
                };
                let mut body_json = serde_json::json!({
                    "id": id, "object": "chat.completion", "created": created,
                    "model": model,
                    "choices": [{
                        "index": 0,
                        "message": message,
                        "finish_reason": finish,
                    }],
                    "usage": {
                        "prompt_tokens": s.prompt_tokens,
                        "completion_tokens": s.tokens,
                        "total_tokens": s.prompt_tokens + s.tokens,
                    },
                    "enclave": { "target": s.target, "load_ms": s.load_ms as u64,
                             "prefill_ms": s.prefill_ms as u64, "decode_ms": s.decode_ms as u64,
                             "draft_tokens": s.drafted, "draft_accepted": s.accepted,
                             "think_forced": s.think_forced,
                             "effort": effort.map(|e| e.as_str()),
                             "think_budget": effort.map(|_| params.think_budget) },
                });
                if s.images > 0 {
                    // usage.prompt_tokens counts the text; images are priced
                    // in positions and reported beside it rather than folded
                    // in, so an OpenAI client's arithmetic still adds up
                    body_json["enclave"]["images"] = serde_json::json!(s.images);
                    body_json["enclave"]["image_tokens"] = serde_json::json!(s.image_pos);
                }
                if let Some(m) = &search_meta {
                    body_json["enclave"]["search"] = search_meta_json(m);
                }
                if let Some(m) = &vision_meta {
                    body_json["enclave"]["vision"] = vision_meta_json(m);
                }
                // a picture, whoever decided on it (the router leg or a
                // generate_image call): the OpenAI schema has no field for
                // it, so it rides the enclave envelope like everything else
                if let Some(img) =
                    tl.as_mut().and_then(|t| t.image_out.take()).or(generated_image)
                {
                    body_json["enclave"]["image"] = serde_json::json!({
                        "data_uri": img.data_uri(),
                        "prompt": img.prompt,
                        "model": img.model,
                        "seed": img.seed,
                        "ms": img.ms,
                    });
                }
                if let Some(t) = &tl {
                    if !t.log.is_empty() {
                        body_json["enclave"]["tools"] = serde_json::json!(t.log);
                    }
                }
                respond_bytes(out, 200, "application/json", body_json.to_string().as_bytes());
            }
            None => json_err(out, 500, &last_err),
        }
    }
}

// ------------------------------------------------------------------ warmup --

/// Warm one model: open a session and feed a single in-vocab token, which
/// forces the full compute path (workspace allocation, kernel warm) without
/// generating anything a user could see. Returns (target, load_ms, feed_ms).
/// Repeat calls are cheap (the load coalesces on the host's session cache /
/// preloaded graph, and the feed is skipped once the engine reports prefix
/// work done or under way - see warm_probe). An error here IS the fit signal the ladder consumes:
/// an absent host graph, a failed context/KV allocation and a failed first
/// compute all mean this model does not serve under the current share.
/// warm_one's probe feed - unless the engine already proves the model serves
/// under this share: a prefix being prepared right now, or a park standing
/// from an earlier one, is compute that happened in this very process (mm36
/// caps). Every page load used to pay this feed again, and while a warm-up
/// held the decode turn it waited a whole prefill chunk to get it.
fn warm_probe(cfg: &AppConfig, sess: &mut Session, warm_tok: u32) -> Result<(), String> {
    if let Ok(c) = sess.caps() {
        if c.warming > 0 || c.parks > 0 {
            return Ok(());
        }
    }
    sess.feed(cfg, &[warm_tok], true).map(|_| ())
}

fn warm_one(cfg: &AppConfig, mode: &str) -> Result<(String, u64, u64), String> {
    if cfg.backend == "upstream" {
        // nothing to load in the guest: warm means the engine answers
        let t0 = now_ms();
        upstream_models(cfg)?;
        return Ok(("the engine outside the enclave".into(), (now_ms() - t0) as u64, 0));
    }
    let warm_tok = cfg.eos.first().copied().unwrap_or(0);
    let mut last_err = String::new();
    for (target, tname) in targets_for(cfg, mode) {
        let t0 = now_ms();
        let opened = Session::open(cfg, target);
        let load_ms = now_ms() - t0;
        let t1 = now_ms();
        match opened.and_then(|mut sess| warm_probe(cfg, &mut sess, warm_tok)) {
            Ok(_) => return Ok((tname.to_string(), load_ms as u64, (now_ms() - t1) as u64)),
            Err(e) => last_err = format!("{tname}: {e}"),
        }
    }
    Err(last_err)
}

/// Park the deployment's shared prompt prefix on the engine (mm35, see
/// Prompt::marks) so the first chat on the default settings starts from it
/// instead of reading ~3,000 tokens: render the prompt a DEFAULT TEXT TURN
/// would carry - the same request switches, the same registry, no picture
/// attached (an image-reading tool in the block would make the boundary one
/// no text chat can match) - feed it up to the last mark only (no user turn,
/// no generation - nothing to park as a turn), declaring the marks. `tick`
/// is called between prefill chunks so a caller can keep its response alive.
/// Stop when the caller leaves; repeated page loads must not stack abandoned
/// long prefills in the inference queue. Completed parks remain reusable.
/// An engine without
/// boundary parks, or a prompt with no mark, is a no-op reported as such. A
/// later call finds the parks standing and returns in milliseconds.
// Only settings that change the chat prompt are accepted. In particular, a
// caller cannot inject conversation messages into a shared startup prefix.
fn warm_request(switches: &serde_json::Value, caller: Option<&str>) -> Result<ChatReq, String> {
    let mut req = serde_json::json!({ "messages": [{ "role": "user", "content": "warm" }] });
    if let (Some(dst), Some(src)) = (req.as_object_mut(), switches.as_object()) {
        for k in ["web_search", "image_gen", "tools", "tool_choice", "model", "loop"] {
            if let Some(v) = src.get(k) { dst.insert(k.to_string(), v.clone()); }
        }
    }
    let mut req: ChatReq = serde_json::from_value(req).map_err(|e| e.to_string())?;
    // The caller comes only from a verified request credential. Switches may
    // choose capabilities but can never supply an identity or private text.
    req.caller = caller.map(str::to_owned);
    Ok(req)
}

// This is deliberately bounded, not the power set of configured tools. Each
// branch keeps the exact preceding tokens, so the engine can reuse the common
// base without pretending later KV blocks are independent of earlier features.
fn startup_prefix_variants() -> Vec<(&'static str, serde_json::Value)> {
    vec![
        ("default", serde_json::json!({})),
        ("loop", serde_json::json!({"loop": true})),
        ("search-off", serde_json::json!({"web_search": "off"})),
        ("search-off-loop", serde_json::json!({"web_search": "off", "loop": true})),
        ("chat-only", serde_json::json!({"web_search": "off", "image_gen": "off", "tools": false})),
    ]
}

fn warm_prefix_plan(cfg: &AppConfig, mode: &str, switches: Option<&serde_json::Value>, caller: Option<&str>,
                    tick: &dyn Fn(&str) -> bool) -> serde_json::Value {
    if cfg.backend == "upstream" {
        // the engine outside the guest keeps its own prefix cache; there is no session here to park on
        return serde_json::json!({"parked": false, "complete": true, "skipped": "an engine outside the enclave keeps its own prefix cache"});
    }
    let start = now_ms();
    let plan = switches.map_or_else(startup_prefix_variants, |v| vec![("selected", v.clone())]);
    let planned = plan.len();
    let mut seen = std::collections::HashSet::new();
    let mut variants = Vec::new();
    let mut primary = serde_json::Value::Null;
    for (name, settings) in plan {
        // The guest's boot hook has a 15-minute deadline. Leave headroom for
        // the last branch; a cold default always gets its first attempt.
        if !variants.is_empty() && now_ms() - start >= 540_000 { break; }
        let result = match warm_prefix(cfg, mode, &settings, caller, tick, &mut seen) {
            Ok(v) => v,
            Err(e) => serde_json::json!({"parked": false, "error": e}),
        };
        if primary.is_null() { primary = result.clone(); }
        let failed = result.get("parked").and_then(|v| v.as_bool()) != Some(true);
        variants.push(serde_json::json!({"name":name,"prefix":result}));
        // Busy/failed startup preparation is retryable. Do not contend with
        // real chats by opening four more sessions after a refusal.
        if failed { break; }
    }
    if let Some(obj) = primary.as_object_mut() {
        obj.insert("complete".into(), serde_json::json!(variants.len() == planned && variants.iter().all(|v| v["prefix"]["parked"] == true)));
        obj.insert("planned_variants".into(), serde_json::json!(planned));
        obj.insert("variants".into(), serde_json::json!(variants));
        obj.insert("unique_prefixes".into(), serde_json::json!(seen.len()));
        obj.insert("plan_ms".into(), serde_json::json!(now_ms()-start));
    }
    primary
}

fn warm_prefix(
    cfg: &AppConfig,
    mode: &str,
    switches: &serde_json::Value,
    caller: Option<&str>,
    tick: &dyn Fn(&str) -> bool,
    seen: &mut std::collections::HashSet<Vec<u32>>,
) -> Result<serde_json::Value, String> {
    let t0 = now_ms();
    let tok = make_tok(cfg, "auto", t0)?;
    // the turn this warm-up stands in for: the caller's switches (the same
    // fields a /chat body carries - web_search, image_gen, tools), so a page
    // parks the prefix ITS chats will match, not only the deployment default
    let creq = warm_request(switches, caller)?;
    let off = creq.off_groups(cfg);
    let mut b = builtins_for(cfg, &creq, &off);
    // what a fresh answer is offered at depth 0 (AgentTree::slots)
    b.agent_slots = cfg.tools.as_ref().map_or(0, |t| if t.max_agent_depth >= 1 { t.max_agents } else { 0 });
    // the routing classifier's prefix, parked after the main one (below)
    let router_sys = router_system(cfg, &creq, &b);
    let reg = tools_enabled(cfg, &creq).map(|tc| (tc, tools::build(tc, b, &|_| {})));
    let park_budget = reg.as_ref().map(|(tc, _)| tc.budget(creq.loop_.as_ref()));
    let caps = match (reg.as_ref(), park_budget.as_ref()) {
        (Some((_, r)), Some(b)) if !r.tools.is_empty() => Capabilities::Tools(&r.tools, b),
        _ => Capabilities::Note,
    };
    let (prompt, _, _) = build_prompt(cfg, &tok, &creq.messages, cfg.thinking, caps)?;
    let Some(&end) = prompt.marks.last() else {
        return Ok(serde_json::json!({ "parked": false, "why": "no boundary to park" }));
    };
    let ids = &prompt.text_ids[..end];
    if seen.contains(ids) {
        return Ok(serde_json::json!({ "parked": true, "deduplicated": true, "tokens": end }));
    }
    // Include intermediate marks: base, tool definitions and final system
    // branches all consume the same bounded prefix-cache budget.
    let new_marks: Vec<_> = prompt.marks.iter().map(|&m| &prompt.text_ids[..m])
        .filter(|ids| !seen.contains(*ids)).collect();
    if seen.len() + new_marks.len() > 8 {
        return Ok(serde_json::json!({ "parked": false, "why": "startup prefix slot budget" }));
    }
    if !tick(&format!("{PREFILL_STATUS}0 of {end} prompt tokens")) {
        return Err("client disconnected".into());
    }
    let mut last_err = String::new();
    for (target, tname) in targets_for(cfg, mode) {
        let mut sess = match Session::open(cfg, target) {
            Ok(s) => s,
            Err(e) => { last_err = format!("{tname}: {e}"); continue; }
        };
        if !sess.caps().map(|c| c.prefix_parks).unwrap_or(false) {
            return Ok(serde_json::json!({ "parked": false, "why": "engine predates boundary parks" }));
        }
        let t1 = now_ms();
        prefill_text(&mut sess, cfg, ids, &prompt.marks, tick, |s, ids, last, declare| {
            s.feed_declared(cfg, ids, last, declare)
        })?;
        let main_ms = now_ms() - t1;
        for &m in &prompt.marks { seen.insert(prompt.text_ids[..m].to_vec()); }
        drop(sess); // its sequence is spent; the router prompt needs a fresh one
        // the routing classifier's own prefix (router_system): a fresh
        // sequence, the same declared-marks feed, no generation
        let router = match router_sys.as_deref() {
            None => serde_json::Value::Null,
            Some(system) => {
                let msgs = vec![ChatMsg::text("system", system.to_string()), ChatMsg::text("user", "warm")];
                match build_prompt(cfg, &tok, &msgs, false, Capabilities::Internal) {
                    Err(e) => serde_json::json!({ "parked": false, "error": e }),
                    Ok((rp, _, _)) => match rp.marks.last() {
                        None => serde_json::json!({ "parked": false, "why": "no boundary to park" }),
                        Some(&rend) if seen.contains(&rp.text_ids[..rend]) =>
                            serde_json::json!({ "parked": true, "deduplicated": true, "tokens": rend }),
                        Some(_) if seen.len() >= 8 =>
                            serde_json::json!({ "parked": false, "why": "startup prefix slot budget" }),
                        Some(&rend) => {
                            let t2 = now_ms();
                            let mut rsess = Session::open(cfg, target)?;
                            prefill_text(&mut rsess, cfg, &rp.text_ids[..rend], &rp.marks, tick, |s, ids, last, declare| {
                                s.feed_declared(cfg, ids, last, declare)
                            })?;
                            seen.insert(rp.text_ids[..rend].to_vec());
                            serde_json::json!({ "parked": true, "tokens": rend, "marks": rp.marks, "ms": now_ms() - t2 })
                        }
                    },
                }
            }
        };
        return Ok(serde_json::json!({
            "parked": true, "target": tname, "tokens": end, "marks": prompt.marks,
            "ms": main_ms, "router": router,
        }));
    }
    Err(last_err)
}

/// GET /warmup - put weights and kernels in device memory BEFORE the first
/// real prompt.
///
/// `?model=<name|volume>` warms that ONE model (the playground re-warms on
/// selection change); response shape and error semantics are the classic
/// single-model ones. BARE `/warmup` is the LADDER: every servable model,
/// SMALLEST FIRST, warmed one at a time, failures recorded and skipped.
/// Smallest-first is deliberate on both axes: residency within the share is
/// first-come-first-served, so the models most likely to fit are resident
/// (and guaranteed) before a bigger sibling claims - or fails to claim -
/// the rest; and one published app degrades gracefully across deployment
/// sizes: a small share serves the small models and reports the big ones
/// unfit, a bigger share unlocks them. The manager's boot warmup GETs the
/// bare path, so a fresh deployment sorts itself out at launch; the
/// playground fires it on page load and disables the unfit models in its
/// menu. 200 with per-model results while at least one model warmed, 500
/// when none did.
///
/// ?target= defaults to GPU ONLY - warmup exists to put weights in VRAM,
/// and a failed GPU should read as a failed warmup, not silently pre-build
/// the CPU session (chat's auto mode still falls back at request time). The
/// one exception is a deployment with no GPU share at all (gpu_present),
/// where the default drops to auto: there is no VRAM to fail into, and
/// "every model broken" would bury the actual story the playground tells.
/// Pass target=cpu (dev boxes) or target=auto explicitly to warm other
/// paths. Slow by design when cold - the response arrives when the models
/// are ready.
/// GET /d2h?mb=N - engine D2H path measurement (mm8). Owner-bearer-gated by
/// the platform on private deployments like every other route here.
fn handle_d2h(raw: &serde_json::Value, query: &str, out: ResponseOutparam) {
    let mb: i32 = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("mb="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let cfg = match resolve_model(raw, None) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    let mut sess = match Session::open(&cfg, ExecutionTarget::Gpu) {
        Ok(s) => s,
        Err(e) => return json_err(out, 503, &format!("session open failed: {e}")),
    };
    match sess.d2h_probe(mb) {
        Ok([ok, pinned, pageable]) => {
            let body = serde_json::json!({
                "size_mb": mb, "pinned_ok": ok == 1,
                "pinned_us": pinned, "pageable_us": pageable,
            });
            respond_bytes(out, 200, "application/json", body.to_string().as_bytes())
        }
        Err(e) => json_err(out, 500, &e),
    }
}

/// Whom an UNSIGNED warm-up (the guest's boot probe) renders the prompt as, on
/// a deployment that requires sign-in: no chat there is anonymous, and every
/// signed-in chat renders the same prompt - per-user MCP servers list their
/// per-user tools for ANY named caller, with definitions that do not depend
/// on who (api-mcp-adapter, enclave-cron) - so the boot parks exactly the
/// prefix the first real chat uses, instead of an anonymous one nobody can
/// reach (which left every signed-in page re-reading ~6k tokens after a boot).
/// The zero address is no one's account and only ever reaches a tools/list:
/// a warm-up generates nothing and calls no tool.
const WARM_LISTING_CALLER: &str = "0x0000000000000000000000000000000000000000";

fn warm_caller(raw: &serde_json::Value, verified: Option<String>) -> Option<String> {
    verified.or_else(|| {
        sso::SsoConfig::from_raw(raw).filter(|s| s.required).map(|_| WARM_LISTING_CALLER.to_string())
    })
}

fn handle_warmup(raw: &serde_json::Value, query: &str, req: &IncomingRequest, out: ResponseOutparam) {
    // A signed-in browser warms the same tool set its chat will see,
    // including identity-dependent MCP capabilities; an unsigned boot probe on
    // a sign-in-required deployment warms that same signed-in set (warm_caller).
    let verified = config::from_value(raw.clone()).ok().and_then(|cfg| caller_identity(&cfg, req));
    let caller = warm_caller(raw, verified);
    // GPU by default - but on a deployment the platform gave NO GPU share,
    // "gpu" is a guaranteed failure for the onnx path, and reporting every
    // model broken hides the real story (the fleet had no GPU enclave free).
    // Degrade to auto there, so the CPU session warms and the playground's
    // CPU-mode notice is what the user sees.
    let mode = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("target="))
        .unwrap_or(if gpu_present() == Some(false) { "auto" } else { "gpu" });
    let model = query.split('&').find_map(|kv| kv.strip_prefix("model="));
    // ?prefix=0 skips parking the shared prompt prefix (mm35, warm_prefix);
    // by default a warmed model also gets its prefix parked, so the first
    // chat after a boot or a page load starts from it
    let prefix = query.split('&').find_map(|kv| kv.strip_prefix("prefix=")) != Some("0");
    let progress = query.split('&').any(|kv| kv == "progress=1");
    // ?switches=<url-encoded JSON of the chat body's switch fields>: park the
    // prefix those settings render, so the page's warm-up serves the page
    let switches = query.split('&').find_map(|kv| kv.strip_prefix("switches="));
    let switches: Option<serde_json::Value> = match switches {
        Some(v) => match serde_json::from_str::<serde_json::Value>(&percent_decode_query(v)) {
            Ok(v) if v.is_object() => Some(v),
            _ => return json_err(out, 400, "switches must be a JSON object"),
        },
        None => None,
    };
    let park = |cfg: &AppConfig, tick: &dyn Fn(&str) -> bool| -> serde_json::Value {
        if !prefix { return serde_json::Value::Null; }
        warm_prefix_plan(cfg, mode, switches.as_ref(), caller.as_deref(), tick)
    };

    if model.is_some() {
        // single-model mode; unknown names fall back to the default model
        // (resolve_model semantics), no servable models to the top-level
        // config whose volume-not-attached error says what to attach
        let cfg = &match resolve_model(raw, model) {
            Ok(c) => c,
            Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
        };
        return match warm_one(cfg, mode) {
            Ok((target, load_ms, feed_ms)) => {
                // the model is warm: answer 200 now and keep the body alive
                // while the prefix parks (a prefill that outlasts the proxy's
                // idle cut when the whole prefix has to be read)
                let js = open_json(out, progress);
                let pre = park(cfg, &|status| js.tick(status));
                js.finish(&serde_json::json!({
                    "ok": true, "model": cfg.name, "volume": cfg.model_volume,
                    "target": target, "load_ms": load_ms, "feed_ms": feed_ms,
                    "prefix": pre,
                }))
            }
            // an ACTIVE session holding the slot is proof the model serves -
            // report warm, not failed (a 500 here would make the playground
            // call a busy model unfit and disable it in the picker)
            Err(e) if e.contains(BUSY_MARKER) => {
                let body = serde_json::json!({
                    "ok": true, "model": cfg.name, "volume": cfg.model_volume,
                    "busy": true,
                    "note": "another chat holds the inference session right now; retry shortly",
                });
                respond_bytes(out, 200, "application/json", body.to_string().as_bytes())
            }
            Err(e) => json_err(out, 500, &e),
        };
    }

    // ladder mode: smallest first (available_models sorts largest-first)
    let mut entries = available_models(raw);
    entries.reverse();
    if entries.is_empty() {
        let cfg = &match resolve_model(raw, None) {
            Ok(c) => c,
            Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
        };
        return match warm_one(cfg, mode) {
            Ok((target, load_ms, feed_ms)) => {
                // the model is warm: answer 200 now and keep the body alive
                // while the prefix parks (a prefill that outlasts the proxy's
                // idle cut when the whole prefix has to be read)
                let js = open_json(out, progress);
                let pre = park(cfg, &|status| js.tick(status));
                js.finish(&serde_json::json!({
                    "ok": true, "model": cfg.name, "volume": cfg.model_volume,
                    "target": target, "load_ms": load_ms, "feed_ms": feed_ms,
                    "prefix": pre,
                }))
            }
            Err(e) => json_err(out, 500, &e),
        };
    }
    // models the VRAM budget certainly cannot hold are reported unfit
    // WITHOUT probing - no point starting a multi-GB load that must OOM.
    // CPU-target warms skip the gate (dev boxes have no VRAM budget).
    let unfit = if mode == "cpu" {
        std::collections::HashMap::new()
    } else {
        over_budget(&entries)
    };
    let mut ladder = Vec::with_capacity(entries.len());
    let mut default: Option<String> = None; // largest warmed = last ok in ascending order
    // the answer opens at the first model that warms (200 from then on) so
    // the prefix parking that follows each can keep the body alive; a ladder
    // where nothing warms still answers 500 below
    let mut out = Some(out);
    let mut js: Option<JsonStream> = None;
    for e in &entries {
        if client_gone() { break; }
        if let Some(why) = unfit.get(&e.volume) {
            ladder.push(serde_json::json!({
                "model": e.cfg.name, "volume": e.volume, "bytes": e.bytes,
                "ok": false, "skipped": true, "error": why,
            }));
            continue;
        }
        match warm_one(&e.cfg, mode) {
            Ok((target, load_ms, feed_ms)) => {
                default = Some(e.cfg.name.clone());
                let j = js.get_or_insert_with(|| open_json(out.take().unwrap(), progress));
                let pre = park(&e.cfg, &|status| j.tick(status));
                ladder.push(serde_json::json!({
                    "model": e.cfg.name, "volume": e.volume, "bytes": e.bytes,
                    "ok": true, "target": target, "load_ms": load_ms, "feed_ms": feed_ms,
                    "prefix": pre,
                }));
            }
            // busy = an active chat holds the session slot, which NORMALLY
            // means loaded and serving - but a wedged engine looks identical
            // from here (the 2026-08-07 outage), so the note must not swear
            // to more than the busy marker proves. The host-side nn watchdog
            // bounds how long the wedged case can last.
            Err(err) if err.contains(BUSY_MARKER) => {
                default = Some(e.cfg.name.clone());
                ladder.push(serde_json::json!({
                    "model": e.cfg.name, "volume": e.volume, "bytes": e.bytes,
                    "ok": true, "busy": true,
                }));
            }
            Err(err) => ladder.push(serde_json::json!({
                "model": e.cfg.name, "volume": e.volume, "bytes": e.bytes,
                "ok": false, "error": strip_code(&err),
            })),
        }
    }
    let ok = default.is_some();
    let body = serde_json::json!({ "ok": ok, "ladder": ladder, "default": default });
    match (js, out) {
        (Some(j), _) => j.finish(&body),
        (None, Some(out)) => respond_bytes(
            out,
            if ok { 200 } else { 500 },
            "application/json",
            body.to_string().as_bytes(),
        ),
        (None, None) => {}
    }
}

/// GET /models - the playground's dropdown source: servable models largest
/// (= default) first. Open like the playground itself; volume names are
/// already surfaced by error messages, and weights sizes are public catalog
/// facts, so nothing here needs the API key.
fn handle_model_list(raw: &serde_json::Value, out: ResponseOutparam) {
    let entries = available_models(raw);
    let unfit = over_budget(&entries);
    // ENCLAVE_NN_PRELOADS: which ggml volumes the host actually loaded at
    // boot. `preloaded: false` on a fitting model lets the playground say
    // "waiting for the host" up front instead of probing into a NotFound
    // and calling the model missing. Absent on older managers (no field).
    let preloads = preloaded_graphs();
    let body = serde_json::json!({
        "default": entries.first().map(|e| e.cfg.name.clone()),
        "vram_budget": vram_budget(),
        // what a model must actually FIT here, and whether that is a card or
        // the node - on a shielded deployment those are different numbers, and
        // reading only vram_budget is what made a servable model look unfit
        "serve_budget": serve_budget().map(|(b, _)| b),
        "serve_kind": serve_budget().map(|(_, v)| if v { "VRAM" } else { "RAM" }),
        // true / false / null (unknown) - the playground raises its CPU-mode
        // notice on an explicit false, never on a null
        "gpu": gpu_present(),
        "models": entries.iter().enumerate().map(|(i, e)| {
            let mut m = serde_json::json!({
                "name": e.cfg.name, "volume": e.volume, "backend": e.cfg.backend,
                "bytes": e.bytes, "default": i == 0,
                "fits": !unfit.contains_key(&e.volume),
                "thinking": e.cfg.thinking,
                // whether this model can READ pictures. The playground offers
                // the attach button per model, so switching to a text-only
                // model visibly takes the capability away instead of failing
                // a turn the user has already typed.
                "vision": e.cfg.vision && e.cfg.backend == "ggml",
                // mm33: video rides the same projector; opt-in per entry
                "video": e.cfg.video && e.cfg.vision && e.cfg.backend == "ggml",
            });
            if let Some(why) = unfit.get(&e.volume) {
                m["why"] = serde_json::json!(why);
            }
            if e.cfg.backend == "ggml" {
                if let Some(pre) = &preloads {
                    m["preloaded"] = serde_json::json!(pre.iter().any(|p| p == &e.volume));
                }
                // Whether the CARD can hold this model's weights. `fits` above
                // is the SERVE budget — RAM on a shielded box — so a model can
                // be perfectly servable while only a fraction of it lives in
                // VRAM: the partial-offload case, which answers at CPU-like
                // speed. The playground raises its CPU-mode notice on
                // `vram_fit: false` the same way it does on a missing share,
                // because the user experiences the same thing; silence here
                // read as "GPU speed" on a box that was decoding on 16 vCPUs.
                // Weights-only on purpose: a shielded card holds nothing but
                // encoded weights (KV stays in the enclave), and on a local-GPU
                // deployment an over-VRAM model is already unfit above, so this
                // is only ever false where serving continues anyway.
                if let Some(vb) = vram_budget() {
                    m["vram_fit"] = serde_json::json!(e.bytes <= vb);
                }
            }
            m
        }).collect::<Vec<_>>(),
    });
    let mut body = body;
    // the playground hides its web-search control unless the deployment
    // configured a provider - an always-visible button that 502s is worse
    // than no button. Provider name only; the key is never exposed.
    let base_cfg = config::from_value(raw.clone()).ok();
    body["search"] = match base_cfg.as_ref().and_then(|c| c.search.clone()) {
        Some(s) => serde_json::json!({ "enabled": true, "provider": s.provider,
                                       "fetch_pages": s.fetch_pages,
                                       "default_on": s.default_on }),
        None => serde_json::json!({ "enabled": false }),
    };
    // the endpoint is NOT exposed: it is deployment topology, and the browser
    // never talks to it - only this app does
    body["image"] = match base_cfg.as_ref().and_then(|c| c.image.clone()) {
        Some(i) => serde_json::json!({ "enabled": true, "size": i.size, "model": i.model,
                                       "default_on": i.default_on }),
        None => serde_json::json!({ "enabled": false }),
    };
    // Vision is normally a MODEL property (each entry carries its own flag
    // above), EXCEPT when the deployment configured a vision service: that
    // reads for every model, so the composer must offer the attach button
    // whatever is selected. `service` is the flag it uses for that; the
    // endpoint is NOT exposed - it is deployment topology, and the browser
    // never talks to it, only this app does.
    // Tools: the playground shows a switch when the deployment configured any.
    // NAMES only - a URL is deployment topology, a header may carry a
    // credential, and the browser never talks to either; only this app does.
    // `default_on` tells the switch where to start; it still starts off unless
    // the deployment deliberately said otherwise.
    body["tools"] = match base_cfg.as_ref().and_then(|c| c.tools.clone()) {
        Some(t) if !t.is_empty() => {
            serde_json::json!({
                "enabled": true,
                "default_on": t.default_on,
                "max_calls": t.max_calls,
                "max_failed_calls": t.max_failed_calls,
                "max_repeat_calls": t.max_repeat_calls,
                "limit_cooldown_s": t.limit_cooldown_s,
                // compaction: shares of the KV pool, which is named so the
                // marks can be read as tokens
                "compact_at": t.compact_at,
                "compact_force_at": t.compact_force_at,
                "kv_pool": kv_pool(),
                "max_seconds": t.max_seconds,
                "max_agents": t.max_agents,
                "max_agent_depth": t.max_agent_depth,
                "ledger": t.ledger.json(),
                "verify": t.verify,
                // what a turn would really be offered, not what was typed: a
                // duplicate or an unusable name is dropped at resolution, and
                // naming it here would put a tool in the UI nothing can call
                "http": t.http_names(),
                // an MCP server's tools are only known after discovery, which
                // happens per turn - so the count is what can be promised here
                "mcp": t.mcp.len(),
            })
        }
        _ => serde_json::json!({ "enabled": false }),
    };
    // TOOL GROUPS: the switches the settings panel shows, one per tool as a
    // person sees it (tools::GROUP_SEARCH). Search and images are groups like
    // any other here, whether or not the deployment has a `tools` block: the
    // page switches everything that leaves the enclave through one list.
    body["groups"] = match base_cfg.as_ref() {
        Some(c) => {
            let search = c.search.as_ref().map(|s| s.default_on);
            let images = c.image.as_ref().map(|i| i.default_on);
            match c.tools.as_ref() {
                Some(t) => serde_json::Value::Array(t.groups(search, images)),
                None => {
                    let mut g = Vec::new();
                    if let Some(on) = search {
                        g.push(serde_json::json!({ "name": tools::GROUP_SEARCH, "label": "Search",
                                                   "kind": "search", "tools": ["web_search"], "default_on": on }));
                    }
                    if let Some(on) = images {
                        g.push(serde_json::json!({ "name": tools::GROUP_IMAGES, "label": "Images",
                                                   "kind": "images", "tools": [], "default_on": on }));
                    }
                    serde_json::Value::Array(g)
                }
            }
        }
        None => serde_json::json!([]),
    };
    // Sign-in: what the playground needs to START the flow - where to send
    // the visitor and which audience to ask for - plus whether the composer
    // is gated or the link is merely offered. The signer address is NOT
    // exposed: the browser never verifies a token, it only carries one.
    body["auth"] = match base_cfg.as_ref().and_then(|c| c.sso.clone()) {
        Some(s) => serde_json::json!({ "enabled": true, "required": s.required,
                                       "authorize_url": s.authorize_url, "aud": s.audience,
                                       // POST /v1/keys works here: a signed-in
                                       // visitor can derive a personal API key
                                       "keys": base_cfg.as_ref().map_or(false, |c| c.key_seed().is_some()) }),
        None => serde_json::json!({ "enabled": false }),
    };
    let vision_any = entries.iter().any(|e| e.cfg.vision && e.cfg.backend == "ggml");
    let service = base_cfg.as_ref().map(|c| c.vision_service.is_some()).unwrap_or(false);
    body["vision"] = serde_json::json!({
        "enabled": vision_any || service,
        "service": service,
        "max_images": base_cfg.as_ref().map(|c| c.max_images).unwrap_or(0),
        "max_bytes": base_cfg.as_ref().map(|c| c.max_image_bytes).unwrap_or(0),
    });
    // mm33: the playground shows video attach controls only for models that
    // opted in (per-entry `video` above); this block carries the byte cap
    // and the frame budget it should size the picker and its copy to
    let video_any = entries.iter().any(|e| e.cfg.video && e.cfg.vision && e.cfg.backend == "ggml");
    body["video"] = serde_json::json!({
        "enabled": video_any,
        "max_bytes": base_cfg.as_ref().map(|c| c.max_video_bytes).unwrap_or(0),
        "frames": base_cfg.as_ref().map(|c| c.video_frames).unwrap_or(0),
        // links are fetched in-enclave when the deployment allows it
        "remote_media": base_cfg.as_ref().map(|c| c.remote_media).unwrap_or(false),
    });
    respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
}

/// GET /search?q=... - the egress probe. Runs exactly the path a chat turn
/// would (same provider, same timeouts, same page fetches) and returns the
/// hits as JSON, so "does this deployment actually reach the internet" is one
/// curl and not a chat transcript to squint at.
///
/// Behind the SAME api_key gate as /v1, unlike the other playground routes.
/// `?url=` fetches an arbitrary URL from this deployment's egress identity and
/// hands back the text: left open, that is a general-purpose relay anyone can
/// point anywhere and have the enclave's address wear it. A deployment with no
/// api_key is open by policy (gate it by deploying PRIVATE), but where the
/// operator did set one, this must not be the hole in it.
/// This deployment's own hardware attestation, for the dialog behind the shield
/// icon. OPEN, like /models: what the hardware is has to be readable BEFORE you
/// decide to type into the box, so putting it behind the deployment's API key
/// would defeat the purpose.
///
/// Failure is normal and is reported as such: a deployment with no egress leg
/// cannot reach the platform API at all, and the dialog then falls back to the
/// deployment id and the verify-it-yourself links.
fn handle_attestation(req: IncomingRequest, out: ResponseOutparam) {
    let host = req.authority();
    match attest::document(host.as_deref()) {
        Ok(doc) => respond_public_json(out, 200, doc.to_string().as_bytes()),
        // 503, not 500: nothing is broken in the app - the attestation is
        // momentarily unreachable from in here, and the page says so. Same
        // open-CORS shape as success, so a cross-origin verifier reads the
        // real reason instead of an opaque network error.
        Err(e) => respond_public_json(
            out,
            503,
            serde_json::json!({ "error": { "message": e, "type": "invalid_request_error" } })
                .to_string()
                .as_bytes(),
        ),
    }
}

/// Per-deployment /.well-known files - Android's assetlinks.json, Apple's
/// apple-app-site-association - for the mobile shells wrapping this app. The
/// VALUES ride the deployment config (`well_known` object, filename -> JSON),
/// because they carry per-customer signing-cert fingerprints and team ids
/// that must never require republishing the wasm.
fn well_known_lookup(raw: &serde_json::Value, name: &str) -> Option<String> {
    raw.get("well_known")?
        .as_object()?
        .get(name)
        .map(|v| v.to_string())
}

fn handle_search_probe(
    raw: &serde_json::Value,
    req: IncomingRequest,
    query: &str,
    out: ResponseOutparam,
) {
    let cfg = match config::from_value(raw.clone()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    if !authorized(&cfg, &req) {
        return json_err(out, 401, "missing or invalid API key");
    }
    let Some(scfg) = cfg.search_cfg() else {
        return json_err(out, 501, "web search is not enabled on this deployment");
    };
    // ?url=<page> fetches and extracts ONE page, skipping the provider. It
    // separates the two things that can be broken - "can this deployment
    // reach the web at all" from "is the search provider talking to us" -
    // which otherwise fail identically from the outside.
    if let Some(u) = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("url="))
        .map(percent_decode_query)
    {
        return match search::fetch_page(scfg, &u) {
            Ok(text) => {
                let body = serde_json::json!({
                    "url": u,
                    "chars": text.chars().count(),
                    "preview": text.chars().take(600).collect::<String>(),
                });
                respond_bytes(out, 200, "application/json", body.to_string().as_bytes())
            }
            Err(e) => json_err(out, 502, &e),
        };
    }
    let q = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("q="))
        .map(percent_decode_query)
        .unwrap_or_default();
    if q.trim().is_empty() {
        return json_err(out, 400, "usage: GET /search?q=<query> | GET /search?url=<page>");
    }
    let t0 = now_ms();
    match search::search(scfg, &q) {
        Ok(hits) => {
            let body = serde_json::json!({
                "query": q,
                "provider": scfg.provider,
                "ms": now_ms().saturating_sub(t0),
                "hits": hits.iter().map(|h| serde_json::json!({
                    "title": h.title, "url": h.url, "snippet": h.snippet,
                    "body_chars": h.body.as_ref().map(|b| b.chars().count()),
                })).collect::<Vec<_>>(),
            });
            respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
        }
        Err(e) => json_err(out, 502, &e),
    }
}

/// GET /tools - the tool-leg probe, and the exact counterpart of /search?q=.
///
/// Resolving the registry is where a tools deployment goes wrong: an MCP server
/// that will not answer, a `$SECRET` nobody set, a name collision that silently
/// dropped an entry. All of those look identical from a chat window - the model
/// simply never calls the thing - so this runs the same resolution a turn runs
/// and shows what came back, with no inference in the way.
///
/// `?call=<name>&args=<json>` then executes ONE tool, which separates "can this
/// deployment see the tool" from "does the tool work". Behind the API key,
/// because it reaches an endpoint from this deployment's egress identity.
fn handle_tools_probe(
    raw: &serde_json::Value,
    req: IncomingRequest,
    query: &str,
    out: ResponseOutparam,
) {
    let cfg = match config::from_value(raw.clone()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    if !authorized(&cfg, &req) {
        return json_err(out, 401, "missing or invalid API key");
    }
    let Some(tcfg) = &cfg.tools else {
        return json_err(out, 501, "no tools are configured on this deployment");
    };
    let param = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
            .map(percent_decode_query)
    };
    let t0 = now_ms();
    let b = builtins_of(&cfg);
    let mut reg = tools::build(tcfg, b, &|_| {});
    let discover_ms = now_ms().saturating_sub(t0);
    if let Some(name) = param("call") {
        let args: serde_json::Value = match param("args") {
            Some(a) => match serde_json::from_str(&a) {
                Ok(v) => v,
                Err(e) => return json_err(out, 400, &format!("args is not valid JSON: {e}")),
            },
            None => serde_json::json!({}),
        };
        // no attached images and no stream to tick on a probe call: a
        // view_image probe reports "no image", which is itself the answer
        let r = tools::call(&mut reg, tcfg, b, &name, &args, &[], || now_ms() as u64, &|_| {});
        let mut body = serde_json::json!({
            "name": name, "arguments": args, "ok": !r.is_error, "ms": r.ms,
            "result": r.text,
        });
        if !r.sources.is_empty() {
            body["sources"] = serde_json::json!(r.sources);
        }
        return respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
    }
    let body = serde_json::json!({
        "discover_ms": discover_ms,
        "max_calls": tcfg.max_calls,
        "max_failed_calls": tcfg.max_failed_calls,
        "max_repeat_calls": tcfg.max_repeat_calls,
        "limit_cooldown_s": tcfg.limit_cooldown_s,
        "compact_at": tcfg.compact_at,
        "compact_force_at": tcfg.compact_force_at,
        "max_seconds": tcfg.max_seconds,
        "wait_max_s": tcfg.wait_max_s,
        "keep_results": tcfg.keep_results,
        "max_agents": tcfg.max_agents,
        "max_agent_depth": tcfg.max_agent_depth,
        "ledger": tcfg.ledger.json(),
        "ledger_chars": tcfg.ledger_chars,
        "verify": tcfg.verify,
        "verify_pass": tcfg.verify_pass,
        "default_on": tcfg.default_on,
        "notes": reg.notes,
        "tools": reg.tools.iter().map(|t| serde_json::json!({
            "name": t.name,
            "description": t.description,
            "source": match &t.src {
                tools::ToolSrc::Builtin(_) => "builtin".to_string(),
                tools::ToolSrc::Http(_) => "http".to_string(),
                tools::ToolSrc::Mcp { server, remote } =>
                    format!("mcp[{server}]:{remote}"),
                // the probe resolves the deployment's registry, which never
                // holds a client-declared tool
                tools::ToolSrc::Client => "client".to_string(),
            },
            "parameters": t.parameters,
            // what the tool IS beyond its schema (tools::ToolMeta): the
            // switch it sits under, pictures in and out, its own budgets.
            // For an MCP tool these came from the server's `_meta`, which
            // is the one thing a probe cannot show any other way.
            "group": t.meta.group,
            "images": t.meta.images,
            "result": t.meta.result,
            "timeout_s": t.meta.timeout_s,
            "max_chars": t.meta.max_chars,
            "user": t.meta.user,
            "route": t.meta.route,
            "route_arg": t.meta.route_arg,
            "defer": t.meta.defer,
        })).collect::<Vec<_>>(),
    });
    respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
}

/// `+`-and-`%XX` decode for one query-string value.
fn percent_decode_query(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(v) => {
                    out.push(v);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle_models(raw: &serde_json::Value, req: IncomingRequest, out: ResponseOutparam) {
    let base = match config::from_value(raw.clone()) {
        Ok(c) => c,
        Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
    };
    if !authorized(&base, &req) {
        return json_err(out, 401, "missing or invalid API key");
    }
    let entries = available_models(raw);
    let data: Vec<serde_json::Value> = if entries.is_empty() {
        // nothing servable attached: advertise the configured name so SDK
        // flows still see a model id (requests will explain what to attach)
        vec![serde_json::json!({ "id": base.name, "object": "model", "owned_by": "enclave-deployment" })]
    } else {
        entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                serde_json::json!({
                    "id": e.cfg.name, "object": "model", "owned_by": "enclave-deployment",
                    "enclave": { "volume": e.volume, "backend": e.cfg.backend,
                             "bytes": e.bytes, "default": i == 0 },
                })
            })
            .collect()
    };
    let body = serde_json::json!({ "object": "list", "data": data });
    respond_bytes(out, 200, "application/json", body.to_string().as_bytes());
}

/// Does this path address an open conversation? Exactly `/c`, `/c/`, or
/// `/c/<id>` with an optional trailing slash. Deeper paths are REFUSED rather
/// than served the page: the page pins its <base> by stripping one `/c/<id>`
/// segment, so `/c/a/b` would load a playground whose every fetch resolves one
/// directory too deep and 404s. A wrong URL should fail as a wrong URL.
fn is_chat_path(p: &str) -> bool {
    if p == "/c" || p == "/c/" {
        return true;
    }
    match p.strip_prefix("/c/") {
        Some(rest) => {
            let id = rest.trim_end_matches('/');
            !id.is_empty() && !id.contains('/')
        }
        None => false,
    }
}

struct Component;

impl Guest for Component {
    fn handle(req: IncomingRequest, out: ResponseOutparam) {
        SHIELD_OFF.with(|s| s.set(shield_header_off(&req.headers().get(&"x-enclave-shield".to_string()))));
        let raw = match config::load_raw() {
            Ok(v) => v,
            Err(e) => return json_err(out, 500, &format!("configuration error: {e}")),
        };
        let pq = req.path_with_query().unwrap_or_default();
        let path = pq.split('?').next().unwrap_or("/");
        let query = pq.split_once('?').map(|(_, q)| q).unwrap_or("");
        let method = req.method();
        match (method, path) {
            (Method::Get, "/") | (Method::Get, "") => {
                respond_bytes(out, 200, "text/html; charset=utf-8", CHAT_HTML.as_bytes())
            }
            // The open conversation is addressed by PATH (/c/<id>), so every one
            // of those paths serves the same page and the client reads the id
            // out of its own pathname. Nothing here resolves the id: it is an
            // IndexedDB key in ONE browser profile, so this deployment has never
            // heard of it and could not honour it if it wanted to.
            (Method::Get, p) if is_chat_path(p) => {
                respond_bytes(out, 200, "text/html; charset=utf-8", CHAT_HTML.as_bytes())
            }
            (Method::Get, "/emoji.woff2") => respond_asset(out, "font/woff2", EMOJI_WOFF2),
            (Method::Get, "/favicon.svg") | (Method::Get, "/icon.svg") => {
                respond_asset(out, "image/svg+xml", FAVICON_SVG.as_bytes())
            }
            (Method::Get, "/favicon.ico") => respond_asset(out, "image/x-icon", FAVICON_ICO),
            (Method::Get, "/apple-touch-icon.png")
            | (Method::Get, "/apple-touch-icon-precomposed.png") => {
                respond_asset(out, "image/png", TOUCH_ICON_PNG)
            }
            (Method::Get, "/icon-192.png") => respond_asset(out, "image/png", ICON_192_PNG),
            (Method::Get, "/icon-512.png") => respond_asset(out, "image/png", ICON_512_PNG),
            (Method::Get, "/icon-maskable-512.png") => {
                respond_asset(out, "image/png", ICON_MASKABLE_PNG)
            }
            // One document answers all three paths and scrolls itself to the
            // section the path names. Default caching, not immutable: at a
            // stable custom domain an updated policy must actually reach
            // people.
            (Method::Get, "/legal") | (Method::Get, "/privacy") | (Method::Get, "/terms") => {
                respond_bytes(out, 200, "text/html; charset=utf-8", LEGAL_HTML.as_bytes())
            }
            // no-cache rather than immutable: at a stable custom domain these
            // two are how a NEW version announces itself, so they must never
            // outlive the version that served them
            (Method::Get, "/manifest.webmanifest") => respond_with_cache(
                out,
                200,
                "application/manifest+json",
                MANIFEST_JSON,
                Some("no-cache"),
            ),
            (Method::Get, "/sw.js") => respond_with_cache(
                out,
                200,
                "text/javascript; charset=utf-8",
                SW_JS.replace("__REV__", ASSET_REV).as_bytes(),
                Some("no-cache"),
            ),
            (Method::Get, "/d2h") => handle_d2h(&raw, query, out),
            (Method::Get, p) if p.starts_with("/.well-known/") => {
                match well_known_lookup(&raw, &p["/.well-known/".len()..]) {
                    Some(body) => respond_public_json(out, 200, body.as_bytes()),
                    None => json_err(
                        out,
                        404,
                        "no such well-known file; this deployment's config declares none by that name under \"well_known\"",
                    ),
                }
            }
            (Method::Get, "/ping") => respond_bytes(
                out,
                200,
                "application/json",
                format!("{{\"ok\":true,\"pong\":true,\"t\":{}}}", now_ms()).as_bytes(),
            ),
            (Method::Get, "/models") => handle_model_list(&raw, out),
            (Method::Get, "/attestation") => handle_attestation(req, out),
            (Method::Get, "/search") => handle_search_probe(&raw, req, query, out),
            (Method::Get, "/tools") => handle_tools_probe(&raw, req, query, out),
            (Method::Get, "/warmup") => handle_warmup(&raw, query, &req, out),
            // the popup sign-in's landing pad: same-origin with the opener
            // again, so it may hand the return fragment over and close (see
            // src/sso-return.html). Open like the page that carries the
            // sign-in button, for the same reason.
            (Method::Get, "/sso-app") | (Method::Get, "/sso-app/return") => {
                respond_bytes(out, 200, "text/html; charset=utf-8", SSO_APP_HTML.as_bytes())
            }
            (Method::Get, "/sso-return") => {
                respond_bytes(out, 200, "text/html; charset=utf-8", SSO_RETURN_HTML.as_bytes())
            }
            // the two generation routes carry the sign-in gate; see
            // require_user() for why the rest of the playground stays open
            (Method::Post, "/chat") => match require_user(&raw, &req) {
                Ok(()) => handle_chat(&raw, req, out),
                Err(e) => json_err(out, 401, &e),
            },
            (Method::Post, "/title") => match require_user(&raw, &req) {
                Ok(()) => handle_title(&raw, req, out),
                Err(e) => json_err(out, 401, &e),
            },
            (Method::Post, "/v1/chat/completions") => handle_completions(&raw, req, out),
            (Method::Get, "/v1/models") => handle_models(&raw, req, out),
            (Method::Post, "/v1/keys") => handle_keys(&raw, req, out),
            _ => json_err(
                out,
                404,
                "not found; routes: GET /, GET /c/<chat>, GET /favicon.svg, GET /favicon.ico, GET /apple-touch-icon.png, GET /icon-192.png, GET /icon-512.png, GET /icon-maskable-512.png, GET /manifest.webmanifest, GET /sw.js, GET /.well-known/<file>, GET /emoji.woff2, GET /ping, GET /models, GET /sso-return, GET /sso-app, GET /attestation, GET /search, GET /warmup, GET /v1/models, POST /v1/chat/completions, POST /v1/keys, POST /chat, POST /title",
            ),
        }
    }
}

bindings::export!(Component with_types_in bindings);

#[cfg(test)]
mod tests_2026_08_01 {
    //! Seams added in the 2026-08-01 perf campaign: sparse logits rows,
    //! prompt-lookup proposals, and the piece-table detokenizer. Each was
    //! validated live; these pin the contracts against regression.
    use super::*;

    // ---- Detok::Table: UTF-8 withholding across piece boundaries ----
    fn table(pieces: &[&[u8]]) -> (Vec<u8>, Vec<u32>) {
        let mut bytes = Vec::new();
        let mut offsets = vec![0u32];
        for p in pieces {
            bytes.extend_from_slice(p);
            offsets.push(bytes.len() as u32);
        }
        (bytes, offsets)
    }

    #[test]
    fn table_detok_withholds_split_chars() {
        // token 0 = "a" + first 2 bytes of a 4-byte emoji; token 1 = the rest
        let emoji = "\u{1F600}".as_bytes(); // 4 bytes
        let t0: Vec<u8> = [b"a" as &[u8], &emoji[..2]].concat();
        let t1: Vec<u8> = [&emoji[2..], b"b" as &[u8]].concat();
        let (bytes, offsets) = table(&[&t0, &t1]);
        let mut d = Detok::Table { pieces: &bytes, offsets: &offsets, pending: Vec::new() };
        // first step: only "a" is complete; the split emoji waits
        assert_eq!(d.step(0).as_deref(), Some("a"));
        // second step completes the emoji and adds "b"
        assert_eq!(d.step(1).as_deref(), Some("\u{1F600}b"));
    }

    #[test]
    fn table_detok_empty_and_out_of_range() {
        let (bytes, offsets) = table(&[b"hi", b""]);
        let mut d = Detok::Table { pieces: &bytes, offsets: &offsets, pending: Vec::new() };
        assert_eq!(d.step(0).as_deref(), Some("hi"));
        assert_eq!(d.step(1), None); // empty piece
        assert_eq!(d.step(999), None); // out of range = ignored, not a panic
    }

    // ---- lookup_propose ----
    #[test]
    fn lookup_prefers_most_recent_match() {
        // ...1 2 3 9... then ...1 2 3 7... then key 1 2 3 -> most recent
        // continuation is 7
        let gen = vec![1, 2, 3, 9, 5, 1, 2, 3, 7, 6, 1, 2, 3];
        let prop = lookup_propose(&[], &gen, 3, 4);
        assert_eq!(prop, vec![7, 6, 1, 2]);
    }

    #[test]
    fn lookup_spans_prompt_and_generation() {
        // the match lives in the PROMPT, the key at the generation tail
        let prompt = vec![10, 11, 12, 13, 14];
        let gen = vec![10, 11, 12];
        let prop = lookup_propose(&prompt, &gen, 3, 8);
        assert_eq!(prop, vec![13, 14, 10, 11, 12]);
    }

    #[test]
    fn lookup_no_match_is_empty() {
        assert!(lookup_propose(&[1, 2, 3], &[4, 5, 6], 3, 4).is_empty());
        assert!(lookup_propose(&[], &[1, 2], 3, 4).is_empty()); // too short
    }

    #[test]
    fn lookup_self_overlap_predicts_repetition() {
        // a pure run: the MOST RECENT match sits one position back, so its
        // continuation is bounded by the sequence end - one token proposed,
        // still a correct prediction of the run continuing (recency beats
        // proposal length by design; older matches would propose more)
        let gen = vec![7, 7, 7, 7, 7];
        let prop = lookup_propose(&[], &gen, 3, 2);
        assert_eq!(prop, vec![7]);
    }

    // ---- sparse/dense row parsing (byte cores; wit Tensors abort on host) ----
    #[test]
    fn rows_sparse_roundtrip() {
        // 2 rows x K=2: ids [[5,9],[3,1]], vals [[2.0,1.0],[4.0,3.0]]
        let ids: Vec<u8> = [5i32, 9, 3, 1].iter().flat_map(|v| v.to_le_bytes()).collect();
        let vals: Vec<u8> = [2.0f32, 1.0, 4.0, 3.0].iter().flat_map(|v| v.to_le_bytes()).collect();
        let rows = sparse_rows(&ids, &vals, 2).unwrap();
        assert_eq!(rows[0].ids.as_deref(), Some(&[5u32, 9][..]));
        assert_eq!(rows[1].vals, vec![4.0, 3.0]);
    }

    #[test]
    fn rows_dense_fallback_checks_shape() {
        let vals: Vec<u8> = [1.0f32, 2.0, 3.0, 4.0].iter().flat_map(|v| v.to_le_bytes()).collect();
        let rows = dense_rows(&vals, 1, 4).unwrap();
        assert!(rows[0].ids.is_none());
        assert_eq!(rows[0].vals, vec![1.0, 2.0, 3.0, 4.0]);
        // wrong vocab = loud error, not silent garbage
        assert!(dense_rows(&vals, 1, 5).is_err());
    }

    #[test]
    fn rows_malformed_sparse_rejected() {
        let ids: Vec<u8> = [1i32, 2, 3].iter().flat_map(|v| v.to_le_bytes()).collect();
        let vals: Vec<u8> = [1.0f32, 2.0].iter().flat_map(|v| v.to_le_bytes()).collect();
        assert!(sparse_rows(&ids, &vals, 1).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_warmup_preserves_loop_budget_without_private_messages() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({"max_calls": 32, "max_agents": 8})).unwrap();
        for setting in [serde_json::json!(true), serde_json::json!(false), serde_json::json!({"max_calls": 4, "persist": true})] {
            let req = warm_request(&serde_json::json!({"loop": setting, "messages": [{"role":"user","content":"private"}], "caller":"spoof"}), None).unwrap();
            assert_eq!(tc.budget(req.loop_.as_ref()), tc.budget(Some(&setting)));
            assert_eq!(req.messages.len(), 1);
            assert_eq!(req.messages[0].content, "warm");
            assert!(req.caller.is_none());
        }
    }

    #[test]
    fn startup_warmup_keeps_defaults_and_bounds_feature_branches() {
        let plan = startup_prefix_variants();
        assert_eq!(plan.len(), 5);
        assert_eq!(plan[0].1, serde_json::json!({}));
        let requests: Vec<_> = plan.iter().map(|(_, v)| warm_request(v, None).unwrap()).collect();
        assert!(requests[0].tools.is_none());
        assert_eq!(requests[1].loop_, Some(serde_json::json!(true)));
        assert_eq!(requests[2].web_search, Some(serde_json::json!("off")));
        assert_eq!(requests[3].loop_, Some(serde_json::json!(true)));
        assert_eq!(requests[4].tools, Some(serde_json::json!(false)));
        assert_eq!(requests[4].image_gen, Some(serde_json::json!("off")));
    }

    #[test]
    fn warmup_identity_comes_only_from_verified_credentials() {
        let switches = serde_json::json!({"caller":"attacker", "user":"attacker",
            "messages":[{"role":"user","content":"private text"}], "loop":true});
        let anonymous = warm_request(&switches, None).unwrap();
        assert!(anonymous.caller.is_none());
        let signed_in = warm_request(&switches, Some("acct_verified")).unwrap();
        assert_eq!(signed_in.caller.as_deref(), Some("acct_verified"));
        assert_eq!(signed_in.messages[0].content, "warm");
        assert_eq!(signed_in.loop_, Some(serde_json::json!(true)));
    }


    #[test]
    fn stash_notes_name_tools_for_what_they_do() {
        let png = vec![1u8, 2, 3];
        let mk = |role: &str| {
            let mut m = ChatMsg::text(role, "make it bigger");
            m.images = vec![png.clone()];
            m
        };
        // generated image on an ASSISTANT message, transformer only: the
        // note must not promise looking, and must not say "the user attached"
        let mut msgs = vec![ChatMsg::text("user", "draw a tiger"), mk("assistant")];
        let stash = stash_images_for_tool(&mut msgs, None, Some("upscale_image"));
        assert_eq!(stash.len(), 1);
        assert!(msgs[1].content.contains("this reply of yours produced"), "{}", msgs[1].content);
        assert!(msgs[1].content.contains("no tool to view"), "{}", msgs[1].content);
        assert!(msgs[1].content.contains("upscale_image"), "{}", msgs[1].content);
        assert!(msgs[1].images.is_empty());
        // user attachment, reader AND transformer armed: both named, both verbs
        let mut msgs = vec![mk("user")];
        let _ = stash_images_for_tool(&mut msgs, Some("view_image"), Some("upscale_image"));
        let c = &msgs[0].content;
        assert!(c.contains("the user attached"), "{c}");
        assert!(c.contains("view_image") && c.contains("look at"), "{c}");
        assert!(c.contains("upscale_image") && c.contains("new image"), "{c}");
        // an EARLIER assistant image gets the generated wording
        let mut msgs = vec![mk("assistant"), mk("user")];
        let _ = stash_images_for_tool(&mut msgs, Some("view_image"), None);
        assert!(msgs[0].content.contains("generated earlier"), "{}", msgs[0].content);
        assert!(msgs[0].images.is_empty());
    }

    #[test]
    fn image_transformer_preserves_local_and_delegated_vision() {
        for (local, delegated) in [(true, false), (true, true), (false, true)] {
            let mut older = ChatMsg::text("user", "first image");
            older.images = vec![vec![1, 2]];
            let mut latest = ChatMsg::text("user", "describe this image");
            latest.images = vec![vec![3, 4], vec![5, 6]];
            let mut messages = vec![older, latest];
            let (tool_images, tool_vision) = prepare_tool_images(
                &mut messages, None, Some("upscale_image"), local, delegated,
            );
            assert!(!tool_vision, "the upscaler must not bypass vision");
            assert_eq!(tool_images, vec![vec![3, 4], vec![5, 6]]);
            assert_eq!(messages[0].images, vec![vec![1, 2]]);
            assert_eq!(messages[1].images, tool_images);
            assert_eq!(messages[1].content, "describe this image");
        }
    }

    #[test]
    fn image_reader_owns_only_nonlocal_vision() {
        for (local, delegated) in [(true, false), (true, true), (false, false), (false, true)] {
            let mut message = ChatMsg::text("user", "describe this image");
            message.images = vec![vec![1, 2, 3]];
            let mut messages = vec![message];
            let (images, tool_vision) = prepare_tool_images(
                &mut messages, Some("view_image"), Some("upscale_image"), local, delegated,
            );
            assert_eq!(images, vec![vec![1, 2, 3]]);
            assert_eq!(tool_vision, !local);
            assert_eq!(messages[0].images.is_empty(), !local);
            assert_eq!(messages[0].content.contains("call view_image"), !local);
        }
    }

    #[test]
    fn transformer_only_blind_model_keeps_honest_tool_note() {
        let mut message = ChatMsg::text("user", "upscale this");
        message.images = vec![vec![1, 2, 3]];
        let mut messages = vec![message];
        let (images, tool_vision) = prepare_tool_images(
            &mut messages, None, Some("upscale_image"), false, false,
        );
        assert!(tool_vision);
        assert_eq!(images, vec![vec![1, 2, 3]]);
        assert!(messages[0].images.is_empty());
        assert!(messages[0].content.contains("no tool to view"));
    }

    /// Routes the router serves statics from, spelled scope-relative the way
    /// the manifest and the worker's precache list must spell them (the app
    /// also serves under the /x/<id>/https/ prefix, where an absolute path
    /// would escape the app).
    const SHELL_ROUTES: &[&str] = &[
        "",
        "emoji.woff2",
        "favicon.svg",
        "favicon.ico",
        "apple-touch-icon.png",
        "manifest.webmanifest",
        "icon-192.png",
        "icon-512.png",
        "icon-maskable-512.png",
    ];

    #[test]
    fn manifest_parses_and_stays_base_relative() {
        let m: serde_json::Value =
            serde_json::from_slice(MANIFEST_JSON).expect("manifest is valid JSON");
        for key in ["start_url", "scope", "id"] {
            let v = m[key].as_str().unwrap_or_else(|| panic!("manifest has {key}"));
            assert!(
                !v.starts_with('/'),
                "manifest {key} must stay base-relative, got {v}"
            );
        }
        let icons = m["icons"].as_array().expect("manifest has icons");
        assert!(!icons.is_empty());
        for icon in icons {
            let src = icon["src"].as_str().expect("icon has src");
            assert!(
                SHELL_ROUTES.contains(&src),
                "manifest icon {src} is not a route the router serves"
            );
        }
    }

    #[test]
    fn sw_precache_list_matches_served_routes() {
        let list = SW_JS
            .split("var SHELL = [")
            .nth(1)
            .and_then(|rest| rest.split("];").next())
            .expect("sw.js declares var SHELL = [...]");
        let entries: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
        assert!(!entries.is_empty());
        for e in &entries {
            assert!(
                SHELL_ROUTES.contains(e),
                "sw.js precaches {e:?}, which the router does not serve"
            );
        }
        assert!(
            entries.contains(&""),
            "the page itself must be in the precache or offline serves nothing"
        );
    }

    #[test]
    fn well_known_serves_only_declared_files() {
        let raw = serde_json::json!({
            "well_known": {
                "assetlinks.json": [{ "relation": ["delegate_permission/common.handle_all_urls"] }],
                "apple-app-site-association": { "applinks": { "details": [] } }
            }
        });
        let body = well_known_lookup(&raw, "assetlinks.json").expect("declared file serves");
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("served body is JSON");
        assert!(parsed.is_array());
        assert!(well_known_lookup(&raw, "apple-app-site-association").is_some());
        assert!(well_known_lookup(&raw, "security.txt").is_none(), "undeclared name is a 404");
        assert!(well_known_lookup(&raw, "").is_none());
        assert!(well_known_lookup(&serde_json::json!({}), "assetlinks.json").is_none(), "no well_known key at all");
        assert!(
            well_known_lookup(&serde_json::json!({ "well_known": 7 }), "assetlinks.json").is_none(),
            "a non-object well_known serves nothing rather than panicking"
        );
    }

    #[test]
    fn sw_rev_is_stamped() {
        assert_eq!(ASSET_REV.len(), 16, "build.rs emits a 16-hex-char rev");
        assert!(ASSET_REV.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(
            SW_JS.contains("\"__REV__\""),
            "sw.js must carry the placeholder the /sw.js route stamps"
        );
        assert!(!SW_JS.replace("__REV__", ASSET_REV).contains("__REV__"));
    }

    fn search_of(t: &str) -> Option<String> {
        match parse_router_verdict(t, true, true) {
            Some(RouterVerdict::Search(q)) => Some(q),
            _ => None,
        }
    }
    fn image_of(t: &str) -> Option<String> {
        match parse_router_verdict(t, true, true) {
            Some(RouterVerdict::Image(p)) => Some(p),
            _ => None,
        }
    }

    /// A tiny real tokenizer, so the prompt-splitting tests exercise the same
    /// code path production does instead of a stand-in. Word level, unknown
    /// words map to [UNK]: the tests care about STRUCTURE (which runs of text
    /// became which parts), never about the specific ids.
    fn test_tokenizer() -> Tok {
        let json = r#"{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],
            "normalizer":null,"pre_tokenizer":{"type":"Whitespace"},"post_processor":null,
            "decoder":null,
            "model":{"type":"WordLevel","vocab":{"[UNK]":0,"before":1,"after":2,"caption":3,
            "this":4,"no":5,"pictures":6,"here":7,"slot":8},"unk_token":"[UNK]"}}"#;
        Tok::Local(Tokenizer::from_bytes(json.as_bytes()).expect("test tokenizer"))
    }

    #[test]
    fn the_shield_off_engine_is_used_only_with_shield_off_and_for_text() {
        let mut raw: serde_json::Value = serde_json::from_slice(config::APP_CONFIG_JSON).expect("embedded config is JSON");
        for (k, v) in [("model_volume", serde_json::json!("big")), ("name", serde_json::json!("big-35b")), ("backend", serde_json::json!("ggml")),
                       ("shield_off_engine", serde_json::json!({"url": "http://fast:80", "model": "m", "rep_penalty": 1.0, "top_k": 40})),
                       ("models", serde_json::json!({"small": {"name": "small"}}))] { raw[k] = v; }
        let cfg = config::resolve_entry(&raw, "big", serde_json::json!({})).unwrap();
        let text = Prompt { parts: vec![], text_ids: vec![1, 2], images: 0, marks: vec![] };
        let pic = Prompt { parts: vec![], text_ids: vec![1, 2], images: 1, marks: vec![] };
        assert!(shield_off_cfg(&cfg, &text, false).is_none(), "Shield on: nothing leaves the guest");
        assert!(shield_off_cfg(&cfg, &pic, true).is_none(), "a picture stays with the deployment's engine");
        let up = shield_off_cfg(&cfg, &text, true).unwrap();
        assert_eq!((up.backend.as_str(), up.upstream.as_deref(), up.name.as_str()), ("upstream", Some("http://fast:80"), "big-35b"));
        // one engine, one model: the other entries do not inherit it
        let other = config::resolve_entry(&raw, "small", raw["models"]["small"].clone()).unwrap();
        assert!(other.shield_off_engine.is_none());
        raw.as_object_mut().unwrap().remove("shield_off_engine");
        assert!(shield_off_cfg(&config::resolve_entry(&raw, "big", serde_json::json!({})).unwrap(), &text, true).is_none());
    }

    #[test]
    fn only_the_fronts_own_off_turns_shield_off() {
        assert!(shield_header_off(&[b"off".to_vec()]));
        for v in [vec![], vec![b"on".to_vec()], vec![b"OFF".to_vec()], vec![b"off".to_vec(), b"off".to_vec()], vec![b"".to_vec()]] {
            assert!(!shield_header_off(&v), "{v:?}");
        }
    }

    #[test]
    fn upstream_models_are_listed_by_name_after_held_models_and_need_an_http_engine() {
        // no volume attached: only the upstream entries can be listed, and only those naming an http(s) engine
        let mut raw: serde_json::Value = serde_json::from_slice(config::APP_CONFIG_JSON).expect("embedded config is JSON");
        raw["models"] = serde_json::from_str(r#"{"zz-ruby":{"backend":"upstream","name":"qwen4-35b-a3b-ruby","upstream":"http://ruby:80",
                                 "upstream_model":"qwen4-35b-a3b","tokenizer":"local"},
                      "aa-bad":{"backend":"upstream","name":"bad","upstream":"ftp://ruby"},
                      "aa-none":{"backend":"upstream","name":"none"}}"#).unwrap();
        let held = attached_volumes();
        let all = available_models(&raw);
        let up: Vec<&ModelEntry> = all.iter().filter(|e| e.cfg.backend == "upstream").collect();
        assert_eq!(up.len(), 1, "only the entry with an http engine");
        assert_eq!((up[0].volume.as_str(), up[0].cfg.name.as_str(), up[0].bytes), ("zz-ruby", "qwen4-35b-a3b-ruby", 0));
        assert_eq!(up[0].cfg.upstream.as_deref(), Some("http://ruby:80"));
        assert_eq!(up[0].cfg.upstream_model.as_deref(), Some("qwen4-35b-a3b"));
        // never the default: after every model the deployment holds
        assert!(all.iter().position(|e| e.cfg.backend == "upstream").unwrap() >= all.len() - 1 || held.is_empty());
        assert_eq!(targets_for(&up[0].cfg, "auto").len(), 1);
    }

    fn watch_with(budget: usize, reasoning: bool) -> UpstreamWatch {
        UpstreamWatch { budget, reasoning, forced: false, from: 0, checked: 0, pieces: 0, guard: LoopGuard::new(4) }
    }

    /// Feed `text` in pieces of the given lengths, in turn, wherever they fall in a word; the first verdict that is not Go.
    fn feed(w: &mut UpstreamWatch, tok: &Tok, out: &mut String, text: &str, cuts: &[usize]) -> Watch {
        let (mut at, mut n) = (0, 0);
        while at < text.len() {
            let to = (at + cuts[n % cuts.len()]).min(text.len());
            out.push_str(&text[at..to]);
            match w.after(tok, out, &text[at..to]) { Watch::Go => {} v => return v }
            (at, n) = (to, n + 1);
        }
        Watch::Go
    }

    #[test]
    fn an_upstream_think_budget_counts_tokens_not_pieces() {
        let tok = test_tokenizer();
        let varied = "this here no pictures before after caption slot no this pictures here after before slot caption \
                      here this before no slot pictures caption after no no here after this slot before caption pictures \
                      slot this after no caption here pictures before before this caption slot after pictures no here ";
        // half a word a piece, or several words: the same budget either way, to within one check
        for cuts in [&[2usize, 3][..], &[17, 9, 23]] {
            let (mut out, mut w) = (String::new(), watch_with(24, true));
            assert_eq!(feed(&mut w, &tok, &mut out, varied, cuts), Watch::CloseThink { by_loop: false }, "{cuts:?}");
            let n = w.tokens(&tok, &out);
            assert!((24..=24 + UpstreamWatch::CHECK_BYTES / 4).contains(&n), "{cuts:?}: {n}");
            out.push_str(THINK_CLOSE_TEXT);
            w.closed(&out);
            assert_eq!(w.tokens(&tok, &out), 0, "the next stream counts from its own start");
            assert_eq!(feed(&mut w, &tok, &mut out, varied, cuts), Watch::Go, "the budget is spent once");
        }
        // the model closing the block itself ends the count, wherever the pieces cut the tag
        let (mut out, mut w) = (String::new(), watch_with(0, true));
        for (piece, open) in [("this ", true), ("</thi", true), ("nk> here ", false)] {
            out.push_str(piece);
            assert_eq!(w.after(&tok, &out, piece), Watch::Go);
            assert_eq!(w.reasoning, open, "after {piece:?}");
        }
        assert!(!w.forced);
    }

    #[test]
    fn an_upstream_loop_closes_the_block_first_and_ends_the_reply_after() {
        let tok = test_tokenizer();
        let looped = "this here no pictures before ".repeat(40);
        // the pieces fall differently on every repeat; the guard must see one block all the same
        let (mut out, mut w) = (String::new(), watch_with(0, true));
        assert_eq!(feed(&mut w, &tok, &mut out, &looped, &[5, 13, 8]), Watch::CloseThink { by_loop: true });
        assert!(w.tokens(&tok, &out) < 80, "caught early, not at the cap: {}", w.tokens(&tok, &out));
        out.push_str(THINK_CLOSE_TEXT);
        w.closed(&out);
        // the answer is not condemned for the loop before it, but its own loop ends the reply
        assert_eq!(feed(&mut w, &tok, &mut out, "after caption slot here no this ", &[4]), Watch::Go);
        assert_eq!(feed(&mut w, &tok, &mut out, &looped, &[7, 3]), Watch::Stop);
        // off means off
        let (mut out, mut w) = (String::new(), watch_with(0, false));
        w.guard = LoopGuard::new(0);
        assert_eq!(feed(&mut w, &tok, &mut out, &looped, &[9]), Watch::Go);
    }

    #[test]
    fn tail_start_never_lands_inside_a_character() {
        assert_eq!(tail_start("abc", 8), 0);
        assert_eq!(tail_start("abcdef", 2), 4);
        // the offset falls inside the 3-byte dash: back to where the dash starts
        assert_eq!(tail_start("ab\u{2014}cd", 3), 2);
        assert_eq!(&"ab\u{2014}cd"[tail_start("ab\u{2014}cd", 4)..], "\u{2014}cd");
    }

    #[test]
    fn tok_text_spells_the_prompt_back_from_either_tokenizer() {
        let t = test_tokenizer();
        assert_eq!(tok_text(&t, &[4, 7]).unwrap(), "this here");
        // the host's piece table: specials are pieces like any other, so they come back as text
        let pieces = b"<|im_start|>user\nhi".to_vec();
        let host = Tok::Host { enc: std::cell::RefCell::new(None), pieces, offsets: vec![0, 12, 17, 19], think_close: vec![],
            assistant_open: vec![], volume: String::new() };
        assert_eq!(tok_text(&host, &[0, 1, 2]).unwrap(), "<|im_start|>user\nhi");
        assert!(tok_text(&host, &[3]).is_err(), "an id past the table is refused, not read out of bounds");
    }

    /// The app's own embedded defaults, which is what a deployment starts from.
    fn test_config() -> AppConfig {
        let v: serde_json::Value =
            serde_json::from_slice(config::APP_CONFIG_JSON).expect("embedded config is JSON");
        config::from_value(v).expect("embedded config parses")
    }

    fn chat_req(body: serde_json::Value) -> ChatReq {
        serde_json::from_value(body).expect("request parses")
    }

    #[test]
    fn request_can_disable_drafts_without_changing_the_deployment() {
        let raw = serde_json::json!({});
        let mut cfg = test_config();
        cfg.backend = "ggml".into();
        let disabled = chat_req(serde_json::json!({"messages":[],"speculative":false}));
        let ordinary = chat_req(serde_json::json!({"messages":[]}));
        for name in ["mtp", "lookup", "unavailable-draft-model"] {
            cfg.draft = Some(name.into());
            let (plan, note) = resolve_request_draft(&raw, &cfg, &disabled);
            assert!(matches!(plan, DraftPlan::Plain));
            assert_eq!(note.as_deref(), Some("disabled for this request"));
            assert_eq!(cfg.draft.as_deref(), Some(name));
        }
        // The next request still selects the configured MTP path.
        cfg.draft = Some("mtp".into());
        assert!(matches!(resolve_request_draft(&raw, &cfg, &ordinary).0, DraftPlan::Mtp));
    }

    #[test]
    fn request_cannot_enable_an_unconfigured_or_unsupported_draft() {
        let raw = serde_json::json!({});
        let mut cfg = test_config();
        let enabled = chat_req(serde_json::json!({"messages":[],"speculative":true}));
        cfg.backend = "ggml".into();
        cfg.draft = None;
        assert!(matches!(resolve_request_draft(&raw, &cfg, &enabled).0, DraftPlan::Plain));
        cfg.draft = Some("mtp".into());
        assert!(matches!(resolve_request_draft(&raw, &cfg, &enabled).0, DraftPlan::Mtp));
        cfg.backend = "onnx".into();
        assert!(matches!(resolve_request_draft(&raw, &cfg, &enabled).0, DraftPlan::Plain));
        assert!(serde_json::from_value::<ChatReq>(serde_json::json!({
            "messages":[],"speculative":"false"
        })).is_err());
    }

    /// The gate's whole job: a call never reaches the client, an answer is not
    /// delayed by more than the few characters it takes to tell them apart.
    #[test]
    fn a_tool_call_is_never_streamed_to_the_client() {
        let mut g = CallGate::new(true, false);
        let mut seen = String::new();
        for d in ["<tool", "_call>", "\n{\"name\": \"a\"", ", \"arguments\": {}}"] {
            if let Some(s) = g.push(d) {
                seen.push_str(&s);
            }
        }
        assert_eq!(seen, "", "the call leaked to the client");
        // and it was NOT lost: nothing executed it, so it is still deliverable
        assert!(g.flush().unwrap().contains("tool_call"));
    }

    #[test]
    fn an_ordinary_answer_flows_almost_immediately() {
        let mut g = CallGate::new(true, false);
        // "The" diverges from every opener on the first character
        assert_eq!(g.push("The").as_deref(), Some("The"));
        assert_eq!(g.push(" answer").as_deref(), Some(" answer"));
        assert_eq!(g.flush(), None);
    }

    /// Reasoning is not held back: a model that thinks for thirty seconds
    /// still streams for thirty seconds, and only the body is judged.
    #[test]
    fn reasoning_streams_while_the_body_waits() {
        let mut g = CallGate::new(true, true);
        assert_eq!(g.push("I should look this up.").as_deref(), Some("I should look this up."));
        // the tag flows; the newline after it is the start of the body, so it
        // waits with everything else until the body can be judged
        assert_eq!(g.push("\n</think>\n").as_deref(), Some("\n</think>"));
        assert_eq!(g.push("<tool_call>"), None);
        assert_eq!(g.push("{\"name\":\"a\"}"), None);
        // the reasoning went out, the call did not
        assert!(g.flush().unwrap().trim_start().starts_with("<tool_call>"));
    }

    /// qwen2.5-0.5b offered the search tools, 2026-12-22: an empty call and a
    /// result it wrote itself. Held as a call, nothing runs it, and the flush
    /// hands over the answer inside it - not the tags.
    #[test]
    fn an_imitated_call_is_flushed_as_its_answer() {
        let mut g = CallGate::new(true, false);
        for d in ["<tool_call>", "\n<tool_response>\n", "The fastest land animal is the cheetah.", "\n</tool_response>"] {
            assert_eq!(g.push(d), None, "held while it looks like a call");
        }
        assert_eq!(g.flush().as_deref(), Some("The fastest land animal is the cheetah."));
    }

    #[test]
    fn only_an_imitation_loses_its_tags() {
        let fake = "<tool_call>\n<tool_response>\nThe cheetah.\n</tool_response>";
        assert_eq!(reply_without_unrun_markup(fake), "The cheetah.");
        // a think block stays, the body after it is cleaned
        assert_eq!(reply_without_unrun_markup(&format!("Easy one.\n</think>\n{fake}")), "Easy one.\n</think>\n\nThe cheetah.");
        // a call that was ATTEMPTED is not an imitation: its own path handles it
        let attempted = "<tool_call>\n{\"name\": \"web_search\", \"arguments\": {\"query\": \"cheetah\"}}\n</tool_call>";
        assert_eq!(reply_without_unrun_markup(attempted), attempted);
        // an answer that EXPLAINS the tags is prose, and is never edited
        let prose = "The server wraps results in <tool_response> tags.";
        assert_eq!(reply_without_unrun_markup(prose), prose);
        // and a gate holding a real (unexecuted) call still delivers it whole
        let mut g = CallGate::new(true, false);
        assert_eq!(g.push(attempted), None);
        assert_eq!(g.flush().as_deref(), Some(attempted));
    }

    /// One deployment, two model families: the 35B keeps the deployment's
    /// qwen-xml, the catalog entry that names hermes gets hermes, and the
    /// deployment's tools block (credentials and all) is not restated.
    #[test]
    fn a_catalog_entry_may_name_its_own_call_format() {
        let mut raw: serde_json::Value = serde_json::from_slice(config::APP_CONFIG_JSON).unwrap();
        raw["tools"] = serde_json::json!({ "builtin": ["web_search"], "call_format": "qwen-xml" });
        let top = config::resolve_entry(&raw, "big", serde_json::json!({})).unwrap();
        assert_eq!(top.tools.unwrap().call_format, tools::CallFormat::QwenXml);
        let small = config::resolve_entry(&raw, "small", serde_json::json!({ "call_format": "hermes" })).unwrap();
        let t = small.tools.unwrap();
        assert_eq!(t.call_format, tools::CallFormat::Hermes);
        assert_eq!(t.builtin, vec!["web_search".to_string()]);
        // no tools block: the field has nothing to change and changes nothing
        raw.as_object_mut().unwrap().remove("tools");
        assert!(config::resolve_entry(&raw, "small", serde_json::json!({ "call_format": "hermes" })).unwrap().tools.is_none());
    }

    #[test]
    fn an_unarmed_gate_is_a_pipe() {
        let mut g = CallGate::new(false, false);
        assert_eq!(g.push("<tool_call>").as_deref(), Some("<tool_call>"));
        assert_eq!(g.flush(), None);
    }

    /// Who gets tools: the deployment has to configure them, the model has to
    /// be one the format was trained into, and the request has to want them.
    #[test]
    fn tools_are_off_until_everything_agrees() {
        let mut cfg = test_config();
        cfg.template = "chatml".into();
        let on = serde_json::json!({ "messages": [], "tools": true });
        // no config block at all
        assert!(tools_enabled(&cfg, &chat_req(on.clone())).is_none());

        cfg.tools = Some(
            serde_json::from_value(serde_json::json!({
                "http": [{ "name": "t", "url": "https://h/x" }]
            }))
            .unwrap(),
        );
        // configured and asked for
        assert!(tools_enabled(&cfg, &chat_req(on.clone())).is_some());
        // configured but the request said nothing, and default_on is false:
        // reaching outside is never a default someone inherits
        assert!(tools_enabled(&cfg, &chat_req(serde_json::json!({ "messages": [] }))).is_none());
        // ...unless the deployment says so
        cfg.tools.as_mut().unwrap().default_on = true;
        assert!(tools_enabled(&cfg, &chat_req(serde_json::json!({ "messages": [] }))).is_some());
        // an OpenAI client turns them off the way it knows how
        let off = serde_json::json!({ "messages": [], "tool_choice": "none" });
        assert!(tools_enabled(&cfg, &chat_req(off)).is_none());
        // a template the format was never trained into gets nothing
        cfg.template = "llama3".into();
        assert!(tools_enabled(&cfg, &chat_req(on)).is_none());
    }

    /// A search the user asked for that could not be run must not kill the
    /// turn: the model is told, in the turn, and instructed to say the answer
    /// is unverified. (The retrieval failure itself degrades in finish_search;
    /// this pins the note that makes the degradation honest.)
    #[test]
    fn a_failed_search_leaves_the_turn_alive_with_a_note() {
        let mut msgs =
            vec![ChatMsg::text("system", "be brief"), ChatMsg::text("user", "what changed today?")];
        note_failed_search(&mut msgs, 1);
        assert!(msgs[1].content.starts_with("what changed today?"), "{}", msgs[1].content);
        assert!(msgs[1].content.contains("FAILED"), "{}", msgs[1].content);
        assert!(msgs[1].content.contains("unverified"), "{}", msgs[1].content);
        // the note rides the user turn, never the system prompt
        assert_eq!(msgs[0].content, "be brief");
    }

    /// The two switches are independent, and absent means the deployment's
    /// default: images on, search off. A user who will not send questions to a
    /// search provider keeps the picture generator the operator runs.
    #[test]
    fn search_and_images_switch_separately() {
        let req = |v: serde_json::Value| chat_req(v);
        // nothing said: each takes its own default, and they differ
        let bare = req(serde_json::json!({ "messages": [] }));
        assert!(bare.image_on(true));
        assert!(!bare.image_on(false));
        assert_eq!(bare.web_mode(false), WebMode::Off);
        // images off, search on: the combination one switch could never express
        let split = req(serde_json::json!({
            "messages": [], "image_gen": false, "web_search": "auto"
        }));
        assert!(!split.image_on(true));
        assert_eq!(split.web_mode(false), WebMode::Auto);
        // ...and the other way round
        let split = req(serde_json::json!({ "messages": [], "image_gen": "auto" }));
        assert!(split.image_on(false));
        assert_eq!(split.web_mode(false), WebMode::Off);
        assert!(!req(serde_json::json!({ "messages": [], "image_gen": "off" })).image_on(true));
    }

    /// TOOL GROUPS: one `tools` object switches every group, search and
    /// images included; the legacy switches still win for their own group.
    #[test]
    fn tool_groups_switch_through_one_field() {
        let req = |v: serde_json::Value| chat_req(v);
        // off-list: the named groups are withheld, the rest keep their default
        let r = req(serde_json::json!({ "messages": [], "tools": { "off": ["notebook", "images"] } }));
        assert!(!r.group_on("notebook", true));
        assert!(r.group_on("vm", true));
        assert!(!r.group_on("vm", false));
        assert!(!r.image_on(true), "images rides the group form when image_gen is absent");
        assert_eq!(r.web_mode(true), WebMode::Auto);
        assert!(r.tools_on(false), "an off-list arms the loop for what is left");
        // on-list: exactly the named groups, nothing else
        let r = req(serde_json::json!({ "messages": [], "tools": { "on": ["search"] } }));
        assert_eq!(r.web_mode(false), WebMode::Auto);
        assert!(!r.group_on("notebook", true));
        assert!(!r.image_on(true));
        assert!(r.tools_on(false));
        assert!(!req(serde_json::json!({ "messages": [], "tools": { "on": [] } })).tools_on(true));
        // the legacy switch wins for its group, whatever the object says
        let r = req(serde_json::json!({
            "messages": [], "web_search": "off", "tools": { "on": ["search", "vm"] }
        }));
        assert_eq!(r.web_mode(true), WebMode::Off);
        assert!(r.group_on("vm", false));
        // tool_choice "none" withholds every group
        let r = req(serde_json::json!({ "messages": [], "tool_choice": "none", "tools": { "on": ["vm"] } }));
        assert!(!r.group_on("vm", true));
    }

    /// With both lists live, a call is routed by its SOURCE. The client's own
    /// come back as `tool_calls` and end the turn; the deployment's are left
    /// for the loop to execute here, so the client never sees a call it has no
    /// way to run. This is what lets an agent hold its file tools and this
    /// deployment's web_search in the same answer.
    #[test]
    fn a_call_goes_to_whoever_owns_the_tool() {
        let mk = |name: &str, src: tools::ToolSrc| tools::Tool {
            name: name.into(),
            description: String::new(),
            parameters: tools::object_schema(None),
            src,
            meta: tools::ToolMeta::default(),
        };
        let all = vec![
            mk("read", tools::ToolSrc::Client),
            mk("web_search", tools::ToolSrc::Http(0)),
        ];
        let client_call = "<tool_call>\n{\"name\": \"read\", \"arguments\": {\"p\": \"x\"}}\n</tool_call>";
        let server_call =
            "<tool_call>\n{\"name\": \"web_search\", \"arguments\": {\"query\": \"x\"}}\n</tool_call>";

        // loop live: ours stays here, theirs goes back
        let mine = client_calls_in(client_call, Some(&all), true);
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].name, "read");
        assert!(
            client_calls_in(server_call, Some(&all), true).is_empty(),
            "a server tool must never be handed to the client to run"
        );

        // no loop: the plain passthrough, where every call found goes back -
        // including a name the client never declared, which it reports better
        // than this side can
        assert_eq!(client_calls_in(server_call, Some(&all), false).len(), 1);
        assert!(client_calls_in(client_call, None, false).is_empty());
    }

    /// A client that declares its OWN tools gets the passthrough: the array
    /// becomes a registry the prompt renders, the boolean extension stays the
    /// deployment-tools switch, and `tool_choice: "none"` still withholds
    /// everything.
    #[test]
    fn client_declared_tools_become_a_registry() {
        let r = chat_req(serde_json::json!({
            "messages": [],
            "tools": [{"type": "function", "function": {
                "name": "get_weather",
                "description": "Current weather for a city.",
                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
            }}],
        }));
        let list = r.client_tools().unwrap().expect("an array is the passthrough");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "get_weather");
        assert!(list[0].parameters["properties"]["city"].is_object());
        // the boolean extension is not an array and must not trip it
        assert!(chat_req(serde_json::json!({ "messages": [], "tools": true }))
            .client_tools().unwrap().is_none());
        assert!(chat_req(serde_json::json!({ "messages": [], "tools": [] }))
            .client_tools().unwrap().is_none());
        // the OpenAI off switch means off in this mode too
        let off = chat_req(serde_json::json!({
            "messages": [],
            "tools": [{"type": "function", "function": {"name": "x"}}],
            "tool_choice": "none",
        }));
        assert!(off.client_tools().unwrap().is_none());
        // a nameless entry is an error the client hears, not prose it waits
        // behind
        assert!(chat_req(serde_json::json!({
            "messages": [], "tools": [{"type": "function", "function": {}}],
        }))
        .client_tools()
        .is_err());
    }

    /// OpenAI tool history renders into the trained chatml forms: the
    /// assistant's calls as `<tool_call>` blocks, results as `<tool_response>`
    /// USER turns (named by matching the call id), consecutive results
    /// sharing one turn.
    #[test]
    fn client_tool_history_folds_into_trained_turns() {
        let r = chat_req(serde_json::json!({ "messages": [
            {"role": "user", "content": "weather in Oslo and Bergen?"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function", "function":
                    {"name": "get_weather", "arguments": "{\"city\": \"Oslo\"}"}},
                {"id": "call_2", "type": "function", "function":
                    {"name": "get_weather", "arguments": "{\"city\": \"Bergen\"}"}},
            ]},
            {"role": "tool", "tool_call_id": "call_1", "content": "12C, rain"},
            {"role": "tool", "tool_call_id": "call_2", "content": "9C, more rain"},
        ]}));
        let mut msgs = r.messages.clone();
        fold_tool_history(&mut msgs);
        assert_eq!(msgs.len(), 3, "two results share one user turn");
        assert_eq!(msgs[1].role, "assistant");
        // the STRING arguments were re-parsed, so the model sees real JSON
        assert!(msgs[1].content.contains("<tool_call>"), "{}", msgs[1].content);
        assert!(msgs[1].content.contains("\"city\":\"Oslo\""), "{}", msgs[1].content);
        assert_eq!(msgs[2].role, "user");
        assert!(msgs[2].content.contains("<tool_response>"));
        assert!(msgs[2].content.contains("get_weather"), "the id resolved to its name");
        assert!(msgs[2].content.contains("more rain"));
        // a turn with none of these shapes passes through untouched
        assert_eq!(msgs[0].content, "weather in Oslo and Bergen?");
    }

    /// The reply side of the passthrough: the call leaves as OpenAI
    /// `tool_calls` with STRING arguments, and the content keeps the
    /// reasoning while losing the call text.
    #[test]
    fn a_call_leaves_as_openai_tool_calls() {
        let text = "<think>\nneed the weather\n</think>\n<tool_call>\n\
                    {\"name\": \"get_weather\", \"arguments\": {\"city\": \"Oslo\"}}\n</tool_call>";
        let calls = tools::parse_calls(text);
        assert_eq!(calls.len(), 1);
        let j = openai_tool_calls(&calls, 0xabc, false);
        assert_eq!(j[0]["type"], "function");
        assert_eq!(j[0]["function"]["name"], "get_weather");
        assert!(j[0]["id"].as_str().unwrap().starts_with("call_"));
        assert!(j[0].get("index").is_none(), "index is the chunk schema's field");
        let args: serde_json::Value =
            serde_json::from_str(j[0]["function"]["arguments"].as_str().unwrap()).unwrap();
        assert_eq!(args["city"], "Oslo");
        // the streaming shape addresses calls by index
        assert_eq!(openai_tool_calls(&calls, 0xabc, true)[0]["index"], 0);
        // content: the reasoning survives, the call does not
        assert_eq!(visible_before_call(text), "<think>\nneed the weather\n</think>");
        // the bare-object form was ALL call
        assert_eq!(visible_before_call("{\"name\": \"x\", \"arguments\": {}}"), "");
    }

    /// `tool_choice` can force a call. It arrives as an instruction - this
    /// runtime has no grammar constraint - so all this proves is that the
    /// words reach the block.
    #[test]
    fn a_forced_tool_choice_reaches_the_block() {
        let named = chat_req(serde_json::json!({ "messages": [], "tool_choice":
            {"type": "function", "function": {"name": "get_weather"}} }));
        assert_eq!(named.tool_must_call().as_deref(), Some("get_weather"));
        let any = chat_req(serde_json::json!({ "messages": [], "tool_choice": "required" }));
        assert_eq!(any.tool_must_call().as_deref(), Some(""));
        assert_eq!(chat_req(serde_json::json!({ "messages": [] })).tool_must_call(), None);
        let list = [tools::Tool {
            name: "get_weather".into(),
            description: String::new(),
            parameters: serde_json::json!({"type": "object", "properties": {}}),
            src: tools::ToolSrc::Client,
            meta: tools::ToolMeta::default(),
        }];
        let block = tools::client_system_block(&list, Some("get_weather"));
        assert!(block.contains("<tools>"));
        assert!(block.contains("MUST call `get_weather`"), "{block}");
        assert!(tools::client_system_block(&list, Some("")).contains("MUST respond with"));
    }

    /// The subagent tree, end to end through the loop with a stand-in leg:
    /// a child gets its own call budget and what is LEFT of the clock, its
    /// report comes back as the call's result and its calls join the log;
    /// the count is the answer's however deep it nests, and a loop past the
    /// count or at the depth limit is refused with a reason, not run.
    #[test]
    fn subagents_are_counted_across_the_tree_and_bounded() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "max_seconds": 600, "agent_max_calls": 5,
            "max_agents": 2, "max_agent_depth": 2,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        // the stand-in leg: records what it was asked, spawns a grandchild
        // itself through the same tree (the way run_agent's loop would), and
        // reports
        let seen = std::cell::RefCell::new(Vec::<(u32, u32, u32, String, tools::Budget)>::new());
        let spawn = |s: AgentSpawn| {
            seen.borrow_mut().push((s.id, s.parent, s.depth, s.task.clone(), s.budget));
            // a grandchild from depth 1 is allowed once (count 2, depth 2)...
            let grand = s.tree.borrow_mut().try_spawn(s.depth);
            // ...and from depth 2 never
            let great = s.tree.borrow_mut().try_spawn(s.depth + 1);
            assert!(great.is_err(), "{great:?}");
            AgentReport {
                id: s.id,
                ok: true,
                text: format!("report of #{} (grandchild: {:?}); context was: {}", s.id, grand.is_ok(), s.context),
                ms: 1500,
                calls: 3,
                cut: false,
                log: vec![serde_json::json!({ "name": "t", "n": 1 })],
            }
        };
        let mut tl = ToolLoop::open(&tc, b, tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, Some(&spawn));
        assert!(tl.reg.find(tools::AGENT_TOOL).is_some(), "the root may spawn");
        let mut msgs = vec![ChatMsg::text("user", "build it")];
        tl.t0 -= 100_000; // 100s in: the child gets the remaining 500s
        let call = "<tool_call>{\"name\":\"spawn_agent\",\"arguments\":{\"task\":\"port the parser\",\"context\":\"files in /work\"}}</tool_call>";
        assert!(tl.step(call, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        {
            let s = seen.borrow();
            assert_eq!(s.len(), 1);
            let (id, parent, depth, task, budget) = &s[0];
            assert_eq!((*id, *parent, *depth, task.as_str()), (1, 0, 1, "port the parser"));
            assert_eq!(budget.max_calls, 5);
            assert!(budget.max_seconds <= 500 && budget.max_seconds >= 495, "{}", budget.max_seconds);
            assert!(budget.persist);
        }
        // the report is the result, and the child's log rode in marked
        let last = &msgs[msgs.len() - 1].content;
        assert!(last.contains("Subagent #1 finished (3 calls"), "{last}");
        assert!(last.contains("report of #1 (grandchild: true)"), "{last}");
        assert!(last.contains("files in /work"), "{last}");
        assert_eq!(tl.log.len(), 2, "{:?}", tl.log);
        assert_eq!(tl.log[0]["agent"], 1);
        assert_eq!(tl.log[1]["name"], "spawn_agent");
        assert_eq!(tl.calls, 1);
        // the grandchild used the second and last slot: the tree is full
        assert_eq!(tl.tree.borrow().spawned, 2);
        assert_eq!(tl.progress()["agents"], 2);
        assert!(tl.step(call, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        let last = &msgs[msgs.len() - 1].content;
        assert!(last.contains("limit of 2 subagents is reached"), "{last}");
        assert_eq!(seen.borrow().len(), 1, "a refused spawn must not run");
        // a fresh loop at the depth limit is never shown the tool at all
        let deep = ToolLoop::open_child(&tc, b, tc.budget(None), tl.tree.clone(), 2, 7, &nop, &nofmt, Some(&spawn));
        assert!(deep.reg.find(tools::AGENT_TOOL).is_none());
        assert!(deep.reg.notes.is_empty(), "{:?}", deep.reg.notes);
        // and without a leg to run one, neither is the root
        let none = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        assert!(none.reg.find(tools::AGENT_TOOL).is_none());
        // a brief with no task is refused before anything is counted
        let bare = "<tool_call>{\"name\":\"spawn_agent\",\"arguments\":{}}</tool_call>";
        let mut fresh = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, Some(&spawn));
        let mut m2 = vec![ChatMsg::text("user", "hi")];
        assert!(fresh.step(bare, &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert!(m2[2].content.contains("non-empty `task`"), "{}", m2[2].content);
        assert_eq!(fresh.tree.borrow().spawned, 0);
    }

    /// A call the model wrote for a reader that has left runs nothing: the
    /// step refuses it with the reason, and the loop is over. (The flag is
    /// per thread, and libtest gives every test its own.)
    #[test]
    fn a_call_written_for_a_reader_that_left_does_not_run() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "max_seconds": 60, "wait_max_s": 600,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        let call = "<tool_call>{\"name\":\"t\",\"arguments\":{}}</tool_call>";
        assert!(!client_gone());
        assert!(alive().is_ok());
        note_client_gone();
        assert!(client_gone());
        assert_eq!(alive(), Err("client disconnected".to_string()));
        let called = std::cell::Cell::new(false);
        let on_call = |_: &serde_json::Value| called.set(true);
        assert!(!tl.step(call, &mut msgs, &on_call, &|_| {}, &|_| {}));
        assert!(!called.get(), "a call for nobody must not be announced, let alone run");
        assert_eq!(tl.calls, 0);
        assert_eq!(tl.refused, Some(REFUSED_GONE));
        assert_eq!(msgs.len(), 1, "nothing was appended to the conversation");
    }

    /// The clock bounds the loop the way the call count does: told once,
    /// refused the second time. And a wait can never sleep past it - the cap
    /// handed to the call is what is LEFT, not the config's figure.
    #[test]
    fn the_tool_loop_stops_when_its_time_is_up() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "max_seconds": 60, "wait_max_s": 600,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        let call = "<tool_call>{\"name\":\"nope\",\"arguments\":{}}</tool_call>";
        // fresh: runs, and the client hears the budget beside the count
        let seen = std::cell::RefCell::new(serde_json::Value::Null);
        let on_call = |c: &serde_json::Value| *seen.borrow_mut() = c.clone();
        assert!(tl.step(call, &mut msgs, &on_call, &|_| {}, &|_| {}));
        assert_eq!(seen.borrow()["n"], 1);
        assert_eq!(seen.borrow()["of"], 32);
        assert_eq!(seen.borrow()["max_seconds"], 60);
        assert_eq!(tl.left_s(), 60);
        // the loop opened a while ago
        tl.t0 -= 61_000;
        assert_eq!(tl.left_s(), 0);
        let notes = std::cell::RefCell::new(Vec::new());
        let on_note = |n: &str| notes.borrow_mut().push(n.to_string());
        assert!(tl.step(call, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.calls, 1, "a call past the clock must not run");
        assert!(msgs.last().unwrap().content.contains("wall-clock budget"), "{}", msgs.last().unwrap().content);
        assert!(notes.borrow()[0].contains("time budget"), "{:?}", notes.borrow());
        // told once; the second offence ends the turn
        assert!(!tl.step(call, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.refused, Some(REFUSED_TIME));
        // a wait in a loop with 20s left may sleep 20s, whatever the config cap
        tl.t0 = now_ms() - 40_000;
        assert_eq!(tl.left_s(), 20);
        assert_eq!(tc.wait_max_s.min(tl.left_s()), 20);
    }

    /// A long loop condenses the results it has already acted on: the newest
    /// `keep_results` stay whole, older ones keep their head and tail, and a
    /// persisting loop reads its own progress under every result.
    #[test]
    fn old_results_are_condensed_and_progress_is_stated() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "keep_results": 2,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        assert!(tl.budget.persist);
        let mut msgs = vec![ChatMsg::text("user", "make the tests pass")];
        // the "no such tool" result is short; pad it through the log so the
        // condenser has something to cut
        // distinct calls: the same call in a row counts toward
        // max_repeat_calls, and that is not this test
        let call = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        for i in 0..4 {
            assert!(tl.step(&call(i), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
            // the progress line rides under a persisting loop's results
            // (the default cooldown makes the count one of calls with no
            // break of a minute between them)
            assert!(tl.results[i].2.contains(&format!("[loop: call {}; {} of 32 with no break of 60 seconds", i + 1, i + 1)), "{}", tl.results[i].2);
            // stand in for a long test log: the loop condenses what IT
            // recorded, so lengthen the recorded copy and the turn together
            let long = format!("run {i} BEGIN {} END run {i}", "log line\n".repeat(200));
            let idx = msgs.len() - 1;
            msgs[idx].content = tools::response_turn("nope", &long);
            tl.results[i].2 = long;
            tl.compact(&mut msgs);
        }
        assert_eq!(tl.calls, 4);
        // results sit at msgs[2], [4], [6], [8]; the newest two are whole
        assert!(!msgs[8].content.contains("elided"), "{}", msgs[8].content);
        assert!(!msgs[6].content.contains("elided"), "{}", msgs[6].content);
        assert!(msgs[4].content.contains("elided"), "{}", msgs[4].content);
        assert!(msgs[2].content.contains("elided"), "{}", msgs[2].content);
        // head and tail survive: what was run, and how it ended
        assert!(msgs[2].content.contains("run 0 BEGIN"), "{}", msgs[2].content);
        assert!(msgs[2].content.contains("END run 0"), "{}", msgs[2].content);
        assert!(msgs[2].content.len() < 1200, "{}", msgs[2].content.len());
        // the progress line is not under a quick answer's results
        let mut quick = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut m2 = vec![ChatMsg::text("user", "hi")];
        assert!(quick.step(&call(0), &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert!(!m2[2].content.contains("[loop:"), "{}", m2[2].content);
        // short results are left alone by the condenser
        assert_eq!(condense("short"), None);
    }

    /// What a call returned reaches the person on its live event - a failure's
    /// error text above all, since nothing else says why it failed - cut at
    /// RESULT_EVENT_CHARS, and stays out of the answer's stats.
    #[test]
    fn a_results_text_rides_its_live_event_and_not_the_stats() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 8, "http": [{ "name": "run_vm_command", "url": "https://h/run" }]
        }))
        .unwrap();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let result = |text: String, is_error: bool| tools::ToolResult {
            text, is_error, ms: 7, sources: Vec::new(), image: None, seen: None,
        };
        let call = |n: u8| tools::ToolCall {
            name: "run_vm_command".into(),
            args: serde_json::json!({ "cmd": "uname -a", "n": n }),
        };
        let mut tl = ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "is the vm up?")];
        let live = std::cell::RefCell::new(Vec::new());
        let on_result = |e: &serde_json::Value| live.borrow_mut().push(e.clone());
        let err = "tool 'run_vm_command' answered HTTP 502: no VM is attached to this session".to_string();
        assert!(tl.take_result(&call(1), "k1", true, result(err.clone(), true), &mut msgs, &on_result, &|_| {}));
        let long = "x".repeat(RESULT_EVENT_CHARS + 50);
        assert!(tl.take_result(&call(2), "k2", true, result(long, false), &mut msgs, &on_result, &|_| {}));
        let live = live.borrow();
        assert_eq!(live.len(), 2);
        assert_eq!(live[0]["ok"], false);
        assert_eq!(live[0]["result"], err.as_str());
        assert!(msgs[2].content.contains(&err), "the model read the same text: {}", msgs[2].content);
        let cut = live[1]["result"].as_str().unwrap();
        assert!(cut.starts_with(&"x".repeat(RESULT_EVENT_CHARS)));
        assert!(cut.ends_with(&format!("[truncated at {RESULT_EVENT_CHARS} characters]")), "{}", &cut[cut.len() - 60..]);
        assert!(tl.log.iter().all(|e| e.get("result").is_none()), "{:?}", tl.log);
    }

    /// LEDGER MODE keeps the conversation flat: after every step the prompt
    /// is the original turns, one call and one result, and the only state
    /// that crosses is what the model wrote under `### LEDGER`.
    /// A tool result's picture for the MODEL (result.see): attached to the
    /// result's turn, the newest keep_images kept, older ones taken back out
    /// with a line saying so, the request's own attachments counted first,
    /// and a blind model told what it missed.
    #[test]
    fn a_result_picture_reaches_the_model_and_only_the_newest_stays() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "http": [{ "name": "computer", "url": "https://h/computer" }]
        }))
        .unwrap();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1];
        let result = |n: u8| tools::ToolResult {
            text: format!("{{\"ok\":true,\"step\":{n}}}"),
            is_error: false, ms: 5, sources: Vec::new(), image: None,
            seen: Some([png.clone(), vec![n]].concat()),
        };
        let call = |n: u8| tools::ToolCall {
            name: "computer".into(),
            args: serde_json::json!({ "action": "click", "n": n }),
        };
        let sees = tools::Builtins { images_local: true, image_slots: 4, ..Default::default() };
        let mut tl = ToolLoop::open(&tc, sees, tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "open the browser")];
        let seen_live = std::cell::RefCell::new(Vec::new());
        let on_result = |e: &serde_json::Value| {
            seen_live.borrow_mut().push(e.get("picture").and_then(|p| p.as_str()).map(str::to_string));
        };
        for n in 1..=3u8 {
            assert!(tl.take_result(&call(n), &format!("k{n}"), true, result(n), &mut msgs, &on_result, &|_| {}));
        }
        let with: Vec<usize> = (0..msgs.len()).filter(|&i| !msgs[i].images.is_empty()).collect();
        assert_eq!(with, vec![6], "only the newest result keeps its picture (keep_images = 1)");
        assert_eq!(msgs[6].images[0].last(), Some(&3));
        assert!(msgs[6].content.contains("attached to this result; you can see it"), "{}", msgs[6].content);
        for i in [2, 4] {
            assert!(msgs[i].content.contains("removed since. Take a new one"), "{}", msgs[i].content);
            assert!(!msgs[i].content.contains("you can see it"), "{}", msgs[i].content);
        }
        // the person watching got each picture on the live event, as a data URI
        let live = seen_live.borrow();
        assert_eq!(live.len(), 3);
        assert!(live.iter().all(|p| p.as_deref().is_some_and(|p| p.starts_with("data:image/png;base64,"))));
        // ...and the answer's stats did not
        assert!(tl.log.iter().all(|e| e.get("picture").is_none()));

        // the request's own attachments are counted first: 4 slots, 4 taken
        let mut tl = ToolLoop::open(&tc, sees, tc.budget(None), &nop, &nofmt, None);
        let mut full = ChatMsg::text("user", "compare these");
        full.images = vec![png.clone(); 4];
        let mut msgs = vec![full];
        assert!(tl.take_result(&call(1), "k", true, result(1), &mut msgs, &|_| {}, &|_| {}));
        assert!(msgs[2].images.is_empty());
        assert!(msgs[2].content.contains("already carries as many pictures"), "{}", msgs[2].content);
        assert_eq!(msgs[0].images.len(), 4, "the user's pictures are never the ones dropped");

        // a model that cannot see is told so, and gets no bytes
        let blind = tools::Builtins::default();
        let mut tl = ToolLoop::open(&tc, blind, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "look")];
        assert!(tl.take_result(&call(1), "k", true, result(1), &mut msgs, &|_| {}, &|_| {}));
        assert!(msgs[2].images.is_empty());
        assert!(msgs[2].content.contains("cannot see images"), "{}", msgs[2].content);

        // ledger mode: the step wrapper drops old turns whole, and the newest
        // picture survives the truncation and the ledger tail
        let lc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "ledger": "always", "keep_images": 2,
            "http": [{ "name": "computer", "url": "https://h/computer" }]
        }))
        .unwrap();
        let mut tl = ToolLoop::open(&lc, sees, lc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        tl.base_len = Some(1);
        for n in 1..=2u8 {
            msgs.truncate(1);
            tl.pictures.retain(|&i| i < 1);
            assert!(tl.take_result(&call(n), "k", true, result(n), &mut msgs, &|_| {}, &|_| {}));
        }
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[2].images.len(), 1);
        assert_eq!(tl.pictures, vec![2]);
    }

    /// A prompt with a picture in it is declared to the engine up to its
    /// first picture, with the marks inside that text; an all-text prompt is
    /// declared whole, as before.
    #[test]
    fn a_prompt_with_a_picture_declares_the_text_before_it() {
        let text = Prompt {
            parts: vec![PromptPart::Text((0..300).collect())],
            text_ids: (0..300).collect(),
            images: 0,
            marks: vec![100, 200],
        };
        let (ids, marks) = text.declared().unwrap();
        assert_eq!((ids.len(), marks), (300, &[100usize, 200][..]));
        let pic = Prompt {
            parts: vec![
                PromptPart::Text((0..150).collect()),
                PromptPart::Image(vec![1, 2, 3]),
                PromptPart::Text((150..300).collect()),
            ],
            text_ids: (0..300).collect(),
            images: 1,
            marks: vec![100, 150, 200],
        };
        let (ids, marks) = pic.declared().unwrap();
        assert_eq!(ids, &(0..150).collect::<Vec<u32>>()[..]);
        assert_eq!(marks, &[100usize, 150][..], "a mark at the head's end is inside it; past it is not");
        assert!(pic.text_only().is_none(), "speculative paths still see a picture prompt as one");
    }

    #[test]
    fn ledger_mode_rebuilds_the_conversation_from_the_ledger() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "ledger": "always", "ledger_chars": 300,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        assert_eq!(tl.budget.ledger, tools::Ledger::Always);
        let mut msgs = vec![ChatMsg::text("system", "s"), ChatMsg::text("user", "make it pass")];
        let call = |i: usize| {
            format!(
                "<think>\nplanning\n</think>\n### LEDGER\nstate v{i}: tests fail on x\n- next: fix x\n\
                 <tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>"
            )
        };
        for i in 1..=3 {
            assert!(tl.step(&call(i), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
            assert_eq!(msgs.len(), 4, "the base plus one call and one result, always");
            let last = &msgs[3].content;
            assert!(last.contains(&format!("state v{i}: tests fail on x\n- next: fix x")), "{last}");
            assert!(last.contains("### LEDGER (your state"), "{last}");
            assert!(last.contains("[loop: call"), "{last}");
            assert!(msgs[2].content.contains(&format!("\"i\":{i}")), "{}", msgs[2].content);
        }
        assert!(!msgs[3].content.contains("state v2"), "{}", msgs[3].content);
        assert!(tl.results.is_empty(), "nothing to condense in ledger mode");
        assert_eq!(tl.calls, 3);
        assert_eq!(tl.base_len, Some(2));
        // a reply without a block keeps the last ledger
        let bare = "<tool_call>{\"name\":\"nope\",\"arguments\":{\"i\":9}}</tool_call>";
        assert!(tl.step(bare, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 4);
        assert!(msgs[3].content.contains("state v3"), "{}", msgs[3].content);
        // an oversized one is cut to the cap
        let long = format!("## Ledger\n{}\n<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":10}}}}</tool_call>", "y".repeat(2000));
        assert!(tl.step(&long, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.ledger.chars().count() < 400, "{}", tl.ledger.chars().count());
        assert!(tl.ledger.starts_with("yyy"), "{}", tl.ledger);
        // outside ledger mode the same replies accumulate as before
        let mut plain = ToolLoop::open(&tc, b, tc.budget(Some(&serde_json::json!({ "ledger": false }))), &nop, &nofmt, None);
        let mut m2 = vec![ChatMsg::text("user", "hi")];
        assert!(plain.step(&call(1), &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert!(plain.step(&call(2), &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(m2.len(), 5);
        assert!(!m2[4].content.contains("### LEDGER"), "{}", m2[4].content);
        // the parser: heading spellings, the think block, the call boundary
        assert_eq!(ledger_of("### LEDGER\na\nb\n<tool_call>{}</tool_call>").as_deref(), Some("a\nb"));
        assert_eq!(ledger_of("<think>### LEDGER\nnot this</think>\nLedger:\nthis").as_deref(), Some("this"));
        assert_eq!(ledger_of("### LEDGER (state)\nkept").as_deref(), Some("kept"));
        assert_eq!(ledger_of("no block here\n<tool_call>{}</tool_call>"), None);
        assert_eq!(ledger_of("### LEDGER\n\n<tool_call>{}</tool_call>"), None);
        assert_eq!(ledger_of("### Ledgers\nno"), None);
    }

    /// COMPACTION's marks are shares of the KV pool, never past the prompt
    /// cap's edge, and the prompt cap stands in where the host gives no pool.
    #[test]
    fn compaction_marks_follow_the_kv_pool_inside_the_prompt_cap() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((tc.compact_at, tc.compact_force_at), (0.6, 0.7));
        // eyesoff's 27b: nnCtx 180224, max_prompt_tokens 131072
        assert_eq!(compact_marks(&tc, 180_224, 131_072), (180_224, 108_134, 124_450));
        // a pool far bigger than the cap: the cap's edge wins
        assert_eq!(compact_marks(&tc, 1 << 20, 131_072), (1 << 20, 111_350, 124_450));
        // no pool reported: the cap is the window
        assert_eq!(compact_marks(&tc, 0, 100_000), (100_000, 60_000, 70_000));
        let off: tools::ToolsConfig = serde_json::from_value(serde_json::json!({ "compact_at": 0 })).unwrap();
        assert_eq!(compact_marks(&off, 180_224, 131_072), (0, 0, 0));
        // a force share below the tell share is the tell share
        let odd: tools::ToolsConfig =
            serde_json::from_value(serde_json::json!({ "compact_at": 0.5, "compact_force_at": 0.2 })).unwrap();
        let (_, tell, force) = compact_marks(&odd, 100_000, 100_000);
        assert_eq!((tell, force), (50_000, 50_000));
    }

    fn compacting_loop() -> tools::ToolsConfig {
        serde_json::from_value(serde_json::json!({
            "max_calls": 0, "max_failed_calls": 0, "max_repeat_calls": 0,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap()
    }

    #[test]
    fn compact_is_offered_beside_other_tools_only() {
        let on = compacting_loop();
        let reg = tools::build(&on, tools::Builtins::default(), &|_| {});
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names.last(), Some(&tools::COMPACT_TOOL), "{names:?}");
        assert!(reg.find(tools::COMPACT_TOOL).unwrap().is_builtin(tools::Builtin::Compact));
        let mut off = compacting_loop();
        off.compact_at = 0.0;
        assert!(tools::build(&off, tools::Builtins::default(), &|_| {}).find(tools::COMPACT_TOOL).is_none());
        let mut bare = compacting_loop();
        bare.http.clear();
        assert!(tools::build(&bare, tools::Builtins::default(), &|_| {}).tools.is_empty(),
            "a loop with nothing else to call has nothing to compact");
        // a configured tool that took the name is left alone, with a note
        let mut taken = compacting_loop();
        taken.http[0].name = "compact".into();
        let reg = tools::build(&taken, tools::Builtins::default(), &|_| {});
        assert!(!reg.find(tools::COMPACT_TOOL).unwrap().is_builtin(tools::Builtin::Compact));
        assert!(reg.notes.iter().any(|n| n.contains("cannot compact")), "{:?}", reg.notes);
    }

    /// The model's summary replaces everything but the system prompt and
    /// the request, and the loop's own bookkeeping moves with it.
    #[test]
    fn compact_replaces_the_conversation_with_the_models_summary() {
        let tc = compacting_loop();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut msgs = vec![
            ChatMsg::text("system", "you are eyesoff"),
            ChatMsg::text("user", "earlier question"),
            ChatMsg::text("assistant", "earlier answer"),
            ChatMsg::text("user", "build the app"),
        ];
        let call = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        for i in 0..4 {
            assert!(tl.step(&call(i), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        }
        assert_eq!(msgs.len(), 12);
        let (calls, results, notes) = (std::cell::RefCell::new(0), std::cell::RefCell::new(Vec::new()), std::cell::RefCell::new(Vec::new()));
        let summary = "Goal: build the app. Done: scaffold in /work/app. Next: run the tests.";
        let c = format!("<tool_call>{{\"name\":\"compact\",\"arguments\":{{\"summary\":\"{summary}\"}}}}</tool_call>");
        tl.prompt_tokens = 50_000;
        assert!(tl.step(&c, &mut msgs, &|_| *calls.borrow_mut() += 1,
            &|r| results.borrow_mut().push(r.clone()), &|n| notes.borrow_mut().push(n.to_string())));
        let roles: Vec<&str> = msgs.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, ["system", "user", "assistant", "user"]);
        assert_eq!(msgs[1].content, "build the app", "the request stays, word for word");
        assert!(!msgs[2].content.contains("scaffold"), "the summary is not repeated in the call: {}", msgs[2].content);
        let res = &msgs[3].content;
        assert!(res.contains(summary) && res.contains("50000 tokens") && res.contains("10 earlier messages"), "{res}");
        assert_eq!(tl.base_len, Some(2));
        assert!(tl.results.is_empty() && tl.pictures.is_empty());
        assert_eq!((tl.compactions, tl.summary.as_deref()), (1, Some(summary)));
        assert_eq!(tl.counted, 4, "compacting is not a call the burst limit counts");
        assert_eq!(*calls.borrow(), 1, "the page shows the call");
        assert_eq!(results.borrow()[0]["ok"], true);
        assert!(notes.borrow()[0].contains("compacted"), "{:?}", notes.borrow());
        // the loop carries on from the new base
        assert!(tl.step(&call(9), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 6);
        assert_eq!(tl.progress()["compactions"], 1);
        // an empty summary or an overlong one changes nothing
        for bad in ["", &"x".repeat(16_001)] {
            let before = msgs.len();
            let c = format!("<tool_call>{{\"name\":\"compact\",\"arguments\":{{\"summary\":\"{bad}\"}}}}</tool_call>");
            assert!(tl.step(&c, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
            assert_eq!(msgs.len(), before + 2);
            assert!(msgs.last().unwrap().content.contains("Not compacted"), "{}", msgs.last().unwrap().content);
            assert_eq!(tl.compactions, 1);
        }
    }

    /// Past the tell mark each result says how full the context is; past the
    /// force mark the next other call waits for a compaction, and a model
    /// that calls something else again is compacted for it.
    #[test]
    fn a_filling_context_is_told_then_held_then_compacted_for_the_model() {
        let tc = compacting_loop();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("system", "s"), ChatMsg::text("user", "go")];
        let call = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        // pool 100k, cap 100k: tell at 60k, force at 70k
        tl.note_prompt(59_999, 100_000, 100_000);
        assert!(tl.step(&call(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(!msgs.last().unwrap().content.contains("[context:"));
        tl.note_prompt(65_000, 100_000, 100_000);
        assert!(tl.step(&call(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        let told = &msgs.last().unwrap().content;
        assert!(told.contains("[context: 65% full") && told.contains("Call compact now") && told.contains("at 70000 tokens"), "{told}");
        // past the force mark: not run, asked to compact
        tl.note_prompt(71_000, 100_000, 100_000);
        let ran = std::cell::RefCell::new(0);
        assert!(tl.step(&call(3), &mut msgs, &|_| *ran.borrow_mut() += 1, &|_| {}, &|_| {}));
        assert_eq!(*ran.borrow(), 0);
        assert!(msgs.last().unwrap().content.contains("This call was NOT run") && msgs.last().unwrap().content.contains("Call compact now"));
        // a model that compacts when held is told which call it was held from
        {
            let mut t2 = ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
            let mut m = vec![ChatMsg::text("system", "s"), ChatMsg::text("user", "go")];
            t2.note_prompt(71_000, 100_000, 100_000);
            assert!(t2.step(&call(5), &mut m, &|_| {}, &|_| {}, &|_| {}));
            let c = "<tool_call>{\"name\":\"compact\",\"arguments\":{\"summary\":\"pages 1-4 read\"}}</tool_call>";
            assert!(t2.step(c, &mut m, &|_| {}, &|_| {}, &|_| {}));
            let r = &m.last().unwrap().content;
            assert!(r.contains("pages 1-4 read") && r.contains("do not repeat") && r.contains("i\\\":5"), "{r}");
            assert!(t2.held.is_none());
        }
        // asked again for something else: the app compacts, then the call runs
        let notes = std::cell::RefCell::new(Vec::new());
        assert!(tl.step(&call(4), &mut msgs, &|_| *ran.borrow_mut() += 1, &|_| {}, &|n| notes.borrow_mut().push(n.to_string())));
        assert_eq!(*ran.borrow(), 1);
        let roles: Vec<&str> = msgs.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(roles, ["system", "user", "assistant", "user", "assistant", "user"]);
        let rec = &msgs[3].content;
        assert!(rec.contains("Compacted automatically") && rec.matches("- <tool_call>").count() == 3, "{rec}");
        assert!(!rec.contains("[context:") && rec.contains("not run: the context had to be compacted first"), "{rec}");
        assert!(msgs[4].content.contains("\"i\":4"));
        assert!(notes.borrow().iter().any(|n| n.contains("did not compact")), "{:?}", notes.borrow());
        assert!(tl.summary.as_deref().is_some_and(|s| s.contains("Compacted automatically")));
        // right after: a prompt still over the marks (what nothing can drop)
        // is not nagged until the loop has added a quarter of the tell mark
        tl.note_prompt(72_000, 100_000, 100_000);
        assert!(tl.step(&call(5), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(!msgs.last().unwrap().content.contains("[context:"), "{}", msgs.last().unwrap().content);
        tl.note_prompt(87_000, 100_000, 100_000);
        assert!(tl.step(&call(6), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(msgs.last().unwrap().content.contains("This call was NOT run"), "{}", msgs.last().unwrap().content);
        // the pool itself ran out (a generation stepped aside): told to
        // compact below the tell mark, once the chat holds an eighth of it
        let mut pressed = ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(None), &nop, &nofmt, None);
        let mut m3 = vec![ChatMsg::text("user", "go")];
        pressed.note_prompt(20_000, 100_000, 100_000);
        POOL_STEP_ASIDES.with(|c| c.set(2));
        assert!(pressed.step(&call(1), &mut m3, &|_| {}, &|_| {}, &|_| {}));
        assert!(m3.last().unwrap().content.contains("shares with other chats ran out"), "{}", m3.last().unwrap().content);
        assert_eq!(take_pool_step_asides(), 0, "read once");
        pressed.note_prompt(10_000, 100_000, 100_000);
        assert!(pressed.step(&call(2), &mut m3, &|_| {}, &|_| {}, &|_| {}));
        assert!(!m3.last().unwrap().content.contains("[context:"), "a small chat is not what filled it");
        // compaction off: none of it
        let mut off = compacting_loop();
        off.compact_at = 0.0;
        let mut quiet = ToolLoop::open(&off, tools::Builtins::default(), off.budget(None), &nop, &nofmt, None);
        let mut m2 = vec![ChatMsg::text("user", "go")];
        quiet.note_prompt(99_000, 100_000, 100_000);
        assert!(quiet.step(&call(1), &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert!(!m2.last().unwrap().content.contains("[context:"));
    }

    /// One message may take at most max_message_tokens; only the newest is
    /// judged, and only when it is the user's.
    #[test]
    fn one_message_is_capped_and_only_the_newest() {
        let tok = test_tokenizer();
        let mut cfg = test_config();
        cfg.max_message_tokens = 3;
        let long = ChatMsg::text("user", "this no pictures here");
        let e = check_message_tokens(&cfg, &tok, &[long.clone()]).unwrap_err();
        assert!(e.starts_with("[message_too_long] this message is 4 tokens") && e.contains("at most 3"), "{e}");
        assert!(check_message_tokens(&cfg, &tok, &[ChatMsg::text("user", "no pictures here")]).is_ok());
        assert!(check_message_tokens(&cfg, &tok, &[long.clone(), ChatMsg::text("assistant", "ok"), ChatMsg::text("user", "here")]).is_ok(),
            "an older long message is not judged again");
        assert!(check_message_tokens(&cfg, &tok, &[long.clone(), ChatMsg::text("tool", "x")]).is_ok());
        cfg.max_message_tokens = 0;
        assert!(check_message_tokens(&cfg, &tok, &[long]).is_ok(), "0 = no cap");
        assert!(ERR_CODES.contains(&"message_too_long"));
    }

    /// `ledger: true` is Ledger::Checks: a loop keeps its whole history
    /// until it re-runs a check - the same call, its third good run with
    /// something else run before it and a different answer each time. A
    /// guide read again, a check re-run back to back, a check polled
    /// between waits and a machine that keeps answering 409 never switch it
    /// on; nothing does under Off, and Always is on from the start.
    #[test]
    fn a_checks_ledger_switches_on_when_a_check_is_rerun() {
        fn run(
            tl: &mut ToolLoop,
            msgs: &mut Vec<ChatMsg>,
            name: &str,
            n: u32,
            text: &str,
            is_error: bool,
            on_note: &dyn Fn(&str),
        ) {
            let c = tools::ToolCall { name: name.into(), args: serde_json::json!({ "n": n }) };
            let key = canonical_call(&c, tools::CallFormat::Hermes);
            let r = tools::ToolResult {
                text: text.into(), is_error, ms: 1, sources: Vec::new(), image: None, seen: None,
            };
            assert!(tl.take_result(&c, &key, name != "wait", r, msgs, &|_| {}, on_note));
        }
        let cfg = |ledger: serde_json::Value| -> tools::ToolsConfig {
            serde_json::from_value(serde_json::json!({
                "max_calls": 32, "ledger": ledger, "builtin": ["wait"],
                "http": [{ "name": "t", "url": "https://h/x" }]
            }))
            .unwrap()
        };
        let tc = cfg(serde_json::json!(true));
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let persist = serde_json::json!(true);
        let notes = std::cell::RefCell::new(Vec::<String>::new());
        let on_note = |n: &str| notes.borrow_mut().push(n.to_string());
        let open = |tc| ToolLoop::open(tc, b, tc.budget(Some(&persist)), &nop, &nofmt, None);

        // reading first: a guide read three times between other calls
        // answers the same each time, so the loop stays whole
        let mut tl = open(&tc);
        assert_eq!(tl.budget.ledger, tools::Ledger::Checks);
        assert!(!tl.ledger_on);
        let mut msgs = vec![ChatMsg::text("user", "build it")];
        for i in 0..3 {
            run(&mut tl, &mut msgs, "guide", 0, "Publishing: build a component...", false, &on_note);
            run(&mut tl, &mut msgs, "edit", i, "written", false, &on_note);
        }
        assert!(!tl.ledger_on);
        assert_eq!(tl.results.len(), 6, "every result is kept, the older ones condensed");
        // then a test loop: run, fix, run, fix, run - the third run is the switch
        run(&mut tl, &mut msgs, "check", 0, "3 failed", false, &on_note);
        run(&mut tl, &mut msgs, "edit", 10, "written", false, &on_note);
        run(&mut tl, &mut msgs, "check", 0, "2 failed", false, &on_note);
        assert!(!tl.ledger_on, "one re-run is a re-read, not a loop");
        run(&mut tl, &mut msgs, "edit", 11, "written", false, &on_note);
        assert!(notes.borrow().is_empty(), "{:?}", notes.borrow());
        run(&mut tl, &mut msgs, "check", 0, "1 failed", false, &on_note);
        assert!(tl.ledger_on);
        assert_eq!(notes.borrow().len(), 1);
        assert!(notes.borrow()[0].contains("re-running a check (check)"), "{:?}", notes.borrow());
        // nothing is dropped until the model has written a ledger
        assert!(!tl.dropping());
        assert_eq!(tl.results.len(), 11);

        // the same check back to back: nothing changed in between
        let mut tl = open(&tc);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        for t in ["a", "b", "c", "d"] {
            run(&mut tl, &mut msgs, "check", 0, t, false, &on_note);
        }
        assert!(!tl.ledger_on);
        // polling: only waits in between
        let mut tl = open(&tc);
        for (i, t) in ["starting", "pulling", "booting", "running"].iter().enumerate() {
            run(&mut tl, &mut msgs, "get_deployment", 0, t, false, &on_note);
            run(&mut tl, &mut msgs, "wait", i as u32, "waited 30 seconds", false, &on_note);
        }
        assert!(!tl.ledger_on);
        // a machine that is down: the failures differ, but none is a run
        let mut tl = open(&tc);
        run(&mut tl, &mut msgs, "run_vm_command", 0, "Linux riscv64", false, &on_note);
        for i in 0..4 {
            run(&mut tl, &mut msgs, "computer", i, "HTTP 409", true, &on_note);
            let err = format!("HTTP 409: machine is not running; next retry in {}s", 60 - i);
            run(&mut tl, &mut msgs, "run_vm_command", 0, &err, true, &on_note);
        }
        assert!(!tl.ledger_on);
        // an identical answer after a change leaves the count where it was;
        // the next changed one still counts
        let mut tl = open(&tc);
        for (i, t) in ["3 failed", "3 failed", "2 failed", "1 failed"].iter().enumerate() {
            assert!(!tl.ledger_on, "switched on before run {i}");
            run(&mut tl, &mut msgs, "check", 0, t, false, &on_note);
            run(&mut tl, &mut msgs, "edit", i as u32, "written", false, &on_note);
        }
        assert!(tl.ledger_on);

        // Off never switches on; Always is on before anything ran
        for (ledger, on) in [(serde_json::json!(false), false), (serde_json::json!("always"), true)] {
            let tc = cfg(ledger);
            let mut tl = ToolLoop::open(&tc, b, tc.budget(Some(&persist)), &nop, &nofmt, None);
            assert_eq!(tl.ledger_on, on);
            for (i, t) in ["3 failed", "2 failed", "1 failed", "0 failed"].iter().enumerate() {
                run(&mut tl, &mut msgs, "check", 0, t, false, &on_note);
                run(&mut tl, &mut msgs, "edit", i as u32, "written", false, &on_note);
            }
            assert_eq!(tl.ledger_on, on);
        }
        // and a loop that does not persist has no ledger to switch on
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        assert_eq!(tl.budget.ledger, tools::Ledger::Off);
        for (i, t) in ["3 failed", "2 failed", "1 failed", "0 failed"].iter().enumerate() {
            run(&mut tl, &mut msgs, "check", 0, t, false, &on_note);
            run(&mut tl, &mut msgs, "edit", i as u32, "written", false, &on_note);
        }
        assert!(!tl.ledger_on);
    }

    /// Once a Checks ledger is on, the history stays until the model has
    /// written a ledger - the result says what the ledger is, since the
    /// system prompt never did - and from the first ledger on, every step
    /// is the original turns, one call, one result and the ledger.
    #[test]
    fn a_checks_ledger_drops_the_history_only_once_it_is_written() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "ledger": true, "ledger_chars": 900,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("system", "s"), ChatMsg::text("user", "make it pass")];
        let bare = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        // off: a plain loop, accumulating, no ledger in sight
        assert!(tl.step(&bare(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bare(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 6);
        assert!(!msgs[5].content.contains("LEDGER"), "{}", msgs[5].content);
        assert_eq!(tl.results.len(), 2);
        // switched on (take_result does this when a check is re-run)
        tl.ledger_on = true;
        // a reply without a ledger loses nothing, and is told what to write
        assert!(tl.step(&bare(3), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 8, "no ledger yet, so nothing is dropped");
        let last = &msgs[7].content;
        assert!(last.contains("### LEDGER (none yet - write it now)"), "{last}");
        assert!(last.contains("keeps NO history"), "{last}");
        assert!(last.contains("under 900 characters"), "{last}");
        assert_eq!(tl.results.len(), 3);
        // the first ledger: the history goes, the ledger rides the result
        let with = "### LEDGER\ngoal: tests pass\n- x fails in parse()\n- next: fix parse\n\
                    <tool_call>{\"name\":\"nope\",\"arguments\":{\"i\":4}}</tool_call>";
        assert!(tl.step(with, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 4, "the base plus one call and one result");
        assert!(msgs[2].content.contains("\"i\":4"), "{}", msgs[2].content);
        let last = &msgs[3].content;
        assert!(last.contains("### LEDGER (your state"), "{last}");
        assert!(last.contains("- x fails in parse()\n- next: fix parse"), "{last}");
        assert!(!last.contains("none yet"), "{last}");
        assert!(tl.results.is_empty(), "nothing to condense once the history is dropped");
        // and a reply without a block keeps it, still dropping
        assert!(tl.step(&bare(5), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 4);
        assert!(msgs[3].content.contains("- next: fix parse"), "{}", msgs[3].content);
        assert_eq!(tl.calls, 5);
    }

    /// max_repeat_calls: one call runs at most that many times in a row,
    /// whatever it returns. The run past it is not run and the model is told
    /// to do something different; asking for it once more ends the answer.
    /// Any different call resets the count - a wait too, so polling between
    /// waits is never a repeat - and waits are never counted themselves.
    #[test]
    fn the_same_call_runs_at_most_max_repeat_calls_times_in_a_row() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 0, "max_repeat_calls": 3, "max_failed_calls": 0,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let a = "<tool_call>{\"name\":\"nope\",\"arguments\":{\"q\":1}}</tool_call>";
        let other = "<tool_call>{\"name\":\"nope\",\"arguments\":{\"q\":2}}</tool_call>";
        let notes = std::cell::RefCell::new(Vec::<String>::new());
        let on_note = |n: &str| notes.borrow_mut().push(n.to_string());
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(!msgs.last().unwrap().content.contains("same call"), "{}", msgs.last().unwrap().content);
        assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(msgs.last().unwrap().content.contains("2 times in a row now"), "{}", msgs.last().unwrap().content);
        assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(msgs.last().unwrap().content.contains("3 times in a row now"), "{}", msgs.last().unwrap().content);
        assert_eq!(tl.calls, 3);
        assert!(notes.borrow().is_empty(), "{:?}", notes.borrow());
        // the 4th is not run, and the model is told why
        assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.calls, 3, "the 4th identical call in a row must not run");
        assert!(msgs.last().unwrap().content.contains("NOT run"), "{}", msgs.last().unwrap().content);
        assert!(msgs.last().unwrap().content.contains("at most 3 times"), "{}", msgs.last().unwrap().content);
        assert!(notes.borrow()[0].contains("a 4th time in a row"), "{:?}", notes.borrow());
        assert_eq!(tl.refused, None);
        // asking for it yet again ends the answer
        assert!(!tl.step(a, &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.refused, Some(REFUSED_REPEAT));
        assert_eq!(tl.calls, 3);

        // ...but a different call is the way on, and resets the count
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        for _ in 0..3 {
            assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        }
        assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &|_| {}), "told, not ended");
        assert!(tl.step(other, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        for _ in 0..3 {
            assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        }
        assert_eq!(tl.calls, 7);
        assert_eq!(tl.refused, None);
        // a wait in between resets it too, and waits are never counted
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        for name in ["t", "t", "wait", "t", "t", "wait", "wait", "wait", "wait"] {
            tl.note_waste(name, &format!("{name}{{}}"), name != "wait", false);
        }
        assert_eq!(tl.repeats, 0);
        tl.note_waste("t", "t{}", true, false);
        tl.note_waste("t", "t{}", true, false);
        assert_eq!(tl.repeats, 2);
        // no limit at all: nothing is ever refused
        let off: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 0, "max_repeat_calls": 0, "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let mut tl = ToolLoop::open(&off, b, off.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        for _ in 0..4 {
            tl.failed_run = 0; // the unknown tool fails; this is about repeats
            assert!(tl.step(a, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
            assert!(!msgs.last().unwrap().content.contains("same call"), "{}", msgs.last().unwrap().content);
        }
        assert_eq!(tl.calls, 4);
        assert_eq!(fnv1a("a"), fnv1a("a"));
        assert_ne!(fnv1a("a"), fnv1a("b"));
        assert_eq!((ordinal(1), ordinal(2), ordinal(3), ordinal(4), ordinal(11), ordinal(22)),
                   ("1st".into(), "2nd".into(), "3rd".into(), "4th".into(), "11th".into(), "22nd".into()));
    }

    /// max_failed_calls: at that many failed calls in a row the result says
    /// it is the limit, the next call is not run and the model is told to
    /// answer, and a call after that is refused. A command that exited
    /// non-zero is a failure though the tool answered fine; any call that
    /// succeeds resets the run, and a wait neither counts nor resets it.
    #[test]
    fn calls_that_keep_failing_end_the_answer() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 0, "max_failed_calls": 3, "max_repeat_calls": 0,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let bad = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        let notes = std::cell::RefCell::new(Vec::<String>::new());
        let on_note = |n: &str| notes.borrow_mut().push(n.to_string());
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "build it")];
        assert!(tl.step(&bad(1), &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(!msgs.last().unwrap().content.contains("in a row"), "{}", msgs.last().unwrap().content);
        assert!(tl.step(&bad(2), &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(msgs.last().unwrap().content.contains("2 calls in a row have failed; after 3"), "{}", msgs.last().unwrap().content);
        assert!(tl.step(&bad(3), &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert!(msgs.last().unwrap().content.contains("That is 3 failed calls in a row"), "{}", msgs.last().unwrap().content);
        assert_eq!((tl.calls, tl.failed_run), (3, 3));
        assert!(notes.borrow().is_empty(), "{:?}", notes.borrow());
        assert!(tl.step(&bad(4), &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.calls, 3, "the call after the limit must not run");
        assert!(msgs.last().unwrap().content.contains("last 3 calls all failed"), "{}", msgs.last().unwrap().content);
        assert!(notes.borrow()[0].contains("3 tool calls in a row failed"), "{:?}", notes.borrow());
        assert!(!tl.step(&bad(5), &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(tl.refused, Some(REFUSED_FAILING));

        // what counts: the tool's error, and a command that exited non-zero;
        // a success resets the run, a wait leaves it where it was
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "build it")];
        let run = |tl: &mut ToolLoop, msgs: &mut Vec<ChatMsg>, name: &str, i: u32, text: &str, is_error: bool| {
            let c = tools::ToolCall { name: name.into(), args: serde_json::json!({ "i": i }) };
            let key = canonical_call(&c, tools::CallFormat::Hermes);
            let r = tools::ToolResult { text: text.into(), is_error, ms: 1, sources: Vec::new(), image: None, seen: None };
            assert!(tl.take_result(&c, &key, name != "wait", r, msgs, &|_| {}, &|_| {}));
        };
        run(&mut tl, &mut msgs, "run_vm_command", 1, r#"{"ok":true,"exitCode":132,"output":"Illegal instruction"}"#, false);
        run(&mut tl, &mut msgs, "computer", 2, "HTTP 409: machine is not running", true);
        assert_eq!(tl.failed_run, 2);
        run(&mut tl, &mut msgs, "wait", 3, "waited 30 seconds", false);
        assert_eq!(tl.failed_run, 2, "a wait is not a success");
        run(&mut tl, &mut msgs, "run_vm_command", 4, r#"{"ok":false,"error":"timed out","output":""}"#, false);
        assert_eq!(tl.failed_run, 3);
        run(&mut tl, &mut msgs, "run_vm_command", 5, r#"{"ok":true,"exitCode":0,"output":"ok"}"#, false);
        assert_eq!(tl.failed_run, 0, "a success resets the run");
        // a test loop: the check fails every pass, the edit between succeeds
        for i in 0..10 {
            run(&mut tl, &mut msgs, "run_vm_command", 100, &format!(r#"{{"ok":true,"exitCode":1,"output":"{i} failed"}}"#), false);
            run(&mut tl, &mut msgs, "run_vm_command", 200 + i, r#"{"ok":true,"exitCode":0,"output":""}"#, false);
        }
        assert_eq!(tl.failed_run, 0);
        assert!(!tl.failed_told);
    }

    /// THE COOLDOWN: a count that has not gone up for limit_cooldown_s
    /// starts again - after the limit was hit too, so the call it stopped
    /// runs once things have been quiet that long. Measured from the last
    /// failure, and from the last run of the repeated call; 0 = never.
    #[test]
    fn the_limits_cool_down_after_a_quiet_spell() {
        let cfg = |cd: u64| -> tools::ToolsConfig {
            serde_json::from_value(serde_json::json!({
                "max_calls": 0, "max_failed_calls": 2, "max_repeat_calls": 2, "limit_cooldown_s": cd,
                "http": [{ "name": "t", "url": "https://h/x" }]
            }))
            .unwrap()
        };
        let tc = cfg(60);
        assert_eq!(cfg(0).limit_cooldown_s, 0);
        let dflt: tools::ToolsConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((dflt.max_failed_calls, dflt.max_repeat_calls, dflt.limit_cooldown_s), (5, 3, 60));
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let bad = |i: usize| format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
        let ago = |s: u128| now_ms() - s * 1000;
        // failures: at the limit, then a minute of quiet, then it runs
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        assert!(tl.step(&bad(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bad(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bad(3), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!((tl.calls, tl.failed_told), (2, true), "the limit stopped the 3rd");
        tl.failed_at = ago(59);
        assert!(!tl.step(&bad(4), &mut msgs, &|_| {}, &|_| {}, &|_| {}), "59 s is not quiet enough");
        tl.refused = None;
        tl.failed_at = ago(61);
        assert!(tl.step(&bad(5), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!((tl.calls, tl.failed_run, tl.failed_told), (3, 1, false));
        // a failure after a quiet spell starts the run at one
        tl.failed_at = ago(61);
        assert!(tl.step(&bad(6), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.failed_run, 1);
        assert!(!msgs.last().unwrap().content.contains("in a row have failed"), "{}", msgs.last().unwrap().content);

        // repeats: the over-the-limit run waits out the cooldown
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        let same = bad(9);
        for _ in 0..3 {
            tl.failed_run = 0;
            assert!(tl.step(&same, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        }
        assert_eq!(tl.calls, 2, "the 3rd in a row was not run");
        tl.failed_run = 0;
        tl.repeat_at = ago(61);
        assert!(tl.step(&same, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!((tl.calls, tl.repeats, tl.repeat_told.is_none()), (3, 1, true));

        // max_calls: a count of calls with no cooldown-long break between
        // them, so a break starts it again
        let mc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 2, "max_failed_calls": 0, "max_repeat_calls": 0, "limit_cooldown_s": 60,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let persist = serde_json::json!(true);
        let bm = mc.budget(Some(&persist));
        assert!(bm.rule().contains("at most 2 calls with no break of 60 seconds between them"), "{}", bm.rule());
        let mut tl = ToolLoop::open(&mc, b, bm, &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        assert!(tl.step(&bad(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bad(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(msgs.last().unwrap().content.contains("[loop: call 2; 2 of 2 with no break of 60 seconds"), "{}", msgs.last().unwrap().content);
        assert!(tl.step(&bad(3), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!((tl.calls, tl.limit_told), (2, true), "the 3rd within the minute is not run");
        assert!(msgs.last().unwrap().content.contains("limit on tool calls"), "{}", msgs.last().unwrap().content);
        tl.call_at = ago(59);
        assert!(!tl.step(&bad(4), &mut msgs, &|_| {}, &|_| {}, &|_| {}), "59 s is no break");
        tl.refused = None;
        tl.call_at = ago(61);
        assert!(tl.step(&bad(5), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!((tl.calls, tl.counted, tl.limit_told), (3, 1, false));
        assert!(msgs.last().unwrap().content.contains("[loop: call 3; 1 of 2 with no break"), "{}", msgs.last().unwrap().content);
        // without a cooldown the count is the answer's, as it always was
        let m0: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 2, "max_failed_calls": 0, "limit_cooldown_s": 0,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b0 = m0.budget(Some(&persist));
        assert!(b0.rule().contains("at most 2 calls in one answer"), "{}", b0.rule());
        let mut tl = ToolLoop::open(&m0, b, b0, &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        assert!(tl.step(&bad(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bad(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(msgs.last().unwrap().content.contains("[loop: call 2 of 2;"), "{}", msgs.last().unwrap().content);
        tl.call_at = ago(3600);
        assert!(tl.step(&bad(3), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.calls, 2);

        // cooldown 0: never
        let tc = cfg(0);
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        assert!(tl.step(&bad(1), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.step(&bad(2), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        tl.failed_at = ago(3600);
        assert!(tl.step(&bad(3), &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.calls, 2);
    }

    /// max_calls 0 is no fixed count: the rules say so, a call far past any
    /// old count runs, the loop line drops its "of", and a request may
    /// still lower it (and the two other limits) but never ask for none.
    #[test]
    fn max_calls_zero_is_no_fixed_count() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 0, "max_failed_calls": 8, "max_repeat_calls": 8,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tc.budget(Some(&serde_json::json!(true)));
        assert_eq!((b.max_calls, b.max_failed, b.max_repeats), (0, 8, 8));
        assert!(!b.calls_spent(10_000));
        let rule = b.rule();
        assert!(rule.contains("no fixed number of calls"), "{rule}");
        assert!(rule.contains("After 8 failed calls in a row"), "{rule}");
        assert!(rule.contains("at most 8 times in a row"), "{rule}");
        let low = tc.budget(Some(&serde_json::json!({ "max_calls": 5, "max_failed_calls": 2, "max_repeat_calls": 99 })));
        assert_eq!((low.max_calls, low.max_failed, low.max_repeats), (5, 2, 8));
        assert!(low.calls_spent(5) && !low.calls_spent(4));
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, tools::Builtins::default(), b, &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        tl.calls = 500;
        let c = format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":1}}}}</tool_call>");
        assert!(tl.step(&c, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.calls, 501);
        let last = &msgs.last().unwrap().content;
        assert!(last.contains("[loop: call 501;"), "{last}");
        // a counted budget still counts, and the request's lowered figure
        // is the one enforced
        let mut tl = ToolLoop::open(&tc, tools::Builtins::default(), low, &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "go")];
        for i in 0..5 {
            tl.failed_run = 0;
            let c = format!("<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"i\":{i}}}}}</tool_call>");
            assert!(tl.step(&c, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        }
        assert!(msgs.last().unwrap().content.contains("[loop: call 5; 5 of 5 with no break of 60 seconds"), "{}", msgs.last().unwrap().content);
        tl.failed_run = 0;
        assert!(tl.step(&c, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.calls, 5);
        assert!(msgs.last().unwrap().content.contains("limit on tool calls"), "{}", msgs.last().unwrap().content);
    }

    /// A persisting answer whose check has not passed is sent back once
    /// with the reason, then accepted as it stands; a passing check unlocks
    /// it at once, and anything run after the check (a wait aside) means
    /// the check is needed again.
    #[test]
    fn a_persisting_answer_is_bounced_until_the_check_passes() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "verify": "t", "verify_pass": "0 failed",
            "builtin": ["wait"],
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let persist = || tc.budget(Some(&serde_json::json!(true)));
        let mut tl = ToolLoop::open(&tc, b, persist(), &nop, &nofmt, None);
        assert!(tl.reg.find("t").is_some() && tl.reg.find("wait").is_some());
        let mut msgs = vec![ChatMsg::text("user", "make it pass")];
        let notes = std::cell::RefCell::new(Vec::new());
        let on_note = |n: &str| notes.borrow_mut().push(n.to_string());
        // never run: bounced, with the answer kept as the assistant turn
        assert!(tl.step("Done: the tests pass.", &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[1].content, "Done: the tests pass.");
        assert!(msgs[2].content.contains("NOT accepted"), "{}", msgs[2].content);
        assert!(msgs[2].content.contains("has not been run"), "{}", msgs[2].content);
        assert!(notes.borrow()[0].contains("not accepted"), "{:?}", notes.borrow());
        assert_eq!(tl.calls, 0);
        // told once: the next answer stands
        assert!(!tl.step("Done: I could not make them pass.", &mut msgs, &|_| {}, &|_| {}, &on_note));
        assert_eq!(msgs.len(), 3);
        assert_eq!(tl.refused, None);
        // a passing check unlocks the answer directly
        let mut tl = ToolLoop::open(&tc, b, persist(), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "make it pass")];
        tl.verify_ok = true;
        assert!(!tl.step("Done.", &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 1);
        // a call after the check needs it again; a wait does not
        tl.verify_ok = true;
        let wait = "<tool_call>{\"name\":\"wait\",\"arguments\":{\"seconds\":0}}</tool_call>";
        assert!(tl.step(wait, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(tl.verify_ok, "a wait changes nothing");
        let other = "<tool_call>{\"name\":\"nope\",\"arguments\":{}}</tool_call>";
        assert!(tl.step(other, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(!tl.verify_ok, "the check has not seen what that call did");
        assert!(tl.step("Done.", &mut msgs, &|_| {}, &|_| {}, &|_| {}), "bounced once more");
        assert!(msgs.last().unwrap().content.contains("something ran after it") || msgs.last().unwrap().content.contains("has not been run"), "{}", msgs.last().unwrap().content);
        // not persisting: never bounced
        let mut quick = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut m2 = vec![ChatMsg::text("user", "hi")];
        assert!(!quick.step("Done.", &mut m2, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(m2.len(), 1);
        // a check the registry does not offer gates nothing
        let missing: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "verify": "make_check", "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let mut none = ToolLoop::open(&missing, b, missing.budget(Some(&serde_json::json!(true))), &nop, &nofmt, None);
        let mut m3 = vec![ChatMsg::text("user", "hi")];
        assert!(!none.step("Done.", &mut m3, &|_| {}, &|_| {}, &|_| {}));
        // what passing means
        let res = |text: &str, err: bool| tools::ToolResult {
            text: text.into(), is_error: err, ms: 1, sources: Vec::new(), image: None, seen: None,
        };
        assert!(verify_passed(&res("3 passed, 0 failed", false), Some("0 failed")));
        assert!(!verify_passed(&res("2 passed, 1 failed", false), Some("0 failed")));
        assert!(!verify_passed(&res("0 failed", true), Some("0 failed")));
        assert!(verify_passed(&res("anything", false), None));
        assert!(!verify_passed(&res("anything", true), None));
    }

    /// A subagent's reply that its token limit ended reaches the parent
    /// labelled as an attempt, head and tail kept, never as a report.
    #[test]
    fn a_cut_off_subagent_reply_is_labelled_and_trimmed() {
        let short = cut_report("started on the parser", 6000);
        assert!(short.starts_with("Its reply hit the token limit"), "{short}");
        assert!(short.ends_with("started on the parser"), "{short}");
        assert!(!short.contains("omitted"));
        let long = format!("HEAD {}TAIL", "middle ".repeat(3000));
        let cut = cut_report(&long, 2000);
        assert!(cut.contains("HEAD middle"), "{cut}");
        assert!(cut.contains("middle TAIL"), "{cut}");
        assert!(cut.contains("characters of the cut-off attempt omitted"), "{cut}");
        assert!(cut.chars().count() < 2400, "{}", cut.chars().count());
    }

    /// The loop runs a call, feeds the result back, and stops when the budget
    /// is spent instead of calling forever.
    #[test]
    fn the_tool_loop_stops_at_its_budget() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 1,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        assert!(tl.armed());
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        // a name the registry does NOT have, so the loop is exercised without
        // wasi:http, which does not exist under a native `cargo test`. It is
        // also the interesting failure: a call that cannot run must not take
        // the answer down with it.
        let call = "<tool_call>{\"name\":\"nope\",\"arguments\":{}}</tool_call>";
        // first call: attempted, conversation grows by the call and its result
        assert!(tl.step(call, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(msgs.len(), 3);
        assert_eq!(tl.calls, 1);
        assert!(msgs[2].content.contains("<tool_response>"));
        // second: over budget, so it is refused with an instruction to answer
        assert!(tl.step(call, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert!(msgs[4].content.contains("NOT run"), "{}", msgs[4].content);
        // third: it was already told once - telling it again is an infinite
        // loop, so the turn ends with the refusal for the legs to deliver
        assert!(!tl.step(call, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.refused, Some(REFUSED_LIMIT));
        // a reply with no call in it never regenerates
        tl.refused = None;
        assert!(!tl.step("Here is the answer.", &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.refused, None);
    }

    /// The 2026-08-16 failure, end to end through the loop: a call whose
    /// argument was never authored must not RUN. The live turn asked for a
    /// self-contained HTML file, the think budget force-closed the block
    /// mid-plan, and the model's next act was
    /// `generate_image {"prompt": "placeholder"}` - thirty seconds of a GPU
    /// deployment and a picture of nothing anyone asked for, above the answer.
    #[test]
    fn a_call_the_model_never_filled_in_is_questioned_not_run() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 8,
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "write me a self-contained HTML file")];
        let stub =
            "<tool_call>{\"name\":\"generate_image\",\"arguments\":{\"prompt\":\"placeholder\"}}\
             </tool_call>";
        let ran = std::cell::Cell::new(0);
        let seen = |_: &serde_json::Value| ran.set(ran.get() + 1);
        let count = |_: &serde_json::Value| {};

        // questioned: the conversation grows, and NOTHING was called
        assert!(tl.step(stub, &mut msgs, &seen, &count, &|_| {}));
        assert_eq!(ran.get(), 0, "the stubbed call was executed");
        assert_eq!(tl.calls, 0);
        assert!(msgs[2].content.contains("NOT run"), "{}", msgs[2].content);
        assert!(msgs[2].content.contains("placeholder"), "{}", msgs[2].content);

        // the model meant it after all: the identical call runs on the resend,
        // so the guard costs one generation and never a capability
        assert!(tl.step(stub, &mut msgs, &seen, &count, &|_| {}));
        assert_eq!(ran.get(), 1, "the resent call must run");
        assert_eq!(tl.calls, 1);

        // and a call with a real argument is untouched from the start. The
        // name is one the registry does NOT hold, like the budget test above:
        // that exercises the loop without a wasi:http round trip, which does
        // not exist under a native `cargo test`.
        let real = "<tool_call>{\"name\":\"nope\",\"arguments\":{\"query\":\"falcon 9 fin count\"}}\
                    </tool_call>";
        assert!(tl.step(real, &mut msgs, &seen, &count, &|_| {}));
        assert_eq!(ran.get(), 2);

        // the answer loop has no bound of its own, so a model that stubs a
        // DIFFERENT argument every round has to hit one here
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        for v in ["placeholder", "TODO", "tbd"] {
            let c = format!(
                "<tool_call>{{\"name\":\"nope\",\"arguments\":{{\"prompt\":\"{v}\"}}}}</tool_call>"
            );
            assert!(tl.step(&c, &mut msgs, &seen, &count, &|_| {}), "{v} should be questioned");
        }
        let fourth =
            "<tool_call>{\"name\":\"nope\",\"arguments\":{\"prompt\":\"fixme\"}}</tool_call>";
        assert!(!tl.step(fourth, &mut msgs, &seen, &count, &|_| {}));
        assert_eq!(tl.refused, Some(REFUSED_STUB));
        assert_eq!(ran.get(), 2, "no stubbed call ever ran");
    }

    /// The failure LoopGuard exists for, at the scale it actually happens:
    /// a model whose think block was force-closed carries on restating the
    /// same PARAGRAPH in prose. Measured 2026-08-15 at ~18k tokens. The unit
    /// is far longer than a phrase, so a 64-token ceiling could not see it and
    /// `required() == reps` would have wanted forty repeats of it.
    #[test]
    fn a_repeated_paragraph_is_a_loop() {
        // 200 distinct tokens: a paragraph, not a phrase
        let para: Vec<u32> = (1000..1200).collect();
        let guard = LoopGuard::new(40); // the live repeat_guard
        let two: Vec<u32> = para.iter().chain(para.iter()).copied().collect();
        assert!(!guard.tripped(&two), "twice could still be deliberate");
        let three: Vec<u32> =
            para.iter().chain(para.iter()).chain(para.iter()).copied().collect();
        assert!(guard.tripped(&three), "a 200-token paragraph three times over is a loop");

        // ordinary prose must not trip: 3000 non-repeating tokens
        let prose: Vec<u32> = (0..3000).collect();
        assert!(!guard.tripped(&prose));

        // a short phrase still needs a lot of evidence before it counts
        let phrase: Vec<u32> = (0..7).collect();
        let few: Vec<u32> = phrase.iter().cycle().take(7 * 10).copied().collect();
        assert!(!guard.tripped(&few), "ten repeats of a short phrase is not proof");
        // ...but a long enough run trips anyway, because 13 phrases in a row
        // ARE a 91-token block and three of those are a loop by the rule
        // above. Catching it sooner by a different route is the point.
        let many: Vec<u32> = phrase.iter().cycle().take(7 * 39).copied().collect();
        assert!(guard.tripped(&many));

        // reps 0 is off, whatever the shape
        assert!(!LoopGuard::new(0).tripped(&three));
    }

    /// An attempted call the parser cannot accept is corrected up to
    /// MALFORMED_RETRIES times, refused with a reason after that, and never
    /// mistaken for prose that only mentions the tag. The budget is a COUNT
    /// rather than one strike because a model with several call spellings can
    /// pick a different wrong one on the retry, and ending the turn on the
    /// first bad draft throws away work the next draft would land.
    #[test]
    fn unparseable_calls_are_corrected_then_refused() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let b = tools::Builtins::default();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl = ToolLoop::open(&tc, b, tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "hi")];
        // the live shape of 2026-08-05: no name anywhere, tag left unclosed
        let bad = "<tool_call>\n{\"arguments\":{\"url\":\"https://enclave.host/\"}}";
        let noted = std::cell::Cell::new(0);
        for i in 1..=MALFORMED_RETRIES {
            assert!(
                tl.step(bad, &mut msgs, &|_| {}, &|_| {}, &|_: &str| noted.set(noted.get() + 1)),
                "attempt {i} should be corrected, not refused"
            );
            assert_eq!(noted.get(), i);
            assert_eq!(msgs.len(), 1 + 2 * i);
        }
        let last = msgs.last().unwrap().content.clone();
        assert!(last.contains("could not be parsed"), "{last}");
        // the correction NAMES the shapes this model actually gets wrong, so a
        // retry cannot simply choose a different one
        for wrong in ["<function=name>", "inside \\\"arguments\\\"", "quoted string"] {
            assert!(last.contains(wrong), "missing {wrong}: {last}");
        }
        // still malformed after the budget: refused, not delivered raw
        assert!(!tl.step(bad, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.refused, Some(REFUSED_MALFORMED));
        // prose that mentions the tag without an object is an answer
        tl.refused = None;
        assert!(!tl.step("Write it inside <tool_call> tags.", &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.refused, None);
        // ...and a call discussed inside <think> was never attempted
        assert!(!attempted_call("<think>maybe <tool_call>{\"name\":\"a\"} would do</think>Done."));
        assert!(attempted_call("<think>plan</think>prose first\n<tool_call>\n{\"arguments\":{}}"));
    }

    /// A call whose WRAPPER is junk must not end the turn. The recoverable
    /// shape runs outright (see tools::a_junk_wrapper_does_not_cost_the_call);
    /// the unrecoverable one reaches the rewrite path, which is the whole
    /// point - before 2026-09-03 `attempted_call` required the brace to open
    /// the block, so this shape returned "no call", the answer was finalized,
    /// and the raw JSON was flushed to the user.
    #[test]
    fn a_junk_wrapper_is_corrected_not_flushed() {
        // no name anywhere and no arguments to infer one from: unrecoverable,
        // so the loop has to ASK rather than give up
        let bad = "<tool_call>\n<function\": {\"arguments\": {}}\"";
        assert!(tools::parse_calls(bad).is_empty(), "nothing to run here");
        assert!(attempted_call(bad), "a call was attempted, whatever it parsed to");

        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl =
            ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "remember my name")];
        // true = regenerate: the turn CONTINUES with the correction in history
        assert!(tl.step(bad, &mut msgs, &|_| {}, &|_| {}, &|_| {}));
        assert_eq!(tl.refused, None);
        assert_eq!(msgs.len(), 3);
        assert!(msgs[2].content.contains("could not be parsed"), "{}", msgs[2].content);
        // prose that mentions the tag and carries no brace is still an answer
        assert!(!attempted_call("Write it inside <tool_call> tags."));
    }

    /// The note has to say WHAT the model wrote, not only that parsing failed.
    /// The block itself never reaches the transcript - the refusal replaces it
    /// - so without this there is nothing to debug from: reported unusable on
    /// 2026-09-03 after four retries left no trace of the offending call.
    #[test]
    fn the_note_shows_what_the_model_wrote() {
        let tc: tools::ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let nop = |_: &str| {};
        let nofmt = |_: &str, _: &str| None;
        let mut tl =
            ToolLoop::open(&tc, tools::Builtins::default(), tc.budget(None), &nop, &nofmt, None);
        let mut msgs = vec![ChatMsg::text("user", "what is my name?")];
        let bad = "<think>looking it up</think>\n<tool_call>\n{\"arguments\":\n  {\"q\": \"name\"}}";
        let seen = std::cell::RefCell::new(String::new());
        let note = |n: &str| seen.borrow_mut().push_str(n);
        assert!(tl.step(bad, &mut msgs, &|_| {}, &|_| {}, &note));
        let seen = seen.into_inner();
        assert!(seen.contains("could not parse"), "{seen}");
        assert!(seen.contains("{\"arguments\": {\"q\": \"name\"}}"), "{seen}");
        // one line, and the reasoning is not part of the call
        assert!(!seen.contains('\n'), "{seen}");
        assert!(!seen.contains("looking it up"), "{seen}");

        // a huge argument is cut rather than pasted into the transcript
        let big = format!("<tool_call>\n{{\"arguments\":{{\"c\":\"{}\"}}}}", "x".repeat(9000));
        assert!(call_excerpt(&big).chars().count() <= EXCERPT_CHARS + 1, "not truncated");
        assert!(call_excerpt(&big).ends_with('…'));
    }

    /// The route classifier's one line, parsed: a known service and its
    /// input, or nothing. Reasoning and refusals never route.
    #[test]
    fn routed_lines_parse_strictly() {
        let names = ["searchweb", "draw"];
        assert_eq!(
            parse_routed("searchweb: rust 1.90 release notes", &names),
            Some(("searchweb".into(), "rust 1.90 release notes".into()))
        );
        // a leading list dash and think blocks are tolerated
        assert_eq!(
            parse_routed("<think>hm</think>\n- draw: a fox in the snow", &names),
            Some(("draw".into(), "a fox in the snow".into()))
        );
        assert_eq!(parse_routed("NO", &names), None);
        assert_eq!(parse_routed("NONE", &names), None);
        // an unknown service is a no, not a guess
        assert_eq!(parse_routed("teleport: home", &names), None);
        // a service with no input is a no
        assert_eq!(parse_routed("searchweb:", &names), None);
    }

    /// The search block's two homes resolve to one leg, the flattened one
    /// winning: a config migrated into tools.search behaves identically, and
    /// a legacy CID keeps working untouched.
    #[test]
    fn search_config_lives_in_tools_or_top_level() {
        let mut cfg = test_config();
        cfg.search = None;
        cfg.tools = serde_json::from_value(serde_json::json!({
            "builtin": ["web_search"],
            "search": { "provider": "exa" }
        }))
        .ok();
        assert_eq!(cfg.search_cfg().map(|s| s.provider.as_str()), Some("exa"));
        // legacy top-level still resolves, and loses to tools.search
        cfg.search = serde_json::from_value(serde_json::json!({ "provider": "ddg" })).ok();
        assert_eq!(cfg.search_cfg().map(|s| s.provider.as_str()), Some("exa"));
        cfg.tools = None;
        assert_eq!(cfg.search_cfg().map(|s| s.provider.as_str()), Some("ddg"));
    }

    /// What the /v1 legs deliver in place of a refused call: prose and
    /// reasoning survive, the dead JSON becomes the reason.
    #[test]
    fn refused_calls_are_replaced_readably() {
        let t = "Some prose first.\n<tool_call>\n{\"arguments\":{\"url\":\"x\"}}";
        assert_eq!(
            note_for_unrun(t, REFUSED_MALFORMED),
            format!("Some prose first.\n\n[{REFUSED_MALFORMED}]")
        );
        let bare = "<tool_call>\n{\"arguments\":{}}";
        assert_eq!(note_for_unrun(bare, REFUSED_LIMIT), format!("[{REFUSED_LIMIT}]"));
    }

    /// What the model is actually shown. The signatures have to reach the
    /// system turn, and the stop string has to be armed, or the loop never
    /// gets a call to parse.
    #[test]
    fn tools_reach_the_rendered_prompt() {
        let tok = test_tokenizer();
        let mut cfg = test_config();
        cfg.template = "chatml".into();
        cfg.thinking = false;
        let list = [tools::Tool {
            name: "get_weather".into(),
            description: "Current weather for a city.".into(),
            parameters: serde_json::json!({"type":"object","properties":{"city":{"type":"string"}}}),
            src: tools::ToolSrc::Http(0),
            meta: tools::ToolMeta::default(),
        }];
        let msgs = vec![ChatMsg::text("user", "weather in Oslo?")];
        // the system prompt is rendered into the prompt string, so checking
        // the token count alone would prove nothing - render it directly
        let system = format!("{}{}", cfg.system_prompt, tools::system_block(&list, &tools::Budget::calls(3)));
        let r = config::render_template("chatml", &system, &[("user".into(), "hi".into())],
                                        config::ThinkTurn::Plain).unwrap();
        assert!(r.prompt.contains("<tools>"), "{}", r.prompt);
        assert!(r.prompt.contains("get_weather"), "{}", r.prompt);
        // ...and the stop string that ends a turn the moment a call completes
        let (_, stops, _) = build_prompt(&cfg, &tok, &msgs, false,
                                        Capabilities::Tools(&list, &tools::Budget::calls(3))).unwrap();
        assert!(stops.iter().any(|s| s == "</tool_call>"), "{stops:?}");
        // a deployment with no tools keeps the old stop set and the note
        let (_, stops, _) = build_prompt(&cfg, &tok, &msgs, false, Capabilities::Note).unwrap();
        assert!(!stops.iter().any(|s| s == "</tool_call>"), "{stops:?}");
    }

    /// mm35 marks: a candidate prefix is a mark only when its own tokens are
    /// exactly the prompt's first tokens - a merged join disqualifies it.
    #[test]
    fn marks_are_only_token_exact_prefixes() {
        let text: Vec<u32> = (0..300).collect();
        let good: Vec<u32> = (0..100).collect();
        let short: Vec<u32> = (0..10).collect();          // below the engine minimum
        let mut merged: Vec<u32> = (0..200).collect();
        merged[199] = 9999;                               // a join the tokenizer fused
        let whole: Vec<u32> = (0..300).collect();
        assert_eq!(marks_from(&text, &[good.clone(), short, merged, whole, good]), vec![100, 300]);
    }

    #[test]
    fn nothink_prompts_are_byte_prefixes_of_their_continuations() {
        // The engine's prefix cache (mm32) parks a request's prompt state and
        // reuses it only when the NEXT prompt starts with the parked one,
        // byte for byte. With thinking off the generation prompt ends in the
        // seeded empty think block, so the replayed assistant turn has to
        // reproduce that exact sequence — this is the invariant the chatml
        // renderer now maintains, and losing it silently costs every
        // multi-turn continuation a full history re-prefill.
        let turn1 = config::render_template(
            "chatml", "sys", &[("user".into(), "Q1".into())],
            config::ThinkTurn::Closed).unwrap();
        let reply = "A1"; // a pre-closed turn's output carries no think tags
        let turn2 = config::render_template(
            "chatml", "sys",
            &[("user".into(), "Q1".into()),
              ("assistant".into(), reply.into()),
              ("user".into(), "Q2".into())],
            config::ThinkTurn::Closed).unwrap();
        assert!(
            turn2.prompt.starts_with(&format!("{}{}", turn1.prompt, reply)),
            "turn 2 must extend turn 1's prompt + its reply verbatim:\nT1: {:?}\nT2: {:?}",
            turn1.prompt, turn2.prompt
        );
        // thinking ON: the reasoning is dropped from history on purpose
        // (per-turn scratch), but the replayed turn must still OPEN the way
        // the parked prompt ends - "<think>\n" - or the park is never a
        // prefix and every turn 2 re-reads the whole history (live
        // 2026-09-02). The reply in history is what the client sends back:
        // the visible answer, thoughts stripped.
        let open1 = config::render_template(
            "chatml", "sys", &[("user".into(), "Q1".into())],
            config::ThinkTurn::Open).unwrap();
        assert!(open1.prompt.ends_with("<think>\n"), "{:?}", open1.prompt);
        let open2 = config::render_template(
            "chatml", "sys",
            &[("user".into(), "Q1".into()),
              ("assistant".into(), reply.into()),
              ("user".into(), "Q2".into())],
            config::ThinkTurn::Open).unwrap();
        assert!(
            open2.prompt.starts_with(&open1.prompt),
            "a thinking-on turn 2 must extend turn 1's prompt verbatim:\nT1: {:?}\nT2: {:?}",
            open1.prompt, open2.prompt
        );
        // and the seed is the SINGLE-newline form: "<think>\n\n</think>" would
        // merge its newlines into one token that differs from the opener's
        assert!(open2.prompt.contains(&format!("<think>\n</think>\n\n{reply}")), "{:?}", open2.prompt);
    }

    #[test]
    fn loop_guard_catches_the_haiku_failure() {
        let g = LoopGuard::new(4);
        // the observed shape: one phrase repeating forever
        let phrase: Vec<u32> = vec![9, 1, 2, 3, 4, 5, 6];
        let mut looping = vec![100, 101, 102]; // some real text first
        for _ in 0..4 {
            looping.extend_from_slice(&phrase);
        }
        assert!(g.tripped(&looping));
        // three repeats is not yet enough
        let mut three = vec![100, 101, 102];
        for _ in 0..3 {
            three.extend_from_slice(&phrase);
        }
        assert!(!g.tripped(&three));
    }

    /// The failure this exists for, reported live 2026-07-30: a thinking model
    /// loops INSIDE its <think> block, the repetition guard ends the reply
    /// there, and the user gets a reasoning block and no answer. The reply is
    /// the only thing they asked for, so the BLOCK is what has to end.
    /// A throwaway tokenizer that can spell the closing tag, which is the only
    /// thing the think guard asks of one. No pre-tokenizer, so the tag maps to
    /// a single id instead of being split into `<`, `/`, `think`, `>`.
    fn think_tokenizer() -> Tok {
        let json = format!(
            r#"{{"version":"1.0","truncation":null,"padding":null,"added_tokens":[],
                "normalizer":null,"pre_tokenizer":null,"post_processor":null,"decoder":null,
                "model":{{"type":"WordLevel","vocab":{{"{}":1,"x":2}},"unk_token":"x"}}}}"#,
            THINK_CLOSE_TEXT.trim()
        );
        Tok::Local(Tokenizer::from_bytes(json.as_bytes()).expect("test tokenizer"))
    }

    fn out_at<'a>(
        tok: &'a Tok,
        emit: &'a dyn Fn(&str) -> bool,
        stops: &'a [String],
        text: &str,
        tokens: usize,
    ) -> TextOut<'a> {
        let mut out = TextOut::new(tok, emit, stops);
        out.text.push_str(text);
        out.generated = vec![2u32; tokens];
        out
    }

    /// The failure this exists for, reported live 2026-07-30: a thinking model
    /// loops INSIDE its <think> block, the repetition guard ends the reply
    /// there, and the user gets a reasoning block and no answer. The reply is
    /// the only thing they asked for, so the BLOCK is what has to end.
    #[test]
    fn a_loop_inside_the_reasoning_block_closes_the_block_not_the_reply() {
        let tok = think_tokenizer();
        let (emit, stops): (&dyn Fn(&str) -> bool, Vec<String>) = (&|_: &str| true, Vec::new());
        // a reply mid-<think>, nothing written for the user yet
        let mut g = ThinkGuard::new(0, true, &tok); // budget 0 = UNCAPPED
        assert!(g.open, "a force-opened block is tracked even with no budget");
        assert!(!g.close.is_empty(), "the closing tag must be encodable");

        // uncapped means uncapped: length alone never forces the close
        let mut out = out_at(&tok, emit, &stops, "thinking and thinking", 40_000);
        assert!(!g.over(&out), "budget 0 must not close on length");

        // ...but a loop does, once
        assert!(g.take_loop(), "the first trip inside the block is a rescue");
        assert!(g.over(&out), "and the rescue closes the block on the next check");
        assert!(g.forced && g.by_loop);
        assert!(g.note().contains("repeating itself"), "{}", g.note());
        assert!(!g.open, "the block is shut now");

        // a SECOND loop, now outside the block, is a genuinely degenerate reply
        // and must stop it - one rescue per turn
        assert!(!g.take_loop(), "the rescue is spent");
        out.text.push_str(" and the answer");
        assert!(!g.over(&out), "a closed block is not closed twice");
    }

    #[test]
    fn a_loop_with_no_reasoning_block_still_stops_the_reply() {
        let tok = think_tokenizer();
        let (emit, stops): (&dyn Fn(&str) -> bool, Vec<String>) = (&|_: &str| true, Vec::new());
        // think_open false: plain prose, nothing to rescue, caller stops
        let mut g = ThinkGuard::new(4096, false, &tok);
        assert!(!g.open);
        assert!(!g.take_loop(), "no block means no rescue, so the reply ends");
        let out = out_at(&tok, emit, &stops, "looping prose", 9_000);
        assert!(!g.over(&out), "and the budget cannot fire on a block that is not open");
    }

    /// The budget path must keep working exactly as before: spend it with the
    /// block open and the guard closes, with the budget's own message.
    #[test]
    fn the_think_budget_still_closes_a_block_that_overruns() {
        let tok = think_tokenizer();
        let (emit, stops): (&dyn Fn(&str) -> bool, Vec<String>) = (&|_: &str| true, Vec::new());
        let mut g = ThinkGuard::new(100, true, &tok);
        let under = out_at(&tok, emit, &stops, "still reasoning", 99);
        assert!(!g.over(&under), "under budget, nothing happens");
        let over = out_at(&tok, emit, &stops, "still reasoning", 100);
        assert!(g.over(&over));
        assert!(g.forced && !g.by_loop);
        assert!(g.note().contains("think budget of 100"), "{}", g.note());
    }

    /// And a model that closes the block ITSELF is left alone by both paths.
    #[test]
    fn a_block_the_model_closes_itself_is_never_forced() {
        let tok = think_tokenizer();
        let (emit, stops): (&dyn Fn(&str) -> bool, Vec<String>) = (&|_: &str| true, Vec::new());
        let mut g = ThinkGuard::new(10, true, &tok);
        let done = out_at(
            &tok, emit, &stops,
            &format!("reasoned it out{THINK_CLOSE}now the answer"), 5_000,
        );
        assert!(!g.over(&done), "the tag is there, so there is nothing to force");
        assert!(!g.open && !g.forced);
        assert!(!g.take_loop(), "and a later loop is a real stop, not a rescue");
    }

    /// Reported live 2026-07-30: a system prompt told the model to call a web
    /// search tool, this app has none, and the reply was the fake call itself.
    #[test]
    fn a_fabricated_tool_call_yields_the_query_it_wanted() {
        // the exact shape reported
        assert_eq!(
            fabricated_tool_query("<tool_code>\nsearch_tool(query=\"what happened to omar in the wire\")\n</tool_code>").unwrap(),
            "what happened to omar in the wire",
        );
        // the other dialects models reach for
        assert_eq!(
            fabricated_tool_query("<tool_call>{\"name\": \"web_search\", \"arguments\": {\"query\": \"omar little death\"}}</tool_call>").unwrap(),
            "omar little death",
        );
        assert_eq!(
            fabricated_tool_query("```tool_code\nweb_search(query='omar little death')\n```").unwrap(),
            "omar little death",
        );
        assert_eq!(
            fabricated_tool_query("search(\"who killed omar\")").unwrap(),
            "who killed omar",
        );
        // a think block in front of it does not hide it
        assert_eq!(
            fabricated_tool_query("<think>I should search</think>\n<tool_code>search_tool(query=\"omar\")</tool_code>")
                .as_deref(),
            Some("omar"),
        );
    }

    #[test]
    fn a_real_answer_is_never_mistaken_for_a_tool_call() {
        // the case that must not become a web search: someone ASKING about the
        // syntax, and getting a real answer that quotes it
        let lesson = "You write a tool call like this:\n\n```tool_code\nsearch_tool(query=\"x\")\n```\n\n\
                      The model emits that block and the runtime executes it, then feeds the result back.";
        assert_eq!(fabricated_tool_query(lesson), None);
        // ordinary answers
        assert_eq!(fabricated_tool_query("Omar Little is shot by Kenard in season 5."), None);
        assert_eq!(fabricated_tool_query(""), None);
        assert_eq!(fabricated_tool_query("<think>hmm</think>"), None);
        // an invented tool that is not a search is not this feature's business
        assert_eq!(fabricated_tool_query("<tool_code>run_python(code=\"print(1)\")</tool_code>"), None);
        // a call with no usable query
        assert_eq!(fabricated_tool_query("<tool_code>search_tool()</tool_code>"), None);
        assert_eq!(fabricated_tool_query("<tool_code>search_tool(query=\"ab\")</tool_code>"), None);
    }

    #[test]
    fn the_capability_note_only_lands_where_there_is_a_search_leg() {
        let mut cfg = test_config();
        cfg.search = None;
        assert_eq!(with_capability_note(&cfg, "Be helpful."), "Be helpful.");

        // any configured provider will do; the note keys off presence alone
        cfg.search = serde_json::from_str("{\"provider\":\"exa\"}").ok();
        assert!(cfg.search.is_some(), "search config fixture parses");
        let noted = with_capability_note(&cfg, "Be helpful.");
        assert!(noted.starts_with("Be helpful."), "the deployment's own prompt leads");
        assert!(noted.contains("NO tools"), "and the machinery is a footnote after it");
        assert!(noted.contains("Web results"), "naming where results actually appear");
        // an empty system prompt gets the note alone rather than a leading blank
        let bare = with_capability_note(&cfg, "");
        assert!(bare.starts_with("How this app works"), "{bare:?}");
    }

    #[test]
    fn a_title_is_cleaned_of_everything_a_model_wraps_it_in() {
        // the shapes models actually return
        assert_eq!(clean_title("Rust mutex deadlock").unwrap(), "Rust mutex deadlock");
        assert_eq!(clean_title("\"Rust mutex deadlock\"").unwrap(), "Rust mutex deadlock");
        assert_eq!(clean_title("**Title: Rust mutex deadlock**").unwrap(), "Rust mutex deadlock");
        assert_eq!(clean_title("Title: \"Rust mutex deadlock.\"").unwrap(), "Rust mutex deadlock");
        assert_eq!(clean_title("<think>naming it</think>\nRust mutex deadlock").unwrap(),
            "Rust mutex deadlock");
        // whitespace, including a newline the stop string missed
        assert_eq!(clean_title("  Rust   mutex\tdeadlock  ").unwrap(), "Rust mutex deadlock");
        // capitalisation of names and code is the model's business, not ours
        assert_eq!(clean_title("useEffect dependency loop").unwrap(), "useEffect dependency loop");

        // a title that runs long is cut at a WORD boundary
        let long = clean_title("Debugging a deadlock between two mutexes and a bounded channel")
            .unwrap();
        assert!(long.chars().count() <= 48, "{long:?}");
        assert!(!long.ends_with(' ') && !long.contains("  "), "{long:?}");
        assert!(long.starts_with("Debugging a deadlock"), "{long:?}");

        // and a model that writes a paragraph instead of a title is REFUSED,
        // so the caller keeps its own fallback rather than showing an essay
        assert!(clean_title(&"a very long sentence that keeps going ".repeat(4)).is_none());
        assert!(clean_title("").is_none());
        assert!(clean_title("\"\"").is_none());
        assert!(clean_title("   ").is_none());
    }

    #[test]
    fn the_effort_rating_survives_the_router_line() {
        // the shape the router is asked for, rating first
        assert_eq!(parse_effort("EFFORT: low | NO"), Some(Effort::Low));
        assert_eq!(parse_effort("EFFORT: high | SEARCH: rust 1.90 release notes"), Some(Effort::High));
        // and the shapes models actually produce around it
        assert_eq!(parse_effort("**EFFORT:** medium | NO"), Some(Effort::Medium));
        assert_eq!(parse_effort("effort: HIGH"), Some(Effort::High));
        assert_eq!(parse_effort("<think>hmm</think>\nEFFORT: low"), Some(Effort::Low));
        assert_eq!(parse_effort("- EFFORT: \"medium\""), Some(Effort::Medium));
        assert_eq!(parse_effort("EFFORT: simple | NO"), Some(Effort::Low), "synonyms count");
        // a rating that is not there, or is not a rating, leaves the flat budget
        assert_eq!(parse_effort("SEARCH: weather in oslo"), None);
        assert_eq!(parse_effort("EFFORT: whenever"), None);
        assert_eq!(parse_effort(""), None);
        // and the verdict still parses out of the same line
        assert_eq!(
            parse_router_verdict("EFFORT: high | SEARCH: rust 1.90 release notes", true, false),
            Some(RouterVerdict::Search("rust 1.90 release notes".into())),
        );
        // a query that itself contains a pipe survives: only the rating prefix
        // is split off, not every `|` on the line
        assert_eq!(
            parse_router_verdict("EFFORT: medium | SEARCH: ffmpeg concat | filter_complex", true, false),
            Some(RouterVerdict::Search("ffmpeg concat | filter_complex".into())),
        );
        // a plain verdict with no rating is unchanged
        assert_eq!(
            parse_router_verdict("SEARCH: oslo weather", true, false),
            Some(RouterVerdict::Search("oslo weather".into())),
        );
    }

    #[test]
    fn effort_only_ever_spends_less_than_the_configured_budget() {
        let mut cfg = test_config();
        cfg.think_budget = 8000;
        // no effort block: the rating cannot change anything
        cfg.effort = None;
        assert_eq!(Effort::Low.budget(&cfg), 8000);

        cfg.effort = Some(config::EffortConfig { low: 512, medium: 4096, high: 0, floor: 256 });
        assert_eq!(Effort::Low.budget(&cfg), 512);
        assert_eq!(Effort::Medium.budget(&cfg), 4096);
        assert_eq!(Effort::High.budget(&cfg), 8000, "high 0 = the model's own budget");

        // a class configured ABOVE the model's ceiling is clamped to it: this
        // knob spends less, never more
        cfg.effort = Some(config::EffortConfig { low: 512, medium: 99_000, high: 0, floor: 256 });
        assert_eq!(Effort::Medium.budget(&cfg), 8000);

        // the floor protects a misrated question from losing its reasoning
        cfg.effort = Some(config::EffortConfig { low: 8, medium: 4096, high: 0, floor: 256 });
        assert_eq!(Effort::Low.budget(&cfg), 256);

        // an uncapped model stays uncapped where the class says 0, and takes
        // the class's own number where it gives one
        cfg.think_budget = 0;
        cfg.effort = Some(config::EffortConfig { low: 512, medium: 4096, high: 0, floor: 256 });
        assert_eq!(Effort::High.budget(&cfg), 0, "uncapped stays uncapped");
        assert_eq!(Effort::Low.budget(&cfg), 512, "but chit-chat still gets a ceiling");
    }

    #[test]
    fn loop_guard_leaves_ordinary_text_alone() {
        let g = LoopGuard::new(4);
        // prose: no exact repeating block
        let prose: Vec<u32> = (0..500).map(|i| (i * 7919 % 4001) as u32).collect();
        assert!(!g.tripped(&prose));
        // a short run of one token (a rule, indentation, "...") is normal and
        // must survive - the guard demands far more evidence for period 1
        let mut dashes = vec![5u32; 12];
        dashes.splice(0..0, [1, 2, 3]);
        assert!(!g.tripped(&dashes));
        // ...but a token repeated forever is still a loop
        assert!(g.tripped(&vec![5u32; 200]));
        // a two-token alternation needs more than four cycles too
        let short: Vec<u32> = std::iter::repeat([7u32, 8]).take(5).flatten().collect();
        assert!(!g.tripped(&short));
        assert!(g.tripped(&std::iter::repeat([7u32, 8]).take(40).flatten().collect::<Vec<_>>()));
    }

    #[test]
    fn prefill_ceiling_keeps_small_gpu_batches_eligible() {
        assert_eq!(test_config().prefill_chunk, 0, "existing configs stay automatic");
        assert_eq!(prefill_cap(Some(512), 0), 512);
        assert_eq!(prefill_cap(None, 0), PREFILL_CHUNK);
        assert_eq!(prefill_cap(Some(0), 0), PREFILL_CHUNK);
        assert_eq!(prefill_cap(Some(4), 0), 4, "respect small host limits too");
        assert_eq!(prefill_cap(Some(512), 8), 8);
        assert_eq!(prefill_cap(Some(4), 8), 4, "configuration cannot exceed the host");
        assert_eq!(prefill_cap(Some(8192), usize::MAX), 2048);
        for cap in [1, 4, 8, 16] {
            for took_ms in [0, 1, 45_000, 180_000] {
                assert_eq!(next_chunk(PREFILL_CHUNK.min(cap), cap, took_ms), cap,
                    "adaptive sizing must honor an explicit GPU ceiling");
            }
        }
    }

    #[test]
    fn prefill_chunk_converges_on_the_biggest_batch_that_still_reports_in() {
        // The invariant that matters: the FIRST chunk is small whatever the
        // host's cap, because nothing can be emitted while one is in flight.
        // A 27B on cores took over 180s for a single 512-token chunk and the
        // proxy cut the response mid-prefill, with the model working fine.
        assert_eq!(PREFILL_CHUNK.min(2048), 128, "the opening chunk stays small");

        let cap = 512;

        // A FAST host climbs to the cap in a few chunks and stops there. The
        // previous rule doubled only under 2s, which cost a fast host nothing
        // but pinned a slow one at 128 forever - that is the case this fixes.
        let mut c = PREFILL_CHUNK.min(cap);
        for _ in 0..4 { c = next_chunk(c, cap, 5); }
        assert_eq!(c, cap, "reaches the cap and never exceeds it");

        // A SLOW host settles where the target lands rather than pinning at the
        // floor: 128 tokens in 20s means ~288 fits in 45s, and bigger batches
        // are the only throughput available on a box like that.
        let settled = next_chunk(128, cap, 20_000);
        assert!(settled > 128 && settled <= cap, "grew toward the target, got {settled}");
        assert!((settled as i64 - 288).abs() <= 16, "≈45s worth of tokens, got {settled}");

        // It SHRINKS too: a chunk that overran the target means the next one
        // must come back sooner, or the stream stops reporting and is cut.
        let shrunk = next_chunk(256, cap, 180_000);
        assert!(shrunk < 256, "an overlong chunk shrinks the next, got {shrunk}");
        assert!(shrunk >= PREFILL_MIN_CHUNK, "but never below the floor");

        // Damping: one anomalous measurement cannot send the next chunk
        // somewhere the following one has to walk back from.
        assert_eq!(next_chunk(64, 4096, 1), 256, "at most 4x up in a step");
        assert_eq!(next_chunk(2048, 4096, 10_000_000), 512, "at most 4x down");

        // Degenerate inputs stay in range rather than dividing by zero.
        assert_eq!(next_chunk(128, cap, 0), 512, "immeasurably fast is still capped");
        assert_eq!(next_chunk(64, 64, 1), 64, "a cap below the default wins");
        assert!(next_chunk(128, cap, 10_000_000) >= PREFILL_MIN_CHUNK);
    }

    #[test]
    fn loop_guard_off_when_zero() {
        assert!(!LoopGuard::new(0).tripped(&vec![5u32; 500]));
    }

    #[test]
    fn internal_status_narrates_the_queue_and_gives_up_on_budget() {
        use std::cell::RefCell;
        let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let sink = |s: &str| seen.borrow_mut().push(s.to_string());
        let relay = internal_status("deciding what this needs…", &sink, 60_000);
        // the load/ready lines are swallowed, not forwarded - and never abort
        assert!(relay("loading the model on gpu - the first request after a node boot..."));
        assert!(relay("session ready (3 ms); prefilling 900 prompt tokens"));
        assert!(seen.borrow().is_empty());
        // a queue tick is forwarded under the leg's own label: these bytes are
        // what keeps the gateway from cutting the stream mid-wait
        assert!(relay(&format!("{BUSY_STATUS} (2s) - waiting for a free slot")));
        let got = seen.borrow().last().cloned().unwrap();
        assert!(got.starts_with("deciding what this needs…"), "{got}");
        assert!(got.contains("waiting for a free slot"), "{got}");
        // budget spent: the relay says stop, and nothing more is forwarded
        let spent = internal_status("deciding what this needs…", &sink, 0);
        let n = seen.borrow().len();
        assert!(!spent(&format!("{BUSY_STATUS} (31s) - waiting for a free slot")));
        assert_eq!(seen.borrow().len(), n);
        // but even with no budget, non-queue lines still pass without aborting
        assert!(spent("loading the model on cpu - ..."));

        // PREFILL ticks are forwarded too, and for the same reason: a prefill
        // slow enough to matter trips the proxy's 180s idle cut on its own, and
        // an internal leg that swallowed them would go silent for the whole of
        // it. metal0 serving a 27B on cores died at exactly 180s that way.
        let n = seen.borrow().len();
        assert!(relay(&format!("{PREFILL_STATUS}1024 of 2036 prompt tokens")));
        let got = seen.borrow().last().cloned().unwrap();
        assert_eq!(seen.borrow().len(), n + 1, "the tick must produce a byte");
        assert!(got.starts_with("deciding what this needs…"), "{got}");
        assert!(got.contains("1024 of 2036"), "{got}");
        // and NOT under the busy budget: queueing is optional work that may be
        // abandoned, but a prefill under way IS the answer being computed
        assert!(spent(&format!("{PREFILL_STATUS}2036 of 2036 prompt tokens")),
                "a spent queue budget must not abort a prefill in progress");
    }

    #[test]
    fn router_verdict_survives_model_noise() {
        // the clean cases
        assert_eq!(search_of("SEARCH: rust 1.90 release notes").as_deref(),
                   Some("rust 1.90 release notes"));
        assert_eq!(parse_router_verdict("NO", true, true), None);
        assert_eq!(parse_router_verdict("NO\n", true, true), None);
        // the noise models actually emit
        assert_eq!(search_of("**SEARCH:** \"btc price\"").as_deref(), Some("btc price"));
        assert_eq!(search_of("- search: weather in oslo").as_deref(), Some("weather in oslo"));
        assert_eq!(search_of("<think>\nneeds fresh data\n</think>\nSEARCH: nvidia stock")
                       .as_deref(), Some("nvidia stock"));
        assert_eq!(search_of("Sure!\nSEARCH: who won the 2026 world cup").as_deref(),
                   Some("who won the 2026 world cup"));
        // degenerate: a SEARCH with no query is not a search
        assert_eq!(parse_router_verdict("SEARCH:", true, true), None);
        assert_eq!(parse_router_verdict("SEARCH:   \"\"  ", true, true), None);
        // a refusal that merely mentions the word must not trigger one
        assert_eq!(parse_router_verdict("I do not need to search for this.", true, true), None);
    }

    /// 2026-08-05, found live: the router crashed the instance on multi-turn
    /// chats. The model answered the routing question conversationally -
    /// "Here’s a simple way to think about it:" - and the curly apostrophe
    /// spans bytes 4..7, so the IMAGE: tag probe's `line[..6]` fell mid-char
    /// and panicked; the wasm trapped and every retry of the same chat died
    /// at "deciding what this needs…". Multibyte model output must parse to
    /// None, never panic.
    #[test]
    fn router_verdict_survives_multibyte_output() {
        assert_eq!(parse_router_verdict("Here’s a simple way to think about it:", true, true), None);
        assert_eq!(parse_router_verdict("“NO”", true, true), None);
        assert_eq!(parse_router_verdict("更多信息如下，请看解释", true, true), None);
        assert_eq!(parse_router_verdict("——NO", true, true), None);
    }

    /// same class on the user-typed side: the inline /search-/image command
    /// scan slices the message head, which must survive a message that OPENS
    /// with multibyte text
    #[test]
    fn cmd_prefix_survives_multibyte_message() {
        assert_eq!(strip_search_prefix("😀😀 what a day"), None);
        assert_eq!(strip_image_prefix("“图片” means picture"), None);
        // and the commands themselves still work
        assert_eq!(strip_search_prefix("/search oslo weather").as_deref(), Some("oslo weather"));
    }

    #[test]
    fn image_verdict_is_gated_on_the_capability() {
        assert_eq!(image_of("IMAGE: a watercolour fox in a snowy forest").as_deref(),
                   Some("a watercolour fox in a snowy forest"));
        assert_eq!(image_of("**IMAGE:** \"a red bicycle\"").as_deref(), Some("a red bicycle"));
        // a model that invents the capability on a deployment without an
        // image service must be ignored, not obeyed
        assert_eq!(parse_router_verdict("IMAGE: a red bicycle", true, false), None);
        // ...but a SEARCH on the same reply still counts
        assert_eq!(
            match parse_router_verdict("IMAGE: a fox\nSEARCH: fox facts", true, false) {
                Some(RouterVerdict::Search(q)) => q,
                other => panic!("{other:?}"),
            },
            "fox facts"
        );
        // image prompts keep more room than search queries
        let long = "x".repeat(900);
        assert_eq!(image_of(&format!("IMAGE: {long}")).unwrap().chars().count(), 900);
    }

    #[test]
    fn web_mode_accepts_both_shapes() {
        let mk = |v: serde_json::Value| -> ChatReq {
            serde_json::from_value(serde_json::json!({
                "messages": [{"role": "user", "content": "hi"}], "web_search": v
            })).unwrap()
        };
        assert!(mk(serde_json::json!(true)).web_mode(false) == WebMode::Always);
        assert!(mk(serde_json::json!("auto")).web_mode(false) == WebMode::Auto);
        assert!(mk(serde_json::json!("AUTO")).web_mode(false) == WebMode::Auto);
        assert!(mk(serde_json::json!(false)).web_mode(false) == WebMode::Off);
        assert!(mk(serde_json::json!("nonsense")).web_mode(false) == WebMode::Off);
        // absent entirely
        let bare: ChatReq = serde_json::from_value(serde_json::json!({
            "messages": [{"role": "user", "content": "hi"}]
        })).unwrap();
        assert!(bare.web_mode(false) == WebMode::Off);
        // an absent field follows the deployment's search.default_on; an
        // explicit off (either spelling) beats it
        assert!(bare.web_mode(true) == WebMode::Auto);
        assert!(mk(serde_json::json!("off")).web_mode(true) == WebMode::Off);
        assert!(mk(serde_json::json!(false)).web_mode(true) == WebMode::Off);
    }

    #[test]
    fn search_prefix_is_stripped_only_when_it_is_a_command() {
        assert_eq!(strip_search_prefix("/search rust wasm").as_deref(), Some("rust wasm"));
        assert_eq!(strip_search_prefix("  /web  rust wasm ").as_deref(), Some("rust wasm"));
        assert_eq!(strip_search_prefix("/SEARCH Rust").as_deref(), Some("Rust"));
        // not commands: no argument, no delimiter, or merely mentioned
        assert_eq!(strip_search_prefix("/search"), None);
        assert_eq!(strip_search_prefix("/search   "), None);
        assert_eq!(strip_search_prefix("/searching for a job"), None);
        assert_eq!(strip_search_prefix("what does /search do?"), None);
        assert_eq!(strip_search_prefix("search the web for rust"), None);
    }

    #[test]
    fn image_prefix_is_its_own_command() {
        assert_eq!(strip_image_prefix("/image a red fox").as_deref(), Some("a red fox"));
        assert_eq!(strip_image_prefix("/img a red fox").as_deref(), Some("a red fox"));
        assert_eq!(strip_image_prefix("/DRAW a red fox").as_deref(), Some("a red fox"));
        assert_eq!(strip_image_prefix("/imagine a red fox"), None);
        assert_eq!(strip_image_prefix("/image"), None);
        // the two command families do not overlap
        assert_eq!(strip_search_prefix("/image a red fox"), None);
        assert_eq!(strip_image_prefix("/search rust"), None);
    }

    // ---------------------------------------------------------- vision --

    /// The smallest valid PNG header the sniffer accepts, padded past the
    /// 12-byte minimum.
    fn png_bytes() -> Vec<u8> {
        let mut v = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        v.extend_from_slice(b"IHDRxxxx");
        v
    }

    fn b64(bytes: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn base64_roundtrips_and_rejects_junk() {
        let img = png_bytes();
        assert_eq!(b64_decode(&b64(&img)).unwrap(), img);
        // padding is optional and whitespace is ignored (hand-built requests)
        let padded = b64(&img);
        let loose = format!("{}\n {}", &padded[..8], &padded[8..].replace('=', ""));
        assert_eq!(b64_decode(&loose).unwrap(), img);
        assert!(b64_decode("not base64!").is_err());
        assert!(b64_decode("").is_err());
    }

    #[test]
    fn the_open_chat_is_addressed_by_path() {
        // what the playground writes into the URL bar
        assert!(is_chat_path("/c/c1a2b3c4d5e"));
        assert!(is_chat_path("/c/c1a2b3c4d5e/"));
        assert!(is_chat_path("/c"), "the bare prefix lands on a new chat");
        assert!(is_chat_path("/c/"));
        // and what must NOT quietly serve a broken page
        assert!(!is_chat_path("/c/a/b"), "one segment only; the page's base strips one");
        assert!(!is_chat_path("/cx"));
        assert!(!is_chat_path("/chat"), "the POST route, not a chat address");
        assert!(!is_chat_path("/models"));
        assert!(!is_chat_path("/"));
        assert!(!is_chat_path(""));
    }

    #[test]
    fn image_formats_are_sniffed_not_trusted() {
        assert_eq!(image_kind(&png_bytes()), Some("png"));
        assert_eq!(image_kind(&[0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0]), Some("jpeg"));
        let mut webp = b"RIFF0000WEBPVP8 ".to_vec();
        webp.truncate(16);
        assert_eq!(image_kind(&webp), Some("webp"));
        assert_eq!(image_kind(b"GIF89a000000"), Some("gif"));
        // a mislabelled upload is caught here, not in the vision encoder
        assert_eq!(image_kind(b"<html>not an image"), None);
        assert_eq!(image_kind(b"short"), None);
    }

    #[test]
    fn a_webp_upload_reaches_the_encoder_as_jpeg() {
        // stb_image inside mtmd has no VP8, so bytes that arrive as webp must
        // leave this function as something the encoder can actually read. The
        // failure this prevents was a live one: the host refused the picture
        // with a message that listed webp among the formats it reads.
        let mut src = Vec::new();
        for _ in 0..(24 * 24) {
            src.extend_from_slice(&[7, 130, 255]);
        }
        let mut wp = Vec::new();
        image_webp::WebPEncoder::new(&mut wp)
            .encode(&src, 24, 24, image_webp::ColorType::Rgb8)
            .unwrap();
        assert_eq!(image_kind(&wp), Some("webp"));
        let out = decode_image_src(&format!("data:image/webp;base64,{}", b64(&wp))).unwrap();
        assert_eq!(image_kind(&out), Some("jpeg"), "webp must not survive the door");
        // every other format is passed through untouched
        assert_eq!(decode_image_src(&format!("data:image/png;base64,{}", b64(&png_bytes()))).unwrap(),
            png_bytes());
    }

    #[test]
    fn image_src_takes_data_uris_and_refuses_remote_urls() {
        let uri = format!("data:image/png;base64,{}", b64(&png_bytes()));
        assert_eq!(decode_image_src(&uri).unwrap(), png_bytes());
        // bare base64 (the Anthropic content shape) needs no envelope
        assert_eq!(decode_image_src(&b64(&png_bytes())).unwrap(), png_bytes());
        // a remote URL is refused rather than fetched: fetching would tell a
        // third party what this deployment is looking at
        let e = decode_image_src("https://example.com/cat.png").unwrap_err();
        assert!(e.contains("not fetched"), "{e}");
        // and a data: URI holding something that is not an image
        let junk = format!("data:image/png;base64,{}", b64(b"<html>nope, plain text"));
        assert!(decode_image_src(&junk).is_err());
    }

    #[test]
    fn content_parts_parse_in_all_three_spellings() {
        let uri = format!("data:image/png;base64,{}", b64(&png_bytes()));
        let openai: ChatMsg = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [
                {"type": "text", "text": "what is this"},
                {"type": "image_url", "image_url": {"url": uri}},
            ]
        })).unwrap();
        assert_eq!(openai.content, "what is this");
        assert_eq!(openai.images.len(), 1);
        assert_eq!(openai.images[0], png_bytes());

        let responses: ChatMsg = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "input_image", "image_url": format!("data:image/png;base64,{}", b64(&png_bytes()))}]
        })).unwrap();
        assert_eq!(responses.images.len(), 1);

        let anthropic: ChatMsg = serde_json::from_value(serde_json::json!({
            "role": "user",
            "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                                     "data": b64(&png_bytes())}}]
        })).unwrap();
        assert_eq!(anthropic.images.len(), 1);

        // and the plain string form is untouched
        let plain: ChatMsg = serde_json::from_value(serde_json::json!({
            "role": "user", "content": "just words"
        })).unwrap();
        assert_eq!(plain.content, "just words");
        assert!(plain.images.is_empty());
    }

    #[test]
    fn media_marks_cannot_be_forged_by_a_message() {
        // a message that arrives carrying our private marker must not be able
        // to claim an image slot: the mark is stripped before rendering
        let sneaky = format!("look{}here", config::MEDIA_MARK);
        assert_eq!(strip_marks(&sneaky), "lookhere");
        assert!(!strip_marks(&sneaky).contains(config::MEDIA_MARK));
    }

    #[test]
    fn rendered_prompt_splits_around_its_images() {
        let tok = test_tokenizer();
        let rendered = format!("before {} after", config::MEDIA_MARK);
        let p = split_rendered(&tok, &rendered, vec![png_bytes()].into_iter().map(Media::Image).collect(), &[]).unwrap();
        assert_eq!(p.images, 1);
        assert_eq!(p.parts.len(), 3);
        assert!(matches!(p.parts[0], PromptPart::Text(_)));
        assert!(matches!(p.parts[1], PromptPart::Image(_)));
        assert!(matches!(p.parts[2], PromptPart::Text(_)));
        // the flat token stream is the text runs, in order, and nothing else
        let joined: Vec<u32> = p.parts.iter().filter_map(|x| match x {
            PromptPart::Text(t) => Some(t.clone()),
            _ => None,
        }).flatten().collect();
        assert_eq!(joined, p.text_ids);
        // text-only prompts stay exactly what they were
        let plain = split_rendered(&tok, "no pictures here", vec![], &[]).unwrap();
        assert!(plain.text_only().is_some());
        assert!(p.text_only().is_none());
        // slot/image count mismatches are caught rather than silently misaligned
        assert!(split_rendered(&tok, &rendered, vec![].into_iter().map(Media::Image).collect(), &[]).is_err());
        assert!(split_rendered(&tok, "no slot", vec![Media::Image(png_bytes())], &[]).is_err());
    }

    #[test]
    fn unsupported_content_parts_are_refused_not_dropped() {
        // an audio part (or any part this app cannot read) must fail the
        // request with its type named, never silently vanish from the prompt
        let raw = r#"{"role":"user","content":[{"type":"text","text":"what is said?"},{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}"#;
        let err = serde_json::from_str::<ChatMsg>(raw).err().expect("refused").to_string();
        assert!(err.contains("unsupported content part") && err.contains("input_audio"), "{err}");
    }

    #[test]
    fn linked_videos_are_kept_as_links_until_fetched() {
        let raw = r#"{"role":"user","content":[{"type":"text","text":"what happens?"},{"type":"video_url","video_url":{"url":"https://example.com/clip.mp4"}}]}"#;
        let msg: ChatMsg = serde_json::from_str(raw).unwrap();
        assert_eq!(msg.video_links, vec!["https://example.com/clip.mp4".to_string()]);
        assert!(msg.videos.is_empty());
        // a deployment with remote_media off refuses before any fetch
        let mut cfg = test_config(); cfg.video = true; cfg.vision = true; cfg.remote_media = false;
        let mut msgs = vec![msg];
        let err = resolve_video_links(&cfg, &mut msgs).err().expect("refused");
        assert!(err.contains("remote_media_off"), "{err}");
    }

    #[test]
    fn video_parts_parse_and_gate() {
        // container sniffing: ISO BMFF, Matroska/WebM, AVI - and nothing else
        let mut mp4 = vec![0, 0, 0, 0x18]; mp4.extend_from_slice(b"ftypisom"); mp4.extend_from_slice(&[0; 8]);
        assert_eq!(video_kind(&mp4), Some("mp4"));
        let mut webm = vec![0x1a, 0x45, 0xdf, 0xa3]; webm.extend_from_slice(&[0; 12]);
        assert_eq!(video_kind(&webm), Some("webm"));
        let mut avi = b"RIFF\0\0\0\0AVI LIST".to_vec(); avi.extend_from_slice(&[0; 4]);
        assert_eq!(video_kind(&avi), Some("avi"));
        assert_eq!(video_kind(&png_bytes()), None, "a png is not a video");
        // the OpenAI-style part lands in ChatMsg.videos, not images
        let b64 = b64(&mp4);
        let raw = format!(
            r#"{{"role":"user","content":[{{"type":"text","text":"what happens?"}},{{"type":"video_url","video_url":{{"url":"data:video/mp4;base64,{b64}"}}}}]}}"#
        );
        let msg: ChatMsg = serde_json::from_str(&raw).unwrap();
        assert_eq!(msg.videos.len(), 1);
        assert!(msg.images.is_empty());
        assert_eq!(msg.content, "what happens?");
        // a video renders one media mark ahead of the text, and a deployment
        // that did not opt in refuses it instead of silently dropping it
        let tok = test_tokenizer();
        let mut cfg = test_config();
        cfg.video = false;
        let err = build_prompt(&cfg, &tok, &[msg.clone()], false, Capabilities::Internal).err().expect("refused");
        assert!(err.contains("does not accept video"), "{err}");
        cfg.video = true; cfg.vision = true;
        cfg.video_frames = 2; // the test config's 3072-token window cannot hold 8 frames at 1024 each
        let (p, _, _) = build_prompt(&cfg, &tok, &[msg], false, Capabilities::Internal).unwrap();
        assert!(p.parts.iter().any(|x| matches!(x, PromptPart::Video(_))));
        assert_eq!(p.images, 1, "a video counts as media for the text_only() fallback");
        assert!(p.text_only().is_none());
    }

    #[test]
    fn an_image_at_the_end_leaves_no_dangling_slot() {
        let tok = test_tokenizer();
        let rendered = format!("caption this {}", config::MEDIA_MARK);
        let p = split_rendered(&tok, &rendered, vec![png_bytes()].into_iter().map(Media::Image).collect(), &[]).unwrap();
        // trailing empty chunk contributes no part
        assert_eq!(p.parts.len(), 2);
        assert!(matches!(p.parts[1], PromptPart::Image(_)));
    }

    #[test]
    fn a_projector_is_not_mistaken_for_a_model() {
        // both sides of the boundary use this rule: the app to pick the
        // weights file out of a vision volume, the host to pick the projector
        assert!(is_mmproj(Path::new("/models/vl/mmproj-Qwen3VL-8B-Instruct-Q8_0.gguf")));
        assert!(is_mmproj(Path::new("/models/vl/MMPROJ-model-f16.gguf")));
        assert!(!is_mmproj(Path::new("/models/vl/model.gguf")));
        assert!(!is_mmproj(Path::new("/models/vl/Qwen3VL-8B-Instruct-Q4_K_M.gguf")));
    }

    #[test]
    fn images_are_refused_by_models_that_cannot_see() {
        let raw = serde_json::json!({});
        let mut cfg = test_config();
        let msgs = vec![ChatMsg {
            role: "user".into(),
            content: "what is this".into(),
            images: vec![png_bytes()],
            ..ChatMsg::default()
        }];
        // text-only model: refused, and the message says which knob is wrong
        cfg.vision = false;
        let e = check_images(&raw, &cfg, &msgs).unwrap_err();
        assert!(e.starts_with("[no_vision]"), "{e}");
        // the onnx backend has no image verb at all, vision flag or not
        cfg.vision = true;
        cfg.backend = "onnx".into();
        assert!(check_images(&raw, &cfg, &msgs).is_err());
        // a vision model on ggml accepts it
        cfg.backend = "ggml".into();
        assert_eq!(check_images(&raw, &cfg, &msgs).unwrap(), 1);
        // ...within the deployment's limits
        cfg.max_images = 1;
        let two = vec![msgs[0].clone(), msgs[0].clone()];
        assert!(check_images(&raw, &cfg, &two).unwrap_err().starts_with("[too_many_images]"));
        cfg.max_images = 4;
        cfg.max_image_bytes = 4;
        assert!(check_images(&raw, &cfg, &msgs).unwrap_err().starts_with("[image_too_large]"));
        // a text-only request never touches any of this
        cfg.vision = false;
        assert_eq!(check_images(&raw, &cfg, &[ChatMsg::text("user", "hi")]).unwrap(), 0);
    }

    fn vision_service() -> vision::VisionConfig {
        serde_json::from_value(serde_json::json!({ "endpoint": "https://eye.app.enclave.host" }))
            .unwrap()
    }

    #[test]
    fn a_vision_service_lets_a_text_only_model_take_pictures() {
        let raw = serde_json::json!({});
        let mut cfg = test_config();
        cfg.vision = false;
        let msgs = vec![ChatMsg {
            role: "user".into(),
            content: "what is this".into(),
            images: vec![png_bytes()],
            ..ChatMsg::default()
        }];
        // without a service this is the refusal asserted above...
        assert!(check_images(&raw, &cfg, &msgs).is_err());
        // ...with one, the turn is accepted and the sibling deployment reads it
        cfg.vision_service = Some(vision_service());
        assert_eq!(check_images(&raw, &cfg, &msgs).unwrap(), 1);
        // the per-request limits still bind - they are about THIS app's window
        cfg.max_image_bytes = 4;
        assert!(check_images(&raw, &cfg, &msgs).unwrap_err().starts_with("[image_too_large]"));
    }

    #[test]
    fn who_reads_the_picture() {
        let mut cfg = test_config();
        cfg.backend = "ggml".into(); // the only backend with an image verb
        // no service configured: always the serving model, whatever it can do
        cfg.vision = true;
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Local);
        cfg.vision = false;
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Local);

        cfg.vision_service = Some(vision_service());
        // a text-only serving model has nothing to decide
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Delegate);
        // a serving model that CAN see still delegates by default: that is what
        // configuring a service means
        cfg.vision = true;
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Delegate);
        // ...unless the request NAMED it, by model name or by volume
        assert_eq!(vision_plan(&cfg, Some(&cfg.name.clone())), VisionPlan::Local);
        assert_eq!(vision_plan(&cfg, Some(&cfg.model_volume.clone())), VisionPlan::Local);
        // naming some OTHER model is not an instruction about this one
        assert_eq!(vision_plan(&cfg, Some("something-else")), VisionPlan::Delegate);
        // ...or unless the deployment asked for local reads
        cfg.vision_service.as_mut().unwrap().prefer_local = true;
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Local);
        // prefer_local cannot conjure a capability the model does not have
        cfg.vision = false;
        assert_eq!(vision_plan(&cfg, None), VisionPlan::Delegate);
    }

    #[test]
    fn the_authored_question_survives_model_noise() {
        assert_eq!(
            parse_ask_line("ASK: What does the error dialog say, exactly?").as_deref(),
            Some("What does the error dialog say, exactly?")
        );
        // a think block, a bullet, bold, quotes, a lowercase prefix
        assert_eq!(
            parse_ask_line("<think>hmm</think>\n- **ask:** \"Read the total.\""),
            Some("Read the total.".to_string())
        );
        // no prefix at all, but it is plainly a question
        assert_eq!(
            parse_ask_line("Which of the three buttons is disabled?").as_deref(),
            Some("Which of the three buttons is disabled?")
        );
        // commentary is not a question, and nothing usable means fall back
        assert_eq!(parse_ask_line("Sure, I can help with that."), None);
        assert_eq!(parse_ask_line("ASK:"), None);
        assert_eq!(parse_ask_line(""), None);
    }

    #[test]
    fn a_delegated_turn_ends_up_with_no_image_bytes_and_a_report() {
        // the fold itself, without the network: render_context + the rewrite
        // rules apply_vision uses
        let a = vision::VisionAnswer {
            text: "A red barn beside a fence.".into(),
            question: "What is in this photo?".into(),
            model: Some("qwen3-vl-8b".into()),
            images: 1,
            image_tokens: 258,
            ms: 1200,
            truncated: false,
        };
        let report = vision::render_context(&a);
        let folded = format!("{report}\nQuestion: what is this");
        // the model is told it did not see the picture, and the user's own
        // question is the last thing in the turn
        assert!(folded.contains("VISION REPORT"));
        assert!(folded.trim_end().ends_with("Question: what is this"));
        assert!(folded.contains("A red barn beside a fence."));
    }
}

#[cfg(test)]
mod tests_end_parks {
    //! mm37: a turn replayed as its ids makes the next prompt extend the
    //! engine's end park of that turn token for token. The real Qwen
    //! tokenizer decides whether the chunked tokenization agrees with the
    //! whole-prompt one, so these run against it when
    //! EYESOFF_TEST_QWEN_TOKENIZER names a tokenizer.json (skipped otherwise).
    use super::*;

    fn qwen() -> Option<Tok> {
        let path = std::env::var("EYESOFF_TEST_QWEN_TOKENIZER").ok()?;
        Some(Tok::Local(Tokenizer::from_file(path).expect("qwen tokenizer")))
    }

    fn cfg() -> AppConfig {
        let v: serde_json::Value =
            serde_json::from_slice(config::APP_CONFIG_JSON).expect("embedded config is JSON");
        let mut c = config::from_value(v).expect("embedded config parses");
        c.template = "chatml".into();
        c.thinking = true;
        c.eos = vec![248046, 248044];
        c.max_prompt_tokens = 1 << 20;
        c
    }

    fn user(t: &str) -> ChatMsg {
        ChatMsg::text("user", t)
    }

    #[test]
    fn ids_round_trip_through_base64() {
        for ids in [vec![1u32], vec![0, 248068, 7, 248069], (0..1000).collect::<Vec<u32>>()] {
            assert_eq!(turn_ids_from_b64(&turn_ids_b64(&ids)), Some(ids));
        }
        assert_eq!(turn_ids_from_b64("AAA"), None, "not a whole number of ids");
    }

    #[test]
    fn the_next_prompt_extends_the_end_park_token_for_token() {
        let Some(tok) = qwen() else {
            eprintln!("EYESOFF_TEST_QWEN_TOKENIZER unset: skipped");
            return;
        };
        let cfg = cfg();
        // turn 1: thinking on, so the prompt opens the think block
        let m1 = vec![user("Write a haiku about the sea.")];
        let (p1, _, think_open) = build_prompt(&cfg, &tok, &m1, true, Capabilities::Note).unwrap();
        assert!(think_open);
        // what the model generated, including a NON-canonical split ("sea" as
        // "se"+"a"): re-tokenizing the text could never reproduce it
        let enc = |t: &str| tok.encode_ids(t, false).unwrap();
        let mut gen = enc("Waves and salt.\n");
        gen.extend(enc("</think>\n\nWaves fold on the "));
        gen.extend(enc("se"));
        gen.extend(enc("a"));
        gen.extend(enc(" shore,\nthe tide keeps its time."));
        assert_ne!(enc("se").iter().chain(enc("a").iter()).copied().collect::<Vec<_>>(), enc("sea"),
                   "the split must really be non-canonical for this test to mean anything");
        let mut with_stop = gen.clone();
        with_stop.push(248046); // <|im_end|>, the stop token
        let ids = turn_ids_for(&tok, &p1.text_ids, &with_stop, &cfg.eos).unwrap();
        assert!(valid_turn_ids(&cfg, &tok, &ids));
        // the engine's end park: turn 1's prompt and everything generated
        let park: Vec<u32> = p1.text_ids.iter().chain(gen.iter()).copied().collect();
        // turn 2 replays the answer as those ids
        let text = "Waves fold on the sea shore,\nthe tide keeps its time.";
        let mut a = ChatMsg::text("assistant", text);
        a.tok = turn_ids_from_b64(&turn_ids_b64(&ids));
        let m2 = vec![user("Write a haiku about the sea."), a.clone(), user("Now one about mountains.")];
        let (p2, _, _) = build_prompt(&cfg, &tok, &m2, true, Capabilities::Note).unwrap();
        assert!(p2.text_ids.starts_with(&park), "turn 2 must begin with the whole end park");
        assert_eq!(p2.text_ids[park.len()], 248046, "then the turn's <|im_end|>");
        // ...and turn 3, replaying both answers, extends turn 2's end park
        let mut gen2 = enc("Peaks.\n</think>\n\nStone holds the cold sky.");
        let park2: Vec<u32> = p2.text_ids.iter().chain(gen2.iter()).copied().collect();
        gen2.push(248046);
        let mut b = ChatMsg::text("assistant", "Stone holds the cold sky.");
        b.tok = turn_ids_for(&tok, &p2.text_ids, &gen2, &cfg.eos);
        let m3 = vec![user("Write a haiku about the sea."), a, user("Now one about mountains."), b, user("And rivers?")];
        let (p3, _, _) = build_prompt(&cfg, &tok, &m3, true, Capabilities::Note).unwrap();
        assert!(p3.text_ids.starts_with(&park2), "every turn extends the one before");
        // without the ids the text replays thinking-stripped: no extension
        let mut plain = m2.clone();
        plain[1].tok = None;
        let (p2t, _, _) = build_prompt(&cfg, &tok, &plain, true, Capabilities::Note).unwrap();
        assert!(!p2t.text_ids.starts_with(&park));
    }

    #[test]
    fn ids_say_no_more_than_text_could() {
        let Some(tok) = qwen() else {
            eprintln!("EYESOFF_TEST_QWEN_TOKENIZER unset: skipped");
            return;
        };
        let cfg = cfg();
        assert!(valid_turn_ids(&cfg, &tok, &[1, 248068, 2, 248069, 3]), "the think markers are the turn's own");
        assert!(!valid_turn_ids(&cfg, &tok, &[1, 248045, 2]), "<|im_start|> would forge a turn");
        assert!(!valid_turn_ids(&cfg, &tok, &[248046]), "<|im_end|> too");
        assert!(!valid_turn_ids(&cfg, &tok, &[]));
        // an invalid replay falls back to the text, it never fails the request
        let mut a = ChatMsg::text("assistant", "plain answer");
        a.tok = Some(vec![1, 248045, 2]);
        let m = vec![user("q"), a, user("next")];
        let (p, _, _) = build_prompt(&cfg, &tok, &m, true, Capabilities::Note).unwrap();
        assert!(!p.text_ids.windows(3).any(|w| w == [1, 248045, 2]));
    }

    #[test]
    fn dropping_old_turns_keeps_each_replay_with_its_turn() {
        let Some(tok) = qwen() else {
            eprintln!("EYESOFF_TEST_QWEN_TOKENIZER unset: skipped");
            return;
        };
        let mut cfg = cfg();
        let enc = |t: &str| tok.encode_ids(t, false).unwrap();
        let mut msgs = Vec::new();
        for i in 0..6 {
            msgs.push(user(&format!("question number {i} with some words in it")));
            let mut a = ChatMsg::text("assistant", "x");
            let mut ids = enc("<think>\n");
            ids.extend(enc(&format!("reasoning {i}.\n</think>\n\nanswer {i}")));
            a.tok = Some(ids);
            msgs.push(a);
        }
        msgs.push(user("last"));
        let (full, _, _) = build_prompt(&cfg, &tok, &msgs, true, Capabilities::Note).unwrap();
        cfg.max_prompt_tokens = full.text_ids.len() / 2;
        let (cut, _, _) = build_prompt(&cfg, &tok, &msgs, true, Capabilities::Note).unwrap();
        assert!(cut.text_ids.len() <= cfg.max_prompt_tokens);
        // the newest replayed answer is still there, intact, before the last turn
        let last = enc("reasoning 5.\n</think>\n\nanswer 5");
        assert!(cut.text_ids.windows(last.len()).any(|w| w == &last[..]));
        assert!(!cut.text_ids.windows(enc("reasoning 0.").len()).any(|w| w == &enc("reasoning 0.")[..]));
    }
}

/// Which memory a model must fit, and what to tell the operator about it.
///
/// The bug (2026-08-31, this deployment on metal0): ENCLAVE_VRAM_BYTES means
/// "your slice of a card". On a LOCAL GPU deployment that is also the serve
/// budget - weights are resident in VRAM and a CUDA OOM aborts the process, so
/// the ceiling is hard. On a SHIELDED one it is only the offload RESERVATION:
/// no local card exists, the weights are mmap'd in the CVM, and the worker is
/// reached per matmul - too big is SLOW, not fatal. Pricing against it refused
/// a 24 GB model over a 2.3 GB reservation while 58 GB of node RAM sat free.
///
/// One test, sequentially: these are process-global env vars.
#[cfg(test)]
mod tests_serve_budget {
    use super::*;
    const GB: u64 = 1024 * 1024 * 1024;

    fn entry(bytes: u64) -> ModelEntry {
        let raw: serde_json::Value = serde_json::from_slice(config::APP_CONFIG_JSON).unwrap();
        let cfg = config::resolve_entry(&raw, "qwen3.8-27b-mtp-gguf", serde_json::json!({}))
            .expect("the embedded config describes a servable model");
        ModelEntry { volume: "qwen3.8-27b-mtp-gguf".into(), bytes, cfg }
    }

    fn clear() {
        for k in ["ENCLAVE_NN_SERVE_BYTES", "ENCLAVE_NN_SERVE_KIND", "ENCLAVE_VRAM_BYTES"] {
            std::env::remove_var(k);
        }
    }

    #[test]
    fn the_serve_budget_is_the_one_the_host_names() {
        clear();
        assert_eq!(serve_budget(), None, "a dev box knows nothing and refuses nothing");
        assert!(over_budget(&[entry(24 * GB)]).is_empty());

        // OLDER MANAGER: only ENCLAVE_VRAM_BYTES, and it means the serve budget
        std::env::set_var("ENCLAVE_VRAM_BYTES", (50 * GB).to_string());
        assert_eq!(serve_budget(), Some((50 * GB, true)), "back-compat: unchanged behaviour");

        // LOCAL GPU: the hard ceiling still refuses, and says what to buy
        std::env::set_var("ENCLAVE_NN_SERVE_BYTES", (2 * GB).to_string());
        std::env::set_var("ENCLAVE_NN_SERVE_KIND", "VRAM");
        assert_eq!(serve_budget(), Some((2 * GB, true)));
        let why = over_budget(&[entry(24 * GB)]);
        let msg = why.get("qwen3.8-27b-mtp-gguf").expect("24 GB cannot fit 2 GB of card");
        assert!(msg.contains("GPU memory"), "names the memory that is short: {msg}");
        assert!(msg.contains("a larger GPU share unlocks this model"), "{msg}");

        // SHIELDED: the card share is unchanged, but the host says the model
        // answers to the node - and the same model is servable
        std::env::set_var("ENCLAVE_VRAM_BYTES", (2 * GB).to_string());
        std::env::set_var("ENCLAVE_NN_SERVE_BYTES", (58 * GB).to_string());
        std::env::set_var("ENCLAVE_NN_SERVE_KIND", "RAM");
        assert_eq!(serve_budget(), Some((58 * GB, false)));
        assert!(over_budget(&[entry(24 * GB)]).is_empty(),
                "a 24 GB model fits 58 GB of node RAM - this is the whole bug");
        assert_eq!(gpu_present(), Some(true),
                   "and the deployment still HAS a card: offload is real for models that fit");

        // ...but the node budget is a real budget, not a waived one
        let why = over_budget(&[entry(80 * GB)]);
        let msg = why.get("qwen3.8-27b-mtp-gguf").expect("80 GB does not fit 58 GB");
        assert!(!msg.contains("GPU memory"), "do not blame the card for node RAM: {msg}");
        assert!(msg.contains("already resident"),
                "a bigger share cannot buy node RAM, so do not suggest it: {msg}");

        // HOST-SIDE TENSORS: a 33 GB file whose 11 GB table never goes to the
        // card fits a 31 GB card, and does not without the declaration
        clear();
        std::env::set_var("ENCLAVE_VRAM_BYTES", (31 * GB).to_string());
        assert!(over_budget(&[entry(33 * GB)]).contains_key("qwen3.8-27b-mtp-gguf"));
        let mut e = entry(33 * GB);
        e.cfg.host_bytes = Some(11 * GB);
        assert!(over_budget(&[e]).is_empty(), "22 GB of card weights fit 31 GB of card");
        // ...and against NODE RAM the whole file still counts
        std::env::set_var("ENCLAVE_NN_SERVE_BYTES", (30 * GB).to_string());
        std::env::set_var("ENCLAVE_NN_SERVE_KIND", "RAM");
        let mut e = entry(33 * GB);
        e.cfg.host_bytes = Some(11 * GB);
        assert!(over_budget(&[e]).contains_key("qwen3.8-27b-mtp-gguf"), "host memory is exactly where the table lives");
        clear();
    }
}
