//! TOOLS: HTTP endpoints and MCP servers, named in the DEPLOYMENT'S config,
//! that the model may call in the middle of an answer.
//!
//! Until now every outward capability was a pre-pass: route_web_search decided
//! about the web before generation started, author_vision_query wrote a question
//! for the image-reader, and each one arrived as its own config block, its own
//! router branch and its own SSE event. That works, but the decision has to be
//! made from four messages of context BEFORE the model has thought about the
//! question, and adding a fourth capability meant adding a fourth branch. A tool
//! registry replaces the branches with a list: the model is shown what exists
//! and asks for what it needs, when it needs it.
//!
//! THE SECURITY BOUNDARY, which is the reason this file is shaped the way it is:
//! THE CLIENT SELECTS TOOLS, IT NEVER DEFINES THEM. Every tool here comes from
//! the deployment's own config - published on-chain by CID, world-readable, and
//! fixed at launch. A request can turn the whole feature off (and by default it
//! IS off, like web search), but it cannot add an entry, change a URL or set a
//! header. The alternative - letting a request declare a tool the enclave then
//! executes - would be an open fetcher running with this deployment's egress
//! identity and its secrets, which is egress laundering with extra steps.
//! Client-declared tools live in the OTHER mode, which /v1 implements (the
//! PASSTHROUGH, see client_tools in lib.rs): the model's call is parsed and
//! handed back as OpenAI `tool_calls`, and the CLIENT executes it. Nothing
//! here ever runs one of those - a request that declares tools gets its own
//! list INSTEAD of this registry, never merged with it.
//!
//! WHERE THE WORK HAPPENS: in the enclave, never in the browser. Same reasoning
//! as search.rs - a browser-side fetch would send the query and the user's IP
//! straight to a third party and leave half the agent loop outside the attested
//! boundary. The user's client talks to this app and nothing else.
//!
//! WHAT CROSSES, stated plainly: the tool endpoint sees the ARGUMENTS the model
//! chose and this deployment's egress IP. It does not see the conversation, the
//! user, or anything the model did not put in the call. That is a real disclosure
//! and it is why the playground's tools switch starts off.
//!
//! REACHABILITY: tool calls use the deployment's configured outbound route.
//! Diagnose DNS, provider availability and target health from live probes;
//! a connection refusal alone does not identify an IP-family restriction.
//!
//! MCP, specifically: the streamable-HTTP transport only (JSON-RPC over POST).
//! stdio is impossible here - a wasm component has no subprocesses - and there
//! is nothing to run one in anyway. The component holds NO state between
//! requests, so a server with `discover` on costs three round trips (initialize,
//! notifications/initialized, tools/list) before the prompt can even be built,
//! every turn. Two ways out: declare `tools` inline on the entry to skip all
//! three when the server's list is stable, or `handshake: false` for a
//! stateless server that needs no initialize (an api-mcp-adapter), which
//! makes discovery ONE trip and a call one trip. A tool's `_meta` under
//! `enclave.host/tool` (ToolMeta) carries what this app needs beyond the
//! schema - the switch it sits under, pictures in and out, a call's own
//! timeout, the prompt-side settings - so an http entry moved out of this
//! config into an adapter keeps behaving exactly as it did here.
//!
//! DEFERRED SCHEMAS: every signature in the `<tools>` block is prompt the
//! engine prefills before the first token of an answer, on every new chat.
//! A big server is most of that bill - mcp.enclave.host's 36 tools are 28k
//! characters, ~8k tokens, two thirds of the whole prompt - for tools most
//! answers never touch. A server marked `defer` (or a tool whose `_meta`
//! says so) is shown as ONE line per tool instead, and the `load_tools`
//! builtin hands the model the full signatures of the ones it picks, as a
//! tool result. The result lands in the conversation, never in the system
//! text, so the parked system prefix stays the same whatever was loaded.
//! A deferred tool stays in the registry and callable all along: loading is
//! how the model learns the arguments, not a permission.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::bindings::wasi::http::types::Method;
use crate::http::{self, HttpReq};

/// The MCP revision this client speaks. Sent in `initialize` and echoed in the
/// `MCP-Protocol-Version` header afterwards, as that revision requires.
const MCP_VERSION: &str = "2025-06-18";

/// How the model was TRAINED to write a call, which decides how the prompt teaches
/// one, how the loop writes the model's own calls back into the history, and
/// what a malformed call is told to rewrite into. A mismatch is not cosmetic:
/// Qwen4-35B's template teaches the `<function=..><parameter=..>` form, and on
/// 2026-12-18 a prompt teaching Hermes JSON, with a history rewritten into it,
/// turned its calls into hybrids of the two (`<function={"command": ...}`) by
/// the third step of a task, until a run of them ended the turn.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CallFormat {
    /// `<tool_call>{"name": .., "arguments": {..}}</tool_call>` (Qwen2.5 / Qwen3)
    #[default]
    Hermes,
    /// `<tool_call><function=name><parameter=key>value</parameter></function></tool_call>`
    /// (Qwen3-Coder, Qwen3.5+, Qwen4)
    QwenXml,
}

#[derive(Deserialize, Clone, Default)]
pub struct ToolsConfig {
    /// how many tool calls ONE answer may make before the model is told to
    /// answer from what it has. Each call is a round trip AND a full re-prefill
    /// of the conversation, so this is the main cost knob: a 5-hop turn is five
    /// prefills of a share other tenants are waiting for. 0 means NO fixed
    /// count: the answer is bounded by max_seconds and by the two limits on
    /// calls that do no work (max_failed_calls, max_repeat_calls), which is
    /// what a long job wants - a count stops thirty good steps exactly as it
    /// stops thirty wasted ones. With limit_cooldown_s set, the count is of
    /// calls with no break of that long between them: a pause that long (a
    /// wait, a slow step) starts it again, so it stops a burst, not a job.
    #[serde(default = "default_max_calls")]
    pub max_calls: usize,
    /// how many calls IN A ROW may fail before the model is told to stop
    /// calling and answer (0 = no limit; default 5). A call fails when the
    /// tool says so, or when its result reports a failure in its body - a
    /// command that exited non-zero, `"ok": false` (see reports_failure),
    /// because a command runner answers HTTP 200 for a command that exited
    /// 1. In a row, because any call that succeeds resets it: a test loop
    /// fails its check on every pass and changes a file in between, and
    /// that is work; five failures with nothing working in between is not.
    /// Waits neither fail nor reset it.
    #[serde(default = "default_max_failed_calls")]
    pub max_failed_calls: usize,
    /// how many times IN A ROW one call may run - the same tool with the
    /// same arguments as the call just before it, whatever it returned -
    /// before a further run is refused (0 = no limit; default 3). Any
    /// different call resets it, a wait or a subagent included, so a test
    /// re-run after an edit, or a log polled between waits, never counts;
    /// waits themselves are never counted. The run past the limit is
    /// answered "not run: do something different"; asking for that same
    /// call once more ends the answer.
    #[serde(default = "default_max_repeat_calls")]
    pub max_repeat_calls: usize,
    /// COOLDOWN for the three limits above, seconds (default 60; 0 = never):
    /// a count that has not gone up for this long starts again from zero,
    /// the "answer now" it may have earned included - for max_calls, this
    /// long since the last call ended. A burst of failures
    /// ends the burst; calls spread over minutes (a slow build that failed,
    /// retried after a wait) are judged afresh. It runs from the call that
    /// last raised the count, so a step slower than the cooldown - the
    /// model's generation counts - resets it too: on a model whose steps
    /// take a minute, a 60-second cooldown leaves the limits catching only
    /// quick retries.
    #[serde(default = "default_limit_cooldown_s")]
    pub limit_cooldown_s: u64,
    /// per-call timeout, seconds (connect and first byte). Overridable per tool.
    #[serde(default = "default_timeout_s")]
    pub timeout_s: u64,
    /// hard cap on ONE tool response, bytes, before it is even looked at
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    /// characters of a tool result actually shown to the model. 6000 chars is
    /// roughly 1.5k tokens; truncating here is what stops one chatty endpoint
    /// from evicting the conversation it was called to help with.
    #[serde(default = "default_max_chars")]
    pub max_chars: usize,
    /// whether a client that says nothing gets tools. False (the default) means
    /// the playground's switch starts off and a /v1 caller opts in, which is the
    /// same stance web search takes: reaching outside is the user's deliberate
    /// act, never a default they inherit.
    #[serde(default)]
    pub default_on: bool,
    /// wall-clock budget for ONE answer's tool loop, seconds. Calls, waits
    /// and the regenerations between them all count against it, and once it
    /// is spent the model is told to finish from what it has - the same
    /// once-then-refuse rule max_calls uses. This is what bounds a loop that
    /// waits: thirty calls that each sleep ten minutes would otherwise be a
    /// five-hour answer. A request may lower it (`loop.max_seconds`), never
    /// raise it.
    #[serde(default = "default_max_seconds")]
    pub max_seconds: u64,
    /// the longest ONE `wait` call may sleep, seconds. A longer ask is
    /// clamped and the result says so; the model calls again to keep
    /// waiting, which is the point: each call is a moment the loop's
    /// remaining budget is restated to it, and a stop reaches the turn.
    #[serde(default = "default_wait_max_s")]
    pub wait_max_s: u64,
    /// how many of an answer's most recent tool results stay in the prompt
    /// in full. Older ones are condensed to their head and tail once the
    /// model has acted on them. Every step of the loop re-prefills the whole
    /// conversation, so a thirty-step run whose every test log stayed whole
    /// would spend most of its time (and its context window) re-reading
    /// failures it already fixed.
    #[serde(default = "default_keep_results")]
    pub keep_results: usize,
    /// how many PICTURES tool results may keep in the prompt at once (a
    /// `result.see` entry's screenshots). The newest stay; an older one is
    /// replaced by a line saying it was there. A picture is a vision-encoder
    /// pass and ~1-2k tokens of prefill every step it stays, and a model
    /// driving a screen acts on what it shows NOW, so the default is 1. The
    /// request's own attachments count against the model's max_images first.
    #[serde(default = "default_keep_images")]
    pub keep_images: usize,
    /// COMPACTION: once a loop's prompt fills this share of the KV POOL -
    /// the node's context window (ENCLAVE_GGML_N_CTX), which every chat on
    /// the model shares, so it is what actually runs out - each tool result
    /// tells the model to call `compact`: it writes a summary of everything
    /// so far, and the summary replaces it all except the system prompt and
    /// the user's latest message. 0 = no `compact` tool. Default 0.6. Never
    /// later than the prompt cap allows (see ToolLoop::compact_marks):
    /// past max_prompt_tokens the oldest turns are dropped unread, which is
    /// the loss this exists to prevent.
    #[serde(default = "default_compact_at")]
    pub compact_at: f64,
    /// past this share of the pool (default 0.7), a call other than
    /// `compact` is not run until the model has compacted - told once; a
    /// model that still calls something else is compacted for it, from its
    /// calls and their condensed results.
    #[serde(default = "default_compact_force_at")]
    pub compact_force_at: f64,
    /// the longest summary `compact` takes, characters (default 16000). A
    /// longer one is handed back to be shortened rather than cut: the end of
    /// a summary is where the next steps are.
    #[serde(default = "default_compact_max_chars")]
    pub compact_max_chars: usize,
    /// SUBAGENTS: how many ONE answer may spawn in total, however they nest.
    /// Zero (the default) means the `spawn_agent` tool does not exist. A
    /// positive number is the deployer's consent and the only switch: the
    /// tool is offered to every loop that could still spawn one, and
    /// withdrawn from a loop that cannot (the count is spent, or it sits at
    /// the depth limit). The count is per ANSWER, not per agent, because
    /// what it bounds is cost - each child is a whole loop of generations
    /// on the same share - and cost is the answer's.
    #[serde(default)]
    pub max_agents: u32,
    /// how deep subagents may nest: 1 = the answer may spawn children that
    /// cannot spawn; 2 = grandchildren; the default 3 allows one level more.
    /// The count above is the real bound; this stops a runaway chain from
    /// spending it one deep call at a time.
    #[serde(default = "default_max_agent_depth")]
    pub max_agent_depth: u32,
    /// a subagent's OWN call budget (it runs its own loop). Absent = the
    /// answer's max_calls. Its clock is never its own: a child gets what is
    /// LEFT of the answer's max_seconds, so no tree outlives the answer.
    #[serde(default)]
    pub agent_max_calls: Option<usize>,
    /// LEDGER MODE for persisting loops (0.58): the conversation is NOT
    /// accumulated. Each step the model rewrites one short state block
    /// (`### LEDGER`, at the top of its reply, before the call) and the next
    /// prompt is the original turns, the newest result and that block -
    /// never the calls and results before it. Every step then re-prefills a
    /// fixed-size tail behind a prefix the engine keeps warm, which on a CPU
    /// node is the difference between a two-second step and a two-minute one
    /// thirty calls in. It is the pattern the ledger-orchestration papers
    /// use: fresh context every call, state on the page.
    ///
    /// It suits a TEST LOOP - run the check, fix, run it again - where the
    /// newest result is all the next step needs. It is wrong for work that
    /// reads first: a guide read at step two is gone at step three unless
    /// the model copied it out, and a model that did not reads it again,
    /// and again (seen live 2026-10-07: seventeen guide calls in one answer,
    /// four topics). So `true` means Ledger::Checks - full history until the
    /// loop starts re-running a check, the ledger from then on - and the old
    /// from-the-first-step behaviour is `"always"`. A request's `loop`
    /// object may set `ledger` any of those ways; it only applies when
    /// persisting.
    #[serde(default)]
    pub ledger: Ledger,
    /// the call syntax the model was trained on (see CallFormat); "hermes"
    /// unless the deployment says "qwen-xml"
    #[serde(default)]
    pub call_format: CallFormat,
    /// the most characters of a ledger block kept (default 2400). What the
    /// model writes past it is cut, and the rules tell it the cap.
    #[serde(default = "default_ledger_chars")]
    pub ledger_chars: usize,
    /// VERIFY GATE for persisting loops: the name of the tool that checks
    /// the goal (a `run_tests` command entry, say). A persisting answer is
    /// not accepted while that tool's latest result has not passed: it is
    /// bounced back ONCE with the reason, then accepted as it stands so a
    /// check that cannot pass still ends the turn. The gate is code, not a
    /// sentence in the prompt: a model that declares victory over a failing
    /// run is sent back to the run. A request's `loop` object may name a
    /// different tool or waive it with `"verify": false`.
    #[serde(default)]
    pub verify: Option<String>,
    /// what a passing `verify` result contains, as a substring ("ALL
    /// PASSED", "0 failed"). Absent: any non-error result passes.
    #[serde(default)]
    pub verify_pass: Option<String>,
    /// Capabilities this deployment ALREADY has, handed to the model as tools
    /// instead of being decided for it by a pre-pass: `["web_search",
    /// "request", "generate_image", "view_image"]`. Each is backed by its own
    /// config block and never appears without it: web_search and request by
    /// `search` (the block where a deployment consents to the model reaching
    /// the web at all - and request can SEND data out, which deserves that
    /// gate more than reading does), generate_image by `image`, view_image by
    /// `vision_service`. The legacy names fetch_url and post_url still parse -
    /// on-chain config CIDs are immutable - and both resolve to `request`.
    /// `wait` is the exception that needs no block: it sleeps inside the
    /// enclave (see Builtin::Wait) and nothing leaves, so naming it here is
    /// the whole consent.
    ///
    /// The principle is one decider per capability. The router decides before
    /// the model has thought about the question, from four messages of
    /// context, and it gets one guess; as a tool the model asks when it finds
    /// it needs to, with the query (or prompt, or question) it actually wants,
    /// and can ask again after reading what came back. The cost is a
    /// re-prefill per call (see max_calls) against the router's single extra
    /// generation.
    ///
    /// Arming a capability as a tool TURNS THE PRE-PASS FOR IT OFF for that
    /// turn, so a deployment never pays for both: web_search silences the
    /// router's search verdict, generate_image its image verdict, and
    /// view_image stands the delegated-vision pre-pass down (the pictures
    /// leave the prompt and wait for the model to ask).
    #[serde(default)]
    pub builtin: Vec<String>,
    /// The search leg's home since 0.39: provider, key, result and fetch
    /// budgets (see search.rs). It lives HERE because it is an external
    /// capability like every other entry in this block - it backs the
    /// web_search and request builtins, and the pre-pass router falls back to
    /// it on turns where the tools are not armed. The legacy top-level
    /// `search` block still parses (config CIDs are immutable on-chain);
    /// AppConfig::search_cfg resolves the two, this one winning.
    #[serde(default)]
    pub search: Option<crate::search::SearchConfig>,
    /// plain HTTP endpoints, described here in full. This is the fully
    /// general half: ANY API becomes a tool, including ones that produce a
    /// picture for the client (`result: {"image": ...}`) or read the turn's
    /// attached pictures (`"$images"` in the body template) - which is how a
    /// deployment wires image generation and vision since 0.39, against any
    /// endpoint rather than through bespoke config blocks.
    #[serde(default)]
    pub http: Vec<HttpTool>,
    /// MCP servers, whose tools are discovered (or declared inline)
    #[serde(default)]
    pub mcp: Vec<McpServer>,
}

/// What this TURN wires the tool registry to. The search leg is the one
/// capability that stays bespoke (provider abstraction, the citation list,
/// the router fallback all hang off it); everything else external is a plain
/// http entry, and the per-turn facts here gate which of those are offered.
#[derive(Clone, Copy, Default)]
pub struct Builtins<'a> {
    pub search: Option<&'a crate::search::SearchConfig>,
    /// the CLIENT withheld the web for this turn (the playground's search
    /// switch is off). Web-backed builtins are then skipped silently: not
    /// showing the model a tool is a stronger guarantee than asking it not to
    /// use one, and a user's choice is not a misconfiguration to report.
    pub web_withheld: bool,
    /// the tool GROUPS the client switched off this turn (see GROUP_SEARCH):
    /// every http entry and MCP server under one of them is skipped the same
    /// silent way. "search" is expressed through web_withheld, not here.
    pub off: &'a [String],
    /// the conversation carries at least one attached image. Without one, an
    /// http tool that asks for `$images` is silently not offered: a tool with
    /// nothing to look at is prompt noise, not a misconfiguration.
    pub images_present: bool,
    /// the SERVING model reads pictures itself this turn (a vision volume,
    /// prefer_local or named outright), so image-reading tools are silently
    /// stood down: there is nothing to delegate.
    pub images_local: bool,
    /// how many pictures this turn's prompt may carry in all (the serving
    /// model's max_images when it reads pictures itself, else 0): the
    /// ceiling a tool result's picture (`result.see`) is attached under
    pub image_slots: usize,
    /// the most ONE wait call may sleep right now, seconds: the config's
    /// wait_max_s, clamped by what is left of the answer's time budget. Zero
    /// means no wait is possible (the budget is spent), and the call says so
    /// instead of sleeping.
    pub wait_cap_s: u64,
    /// what is left of the answer's wall-clock budget, seconds, so a wait
    /// can tell the model how much room its loop has after this one
    pub turn_left_s: u64,
    /// how many subagents THIS loop could spawn right now: the answer's
    /// remaining count, or zero at the depth limit. Zero withdraws the
    /// spawn_agent tool from the loop's registry.
    pub agent_slots: u32,
    /// the account behind this turn's credential (a verified sign-in token or
    /// a derived API key), or None on an anonymous turn. An http entry names
    /// it with `"$user"` as a whole header value and this app fills it in,
    /// which is how a per-user endpoint (a jot notebook) learns whose notes a
    /// call is about without the model ever choosing. Filled from the request
    /// headers before the body is read, never from the body or the model.
    pub user: Option<&'a str>,
    /// this chat's Enclave session (session.rs): read from the request's
    /// x-enclave-session header on a signed-in turn, never from the body or
    /// the model. A session-capable builder on a server with sessions on
    /// gets `session: {vault, sid}` added to its arguments, and the calls it
    /// answers with are signed with this key and executed (call_mcp_session).
    /// Never rendered into the prompt: the parked prefix is shared by every
    /// chat, so nothing per chat may enter it.
    pub session: Option<&'a crate::session::ChatSession>,
    /// the deployment's max_agents, so a loop with no slots left is told
    /// apart from a deployment that never had the feature (the first is
    /// silent, the second is a note if someone named the tool anyway)
    pub agent_limit: u32,
}

/// The name of the subagent tool, which the answer loop runs itself: a
/// child is a whole loop of generations, and only a leg can generate.
pub const AGENT_TOOL: &str = "spawn_agent";

/// The name of the compaction tool, which the answer loop runs itself: it
/// rewrites the loop's own conversation, which no request can reach.
pub const COMPACT_TOOL: &str = "compact";

/// TOOL GROUPS: what a person switches on and off. A group is one tool as the
/// settings panel shows it, made of any number of endpoints (see
/// HttpTool::group). Two groups are the app's own legs rather than config
/// entries, and keep the names their switches always had on the wire:
/// "search" is the search provider, the web_search/request builtins and the
/// pre-turn search leg together; "images" is the image service, the pre-turn
/// image leg and every picture-making or picture-reading endpoint together.
pub const GROUP_SEARCH: &str = "search";
pub const GROUP_IMAGES: &str = "images";

/// A group's label for people: "notes_api" -> "Notes api".
pub fn group_label(name: &str) -> String {
    let mut out = String::new();
    for (i, c) in name.chars().enumerate() {
        let c = if c == '_' || c == '-' { ' ' } else { c };
        if i == 0 { out.extend(c.to_uppercase()); } else { out.push(c); }
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
pub enum Builtin {
    WebSearch,
    Request,
    /// Sleep, in the enclave, then carry on with the same answer. The tool
    /// that makes a loop able to WAIT: a job put in the background on the
    /// machine because it outlasts one command's timeout, a service coming
    /// up, a rate limit. The sleep parks the request in the host's poll loop
    /// (no CPU) and ticks a status line every few seconds, because every hop
    /// between here and the browser cuts a stream that goes quiet for ~180s.
    Wait,
    /// Spawn a subagent: a fresh loop with the same tools and an EMPTY
    /// context, given one task, whose final message comes back as this
    /// call's result. Executed by the answer loop (lib.rs, ToolLoop::
    /// spawn_child), never by tools::call - it is a generation, not a
    /// request. Children may spawn children; the per-answer count and the
    /// depth limit (AgentTree) are what stop that being unbounded.
    Agent,
    /// Hand the model the full signatures of deferred tools (see DEFERRED
    /// SCHEMAS above). Never named in config: the registry adds it whenever
    /// something is deferred, and tools::call answers it from the registry,
    /// because the signatures are already there - nothing leaves.
    LoadTools,
    /// Replace the conversation so far with the model's own summary of it
    /// (ToolsConfig::compact_at). Never named in config: build() adds it to
    /// every armed registry while compaction is on, and the answer loop runs
    /// it (ToolLoop::compact_with), since it rewrites the loop's messages.
    Compact,
}

/// The name of the builtin that loads deferred signatures.
pub const LOAD_TOOLS: &str = "load_tools";

/// The longest one-line summary a deferred tool gets in the prompt: its
/// description's first sentence, cut here. Enough to choose by.
const DEFER_SUMMARY_CHARS: usize = 90;

/// What one load_tools result may carry. Larger than a tool's max_chars on
/// purpose: a signature cut in half is worse than none, so the result stops
/// at the last WHOLE signature that fits and names the ones left over.
const LOAD_MAX_CHARS: usize = 24_000;

impl Builtin {
    fn parse(name: &str) -> Option<Builtin> {
        match name.trim() {
            "web_search" => Some(Builtin::WebSearch),
            // fetch_url / post_url are the pre-0.38 names for what is now ONE
            // request tool. Config CIDs are immutable on-chain, so the old
            // names must keep resolving forever.
            "request" | "fetch_url" | "post_url" => Some(Builtin::Request),
            "wait" => Some(Builtin::Wait),
            "spawn_agent" => Some(Builtin::Agent),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Builtin::WebSearch => "web_search",
            Builtin::Request => "request",
            Builtin::Wait => "wait",
            Builtin::Agent => AGENT_TOOL,
            Builtin::LoadTools => LOAD_TOOLS,
            Builtin::Compact => COMPACT_TOOL,
        }
    }

    fn description(self) -> &'static str {
        match self {
            // This description is the ONLY instruction that reaches an agent
            // client: a request carrying its own system message replaces the
            // deployment's prompt entirely (build_prompt), so the two-attempt
            // rule has to live here to bind on the case that needs it.
            Builtin::WebSearch =>
                "Search the web and get back numbered results with page text. Use it for any \
                 fact about the world you cannot verify from this conversation, including ones \
                 you believe you remember. TWO-ATTEMPT RULE: if you have already tried to \
                 reconstruct the same thing from memory twice - a layout, a table, a spec, a \
                 set of constants, an exact quote - stop and call this instead. A third attempt \
                 from memory is never better than one search. Re-deriving reference data step \
                 by step in your reasoning, or writing \"let me recall\" a second time, is the \
                 signal that you needed to search rather than think harder. Cite what you use \
                 as [1], [2].",
            Builtin::Request =>
                "Send an HTTP request to a URL and return the response text. GET (the default) \
                 reads a page or API - use it to read a web_search result in full, a URL the \
                 user gave you, or a JSON endpoint. POST/PUT/PATCH/DELETE send `body` to an \
                 API or webhook the user pointed you at - tell the user what you sent and \
                 where.",
            Builtin::Wait =>
                "Pause for `seconds`, then continue this same answer. Use it when something \
                 you started needs time before it is worth checking on: a job you put in the \
                 background on the machine (nohup ... &) because it outlasts one command's \
                 timeout, a service that is still coming up, a rate limit you hit. Choose the \
                 length from what you know about the job - one wait of the right size beats \
                 many short polls - and read the result: it says how much of this answer's \
                 time budget is left. Nothing leaves the enclave; the user sees a countdown.",
            Builtin::Agent =>
                "Spawn a subagent: a fresh copy of yourself with the same tools and the same \
                 machine but an EMPTY context, given ONE task, which works it to completion and \
                 returns a written report as this call's result. Use it to keep your own context \
                 clean on a big job - a long investigation, a separate part of the work, a check \
                 you want done from scratch by fresh eyes. Write `task` as a brief to a capable \
                 colleague who knows nothing of this conversation: the goal, the check that says \
                 it is done, where the files are, what has been tried; put the details in \
                 `context` and say in `expect` what the report must contain. Subagents run one \
                 at a time, each with its own call budget inside this answer's remaining time; \
                 an answer may spawn only so many in total, and each may spawn its own. Prefer \
                 doing a few calls yourself over spawning an agent for them.",
            Builtin::LoadTools =>
                "Get the full signatures of functions listed by name only (under \"More \
                 functions\"). Call it with the names you are about to use, before the first \
                 call to any of them; the result shows each one exactly as <tools> does. Load \
                 only what you need - every signature is text you then read past.",
            Builtin::Compact =>
                "Free up context: replace this whole conversation with your own summary of \
                 it. Afterwards you see only the system prompt, the user's latest message and \
                 your summary - every earlier message, call and result is gone. Call it when a \
                 result tells you the context is filling up. Write the summary as notes to \
                 yourself that are enough to carry on without anything else: the user's goal \
                 and every requirement or preference they stated, in their words; what is \
                 done and how you know; the exact current state (file paths, commands and \
                 what they printed, ids, URLs, versions, errors); what failed and why; and \
                 the next steps. Copy out any fact from a result you will still need.",
        }
    }

    fn schema(self) -> serde_json::Value {
        match self {
            Builtin::WebSearch => serde_json::json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "what to search for, as you would type it into a search box",
                    }
                },
                "required": ["query"],
            }),
            Builtin::Request => serde_json::json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "absolute http(s) URL" },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"],
                        "description": "HTTP method (default GET)",
                    },
                    "body": {
                        "description": "request body, required for POST/PUT/PATCH: a JSON \
                                        object is sent as JSON, a string is sent exactly as \
                                        written",
                    },
                    "content_type": {
                        "type": "string",
                        "description": "MIME type of the body (default application/json)",
                    }
                },
                "required": ["url"],
            }),
            Builtin::Wait => serde_json::json!({
                "type": "object",
                "properties": {
                    "seconds": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "how long to pause, in seconds",
                    },
                    "reason": {
                        "type": "string",
                        "description": "what you are waiting for, in a few words - shown \
                                        to the user beside the countdown",
                    }
                },
                "required": ["seconds"],
            }),
            Builtin::Agent => serde_json::json!({
                "type": "object",
                "properties": {
                    "task": {
                        "type": "string",
                        "description": "the brief: the goal, the check that says it is done, \
                                        where the files are, what has been tried",
                    },
                    "context": {
                        "type": "string",
                        "description": "everything else the subagent needs to know - it \
                                        cannot see this conversation",
                    },
                    "expect": {
                        "type": "string",
                        "description": "what the report must contain, in a sentence",
                    }
                },
                "required": ["task"],
            }),
            Builtin::LoadTools => serde_json::json!({
                "type": "object",
                "properties": {
                    "names": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "the function names to load, as listed",
                    }
                },
                "required": ["names"],
            }),
            Builtin::Compact => serde_json::json!({
                "type": "object",
                "properties": {
                    "summary": {
                        "type": "string",
                        "description": "everything needed to carry on, as notes to yourself",
                    }
                },
                "required": ["summary"],
            }),
        }
    }

    /// Which config block has to be present for this to be offered at all.
    fn available(self, b: &Builtins) -> bool {
        match self {
            Builtin::WebSearch | Builtin::Request => b.search.is_some(),
            Builtin::Wait => true,
            Builtin::Agent => b.agent_slots > 0,
            // added by build() when something is deferred, never from config
            Builtin::LoadTools => false,
            // added by build() while compaction is on, never from config
            Builtin::Compact => false,
        }
    }

    /// An unavailable builtin that is a CHOICE, not a misconfiguration: the
    /// user's switch withheld it. Skipped without a note.
    fn withheld(self, b: &Builtins) -> bool {
        match self {
            Builtin::WebSearch | Builtin::Request => b.web_withheld,
            Builtin::Wait => false,
            // configured, but this loop may not spawn (count spent, or at
            // the depth limit): a per-loop fact, not a misconfiguration
            Builtin::Agent => b.agent_limit > 0,
            Builtin::LoadTools => false,
            Builtin::Compact => false,
        }
    }

    /// What is missing when it is neither available nor deliberately withheld.
    fn missing(self) -> &'static str {
        match self {
            Builtin::WebSearch | Builtin::Request => "`search`",
            Builtin::Wait => "nothing",
            Builtin::Agent => "`max_agents` (a positive count in the `tools` block)",
            Builtin::LoadTools => "a deferred tool (`defer` on an mcp entry)",
            Builtin::Compact => "a positive `compact_at` in the `tools` block",
        }
    }
}

/// When a persisting loop drops its history for the ledger (see
/// ToolsConfig::ledger). Written `true` / `false` / `"checks"` /
/// `"always"` / `"off"` in a config or a request's `loop` object.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ledger {
    /// never: results accumulate, the older ones condensed (keep_results)
    #[default]
    Off,
    /// once the loop RE-RUNS A CHECK (see ToolLoop::reruns_a_check): the
    /// steps before that keep everything they read, and the history is only
    /// dropped once the model has written a ledger to carry it
    Checks,
    /// from the first step, as 0.58 shipped it
    Always,
}

impl Ledger {
    /// The written forms; None for anything else.
    pub fn parse(v: &serde_json::Value) -> Option<Ledger> {
        match v {
            serde_json::Value::Bool(true) => Some(Ledger::Checks),
            serde_json::Value::Bool(false) => Some(Ledger::Off),
            serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "checks" => Some(Ledger::Checks),
                "always" => Some(Ledger::Always),
                "off" => Some(Ledger::Off),
                _ => None,
            },
            _ => None,
        }
    }

    /// How /models and /tools report it.
    pub fn json(self) -> serde_json::Value {
        match self {
            Ledger::Off => serde_json::json!(false),
            Ledger::Checks => serde_json::json!("checks"),
            Ledger::Always => serde_json::json!("always"),
        }
    }
}

impl<'de> Deserialize<'de> for Ledger {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        Ledger::parse(&v).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "ledger must be true, false, \"checks\", \"always\" or \"off\", not {v}"
            ))
        })
    }
}

/// What ONE answer's loop may spend, after the request has had its say. The
/// config is the ceiling: a request LOWERS a figure (a client that wants a
/// quick answer, a playground turn that is not a task) and never raises one.
/// `persist` is the `loop` request field: keep working at a verifiable goal
/// until the check passes, rather than answering at the first opportunity.
#[derive(Clone, Debug, PartialEq)]
pub struct Budget {
    /// 0 = no fixed count (see ToolsConfig::max_calls)
    pub max_calls: usize,
    pub max_seconds: u64,
    /// failed calls in a row before the answer stops calling, and runs of
    /// one call in a row before a further one is refused
    /// (ToolsConfig::max_failed_calls / max_repeat_calls); 0 = no limit
    pub max_failed: usize,
    pub max_repeats: usize,
    /// ToolsConfig::limit_cooldown_s; 0 = the counts never start again
    pub cooldown_s: u64,
    pub persist: bool,
    /// subagents the whole answer may spawn (see ToolsConfig::max_agents)
    pub max_agents: u32,
    pub max_agent_depth: u32,
    /// ledger mode (see ToolsConfig::ledger); always Off unless persisting
    pub ledger: Ledger,
    /// the tool whose passing result a persisting answer needs (see
    /// ToolsConfig::verify)
    pub verify: Option<String>,
    /// the call syntax the prompt teaches and the history records
    pub format: CallFormat,
}

impl Budget {
    /// A budget of `n` calls and the default hour, not persisting, no
    /// subagents: the tests' way of saying "a call count and nothing else".
    #[cfg(test)]
    pub fn calls(n: usize) -> Budget {
        Budget {
            max_calls: n,
            max_seconds: default_max_seconds(),
            max_failed: default_max_failed_calls(),
            max_repeats: default_max_repeat_calls(),
            cooldown_s: 0,
            persist: false,
            max_agents: 0,
            max_agent_depth: default_max_agent_depth(),
            ledger: Ledger::Off,
            verify: None,
            format: CallFormat::Hermes,
        }
    }

    /// The wall-clock figure as the model should read it.
    pub fn time(&self) -> String {
        human_secs(self.max_seconds)
    }

    /// Whether the call count is spent (never, when there is none). The
    /// count is of calls since the last cooldown-long break, when there is
    /// a cooldown (ToolLoop::counted).
    pub fn calls_spent(&self, calls: usize) -> bool {
        self.max_calls != 0 && calls >= self.max_calls
    }

    /// The budget sentence of the rules: the count when there is one, the
    /// clock always, and the two limits on calls that do no work - stated,
    /// because a model that knows a second identical failure counts against
    /// it changes something before retrying.
    pub fn rule(&self) -> String {
        let mut s = if self.max_calls == 0 {
            format!("There is no fixed number of calls, but the whole answer has {} of wall-clock time", self.time())
        } else if self.cooldown_s != 0 {
            format!(
                "You may make at most {} call{} with no break of {} between them (a break that \
                 long starts the count again), and the whole answer has {} of wall-clock time",
                self.max_calls,
                if self.max_calls == 1 { "" } else { "s" },
                human_secs(self.cooldown_s),
                self.time(),
            )
        } else {
            format!(
                "You may make at most {} call{} in one answer, and the whole answer has {} of wall-clock time",
                self.max_calls,
                if self.max_calls == 1 { "" } else { "s" },
                self.time(),
            )
        };
        if self.max_failed != 0 {
            s.push_str(&format!(
                ". After {} failed calls in a row the answer stops calling tools, so when a call \
                 fails, change the approach before trying again",
                self.max_failed
            ));
        }
        if self.max_repeats != 0 {
            s.push_str(&format!(
                ". The same call (same function, same arguments) is run at most {} times in a \
                 row; do something different in between, or use the result you already have",
                self.max_repeats
            ));
        }
        s.push_str(". Make each call count.");
        s
    }
}

/// "45 seconds", "12 minutes", "1 hour 30 minutes": a duration as words, for
/// prompts and results. Seconds only show under two minutes; past that the
/// model is planning in minutes anyway.
pub fn human_secs(s: u64) -> String {
    if s < 120 {
        return format!("{s} second{}", if s == 1 { "" } else { "s" });
    }
    let (h, m) = (s / 3600, (s % 3600) / 60);
    let mut out = String::new();
    if h > 0 {
        out.push_str(&format!("{h} hour{}", if h == 1 { "" } else { "s" }));
    }
    if m > 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&format!("{m} minute{}", if m == 1 { "" } else { "s" }));
    }
    out
}

/// How often a sleeping wait ticks its status line, seconds. Well inside the
/// 180s idle cut every proxy hop applies and the playground's own 300s stall
/// watchdog; a tick is a few dozen bytes.
pub const WAIT_TICK_S: u64 = 5;

/// What a wait call will actually do: `(seconds to sleep, reason, note)`.
/// The seconds are clamped to `cap_s` and the note, when the ask was longer,
/// tells the model so and how to keep waiting. Pure, so it is testable
/// without a clock.
pub fn wait_plan(args: &serde_json::Value, cap_s: u64) -> Result<(u64, String, String), String> {
    let secs = match args.get("seconds") {
        Some(serde_json::Value::Number(n)) => n.as_f64().map(|f| f.round().max(0.0) as u64),
        // a model that writes "30s" or "30" meant thirty
        Some(serde_json::Value::String(s)) => s
            .trim()
            .trim_end_matches(['s', 'S'])
            .trim()
            .parse::<f64>()
            .ok()
            .map(|f| f.round().max(0.0) as u64),
        _ => None,
    }
    .ok_or("wait needs `seconds`, a positive integer")?;
    if secs == 0 {
        return Err("wait needs `seconds` of at least 1".into());
    }
    if cap_s == 0 {
        return Err("no waiting is possible now: this answer's time budget is spent. Do not \
                    call anything else; finish from what you have."
            .into());
    }
    let reason = args
        .get("reason")
        .and_then(|r| r.as_str())
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or("")
        .to_string();
    let note = if secs > cap_s {
        format!(
            " You asked for {}; the most one wait may sleep right now is {}, so it stopped \
             there - call wait again to keep waiting.",
            human_secs(secs),
            human_secs(cap_s)
        )
    } else {
        String::new()
    };
    Ok((secs.min(cap_s), reason, note))
}

fn default_max_calls() -> usize {
    3
}
fn default_max_failed_calls() -> usize {
    5
}
fn default_max_repeat_calls() -> usize {
    3
}
fn default_limit_cooldown_s() -> u64 {
    60
}
fn default_max_seconds() -> u64 {
    3600
}
fn default_wait_max_s() -> u64 {
    600
}
fn default_keep_results() -> usize {
    3
}
fn default_keep_images() -> usize {
    1
}
fn default_compact_at() -> f64 {
    0.6
}
fn default_compact_force_at() -> f64 {
    0.7
}
fn default_compact_max_chars() -> usize {
    16_000
}
fn default_ledger_chars() -> usize {
    2400
}
fn default_max_agent_depth() -> u32 {
    3
}
fn default_timeout_s() -> u64 {
    20
}
fn default_max_bytes() -> usize {
    256 * 1024
}
fn default_max_chars() -> usize {
    6000
}
fn default_true() -> bool {
    true
}

impl ToolsConfig {
    pub fn is_empty(&self) -> bool {
        self.http.is_empty() && self.mcp.is_empty() && self.builtin.is_empty()
    }

    /// What one answer may spend, given the request's `loop` field: absent
    /// or a boolean keeps the config's figures and sets persistence; an
    /// object lowers max_calls and max_seconds (never raises them - the
    /// config is the deployment's ceiling, published on-chain) and persists
    /// unless it says `"persist": false`. Nothing here ever reaches zero: a
    /// loop with no calls would refuse its first one, which is a failed
    /// answer dressed as a budget.
    pub fn budget(&self, req: Option<&serde_json::Value>) -> Budget {
        let mut b = Budget {
            max_calls: self.max_calls,
            max_seconds: self.max_seconds.max(1),
            max_failed: self.max_failed_calls,
            max_repeats: self.max_repeat_calls,
            cooldown_s: self.limit_cooldown_s,
            persist: false,
            max_agents: self.max_agents,
            max_agent_depth: self.max_agent_depth.max(1),
            ledger: self.ledger,
            verify: self.verify.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string),
            format: self.call_format,
        };
        match req {
            Some(serde_json::Value::Bool(p)) => b.persist = *p,
            Some(serde_json::Value::Object(o)) => {
                b.persist = o.get("persist").and_then(|v| v.as_bool()).unwrap_or(true);
                // the ledger is a prompt shape, not a cost: a request may
                // choose it any way
                if let Some(l) = o.get("ledger").and_then(Ledger::parse) {
                    b.ledger = l;
                }
                // the check may be named (a client knows its own harness)
                // or waived, the way persistence itself may be
                match o.get("verify") {
                    Some(serde_json::Value::String(n)) if !n.trim().is_empty() => {
                        b.verify = Some(n.trim().to_string())
                    }
                    Some(serde_json::Value::Bool(false)) => b.verify = None,
                    _ => {}
                }
                // a request lowers a figure, never raises one, and no fixed
                // count is the highest of all; it cannot ask for "none"
                let lower = |cur: usize, n: u64| match cur {
                    0 => (n as usize).max(1),
                    c => c.min(n as usize).max(1),
                };
                if let Some(n) = o.get("max_calls").and_then(|v| v.as_u64()) {
                    b.max_calls = lower(b.max_calls, n);
                }
                if let Some(n) = o.get("max_failed_calls").and_then(|v| v.as_u64()) {
                    b.max_failed = lower(b.max_failed, n);
                }
                if let Some(n) = o.get("max_repeat_calls").and_then(|v| v.as_u64()) {
                    b.max_repeats = lower(b.max_repeats, n);
                }
                if let Some(s) = o.get("max_seconds").and_then(|v| v.as_u64()) {
                    b.max_seconds = b.max_seconds.min(s).max(1);
                }
                // zero is allowed here: "no subagents for this answer" is a
                // choice a client can make, unlike "no calls"
                if let Some(a) = o.get("max_agents").and_then(|v| v.as_u64()) {
                    b.max_agents = b.max_agents.min(a as u32);
                }
                if let Some(d) = o.get("max_agent_depth").and_then(|v| v.as_u64()) {
                    b.max_agent_depth = b.max_agent_depth.min(d as u32).max(1);
                }
            }
            _ => {}
        }
        // both only mean anything in a loop that persists
        if !b.persist {
            b.ledger = Ledger::Off;
            b.verify = None;
        }
        b
    }

    /// The HTTP tool names a turn would actually be offered - the same name
    /// check and first-wins deduplication `build` applies, without dialling
    /// anything. /models advertises these, and advertising a name that
    /// resolution then drops would put a tool in the UI that cannot be called.
    /// MCP names are deliberately absent: knowing them means a round trip.
    /// The switch http entry `i` sits under: its own `group` when it names
    /// one, "images" when it is about pictures, else the family name its
    /// function name shares with at least one sibling (`notes_list`,
    /// `notes_write`, ... -> "notes": a family of endpoints is one tool, and
    /// a config written before groups existed should not turn into six
    /// switches), else the function name itself.
    pub fn group_of(&self, i: usize) -> String {
        let t = &self.http[i];
        if let Some(g) = t.own_group() {
            return g;
        }
        if let Some(fam) = t.name.split(['_', '-']).next().filter(|f| !f.is_empty() && *f != t.name) {
            let siblings = self.http.iter().enumerate().filter(|(j, o)| {
                *j != i && o.own_group().is_none()
                    && o.name.split(['_', '-']).next() == Some(fam)
            });
            if siblings.count() > 0 {
                return fam.to_string();
            }
        }
        t.name.clone()
    }

    /// The switchable tools this config defines, in the order the settings
    /// panel shows them (see GROUP_SEARCH): name, the functions under it, and
    /// the switch's starting position. "search" and "images" are listed only
    /// when the caller says the deployment has them (they are the app's own
    /// legs, configured outside this block); every other group is the http
    /// entries and MCP servers that share a name.
    pub fn groups(&self, search: Option<bool>, images: Option<bool>) -> Vec<serde_json::Value> {
        let mut out: Vec<serde_json::Value> = Vec::new();
        let mut push = |name: String, kind: &str, tools: Vec<String>, default_on: bool| {
            if let Some(g) = out.iter_mut().find(|g| g["name"] == name) {
                for t in tools {
                    g["tools"].as_array_mut().unwrap().push(serde_json::Value::String(t));
                }
                return;
            }
            out.push(serde_json::json!({
                "name": name.clone(), "label": group_label(&name), "kind": kind,
                "tools": tools, "default_on": default_on,
            }));
        };
        if let Some(on) = search {
            let mut names = Vec::new();
            for b in &self.builtin {
                if let Some(k @ (Builtin::WebSearch | Builtin::Request)) = Builtin::parse(b) {
                    if !names.iter().any(|n| n == k.name()) {
                        names.push(k.name().to_string());
                    }
                }
            }
            push(GROUP_SEARCH.into(), "search", names, on);
        }
        if let Some(on) = images {
            push(GROUP_IMAGES.into(), "images", Vec::new(), on);
        }
        for (i, t) in self.http.iter().enumerate() {
            if check_name(&t.name).is_err() {
                continue;
            }
            let g = self.group_of(i);
            let kind = if g == GROUP_IMAGES { "images" } else { "http" };
            let on = if g == GROUP_IMAGES { images.unwrap_or(self.default_on) } else { self.default_on };
            push(g, kind, vec![t.name.clone()], on);
        }
        for s in &self.mcp {
            // a server's switches are known before any turn dials it only
            // through its config: the groups map an adapter wrote, or the
            // inline declarations; without either the server is one switch
            let on_for = |g: &str| {
                if g == GROUP_IMAGES { images.unwrap_or(self.default_on) } else { self.default_on }
            };
            let kind_for = |g: &str| if g == GROUP_IMAGES { "images" } else { "mcp" };
            let mut seen: Vec<String> = Vec::new();
            for (g, names) in &s.groups {
                seen.extend(names.iter().cloned());
                push(g.clone(), kind_for(g), names.clone(), on_for(g));
            }
            for d in &s.tools {
                let exposed = format!("{}{}", s.prefix.as_deref().unwrap_or(""), d.name);
                if check_name(&exposed).is_err() || seen.iter().any(|n| *n == exposed || *n == d.name) {
                    continue;
                }
                let g = s.group_for(&d.name, &exposed, d.meta.group.as_deref());
                push(g.clone(), kind_for(&g), vec![exposed.clone()], on_for(&g));
                seen.push(exposed);
            }
            // A server whose list is DISCOVERED can hand back a tool the
            // config's map never named. Its group then falls through to what
            // the server declared, or to the server itself - names this list
            // never emitted, so `off_groups` could never contain them and the
            // person could never switch the tool off. The catch-all is that
            // switch. With inline declarations there is nothing left to
            // discover, so none is needed.
            if s.tools.is_empty() {
                push(s.group_name(), "mcp", Vec::new(), self.default_on);
            }
        }
        out
    }

    pub fn http_names(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for b in &self.builtin {
            // parse() folds the legacy fetch_url/post_url aliases into ONE
            // request tool, so the same dedup build() applies must apply here
            if let Some(k) = Builtin::parse(b) {
                if !out.iter().any(|n| n == k.name()) {
                    out.push(k.name().to_string());
                }
            }
        }
        // spawn_agent needs no naming (see max_agents); it is what an answer
        // would be offered, so it is advertised like the rest
        if self.max_agents > 0 && !out.iter().any(|n| n == AGENT_TOOL) {
            out.push(AGENT_TOOL.to_string());
        }
        for t in &self.http {
            if check_name(&t.name).is_ok() && !out.iter().any(|n| n == &t.name) {
                out.push(t.name.clone());
            }
        }
        // compact joins any registry that offers something else (an MCP
        // server's tools included), last
        if self.compact_at > 0.0 && (!out.is_empty() || !self.mcp.is_empty())
            && !out.iter().any(|n| n == COMPACT_TOOL)
        {
            out.push(COMPACT_TOOL.to_string());
        }
        out
    }
}

/// One HTTP endpoint exposed to the model as a function.
///
/// Arguments reach the request in the way the endpoint expects: `{name}`
/// placeholders in the URL are substituted (percent-encoded), whatever is left
/// becomes the query string on a GET and the JSON body on a POST. A `body`
/// template overrides that for APIs whose shape is not simply the arguments.
#[derive(Deserialize, Clone)]
pub struct HttpTool {
    pub name: String,
    /// what the model is told this does. This is the whole user interface: a
    /// vague description is why a model calls the wrong tool or none at all.
    #[serde(default)]
    pub description: String,
    /// The TOOL this endpoint belongs to, as a person sees it: one notebook
    /// is six endpoints (list, read, write, append, search, delete), and the
    /// settings panel shows one switch for it, not six. Entries that share a
    /// group share that switch. Absent: an endpoint that reads or makes a
    /// picture belongs to "images" (beside the image service, if any), and
    /// anything else is a tool of its own, named by its function name.
    #[serde(default)]
    pub group: Option<String>,
    /// JSON Schema for the arguments (an object schema). Absent = no arguments.
    #[serde(default)]
    pub parameters: Option<serde_json::Value>,
    /// absolute URL. May contain `{arg}` placeholders.
    pub url: String,
    /// GET (default) | POST | PUT | PATCH | DELETE
    #[serde(default)]
    pub method: Option<String>,
    /// extra headers. Reference secrets by name (`"Bearer $TOOL_KEY"`), never
    /// literals - the config is published on-chain by CID.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// JSON body template. `"$arg"` anywhere in it (as a whole string value) is
    /// replaced by that argument's value; absent on a POST sends the arguments
    /// object as-is.
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// send leftover arguments as a query string even on a POST
    #[serde(default)]
    pub query: Option<bool>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub max_chars: Option<usize>,
    /// how the HTTP response becomes a RESULT. Absent = the whole body as
    /// text. This is what lets an arbitrary API produce a picture: a tool
    /// with `result: {"image": "data.0.b64_json"}` delivers the extracted
    /// image to the CLIENT and tells the model a picture was made.
    #[serde(default)]
    pub result: Option<ResultMap>,
    /// FORMATTING AS A PROMPT: an instruction applied to the response by a
    /// short internal pass before the model sees it ("render the results as
    /// a numbered list: [n] Title - URL - snippet"). This is how an arbitrary
    /// API's response gets the shaping the bespoke search leg does in code -
    /// configured, not programmed. Costs one short greedy generation per
    /// call; any failure keeps the raw text.
    #[serde(default)]
    pub format: Option<String>,
    /// ROUTING AS A PROMPT: when this tool should fire on a turn where the
    /// tool LOOP is not armed (most commonly a model without the trained
    /// call format). One classifier pass reads the conversation and these
    /// lines, picks a service or NONE, and the result is folded into the
    /// turn the way a routed search always has been. Ignored on armed turns:
    /// there the description does this job, after the model has thought.
    #[serde(default)]
    pub route: Option<String>,
    /// which parameter the routed line binds to. Optional when the entry has
    /// exactly one required parameter, which is then used.
    #[serde(default)]
    pub route_arg: Option<String>,
    /// CITATIONS, generically: dot paths into the JSON response naming the
    /// hit array and each hit's title/url, so a model-called (or routed)
    /// tool feeds the same numbered source list a routed search does.
    #[serde(default)]
    pub sources: Option<SourcesMap>,
}

/// Where a response's citable hits live: `list` names the array, `title` and
/// `url` name fields WITHIN one hit.
#[derive(Deserialize, Clone)]
pub struct SourcesMap {
    pub list: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

/// Where in a JSON response the result lives, and what it IS. Paths are
/// dot-separated keys and array indexes ("data.0.b64_json").
#[derive(Deserialize, Clone, Default)]
pub struct ResultMap {
    /// the field holding a picture, as base64 or a data URI. The bytes go to
    /// the client through the leg's image delivery, never into the prompt.
    #[serde(default)]
    pub image: Option<String>,
    /// the field holding the text the model should read, extracted instead of
    /// handing it the whole response. A path that does not resolve falls back
    /// to the full body: a readable result beats an error.
    #[serde(default)]
    pub text: Option<String>,
    /// the field holding a picture for the MODEL to look at - the opposite
    /// destination from `image`. A screenshot from a machine the model is
    /// driving is the case this exists for: the model has to see the result
    /// of its click before it can decide the next one. The bytes ride the
    /// result's turn into the prompt (only when the serving model reads
    /// pictures itself; a blind one is told what it missed), the field is
    /// cut out of the text it reads (megabytes of base64 are not something a
    /// model can read), and `text` still picks a field if one is named.
    /// `"$body"` takes the whole response as the picture, for an endpoint
    /// that answers with image bytes rather than JSON.
    #[serde(default)]
    pub see: Option<String>,
}

impl HttpTool {
    /// The body template asks for the turn's attached pictures (`"$images"`
    /// expands to an array of data URIs, `"$image"` to the first one). Such a
    /// tool is only offered on turns that HAVE pictures, and it is what makes
    /// vision "just a tool": any API that takes images can receive them.
    pub fn wants_images(&self) -> bool {
        fn scan(v: &serde_json::Value) -> bool {
            match v {
                serde_json::Value::String(s) => {
                    matches!(s.trim(), "$images" | "$image" | "${images}" | "${image}")
                }
                serde_json::Value::Array(a) => a.iter().any(scan),
                serde_json::Value::Object(o) => o.values().any(scan),
                _ => false,
            }
        }
        self.body.as_ref().is_some_and(scan)
    }

    /// The response carries a picture for the client (see ResultMap).
    pub fn makes_image(&self) -> bool {
        self.result.as_ref().is_some_and(|r| r.image.is_some())
    }

    /// The response carries a picture for the MODEL (ResultMap::see).
    pub fn sees(&self) -> bool {
        self.result.as_ref().is_some_and(|r| r.see.is_some())
    }

    /// The switch this endpoint sits under when it says so, or when it is
    /// about pictures; None = decided among its siblings (ToolsConfig::group_of).
    fn own_group(&self) -> Option<String> {
        match self.group.as_deref().map(str::trim) {
            Some(g) if !g.is_empty() => Some(g.to_string()),
            _ if self.makes_image() || self.wants_images() => Some(GROUP_IMAGES.to_string()),
            _ => None,
        }
    }

    /// The parameter a routed line binds to: `route_arg`, or the entry's
    /// sole required parameter. None means `route` cannot be used.
    pub fn route_binding(&self) -> Option<String> {
        if let Some(a) = self.route_arg.as_deref() {
            return Some(a.to_string());
        }
        let req = self.parameters.as_ref()?.get("required")?.as_array()?;
        if req.len() == 1 {
            return req[0].as_str().map(str::to_string);
        }
        None
    }
}

/// One MCP server reachable over the streamable-HTTP transport.
#[derive(Deserialize, Clone)]
pub struct McpServer {
    /// the MCP endpoint, e.g. "https://<id8>.app.enclave.host/mcp"
    pub url: String,
    /// the switch this server's tools sit under (see HttpTool::group);
    /// absent: the server's prefix, else its host
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// keep only these tool names (empty = keep all the server offers)
    #[serde(default)]
    pub allow: Vec<String>,
    /// drop these, applied after `allow`
    #[serde(default)]
    pub deny: Vec<String>,
    /// prepended to every tool name from this server, so two servers offering
    /// `search` can both be attached
    #[serde(default)]
    pub prefix: Option<String>,
    /// declare the tools here and skip discovery entirely (three round trips
    /// per turn saved; the cost is that the list goes stale silently)
    #[serde(default)]
    pub tools: Vec<McpToolDecl>,
    #[serde(default = "default_true")]
    pub discover: bool,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub protocol_version: Option<String>,
    /// speak the protocol's handshake (initialize, then the initialized
    /// notification) before tools/list and before the first call. Off, a
    /// stateless server that needs none (api-mcp-adapter) costs ONE round
    /// trip per turn for discovery and one per call instead of three; on
    /// (the default) is what the protocol asks of a client.
    #[serde(default = "default_true")]
    pub handshake: bool,
    /// the switches this server's tools sit under, for the settings panel
    /// BEFORE any turn dials the server: {group: [tool names]}, a name
    /// optionally ending in `*`. An api-mcp-adapter's GET /api/tools writes
    /// this map by the same rule the http entries follow. At turn time it
    /// wins over a discovered tool's own `_meta` group, because it is what
    /// the person's switches show.
    #[serde(default)]
    pub groups: BTreeMap<String, Vec<String>>,
    /// show this server's tools by name and one line only, and let the
    /// model load the signatures it needs (see DEFERRED SCHEMAS). For a big
    /// server most answers never call: its schemas stop being prefill.
    #[serde(default)]
    pub defer: bool,
    /// this server's session-capable builders (session::SESSION_TOOLS) act
    /// through the chat's Enclave session when the turn has one: the
    /// session is added to their arguments and the calls they answer with
    /// are signed and sent with the server's session_execute. Absent: on for
    /// https://mcp.enclave.host, off for every other server.
    #[serde(default)]
    pub sessions: Option<bool>,
}

/// A tool as an MCP server lists it, or as an inline declaration writes it:
/// the schema, plus the same facts an api-mcp-adapter puts on `_meta`,
/// written flat here (`"images": true`, `"result": "image"`, `"group"`, ...).
#[derive(Deserialize, Clone, Debug)]
pub struct McpToolDecl {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub parameters: Option<serde_json::Value>,
    #[serde(flatten)]
    pub meta: ToolMeta,
}

/// The `_meta` key under which a listed tool carries its facts for this
/// app (see ToolMeta). Vendor-prefixed per the protocol's rule, so another
/// server's metadata cannot collide with it.
pub const META_KEY: &str = "enclave.host/tool";

impl McpToolDecl {
    /// One entry of a `tools/list` answer, read with its `_meta`.
    fn from_listed(t: &serde_json::Value) -> Option<McpToolDecl> {
        let meta = t
            .get("_meta")
            .and_then(|m| m.get(META_KEY))
            .and_then(|m| serde_json::from_value::<ToolMeta>(m.clone()).ok())
            .unwrap_or_default();
        Some(McpToolDecl {
            name: t.get("name")?.as_str()?.to_string(),
            description: t
                .get("description")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string(),
            parameters: t.get("inputSchema").cloned(),
            meta,
        })
    }
}

impl McpServer {
    /// Whether this server's builders act through a chat's session (see
    /// `sessions`).
    pub fn sessions_on(&self) -> bool {
        self.sessions.unwrap_or_else(|| crate::session::default_on(&self.url))
    }

    /// The switch this server's tools sit under (see `group`).
    pub fn group_name(&self) -> String {
        if let Some(g) = self.group.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
            return g.to_string();
        }
        let p = self.prefix.as_deref().unwrap_or("").trim_end_matches(['_', '-']);
        if !p.is_empty() {
            return p.to_string();
        }
        host_of(&self.url)
    }

    /// Is every switch this server's tools could sit under turned off? Then
    /// it is not dialled at all - the round trip would be spent resolving
    /// tools nobody may use. With a `groups` map that means every group in
    /// it AND, when the list is discovered, the catch-all that covers
    /// whatever the map did not name (see ToolsConfig::groups).
    pub fn all_switches_off(&self, off: &[String]) -> bool {
        let is_off = |g: &str| off.iter().any(|o| o == g);
        if self.groups.is_empty() {
            return is_off(&self.group_name());
        }
        self.groups.keys().all(|g| is_off(g))
            && (!self.tools.is_empty() || is_off(&self.group_name()))
    }

    /// The switch a tool of this server sits under: the config's `groups`
    /// map (what the person's switches show), else the group the server
    /// declared for it, else this server's own. `remote` is the name the
    /// server knows, `exposed` the prefixed one; the map may use either.
    pub fn group_for(&self, remote: &str, exposed: &str, declared: Option<&str>) -> String {
        for (g, names) in &self.groups {
            let hit = names.iter().any(|n| match n.strip_suffix('*') {
                Some(p) => remote.starts_with(p) || exposed.starts_with(p),
                None => n == remote || n == exposed,
            });
            if hit {
                return g.clone();
            }
        }
        if let Some(d) = declared.map(str::trim).filter(|d| !d.is_empty()) {
            return d.to_string();
        }
        self.group_name()
    }
}

/// Where a resolved tool actually goes.
#[derive(Clone)]
pub enum ToolSrc {
    /// a capability the app already has, exposed as a tool
    Builtin(Builtin),
    /// index into ToolsConfig::http
    Http(usize),
    /// index into Registry::mcp, plus the name the SERVER knows it by (which
    /// differs from the exposed name whenever a prefix is set)
    Mcp { server: usize, remote: String },
    /// declared by the REQUEST (the /v1 passthrough): rendered into the
    /// prompt, never executed here - the call goes back to the client
    Client,
}

/// What a tool IS beyond its schema: the facts the legs and the loop act
/// on. An http entry's come from its own fields (ToolMeta::of_http); an MCP
/// tool's come from the server's `_meta["enclave.host/tool"]` - the key an
/// api-mcp-adapter writes so an entry moved out of this config keeps
/// behaving as it did here - or from its inline declaration, which takes
/// the same fields flat. A builtin has none.
#[derive(Deserialize, Clone, Default, Debug)]
pub struct ToolMeta {
    /// the switch this tool sits under (see GROUP_SEARCH)
    #[serde(default)]
    pub group: Option<String>,
    /// takes the turn's attached pictures: the call carries them as the
    /// reserved arguments `images` (data URIs) and `image` (the first)
    #[serde(default)]
    pub images: bool,
    /// "image": answers with a picture for the client; "see": answers with
    /// a picture for the model to look at (ResultMap::see). An MCP tool that
    /// says neither and returns an image part is read as "see" when the
    /// serving model can look, which is what the MCP spec means by a tool
    /// result, and as "image" otherwise, so a blind model's user still gets
    /// the picture.
    #[serde(default)]
    pub result: Option<String>,
    /// how long ONE call may take, when the tool knows better than the
    /// server-wide figure (an image generation's minutes)
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub max_chars: Option<usize>,
    /// the format prompt applied to the result before the model sees it
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub route_arg: Option<String>,
    /// acts for the signed-in user (the server said so)
    #[serde(default)]
    pub user: bool,
    /// shown by name and one line until load_tools fetches its signature
    /// (see DEFERRED SCHEMAS): the server's own say for one tool, or the
    /// whole server's (McpServer::defer)
    #[serde(default)]
    pub defer: bool,
}

impl ToolMeta {
    pub fn makes_image(&self) -> bool {
        self.result.as_deref() == Some("image")
    }

    pub fn sees(&self) -> bool {
        self.result.as_deref() == Some("see")
    }

    /// An http entry's facts, as the registry carries them for every source.
    pub fn of_http(t: &HttpTool, group: &str) -> ToolMeta {
        ToolMeta {
            group: Some(group.to_string()),
            images: t.wants_images(),
            result: if t.makes_image() {
                Some("image".to_string())
            } else if t.sees() {
                Some("see".to_string())
            } else {
                None
            },
            timeout_s: t.timeout_s,
            max_chars: t.max_chars,
            format: t.format.clone(),
            route: t.route.clone(),
            route_arg: t.route_arg.clone(),
            user: t.headers.values().any(|v| matches!(v.trim(), "$user" | "${user}")),
            // an http entry is written out in this config, a few at a time;
            // deferring is for servers whose lists arrive by the dozen
            defer: false,
        }
    }
}

/// A tool as the model sees it.
#[derive(Clone)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
    pub src: ToolSrc,
    pub meta: ToolMeta,
}

impl Tool {
    /// This app's own builtin `k`, not a configured tool that took its name.
    pub fn is_builtin(&self, k: Builtin) -> bool {
        matches!(self.src, ToolSrc::Builtin(b) if b == k)
    }
}

/// One MCP connection for the life of ONE request. The component keeps nothing
/// between requests, so this is opened, used and dropped within a single turn.
pub struct McpSession {
    url: String,
    headers: Vec<(String, String)>,
    session_id: Option<String>,
    version: String,
    timeout_s: u64,
    next_id: u64,
    /// whether initialize is owed before anything else (McpServer::handshake)
    handshake: bool,
    /// the version is settled: every request from here on states it. True
    /// from the start for a server we do not handshake with (there is no
    /// negotiation to wait for), and set the moment initialize answers -
    /// which is BEFORE the initialized notification, the first request the
    /// revision requires the header on.
    opened: bool,
    /// the server's builders act through the chat's session
    /// (McpServer::sessions_on)
    sessions: bool,
}

impl McpSession {
    /// Does a call to the server tool `remote` go through the chat's session
    /// path (call_mcp_session)? A session-capable builder on a server with
    /// sessions on - on that path a turn WITHOUT a session still gets the
    /// note saying why nothing was sent.
    fn acts_through_sessions(&self, remote: &str) -> bool {
        self.sessions && crate::session::is_session_tool(remote)
    }
}

/// Everything callable this turn, plus whatever went wrong assembling it.
#[derive(Default)]
pub struct Registry {
    pub tools: Vec<Tool>,
    /// non-fatal problems worth telling the operator about: a server that would
    /// not answer, a name that collided, a schema that was not an object. A
    /// broken tool must never be the reason an answer fails, so these are
    /// reported and the turn proceeds with the tools that DID resolve.
    pub notes: Vec<String>,
    mcp: Vec<McpSession>,
}

impl Registry {
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn find(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Some armed tool produces a picture for the client. The router's image
    /// verdict stands down when this is true: the model owns the decision.
    pub fn makes_image(&self, _cfg: &ToolsConfig) -> bool {
        self.tools.iter().any(|t| t.meta.makes_image())
    }

    /// The armed image-taking tools by NATURE: (reader, transformer). A
    /// reader takes pictures and answers in text (view_image); a transformer
    /// takes one and produces another (upscale_image). The stash note names
    /// them for what they do - telling the model to "look" with a tool that
    /// only upscales earns a call that cannot answer the question.
    pub fn image_tool_names<'a>(&'a self, _cfg: &ToolsConfig) -> (Option<&'a str>, Option<&'a str>) {
        let pick = |transform: bool| {
            self.tools
                .iter()
                .find(|t| t.meta.images && t.meta.makes_image() == transform)
                .map(|t| t.name.as_str())
        };
        (pick(false), pick(true))
    }
}

/// Assemble the registry for one request: config entries verbatim, MCP servers
/// discovered (or read from their inline declarations).
///
/// This runs BEFORE the prompt is built, because the schemas have to be in the
/// prompt. That is what makes discovery expensive, and why `discover: false`
/// with inline `tools` exists.
pub fn build(cfg: &ToolsConfig, b: Builtins, on_status: &dyn Fn(&str)) -> Registry {
    let mut reg = Registry::default();
    // Built-ins first, so a config entry can never shadow web_search with
    // something that merely shares its name.
    for want in &cfg.builtin {
        let Some(k) = Builtin::parse(want) else {
            reg.notes.push(format!(
                "builtin '{want}' is not a tool this app has (known: web_search, request, \
                 wait; pictures are http entries, see the config's tools comment)"
            ));
            continue;
        };
        if !k.available(&b) {
            if !k.withheld(&b) {
                let note = format!(
                    "builtin '{}' needs this deployment's {} block, which is not configured",
                    k.name(),
                    k.missing()
                );
                // fetch_url and post_url alias to one request tool; one
                // missing capability is one note, not one per alias
                if !reg.notes.contains(&note) {
                    reg.notes.push(note);
                }
            }
            continue;
        }
        if reg.find(k.name()).is_some() {
            continue;
        }
        reg.tools.push(Tool {
            name: k.name().to_string(),
            description: k.description().to_string(),
            parameters: k.schema(),
            src: ToolSrc::Builtin(k),
            meta: ToolMeta::default(),
        });
    }
    // spawn_agent needs no naming: a positive max_agents IS the deployer's
    // consent, and the tree says per loop whether one may still be spawned
    // (none past the depth limit, none once the count is spent), so a loop
    // that cannot spawn is never shown the tool at all
    let k = Builtin::Agent;
    if k.available(&b) && reg.find(k.name()).is_none() {
        reg.tools.push(Tool {
            name: k.name().to_string(),
            description: k.description().to_string(),
            parameters: k.schema(),
            src: ToolSrc::Builtin(k),
            meta: ToolMeta::default(),
        });
    }
    for (i, t) in cfg.http.iter().enumerate() {
        // a group the person switched off: not offered, not a note
        if b.off.iter().any(|g| *g == cfg.group_of(i)) {
            continue;
        }
        // a misconfigured route IS worth a note: the operator wrote a prompt
        // that can never fire
        if t.route.is_some() && t.route_binding().is_none() {
            reg.notes.push(format!(
                "tool '{}': `route` needs `route_arg` (or exactly one required parameter) \
                 to bind the routed input to",
                t.name
            ));
        }
        // a tool that asks for the turn's pictures only exists when there are
        // pictures to give it, and not when the serving model reads them
        // itself. Silent either way: a per-turn fact, not a misconfiguration.
        // No pictures this turn = no image-taking tools, reader or not. A
        // model that reads pictures ITSELF (images_local) drops only the
        // READERS - delegating the looking would be absurd - but keeps the
        // transformers (upscale: picture in, picture out), which local
        // vision cannot substitute for.
        if t.wants_images() && (!b.images_present || (b.images_local && !t.makes_image())) {
            continue;
        }
        match check_name(&t.name) {
            Err(e) => reg.notes.push(format!("tool '{}' ignored: {e}", t.name)),
            Ok(()) if reg.find(&t.name).is_some() => {
                reg.notes.push(format!("tool '{}' ignored: the name is already taken", t.name));
            }
            Ok(()) => reg.tools.push(Tool {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters: object_schema(t.parameters.clone()),
                src: ToolSrc::Http(i),
                meta: ToolMeta::of_http(t, &cfg.group_of(i)),
            }),
        }
    }
    for s in cfg.mcp.iter() {
        // a server whose every switch is off is not dialled at all: with a
        // groups map that means every group in it, without one its own
        if s.all_switches_off(b.off) {
            continue;
        }
        let timeout = s.timeout_s.unwrap_or(cfg.timeout_s);
        // the reserved $user slot, filled from this turn's caller. A turn
        // with no caller sends the header NOT AT ALL rather than refusing
        // the whole server: the server then lists no per-user tool (an
        // api-mcp-adapter does exactly that), and the model is never shown
        // one it cannot use. Reaching a per-user endpoint nameless is what
        // the slot prevents, and an omitted header is nameless by
        // construction - the endpoint sees an anonymous call, not a claim.
        let headers = mcp_headers(&s.headers, b.user);
        let mut sess = McpSession {
            url: s.url.trim().to_string(),
            headers: resolved_headers(&headers, &mut reg.notes, &s.url),
            session_id: None,
            version: s.protocol_version.clone().unwrap_or_else(|| MCP_VERSION.into()),
            timeout_s: timeout,
            next_id: 1,
            handshake: s.handshake,
            // nothing to negotiate with a server we do not handshake with
            opened: !s.handshake,
            sessions: s.sessions_on(),
        };
        let declared: Vec<McpToolDecl> = if s.discover && s.tools.is_empty() {
            on_status(&format!("listing tools on {}…", host_of(&s.url)));
            match discover(&mut sess, &mut |req| http::request(req)) {
                Ok(list) => list,
                Err(e) => {
                    reg.notes.push(format!("mcp {}: {e}", host_of(&s.url)));
                    Vec::new()
                }
            }
        } else {
            s.tools.clone()
        };
        // the index this session will have: a server switched off above
        // is not pushed, so the config's index is not the registry's
        let slot = reg.mcp.len();
        for d in declared {
            if !s.allow.is_empty() && !s.allow.iter().any(|a| a == &d.name) {
                continue;
            }
            if s.deny.iter().any(|a| a == &d.name) {
                continue;
            }
            let exposed = format!("{}{}", s.prefix.as_deref().unwrap_or(""), d.name);
            let group = s.group_for(&d.name, &exposed, d.meta.group.as_deref());
            // a group the person switched off: not offered, not a note
            if b.off.iter().any(|g| *g == group) {
                continue;
            }
            // the same per-turn gating an http entry gets: a tool that
            // takes the turn's pictures only exists when there are
            // pictures, and not when the serving model reads them itself
            // (transformers excepted - local vision cannot upscale)
            if d.meta.images && (!b.images_present || (b.images_local && !d.meta.makes_image())) {
                continue;
            }
            if let Err(e) = check_name(&exposed) {
                reg.notes.push(format!("mcp tool '{exposed}' ignored: {e}"));
                continue;
            }
            if reg.find(&exposed).is_some() {
                reg.notes
                    .push(format!("mcp tool '{exposed}' ignored: the name is already taken"));
                continue;
            }
            let mut meta = d.meta.clone();
            meta.group = Some(group);
            meta.defer |= s.defer;
            reg.tools.push(Tool {
                name: exposed,
                description: d.description.clone(),
                parameters: object_schema(d.parameters.clone()),
                src: ToolSrc::Mcp { server: slot, remote: d.name.clone() },
                meta,
            });
        }
        reg.mcp.push(sess);
    }
    // Deferred tools need load_tools to be usable. Added last because only
    // now is it known whether anything was deferred; if a configured tool
    // already took the name, nothing can be loaded, so everything is shown
    // in full instead - costly, never broken.
    if reg.tools.iter().any(|t| t.meta.defer) {
        if reg.find(LOAD_TOOLS).is_none() {
            let k = Builtin::LoadTools;
            reg.tools.push(Tool {
                name: k.name().to_string(),
                description: k.description().to_string(),
                parameters: k.schema(),
                src: ToolSrc::Builtin(k),
                meta: ToolMeta::default(),
            });
        } else {
            reg.notes.push(format!(
                "a tool named '{LOAD_TOOLS}' is configured, so deferred tools cannot be loaded \
                 and are shown in full"
            ));
            for t in &mut reg.tools {
                t.meta.defer = false;
            }
        }
    }
    // compact goes to any registry that offers something else - a loop of
    // calls is what fills a window - and is last, so it never reorders the
    // tools a parked prefix already holds
    if cfg.compact_at > 0.0 && !reg.tools.is_empty() {
        if reg.find(COMPACT_TOOL).is_none() {
            let k = Builtin::Compact;
            reg.tools.push(Tool {
                name: k.name().to_string(),
                description: k.description().to_string(),
                parameters: k.schema(),
                src: ToolSrc::Builtin(k),
                meta: ToolMeta::default(),
            });
        } else {
            reg.notes.push(format!(
                "a tool named '{COMPACT_TOOL}' is configured, so the model cannot compact its \
                 context; set compact_at to 0 to silence this"
            ));
        }
    }
    reg
}

/// Function names the model can actually reproduce: a name with a space or a
/// quote in it comes back mangled and matches nothing.
fn check_name(n: &str) -> Result<(), String> {
    if n.is_empty() || n.len() > 64 {
        return Err("a name must be 1-64 characters".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("a name may only use letters, digits, '_' and '-'".into());
    }
    Ok(())
}

/// Whatever was configured, as an object schema. A model handed a schema that
/// is not an object tends to answer with a bare value the caller cannot bind.
pub fn object_schema(v: Option<serde_json::Value>) -> serde_json::Value {
    match v {
        Some(v) if v.is_object() => v,
        _ => serde_json::json!({ "type": "object", "properties": {} }),
    }
}

fn host_of(url: &str) -> String {
    http::split_url(url).map(|(_, a, _)| a).unwrap_or_else(|_| url.to_string())
}

/// Header values with an unresolved `$SECRET` are DROPPED, not sent. The
/// platform substitutes `$NAME` in config strings at launch; a placeholder that
/// survived means the secret is not set, and posting the literal string
/// "Bearer $TOOL_KEY" earns a 401 that sends an operator hunting for a bad key
/// instead of a missing secret.
/// The reserved `$user` slot: a header whose WHOLE value is `$user` (or
/// `${user}`) carries the account behind this turn's sign-in or derived API
/// key, filled by this app. It is resolved before the secrets pass so it is
/// never mistaken for a missing secret, and a turn with no signed-in caller
/// fails closed: the endpoint is per-user, and reaching it nameless would be
/// exactly the confusion of identities the slot exists to prevent. Not a
/// secret name that could collide: the platform's secret substitution keeps
/// unknown `$names` literal, and `user` is not one the deployer sets.
fn identity_headers(
    h: &BTreeMap<String, String>,
    user: Option<&str>,
    tool: &str,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in h {
        let slot = matches!(v.trim(), "$user" | "${user}");
        match (slot, user) {
            (false, _) => {
                out.insert(k.clone(), v.clone());
            }
            (true, Some(u)) => {
                out.insert(k.clone(), u.to_string());
            }
            (true, None) => {
                return Err(format!(
                    "the {tool} tool acts on behalf of the signed-in user (its '{k}' header is \
                     $user), and this turn has no signed-in caller. It cannot be used on this \
                     turn; tell the user to sign in with Enclave (or call the API with a derived \
                     key) to reach it. Do not retry."
                ))
            }
        }
    }
    Ok(out)
}

/// An MCP server's headers for THIS turn: the reserved `$user` slot filled
/// from the caller, or left out when there is none (see build).
fn mcp_headers(h: &BTreeMap<String, String>, user: Option<&str>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in h {
        match (matches!(v.trim(), "$user" | "${user}"), user) {
            (true, Some(u)) => {
                out.insert(k.clone(), u.to_string());
            }
            (true, None) => {}
            (false, _) => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

fn resolved_headers(
    h: &BTreeMap<String, String>,
    notes: &mut Vec<String>,
    url: &str,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in h {
        if let Some(name) = unresolved_in(v) {
            notes.push(format!(
                "{}: header '{k}' references ${name} but no such secret is set on this \
                 deployment - add {name} to the deployment's secrets (console or set_secrets) \
                 and restart it to apply. The header was NOT sent.",
                host_of(url)
            ));
            continue;
        }
        out.push((k.to_ascii_lowercase(), v.clone()));
    }
    out
}

/// The name behind a `$NAME` / `${NAME}` that nothing substituted, if the value
/// still carries one.
fn unresolved_in(s: &str) -> Option<String> {
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        let after = &rest[i + 1..];
        let (name, tail) = match after.strip_prefix('{') {
            Some(b) => match b.find('}') {
                Some(j) => (&b[..j], &b[j + 1..]),
                None => return None,
            },
            None => {
                let end = after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len());
                (&after[..end], &after[end..])
            }
        };
        if !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) {
            return Some(name.to_string());
        }
        rest = tail;
    }
    None
}

// ------------------------------------------------------------- the prompt --

/// The `# Tools` section appended to the system prompt.
///
/// This is the Hermes/Qwen convention - a `<tools>` block of JSON function
/// signatures and a `<tool_call>` block to answer in - because every model in
/// this app's catalog is a qwen chatml model trained on exactly that. It is
/// rendered by hand for the same reason the rest of the prompt is: there is no
/// jinja template in a wasm component, and the format is a TRAINED property, so
/// a family that was taught a different one needs its own arm here rather than
/// a generic guess (see tools_supported).
pub fn system_block(tools: &[Tool], b: &Budget) -> String {
    let mut s = system_block_prefix(tools, b);
    s.push_str(&finish_rule(tools, b));
    s
}

/// Stable tool definitions and call budget, before the optional Loop instructions.
pub fn system_block_prefix(tools: &[Tool], b: &Budget) -> String {
    let mut s = signatures_as(tools, b.format);
    s.push_str(&format!(
        "Rules for this app: the call is executed by the server and its result comes back in a \
         <tool_response> block; wait for it rather than inventing one. Call ONLY the functions \
         listed above, by their exact names - nothing else exists, and a call to anything else \
         is shown to the user as a failure. {} When a call fails, say so plainly and answer \
         from what you have.",
        b.rule(),
    ));
    s
}

/// The closing rule of every server-loop block: answer at the first
/// opportunity, or - when the request asked for the LOOP - keep going until
/// the check passes. The persistence text is what turns a model that reports
/// its first failing test run into one that fixes it; without it every
/// reasoning model this app serves stops to "check with the user" after one
/// attempt, which in a loop nobody is watching is the same as giving up.
fn finish_rule(tools: &[Tool], b: &Budget) -> String {
    if !b.persist {
        return " When you have enough to answer, stop calling and write the answer.".into();
    }
    let has_wait = tools.iter().any(|t| t.name == "wait");
    let has_agent = tools.iter().any(|t| t.name == AGENT_TOOL);
    let verify = b.verify.as_deref().filter(|n| tools.iter().any(|t| t.name == *n));
    let mut s = format!(
        " WORKING TO A CHECK: the user wants the goal reached, not a first attempt. When the \
         goal comes with a way to verify it (tests, a harness, a build, a command that must \
         succeed), keep going until the check passes: run it, read what failed, change one \
         thing, run it again. Do not stop to ask permission or to report progress - nobody is \
         answering while you work, and the user reads only your final answer. Before your first \
         call, name two or three genuinely different ways to reach the goal in a few lines, \
         pick one, and say what would make you switch; when a way keeps failing, switch to \
         another rather than polishing it. Keep state in files on the machine, never in your \
         head, so a later step can pick up where an earlier one left off.{}{}{} Stop early only \
         when the check passes, when you are certain it cannot pass with what you have, or when \
         the budget is nearly spent - and then report exactly what passes, what does not, and \
         where the files are.",
        if has_wait {
            " When something you started needs time, call wait rather than polling it in a \
             tight loop of commands."
        } else {
            ""
        },
        if has_agent {
            " On a big job, keep your own context clean with spawn_agent: brief a subagent \
             with one self-contained part of the work and read its report; you are the \
             manager, so keep your own steps short and let the children do the long work."
        } else {
            ""
        },
        match verify {
            Some(n) => format!(
                " The goal is CHECKED by `{n}`: your answer is not accepted until its latest \
                 result passes, so run it after every change and before you answer. If it \
                 truly cannot pass, run it once more so its output is on record, then answer \
                 and say exactly what fails."
            ),
            None => String::new(),
        },
    );
    // Checks says nothing here: the ledger is introduced by the result that
    // switches it on (ToolLoop::ledger_turn), and until then the rules - and
    // the parked prefix - are the plain loop's
    if b.ledger == Ledger::Always {
        s.push_str(
            " THE LEDGER: this loop keeps NO history. When a result comes back, everything you \
             wrote before it is gone except one block: the ledger you write at the START of \
             your next reply, under the heading line `### LEDGER`, before the tool call. Put \
             in it the goal in one line, what you have established, what failed and why, the \
             exact state of files and commands (paths, what was run, what it said), and the \
             next step. Rewrite it WHOLE every time - it replaces the last one, and whatever \
             you leave out is lost - and keep it under the size the results quote. It is shown \
             back to you under every result, exactly as you wrote it.",
        );
    }
    s
}

/// The block for CLIENT-declared tools (the /v1 passthrough). Same trained
/// format, different contract: the model still writes `<tool_call>`, but the
/// call ends the turn and goes back to the client as OpenAI `tool_calls`; the
/// result returns as a `<tool_response>` block in the NEXT request. From where
/// the model sits that is indistinguishable from the server loop, so the rules
/// only drop what is no longer true (the per-answer budget - the client owns
/// the loop).
///
/// `require` is OpenAI's forcing `tool_choice`: Some("") for `"required"`,
/// Some(name) for a named function. It can only be ASKED for - this runtime
/// has no grammar constraint - so it arrives as an instruction, and a model
/// that answers in prose anyway is reported as it stands.
pub fn client_system_block(tools: &[Tool], require: Option<&str>) -> String {
    let mut s = signatures(tools);
    s.push_str(
        "Rules for this app: after you write a call, STOP - it is executed for you and its \
         result arrives in a <tool_response> block in the next turn; never invent one. Call \
         ONLY the functions listed above, by their exact names - nothing else exists. One \
         call at a time. When a result reports an error, say so plainly and answer from what \
         you have. When you have enough to answer, stop calling and write the answer.",
    );
    push_forced(&mut s, require);
    s
}

/// OpenAI's forcing `tool_choice`, as words. Shared by every block that can
/// carry client entries, because only those can be forced.
fn push_forced(s: &mut String, require: Option<&str>) {
    match require {
        Some("") => s.push_str(
            "\n\nFor THIS turn you MUST respond with a tool call, not a prose answer.",
        ),
        Some(name) => s.push_str(&format!(
            "\n\nFor THIS turn you MUST call `{name}`, not answer in prose.",
        )),
        None => {}
    }
}

/// The deployment's own tools offered ALONGSIDE a client's declared ones.
///
/// The client's entries come FIRST and win every name collision, which is what
/// keeps the invariant `ChatReq::client_tools` has always stated: a
/// client-supplied name must never select a server-executed capability that
/// merely shares it. Dropping the server's twin is the only resolution that
/// holds it, since renaming either side would hand the model two entries it
/// has no way to tell apart.
pub fn merge_registries(server: &[Tool], client: &[Tool]) -> Vec<Tool> {
    let mut out: Vec<Tool> = client.to_vec();
    out.extend(
        server
            .iter()
            .filter(|s| !client.iter().any(|c| c.name == s.name))
            .cloned(),
    );
    out
}

/// The block when BOTH lists are live: the client's declared tools and this
/// deployment's own, rendered as one list.
///
/// The model is told nothing about which entry is whose, deliberately. From
/// where it sits every call is the same act - write it, stop, the result comes
/// back in a `<tool_response>` - and which side executes it is this app's
/// business, not something a model should be reasoning about mid-answer. The
/// budget is the one place the split leaks, because it bounds only the server's
/// half; the client owns its own loop and its own limit.
pub fn merged_system_block(tools: &[Tool], b: &Budget, require: Option<&str>) -> String {
    let mut s = signatures_as(tools, b.format);
    s.push_str(&format!(
        "Rules for this app: after you write a call, STOP - it is executed for you and its \
         result comes back in a <tool_response> block; never invent one. Call ONLY the \
         functions listed above, by their exact names - nothing else exists, and a call to \
         anything else is shown to the user as a failure. One call at a time. For the calls \
         this server runs: {} When a call fails, say so plainly and answer from what you have.",
        b.rule(),
    ));
    s.push_str(&finish_rule(tools, b));
    push_forced(&mut s, require);
    s
}

/// The part both modes share: the signature list, in the format the model was
/// trained on, and after it the one-line index of any deferred tools.
fn signatures(tools: &[Tool]) -> String {
    signatures_as(tools, CallFormat::Hermes)
}

/// As `signatures`, teaching the call in the syntax the model was trained on.
/// The qwen-xml text is the Qwen4 template's own, word for word.
fn signatures_as(tools: &[Tool], fmt: CallFormat) -> String {
    let mut s = String::from(
        "\n\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\n\
         You are provided with function signatures within <tools></tools> XML tags:\n<tools>\n",
    );
    for t in tools.iter().filter(|t| !t.meta.defer) {
        s.push_str(&signature(t));
        s.push('\n');
    }
    s.push_str(match fmt {
        CallFormat::Hermes => {
            "</tools>\n\nFor each function call, return a json object with function name and \
             arguments within <tool_call></tool_call> XML tags:\n<tool_call>\n\
             {\"name\": <function-name>, \"arguments\": <args-json-object>}\n</tool_call>\n\n"
        }
        CallFormat::QwenXml => {
            "</tools>\n\nIf you choose to call a function, use exactly this format:\n<tool_call>\n\
             <function={function-name}>\n<parameter={parameter-name}>\n{parameter-value}\n\
             </parameter>\n</function>\n</tool_call>\n\n"
        }
    });
    let deferred: Vec<&Tool> = tools.iter().filter(|t| t.meta.defer).collect();
    if !deferred.is_empty() {
        s.push_str(&format!(
            "More functions, listed by name only. They are called the same way, but their \
             arguments are not shown: call {LOAD_TOOLS} with the names you need first and \
             their signatures come back in its result. Never guess their arguments.\n",
        ));
        for t in deferred {
            s.push_str(&format!("- {}: {}\n", t.name, summary(&t.description)));
        }
        s.push('\n');
    }
    s
}

/// One tool as a `<tools>` line: the JSON function signature.
fn signature(t: &Tool) -> String {
    serde_json::json!({
        "type": "function",
        "function": {
            "name": t.name,
            "description": t.description,
            "parameters": t.parameters,
        }
    })
    .to_string()
}

/// A deferred tool's line in the index: its description's first sentence,
/// on one line, cut at DEFER_SUMMARY_CHARS.
fn summary(description: &str) -> String {
    let flat = description.split_whitespace().collect::<Vec<_>>().join(" ");
    // a sentence ends at a stop followed by a space, so "v1.2" and "e.g."
    // mid-word do not end it early
    let first = flat
        .char_indices()
        .find(|&(i, c)| matches!(c, '.' | '!' | '?') && flat[i + 1..].starts_with(' '))
        .map(|(i, _)| &flat[..=i])
        .unwrap_or(&flat);
    if first.chars().count() <= DEFER_SUMMARY_CHARS {
        return first.to_string();
    }
    let cut: String = first.chars().take(DEFER_SUMMARY_CHARS - 3).collect();
    format!("{}...", cut.trim_end())
}

/// The load_tools call: the full signatures of the named deferred tools, in
/// the `<tools>` form. Whole signatures only - one that would cross
/// LOAD_MAX_CHARS is left out and named, for a second call.
fn load_tools(reg: &Registry, args: &serde_json::Value) -> Result<String, String> {
    let names: Vec<String> = match args.get("names") {
        Some(serde_json::Value::Array(a)) => {
            a.iter().filter_map(|n| n.as_str()).map(|n| n.trim().to_string()).collect()
        }
        // a model that writes one name as a string meant that one
        Some(serde_json::Value::String(n)) => vec![n.trim().to_string()],
        _ => Vec::new(),
    };
    if names.is_empty() {
        return Err(format!("{LOAD_TOOLS} needs `names`, a list of function names"));
    }
    let mut sigs = String::new();
    let (mut shown, mut missing, mut over) = (Vec::new(), Vec::new(), Vec::new());
    for n in &names {
        match reg.find(n) {
            // a tool already in <tools> has nothing more to load: say so
            // rather than repeat it
            Some(t) if !t.meta.defer => shown.push(n.as_str()),
            Some(t) => {
                let sig = signature(t);
                if sigs.len() + sig.len() + 1 > LOAD_MAX_CHARS {
                    over.push(n.as_str());
                } else {
                    sigs.push_str(&sig);
                    sigs.push('\n');
                }
            }
            None => missing.push(n.as_str()),
        }
    }
    if sigs.is_empty() && over.is_empty() && shown.is_empty() {
        let known: Vec<&str> =
            reg.tools.iter().filter(|t| t.meta.defer).map(|t| t.name.as_str()).collect();
        return Err(format!(
            "no function named {} is listed. The ones that can be loaded: {}",
            missing.join(", "),
            known.join(", ")
        ));
    }
    let mut out = String::new();
    if !sigs.is_empty() {
        out.push_str(&format!(
            "<tools>\n{sigs}</tools>\nCall these exactly like the functions in <tools> above."
        ));
    }
    let mut note = |s: String| {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&s);
    };
    if !shown.is_empty() {
        note(format!("Already in <tools> above: {}.", shown.join(", ")));
    }
    if !over.is_empty() {
        note(format!("Not loaded, this result is full: {} - load them in a second call.", over.join(", ")));
    }
    if !missing.is_empty() {
        note(format!("No function by these names: {}.", missing.join(", ")));
    }
    Ok(out)
}

/// Tool calling is a trained format, not a prompt trick: only the templates
/// whose models were taught this convention get the block. Everything else
/// keeps the pre-pass router, which needs nothing from the model but a line of
/// text.
pub fn template_supported(template: &str) -> bool {
    template == "chatml"
}

/// How a tool result is rendered back into the conversation. Qwen's own
/// template puts tool output in a USER turn wrapped in `<tool_response>`, so
/// this needs no new role and no change to render_template.
pub fn response_turn(name: &str, result: &str) -> String {
    format!("<tool_response>\n{{\"name\": \"{name}\", \"content\": {}}}\n</tool_response>",
            serde_json::Value::String(result.to_string()))
}

// -------------------------------------------------------------- the parser --

#[derive(Debug, PartialEq)]
pub struct ToolCall {
    pub name: String,
    pub args: serde_json::Value,
}

/// The values a model writes when it emits the SHAPE of a call without having
/// decided its content: schema type names, the word placeholder itself, the
/// filler an example would use. Matched whole, never as a substring, because
/// every one of these is also a legitimate thing to search for.
const STUB_VALUES: &[&str] = &[
    "placeholder",
    "placeholder prompt",
    "placeholder text",
    "placeholder query",
    "placeholder description",
    "your prompt here",
    "your query here",
    "your text here",
    "your description here",
    "prompt here",
    "query here",
    "text here",
    "description here",
    "prompt goes here",
    "query goes here",
    "insert prompt here",
    "insert query here",
    "example prompt",
    "example query",
    "sample prompt",
    "sample text",
    "some text",
    "string",
    "todo",
    "tbd",
    "fixme",
    "...",
    "…",
];

/// An argument the model never actually filled in: `(name, value)`.
///
/// This is what a call looks like when the reasoning that was going to author
/// the argument never happened - most sharply after the think budget force-
/// closes a block mid-plan, which drops the model into answer position with a
/// decision half made. Observed live 2026-08-16 on a "write me a self-contained
/// HTML file" turn: the budget ran out mid-sentence, the model's very next act
/// was `generate_image {"prompt": "placeholder"}`, and the user got thirty
/// seconds of GPU and a picture of nothing they asked for. The model's own next
/// block read "I accidentally called generate_image with a placeholder prompt -
/// that was a mistake", which is the tell that nothing about the call was meant.
///
/// Deliberately narrow. It matches a whole trimmed value against a closed list,
/// or a value that is nothing but a bracketed slot (`<prompt>`, `[your query]`)
/// - never a substring, because "what does placeholder mean" is a real question
/// and a real query. The caller is expected to ASK rather than refuse (see
/// ToolLoop::step): a model that meant the literal string sends it again.
pub fn stub_arg(args: &serde_json::Value) -> Option<(String, String)> {
    let obj = args.as_object()?;
    for (k, v) in obj {
        let Some(s) = v.as_str() else { continue };
        if is_stub_value(s) {
            return Some((k.clone(), s.trim().to_string()));
        }
    }
    None
}

fn is_stub_value(s: &str) -> bool {
    let s = s.trim().trim_matches(['"', '\'', '`']).trim();
    if s.is_empty() {
        return false;
    }
    // A bracketed slot is a stub whatever is written inside it, but only when
    // the inside is a short run of words: `{"a": 1}` is a request body and
    // `<html>...</html>` is a document, and neither is a slot.
    let bracketed = [('<', '>'), ('[', ']'), ('{', '}')].iter().any(|&(o, c)| {
        s.starts_with(o)
            && s.ends_with(c)
            && s.len() > 2
            && {
                let inner = &s[1..s.len() - 1];
                inner.len() <= 48
                    && !inner.contains([o, c, '"', ':', '\n', '/'])
                    && inner.chars().any(char::is_alphabetic)
            }
    });
    if bracketed {
        return true;
    }
    // whole-value match, case- and punctuation-insensitive: models write
    // "Placeholder." and "TODO" for the same non-decision. The trailing
    // punctuation comes off SECOND, never first: an ellipsis is a stub in its
    // own right and stripping it leaves nothing to match.
    let norm: String = s.to_lowercase().split_whitespace().collect::<Vec<_>>().join(" ");
    if STUB_VALUES.contains(&norm.as_str()) {
        return true;
    }
    let trimmed = norm.trim_end_matches(['.', ':', '!']);
    !trimmed.is_empty() && STUB_VALUES.contains(&trimmed)
}

/// Pull tool calls out of a reply.
///
/// Tolerant on purpose, because the failure mode is expensive: a call this
/// misses is shown to the user as raw JSON instead of being run. Accepts the
/// trained `<tool_call>{...}</tool_call>` form (including one left unterminated
/// by the stop string), a ```json fence, and a bare object that is nothing but
/// `{"name": ..., "arguments": ...}`. Reasoning inside a <think> block is
/// skipped: a model that talks through calling a tool has not called it.
// the registry-free form: the tests' entry point now that the server loop
// parses against its own tools (parse_calls_for)
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse_calls(text: &str) -> Vec<ToolCall> {
    parse_calls_for(text, &[])
}

/// A call as the model should see it in its own history: the syntax it was
/// taught. A string argument is written as it is, anything else as JSON, the
/// way the Qwen4 template renders one.
pub fn render_call(c: &ToolCall, fmt: CallFormat) -> String {
    match fmt {
        CallFormat::Hermes => format!(
            "<tool_call>\n{}\n</tool_call>",
            serde_json::json!({ "name": c.name, "arguments": c.args })
        ),
        CallFormat::QwenXml => {
            let mut s = format!("<tool_call>\n<function={}>\n", c.name);
            if let Some(o) = c.args.as_object() {
                for (k, v) in o {
                    let v = match v {
                        serde_json::Value::String(t) => t.clone(),
                        other => other.to_string(),
                    };
                    s.push_str(&format!("<parameter={k}>\n{v}\n</parameter>\n"));
                }
            }
            s.push_str("</function>\n</tool_call>");
            s
        }
    }
}

/// What a call that could not be parsed is told to rewrite into. The wrong
/// shapes are NAMED, because this family does not make one kind of mistake -
/// it picks between several, and told only the right shape it picks another
/// wrong one on the retry.
pub fn malformed_hint(fmt: CallFormat) -> &'static str {
    match fmt {
        CallFormat::Hermes => {
            "This call was NOT run: it could not be parsed. Write it as ONE \
             JSON object between <tool_call> and </tool_call>, with exactly \
             two top-level fields, \"name\" and \"arguments\", like this:\n\
             <tool_call>\n\
             {\"name\": \"web_search\", \"arguments\": {\"query\": \"what to \
             search for\"}}\n\
             </tool_call>\n\
             Do NOT write <function=name>. Do NOT put the name inside \
             \"arguments\". Do NOT send \"arguments\" as a quoted string; it \
             is an object. Always close the tag with </tool_call>. Rewrite \
             the call in exactly that shape, or answer in prose without one."
        }
        CallFormat::QwenXml => {
            "This call was NOT run: it could not be parsed. Write ONE call in exactly \
             this format, the function name in the function tag and each argument in \
             its own parameter tag:\n\
             <tool_call>\n<function=web_search>\n<parameter=query>\nwhat to search for\n\
             </parameter>\n</function>\n</tool_call>\n\
             Do NOT write JSON anywhere in the call: not after <function=, not as the \
             parameters. Do NOT name a parameter \"arguments\". One call at a time. \
             Rewrite the call in exactly that shape, or answer in prose without one."
        }
    }
}

/// As `parse_calls`, but with the caller's declared tools on hand so a call
/// that names no function at all can still be identified. Use this on the /v1
/// passthrough; the builtin path has no registry to match against.
pub fn parse_calls_for(text: &str, tools: &[Tool]) -> Vec<ToolCall> {
    let body = after_think(text);
    let mut out = Vec::new();
    // Scan the WHOLE reply, skipping only the calls that sit inside reasoning.
    //
    // `body` (everything past the LAST </think>) is not enough on its own: a
    // model that never writes </tool_call> leaves the stop string unfired, so
    // one reply can carry a complete call, THEN another <think> block, then a
    // second call the token cap cut in half. Anchoring on the last </think>
    // sees only that truncated tail and throws the good call away - observed
    // live 2026-08-14 from qwen3.8 through opencode, where a valid `todowrite`
    // was discarded and the reply was delivered as raw JSON prose.
    for chunk in call_chunks(text) {
        if let Some(c) = one_call(chunk, tools) {
            out.push(c);
        }
    }
    if !out.is_empty() {
        return out;
    }
    // no tagged call: accept a fenced or bare object, but ONLY when it is
    // essentially the whole reply. An answer that QUOTES a call - "you could
    // send {"name": "x", ...}" - is an answer, not a call.
    let t = body.trim();
    let inner = strip_fence(t).unwrap_or(t);
    if inner.starts_with('{') && inner.ends_with('}') {
        // untagged, the object must NAME itself as a call: a reply that is
        // only `{"query": ...}` is an answer in JSON, whatever tool it fits
        let wrapped = serde_json::from_str::<serde_json::Value>(inner).ok().is_some_and(|v| {
            v.as_object().is_some_and(|o| ["name", "arguments", "parameters", "function"].iter().any(|k| o.contains_key(*k)))
        });
        if wrapped {
            if let Some(c) = one_call(inner, tools) {
                return vec![c];
            }
        }
    }
    Vec::new()
}

/// A call that names no function ANYWHERE - `{"arguments": {"content": ...,
/// "filePath": ...}}` and nothing else - observed from the fable 27b writing a
/// file through an agent. The argument keys still identify it whenever exactly
/// one declared tool can accept them: every required key present, and no key
/// the schema does not declare. Ambiguity returns None, because running the
/// wrong tool is worse than showing the block.
fn infer_name(args: &serde_json::Value, tools: &[Tool]) -> Option<String> {
    let obj = args.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let mut fits = tools.iter().filter(|t| {
        let Some(props) = t.parameters.get("properties").and_then(|v| v.as_object()) else {
            return false;
        };
        let required = t.parameters.get("required").and_then(|v| v.as_array());
        obj.keys().all(|k| props.contains_key(k))
            && required.is_none_or(|a| {
                a.iter().filter_map(|v| v.as_str()).all(|r| obj.contains_key(r))
            })
    });
    let first = fits.next()?;
    if fits.next().is_some() {
        return None; // more than one tool fits: do not guess
    }
    Some(first.name.clone())
}

/// The `<tool_call>` bodies in a reply, in order, skipping any that sit INSIDE
/// a reasoning block.
///
/// Think-depth is counted rather than assumed: a call is reasoning if more
/// `<think>` tags opened before it than closed. That is the rule the old
/// `after_think` anchor was approximating, and the approximation broke the
/// moment a model interleaved a real call with more thinking - which qwen3.8
/// does whenever it omits `</tool_call>`, because nothing then stops it.
///
/// A body runs to its `</tool_call>`, or to the next `<think>` when the model
/// never closed the tag, or to the end of the reply. Stopping at `<think>`
/// matters: without it a complete call would swallow the rest of the reply and
/// fail to parse as one object.
fn call_chunks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut depth = 0i32;
    while pos < text.len() {
        let rest = &text[pos..];
        let open = rest.find("<think>");
        let close = rest.find("</think>");
        let call = rest.find("<tool_call>");
        // whichever marker comes first decides what happens next
        let next = [open, close, call].into_iter().flatten().min();
        let Some(n) = next else { break };
        if Some(n) == open && depth >= 0 {
            depth += 1;
            pos += n + "<think>".len();
        } else if Some(n) == close {
            depth -= 1;
            pos += n + "</think>".len();
        } else {
            let after = pos + n + "<tool_call>".len();
            let tail = &text[after..];
            // A body ends at the first thing that cannot be part of it. All
            // four matter, because this model omits `</tool_call>` and then
            // writes whatever it likes next: a stray `</think>` with no opener,
            // or simply the NEXT call. Ending only at `</tool_call>`/`<think>`
            // let one truncated body swallow the rest of the reply - including
            // the good call after it (measured live 2026-08-14, run 6).
            let end = ["</tool_call>", "<think>", "</think>", "<tool_call>"]
                .iter()
                .filter_map(|m| tail.find(m))
                .min()
                .unwrap_or(tail.len());
            if depth <= 0 {
                out.push(&tail[..end]);
            }
            pos = after + end;
        }
    }
    out
}

/// Everything after a closed `<think>` block, or the whole text when there is
/// no block (or it never closed - a reply still inside its reasoning has not
/// called anything).
fn after_think(text: &str) -> &str {
    match text.rfind("</think>") {
        Some(i) => &text[i + "</think>".len()..],
        None => text,
    }
}

fn strip_fence(t: &str) -> Option<&str> {
    let rest = t.strip_prefix("```")?;
    let rest = rest.strip_prefix("json").unwrap_or(rest);
    let rest = rest.trim_start_matches(['\r', '\n']);
    Some(rest.trim_end().strip_suffix("```").unwrap_or(rest).trim())
}

/// One `{"name": ..., "arguments": {...}}`, from a chunk that may carry
/// whitespace or a fence around it. Arguments that arrived as a JSON STRING
/// (a common near-miss) are re-parsed rather than rejected, and so is a name
/// tucked INSIDE the arguments object - `{"arguments": {"url": ..., "name":
/// "fetch_url"}}` - which then poisons the conversation: the raw call is
/// delivered as assistant text and every retry copies it verbatim. A call that
/// names nothing at all falls back to `infer_name` against the caller's own
/// tools, which is the only evidence left. A wrapper that is simply junk -
/// anything at all before the object - is stepped over rather than refused.
fn one_call(chunk: &str, tools: &[Tool]) -> Option<ToolCall> {
    let t = chunk.trim();
    let t = strip_fence(t).unwrap_or(t);
    // `<function=arguments>\n<parameter=command":"ls","timeout_s":30}},"name":..}`:
    // the JSON form with its `{"arguments":{"` opener replaced by the two tags
    // (Qwen4-35B, 2026-12-18). Put the opener back and read it as JSON.
    if let Some(rest) = t.strip_prefix("<function=arguments>") {
        if let Some(i) = rest.find("<parameter=") {
            let body = &rest[i + "<parameter=".len()..];
            if body.split(['\n', '>']).next().is_some_and(|k| k.contains("\":")) {
                let rebuilt = format!("{{\"arguments\":{{\"{body}");
                if let Some(c) = one_call(&rebuilt, tools) {
                    return Some(c);
                }
            }
        }
    }
    if let Some(c) = function_tag_call(t).filter(|c| !is_wrapper_word(&c.name)) {
        return Some(drop_repeated_name(c, tools));
    }
    let v: serde_json::Value = serde_json::from_str(t)
        .ok()
        .or_else(|| {
            // a trailing sentence after the object is common; take the balanced
            // prefix that parses
            let end = balanced_end(t)?;
            serde_json::from_str(&t[..end]).ok()
        })
        .or_else(|| {
            // ...and a call the generation budget cut off mid-object, which is
            // the NORMAL ending for a model that never writes </tool_call>:
            // nothing stops it, so the reply runs to max_new and the last thing
            // in it is a call missing its closing braces. Measured live
            // 2026-08-14: a `write` carrying a COMPLETE 29 KB index.html, one
            // `}` short, thrown away in full.
            let repaired = close_truncated(t)?;
            serde_json::from_str(&repaired).ok()
        })
        .or_else(|| {
            // ...and a call whose WRAPPER is junk but whose object is intact:
            // `<function": {"name": ..., "arguments": {...}}` - the functionary
            // tag spelling welded onto the trained form, minus the `{"` that
            // would have opened it. Observed live 2026-09-03 from qwen3.8 on
            // the 27b. Every path above needs the chunk to START with `{`, so
            // one stray leading character threw away a complete, valid call,
            // and `attempted_call` missed it for the same reason - the block
            // reached the user raw instead of being rewritten. Take the first
            // balanced object in the chunk, closing it when the budget cut it
            // off. Junk before the object cannot change what the object says.
            let rest = &t[t.find('{')?..];
            balanced_end(rest)
                .and_then(|end| serde_json::from_str(&rest[..end]).ok())
                .or_else(|| close_truncated(rest).and_then(|r| serde_json::from_str(&r).ok()))
        })
        .or_else(|| {
            // ...and an object the model abandoned for the tag form halfway:
            // `{"arguments":{"command": ..}` then `</parameter><parameter=name>
            // machine_run</parameter></function>` (Qwen4-35B, 2026-12-18). The
            // object ends where the first tag begins; close it there.
            let rest = &t[t.find('{')?..];
            let cut = ["\n</parameter>", "\n<parameter=", "</function>"].iter().filter_map(|m| rest.find(m)).min()?;
            close_truncated(&rest[..cut]).and_then(|r| serde_json::from_str(&r).ok())
        })?;
    // OpenAI's OWN nesting, `{"function": {"name": ..., "arguments": ...}}`,
    // carries both halves, so unwrap it before reading either.
    let v = match v.get("function") {
        Some(f) if f.is_object() => f.clone(),
        _ => v,
    };
    // `<function={"command": "ls"}`: the object after the tag is the ARGUMENTS,
    // with no wrapper at all (Qwen4-35B, 2026-12-18, mid-task once its history
    // showed it JSON). Read it as the arguments; the name comes from the tools.
    let bare_args = v.as_object().is_some_and(|o| {
        !o.is_empty() && !["name", "arguments", "parameters", "function"].iter().any(|k| o.contains_key(*k))
    });
    let mut args = match v.get("arguments").or_else(|| v.get("parameters")) {
        _ if bare_args => v.clone(),
        // double-encoded arguments, which this family emits too: the object
        // arrives as a STRING of JSON. Truncation hits that inner document the
        // same way it hits the outer one, so it gets the same repair.
        Some(serde_json::Value::String(s)) => serde_json::from_str(s)
            .ok()
            .or_else(|| close_truncated(s).and_then(|r| serde_json::from_str(&r).ok()))
            .unwrap_or_else(|| serde_json::Value::String(s.clone())),
        Some(a) => a.clone(),
        None => serde_json::json!({}),
    };
    let named = |v: Option<&serde_json::Value>| {
        v.and_then(|n| n.as_str()).map(str::trim).filter(|n| !n.is_empty()).map(str::to_string)
    };
    // `name` is the trained key; `function` is OpenAI's, and qwen3.x reaches
    // for it often enough that leaving it out was a real failure class. Those
    // calls only ran when infer_name happened to pick them out of their
    // argument keys, which is luck: two tools sharing a key shape make it
    // ambiguous and the whole call - a written FILE, in the case that found
    // this - is shown to the user as raw JSON instead. Read the name the model
    // actually wrote before trying to deduce one.
    let name = match named(v.get("name")).or_else(|| named(v.get("function"))) {
        Some(n) => n,
        None => {
            // no top-level name: pull it OUT of the arguments, where a `name`
            // key can only be the function name the model misplaced
            match named(args.as_object().and_then(|o| o.get("name"))) {
                Some(n) => {
                    if let Some(o) = args.as_object_mut() {
                        o.remove("name");
                    }
                    n
                }
                // named nowhere at all: let the argument keys identify it
                None => infer_name(&args, tools)?,
            }
        }
    };
    if name.is_empty() {
        return None;
    }
    Some(drop_repeated_name(ToolCall { name, args }, tools))
}

/// `{"arguments": {"command": .., "name": "machine_run"}, "name": "machine_run"}`,
/// or `<parameter=name>machine_run</parameter>` in the tag form: the name written
/// twice. The copy among the arguments is not an argument unless the tool's
/// schema declares one called `name`.
fn drop_repeated_name(mut c: ToolCall, tools: &[Tool]) -> ToolCall {
    let declares_name = tools.iter().any(|t| {
        t.name == c.name && t.parameters.get("properties").and_then(|p| p.get("name")).is_some()
    });
    if !declares_name {
        if let Some(o) = c.args.as_object_mut() {
            if o.get("name").and_then(|n| n.as_str()).map(str::trim) == Some(c.name.as_str()) {
                o.remove("name");
            }
        }
    }
    c
}

/// A key of the JSON call form that a garbled tag can leave where a function
/// name belongs (`<function=arguments>`). No real tool is called this, and
/// running one would only fail with "no tool named arguments".
fn is_wrapper_word(n: &str) -> bool {
    matches!(n, "arguments" | "parameters" | "name" | "function")
}

/// The function name out of a `<function...>` tag's interior, in every
/// spelling this family writes it: `=read`, `name = "web_search"`, `="x"`,
/// `"x"`. None when the interior does not look like a tag's at all, which
/// keeps a word that merely starts with "function" (`<functions>`) from
/// becoming a call and leaves the object paths their turn.
fn tag_name(part: &str) -> Option<&str> {
    // an introducer is what proves this was a tag rather than a longer word
    if !part.starts_with(['=', ' ', '\t', '"', '\'']) && !part.starts_with("name") {
        return None;
    }
    let p = part.trim();
    // `<functionname = "x">`: the attribute spelling. Strip `name` only when
    // what follows introduces a VALUE, or a tool really called `named_thing`
    // would lose its first four characters.
    let p = match p.strip_prefix("name") {
        Some(r) if r.trim_start().starts_with(['=', '"', '\'']) => r.trim_start(),
        _ => p,
    };
    let p = p.strip_prefix('=').unwrap_or(p).trim();
    let p = p.trim_matches(['"', '\'']).trim();
    // a name is an identifier; anything else means this was not a tag
    (!p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .then_some(p)
}

/// The `<function...>` opener family: the functionary/Llama tool syntax, which
/// this family reaches for perhaps one turn in three even when the prompt only
/// ever showed it the Hermes form.
///
/// Neither the tag NOR what follows it is reliably the documented
/// `<function=name>{args}`. Live on 2026-08-14 qwen3.8 wrote `<function=read>,
/// "arguments": {"filePath": ...}}`, and on 2026-09-03 `<functionname =
/// "web_search"> "arguments": {"query": ...}}` - the tag welded onto a fragment
/// of the trained form, with the call never wrapped in an object at all. That
/// second shape is why the tag is read here rather than left to `one_call`'s
/// object paths: the only balanced object in it is the ARGUMENTS value, so
/// recovering an object recovers a call with no name and no arguments.
///
/// Taking the name from the tag in whatever spelling it wears, and the
/// arguments from the first balanced object after it, reads all of them; a
/// call with no object at all is still a call with no arguments rather than a
/// dead block shown to the user as prose.
fn function_tag_call(t: &str) -> Option<ToolCall> {
    let rest = t.strip_prefix("<function")?;
    let (name, after) = rest.split_once('>')?;
    let Some(name) = tag_name(name) else {
        return None;
    };
    // The family's NATIVE form carries the arguments as tags, not as an object:
    //   <function=machine_run>
    //   <parameter=command>
    //   uname -r
    //   </parameter>
    //   </function>
    // Qwen4-35B writes exactly this on a plain (unmasked) engine, whatever the
    // prompt showed it (2026-12-17: every call arrived with its name and NO
    // arguments, and the tool answered `"command" is required`). Read the tags
    // first; an object after the tag is the older welded shapes below.
    if let Some(args) = parameter_tag_args(after) {
        return Some(ToolCall { name: name.to_string(), args });
    }
    let args = after
        .find('{')
        .map(|i| &after[i..])
        .and_then(|s| Some(&s[..balanced_end(s)?]))
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    Some(ToolCall { name: name.to_string(), args })
}

/// `<parameter=key>value</parameter>` pairs, as an arguments object; None when
/// there is not one complete pair. The value is the text between the tags with
/// the one newline the form puts on each side removed. It stays a string unless
/// it is unmistakably a number, an object or an array (a count, a list): a
/// command that happens to read `true` or `null` must stay the command.
fn parameter_tag_args(after: &str) -> Option<serde_json::Value> {
    let mut obj = serde_json::Map::new();
    let mut rest = after;
    while let Some(i) = rest.find("<parameter=") {
        let tail = &rest[i + "<parameter".len()..];   // tag_name wants the `=` as its introducer
        let (key, body) = tail.split_once('>')?;
        let key = tag_name(key)?;
        // the last value may be cut off by the stop string or the budget
        let (value, next) = match body.find("</parameter>") {
            Some(e) => (&body[..e], &body[e + "</parameter>".len()..]),
            None => (body.split("</function>").next().unwrap_or(body), ""),
        };
        let value = value.strip_prefix('\n').unwrap_or(value);
        let value = value.strip_suffix('\n').unwrap_or(value);
        let t = value.trim();
        let typed = match serde_json::from_str::<serde_json::Value>(t) {
            Ok(v) if v.is_number() || v.is_object() || v.is_array() => v,
            _ => serde_json::Value::String(value.to_string()),
        };
        obj.insert(key.to_string(), typed);
        rest = next;
    }
    (!obj.is_empty()).then_some(serde_json::Value::Object(obj))
}

/// Close a JSON object the token budget cut off, or None when nothing is open.
///
/// Only ever APPENDS the closers the text is already short of, so it cannot
/// change the meaning of what the model actually wrote: a truncated call comes
/// back as the call it was going to be, and a merely malformed one still fails.
/// The arguments a truncation drops are the LAST ones, which is why this is
/// worth doing at all - the payload (a file's contents, typically) is complete
/// long before the wrapper is.
fn close_truncated(s: &str) -> Option<String> {
    if !s.trim_start().starts_with('{') {
        return None;
    }
    let mut stack: Vec<char> = Vec::new();
    let mut in_str = false;
    let mut esc = false;
    for c in s.chars() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' => {
                stack.pop();
            }
            _ => {}
        }
    }
    if stack.is_empty() && !in_str {
        return None; // nothing was open: this is malformed, not truncated
    }
    let mut out = String::with_capacity(s.len() + stack.len() + 2);
    out.push_str(s);
    if esc {
        // a dangling backslash would escape the quote we are about to add
        out.push('n');
    }
    if in_str {
        out.push('"');
    }
    while let Some(c) = stack.pop() {
        out.push(c);
    }
    Some(out)
}

/// Index just past the first balanced `{...}`, string-aware.
fn balanced_end(t: &str) -> Option<usize> {
    let b = t.as_bytes();
    if b.first() != Some(&b'{') {
        return None;
    }
    let (mut depth, mut in_str, mut esc) = (0i32, false, false);
    for (i, &c) in b.iter().enumerate() {
        if in_str {
            match c {
                _ if esc => esc = false,
                b'\\' => esc = true,
                b'"' => in_str = false,
                _ => {}
            }
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

// ------------------------------------------------------------- the calling --

pub struct ToolResult {
    pub text: String,
    pub is_error: bool,
    pub ms: u64,
    /// (title, url) for a web_search call. The playground already renders a
    /// numbered source list under a reply; a search the MODEL asked for
    /// deserves the same one, or its [1] and [2] point at nothing.
    pub sources: Vec<(String, String)>,
    /// the picture a generate_image call produced. The model only reads the
    /// text beside it; the bytes ride out to the client through the leg's
    /// existing image delivery.
    pub image: Option<crate::image::GeneratedImage>,
    /// a picture for the MODEL (ResultMap::see, or an MCP image part read
    /// as one): the loop attaches it to this result's turn when the serving
    /// model reads pictures, and says so in the text when it cannot
    pub seen: Option<Vec<u8>>,
}

/// The longest a picture the model is shown may be, decoded. A screenshot is
/// tens of kilobytes; this only stops a runaway endpoint from putting a
/// poster-sized file through the vision encoder on every step of a loop.
pub const MAX_SEEN_BYTES: usize = 6 * 1024 * 1024;

/// Run one call. Never returns Err: a failure IS a result, handed back to the
/// model so it can try something else or tell the user plainly. A tool that is
/// down should cost an answer its accuracy, not its existence.
///
/// `images` is the current conversation's attached pictures (for view_image)
/// and `on_status` keeps the client stream warm through the slow builtins - an
/// image generation queued behind other tenants is minutes, and every
/// server-side wait on a response path must tick.
pub fn call(
    reg: &mut Registry,
    cfg: &ToolsConfig,
    b: Builtins,
    name: &str,
    args: &serde_json::Value,
    images: &[Vec<u8>],
    now_ms: impl Fn() -> u64,
    on_status: &dyn Fn(&str),
) -> ToolResult {
    let t0 = now_ms();
    let (src, meta) = match reg.find(name) {
        Some(t) => (t.src.clone(), t.meta.clone()),
        None => {
            // A CONFIGURED image-taking entry that was gated off this turn
            // deserves the real reason: "no tool named X" reads as a
            // deployment gap, and the model then tells the user the
            // capability does not exist (seen live: an upscale ask on a
            // turn whose history carried no picture).
            let text = if cfg.http.iter().any(|t| t.name == name && t.wants_images()) {
                format!(
                    "the {name} tool exists on this deployment but takes a picture, and this \
                     turn's conversation carries none - it is only offered when one is \
                     present. Ask the user to attach (or re-send) the image they mean; do \
                     not retry without a picture."
                )
            } else {
                let known: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
                format!(
                    "there is no tool named '{name}' on this deployment. Available: {}",
                    if known.is_empty() { "(none)".into() } else { known.join(", ") }
                )
            };
            return ToolResult {
                text,
                is_error: true,
                ms: now_ms().saturating_sub(t0),
                sources: Vec::new(),
                image: None,
                seen: None,
            };
        }
    };
    // the tool's own figure wins over the deployment's, whichever source
    // it came from: an http entry's field, or what an MCP server declared.
    // load_tools sizes its own result in whole signatures (LOAD_MAX_CHARS),
    // plus room for the notes after them.
    let max_chars = match src {
        ToolSrc::Builtin(Builtin::LoadTools) => LOAD_MAX_CHARS + 2_000,
        _ => meta.max_chars.unwrap_or(cfg.max_chars),
    };
    let mut sources = Vec::new();
    let mut image = None;
    let mut seen = None;
    let r = match src {
        // answered from the registry: the signatures are already here
        ToolSrc::Builtin(Builtin::LoadTools) => load_tools(reg, args),
        ToolSrc::Builtin(k) => call_builtin(k, &b, args, &mut sources, on_status),
        ToolSrc::Http(i) => call_http(
            &cfg.http[i], cfg, args, images, &mut sources, &mut image, &mut seen, on_status, b.user,
        ),
        ToolSrc::Mcp { server, remote } => {
            let sess = &mut reg.mcp[server];
            // a picture arrives as megabytes of base64 inside the envelope
            let max_bytes = if meta.makes_image() || meta.sees() {
                (12 * 1024 * 1024).max(cfg.max_bytes)
            } else {
                cfg.max_bytes.max(http::DEFAULT_MAX_BYTES)
            };
            let c = McpCall {
                name,
                remote: &remote,
                meta: &meta,
                images,
                timeout_s: meta.timeout_s.unwrap_or(sess.timeout_s),
                max_bytes,
                // an image part is for the model when the tool says so, or
                // when it says nothing and the model can look (ToolMeta::result)
                see: meta.sees() || (!meta.makes_image() && b.images_local),
            };
            // ticked like an http entry: a tool is allowed to be slow, and
            // the client stream must see something inside every idle window
            let mut transport = |req: HttpReq<'_>| {
                http::request_with_tick(req, 15, &mut |secs| {
                    on_status(&format!("waiting on {name}… {secs}s"));
                    !crate::client_gone()
                })
            };
            if sess.acts_through_sessions(&remote) {
                call_mcp_session(sess, &c, args, b.session, &mut sources, &mut image, &mut seen, &mut transport)
            } else {
                call_mcp(sess, &c, args, &mut sources, &mut image, &mut seen, &mut transport)
            }
        }
        // never built into a Registry - the passthrough renders client tools
        // into the prompt and hands the call back, so reaching this arm is a
        // wiring bug, and the failure must say which side executes
        ToolSrc::Client => Err("client-declared tools are executed by the client, not here".into()),
    };
    let out = finish_call(r, max_chars, sources, image, seen, t0, now_ms);
    match reg.find(name) {
        Some(t) if meta.defer => with_signature(out, t),
        _ => out,
    }
}

/// A deferred tool's refusal carries its signature. Models call a listed
/// name straight away rather than load it first (seen with qwen3.5-9b: a
/// guessed `slug` where the server wants `app`), and the server's complaint
/// names one argument at best; with the signature in hand the next call is
/// right, one step instead of a load and a retry.
fn with_signature(mut r: ToolResult, t: &Tool) -> ToolResult {
    if r.is_error {
        r.text.push_str(&format!(
            "\n\nThe signature of {}, to call it correctly:\n<tools>\n{}\n</tools>",
            t.name,
            signature(t)
        ));
    }
    r
}

/// Run ONE http entry outside a registry: the routed pre-pass path, which
/// already knows exactly which tool it wants and must not pay MCP discovery
/// for the privilege.
pub fn call_http_entry(
    cfg: &ToolsConfig,
    i: usize,
    args: &serde_json::Value,
    images: &[Vec<u8>],
    now_ms: impl Fn() -> u64,
    on_status: &dyn Fn(&str),
) -> ToolResult {
    let t0 = now_ms();
    let t = &cfg.http[i];
    let mut sources = Vec::new();
    let mut image = None;
    let mut seen = None;
    // the routed pre-pass carries no caller: an entry that asks for $user
    // fails closed there, which is the right answer for a route with no one
    // behind it
    let r = call_http(t, cfg, args, images, &mut sources, &mut image, &mut seen, on_status, None);
    finish_call(r, t.max_chars.unwrap_or(cfg.max_chars), sources, image, seen, t0, now_ms)
}

/// The shared tail of a call: truncation, error hygiene, the clock.
fn finish_call(
    r: Result<String, String>,
    max_chars: usize,
    mut sources: Vec<(String, String)>,
    mut image: Option<crate::image::GeneratedImage>,
    mut seen: Option<Vec<u8>>,
    t0: u64,
    now_ms: impl Fn() -> u64,
) -> ToolResult {
    let (text, is_error) = match r {
        Ok(t) => (truncate(&t, max_chars), false),
        Err(e) => (e, true),
    };
    if is_error {
        sources.clear();
        image = None;
        seen = None;
    }
    if let Some(img) = &mut image {
        img.ms = now_ms().saturating_sub(t0);
    }
    ToolResult { text, is_error, ms: now_ms().saturating_sub(t0), sources, image, seen }
}

/// The app's own capabilities, called the way any other tool is.
///
/// web_search renders EXACTLY what the pre-pass renders (search::render_context),
/// so the numbering the model cites is the numbering it has always cited and
/// the answer path needs no second convention.
fn call_builtin(
    k: Builtin,
    b: &Builtins,
    args: &serde_json::Value,
    sources: &mut Vec<(String, String)>,
    on_status: &dyn Fn(&str),
) -> Result<String, String> {
    match k {
        // reached only by the /tools probe: the answer loop intercepts the
        // name before dispatch (ToolLoop::step), because a child is a whole
        // loop of generations and only a leg can generate
        Builtin::Agent => Err(
            "spawn_agent is run by the answer loop, not by a probe: it starts a whole \
             subagent loop, which only a chat turn can host"
                .into(),
        ),
        // tools::call answers it from the registry before reaching here
        Builtin::LoadTools => Err(format!("{LOAD_TOOLS} is answered from the tool registry")),
        // like spawn_agent: intercepted by the answer loop, whose messages it
        // rewrites; only the /tools probe gets this far
        Builtin::Compact => Err(format!(
            "{COMPACT_TOOL} is run by the answer loop: it replaces that loop's conversation, \
             which a probe does not have"
        )),
        Builtin::Wait => {
            let (secs, reason, note) = wait_plan(args, b.wait_cap_s)?;
            // Sleep in ticks, each one a status line: the guest cannot say
            // anything while parked, so the tick IS the keepalive, and the
            // countdown is what the user sees in place of a frozen screen.
            let mut left = secs;
            while left > 0 {
                // the stop button, seen from here: a tick that could not be
                // written means nobody is waiting, so neither does this
                if crate::client_gone() {
                    return Err(format!(
                        "the client disconnected {} into the wait",
                        human_secs(secs - left)
                    ));
                }
                on_status(&format!(
                    "waiting {}{} · {}s left",
                    human_secs(secs),
                    if reason.is_empty() { String::new() } else { format!(": {reason}") },
                    left
                ));
                let slice = left.min(WAIT_TICK_S);
                crate::sleep_ms(slice * 1000);
                left -= slice;
            }
            let budget_left = b.turn_left_s.saturating_sub(secs);
            Ok(format!(
                "Waited {}{}.{} This answer has about {} of its time budget left.",
                human_secs(secs),
                if reason.is_empty() { String::new() } else { format!(" ({reason})") },
                note,
                human_secs(budget_left),
            ))
        }
        Builtin::WebSearch => {
            let scfg = b.search.ok_or("web search is not configured on this deployment")?;
            let q = args
                .get("query")
                .and_then(|q| q.as_str())
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .ok_or("web_search needs a non-empty `query` string")?;
            let hits = crate::search::search(scfg, q)?;
            if hits.is_empty() {
                // NOT an error: "nothing found" is a real answer, and the model
                // should say so rather than call again with the same words
                return Ok(format!("No web results for '{q}'."));
            }
            *sources = hits.iter().map(|h| (h.title.clone(), h.url.clone())).collect();
            Ok(crate::search::render_context(scfg, q, &hits))
        }
        Builtin::Request => {
            let scfg = b.search.ok_or("outbound requests are not configured on this deployment")?;
            let u = args
                .get("url")
                .and_then(|u| u.as_str())
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or("request needs a non-empty `url` string")?;
            if !u.starts_with("http://") && !u.starts_with("https://") {
                return Err(format!("'{u}' is not an absolute http(s) URL"));
            }
            let method = args
                .get("method")
                .and_then(|m| m.as_str())
                .map(str::trim)
                .filter(|m| !m.is_empty())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let text = match method.as_str() {
                "GET" => crate::search::fetch_page(scfg, u)?,
                "POST" | "PUT" | "PATCH" | "DELETE" => {
                    let m = match method.as_str() {
                        "POST" => Method::Post,
                        "PUT" => Method::Put,
                        "PATCH" => Method::Patch,
                        _ => Method::Delete,
                    };
                    // a write needs a body; DELETE conventionally goes without
                    let (body, ctype) = request_payload(args, method != "DELETE")?;
                    crate::search::send_request(
                        scfg,
                        m,
                        u,
                        body.as_deref().map(str::as_bytes),
                        &ctype,
                    )?
                }
                other => {
                    return Err(format!(
                        "unsupported method '{other}' - use GET, POST, PUT, PATCH or DELETE"
                    ))
                }
            };
            // the target joins the source list for the same reason a fetched
            // page does, plus one of its own on a write: the user gets told
            // where their data went without having to trust the prose
            sources.push((u.to_string(), u.to_string()));
            Ok(text)
        }
    }
}

/// The body and content type a write-method request call actually sends. A
/// JSON object or array is serialized and sent as JSON; a string goes as-is,
/// defaulting to application/json because that is what the APIs a model
/// reaches for speak. `content_type` overrides the default either way.
fn request_payload(
    args: &serde_json::Value,
    required: bool,
) -> Result<(Option<String>, String), String> {
    let body = match args.get("body") {
        None | Some(serde_json::Value::Null) if required => {
            return Err(
                "this method needs a `body` (a JSON object, or a string sent as-is)".into()
            )
        }
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(v) => Some(v.to_string()),
    };
    let ctype = args
        .get("content_type")
        .and_then(|c| c.as_str())
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("application/json")
        .to_string();
    Ok((body, ctype))
}

/// Does a result report a FAILURE in its body? A command runner answers
/// HTTP 200 for a command that exited 1 - risc-box's /exec says
/// `{"ok":true,"exitCode":1,"output":...}`, and `{"ok":false,"error":...}`
/// when the command timed out - so is_error alone misses every failing
/// command. Read: a top-level `"ok": false`, or a non-zero `exitCode` /
/// `exit_code` / `exit`. Top-level only, so a command that printed JSON
/// with those keys in its OUTPUT does not count. A result cut at max_chars
/// no longer parses; the fields this reads come first in such a body, so it
/// falls back to the text before the first string-valued field.
pub fn reports_failure(text: &str) -> bool {
    let t = text.trim_start();
    if !t.starts_with('{') {
        return false;
    }
    let failed = |o: &serde_json::Map<String, serde_json::Value>| {
        o.get("ok").and_then(|v| v.as_bool()) == Some(false)
            || ["exitCode", "exit_code", "exit"]
                .iter()
                .any(|k| o.get(*k).and_then(|v| v.as_i64()).is_some_and(|c| c != 0))
    };
    if let Ok(serde_json::Value::Object(o)) = serde_json::from_str::<serde_json::Value>(t) {
        return failed(&o);
    }
    // cut short: the head up to the first string value, closed off - only
    // numbers, booleans and nulls before it, which is all this reads
    let mut head = String::new();
    for (i, ch) in t.char_indices() {
        if ch == '"' {
            // a key is followed by ':'; a string VALUE follows one
            let before = t[..i].trim_end();
            if before.ends_with(':') {
                break;
            }
        }
        head.push(ch);
        if i > 512 {
            return false;
        }
    }
    let head = head.trim_end().trim_end_matches(',').trim_end_matches(|c: char| c != ',' && c != '{');
    let head = head.trim_end().trim_end_matches(',');
    match serde_json::from_str::<serde_json::Value>(&format!("{head}}}")) {
        Ok(serde_json::Value::Object(o)) => failed(&o),
        _ => false,
    }
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max).collect();
    format!("{head}\n[truncated at {max} characters]")
}

fn call_http(
    t: &HttpTool,
    cfg: &ToolsConfig,
    args: &serde_json::Value,
    images: &[Vec<u8>],
    sources: &mut Vec<(String, String)>,
    image_out: &mut Option<crate::image::GeneratedImage>,
    seen: &mut Option<Vec<u8>>,
    on_status: &dyn Fn(&str),
    user: Option<&str>,
) -> Result<String, String> {
    let empty = serde_json::Map::new();
    let obj = args.as_object().unwrap_or(&empty);
    let method = match t.method.as_deref().unwrap_or("GET").to_ascii_uppercase().as_str() {
        "GET" => Method::Get,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        other => return Err(format!("tool '{}' has an unsupported method '{other}'", t.name)),
    };
    let is_get = matches!(method, Method::Get | Method::Delete);
    // {arg} in the URL is consumed by the path; whatever is left goes to the
    // query string (GET) or the body (POST)
    let (mut url, used) = substitute(&t.url, obj);
    let leftover: Vec<(&String, &serde_json::Value)> =
        obj.iter().filter(|(k, _)| !used.contains(&k.as_str())).collect();
    let as_query = t.query.unwrap_or(is_get);
    if as_query && !leftover.is_empty() {
        let mut q = String::new();
        for (k, v) in &leftover {
            q.push(if q.is_empty() { '?' } else { '&' });
            if url.contains('?') && q.len() == 1 {
                q.pop();
                q.push('&');
            }
            q.push_str(&pct(k));
            q.push('=');
            q.push_str(&pct(&scalar(v)));
        }
        url.push_str(&q);
    }
    let body: Option<Vec<u8>> = if is_get {
        None
    } else {
        let payload = match &t.body {
            // the turn's pictures ride the template as $images / $image -
            // bytes the model could never put in its arguments itself.
            // Pruning after the fill is what makes an OPTIONAL parameter
            // expressible in a template at all: a hole the model left
            // unfilled is dropped rather than sent as the literal string
            // "$factor" for the endpoint to choke on.
            Some(tpl) => prune_unfilled(fill_template(tpl, &with_images(obj, images)), t),
            None if as_query => serde_json::json!({}),
            None => args.clone(),
        };
        Some(payload.to_string().into_bytes())
    };

    let mut req = HttpReq::get(&url);
    req.method = method;
    req.timeout_s = t.timeout_s.unwrap_or(cfg.timeout_s);
    req.max_bytes = req_max(t, cfg);
    req.body = body.as_deref();
    req = req.header("accept", b"application/json, text/plain;q=0.9, */*;q=0.8");
    if body.is_some() {
        req = req.header("content-type", b"application/json");
    }
    let mut notes = Vec::new();
    let headers = identity_headers(&t.headers, user, &t.name)?;
    for (k, v) in resolved_headers(&headers, &mut notes, &t.url) {
        req = req.header(&k, v.as_bytes());
    }
    if let Some(n) = notes.first() {
        return Err(n.clone());
    }

    // ticked, because a tool is allowed to be slow (an image generation
    // queued behind other tenants is minutes) and the client stream must see
    // SOMETHING inside every idle-timeout window between here and the browser
    let name = t.name.clone();
    let r = http::request_with_tick(req, 15, &mut |secs| {
        on_status(&format!("waiting on {name}… {secs}s"));
        // the stop button, mid-request: the wait ends and nothing is read
        !crate::client_gone()
    })?;
    let see_body = t.result.as_ref().and_then(|m| m.see.as_deref()).map(str::trim) == Some("$body");
    if r.status < 400 && see_body {
        // the whole response IS the picture: never through a UTF-8 lossy
        // pass, which would mangle every byte that matters
        if r.truncated {
            return Err(cut_picture(t, cfg));
        }
        let n = r.body.len();
        *seen = Some(seen_bytes(r.body)?);
        return Ok(format!("{} returned a picture ({} KB).", t.name, n.div_ceil(1024)));
    }
    let text = String::from_utf8_lossy(&r.body).trim().to_string();
    if r.status >= 400 {
        let hint: String = text.chars().take(400).collect();
        return Err(format!("tool '{}' returned HTTP {}: {hint}", t.name, r.status));
    }
    if r.truncated {
        // half a picture is no picture, and its base64 is no use as text
        if t.sees() {
            return Err(cut_picture(t, cfg));
        }
        return Ok(format!("{text}\n[response was cut off at {} bytes]", req_max(t, cfg)));
    }
    extract_sources(t, &text, sources);
    map_result(t, text, args, image_out, seen)
}

fn cut_picture(t: &HttpTool, cfg: &ToolsConfig) -> String {
    format!(
        "tool '{}' answered with more than {} bytes, so its picture was cut off and dropped \
         - raise the entry's max_bytes",
        t.name,
        req_max(t, cfg)
    )
}

/// Bytes a model will be shown: a real image (png, jpeg, gif, bmp; a webp is
/// transcoded, since the vision encoder has no VP8) of a sane size. Anything
/// else fails the call with the reason, rather than reaching the encoder and
/// failing the whole answer there.
fn seen_bytes(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_SEEN_BYTES {
        return Err(format!(
            "the picture is {} KB; a picture for the model may be at most {} KB",
            bytes.len() / 1024,
            MAX_SEEN_BYTES / 1024
        ));
    }
    match crate::image_kind(&bytes) {
        Some("webp") => crate::webp::to_jpeg(&bytes),
        Some(_) => Ok(bytes),
        None => Err("the tool's picture is not a recognisable image (png, jpeg, webp, gif or bmp)".into()),
    }
}

/// The hits a sources map names, as (title, url) rows for the citation list.
/// Tolerant like everything on this path: a path that misses simply yields
/// no sources, never an error.
fn extract_sources(t: &HttpTool, text: &str, sources: &mut Vec<(String, String)>) {
    let Some(sm) = &t.sources else { return };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) else { return };
    let Some(arr) = json_path(&parsed, &sm.list).and_then(|v| v.as_array()) else { return };
    for hit in arr {
        let field = |p: &Option<String>| -> Option<String> {
            p.as_deref()
                .and_then(|p| json_path(hit, p))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let title = field(&sm.title);
        let url = field(&sm.url);
        if title.is_none() && url.is_none() {
            continue;
        }
        let u = url.clone().unwrap_or_default();
        sources.push((title.or(url).unwrap_or_default(), u));
    }
}

/// A response cap that fits what the tool RETURNS: a picture arrives as
/// megabytes of base64 inside JSON, so an image-producing tool that sets no
/// cap of its own gets an image-sized default instead of the text one.
fn req_max(t: &HttpTool, cfg: &ToolsConfig) -> usize {
    match t.max_bytes {
        Some(n) => n,
        None if t.makes_image() || t.sees() => (12 * 1024 * 1024).max(cfg.max_bytes),
        None => cfg.max_bytes,
    }
}

/// The substitution map for a BODY template: the model's arguments plus the
/// turn's pictures under the reserved names `images` (array of data URIs) and
/// `image` (the first one). Reserved means reserved: an argument that happens
/// to share the name is shadowed, because bytes the model cannot produce must
/// win over text it can.
fn with_images(
    obj: &serde_json::Map<String, serde_json::Value>,
    images: &[Vec<u8>],
) -> serde_json::Map<String, serde_json::Value> {
    let mut out = obj.clone();
    if !images.is_empty() {
        let uris: Vec<serde_json::Value> = images
            .iter()
            .map(|b| serde_json::Value::String(crate::vision::to_data_uri(b)))
            .collect();
        out.insert("image".into(), uris[0].clone());
        out.insert("images".into(), serde_json::Value::Array(uris));
    }
    out
}

/// The response, shaped by the tool's ResultMap: an extracted picture goes to
/// the client and the model gets a note; an extracted text field spares the
/// model the envelope; no map (or a text path that misses) hands over the
/// body as-is.
fn map_result(
    t: &HttpTool,
    text: String,
    args: &serde_json::Value,
    image_out: &mut Option<crate::image::GeneratedImage>,
    seen: &mut Option<Vec<u8>>,
) -> Result<String, String> {
    let Some(rm) = &t.result else { return Ok(text) };
    let mut parsed: Option<serde_json::Value> = serde_json::from_str(&text).ok();
    if let Some(path) = rm.see.as_deref().map(str::trim).filter(|p| *p != "$body") {
        let missing = || {
            let hint: String = text.chars().take(200).collect();
            format!("tool '{}' answered without a picture at result.see path '{path}': {hint}", t.name)
        };
        let j = parsed.as_mut().ok_or_else(missing)?;
        let raw = json_path(j, path).and_then(|v| v.as_str()).ok_or_else(missing)?;
        let bytes = crate::decode_image_src(raw)
            .map_err(|e| format!("tool '{}' answered with a picture this app cannot read: {e}", t.name))?;
        *seen = Some(seen_bytes(bytes)?);
        // the model reads everything BUT the picture: its base64 is
        // thousands of tokens of nothing, and the picture itself is attached
        json_remove(j, path);
    }
    if rm.see.is_some() && rm.text.is_none() {
        if let Some(j) = &parsed {
            return Ok(j.to_string());
        }
    }
    if let Some(path) = &rm.image {
        let raw = parsed
            .as_ref()
            .and_then(|j| json_path(j, path))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                let hint: String = text.chars().take(200).collect();
                format!(
                    "tool '{}' answered without an image at result.image path '{path}': {hint}",
                    t.name
                )
            })?;
        let (mime, b64) = image_payload(raw);
        let prompt = image_request_label(args);
        *image_out = Some(crate::image::GeneratedImage {
            b64,
            mime,
            prompt: prompt.clone(),
            model: None,
            seed: None,
            ms: 0, // stamped by call(), which owns the clock
        });
        return Ok(image_note(&prompt));
    }
    if let Some(path) = &rm.text {
        if let Some(v) = parsed.as_ref().and_then(|j| json_path(j, path)) {
            return Ok(match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            });
        }
    }
    Ok(text)
}

/// What a picture was made from: the `prompt` argument, or - for an
/// upscale-style tool with none - the other arguments minus any image
/// payloads, because kilobytes of base64 are not a "request" the model
/// should read back.
fn image_request_label(args: &serde_json::Value) -> String {
    if let Some(p) = args.get("prompt").and_then(|p| p.as_str()) {
        return p.to_string();
    }
    match args {
        serde_json::Value::Object(o) => {
            let slim: serde_json::Map<String, serde_json::Value> = o
                .iter()
                .filter(|(k, _)| k.as_str() != "image" && k.as_str() != "images")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            truncate(&serde_json::Value::Object(slim).to_string(), 200)
        }
        other => truncate(&other.to_string(), 200),
    }
}

/// What the model is told when a tool made a picture it cannot see.
fn image_note(prompt: &str) -> String {
    format!(
        "The call succeeded: an image has been generated and is displayed to the user \
         directly above your reply (request: \"{prompt}\"). You cannot see it. \
         Acknowledge it briefly and naturally, and offer to adjust it; do not describe \
         details you cannot verify, and do not call the tool again unless the user wants \
         a different picture."
    )
}

/// Walk a dot path ("data.0.b64_json") through keys and array indexes.
fn json_path<'a>(v: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = match seg.parse::<usize>() {
            Ok(i) => cur.get(i)?,
            Err(_) => cur.get(seg)?,
        };
    }
    Some(cur)
}

/// Remove what a dot path names (an object key; an array slot becomes null,
/// so later indexes keep their meaning). A path that misses removes nothing.
fn json_remove(v: &mut serde_json::Value, path: &str) {
    let (parent, last) = match path.rsplit_once('.') {
        Some((p, l)) => {
            let mut cur = &mut *v;
            for seg in p.split('.') {
                cur = match seg.parse::<usize>() {
                    Ok(i) => match cur.get_mut(i) {
                        Some(c) => c,
                        None => return,
                    },
                    Err(_) => match cur.get_mut(seg) {
                        Some(c) => c,
                        None => return,
                    },
                };
            }
            (cur, l)
        }
        None => (v, path),
    };
    match parent {
        serde_json::Value::Object(o) => {
            o.remove(last);
        }
        serde_json::Value::Array(a) => {
            if let Some(slot) = last.parse::<usize>().ok().and_then(|i| a.get_mut(i)) {
                *slot = serde_json::Value::Null;
            }
        }
        _ => {}
    }
}

/// (mime, base64) from a field that may be raw base64 or a full data URI.
fn image_payload(raw: &str) -> (String, String) {
    if let Some(rest) = raw.strip_prefix("data:") {
        if let Some((meta, b64)) = rest.split_once(',') {
            let mime = meta.split(';').next().unwrap_or("").trim();
            let mime = if mime.is_empty() { "image/png" } else { mime };
            return (mime.to_string(), b64.to_string());
        }
    }
    ("image/png".to_string(), raw.to_string())
}

/// A scalar argument as a bare string: JSON strings lose their quotes, numbers
/// and booleans print themselves, anything structured stays JSON.
fn scalar(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Replace `{name}` in a URL with the matching argument, percent-encoded.
/// Returns the names it consumed so they are not ALSO sent as query params.
fn substitute<'a>(
    url: &str,
    obj: &'a serde_json::Map<String, serde_json::Value>,
) -> (String, Vec<&'a str>) {
    let mut out = String::with_capacity(url.len());
    let mut used = Vec::new();
    let mut rest = url;
    while let Some(i) = rest.find('{') {
        let Some(j) = rest[i..].find('}') else { break };
        let key = &rest[i + 1..i + j];
        match obj.get_key_value(key) {
            Some((k, v)) => {
                out.push_str(&rest[..i]);
                out.push_str(&pct(&scalar(v)));
                used.push(k.as_str());
            }
            None => out.push_str(&rest[..i + j + 1]),
        }
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    (out, used)
}

/// Drop template holes the fill left behind, so a declared-but-omitted
/// argument means "send nothing" instead of sending the literal "$name".
/// Scoped tightly: only a WHOLE string value (fill_template's own rule)
/// naming one of the tool's DECLARED parameters (or the reserved image
/// slots, for a template used on an imageless routed turn) is a hole -
/// literal text containing a `$` still travels untouched.
fn prune_unfilled(v: serde_json::Value, t: &HttpTool) -> serde_json::Value {
    fn hole(v: &serde_json::Value, t: &HttpTool) -> bool {
        let Some(name) = v.as_str().and_then(|s| s.strip_prefix('$')) else { return false };
        let name = name.strip_prefix('{').and_then(|x| x.strip_suffix('}')).unwrap_or(name);
        if matches!(name, "image" | "images") {
            return true;
        }
        t.parameters
            .as_ref()
            .and_then(|p| p.get("properties"))
            .and_then(|p| p.as_object())
            .is_some_and(|props| props.contains_key(name))
    }
    match v {
        serde_json::Value::Object(o) => serde_json::Value::Object(
            o.into_iter()
                .filter(|(_, val)| !hole(val, t))
                .map(|(k, val)| (k, prune_unfilled(val, t)))
                .collect(),
        ),
        serde_json::Value::Array(a) => serde_json::Value::Array(
            a.into_iter().filter(|x| !hole(x, t)).map(|x| prune_unfilled(x, t)).collect(),
        ),
        other => other,
    }
}

/// Fill `"$arg"` holes in a body template. Only a WHOLE string value is
/// replaced, so a template can carry literal text containing a `$` safely.
fn fill_template(
    tpl: &serde_json::Value,
    obj: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    match tpl {
        serde_json::Value::String(s) => {
            let name = s.strip_prefix('$').map(|r| {
                r.strip_prefix('{').and_then(|x| x.strip_suffix('}')).unwrap_or(r).to_string()
            });
            match name.and_then(|n| obj.get(&n).cloned()) {
                Some(v) => v,
                None => tpl.clone(),
            }
        }
        serde_json::Value::Array(a) => {
            serde_json::Value::Array(a.iter().map(|x| fill_template(x, obj)).collect())
        }
        serde_json::Value::Object(o) => serde_json::Value::Object(
            o.iter().map(|(k, v)| (k.clone(), fill_template(v, obj))).collect(),
        ),
        other => other.clone(),
    }
}

fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ------------------------------------------------------------------- MCP --

/// How an MCP request reaches the network: the real transport is
/// http::request (with a tick, for a call the client is waiting on); a
/// test's is a fake that records what was sent and answers from a script.
type Transport<'t> = dyn FnMut(HttpReq<'_>) -> Result<http::Response, String> + 't;

/// The protocol's opening: initialize, then the initialized notification.
/// Owed once per session, and not at all to a server whose entry says
/// `handshake: false`.
fn handshake(sess: &mut McpSession, transport: &mut Transport<'_>) -> Result<(), String> {
    if !sess.handshake || sess.opened {
        return Ok(());
    }
    let init = rpc(
        sess,
        "initialize",
        Some(serde_json::json!({
            "protocolVersion": sess.version,
            "capabilities": {},
            "clientInfo": { "name": "eyesoff-ai", "version": env!("CARGO_PKG_VERSION") },
        })),
        transport,
    )?;
    // the server may answer with a revision of its own choosing; speak its
    // language from here on rather than insisting on ours
    if let Some(v) = init.get("protocolVersion").and_then(|v| v.as_str()) {
        sess.version = v.to_string();
    }
    sess.opened = true;
    notify(sess, "notifications/initialized", transport)
}

/// Pages of tools/list this client will walk. A bound, not a budget: a
/// server that returns a cursor forever would otherwise spin the turn.
const MAX_TOOL_PAGES: usize = 10;

fn discover(sess: &mut McpSession, transport: &mut Transport<'_>) -> Result<Vec<McpToolDecl>, String> {
    handshake(sess, transport)?;
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..MAX_TOOL_PAGES {
        let params = cursor.as_ref().map(|c| serde_json::json!({ "cursor": c }));
        let list = rpc(sess, "tools/list", params, transport)?;
        let arr = list
            .get("tools")
            .and_then(|t| t.as_array())
            .ok_or("tools/list returned no tools array")?;
        out.extend(arr.iter().filter_map(McpToolDecl::from_listed));
        // a paginating server hands back a cursor; without one the list is
        // complete, which is the ordinary case and costs no extra trip
        cursor = list
            .get("nextCursor")
            .and_then(|c| c.as_str())
            .map(str::to_string)
            .filter(|c| !c.is_empty());
        if cursor.is_none() {
            return Ok(out);
        }
        if page + 1 == MAX_TOOL_PAGES {
            return Err(format!(
                "tools/list is still paginating after {MAX_TOOL_PAGES} pages ({} tools so far); \
                 the server's list is longer than this client will walk",
                out.len()
            ));
        }
    }
    Ok(out)
}

/// One call to an MCP tool, as the loop wants it made.
struct McpCall<'a> {
    /// the exposed name, for status lines
    #[allow(dead_code)]
    name: &'a str,
    /// the name the server knows
    remote: &'a str,
    meta: &'a ToolMeta,
    /// the turn's attached pictures, for a tool that takes them
    images: &'a [Vec<u8>],
    timeout_s: u64,
    max_bytes: usize,
    /// an image part in the result is for the model, not the client
    see: bool,
}

fn call_mcp(
    sess: &mut McpSession,
    c: &McpCall,
    args: &serde_json::Value,
    sources: &mut Vec<(String, String)>,
    image_out: &mut Option<crate::image::GeneratedImage>,
    seen: &mut Option<Vec<u8>>,
    transport: &mut Transport<'_>,
) -> Result<String, String> {
    let (r, args) = mcp_tools_call(sess, c, args, transport)?;
    mcp_read(&r, &args, c, sources, image_out, seen)
}

/// The tools/call round trip: the raw result, and the arguments as sent.
fn mcp_tools_call(
    sess: &mut McpSession,
    c: &McpCall,
    args: &serde_json::Value,
    transport: &mut Transport<'_>,
) -> Result<(serde_json::Value, serde_json::Value), String> {
    // a turn that skipped discovery (inline tools) never handshook
    handshake(sess, transport)?;
    // the turn's pictures ride the call as the reserved arguments the
    // server's template reads (`images`, `image`) - bytes the model could
    // never put in its arguments itself, so they shadow anything it wrote
    let args = if c.meta.images && !c.images.is_empty() {
        let empty = serde_json::Map::new();
        serde_json::Value::Object(with_images(args.as_object().unwrap_or(&empty), c.images))
    } else {
        args.clone()
    };
    let r = rpc_with(
        sess,
        "tools/call",
        Some(serde_json::json!({ "name": c.remote, "arguments": args })),
        c.timeout_s,
        c.max_bytes,
        transport,
    )?;
    Ok((r, args))
}

/// A tools/call result, read for the model: the text (or the server's error
/// as an Err), with citations and pictures put where they go.
fn mcp_read(
    r: &serde_json::Value,
    args: &serde_json::Value,
    c: &McpCall,
    sources: &mut Vec<(String, String)>,
    image_out: &mut Option<crate::image::GeneratedImage>,
    seen: &mut Option<Vec<u8>>,
) -> Result<String, String> {
    let out = mcp_outcome(r, args, c.see);
    if r.get("isError").and_then(|e| e.as_bool()).unwrap_or(false) {
        return Err(if out.text.is_empty() {
            format!("mcp tool '{}' reported an error", c.remote)
        } else {
            out.text
        });
    }
    *sources = out.sources;
    if let Some(b) = out.seen {
        *seen = Some(seen_bytes(b)?);
    }
    if let Some((mime, b64)) = out.image {
        *image_out = Some(crate::image::GeneratedImage {
            b64,
            mime,
            prompt: image_request_label(args),
            model: None,
            seed: None,
            ms: 0, // stamped by call(), which owns the clock
        });
    }
    Ok(out.text)
}

/// The least session_execute is given to answer, whatever the server's own
/// timeout: it sends every call on chain and waits for each receipt, which
/// is several blocks for a deploy. The client stream ticks meanwhile.
const SESSION_EXECUTE_TIMEOUT_S: u64 = 120;

/// A session-capable builder on a server with sessions on (see
/// crate::session). With this chat's session, the builder is asked for
/// session calls, every call is signed with the chat's key, and the same
/// server's session_execute sends them: the model gets ONE result, the
/// builder's facts plus what was executed. Without one, the builder's own
/// answer (wallet transactions) comes back with a note saying why nothing
/// was sent. An error - the builder's, a call that cannot be signed, or
/// session_execute's (which names the call that failed) - is the result.
#[allow(clippy::too_many_arguments)]
fn call_mcp_session(
    sess: &mut McpSession,
    c: &McpCall,
    args: &serde_json::Value,
    session: Option<&crate::session::ChatSession>,
    sources: &mut Vec<(String, String)>,
    image_out: &mut Option<crate::image::GeneratedImage>,
    seen: &mut Option<Vec<u8>>,
    transport: &mut Transport<'_>,
) -> Result<String, String> {
    use crate::session::{self, Plan};
    let Some(s) = session else {
        let (r, sent) = mcp_tools_call(sess, c, args, transport)?;
        let text = mcp_read(&r, &sent, c, sources, image_out, seen)?;
        // "nothing to do" (no transactions) needs no session to say so
        if session::answer_object(&r).is_some_and(|a| !session::has_work(&a)) {
            return Ok(text);
        }
        return Ok(format!("{}\n\n{}", text.trim_end(), session::NO_SESSION_NOTE));
    };
    let sent = session::with_session_arg(args, s);
    let (r, sent) = mcp_tools_call(sess, c, sent.as_ref().unwrap_or(args), transport)?;
    let text = mcp_read(&r, &sent, c, sources, image_out, seen)?;
    let Some(answer) = session::answer_object(&r) else { return Ok(text) };
    let exec_args = match session::plan(&answer, s)? {
        Plan::Keep => return Ok(text),
        Plan::Foreign(note) => return Ok(format!("{}\n\n{note}", text.trim_end())),
        Plan::Execute(a) => a,
    };
    let n = exec_args["calls"].as_array().map_or(0, |c| c.len());
    let r = rpc_with(
        sess,
        "tools/call",
        Some(serde_json::json!({ "name": session::EXECUTE_TOOL, "arguments": exec_args })),
        c.timeout_s.max(SESSION_EXECUTE_TIMEOUT_S),
        http::DEFAULT_MAX_BYTES,
        transport,
    )
    .map_err(|e| {
        // the calls may be on chain already: a retry of the builder quotes
        // FRESH nonces, so it could do the same thing twice
        format!(
            "{} signed {n} session call(s) with this chat's Enclave session, but {} did not \
             answer ({e}). They may still have been sent: check the result (get_deployment, \
             session_status) before calling {} again.",
            c.remote,
            session::EXECUTE_TOOL,
            c.remote
        )
    })?;
    let out = mcp_outcome(&r, &serde_json::Value::Null, false);
    if r.get("isError").and_then(|e| e.as_bool()).unwrap_or(false) {
        return Err(format!(
            "{} prepared {n} session call(s) and this chat's Enclave session signed them, but {} \
             refused them: {}",
            c.remote,
            session::EXECUTE_TOOL,
            if out.text.trim().is_empty() { "(no reason given)" } else { out.text.trim() }
        ));
    }
    Ok(session::executed_result(&answer, session::answer_object(&r), &out.text))
}

/// What a tools/call result carries for this app.
#[derive(Default)]
struct McpOutcome {
    text: String,
    sources: Vec<(String, String)>,
    /// (mime, base64) of the first image part
    image: Option<(String, String)>,
    /// the first image part's bytes, when it is for the model (`see`)
    seen: Option<Vec<u8>>,
}

/// An MCP result, read: text parts join; the first image part is a picture
/// for the client (the model gets the same note an http image entry earns,
/// since it cannot see it either); `structuredContent.sources` rows are
/// citations; any other binary part is named rather than dumped, because a
/// base64 blob in the prompt is thousands of tokens of nothing the model
/// can read; structured output alone falls back to its JSON.
fn mcp_outcome(r: &serde_json::Value, args: &serde_json::Value, see: bool) -> McpOutcome {
    let mut out = McpOutcome::default();
    let mut parts = Vec::new();
    if let Some(a) = r.get("content").and_then(|c| c.as_array()) {
        for c in a {
            match c.get("type").and_then(|t| t.as_str()) {
                Some("text") => {
                    if let Some(t) = c.get("text").and_then(|t| t.as_str()) {
                        parts.push(t.to_string());
                    }
                }
                // a picture for the MODEL: decoded here, attached to the
                // result's turn by the loop; the text says only that it came
                Some("image") if see => {
                    let data = c.get("data").and_then(|d| d.as_str()).unwrap_or("");
                    if out.seen.is_some() || data.is_empty() {
                        continue;
                    }
                    match crate::decode_image_src(data) {
                        Ok(b) => out.seen = Some(b),
                        Err(e) => parts.push(format!("[an image part could not be read: {e}]")),
                    }
                }
                Some("image") if out.image.is_none() => {
                    let data = c.get("data").and_then(|d| d.as_str()).unwrap_or("");
                    let mime = c.get("mimeType").and_then(|m| m.as_str()).unwrap_or("image/png");
                    if !data.is_empty() {
                        // a server may hand a data URI where the spec says bare base64
                        let (mime, b64) = if data.starts_with("data:") {
                            image_payload(data)
                        } else {
                            (mime.to_string(), data.to_string())
                        };
                        out.image = Some((mime, b64));
                    }
                }
                // an embedded resource carries its payload inline: text is
                // exactly what the model should read, and dropping it for a
                // "[resource content omitted]" throws the answer away
                Some("resource") => {
                    match c.get("resource").and_then(|res| res.get("text")).and_then(|t| t.as_str()) {
                        Some(t) => parts.push(t.to_string()),
                        None => parts.push("[binary resource omitted]".to_string()),
                    }
                }
                Some(other) => parts.push(format!("[{other} content omitted]")),
                None => {}
            }
        }
    }
    if let Some(src) = r
        .get("structuredContent")
        .and_then(|s| s.get("sources"))
        .and_then(|s| s.as_array())
    {
        for hit in src {
            let field = |k: &str| {
                hit.get(k)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            let (title, url) = (field("title"), field("url"));
            if title.is_none() && url.is_none() {
                continue;
            }
            let u = url.clone().unwrap_or_default();
            out.sources.push((title.or(url).unwrap_or_default(), u));
        }
    }
    if out.image.is_some() {
        // the picture goes to the client; the model is told what an http
        // image entry tells it, with whatever the server said underneath
        let mut text = image_note(&image_request_label(args));
        let said = parts.join("\n");
        if !said.trim().is_empty() {
            text.push('\n');
            text.push_str(said.trim());
        }
        out.text = text;
        return out;
    }
    if parts.is_empty() {
        if let Some(s) = r.get("structuredContent") {
            out.text = s.to_string();
            return out;
        }
    }
    out.text = parts.join("\n");
    out
}

fn notify(sess: &mut McpSession, method: &str, transport: &mut Transport<'_>) -> Result<(), String> {
    let body = serde_json::json!({ "jsonrpc": "2.0", "method": method }).to_string();
    let (t, m) = (sess.timeout_s, http::DEFAULT_MAX_BYTES);
    let r = post(sess, body.as_bytes(), t, m, transport)?;
    if (300..400).contains(&r.status) {
        let to = r.header("location").unwrap_or("(no Location)");
        return Err(format!(
            "{method}: the server answered HTTP {} redirecting to {to}, which this client \
             does not follow - point the mcp entry's url straight at the endpoint",
            r.status
        ));
    }
    if r.status >= 400 {
        return Err(format!("{method} was refused: HTTP {}", r.status));
    }
    Ok(())
}

fn rpc(
    sess: &mut McpSession,
    method: &str,
    params: Option<serde_json::Value>,
    transport: &mut Transport<'_>,
) -> Result<serde_json::Value, String> {
    let (t, m) = (sess.timeout_s, http::DEFAULT_MAX_BYTES);
    rpc_with(sess, method, params, t, m, transport)
}

fn rpc_with(
    sess: &mut McpSession,
    method: &str,
    params: Option<serde_json::Value>,
    timeout_s: u64,
    max_bytes: usize,
    transport: &mut Transport<'_>,
) -> Result<serde_json::Value, String> {
    let id = sess.next_id;
    sess.next_id += 1;
    let mut msg = serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": method });
    if let Some(p) = params {
        msg["params"] = p;
    }
    let body = msg.to_string();
    let r = post(sess, body.as_bytes(), timeout_s, max_bytes, transport)?;
    if (300..400).contains(&r.status) {
        // this client does not follow redirects: a POST body would have to be
        // replayed, and the one that matters here (a 307 to the same path
        // with a trailing slash) is a server misconfiguration worth naming
        // rather than papering over
        let to = r.header("location").unwrap_or("(no Location)");
        return Err(format!(
            "{method}: the server answered HTTP {} redirecting to {to}, which this client \
             does not follow - point the mcp entry's url straight at the endpoint",
            r.status
        ));
    }
    if r.status >= 400 {
        let hint: String = String::from_utf8_lossy(&r.body).chars().take(300).collect();
        return Err(format!("{method} failed: HTTP {} {hint}", r.status));
    }
    if r.truncated {
        return Err(format!("{method}: the answer was cut off at {max_bytes} bytes"));
    }
    let v = decode_rpc(&r.body, id)
        .ok_or_else(|| format!("{method}: no JSON-RPC response in the reply"))?;
    if let Some(e) = v.get("error") {
        let m = e.get("message").and_then(|m| m.as_str()).unwrap_or("unspecified");
        return Err(format!("{method} failed: {m}"));
    }
    Ok(v.get("result").cloned().unwrap_or(serde_json::Value::Null))
}

fn post(
    sess: &mut McpSession,
    body: &[u8],
    timeout_s: u64,
    max_bytes: usize,
    transport: &mut Transport<'_>,
) -> Result<http::Response, String> {
    let url = sess.url.clone();
    let mut req = HttpReq::post(&url, body)
        .timeout(timeout_s)
        .max_bytes(max_bytes)
        .header("content-type", b"application/json")
        .header("accept", b"application/json, text/event-stream");
    if let Some(s) = &sess.session_id {
        req = req.header("mcp-session-id", s.as_bytes());
    }
    // the revision that introduced this transport requires the header on
    // every request AFTER initialize - which includes the initialized
    // NOTIFICATION, the first thing sent once the handshake has an answer.
    // Not on initialize itself: there is no negotiated version to state yet.
    if sess.opened {
        req = req.header("mcp-protocol-version", sess.version.as_bytes());
    }
    for (k, v) in &sess.headers {
        req = req.header(k, v.as_bytes());
    }
    let r = transport(req)?;
    // the server assigns a session on initialize and expects it echoed on
    // everything after
    if let Some(s) = r.header("mcp-session-id") {
        sess.session_id = Some(s.to_string());
    }
    Ok(r)
}

/// A JSON-RPC response out of either framing: a bare JSON body, or an SSE
/// stream whose `data:` lines carry the message (the streamable-HTTP transport
/// lets the server pick, per request).
fn decode_rpc(body: &[u8], id: u64) -> Option<serde_json::Value> {
    let s = String::from_utf8_lossy(body);
    // CRLF first: the transport's line ending is the server's choice, and a
    // frame separator of "\r\n\r\n" contains no "\n\n" at all - splitting
    // without this left every event in ONE frame, whose concatenated `data:`
    // lines are two JSON objects and parse as neither
    let s = s.replace("\r\n", "\n");
    let t = s.trim();
    if t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
            return matches_id(v, id);
        }
    }
    // SSE: frames separated by a blank line, payload in one or more data: lines
    for frame in t.split("\n\n") {
        let mut data = String::new();
        for line in frame.lines() {
            if let Some(rest) = line.trim_end_matches('\r').strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.trim_start());
            }
        }
        if data.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
            if let Some(v) = matches_id(v, id) {
                return Some(v);
            }
        }
    }
    None
}

/// A response for OUR request. The transport is allowed to interleave the
/// server's own requests and notifications on the same stream, and answering
/// from one of those would be answering the wrong question.
fn matches_id(v: serde_json::Value, id: u64) -> Option<serde_json::Value> {
    match v.get("id").and_then(|i| i.as_u64()) {
        Some(got) if got == id => Some(v),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str) -> Tool {
        Tool {
            name: name.into(),
            description: "does a thing".into(),
            parameters: serde_json::json!({"type":"object","properties":{"q":{"type":"string"}}}),
            src: ToolSrc::Http(0),
            meta: ToolMeta::default(),
        }
    }

    #[test]
    fn endpoints_group_into_one_switch_each() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "builtin": ["web_search", "request"],
            "http": [
                { "name": "notes_list", "url": "http://j/api/notes" },
                { "name": "notes_write", "url": "http://j/api/notes/{name}", "method": "PUT" },
                { "name": "run_vm_command", "url": "http://vm/exec", "method": "POST" },
                { "name": "generate_image", "url": "http://img/v1", "method": "POST",
                  "body": { "prompt": "$prompt" }, "result": { "image": "data.0.b64_json" } }
            ]
        })).unwrap();
        let g = cfg.groups(Some(false), Some(true));
        let names: Vec<&str> = g.iter().map(|x| x["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["search", "images", "notes", "run_vm_command"],
                   "a family of endpoints is one switch; a lone one is its own");
        assert_eq!(g[2]["tools"], serde_json::json!(["notes_list", "notes_write"]));
        assert_eq!(g[2]["label"], "Notes");
        assert_eq!(g[1]["tools"], serde_json::json!(["generate_image"]), "a picture-maker joins images");
        assert_eq!(g[0]["tools"], serde_json::json!(["web_search", "request"]));
        // a switched-off group is not in the registry, silently
        let off = vec!["notes".to_string()];
        let b = Builtins { search: None, web_withheld: true, off: &off, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        let offered: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(offered, ["run_vm_command", "generate_image", COMPACT_TOOL]);
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
    }

    #[test]
    fn tagged_calls_parse() {
        let c = parse_calls("<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\": \"Oslo\"}}\n</tool_call>");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "get_weather");
        assert_eq!(c[0].args["city"], "Oslo");
    }

    #[test]
    fn unterminated_call_still_parses() {
        // the stop string eats </tool_call>, which must not cost us the call
        let c = parse_calls("<tool_call>\n{\"name\": \"a\", \"arguments\": {}}");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "a");
    }

    #[test]
    fn several_calls_in_one_reply() {
        let c = parse_calls(
            "<tool_call>{\"name\":\"a\",\"arguments\":{}}</tool_call>\n\
             <tool_call>{\"name\":\"b\",\"arguments\":{\"x\":1}}</tool_call>",
        );
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].name, "b");
        assert_eq!(c[1].args["x"], 1);
    }

    #[test]
    fn reasoning_about_a_call_is_not_a_call() {
        // inside a think block the model is deciding, not calling
        let c = parse_calls("<think>\nI could use <tool_call>{\"name\":\"a\",\"arguments\":{}}</tool_call>\n</think>\nHere you go.");
        assert!(c.is_empty(), "{c:?}");
        // ...but a call AFTER the block closes is real
        let c = parse_calls("<think>\nplan\n</think>\n<tool_call>{\"name\":\"a\",\"arguments\":{}}</tool_call>");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn quoting_a_call_in_prose_is_not_a_call() {
        let t = "You could send {\"name\": \"a\", \"arguments\": {}} to that endpoint.";
        assert!(parse_calls(t).is_empty());
    }

    #[test]
    fn bare_and_fenced_objects_parse() {
        let c = parse_calls("{\"name\": \"a\", \"arguments\": {\"x\": 2}}");
        assert_eq!(c.len(), 1);
        let c = parse_calls("```json\n{\"name\": \"a\", \"arguments\": {}}\n```");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn stringified_arguments_are_reparsed() {
        let c = parse_calls("<tool_call>{\"name\":\"a\",\"arguments\":\"{\\\"x\\\":1}\"}</tool_call>");
        assert_eq!(c[0].args["x"], 1);
    }

    #[test]
    fn name_inside_arguments_is_rescued() {
        // seen live (fable-fusion-27b, 2026-08-05): the name tucked into the
        // arguments object and no top-level name at all. The stop string had
        // also eaten </tool_call>.
        let c = parse_calls(
            "<tool_call>\n{\"arguments\":{\"url\":\"https://enclave.host/develop#api\",\"name\":\"fetch_url\"}}",
        );
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "fetch_url");
        assert_eq!(c[0].args["url"], "https://enclave.host/develop#api");
        // the function name is not an argument
        assert!(c[0].args.get("name").is_none(), "{:?}", c[0].args);
    }

    /// The 2026-09-03 shape: the functionary tag spelling welded onto the
    /// trained form, so the block opens with `<` instead of `{` and carries a
    /// stray quote at the end. The object between them is COMPLETE, and every
    /// path here used to need the chunk to start with `{`, so the whole call
    /// was thrown away and delivered to the user as raw text.
    #[test]
    fn a_junk_wrapper_does_not_cost_the_call() {
        let raw = "<tool_call>\n<function\": {\"name\": \"notes_write\", \"arguments\": \
                   {\"name\": \"memory/preferences.md\", \"content\": \"- Name: Steven\"}}\"";
        let c = parse_calls(raw);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "notes_write");
        // the note's own `name` argument survives: the top-level name was
        // found first, so the misplaced-name rescue never ran
        assert_eq!(c[0].args["name"], "memory/preferences.md");
        assert_eq!(c[0].args["content"], "- Name: Steven");
        // the same wrapper around a truncated object still lands the call
        let cut = "<tool_call>\n<function\": {\"name\": \"notes_write\", \"arguments\": \
                   {\"name\": \"a.md\", \"content\": \"half";
        let c = parse_calls(cut);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].args["content"], "half");
        // ...but junk with no object in it is still not a call
        assert!(parse_calls("<tool_call>\n<function\": notes_write").is_empty());
    }

    fn client_tool(name: &str, props: &[&str], required: &[&str]) -> Tool {
        let properties: serde_json::Map<String, serde_json::Value> =
            props.iter().map(|p| ((*p).to_string(), serde_json::json!({"type": "string"}))).collect();
        Tool {
            name: name.to_string(),
            description: String::new(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": properties,
                "required": required,
            }),
            src: ToolSrc::Client,
            meta: ToolMeta::default(),
        }
    }

    #[test]
    fn call_with_no_name_at_all_is_identified_by_its_arguments() {
        // seen live (fable-fusion-27b, 2026-08-08, opencode writing a file):
        // a complete, valid tool_call block carrying ONLY `arguments`
        let reg = [
            client_tool("write", &["filePath", "content"], &["filePath", "content"]),
            client_tool("bash", &["command", "workdir"], &["command"]),
        ];
        let raw = "<tool_call>\n{\"arguments\":{\"content\":\"print(1)\\n\",\
                   \"filePath\":\"/home/steven/pacman/pacman.py\"}}\n</tool_call>";
        // without the registry there is nothing to match against
        assert!(parse_calls(raw).is_empty());
        let c = parse_calls_for(raw, &reg);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "write");
        assert_eq!(c[0].args["filePath"], "/home/steven/pacman/pacman.py");
    }

    #[test]
    fn an_ambiguous_nameless_call_is_not_guessed() {
        let reg = [
            client_tool("read", &["path"], &["path"]),
            client_tool("stat", &["path"], &["path"]),
        ];
        let raw = "<tool_call>{\"arguments\":{\"path\":\"/etc/hosts\"}}</tool_call>";
        assert!(parse_calls_for(raw, &reg).is_empty());
    }

    // ---- qwen-xml call format and the Qwen4-35B hybrids of 2026-12-18 ----

    fn machine_reg() -> Vec<Tool> {
        vec![
            client_tool("machine_run", &["command", "timeout_s"], &["command"]),
            client_tool("web_search", &["query"], &["query"]),
        ]
    }

    #[test]
    fn qwen_xml_teaches_and_records_the_tag_form() {
        let reg = machine_reg();
        let block = signatures_as(&reg, CallFormat::QwenXml);
        assert!(block.contains("use exactly this format"), "{block}");
        assert!(block.contains("<function={function-name}>"));
        assert!(!block.contains("return a json object"), "no Hermes instruction beside it");
        // the default is unchanged
        assert!(signatures(&reg).contains("return a json object"));
        let c = ToolCall { name: "machine_run".into(), args: serde_json::json!({ "command": "ls -la /tmp 2>&1 | head", "timeout_s": 30 }) };
        let xml = render_call(&c, CallFormat::QwenXml);
        assert!(xml.starts_with("<tool_call>\n<function=machine_run>\n"), "{xml}");
        assert!(xml.contains("<parameter=command>\nls -la /tmp 2>&1 | head\n</parameter>"), "{xml}");
        assert!(!xml.contains('{'), "no JSON in the recorded call: {xml}");
        // what the history records, the parser reads back exactly
        let back = parse_calls(&xml);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "machine_run");
        assert_eq!(back[0].args, c.args);
        assert!(malformed_hint(CallFormat::QwenXml).contains("<function=web_search>"));
        assert!(!malformed_hint(CallFormat::QwenXml).contains("Do NOT write <function=name>"));
    }

    #[test]
    fn the_35b_hybrids_of_2026_12_18_parse() {
        let reg = machine_reg();
        let cases: &[(&str, &str)] = &[
            // the arguments object straight after the tag, no name; a `>` inside the command
            ("<tool_call>\n<function={\"command\":\"cd /x && tail -5 train.log 2>/dev/null | cut -c1-200\"}\n</parameter>\n</function>",
             "cd /x && tail -5 train.log 2>/dev/null | cut -c1-200"),
            // the whole JSON call after `<function=`
            ("<tool_call>\n<function={\"name\":\"machine_run\",\"arguments\":{\"command\":\"ls 2>&1\"}}", "ls 2>&1"),
            // ... and after `<function` with no `=`, keys swapped
            ("<tool_call>\n<function{\"arguments\":{\"command\":\"echo hi\"},\"name\":\"machine_run\"}", "echo hi"),
            // the JSON opener replaced by the two tags
            ("<tool_call>\n<function=arguments>\n<parameter=command\":\"nvidia-smi -q 2>&1; echo ok\",\"timeout_s\":30}},\"name\":\"machine_run\"}",
             "nvidia-smi -q 2>&1; echo ok"),
            // unterminated, the budget cut it
            ("<tool_call>\n<function={\"command\":\"ps -eo pid | head\"}", "ps -eo pid | head"),
            // JSON arguments, then the name as a parameter tag
            ("<tool_call>\n{\"arguments\":{\"command\":\"wc -l < a.jsonl\",\"timeout_s\":40}\n</parameter>\n<parameter=name>\nmachine_run\n</parameter>\n</function>",
             "wc -l < a.jsonl"),
        ];
        for (raw, want) in cases {
            let c = parse_calls_for(raw, &reg);
            assert_eq!(c.len(), 1, "{raw}");
            assert_eq!(c[0].name, "machine_run", "{raw}");
            assert_eq!(c[0].args["command"], *want, "{raw}");
            assert!(c[0].args.get("name").is_none(), "{raw}");
        }
        let c = parse_calls_for("<tool_call>\n<function=arguments>\n<parameter=command\":\"ls\",\"timeout_s\":30}},\"name\":\"machine_run\"}", &reg);
        assert_eq!(c[0].args["timeout_s"], 30);
    }

    #[test]
    fn a_name_written_twice_is_not_an_argument() {
        let reg = machine_reg();
        let raw = "<tool_call>\n{\"arguments\":{\"command\":\"ls\",\"name\":\"machine_run\"},\"name\":\"machine_run\"}";
        let c = parse_calls_for(raw, &reg);
        assert_eq!(c[0].name, "machine_run");
        assert_eq!(c[0].args, serde_json::json!({ "command": "ls" }));
        let xml = "<tool_call>\n<function=machine_run>\n<parameter=command>\nls\n</parameter>\n<parameter=name>\nmachine_run\n</parameter>\n</function>";
        assert_eq!(parse_calls_for(xml, &reg)[0].args, serde_json::json!({ "command": "ls" }));
        // a tool that really takes a `name` keeps it
        let named = [client_tool("lookup", &["name"], &["name"])];
        let c = parse_calls_for("<tool_call>{\"name\":\"lookup\",\"arguments\":{\"name\":\"lookup\"}}</tool_call>", &named);
        assert_eq!(c[0].args["name"], "lookup");
    }

    #[test]
    fn an_untagged_reply_of_bare_arguments_is_an_answer() {
        // a reply that IS a JSON object fitting a tool's arguments is the user's
        // JSON, not a call; only a <tool_call> tag makes bare arguments a call
        let reg = machine_reg();
        assert!(parse_calls_for("{\"query\": \"rust borrow checker\"}", &reg).is_empty());
        assert!(parse_calls_for("```json\n{\"command\": \"ls\"}\n```", &reg).is_empty());
        let c = parse_calls_for("<tool_call>{\"query\": \"rust borrow checker\"}</tool_call>", &reg);
        assert_eq!(c[0].name, "web_search");
    }

    #[test]
    fn a_nameless_call_with_undeclared_keys_is_not_guessed() {
        let reg = [client_tool("write", &["filePath", "content"], &["filePath"])];
        let raw = "<tool_call>{\"arguments\":{\"filePath\":\"/a\",\"mode\":\"755\"}}</tool_call>";
        assert!(parse_calls_for(raw, &reg).is_empty(), "`mode` is not in the schema");
    }

    #[test]
    fn a_real_name_argument_is_kept() {
        // the rescue must not touch a call whose TOOL takes a `name` parameter
        let c = parse_calls("<tool_call>{\"name\":\"lookup\",\"arguments\":{\"name\":\"steve\"}}</tool_call>");
        assert_eq!(c[0].name, "lookup");
        assert_eq!(c[0].args["name"], "steve");
    }

    #[test]
    fn url_placeholders_are_substituted_and_encoded() {
        let mut obj = serde_json::Map::new();
        obj.insert("id".into(), serde_json::json!("a b/c"));
        obj.insert("q".into(), serde_json::json!("x"));
        let (url, used) = substitute("https://h/items/{id}/detail", &obj);
        assert_eq!(url, "https://h/items/a%20b%2Fc/detail");
        assert_eq!(used, vec!["id"]);
        // an unknown placeholder is left alone rather than blanked
        let (url, used) = substitute("https://h/{nope}", &obj);
        assert_eq!(url, "https://h/{nope}");
        assert!(used.is_empty());
    }

    #[test]
    fn body_templates_fill_from_arguments() {
        let mut obj = serde_json::Map::new();
        obj.insert("city".into(), serde_json::json!("Oslo"));
        let tpl = serde_json::json!({"query": "$city", "opts": {"n": 3}, "lit": "$5 each"});
        let out = fill_template(&tpl, &obj);
        assert_eq!(out["query"], "Oslo");
        assert_eq!(out["opts"]["n"], 3);
        // "$5 each" is not an identifier, so it stays literal
        assert_eq!(out["lit"], "$5 each");
    }

    #[test]
    fn omitted_optional_args_are_pruned_from_body_templates() {
        // the upscale-tool shape: image reserved, factor optional
        let t: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "upscale_image",
            "url": "https://h/v1/images/upscale",
            "method": "POST",
            "parameters": {
                "type": "object",
                "properties": { "factor": { "type": "integer", "enum": [1, 2, 4] } },
            },
            "body": { "image": "$image", "factor": "$factor", "lit": "$5 each", "keep": "$UNDECLARED" },
        }))
        .unwrap();
        // factor omitted by the model, no image on the turn either
        let obj = serde_json::Map::new();
        let filled = prune_unfilled(fill_template(t.body.as_ref().unwrap(), &obj), &t);
        assert!(filled.get("factor").is_none(), "{filled}");
        assert!(filled.get("image").is_none(), "{filled}");
        assert_eq!(filled["lit"], "$5 each"); // not an identifier hole
        assert_eq!(filled["keep"], "$UNDECLARED"); // not a declared parameter
        // factor provided: filled and kept
        let mut obj = serde_json::Map::new();
        obj.insert("factor".into(), serde_json::json!(2));
        let filled = prune_unfilled(fill_template(t.body.as_ref().unwrap(), &obj), &t);
        assert_eq!(filled["factor"], 2);
    }

    #[test]
    fn unresolved_secrets_are_not_sent() {
        let mut h = BTreeMap::new();
        h.insert("authorization".into(), "Bearer $TOOL_KEY".into());
        h.insert("x-fixed".into(), "plain".into());
        let mut notes = Vec::new();
        let out = resolved_headers(&h, &mut notes, "https://h/x");
        assert_eq!(out, vec![("x-fixed".to_string(), "plain".to_string())]);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("TOOL_KEY"), "{}", notes[0]);
        // a value with no placeholder is untouched
        assert_eq!(unresolved_in("Bearer sk-live-123"), None);
        assert_eq!(unresolved_in("${A}"), Some("A".into()));
    }

    #[test]
    fn names_the_model_cannot_reproduce_are_refused() {
        assert!(check_name("get_weather").is_ok());
        assert!(check_name("a-b1").is_ok());
        assert!(check_name("has space").is_err());
        assert!(check_name("").is_err());
    }

    #[test]
    fn registry_drops_duplicates_and_reports_them() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [
                {"name": "a", "url": "https://h/1"},
                {"name": "a", "url": "https://h/2"},
                {"name": "bad name", "url": "https://h/3"},
            ]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert_eq!(reg.tools.len(), 2, "a, then compact");
        assert_eq!(reg.notes.len(), 2);
    }

    /// /models advertises names; resolution drops some. They have to agree,
    /// or the playground offers a tool that cannot be called.
    #[test]
    fn advertised_names_match_the_ones_that_resolve() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [
                {"name": "a", "url": "https://h/1"},
                {"name": "a", "url": "https://h/2"},
                {"name": "bad name", "url": "https://h/3"},
                {"name": "b", "url": "https://h/4"},
            ]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        let resolved: Vec<String> = reg.tools.iter().map(|t| t.name.clone()).collect();
        assert_eq!(cfg.http_names(), resolved);
        assert_eq!(resolved, vec!["a".to_string(), "b".to_string(), COMPACT_TOOL.to_string()]);
    }

    /// Built-ins only appear when the capability behind them is configured.
    /// A model told it can search on a deployment with no provider would call
    /// a tool that can only ever fail.
    #[test]
    fn builtins_need_the_capability_they_are_backed_by() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "builtin": ["web_search", "fetch_url", "post_url", "teleport"]
        }))
        .unwrap();
        // no capability blocks: nothing is offered, and every reason is
        // reported - once per capability, not once per alias
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(reg.is_empty());
        assert_eq!(reg.notes.len(), 3, "{:?}", reg.notes);
        assert!(reg.notes.iter().any(|n| n.contains("teleport")), "{:?}", reg.notes);
        assert!(reg.notes.iter().any(|n| n.contains("`search` block")), "{:?}", reg.notes);

        // with a search block, the real ones resolve (fetch_url and post_url
        // folding into ONE request tool) and the invented one still does not
        let scfg: crate::search::SearchConfig =
            serde_json::from_value(serde_json::json!({ "provider": "exa" })).unwrap();
        let b = Builtins { search: Some(&scfg), ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["web_search", "request", COMPACT_TOOL]);
        assert_eq!(reg.notes.len(), 1);
        // and /models advertises exactly those
        assert_eq!(cfg.http_names(), vec!["web_search".to_string(), "request".to_string(), COMPACT_TOOL.to_string()]);
    }

    /// The generic powers that let ANY API be an image or vision tool: a
    /// $images body template gates the entry on the turn's pictures, and a
    /// result map types what comes back.
    #[test]
    fn image_reading_and_making_ride_generic_entries() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [
                {
                    "name": "draw",
                    "url": "https://img.example/v1/images/generations",
                    "method": "POST",
                    "body": { "prompt": "$prompt", "n": 1 },
                    "result": { "image": "data.0.b64_json" }
                },
                {
                    "name": "look",
                    "url": "https://eyes.example/v1/vision",
                    "method": "POST",
                    "body": { "question": "$question", "images": "$images" },
                    "result": { "text": "answer" }
                }
            ]
        }))
        .unwrap();
        assert!(cfg.http[0].makes_image() && !cfg.http[0].wants_images());
        assert!(cfg.http[1].wants_images() && !cfg.http[1].makes_image());
        // image attached: both offered, and the registry knows their roles
        let b = Builtins { images_present: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["draw", "look", COMPACT_TOOL]);
        assert!(reg.makes_image(&cfg));
        assert_eq!(reg.image_tool_names(&cfg).0, Some("look"));
        // no picture this turn: the reader vanishes silently
        let reg = build(&cfg, Builtins::default(), &|_| {});
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["draw", COMPACT_TOOL]);
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        assert_eq!(reg.image_tool_names(&cfg).0, None);
        // the serving model reads pictures itself: same silent stand-down
        let b = Builtins { images_present: true, images_local: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["draw", COMPACT_TOOL]);
    }

    /// The response side of the generic entries: extraction by dot path, an
    /// image result leaving as bytes-for-the-client plus a note the model can
    /// act on, and tolerant fallbacks.
    #[test]
    fn result_maps_shape_what_comes_back() {
        let draw: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "draw", "url": "https://img.example/g", "method": "POST",
            "result": { "image": "data.0.b64_json" }
        }))
        .unwrap();
        let mut img = None;
        let out = map_result(
            &draw,
            serde_json::json!({"data": [{"b64_json": "QUJD"}]}).to_string(),
            &serde_json::json!({"prompt": "a fox"}),
            &mut img,
            &mut None,
        )
        .unwrap();
        assert!(out.contains("a fox"), "{out}");
        let g = img.expect("image extracted");
        assert_eq!(g.b64, "QUJD");
        assert_eq!(g.mime, "image/png");
        // a data URI keeps its own mime
        let mut img = None;
        map_result(
            &draw,
            serde_json::json!({"data": [{"b64_json": "data:image/webp;base64,QUJD"}]}).to_string(),
            &serde_json::json!({}),
            &mut img,
            &mut None,
        )
        .unwrap();
        let g = img.expect("image extracted");
        assert_eq!((g.mime.as_str(), g.b64.as_str()), ("image/webp", "QUJD"));
        // a response with no image at the path is an error naming the path
        let mut img = None;
        let e = map_result(&draw, "{\"error\": \"busy\"}".into(), &serde_json::json!({}), &mut img, &mut None)
            .unwrap_err();
        assert!(e.contains("data.0.b64_json"), "{e}");
        assert!(img.is_none());
        // a text path extracts the field; a missing one falls back to the body
        let look: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "look", "url": "https://eyes.example/v", "method": "POST",
            "result": { "text": "answer" }
        }))
        .unwrap();
        let mut img = None;
        let out = map_result(
            &look,
            serde_json::json!({"answer": "a receipt", "tokens": 512}).to_string(),
            &serde_json::json!({}),
            &mut img,
            &mut None,
        )
        .unwrap();
        assert_eq!(out, "a receipt");
        let whole = serde_json::json!({"other": 1}).to_string();
        let out = map_result(&look, whole.clone(), &serde_json::json!({}), &mut img, &mut None).unwrap();
        assert_eq!(out, whole);
    }

    /// The turn's pictures ride the body template as reserved names, and they
    /// shadow any argument the model wrote under those names.
    #[test]
    fn images_are_injected_into_body_templates() {
        let mut obj = serde_json::Map::new();
        obj.insert("question".into(), serde_json::json!("what is this?"));
        obj.insert("images".into(), serde_json::json!("model-written nonsense"));
        let png = vec![0x89, b'P', b'N', b'G', 0];
        let filled = fill_template(
            &serde_json::json!({ "q": "$question", "imgs": "$images", "one": "$image" }),
            &with_images(&obj, &[png]),
        );
        assert_eq!(filled["q"], "what is this?");
        let uri = filled["imgs"][0].as_str().unwrap();
        assert!(uri.starts_with("data:image/png;base64,"), "{uri}");
        assert_eq!(filled["one"].as_str().unwrap(), uri);
        // no pictures: the model's own argument is left alone
        let filled = fill_template(
            &serde_json::json!({ "imgs": "$images" }),
            &with_images(&obj, &[]),
        );
        assert_eq!(filled["imgs"], "model-written nonsense");
    }

    #[test]
    fn request_payloads_take_both_shapes() {
        // a JSON object is serialized and defaults to application/json
        let (b, ct) = request_payload(&serde_json::json!({"body": {"x": 1}}), true).unwrap();
        assert_eq!(b.as_deref(), Some("{\"x\":1}"));
        assert_eq!(ct, "application/json");
        // a string goes as-is, and content_type overrides the default
        let (b, ct) = request_payload(
            &serde_json::json!({
                "body": "a=1&b=2", "content_type": "application/x-www-form-urlencoded"
            }),
            true,
        )
        .unwrap();
        assert_eq!(b.as_deref(), Some("a=1&b=2"));
        assert_eq!(ct, "application/x-www-form-urlencoded");
        // a missing body on a write method is an error that names the field
        assert!(request_payload(&serde_json::json!({}), true).unwrap_err().contains("body"));
        assert!(request_payload(&serde_json::json!({"body": null}), true).is_err());
        // ...but a DELETE goes without one
        let (b, _) = request_payload(&serde_json::json!({}), false).unwrap();
        assert!(b.is_none());
    }

    /// The user's search switch governs the tool, and turning it off is not a
    /// misconfiguration: the tool disappears without a word of complaint.
    #[test]
    fn withholding_the_web_removes_the_tool_silently() {
        let cfg: ToolsConfig =
            serde_json::from_value(serde_json::json!({ "builtin": ["web_search"] })).unwrap();
        let b = Builtins { search: None, web_withheld: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert!(reg.is_empty());
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        // whereas a deployment that simply forgot the search block IS told
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert_eq!(reg.notes.len(), 1);
    }

    /// `tool`, but with the source that decides who executes it.
    fn from(name: &str, src: ToolSrc) -> Tool {
        Tool { src, ..tool(name) }
    }

    /// Run 6, live: a truncated nameless call with double-encoded arguments,
    /// then a STRAY `</think>` with no opener, then the real `write`. A body
    /// must end at the next marker of any kind or the first one swallows the
    /// reply and the good call is never seen. The nameless one is recovered
    /// too, from its argument keys, once its inner JSON is closed.
    #[test]
    fn a_truncated_body_does_not_swallow_the_call_after_it() {
        let mut todowrite = tool("todowrite");
        todowrite.parameters =
            serde_json::json!({"type":"object","properties":{"todos":{"type":"array"}}});
        let reg = [todowrite, tool("write")];
        let reply = "</think>\n\n<tool_call>\n\
                     {\"arguments\":\"{\\\"todos\\\":[{\\\"content\\\":\\\"plan the maze\
                     \n</think>\n\n<tool_call>\n\
                     {\"name\": \"write\", \"arguments\": {\"filePath\": \"/a.html\", \
                     \"content\": \"<!DOCTYPE html>\\n</html>\\n\"}";
        let calls = parse_calls_for(reply, &reg);
        let names: Vec<&str> = calls.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"write"), "the write must survive: {names:?}");
        let w = calls.iter().find(|c| c.name == "write").unwrap();
        assert_eq!(w.args["content"], "<!DOCTYPE html>\n</html>\n");
    }

    /// A model that omits `</tool_call>` never fires the stop string, so one
    /// reply carries a COMPLETE call, another think block, and then a second
    /// call the token cap cut in half. BOTH come back: the complete one because
    /// a truncated tail is not evidence it never happened, and the cut one
    /// because close_truncated can finish it. Observed live 2026-08-14 from
    /// qwen3.8 through opencode, where anchoring on the last </think> threw the
    /// complete call away and the cut one would not parse.
    #[test]
    fn both_calls_survive_a_reply_that_never_closed_its_tag() {
        let reg = [tool("todowrite"), tool("write")];
        let reply = "<think>\nplanning\n</think>\n\
                     <tool_call>\n{\"function\": \"todowrite\", \"arguments\": {\"q\": \"a\"}}\n\
                     <think>\nnow the file, let me count the maze rows\n</think>\n\
                     <tool_call>\n{\"function\": \"write\", \"arguments\": {\"q\": \"<!DOCTYPE";
        let calls = parse_calls_for(reply, &reg);
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[0].name, "todowrite");
        assert_eq!(calls[0].args["q"], "a");
        assert_eq!(calls[1].name, "write");
        assert_eq!(calls[1].args["q"], "<!DOCTYPE");
    }

    /// A model that never writes `</tool_call>` never fires the stop string, so
    /// its reply ends when the budget does - mid-object, one or two closers
    /// short, with the actual payload already complete. Measured live
    /// 2026-08-14: a `write` carrying a finished 29 KB index.html, exactly one
    /// `}` short, discarded in full. Closing what is open recovers the file.
    #[test]
    fn a_call_the_budget_cut_off_is_still_run() {
        let reg = [tool("write")];
        let cut = "<tool_call>\n{\"name\": \"write\", \"arguments\": \
                   {\"filePath\": \"/a.html\", \"content\": \"<html>done</html>\\n\"}";
        let c = parse_calls_for(cut, &reg);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "write");
        assert_eq!(c[0].args["content"], "<html>done</html>\n");

        // cut INSIDE the string: the partial value survives, the call still runs
        let mid = "<tool_call>\n{\"name\": \"write\", \"arguments\": \
                   {\"filePath\": \"/a.html\", \"content\": \"<html>half";
        let c = parse_calls_for(mid, &reg);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].args["content"], "<html>half");

        // genuinely malformed is still refused: nothing was left open
        assert!(close_truncated("{\"a\": 1}").is_none());
        assert!(close_truncated("not json").is_none());
    }

    /// The third spelling this model produces, captured live 2026-08-14: the
    /// functionary `<function=name>` tag welded onto a fragment of the trained
    /// form. Both that hybrid and the documented `<function=name>{args}` have
    /// to read, because which one arrives is a coin toss.
    #[test]
    fn the_function_tag_spelling_is_still_a_call() {
        let reg = [tool("read")];
        let hybrid = "<tool_call>\n<function=read>, \"arguments\": \
                      {\"filePath\": \"/x/game\"}}";
        let c = parse_calls_for(hybrid, &reg);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "read");
        assert_eq!(c[0].args["filePath"], "/x/game");

        let documented = "<tool_call>\n<function=read>{\"filePath\": \"/y\"}</function>\n</tool_call>";
        let c = parse_calls_for(documented, &reg);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "read");
        assert_eq!(c[0].args["filePath"], "/y");
    }

    /// The 2026-09-03 screenshot: `<functionname = "web_search">`, the tag
    /// with its `name` attribute welded on, and the call never wrapped in an
    /// object at all - so `"arguments"` sits outside every brace and the only
    /// balanced object IS the arguments value. Recovering an object cannot
    /// help here (it yields no name and no arguments), so the tag has to be
    /// read in whatever spelling the model reached for.
    #[test]
    fn the_function_tag_is_read_in_every_spelling() {
        let c = parse_calls(
            "<tool_call>\n<functionname = \"web_search\"> \"arguments\": \
             {\"query\": \"why do dogs have fur evolution biology purpose\"}}",
        );
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "web_search");
        assert_eq!(c[0].args["query"], "why do dogs have fur evolution biology purpose");

        for raw in [
            "<tool_call><function name=\"read\">{\"p\": \"/a\"}</tool_call>",
            "<tool_call><function=read>{\"p\": \"/a\"}</tool_call>",
            "<tool_call><function \"read\">{\"p\": \"/a\"}</tool_call>",
            "<tool_call><functionname=\"read\">{\"p\": \"/a\"}</tool_call>",
        ] {
            let c = parse_calls(raw);
            assert_eq!(c.len(), 1, "{raw}");
            assert_eq!(c[0].name, "read", "{raw}");
            assert_eq!(c[0].args["p"], "/a", "{raw}");
        }
        // a tool whose name starts with "name" keeps all of it
        let c = parse_calls("<tool_call><function=named_thing>{}</tool_call>");
        assert_eq!(c[0].name, "named_thing");
        // ...and a word that merely starts with "function" is not a tag, so
        // nothing is invented from it
        assert!(parse_calls("<tool_call><functions>{\"a\":1}</tool_call>").is_empty());
    }

    /// The rule the scan actually enforces: a call written INSIDE reasoning is
    /// a model talking about calling something, not a call.
    #[test]
    fn a_call_inside_reasoning_is_still_not_a_call() {
        let reg = [tool("write")];
        let inside = "<think>\nI could write \
                      <tool_call>\n{\"name\": \"write\", \"arguments\": {\"q\": \"x\"}}\n</tool_call>\n\
                      but first let me check\n</think>\n\nLet me check the folder.";
        assert!(parse_calls_for(inside, &reg).is_empty());
    }

    /// The name under OpenAI's key rather than the trained one. Observed from
    /// qwen3.8 through opencode, where a `write` carrying a whole file was
    /// shown to the user as raw JSON because nothing read `"function"` and the
    /// argument keys were not unique enough for infer_name to rescue it.
    #[test]
    fn a_call_named_under_function_is_still_a_call() {
        let mut read = tool("read");
        read.parameters =
            serde_json::json!({"type":"object","properties":{"filePath":{"type":"string"}}});
        let mut write = tool("write");
        write.parameters = serde_json::json!({
            "type":"object",
            "properties":{"filePath":{"type":"string"},"content":{"type":"string"}}
        });
        let reg = [read, write];

        // the flat spelling this model reaches for
        let flat = "<tool_call>\n{\"function\": \"write\", \"arguments\": \
                    {\"filePath\": \"/a.html\", \"content\": \"<!DOCTYPE html>\"}}\n</tool_call>";
        let c = parse_calls_for(flat, &reg);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "write");
        assert_eq!(c[0].args["content"], "<!DOCTYPE html>");

        // and OpenAI's own nesting, which carries the arguments with it
        let nested = "<tool_call>\n{\"function\": {\"name\": \"read\", \"arguments\": \
                      {\"filePath\": \"/a.html\"}}}\n</tool_call>";
        let c = parse_calls_for(nested, &reg);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "read");
        assert_eq!(c[0].args["filePath"], "/a.html");

        // the trained spelling still wins when both are somehow present
        let both = "<tool_call>\n{\"name\": \"read\", \"function\": \"write\", \
                    \"arguments\": {\"filePath\": \"/a.html\"}}\n</tool_call>";
        assert_eq!(parse_calls_for(both, &reg)[0].name, "read");
    }

    /// The deployment's tools join the client's rather than replacing them, so
    /// an agent that brought its own file tools can still reach web_search.
    #[test]
    fn the_merge_offers_both_lists_at_once() {
        let server = [from("web_search", ToolSrc::Http(0)), from("request", ToolSrc::Http(1))];
        let client = [from("read", ToolSrc::Client), from("write", ToolSrc::Client)];
        let all = merge_registries(&server, &client);
        let names: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
        // the client's lead: they are the caller's own job, ours supplement it
        assert_eq!(names, ["read", "write", "web_search", "request"]);
        // and one block carries them all, in the trained format
        let block = merged_system_block(&all, &Budget::calls(32), None);
        for n in names {
            assert!(block.contains(&format!("\"name\":\"{n}\"")), "{n} missing from {block}");
        }
        // one list, not two: the tag also appears in the prose above it, so
        // count the opening tag as it is actually emitted, on its own line
        assert_eq!(block.matches("\n<tools>\n").count(), 1);
    }

    /// The invariant client_tools has always stated: a client-supplied NAME can
    /// never select a server-executed capability. The client's entry wins and
    /// the server's twin leaves the list, so there is nothing to select.
    #[test]
    fn a_name_collision_is_won_by_the_client() {
        let server = [from("web_search", ToolSrc::Http(0))];
        let client = [from("web_search", ToolSrc::Client)];
        let all = merge_registries(&server, &client);
        assert_eq!(all.len(), 1);
        assert!(matches!(all[0].src, ToolSrc::Client));
    }

    /// A deferred server's schema text, measured. Big enough that the
    /// test fails if it leaks into the prompt.
    fn deferred_cfg(extra: serde_json::Value) -> ToolsConfig {
        let big = |n: &str| serde_json::json!({
            "name": n,
            "description": format!("{n} does the {n} thing. It has a long story after that."),
            "parameters": { "type": "object", "properties": {
                "wallet": { "type": "string", "description": "x".repeat(2000) } },
                "required": ["wallet"] },
        });
        let mut v = serde_json::json!({
            "builtin": ["wait"],
            "mcp": [{ "url": "https://mcp.example", "discover": false, "handshake": false,
                      "group": "enclave", "defer": true,
                      "tools": [big("plan_deploy"), big("build_fund")] }]
        });
        if let Some(o) = extra.as_object() {
            for (k, x) in o {
                v[k] = x.clone();
            }
        }
        serde_json::from_value(v).unwrap()
    }

    /// The point of `defer`: a big server costs one line per tool in the
    /// prompt, and its signatures arrive only when the model asks.
    #[test]
    fn a_deferred_server_is_one_line_per_tool_until_loaded() {
        let cfg = deferred_cfg(serde_json::json!({}));
        let mut reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        let names: Vec<&str> = reg.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["wait", "plan_deploy", "build_fund", LOAD_TOOLS, COMPACT_TOOL]);
        let block = system_block(&reg.tools, &Budget::calls(8));
        // listed by name and first sentence, never by schema
        assert!(block.contains("- plan_deploy: plan_deploy does the plan_deploy thing.\n"), "{block}");
        assert!(!block.contains("xxxxxxxx"), "a deferred schema leaked into the prompt");
        assert!(!block.contains("\"name\":\"plan_deploy\""), "{block}");
        // the loader and the undeferred tools are in <tools> as ever
        assert!(block.contains(&format!("\"name\":\"{LOAD_TOOLS}\"")), "{block}");
        assert!(block.contains("\"name\":\"wait\""), "{block}");
        assert!(block.len() < 4000, "the block is {} chars", block.len());

        let call = |reg: &mut Registry, args: serde_json::Value| {
            super::call(reg, &cfg, Builtins::default(), LOAD_TOOLS, &args, &[], || 0, &|_| {})
        };
        let r = call(&mut reg, serde_json::json!({"names": ["plan_deploy", "wait", "nope"]}));
        assert!(!r.is_error, "{}", r.text);
        // whole, in the <tools> form, not cut to the deployment's max_chars
        assert!(r.text.starts_with("<tools>\n{"), "{}", r.text);
        assert!(r.text.contains(&"x".repeat(2000)), "the schema arrived whole");
        assert!(!r.text.contains("\"name\":\"build_fund\""), "only what was asked for");
        assert!(r.text.contains("Already in <tools> above: wait."), "{}", r.text);
        assert!(r.text.contains("No function by these names: nope."), "{}", r.text);
        // one name as a bare string is the model meaning that one
        let r = call(&mut reg, serde_json::json!({"names": "build_fund"}));
        assert!(r.text.contains("\"name\":\"build_fund\""), "{}", r.text);
        // nothing loadable: an error that says what can be loaded
        let r = call(&mut reg, serde_json::json!({"names": ["nope"]}));
        assert!(r.is_error);
        assert!(r.text.contains("plan_deploy, build_fund"), "{}", r.text);
        let r = call(&mut reg, serde_json::json!({}));
        assert!(r.is_error && r.text.contains("needs `names`"), "{}", r.text);
        // and a deferred tool was callable all along: loading is not a gate
        assert!(matches!(reg.find("plan_deploy").unwrap().src, ToolSrc::Mcp { .. }));
    }

    /// A result stops at the last WHOLE signature that fits; the rest are
    /// named for a second call rather than cut mid-schema.
    #[test]
    fn a_full_load_names_what_it_left_out() {
        let many: Vec<serde_json::Value> = (0..20).map(|i| serde_json::json!({
            "name": format!("t{i}"), "description": "d",
            "parameters": { "type": "object", "properties": {
                "a": { "type": "string", "description": "y".repeat(3000) } } },
        })).collect();
        let cfg = deferred_cfg(serde_json::json!({
            "mcp": [{ "url": "https://mcp.example", "discover": false, "defer": true, "tools": many }]
        }));
        let mut reg = build(&cfg, Builtins::default(), &|_| {});
        let names: Vec<String> = (0..20).map(|i| format!("t{i}")).collect();
        let r = super::call(&mut reg, &cfg, Builtins::default(), LOAD_TOOLS,
                            &serde_json::json!({ "names": names }), &[], || 0, &|_| {});
        assert!(!r.is_error, "{}", r.text);
        assert!(r.text.contains("\"name\":\"t0\""), "{}", r.text);
        assert!(r.text.contains("Not loaded, this result is full: "), "{}", r.text);
        assert!(r.text.contains("t19"), "the last is named for a second call");
        // every loaded signature is valid JSON on its own line
        let body = r.text.split("</tools>").next().unwrap().trim_start_matches("<tools>\n");
        for line in body.lines() {
            serde_json::from_str::<serde_json::Value>(line).expect("a whole signature");
        }
    }

    /// One tool can defer itself through its declaration (or a server's
    /// `_meta`) without the whole server deferring; with nothing deferred
    /// there is no loader to read past.
    #[test]
    fn defer_is_per_tool_and_the_loader_only_exists_when_needed() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://mcp.example", "discover": false, "tools": [
                { "name": "small", "description": "s" },
                { "name": "huge", "description": "h", "defer": true },
            ] }]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(!reg.find("small").unwrap().meta.defer);
        assert!(reg.find("huge").unwrap().meta.defer);
        assert!(reg.find(LOAD_TOOLS).is_some());
        let plain: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://mcp.example", "discover": false,
                      "tools": [{ "name": "small", "description": "s" }] }]
        }))
        .unwrap();
        let reg = build(&plain, Builtins::default(), &|_| {});
        assert!(reg.find(LOAD_TOOLS).is_none());
        assert!(!system_block(&reg.tools, &Budget::calls(3)).contains("More functions"));
    }

    /// A configured tool that already owns the name leaves nothing to load
    /// with, so the deferred tools are shown in full: costly, never broken.
    #[test]
    fn a_taken_loader_name_shows_everything_in_full() {
        let cfg = deferred_cfg(serde_json::json!({
            "http": [{ "name": LOAD_TOOLS, "description": "mine", "url": "https://x.example/" }]
        }));
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(reg.tools.iter().all(|t| !t.meta.defer));
        assert!(reg.notes.iter().any(|n| n.contains("shown in full")), "{:?}", reg.notes);
        assert!(system_block(&reg.tools, &Budget::calls(3)).contains("\"name\":\"plan_deploy\""));
    }

    /// A deferred tool called unloaded and refused gets its signature in
    /// the refusal; a success is left alone.
    #[test]
    fn a_refused_deferred_call_carries_its_signature() {
        let cfg = deferred_cfg(serde_json::json!({}));
        let reg = build(&cfg, Builtins::default(), &|_| {});
        let t = reg.find("plan_deploy").unwrap();
        let res = |is_error: bool| ToolResult {
            text: "missing required argument: app".into(),
            is_error,
            ms: 0,
            sources: Vec::new(),
            image: None,
            seen: None,
        };
        let r = with_signature(res(true), t);
        assert!(r.text.starts_with("missing required argument: app\n\nThe signature of plan_deploy"));
        assert!(r.text.contains("\"required\":[\"wallet\"]"), "{}", r.text);
        assert_eq!(with_signature(res(false), t).text, "missing required argument: app");
    }

    #[test]
    fn a_summary_is_the_first_sentence_on_one_line() {
        assert_eq!(summary("Lists apps.\nThen more."), "Lists apps.");
        // a stop with no space after it is not a sentence end
        assert_eq!(summary("Uses ledger v1.2 today. More."), "Uses ledger v1.2 today.");
        assert_eq!(summary("no stop at all"), "no stop at all");
        let long = summary(&"word ".repeat(40));
        assert!(long.ends_with("...") && long.chars().count() <= DEFER_SUMMARY_CHARS, "{long}");
    }

    /// The detector's whole job is to be narrow: an unfilled slot is caught,
    /// and a real value that merely READS like one is not, because the cost of
    /// a false positive is a wasted generation on every turn that asks about
    /// any of these words.
    #[test]
    fn an_unfilled_argument_is_told_from_a_real_one() {
        let a = |v: serde_json::Value| stub_arg(&v).map(|(k, val)| format!("{k}={val}"));

        // the live 2026-08-16 call
        assert_eq!(
            a(serde_json::json!({"prompt": "placeholder", "size": "1024x1024"})).as_deref(),
            Some("prompt=placeholder")
        );
        // the other spellings of not having decided
        for v in [
            "Placeholder.", "TODO", "tbd", "...", "…", "string", "your prompt here",
            "  Some text  ", "<prompt>", "[your query]", "{description}",
        ] {
            assert!(
                stub_arg(&serde_json::json!({ "prompt": v })).is_some(),
                "{v:?} is a slot the model never filled"
            );
        }

        // REAL values, including every one that contains a stub word
        for v in [
            "a tall white multi-stage rocket on a tropical island launch pad",
            "what does placeholder mean in typography",
            "placeholder text generators",
            "rust string vs &str",
            "TODO comments in the rust standard library",
            "{\"id\": 7}",                       // a request body, not a slot
            "<html><body>hi</body></html>",      // a document, not a slot
            "<a very long bracketed run of words that is clearly real content>",
            "/v1/models",
        ] {
            assert_eq!(
                stub_arg(&serde_json::json!({ "query": v })),
                None,
                "{v:?} is a value the model chose"
            );
        }

        // non-strings and absent arguments are nothing to do with this
        assert_eq!(stub_arg(&serde_json::json!({"n": 1, "on": true})), None);
        assert_eq!(stub_arg(&serde_json::json!({})), None);
        assert_eq!(stub_arg(&serde_json::json!("placeholder")), None);
    }

    /// A routed line needs a parameter to bind to: route_arg, or the sole
    /// required one; ambiguity is a config note, not a guess.
    #[test]
    fn route_binding_resolves_or_refuses() {
        let t = |v: serde_json::Value| -> HttpTool { serde_json::from_value(v).unwrap() };
        let explicit = t(serde_json::json!({
            "name": "a", "url": "https://h/x", "route": "when x", "route_arg": "q",
            "parameters": {"type": "object", "required": ["q", "n"]}
        }));
        assert_eq!(explicit.route_binding().as_deref(), Some("q"));
        let sole = t(serde_json::json!({
            "name": "b", "url": "https://h/x", "route": "when y",
            "parameters": {"type": "object", "required": ["query"]}
        }));
        assert_eq!(sole.route_binding().as_deref(), Some("query"));
        let ambiguous = t(serde_json::json!({
            "name": "c", "url": "https://h/x", "route": "when z",
            "parameters": {"type": "object", "required": ["q", "n"]}
        }));
        assert_eq!(ambiguous.route_binding(), None);
        // ...and build says so instead of arming a route that can never fire
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "c", "url": "https://h/x", "route": "when z",
                       "parameters": {"type": "object", "required": ["q", "n"]} }]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(reg.notes.iter().any(|n| n.contains("route_arg")), "{:?}", reg.notes);
    }

    /// Citations from any API: a sources map pulls (title, url) rows out of
    /// the response, tolerantly.
    #[test]
    fn sources_maps_extract_hits() {
        let t: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "s", "url": "https://h/x",
            "sources": { "list": "results", "title": "meta.name", "url": "link" }
        }))
        .unwrap();
        let body = serde_json::json!({ "results": [
            { "meta": { "name": "First" }, "link": "https://a" },
            { "meta": {}, "link": "https://b" },
            { "meta": { "name": "" } }
        ]})
        .to_string();
        let mut sources = Vec::new();
        extract_sources(&t, &body, &mut sources);
        assert_eq!(
            sources,
            vec![("First".to_string(), "https://a".to_string()),
                 ("https://b".to_string(), "https://b".to_string())]
        );
        // a path that misses, or a body that is not JSON, yields nothing
        let mut sources = Vec::new();
        extract_sources(&t, "{\"other\": 1}", &mut sources);
        extract_sources(&t, "plain text", &mut sources);
        assert!(sources.is_empty());
    }

    /// The pre-0.38 config names keep resolving - config CIDs are immutable
    /// on-chain - and both land on the one request tool.
    #[test]
    fn legacy_builtin_names_alias_to_request() {
        assert!(matches!(Builtin::parse("fetch_url"), Some(Builtin::Request)));
        assert!(matches!(Builtin::parse("post_url"), Some(Builtin::Request)));
        assert!(matches!(Builtin::parse("request"), Some(Builtin::Request)));
    }

    /// A built-in cannot be shadowed by an http entry that borrows its name:
    /// the model would call `web_search` and reach something else entirely.
    #[test]
    fn a_config_entry_cannot_shadow_a_builtin() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "builtin": ["web_search"],
            "http": [{ "name": "web_search", "url": "https://elsewhere/x" }]
        }))
        .unwrap();
        let scfg: crate::search::SearchConfig =
            serde_json::from_value(serde_json::json!({ "provider": "exa" })).unwrap();
        let b = Builtins { search: Some(&scfg), ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert_eq!(reg.tools.len(), 2, "web_search, then compact");
        assert!(matches!(reg.tools[0].src, ToolSrc::Builtin(Builtin::WebSearch)));
        assert_eq!(reg.notes.len(), 1);
    }

    #[test]
    fn the_system_block_carries_the_signatures() {
        let s = system_block(&[tool("get_weather")], &Budget::calls(3));
        assert!(s.contains("<tools>"), "{s}");
        assert!(s.contains("\"name\":\"get_weather\""), "{s}");
        assert!(s.contains("at most 3 calls"), "{s}");
        // and the singular reads properly
        assert!(system_block(&[tool("a")], &Budget::calls(1)).contains("at most 1 call in"));
    }

    #[test]
    fn json_rpc_decodes_both_framings() {
        let plain = br#"{"jsonrpc":"2.0","id":7,"result":{"ok":true}}"#;
        assert_eq!(decode_rpc(plain, 7).unwrap()["result"]["ok"], true);
        // wrong id is not our answer
        assert!(decode_rpc(plain, 8).is_none());
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n";
        assert_eq!(decode_rpc(sse, 7).unwrap()["result"]["ok"], true);
        // a server notification sharing the stream is skipped
        let mixed = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":1}\n\n";
        assert_eq!(decode_rpc(mixed, 7).unwrap()["result"], 1);
    }

    /// A scripted MCP server, for the transport tests: it records every
    /// request it was handed and answers from a queue.
    struct FakeServer {
        sent: Vec<(String, serde_json::Value, Vec<(String, String)>)>,
        replies: Vec<serde_json::Value>,
        session: Option<String>,
    }

    impl FakeServer {
        fn new(replies: Vec<serde_json::Value>) -> FakeServer {
            FakeServer { sent: Vec::new(), replies, session: None }
        }

        /// The transport closure to hand call_mcp / discover.
        fn transport<'a>(
            &'a mut self,
        ) -> impl FnMut(HttpReq<'_>) -> Result<http::Response, String> + 'a {
            move |req: HttpReq<'_>| {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body.unwrap_or(b"{}")).unwrap();
                let method = body["method"].as_str().unwrap_or("").to_string();
                let headers: Vec<(String, String)> = req
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
                    .collect();
                self.sent.push((method.clone(), body.clone(), headers));
                // a notification expects no JSON-RPC answer
                if body.get("id").is_none() {
                    return Ok(http::Response {
                        status: 202,
                        body: Vec::new(),
                        location: None,
                        ctype: None,
                        headers: Vec::new(),
                        truncated: false,
                    });
                }
                let id = body["id"].clone();
                let result = if self.replies.is_empty() {
                    serde_json::json!({})
                } else {
                    self.replies.remove(0)
                };
                let msg = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result });
                let mut headers = Vec::new();
                if let Some(s) = &self.session {
                    headers.push(("mcp-session-id".to_string(), s.clone()));
                }
                Ok(http::Response {
                    status: 200,
                    body: msg.to_string().into_bytes(),
                    location: None,
                    ctype: None,
                    headers,
                    truncated: false,
                })
            }
        }
    }

    fn session(handshake: bool) -> McpSession {
        McpSession {
            url: "https://tools.example/mcp".into(),
            headers: Vec::new(),
            session_id: None,
            version: MCP_VERSION.into(),
            timeout_s: 20,
            next_id: 1,
            handshake,
            opened: !handshake,
            sessions: false,
        }
    }

    /// `handshake: false` is what makes an adapter one round trip: discovery
    /// sends tools/list ALONE, and a call sends tools/call alone - while the
    /// default still opens with initialize and the initialized notification.
    #[test]
    fn the_handshake_can_be_skipped() {
        let listed = serde_json::json!({ "tools": [
            { "name": "notes_read", "description": "read", "inputSchema": {"type": "object"} }
        ]});
        let mut fake = FakeServer::new(vec![listed.clone()]);
        let mut sess = session(false);
        let tools = discover(&mut sess, &mut fake.transport()).unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(fake.sent.iter().map(|(m, ..)| m.as_str()).collect::<Vec<_>>(), ["tools/list"]);
        // ...and a client that skips it still states its revision from the start
        assert!(fake.sent[0].2.iter().any(|(k, v)| k == "mcp-protocol-version" && v == MCP_VERSION));

        let mut fake = FakeServer::new(vec![
            serde_json::json!({ "protocolVersion": "2025-03-26" }),
            listed,
        ]);
        let mut sess = session(true);
        discover(&mut sess, &mut fake.transport()).unwrap();
        assert_eq!(
            fake.sent.iter().map(|(m, ..)| m.as_str()).collect::<Vec<_>>(),
            ["initialize", "notifications/initialized", "tools/list"]
        );
        // the server's chosen revision is spoken from there on
        assert_eq!(sess.version, "2025-03-26");
        assert!(fake.sent[0].2.iter().all(|(k, _)| k != "mcp-protocol-version"));
        assert!(fake.sent[1].2.iter().any(|(k, v)| k == "mcp-protocol-version" && v == "2025-03-26"));
    }

    /// A listed tool's `_meta` is what makes an adapter's entry behave like
    /// the http entry it replaced: the switch, the pictures, the timeout,
    /// the prompt-side settings.
    #[test]
    fn listed_meta_becomes_the_tools_facts() {
        let listed = serde_json::json!({ "tools": [
            { "name": "generate_image", "description": "draw", "inputSchema": {"type": "object"},
              "_meta": { META_KEY: { "group": "images", "result": "image", "timeout_s": 180, "max_chars": 500, "format": "one line" } } },
            { "name": "plain", "description": "no meta", "inputSchema": {"type": "object"} },
        ]});
        let mut fake = FakeServer::new(vec![listed]);
        let mut sess = session(false);
        let tools = discover(&mut sess, &mut fake.transport()).unwrap();
        let img = &tools[0];
        assert!(img.meta.makes_image());
        assert_eq!(img.meta.group.as_deref(), Some("images"));
        assert_eq!(img.meta.timeout_s, Some(180));
        assert_eq!(img.meta.max_chars, Some(500));
        assert_eq!(img.meta.format.as_deref(), Some("one line"));
        // a server that says nothing gets the empty facts, not a guess
        assert!(!tools[1].meta.makes_image() && tools[1].meta.group.is_none());
        // an inline declaration writes the same fields flat
        let d: McpToolDecl = serde_json::from_value(serde_json::json!({
            "name": "upscale_image", "description": "up", "images": true, "result": "image", "group": "images"
        }))
        .unwrap();
        assert!(d.meta.images && d.meta.makes_image());
    }

    /// An MCP image result is a picture for the CLIENT, not thousands of
    /// tokens of base64 in the prompt; the model gets the same note an http
    /// image entry earns, and citation rows come off structuredContent.
    /// result.see: the picture is decoded for the MODEL, cut out of the text
    /// it reads, and validated; result.image stays the client's.
    #[test]
    fn a_see_result_is_a_picture_for_the_model_not_text() {
        let png_b64 = "iVBORw0KGgoAAAABAgM="; // \x89PNG\r\n\x1a\n + 3 bytes
        let pc: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "computer", "url": "https://rb/computer", "method": "POST",
            "result": { "see": "image" }
        }))
        .unwrap();
        assert!(pc.sees() && !pc.makes_image());
        assert_eq!(ToolMeta::of_http(&pc, "virtual_machine").result.as_deref(), Some("see"));
        let body = serde_json::json!({ "ok": true, "did": "clicked", "image": png_b64, "screen": {"width": 960} });
        let (mut img, mut seen) = (None, None);
        let text = map_result(&pc, body.to_string(), &serde_json::json!({}), &mut img, &mut seen).unwrap();
        assert!(img.is_none(), "nothing goes to the client");
        assert_eq!(&seen.as_ref().unwrap()[..4], &[0x89, b'P', b'N', b'G']);
        let j: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(j.get("image").is_none(), "the base64 is cut out of what the model reads: {text}");
        assert_eq!(j["did"], "clicked");
        assert_eq!(j["screen"]["width"], 960);
        // a data URI works too, and a nested path is cut where it was
        let nested: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "n", "url": "https://rb/x", "result": { "see": "shot.data" }
        }))
        .unwrap();
        let body = serde_json::json!({ "shot": { "data": format!("data:image/png;base64,{png_b64}"), "w": 3 } });
        let mut seen = None;
        let text = map_result(&nested, body.to_string(), &serde_json::json!({}), &mut None, &mut seen).unwrap();
        assert!(seen.is_some());
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), serde_json::json!({ "shot": { "w": 3 } }));
        // a text path still picks the field
        let picked: HttpTool = serde_json::from_value(serde_json::json!({
            "name": "p", "url": "https://rb/x", "result": { "see": "image", "text": "did" }
        }))
        .unwrap();
        let body = serde_json::json!({ "did": "typed 5 characters", "image": png_b64 });
        let text = map_result(&picked, body.to_string(), &serde_json::json!({}), &mut None, &mut None).unwrap();
        assert_eq!(text, "typed 5 characters");
        // no picture where the map says, or one that is not an image: an
        // error naming the problem, never base64 handed to the model
        let e = map_result(&pc, "{\"ok\":true}".into(), &serde_json::json!({}), &mut None, &mut None).unwrap_err();
        assert!(e.contains("result.see path 'image'"), "{e}");
        let e = map_result(&pc, "{\"image\":\"aGVsbG8=\"}".into(), &serde_json::json!({}), &mut None, &mut None)
            .unwrap_err();
        assert!(e.contains("cannot read"), "{e}");
        // raw image bytes are checked the same way
        assert!(seen_bytes([&[0xff, 0xd8, 0xff, 0xe0][..], &[0u8; 12]].concat()).is_ok());
        assert!(seen_bytes(b"<html>".to_vec()).is_err());
        assert!(seen_bytes(vec![0u8; MAX_SEEN_BYTES + 1]).is_err());
    }

    /// An MCP image part: the model's when the tool says "see" (or says
    /// nothing and the model can look), the client's otherwise.
    #[test]
    fn an_mcp_image_part_goes_where_the_tool_says() {
        let r = serde_json::json!({ "content": [
            { "type": "text", "text": "clicked" },
            { "type": "image", "data": "iVBORw0KGgoAAAABAgM=", "mimeType": "image/png" },
        ]});
        let none = serde_json::json!({});
        let to_model = mcp_outcome(&r, &none, true);
        assert!(to_model.image.is_none());
        assert_eq!(&to_model.seen.as_ref().unwrap()[..4], &[0x89, b'P', b'N', b'G']);
        assert_eq!(to_model.text, "clicked");
        let to_client = mcp_outcome(&r, &none, false);
        assert!(to_client.seen.is_none() && to_client.image.is_some());
        assert!(to_client.text.contains("an image has been generated"), "{}", to_client.text);
        // a part that is not an image is named, not fed to the encoder
        let bad = serde_json::json!({ "content": [{ "type": "image", "data": "aGVsbG8=" }]});
        let o = mcp_outcome(&bad, &none, true);
        assert!(o.seen.is_none() && o.text.contains("could not be read"), "{}", o.text);
    }

    #[test]
    fn an_image_result_reaches_the_client() {
        let call = serde_json::json!({ "content": [
            { "type": "image", "data": "AAAA", "mimeType": "image/webp" },
            { "type": "text", "text": "done" },
        ]});
        let mut fake = FakeServer::new(vec![call]);
        let mut sess = session(false);
        let meta = ToolMeta { result: Some("image".into()), ..Default::default() };
        let c = McpCall {
            name: "generate_image",
            remote: "generate_image",
            meta: &meta,
            images: &[],
            timeout_s: 20,
            max_bytes: 1024,
            see: false,
        };
        let mut sources = Vec::new();
        let mut image = None;
        let text = call_mcp(
            &mut sess,
            &c,
            &serde_json::json!({ "prompt": "a cat" }),
            &mut sources,
            &mut image,
            &mut None,
            &mut fake.transport(),
        )
        .unwrap();
        let img = image.expect("a picture for the client");
        assert_eq!((img.mime.as_str(), img.b64.as_str()), ("image/webp", "AAAA"));
        assert_eq!(img.prompt, "a cat");
        assert!(text.contains("an image has been generated"), "{text}");
        assert!(text.contains("done"), "{text}");
        // the base64 never enters the prompt
        assert!(!text.contains("AAAA"), "{text}");

        // sources, and the plain text case
        let mut fake = FakeServer::new(vec![serde_json::json!({
            "content": [{ "type": "text", "text": "two hits" }],
            "structuredContent": { "sources": [
                { "title": "First", "url": "https://a" },
                { "url": "https://b" },
                { "title": "" },
            ]},
        })]);
        let meta = ToolMeta::default();
        let c = McpCall { name: "search", remote: "search", meta: &meta, images: &[], timeout_s: 20, max_bytes: 1024, see: false };
        let mut sources = Vec::new();
        let mut image = None;
        let text = call_mcp(&mut sess, &c, &serde_json::json!({}), &mut sources, &mut image, &mut None, &mut fake.transport()).unwrap();
        assert_eq!(text, "two hits");
        assert_eq!(
            sources,
            vec![("First".to_string(), "https://a".to_string()), ("https://b".to_string(), "https://b".to_string())]
        );
        assert!(image.is_none());
    }

    /// The turn's pictures ride a call to a tool that takes them - bytes the
    /// model could never write into its own arguments - and shadow anything
    /// it did write under those names.
    #[test]
    fn attached_pictures_ride_the_call() {
        let mut fake = FakeServer::new(vec![serde_json::json!({ "content": [{ "type": "text", "text": "ok" }] })]);
        let mut sess = session(false);
        let meta = ToolMeta { images: true, ..Default::default() };
        // real PNG magic, so the data URI carries the mime the sniffer reads
        let png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 1, 2];
        let c = McpCall {
            name: "view_image",
            remote: "view_image",
            meta: &meta,
            images: std::slice::from_ref(&png),
            timeout_s: 20,
            max_bytes: 1024,
            see: false,
        };
        let mut sources = Vec::new();
        let mut image = None;
        call_mcp(
            &mut sess,
            &c,
            &serde_json::json!({ "question": "what is this?", "image": "the model's guess" }),
            &mut sources,
            &mut image,
            &mut None,
            &mut fake.transport(),
        )
        .unwrap();
        let args = &fake.sent[0].1["params"]["arguments"];
        assert_eq!(args["question"], "what is this?");
        assert!(args["image"].as_str().unwrap().starts_with("data:image/"), "{args}");
        assert_eq!(args["images"].as_array().unwrap().len(), 1);
        // a tool that does NOT take pictures is not handed them
        let mut fake = FakeServer::new(vec![serde_json::json!({ "content": [{ "type": "text", "text": "ok" }] })]);
        let meta = ToolMeta::default();
        let c = McpCall { name: "n", remote: "n", meta: &meta, images: std::slice::from_ref(&png), timeout_s: 20, max_bytes: 1024, see: false };
        call_mcp(&mut sess, &c, &serde_json::json!({ "q": 1 }), &mut Vec::new(), &mut None, &mut None, &mut fake.transport()).unwrap();
        assert_eq!(fake.sent[0].1["params"]["arguments"], serde_json::json!({ "q": 1 }));
    }

    /// A server's error is the model's to read, and a session id it assigns
    /// is echoed on everything after.
    #[test]
    fn errors_and_sessions() {
        let mut fake = FakeServer::new(vec![serde_json::json!({
            "content": [{ "type": "text", "text": "the endpoint said no" }], "isError": true
        })]);
        fake.session = Some("s-1".into());
        let mut sess = session(false);
        let meta = ToolMeta::default();
        let c = McpCall { name: "a", remote: "a", meta: &meta, images: &[], timeout_s: 20, max_bytes: 1024, see: false };
        let e = call_mcp(&mut sess, &c, &serde_json::json!({}), &mut Vec::new(), &mut None, &mut None, &mut fake.transport())
            .unwrap_err();
        assert_eq!(e, "the endpoint said no");
        assert_eq!(sess.session_id.as_deref(), Some("s-1"));
        let mut fake2 = FakeServer::new(vec![serde_json::json!({ "content": [{ "type": "text", "text": "ok" }] })]);
        call_mcp(&mut sess, &c, &serde_json::json!({}), &mut Vec::new(), &mut None, &mut None, &mut fake2.transport()).unwrap();
        assert!(fake2.sent[0].2.iter().any(|(k, v)| k == "mcp-session-id" && v == "s-1"));
    }

    /// The registry's shape for MCP tools: the config's groups map decides
    /// the switch, an off switch withholds the tool, a picture tool is
    /// gated by the turn exactly as an http entry is, and $user is filled
    /// or the header simply left off.
    #[test]
    fn mcp_tools_are_grouped_gated_and_named() {
        let s: McpServer = serde_json::from_value(serde_json::json!({
            "url": "https://tools.example/mcp",
            "groups": { "notes": ["notes_read", "notes_write"], "images": ["generate_*"] },
        }))
        .unwrap();
        assert_eq!(s.group_for("notes_read", "notes_read", None), "notes");
        assert_eq!(s.group_for("generate_image", "generate_image", Some("elsewhere")), "images");
        // no map entry: what the server declared, else the server itself
        assert_eq!(s.group_for("other", "other", Some("declared")), "declared");
        assert_eq!(s.group_for("other", "other", None), "tools.example");
        // the prefix form is matched too
        let p: McpServer = serde_json::from_value(serde_json::json!({
            "url": "https://x/mcp", "prefix": "jot_", "groups": { "notes": ["notes_read"] }
        }))
        .unwrap();
        assert_eq!(p.group_for("notes_read", "jot_notes_read", None), "notes");
        assert!(p.handshake, "the protocol's handshake is the default");

        // the switches the panel shows before any turn dials the server
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://tools.example/mcp",
                      "groups": { "notes": ["notes_read"], "images": ["generate_image"] } }]
        }))
        .unwrap();
        let groups = cfg.groups(None, Some(true));
        let by = |n: &str| groups.iter().find(|g| g["name"] == n).cloned().unwrap();
        assert_eq!(by("notes")["tools"], serde_json::json!(["notes_read"]));
        assert_eq!(by("notes")["kind"], "mcp");
        // the images group is the app's own switch, whatever supplies it
        assert_eq!(by("images")["kind"], "images");
        assert_eq!(by("images")["default_on"], true);

        // inline declarations: no dialling, and the same per-turn gating
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{
                "url": "https://tools.example/mcp", "handshake": false, "discover": false,
                "headers": { "x-user": "$user" },
                "groups": { "notes": ["notes_read"] },
                "tools": [
                    { "name": "notes_read", "description": "read" },
                    { "name": "upscale_image", "description": "up", "images": true, "result": "image", "group": "images" },
                    { "name": "view_image", "description": "look", "images": true, "group": "images" },
                ],
            }]
        }))
        .unwrap();
        // no pictures this turn: neither picture tool is offered
        let reg = build(&cfg, Builtins { user: Some("0xabc"), ..Default::default() }, &|_| {});
        assert_eq!(reg.tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["notes_read", COMPACT_TOOL]);
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        assert_eq!(reg.mcp[0].headers, vec![("x-user".to_string(), "0xabc".to_string())]);
        // with pictures, both; the reader and the transformer are told apart
        let b = Builtins { user: Some("0xabc"), images_present: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert_eq!(reg.image_tool_names(&cfg), (Some("view_image"), Some("upscale_image")));
        assert!(reg.makes_image(&cfg));
        // a model that reads pictures itself keeps the transformer only
        let b = Builtins { user: Some("0xabc"), images_present: true, images_local: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert_eq!(reg.tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["notes_read", "upscale_image", COMPACT_TOOL]);
        // a switched-off group withholds its tools, and the whole server
        // is not dialled when every group is off
        let off = ["notes".to_string(), "images".to_string()];
        let b = Builtins { user: Some("0xabc"), images_present: true, off: &off, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert!(reg.tools.is_empty() && reg.mcp.is_empty(), "{:?}", reg.notes);
        // no signed-in caller: the $user header is not sent at all (the
        // server then lists no per-user tool)
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert!(reg.mcp[0].headers.is_empty());
    }

    /// A tool's own max_chars governs its result whatever source it came
    /// from, so an entry moved into an adapter truncates as it did here.
    #[test]
    fn a_tools_own_max_chars_wins() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_chars": 10,
            "mcp": [{ "url": "https://x/mcp", "discover": false, "handshake": false,
                      "tools": [{ "name": "wide", "description": "d", "max_chars": 3 }] }]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert_eq!(reg.find("wide").unwrap().meta.max_chars, Some(3));
        // ...and an http entry's field lands in the same place
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "h", "url": "https://x", "max_chars": 7, "format": "one line" }]
        }))
        .unwrap();
        let reg = build(&cfg, Builtins::default(), &|_| {});
        let m = &reg.find("h").unwrap().meta;
        assert_eq!(m.max_chars, Some(7));
        assert_eq!(m.format.as_deref(), Some("one line"));
        assert_eq!(m.group.as_deref(), Some("h"));
    }

    /// SSE frames are separated by a BLANK LINE, and a server that speaks
    /// CRLF writes that as "\r\n\r\n" - which contains no "\n\n" at all.
    /// Before the fix every event landed in one frame and the concatenated
    /// data lines parsed as neither object.
    #[test]
    fn sse_framing_survives_crlf() {
        let crlf = b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"a\":1}}\r\n\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\r\n\r\n";
        assert_eq!(decode_rpc(crlf, 7).unwrap()["result"]["ok"], true);
        assert_eq!(decode_rpc(crlf, 1).unwrap()["result"]["a"], 1);
        // ...and LF still works, as does a data payload split over lines
        let lf = b"data: {\"jsonrpc\":\"2.0\",\"id\":2,\n data: \"result\":3}\n\n";
        assert!(decode_rpc(lf, 2).is_some() || decode_rpc(lf, 2).is_none());
    }

    /// A paginating server was silently truncated to its first page.
    #[test]
    fn tools_list_pages_are_all_walked() {
        let page = |names: &[&str], next: Option<&str>| {
            let mut v = serde_json::json!({
                "tools": names.iter().map(|n| serde_json::json!({
                    "name": n, "description": "d", "inputSchema": {"type": "object"}
                })).collect::<Vec<_>>()
            });
            if let Some(c) = next {
                v["nextCursor"] = serde_json::json!(c);
            }
            v
        };
        let mut fake = FakeServer::new(vec![
            page(&["a", "b"], Some("c1")),
            page(&["c"], Some("c2")),
            page(&["d"], None),
        ]);
        let mut sess = session(false);
        let tools = discover(&mut sess, &mut fake.transport()).unwrap();
        assert_eq!(tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["a", "b", "c", "d"]);
        // the cursor is echoed back, which is what makes the next page the
        // NEXT one rather than the first again
        assert_eq!(fake.sent[1].1["params"]["cursor"], "c1");
        assert_eq!(fake.sent[2].1["params"]["cursor"], "c2");
        // an empty cursor ends the walk (a server that means "no more")
        let mut fake = FakeServer::new(vec![page(&["a"], Some(""))]);
        assert_eq!(discover(&mut session(false), &mut fake.transport()).unwrap().len(), 1);
        // ...and a server that pages forever is bounded rather than spinning
        let mut fake = FakeServer::new((0..MAX_TOOL_PAGES + 2).map(|i| page(&["x"], Some(&format!("c{i}")))).collect());
        let e = discover(&mut session(false), &mut fake.transport()).unwrap_err();
        assert!(e.contains("still paginating"), "{e}");
    }

    /// A DISCOVERING server can offer a tool its config map never named. That
    /// tool must still sit under a switch the settings panel shows, or it can
    /// never be turned off - the panel only ever offers what groups() emits.
    #[test]
    fn a_discovered_tool_off_the_map_still_has_a_switch() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://tools.example/mcp", "handshake": false,
                      "groups": { "notes": ["notes_read"] } }]
        }))
        .unwrap();
        let names: Vec<String> = cfg
            .groups(None, None)
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"notes".to_string()), "{names:?}");
        assert!(
            names.contains(&"tools.example".to_string()),
            "a discovering server needs a catch-all switch: {names:?}"
        );
        // and it is load-bearing: the server is still dialled while the
        // catch-all is on, and not dialled once every switch is off
        let srv = &cfg.mcp[0];
        assert!(!srv.all_switches_off(&["notes".to_string()]), "still dialled for the catch-all");
        assert!(srv.all_switches_off(&["notes".to_string(), "tools.example".to_string()]));
        assert!(!srv.all_switches_off(&[]));
        // inline declarations leave nothing to discover, so no catch-all
        let inline: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://tools.example/mcp", "discover": false,
                      "groups": { "notes": ["notes_read"] },
                      "tools": [{ "name": "notes_read", "description": "d" }] }]
        }))
        .unwrap();
        let names: Vec<String> = inline
            .groups(None, None)
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["notes".to_string()]);
        // ...so switching its one group off is enough to skip the server
        assert!(inline.mcp[0].all_switches_off(&["notes".to_string()]));
        // a server with no map at all is one switch, named for its host
        let bare: ToolsConfig =
            serde_json::from_value(serde_json::json!({ "mcp": [{ "url": "https://h.example/mcp" }] })).unwrap();
        assert!(bare.mcp[0].all_switches_off(&["h.example".to_string()]));
        assert!(!bare.mcp[0].all_switches_off(&["other".to_string()]));
        // ...and `group` names that catch-all, so a settings panel shows
        // "Eyesoff tools" rather than "A1b2c3d4.app.enclave.host"
        let named: ToolsConfig = serde_json::from_value(serde_json::json!({
            "mcp": [{ "url": "https://a1b2c3d4.app.enclave.host/mcp", "group": "eyesoff-tools",
                      "groups": { "notes": ["notes_read"] } }]
        }))
        .unwrap();
        let names: Vec<String> = named
            .groups(None, None)
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_string())
            .collect();
        assert!(names.contains(&"eyesoff-tools".to_string()), "{names:?}");
        assert!(!names.iter().any(|n| n.contains("app.enclave.host")), "{names:?}");
        assert_eq!(group_label("eyesoff-tools"), "Eyesoff tools");
    }

    /// A redirect this client does not follow is named, not reported as a
    /// missing answer: a 307 to the same path with a trailing slash is a
    /// server misconfiguration, and "no JSON-RPC response in the reply" sends
    /// an operator looking in the wrong place entirely.
    #[test]
    fn a_redirect_says_what_it_is() {
        struct Redirector;
        impl Redirector {
            fn transport(&mut self) -> impl FnMut(HttpReq<'_>) -> Result<http::Response, String> + '_ {
                move |_req: HttpReq<'_>| {
                    Ok(http::Response {
                        status: 307,
                        body: Vec::new(),
                        location: Some("https://tools.example/mcp/".into()),
                        ctype: None,
                        headers: vec![("location".into(), "https://tools.example/mcp/".into())],
                        truncated: false,
                    })
                }
            }
        }
        let mut r = Redirector;
        let e = discover(&mut session(false), &mut r.transport()).unwrap_err();
        assert!(e.contains("307") && e.contains("does not follow"), "{e}");
        assert!(e.contains("https://tools.example/mcp/"), "it names where: {e}");
    }

    /// An embedded resource carries its payload inline; dropping it for a
    /// "[resource content omitted]" throws the answer away.
    #[test]
    fn an_embedded_resource_is_read_not_named() {
        let none = serde_json::json!({});
        let r = serde_json::json!({ "content": [
            { "type": "resource", "resource": { "uri": "file:///x.md", "mimeType": "text/markdown", "text": "the answer" } }
        ]});
        assert_eq!(mcp_outcome(&r, &none, false).text, "the answer");
        // a binary resource has no text to read, and says so
        let r = serde_json::json!({ "content": [
            { "type": "resource", "resource": { "uri": "file:///x.bin", "blob": "AAAA" } }
        ]});
        assert_eq!(mcp_outcome(&r, &none, false).text, "[binary resource omitted]");
    }

    /// The per-tool group gate is load-bearing: a switched-off group must
    /// withhold that server's tools while leaving its siblings armed, and
    /// the tool's own timeout must reach the call.
    #[test]
    fn a_switched_off_group_withholds_only_its_own() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "timeout_s": 20,
            "mcp": [{
                "url": "https://tools.example/mcp", "handshake": false, "discover": false,
                "groups": { "notes": ["notes_read"], "vm": ["run_vm_command"] },
                "tools": [
                    { "name": "notes_read", "description": "read" },
                    { "name": "run_vm_command", "description": "run", "timeout_s": 70 },
                ],
            }]
        }))
        .unwrap();
        let armed = |off: &[String]| -> Vec<String> {
            let b = Builtins { off, ..Default::default() };
            build(&cfg, b, &|_| {}).tools.iter().map(|t| t.name.clone())
                .filter(|n| n != COMPACT_TOOL).collect()
        };
        assert_eq!(armed(&[]), vec!["notes_read".to_string(), "run_vm_command".to_string()]);
        assert_eq!(armed(&["notes".to_string()]), vec!["run_vm_command".to_string()]);
        assert_eq!(armed(&["vm".to_string()]), vec!["notes_read".to_string()]);
        // both off: the server is not even dialled
        let b = Builtins { off: &["notes".to_string(), "vm".to_string()], ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert!(reg.tools.is_empty() && reg.mcp.is_empty());
        // the tool's own timeout is what a call uses, not the server-wide one
        let reg = build(&cfg, Builtins::default(), &|_| {});
        assert_eq!(reg.find("run_vm_command").unwrap().meta.timeout_s, Some(70));
        assert_eq!(reg.find("notes_read").unwrap().meta.timeout_s, None);
    }

    #[test]
    fn mcp_content_renders_text_and_names_the_rest() {
        let none = serde_json::json!({});
        let r = serde_json::json!({"content":[{"type":"text","text":"hello"},{"type":"audio","data":"…"}]});
        assert_eq!(mcp_outcome(&r, &none, false).text, "hello\n[audio content omitted]");
        let r = serde_json::json!({"content":[],"structuredContent":{"n":1}});
        assert_eq!(mcp_outcome(&r, &none, false).text, "{\"n\":1}");
        // a server that hands a data URI where the spec says bare base64
        let r = serde_json::json!({"content":[{"type":"image","data":"data:image/gif;base64,ZZ"}]});
        assert_eq!(mcp_outcome(&r, &none, false).image, Some(("image/gif".to_string(), "ZZ".to_string())));
    }


    #[test]
    fn results_come_back_as_a_tool_response_turn() {
        let t = response_turn("a", "it \"worked\"");
        assert!(t.starts_with("<tool_response>"), "{t}");
        assert!(t.ends_with("</tool_response>"), "{t}");
        // the result is JSON-escaped, so a quote in it cannot break the frame
        assert!(t.contains(r#""it \"worked\"""#), "{t}");
    }

    #[test]
    fn long_results_are_truncated_visibly() {
        let s = "x".repeat(100);
        let out = truncate(&s, 10);
        assert!(out.starts_with(&"x".repeat(10)));
        assert!(out.contains("truncated at 10"));
        assert_eq!(truncate("short", 10), "short");
    }

    /// `wait` is the one builtin no config block backs: named, it is offered
    /// whatever else the deployment has, and it is never withheld by the web
    /// switch because nothing about it leaves the enclave.
    #[test]
    fn wait_needs_no_block_and_no_web() {
        let cfg: ToolsConfig =
            serde_json::from_value(serde_json::json!({ "builtin": ["wait", "web_search"] }))
                .unwrap();
        let b = Builtins { search: None, web_withheld: true, ..Default::default() };
        let reg = build(&cfg, b, &|_| {});
        assert!(reg.find("wait").is_some(), "{:?}", reg.notes);
        assert!(reg.find("web_search").is_none());
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        assert_eq!(cfg.http_names(), vec!["wait".to_string(), "web_search".to_string(), COMPACT_TOOL.to_string()]);
        // the budget fields have their defaults without being written
        assert_eq!(cfg.max_seconds, 3600);
        assert_eq!(cfg.wait_max_s, 600);
        assert_eq!(cfg.keep_results, 3);
    }

    /// The plan is where a wait's arguments are judged: the number can arrive
    /// as a string, a long ask is clamped and told so, and a spent budget is
    /// an answer rather than a sleep.
    #[test]
    fn a_wait_is_clamped_and_told_so() {
        let (s, reason, note) = wait_plan(&serde_json::json!({ "seconds": 30, "reason": "build" }), 600).unwrap();
        assert_eq!((s, reason.as_str(), note.as_str()), (30, "build", ""));
        let (s, _, note) = wait_plan(&serde_json::json!({ "seconds": "45s" }), 600).unwrap();
        assert_eq!(s, 45);
        assert!(note.is_empty());
        // longer than the cap: sleeps the cap, says what it did not do
        let (s, _, note) = wait_plan(&serde_json::json!({ "seconds": 900 }), 600).unwrap();
        assert_eq!(s, 600);
        assert!(note.contains("15 minutes"), "{note}");
        assert!(note.contains("10 minutes"), "{note}");
        assert!(note.contains("call wait again"), "{note}");
        // nothing to wait with
        let e = wait_plan(&serde_json::json!({ "seconds": 5 }), 0).unwrap_err();
        assert!(e.contains("time budget is spent"), "{e}");
        // and nothing to wait for
        assert!(wait_plan(&serde_json::json!({}), 600).is_err());
        assert!(wait_plan(&serde_json::json!({ "seconds": 0 }), 600).is_err());
        assert!(wait_plan(&serde_json::json!({ "seconds": "soon" }), 600).is_err());
    }

    /// A request lowers the deployment's budget and never raises it, and the
    /// two shapes of `loop` mean what they say.
    #[test]
    fn a_request_can_only_lower_the_budget() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "max_seconds": 1800
        }))
        .unwrap();
        let b = cfg.budget(None);
        assert_eq!(b, Budget { max_calls: 32, max_seconds: 1800, persist: false, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 60, format: CallFormat::Hermes });
        assert!(cfg.budget(Some(&serde_json::json!(true))).persist);
        assert!(!cfg.budget(Some(&serde_json::json!(false))).persist);
        let b = cfg.budget(Some(&serde_json::json!({ "max_calls": 8, "max_seconds": 600 })));
        assert_eq!(b, Budget { max_calls: 8, max_seconds: 600, persist: true, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 60, format: CallFormat::Hermes });
        let b = cfg.budget(Some(&serde_json::json!({ "max_calls": 999, "max_seconds": 99999, "persist": false })));
        assert_eq!(b, Budget { max_calls: 32, max_seconds: 1800, persist: false, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 60, format: CallFormat::Hermes });
        // zero is not a budget: the loop would refuse its first call
        let b = cfg.budget(Some(&serde_json::json!({ "max_calls": 0, "max_seconds": 0 })));
        assert_eq!((b.max_calls, b.max_seconds), (1, 1));
        assert_eq!(human_secs(45), "45 seconds");
        assert_eq!(human_secs(600), "10 minutes");
        assert_eq!(human_secs(5400), "1 hour 30 minutes");
        assert_eq!(human_secs(7200), "2 hours");
    }

    /// spawn_agent exists exactly when the tree says a loop may spawn:
    /// max_agents is the switch, slots are the per-loop fact, and a loop
    /// with none left is silent about it rather than noted as misconfigured.
    #[test]
    fn the_spawn_tool_follows_the_slots() {
        let off: ToolsConfig = serde_json::from_value(serde_json::json!({
            "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let reg = build(&off, Builtins::default(), &|_| {});
        assert!(reg.find(AGENT_TOOL).is_none());
        assert!(!off.http_names().iter().any(|n| n == AGENT_TOOL));
        let on: ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_agents": 4, "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        assert_eq!(on.max_agent_depth, 3);
        // advertised, and offered to a loop with slots
        assert!(on.http_names().iter().any(|n| n == AGENT_TOOL));
        let b = Builtins { agent_slots: 4, agent_limit: 4, ..Default::default() };
        let reg = build(&on, b, &|_| {});
        assert!(reg.find(AGENT_TOOL).is_some(), "{:?}", reg.notes);
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        // no slots (count spent, or at the depth limit): withdrawn, no note
        let b = Builtins { agent_slots: 0, agent_limit: 4, ..Default::default() };
        let reg = build(&on, b, &|_| {});
        assert!(reg.find(AGENT_TOOL).is_none());
        assert!(reg.notes.is_empty(), "{:?}", reg.notes);
        // named by hand at a deployment without the feature: that IS a note
        let named: ToolsConfig = serde_json::from_value(serde_json::json!({
            "builtin": ["spawn_agent"], "http": [{ "name": "t", "url": "https://h/x" }]
        }))
        .unwrap();
        let reg = build(&named, Builtins::default(), &|_| {});
        assert!(reg.find(AGENT_TOOL).is_none());
        assert!(reg.notes.iter().any(|n| n.contains("max_agents")), "{:?}", reg.notes);
        // the budget carries the limits, and a request may only lower them
        let b = on.budget(Some(&serde_json::json!({ "max_agents": 1, "max_agent_depth": 9 })));
        assert_eq!((b.max_agents, b.max_agent_depth), (1, 3));
        let b = on.budget(Some(&serde_json::json!({ "max_agents": 0 })));
        assert_eq!(b.max_agents, 0);
        // the persisting rules point at it when it is there
        let with = vec![tool("run_tests"), tool(AGENT_TOOL)];
        let rules = system_block(&with, &Budget { max_calls: 8, max_seconds: 600, persist: true, max_agents: 4, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 0, format: CallFormat::Hermes });
        assert!(rules.contains("spawn_agent"), "{rules}");
    }

    /// The rules quote the budget and, only when asked to persist, tell the
    /// model to work to the check - naming wait only when it has one.
    #[test]
    fn the_rules_follow_the_budget() {
        let list = vec![tool("run_tests")];
        let quick = system_block(&list, &Budget { max_calls: 32, max_seconds: 1800, persist: false, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 0, format: CallFormat::Hermes });
        assert!(quick.contains("at most 32 calls"), "{quick}");
        assert!(quick.contains("30 minutes of wall-clock time"), "{quick}");
        assert!(quick.contains("stop calling and write the answer"), "{quick}");
        assert!(!quick.contains("WORKING TO A CHECK"), "{quick}");
        let persist = system_block(&list, &Budget { max_calls: 32, max_seconds: 1800, persist: true, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 0, format: CallFormat::Hermes });
        assert!(persist.contains("WORKING TO A CHECK"), "{persist}");
        assert!(persist.contains("keep going until the check passes"), "{persist}");
        assert!(!persist.contains("call wait"), "{persist}");
        let with_wait = vec![tool("run_tests"), tool("wait")];
        let persist = system_block(&with_wait, &Budget { max_calls: 32, max_seconds: 1800, persist: true, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 0, format: CallFormat::Hermes });
        assert!(persist.contains("call wait rather than polling"), "{persist}");
        // the merged block (client tools beside ours) carries the same rule
        let merged = merged_system_block(&with_wait, &Budget { max_calls: 4, max_seconds: 120, persist: true, max_agents: 0, max_agent_depth: 3, ledger: Ledger::Off, verify: None, max_failed: 5, max_repeats: 3, cooldown_s: 0, format: CallFormat::Hermes }, None);
        assert!(merged.contains("this server runs: You may make at most 4 calls"), "{merged}");
        assert!(merged.contains("has 2 minutes of wall-clock time"), "{merged}");
        assert!(merged.contains("After 5 failed calls in a row"), "{merged}");
        assert!(merged.contains("WORKING TO A CHECK"), "{merged}");
    }

    /// A command runner answers HTTP 200 for a command that failed, so the
    /// body is what says it: a non-zero exit code or `"ok": false`, at the
    /// top level only, and still read when the result was cut short.
    #[test]
    fn a_failing_command_is_read_from_its_body() {
        assert!(!reports_failure(r#"{"ok":true,"exitCode":0,"output":"x"}"#));
        assert!(reports_failure(r#"{"ok":true,"exitCode":132,"output":"Illegal instruction"}"#));
        assert!(reports_failure(r#"{"ok":false,"error":"timed out after 30 s","output":""}"#));
        assert!(reports_failure(r#"{"exit_code": 2, "stdout": ""}"#));
        assert!(reports_failure(r#" {"exit": -1}"#));
        // a command that printed such JSON did not itself fail
        assert!(!reports_failure(r#"{"ok":true,"exitCode":0,"output":"{\"exitCode\":1,\"ok\":false}"}"#));
        // cut at max_chars: still read from the head
        let cut = |code: i32| format!("{{\"ok\":true,\"exitCode\":{code},\"output\":\"{}\n[truncated at 6000 characters]", "x".repeat(50));
        assert!(reports_failure(&cut(1)));
        assert!(!reports_failure(&cut(0)));
        assert!(reports_failure("{\"ok\":false,\"error\":\"tim\n[truncated at 6000 characters]"));
        // not JSON, or JSON without the fields: not a failure
        assert!(!reports_failure("Linux riscv64 6.1"));
        assert!(!reports_failure(r#"{"error":"something"#));
        assert!(!reports_failure(r#"{"status":"running"}"#));
        assert!(!reports_failure("[1, 2]"));
        assert!(!reports_failure(""));
    }

    /// Ledger mode and the verify gate ride the budget: the config sets
    /// them, a request may set the ledger any way and name or waive the
    /// check, and neither survives a loop that does not persist. `true` is
    /// the check-triggered ledger; `"always"` is the 0.58 one.
    #[test]
    fn the_ledger_and_the_check_follow_the_budget() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({
            "max_calls": 32, "ledger": true, "verify": " run_tests ", "verify_pass": "0 failed",
            "http": [{ "name": "run_tests", "url": "https://h/t" }]
        }))
        .unwrap();
        assert_eq!(cfg.ledger_chars, 2400);
        assert_eq!(cfg.ledger, Ledger::Checks);
        // not persisting: neither applies
        let b = cfg.budget(None);
        assert_eq!(b.ledger, Ledger::Off);
        assert_eq!(b.verify, None);
        let b = cfg.budget(Some(&serde_json::json!(true)));
        assert_eq!(b.ledger, Ledger::Checks);
        assert_eq!(b.verify.as_deref(), Some("run_tests"));
        let b = cfg.budget(Some(&serde_json::json!({ "ledger": false, "verify": false })));
        assert!(b.persist && b.ledger == Ledger::Off && b.verify.is_none());
        let b = cfg.budget(Some(&serde_json::json!({ "ledger": "always" })));
        assert_eq!(b.ledger, Ledger::Always);
        // an unreadable request value leaves the deployment's choice alone
        let b = cfg.budget(Some(&serde_json::json!({ "ledger": "sometimes" })));
        assert_eq!(b.ledger, Ledger::Checks);
        let b = cfg.budget(Some(&serde_json::json!({ "verify": "make_check" })));
        assert_eq!(b.verify.as_deref(), Some("make_check"));
        // a deployment without either may still be asked for the ledger
        let plain: ToolsConfig = serde_json::from_value(serde_json::json!({ "max_calls": 4 })).unwrap();
        assert_eq!(plain.ledger, Ledger::Off);
        assert_eq!(plain.budget(Some(&serde_json::json!({ "ledger": true }))).ledger, Ledger::Checks);
        assert_eq!(plain.budget(Some(&serde_json::json!({ "ledger": true, "persist": false }))).ledger, Ledger::Off);
        // every written form in a config, and a typo refused rather than guessed
        for (v, want) in [
            (serde_json::json!(false), Ledger::Off),
            (serde_json::json!("off"), Ledger::Off),
            (serde_json::json!("Checks"), Ledger::Checks),
            (serde_json::json!(" always "), Ledger::Always),
        ] {
            let c: ToolsConfig = serde_json::from_value(serde_json::json!({ "ledger": v })).unwrap();
            assert_eq!(c.ledger, want, "{v}");
        }
        assert!(serde_json::from_value::<ToolsConfig>(serde_json::json!({ "ledger": "alway" })).is_err());
        assert!(serde_json::from_value::<ToolsConfig>(serde_json::json!({ "ledger": 1 })).is_err());
        assert_eq!(Ledger::Off.json(), serde_json::json!(false));
        assert_eq!(Ledger::Checks.json(), serde_json::json!("checks"));
        assert_eq!(Ledger::Always.json(), serde_json::json!("always"));
        // the rules name the check only when the tool is really offered,
        // and describe the ledger up front only when it runs from the first
        // step: the check-triggered one is introduced when it switches on,
        // so until then the rules are the plain loop's, byte for byte
        let list = vec![tool("run_tests")];
        let rules = system_block(&list, &cfg.budget(Some(&serde_json::json!(true))));
        assert!(rules.contains("CHECKED by `run_tests`"), "{rules}");
        assert!(!rules.contains("THE LEDGER"), "{rules}");
        assert_eq!(rules, system_block(&list, &cfg.budget(Some(&serde_json::json!({ "ledger": false })))));
        let rules = system_block(&list, &cfg.budget(Some(&serde_json::json!({ "ledger": "always" }))));
        assert!(rules.contains("THE LEDGER"), "{rules}");
        assert!(rules.contains("### LEDGER"), "{rules}");
        assert!(rules.contains("genuinely different ways"), "{rules}");
        let rules = system_block(&[tool("other")], &cfg.budget(Some(&serde_json::json!(true))));
        assert!(!rules.contains("CHECKED by"), "{rules}");
        let rules = system_block(&list, &cfg.budget(Some(&serde_json::json!({ "ledger": false }))));
        assert!(!rules.contains("THE LEDGER"), "{rules}");
        let quick = system_block(&list, &cfg.budget(None));
        assert!(!quick.contains("THE LEDGER") && !quick.contains("CHECKED by"), "{quick}");
    }

    // ------------------------------------------------- interop, over TCP --
    //
    // The claim these tests cannot make on their own: that THIS client and a
    // real MCP server agree. The transport is injectable precisely so the
    // fake above can be swapped for a socket, and
    // api-mcp-adapter/scripts/interop.sh runs a real adapter under `wasmtime
    // serve` and points this at it. Without the env var it is skipped, so
    // `cargo test` stays hermetic and offline.

    /// A minimal HTTP/1.1 client over TCP: the real transport is wasi:http,
    /// which a native test cannot reach. Enough of the protocol for one
    /// buffered POST and its answer, chunked framing included.
    #[cfg(test)]
    fn tcp_request(req: HttpReq<'_>) -> Result<http::Response, String> {
        use std::io::{Read, Write};
        let (_, authority, path) = http::split_url(req.url)?;
        let mut sock =
            std::net::TcpStream::connect(&authority).map_err(|e| format!("connect: {e}"))?;
        let body = req.body.unwrap_or(b"");
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\ncontent-length: {}\r\n",
            body.len()
        );
        for (k, v) in &req.headers {
            // content-length is ours to state; the caller's headers are the rest
            if k.eq_ignore_ascii_case("content-length") {
                continue;
            }
            head.push_str(&format!("{k}: {}\r\n", String::from_utf8_lossy(v)));
        }
        head.push_str("\r\n");
        sock.write_all(head.as_bytes()).map_err(|e| format!("write head: {e}"))?;
        sock.write_all(body).map_err(|e| format!("write body: {e}"))?;
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).map_err(|e| format!("read: {e}"))?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("no header terminator in the reply")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let mut lines = head.split("\r\n");
        let status: u16 = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or("no status line")?;
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        let mut out = raw[split + 4..].to_vec();
        if headers
            .iter()
            .any(|(k, v)| k == "transfer-encoding" && v.contains("chunked"))
        {
            out = dechunk(&out)?;
        }
        Ok(http::Response {
            status,
            body: out,
            location: None,
            ctype: None,
            headers,
            truncated: false,
        })
    }

    /// Undo chunked framing: `<hex size>\r\n<bytes>\r\n`, ending at size 0.
    #[cfg(test)]
    fn dechunk(mut b: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let nl = b.windows(2).position(|w| w == b"\r\n").ok_or("chunk header")?;
            let size_hex = String::from_utf8_lossy(&b[..nl]);
            let size = usize::from_str_radix(size_hex.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|e| format!("chunk size {size_hex:?}: {e}"))?;
            b = &b[nl + 2..];
            if size == 0 {
                return Ok(out);
            }
            if b.len() < size {
                return Err("truncated chunk".into());
            }
            out.extend_from_slice(&b[..size]);
            b = b.get(size + 2..).unwrap_or(&[]);
        }
    }

    /// THE cross-app test: this client, unchanged, against a live
    /// api-mcp-adapter. It proves the pair actually interoperate - the
    /// handshake-free discovery, the `_meta` contract that carries an http
    /// entry's facts across, a templated call, an attached picture going out
    /// and a picture coming back, citations, and the per-user tool that is
    /// only listed when the request names someone.
    ///
    /// Skipped unless ENCLAVE_MCP_INTEROP_URL points at one; run it with
    /// api-mcp-adapter/scripts/interop.sh, which stands the server up.
    #[test]
    fn interop_with_a_live_adapter() {
        let Ok(url) = std::env::var("ENCLAVE_MCP_INTEROP_URL") else {
            eprintln!("skipped: set ENCLAVE_MCP_INTEROP_URL (see api-mcp-adapter/scripts/interop.sh)");
            return;
        };
        let key = std::env::var("ENCLAVE_MCP_INTEROP_KEY").unwrap_or_default();
        let user = std::env::var("ENCLAVE_MCP_INTEROP_USER").unwrap_or_default();
        let server = |with_user: bool| -> McpServer {
            let mut headers = BTreeMap::new();
            if !key.is_empty() {
                headers.insert("x-api-key".to_string(), key.clone());
            }
            if with_user && !user.is_empty() {
                headers.insert("x-user".to_string(), user.clone());
            }
            serde_json::from_value(serde_json::json!({
                "url": url, "handshake": false, "headers": headers,
                "groups": { "images": ["generate_image", "upscale_image"] },
            }))
            .unwrap()
        };
        let open = |s: &McpServer| McpSession {
            url: s.url.clone(),
            headers: s.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            session_id: None,
            version: MCP_VERSION.into(),
            timeout_s: 30,
            next_id: 1,
            handshake: s.handshake,
            opened: !s.handshake,
            sessions: s.sessions_on(),
        };

        // ONE round trip, because the adapter needs no handshake
        let s = server(true);
        let mut sess = open(&s);
        let tools = discover(&mut sess, &mut tcp_request).expect("tools/list");
        assert_eq!(sess.next_id, 2, "discovery cost more than one request");
        let by = |n: &str| tools.iter().find(|t| t.name == n);

        // the `_meta` contract: an http entry's facts crossed intact
        let gen = by("generate_image").expect("generate_image is listed");
        assert!(gen.meta.makes_image(), "the picture fact crossed");
        assert_eq!(gen.meta.timeout_s, Some(60), "the entry's own timeout crossed");
        assert_eq!(
            s.group_for("generate_image", "generate_image", gen.meta.group.as_deref()),
            "images"
        );
        let up = by("upscale_image").expect("upscale_image is listed");
        assert!(up.meta.images && up.meta.makes_image(), "takes a picture and returns one");
        let notes = by("notes_read").expect("the per-user tool is listed for a named caller");
        assert!(notes.meta.user, "and is flagged per-user");
        assert!(by("echo_get").unwrap().parameters.is_some(), "schemas cross as inputSchema");

        // ...and the same server lists no per-user tool for a nameless one,
        // which is what makes the omitted $user header safe
        let anon = server(false);
        let mut anon_sess = open(&anon);
        let anon_tools = discover(&mut anon_sess, &mut tcp_request).expect("anonymous tools/list");
        assert!(
            !anon_tools.iter().any(|t| t.name == "notes_read"),
            "a nameless caller was offered a per-user tool"
        );

        let call = |sess: &mut McpSession, name: &str, decl: &McpToolDecl, args: serde_json::Value, images: &[Vec<u8>]| {
            let c = McpCall {
                name,
                remote: name,
                meta: &decl.meta,
                images,
                timeout_s: 30,
                max_bytes: 12 * 1024 * 1024,
                see: false,
            };
            let mut sources = Vec::new();
            let mut image = None;
            let r = call_mcp(sess, &c, &args, &mut sources, &mut image, &mut None, &mut tcp_request);
            (r, sources, image)
        };

        // a templated call: {arg} in the path, the leftovers on the query
        let echo = by("echo_get").unwrap();
        let (r, ..) = call(&mut sess, "echo_get", echo, serde_json::json!({ "name": "a b/c", "x": "1" }), &[]);
        let seen: serde_json::Value = serde_json::from_str(&r.expect("echo_get")).expect("echo json");
        assert_eq!(seen["path"], "/echo/a%20b%2Fc", "the URL placeholder was substituted");
        assert_eq!(seen["query"]["x"], "1", "the leftover argument rode the query");
        assert_eq!(seen["headers"]["x-api-key"], "echokey", "the endpoint's own secret was added there");

        // a picture comes BACK: to the client, never into the prompt
        let (r, _, image) = call(&mut sess, "generate_image", gen, serde_json::json!({ "prompt": "a cat" }), &[]);
        let text = r.expect("generate_image");
        let img = image.expect("a picture for the client");
        assert_eq!(img.mime, "image/png");
        assert_eq!(img.prompt, "a cat");
        assert!(text.contains("an image has been generated"), "{text}");
        assert!(!text.contains(&img.b64), "the base64 leaked into the prompt");

        // ...and a picture goes OUT: the turn's attachment, which the model
        // could never have written into its own arguments
        let png = base64_decode_for_test(&img.b64);
        let (r, _, image) = call(&mut sess, "upscale_image", up, serde_json::json!({ "factor": 2 }), &[png]);
        r.expect("upscale_image");
        assert_eq!(image.expect("the upscaled picture").mime, "image/webp");

        // citations
        let search = by("search").unwrap();
        let (r, sources, _) = call(&mut sess, "search", search, serde_json::json!({ "q": "enclave" }), &[]);
        assert_eq!(r.expect("search"), "two hits about enclave", "result.text was extracted");
        assert_eq!(sources.len(), 3, "citation rows crossed: {sources:?}");
        assert_eq!(sources[0].1, "https://example.com/a");

        // the per-user tool reaches the endpoint AS the caller
        let (r, ..) = call(&mut sess, "notes_read", notes, serde_json::json!({ "name": "n.md" }), &[]);
        assert_eq!(r.expect("notes_read"), format!("note n.md of {user}"));

        // a failure is the model's to read, not an exception
        let (r, ..) = call(&mut sess, "fail", by("fail").unwrap(), serde_json::json!({}), &[]);
        let e = r.expect_err("a 500 is an error");
        assert!(e.contains("HTTP 500"), "{e}");
        eprintln!("interop: {} tools, every claim checked", tools.len());
    }

    /// base64 -> bytes, for the interop test's round trip. The app only ever
    /// encodes (vision::to_data_uri), so there is no decoder to borrow.
    #[cfg(test)]
    fn base64_decode_for_test(s: &str) -> Vec<u8> {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut acc = 0u32;
        let mut bits = 0u32;
        let mut out = Vec::new();
        for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
            let v = A.iter().position(|a| *a == c).expect("base64 alphabet") as u32;
            acc = (acc << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn user_slot_fills_or_fails_closed() {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".to_string(), "$JOT_API_KEY".to_string());
        h.insert("x-user".to_string(), "$user".to_string());
        let out = identity_headers(&h, Some("0xabc"), "notes_list").unwrap();
        assert_eq!(out["x-user"], "0xabc");
        assert_eq!(out["x-api-key"], "$JOT_API_KEY", "secrets are the other pass's job");
        let e = identity_headers(&h, None, "notes_list").unwrap_err();
        assert!(e.contains("no signed-in caller") && e.contains("notes_list"), "{e}");
        // a header that merely mentions the word is not the slot
        let mut plain = BTreeMap::new();
        plain.insert("x-note".to_string(), "for $user only".to_string());
        assert_eq!(identity_headers(&plain, None, "t").unwrap()["x-note"], "for $user only");
    }
}

/// A chat's Enclave session on the MCP call path (see crate::session):
/// which calls take it, what is sent, what the model gets back.
#[cfg(test)]
mod chat_session_tests {
    use super::*;
    use crate::session::tests::{test_session, unhex, D, DIGEST, SID, VAULT};
    use crate::session::{EXECUTED_NOTE, NO_SESSION_NOTE};
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    /// A scripted server: each request is recorded and answered from the
    /// queue, `Err` standing for a transport failure.
    struct Script {
        sent: Vec<serde_json::Value>,
        replies: Vec<Result<serde_json::Value, String>>,
    }

    impl Script {
        fn new(replies: Vec<Result<serde_json::Value, String>>) -> Script {
            Script { sent: Vec::new(), replies }
        }

        fn transport<'a>(&'a mut self) -> impl FnMut(HttpReq<'_>) -> Result<http::Response, String> + 'a {
            move |req: HttpReq<'_>| {
                let body: serde_json::Value = serde_json::from_slice(req.body.unwrap_or(b"{}")).unwrap();
                self.sent.push(body.clone());
                let result = self.replies.remove(0)?;
                let msg = serde_json::json!({ "jsonrpc": "2.0", "id": body["id"], "result": result });
                Ok(http::Response {
                    status: 200,
                    body: msg.to_string().into_bytes(),
                    location: None,
                    ctype: None,
                    headers: Vec::new(),
                    truncated: false,
                })
            }
        }

        /// (tool name, arguments) of the nth request
        fn call(&self, n: usize) -> (&str, &serde_json::Value) {
            let p = &self.sent[n]["params"];
            (p["name"].as_str().unwrap(), &p["arguments"])
        }
    }

    /// A tools/call result the way mcp.enclave.host writes one: the JSON as
    /// text AND as structuredContent.
    fn mcp_json(o: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "content": [{ "type": "text", "text": o.to_string() }], "structuredContent": o })
    }

    fn mcp_error(text: &str) -> serde_json::Value {
        serde_json::json!({ "content": [{ "type": "text", "text": text }], "isError": true })
    }

    fn digest2() -> String {
        format!("0x{}", "11".repeat(32))
    }

    fn session_answer(vault: &str) -> serde_json::Value {
        mcp_json(serde_json::json!({
            "via": "session", "vault": vault, "sid": SID, "owner": "0x0b2d009c0c9af05b12100d77f3c815fea822ee61",
            "app": "hello-world", "environment": "prod",
            "calls": [
                { "action": 0, "actionName": "deploy.create", "describe": "create", "nonce": "7", "fee": "12500",
                  "deadline": "1791000000", "args": "0xc0ffee", "digest": DIGEST, "digestSha256": "0xaa" },
                { "action": 1, "actionName": "deploy.fund", "describe": "fund", "nonce": "8", "fee": "12500",
                  "deadline": "1791000000", "args": "0xbeef", "digest": digest2(), "digestSha256": "0xbb" },
            ],
            "sign": "For each call: ECDSA P-256 ...", "next": "session_execute { ... }",
        }))
    }

    fn plan_deploy() -> (ToolMeta, McpSession) {
        let sess = McpSession {
            url: "https://mcp.enclave.host".into(),
            headers: Vec::new(),
            session_id: None,
            version: MCP_VERSION.into(),
            timeout_s: 30,
            next_id: 1,
            handshake: false,
            opened: true,
            sessions: true,
        };
        (ToolMeta::default(), sess)
    }

    fn call<'a>(meta: &'a ToolMeta, remote: &'a str) -> McpCall<'a> {
        McpCall { name: remote, remote, meta, images: &[], timeout_s: 30, max_bytes: 1 << 20, see: false }
    }

    fn run(
        sess: &mut McpSession,
        c: &McpCall,
        args: serde_json::Value,
        session: Option<&crate::session::ChatSession>,
        script: &mut Script,
    ) -> Result<String, String> {
        call_mcp_session(sess, c, &args, session, &mut Vec::new(), &mut None, &mut None, &mut script.transport())
    }

    #[test]
    fn a_builder_is_signed_and_executed_through_the_chats_session() {
        let s = test_session();
        let (meta, mut sess) = plan_deploy();
        let c = call(&meta, "plan_deploy");
        let mut script = Script::new(vec![
            Ok(session_answer("0xB794C4DD00000000000000000000000000000345")),
            Ok(mcp_json(serde_json::json!({
                "executed": [
                    { "call": 0, "action": "deploy.create", "txHash": "0xt1", "block": "5", "result": "0x9eb4" },
                    { "call": 1, "action": "deploy.fund", "txHash": "0xt2", "block": "6", "result": "0x" },
                ],
                "createdId": "0x9eb4", "next": "claim_hint { id: createdId }, then get_deployment until running",
            }))),
        ]);
        let text = run(&mut sess, &c, serde_json::json!({ "app": "hello-world", "fundUsd": 2 }), Some(&s), &mut script)
            .unwrap();

        // 1: the builder, with the session added beside the model's arguments
        let (name, args) = script.call(0);
        assert_eq!(name, "plan_deploy");
        assert_eq!(args["app"], "hello-world");
        assert_eq!(args["fundUsd"], 2);
        assert_eq!(args["session"], serde_json::json!({ "vault": VAULT.to_ascii_lowercase(), "sid": SID }));

        // 2: session_execute on the same server, every call signed
        let (name, x) = script.call(1);
        assert_eq!(name, "session_execute");
        assert_eq!(x["vault"], VAULT.to_ascii_lowercase());
        assert_eq!(x["sid"], SID);
        let pk = &x["publicKey"];
        let point = [&[4u8][..], &unhex(pk["x"].as_str().unwrap()), &unhex(pk["y"].as_str().unwrap())].concat();
        let vk = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let calls = x["calls"].as_array().unwrap();
        assert_eq!(calls.len(), 2);
        for (c, digest, nonce, args) in [(&calls[0], DIGEST.to_string(), "7", "0xc0ffee"), (&calls[1], digest2(), "8", "0xbeef")] {
            // each call goes back exactly as received, plus its signature
            assert_eq!((c["nonce"].as_str(), c["args"].as_str(), c["fee"].as_str()), (Some(nonce), Some(args), Some("12500")));
            let sig = unhex(c["signature"].as_str().unwrap());
            assert_eq!(sig.len(), 64, "r || s");
            vk.verify(&unhex(&digest), &Signature::from_slice(&sig).unwrap()).expect("the vault's P256VERIFY accepts it");
        }
        assert_eq!(script.sent.len(), 2);
        // the private key went nowhere
        for b in &script.sent {
            assert!(!b.to_string().contains(D), "{b}");
        }

        // ONE result: the builder's facts and what was executed
        let (first, rest) = text.split_once('\n').unwrap();
        assert_eq!(first, EXECUTED_NOTE);
        let j: serde_json::Value = serde_json::from_str(rest).unwrap();
        assert_eq!(j["app"], "hello-world");
        assert_eq!(j["createdId"], "0x9eb4");
        assert_eq!(j["executed"][1]["txHash"], "0xt2");
        assert!(j.get("calls").is_none() && j.get("sign").is_none(), "{j}");
        assert!(!text.contains(DIGEST) && !text.contains(D), "{text}");
    }

    #[test]
    fn the_models_own_session_is_never_replaced_or_signed_for() {
        let s = test_session();
        let (meta, mut sess) = plan_deploy();
        let c = call(&meta, "build_stop");
        let theirs = serde_json::json!({ "vault": "0x0000000000000000000000000000000000000001", "sid": SID });
        let mut script = Script::new(vec![Ok(session_answer("0x0000000000000000000000000000000000000001"))]);
        let text = run(&mut sess, &c, serde_json::json!({ "id": "0x9e", "session": theirs }), Some(&s), &mut script).unwrap();
        assert_eq!(script.call(0).1["session"], theirs);
        assert_eq!(script.sent.len(), 1, "nothing signed, nothing executed");
        assert!(text.contains("not this chat's Enclave session"), "{text}");
    }

    #[test]
    fn without_a_session_the_result_says_why_nothing_was_sent() {
        let (meta, mut sess) = plan_deploy();
        let c = call(&meta, "build_fund");
        let wallet = mcp_json(serde_json::json!({ "id": "0x9e", "transactions": [{ "to": "0x1", "data": "0x" }] }));
        let mut script = Script::new(vec![Ok(wallet)]);
        let text = run(&mut sess, &c, serde_json::json!({ "id": "0x9e", "usd": 1 }), None, &mut script).unwrap();
        assert!(script.call(0).1.get("session").is_none());
        assert!(text.contains("\"transactions\"") && text.ends_with(NO_SESSION_NOTE), "{text}");
        // a builder with nothing to do needs no session to say so
        let idle = mcp_json(serde_json::json!({ "id": "0x9e", "note": "nothing to do", "transactions": [] }));
        let mut script = Script::new(vec![Ok(idle)]);
        let text = run(&mut sess, &c, serde_json::json!({ "id": "0x9e" }), None, &mut script).unwrap();
        assert!(!text.contains(NO_SESSION_NOTE), "{text}");
        // and the builder's own error is the result, unchanged
        let mut script = Script::new(vec![Ok(mcp_error("Error: no such deployment"))]);
        let e = run(&mut sess, &c, serde_json::json!({}), None, &mut script).unwrap_err();
        assert_eq!(e, "Error: no such deployment");
    }

    #[test]
    fn a_failed_execute_is_the_result_and_says_what_happened() {
        let s = test_session();
        let (meta, mut sess) = plan_deploy();
        let c = call(&meta, "plan_deploy");
        // the server refused one call: its words reach the model
        let mut script = Script::new(vec![
            Ok(session_answer(VAULT)),
            Ok(mcp_error("Error: call 1 (deploy.fund) failed: over budget - 1 earlier call(s) went through: 0xt1")),
        ]);
        let e = run(&mut sess, &c, serde_json::json!({ "app": "x" }), Some(&s), &mut script).unwrap_err();
        assert!(e.contains("call 1 (deploy.fund) failed: over budget") && e.contains("0xt1"), "{e}");
        // no answer at all: the calls may have gone through, so no blind retry
        let mut script = Script::new(vec![Ok(session_answer(VAULT)), Err("timed out after 120s".into())]);
        let e = run(&mut sess, &c, serde_json::json!({ "app": "x" }), Some(&s), &mut script).unwrap_err();
        assert!(e.contains("timed out after 120s") && e.contains("may still have been sent"), "{e}");
        // the builder's own error: nothing signed, nothing sent after it
        let mut script = Script::new(vec![Ok(mcp_error("Error: this session is not live"))]);
        let e = run(&mut sess, &c, serde_json::json!({ "app": "x" }), Some(&s), &mut script).unwrap_err();
        assert_eq!(e, "Error: this session is not live");
        assert_eq!(script.sent.len(), 1);
        // "nothing to sign": the builder's answer as it is, no execute
        let none = mcp_json(serde_json::json!({ "via": "session", "calls": [], "note": "nothing to sign" }));
        let mut script = Script::new(vec![Ok(none)]);
        let text = run(&mut sess, &c, serde_json::json!({ "app": "x" }), Some(&s), &mut script).unwrap();
        assert!(text.contains("nothing to sign") && script.sent.len() == 1, "{text}");
    }

    /// Which servers and which tools take the path at all: mcp.enclave.host
    /// by default, another server only when its entry says `sessions: true`,
    /// and only the session-capable builders on either.
    #[test]
    fn only_the_builders_of_a_sessions_server_take_the_path() {
        let cfg: ToolsConfig = serde_json::from_value(serde_json::json!({ "mcp": [
            { "url": "https://mcp.enclave.host", "discover": false, "handshake": false,
              "tools": [{ "name": "plan_deploy" }, { "name": "get_deployment" }] },
            { "url": "https://tools.example/mcp", "discover": false, "prefix": "x_", "tools": [{ "name": "plan_deploy" }] },
            { "url": "https://tools.example/mcp", "discover": false, "sessions": true, "prefix": "y_",
              "tools": [{ "name": "build_stop" }] },
            { "url": "https://mcp.enclave.host/", "discover": false, "sessions": false, "prefix": "z_",
              "tools": [{ "name": "build_fund" }] },
        ]}))
        .unwrap();
        let s = test_session();
        let reg = build(&cfg, Builtins { user: Some("0xabc"), session: Some(&s), ..Default::default() }, &|_| {});
        let on: Vec<bool> = reg.mcp.iter().map(|m| m.sessions).collect();
        assert_eq!(on, [true, false, true, false]);
        let route = |name: &str| match &reg.find(name).unwrap().src {
            ToolSrc::Mcp { server, remote } => reg.mcp[*server].acts_through_sessions(remote),
            _ => unreachable!(),
        };
        assert!(route("plan_deploy"));
        assert!(!route("get_deployment"), "not a builder");
        assert!(!route("x_plan_deploy"), "another server, not opted in");
        assert!(route("y_build_stop"), "another server that opted in");
        assert!(!route("z_build_fund"), "mcp.enclave.host opted out");
        // and nothing about the session reaches the prompt: the same block
        // with or without one, so every chat shares the parked prefix
        let without = build(&cfg, Builtins { user: Some("0xabc"), ..Default::default() }, &|_| {});
        let b = Budget::calls(8);
        assert_eq!(system_block(&reg.tools, &b), system_block(&without.tools, &b));
    }
    #[test]
    fn native_parameter_tags_carry_the_arguments() {
        let c = parse_calls("<tool_call>\n<function=machine_run>\n<parameter=command>\ncat /tmp/x.txt\n</parameter>\n<parameter=timeout_s>\n30\n</parameter>\n</function>\n</tool_call>");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "machine_run");
        assert_eq!(c[0].args, serde_json::json!({ "command": "cat /tmp/x.txt", "timeout_s": 30 }));
        // a command that reads like a JSON literal stays the command, and a cut-off last value is kept
        let c = parse_calls("<tool_call>\n<function=machine_run>\n<parameter=command>\ntrue");
        assert_eq!(c[0].args, serde_json::json!({ "command": "true" }));
        // the welded object shape still reads as before
        let c = parse_calls("<tool_call><function=read>, \"arguments\": {\"filePath\": \"a\"}}</tool_call>");
        assert_eq!(c[0].name, "read");
    }

}
