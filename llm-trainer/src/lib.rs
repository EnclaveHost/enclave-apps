//! llm-trainer: fine-tune a model from a web page, as a wasm component (wasi:http, preview 2, like eyesoff-ai).
//!
//! The page (ui.html) and its API live here; the training does not. The guest has no GPU, so in plain mode the app
//! hands each job to the host's trainer daemon (host/trainer_host.py), which borrows a card from the host's
//! inference engine for the job and gives it back afterwards. The daemon is reached through a forward:
//!
//!   enclave run llm_trainer.wasm --name llm-trainer --forward trainer:80=127.0.0.1:18800
//!
//! The host sees the training data and the weights. The page says so before a job is sent.
//!
//! API (the daemon's, passed through; job ids are 12 hex digits):
//!   GET /api/health  GET /api/models  GET /api/jobs  GET /api/jobs/<id>
//!   POST /api/jobs (JSON: model, name, data = JSONL of {messages}, config)  POST /api/jobs/<id>/stop
//!   GET /api/jobs/<id>/checkpoint   the latest trained GGUF, streamed (it is ~1.2 GB in FP32 for a 300M model)

mod bindings;
#[allow(dead_code)] // shared with eyesoff-ai verbatim; this app uses part of it
mod http;

use bindings::exports::wasi::http::incoming_handler::Guest;
use bindings::wasi::http::outgoing_handler;
use bindings::wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse, RequestOptions,
    ResponseOutparam, Scheme,
};
use bindings::wasi::io::streams::StreamError;

const UI_HTML: &str = include_str!("ui.html");
/// the trainer daemon, through `--forward trainer:80=127.0.0.1:18800`
const HOST_AUTHORITY: &str = "trainer";
/// a job's chats arrive in the request body; the daemon caps them again
const MAX_UPLOAD: usize = 512 << 20;

struct Component;

impl Guest for Component {
    fn handle(req: IncomingRequest, out: ResponseOutparam) {
        let pq = req.path_with_query().unwrap_or_default();
        let path = pq.split('?').next().unwrap_or("/").to_string();
        let method = req.method();
        match (&method, path.as_str()) {
            (Method::Get, "/") | (Method::Get, "") => {
                respond(out, 200, "text/html; charset=utf-8", UI_HTML.as_bytes())
            }
            (Method::Get, "/api/health") => proxy_json(out, Method::Get, "/health", None, 15),
            (Method::Get, "/api/models") => proxy_json(out, Method::Get, "/models", None, 15),
            (Method::Get, "/api/jobs") => proxy_json(out, Method::Get, "/jobs", None, 30),
            (Method::Post, "/api/jobs") => match read_body(&req) {
                Ok(body) => proxy_json(out, Method::Post, "/jobs", Some(&body), 300),
                Err(e) => respond_error(out, 400, &e),
            },
            (Method::Get, p) if p.starts_with("/api/jobs/") => {
                let rest = &p["/api/jobs/".len()..];
                if let Some(id) = rest.strip_suffix("/checkpoint") {
                    if valid_id(id) {
                        return stream_checkpoint(out, id);
                    }
                } else if valid_id(rest) {
                    return proxy_json(out, Method::Get, &format!("/jobs/{rest}"), None, 30);
                }
                respond_error(out, 404, "no such job")
            }
            (Method::Post, p) if p.starts_with("/api/jobs/") && p.ends_with("/stop") => {
                let id = &p["/api/jobs/".len()..p.len() - "/stop".len()];
                if valid_id(id) {
                    proxy_json(out, Method::Post, &format!("/jobs/{id}/stop"), Some(&b"{}"[..]), 30)
                } else {
                    respond_error(out, 404, "no such job")
                }
            }
            _ => respond_error(out, 404, "not found"),
        }
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// One JSON round trip to the daemon; its status and body go back to the page unchanged.
fn proxy_json(out: ResponseOutparam, method: Method, path: &str, body: Option<&[u8]>, timeout_s: u64) {
    let url = format!("http://{HOST_AUTHORITY}{path}");
    let mut r = http::HttpReq::get(&url).timeout(timeout_s).max_bytes(64 << 20);
    r.method = method;
    if let Some(b) = body {
        r.body = Some(b);
        r = r.header("content-type", b"application/json");
    }
    match http::request(r) {
        Ok(resp) if !resp.truncated => respond(out, resp.status, "application/json", &resp.body),
        Ok(_) => respond_error(out, 502, "the trainer host's answer was too large"),
        Err(e) => respond_error(
            out,
            502,
            &format!("the trainer host is not reachable ({e}): is trainer_host.py running, and was the app started with --forward trainer:80=127.0.0.1:18800?"),
        ),
    }
}

/// The checkpoint is far too large to hold in the guest: copy it through in chunks as the daemon sends it.
fn stream_checkpoint(out: ResponseOutparam, id: &str) {
    let req = OutgoingRequest::new(Fields::new());
    let _ = req.set_method(&Method::Get);
    let _ = req.set_scheme(Some(&Scheme::Http));
    let _ = req.set_authority(Some(HOST_AUTHORITY));
    let _ = req.set_path_with_query(Some(&format!("/jobs/{id}/checkpoint")));
    let opts = RequestOptions::new();
    let _ = opts.set_connect_timeout(Some(15_000_000_000));
    let _ = opts.set_first_byte_timeout(Some(60_000_000_000));
    let _ = opts.set_between_bytes_timeout(Some(120_000_000_000));
    let Ok(body) = req.body() else { return respond_error(out, 500, "request body unavailable") };
    let fut = match outgoing_handler::handle(req, Some(opts)) {
        Ok(f) => f,
        Err(e) => return respond_error(out, 502, &format!("the trainer host is not reachable: {e}")),
    };
    let _ = OutgoingBody::finish(body, None);
    fut.subscribe().block();
    let resp = match fut.get() {
        Some(Ok(Ok(r))) => r,
        Some(Ok(Err(e))) => return respond_error(out, 502, &format!("the trainer host is not reachable: {e}")),
        _ => return respond_error(out, 502, "no answer from the trainer host"),
    };
    let status = resp.status();
    let rh = resp.headers();
    if status != 200 {
        let msg = if status == 404 { "this job has no checkpoint yet" } else { "the trainer host refused the download" };
        return respond_error(out, status, msg);
    }
    let headers = Fields::new();
    for name in ["content-type", "content-length", "content-disposition"] {
        if let Some(v) = http::first_header(&rh, name) {
            let _ = headers.set(&name.to_string(), &[v.into_bytes()]);
        }
    }
    let response = OutgoingResponse::new(headers);
    let _ = response.set_status_code(200);
    let Ok(out_body) = response.body() else { return };
    ResponseOutparam::set(out, Ok(response));
    let Ok(out_stream) = out_body.write() else { return };
    if let Ok(in_body) = resp.consume() {
        if let Ok(in_stream) = in_body.stream() {
            loop {
                match in_stream.blocking_read(64 * 1024) {
                    Ok(chunk) => {
                        // the platform caps a single body write at 4096 bytes
                        for piece in chunk.chunks(4000) {
                            if out_stream.blocking_write_and_flush(piece).is_err() {
                                return; // the reader left
                            }
                        }
                    }
                    Err(StreamError::Closed) => break,
                    Err(_) => break,
                }
            }
        }
    }
    drop(out_stream);
    let _ = OutgoingBody::finish(out_body, None);
}

fn read_body(req: &IncomingRequest) -> Result<Vec<u8>, String> {
    let body = req.consume().map_err(|_| "request has no body")?;
    let stream = body.stream().map_err(|_| "cannot read request body")?;
    let mut out = Vec::new();
    loop {
        match stream.blocking_read(64 * 1024) {
            Ok(chunk) => {
                out.extend_from_slice(&chunk);
                if out.len() > MAX_UPLOAD {
                    return Err(format!("the upload is over {} MB", MAX_UPLOAD >> 20));
                }
            }
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("body read error: {e:?}")),
        }
    }
    Ok(out)
}

fn respond_error(out: ResponseOutparam, status: u16, msg: &str) {
    let body = serde_json::json!({ "error": msg }).to_string();
    respond(out, status, "application/json", body.as_bytes())
}

fn respond(out: ResponseOutparam, status: u16, ctype: &str, body_bytes: &[u8]) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[ctype.as_bytes().to_vec()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let Ok(body) = resp.body() else { return };
    ResponseOutparam::set(out, Ok(resp));
    let Ok(stream) = body.write() else { return };
    for chunk in body_bytes.chunks(4000) {
        if stream.blocking_write_and_flush(chunk).is_err() {
            break;
        }
    }
    drop(stream);
    let _ = OutgoingBody::finish(body, None);
}

bindings::export!(Component with_types_in bindings);
