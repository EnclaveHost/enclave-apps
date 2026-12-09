package main

// The owner's Moonlight pairing page (/moonlight): add this host in Moonlight, start pairing, and enter the four-digit PIN
// it shows here. A plain form, no script: the gateway already refuses another site's origin, and the session cookie is
// SameSite=Strict. Sunshine keeps nothing between starts of this guest, so pairing is done again after each start.

import (
	"encoding/json"
	"html"
	"net"
	"net/http"
	"strings"
)

func moonlightPage(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		pairPage(w, http.StatusOK, host, "", "")
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if r.ParseForm() != nil {
			pairPage(w, http.StatusBadRequest, host, "", "The form could not be read. Try again.")
			return
		}
		status, reply := pairSunshine(strings.TrimSpace(r.PostForm.Get("pin")), strings.TrimSpace(r.PostForm.Get("name")))
		var out struct {
			Status any    `json:"status"`
			Error  string `json:"error"`
		}
		_ = json.Unmarshal(reply, &out)
		ok := status == 200 && (out.Status == true || out.Status == "true")
		if ok {
			pairPage(w, http.StatusOK, host, "Paired. Moonlight now lists KVM Box's desktop: open it there.", "")
			return
		}
		why := out.Error
		if why == "" {
			why = "Sunshine did not accept that PIN. Start pairing again in Moonlight and enter the new PIN."
		}
		if status < 400 {
			status = 400
		}
		pairPage(w, status, host, "", why)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
	}
}

func pairPage(w http.ResponseWriter, status int, host, done, problem string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	msg := ""
	if done != "" {
		msg = `<p class="done" role="status">` + html.EscapeString(done) + `</p>`
	}
	if problem != "" {
		msg = `<p class="problem" role="alert">` + html.EscapeString(problem) + `</p>`
	}
	w.Write([]byte(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>KVM Box · Moonlight</title>
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--text:#16181d;--dim:#5b616e;--line:#d5d8de;--accent:#1f6feb;--bad:#b42318;--good:#1a7f37}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--text:#e6e8eb;--dim:#9aa1ad;--line:#2d333b;--accent:#4c8dff;--bad:#ff7b72;--good:#3fb950}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif;padding:16px}
main{width:100%;max-width:440px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:1.25rem;margin:0 0 4px}p,li{color:var(--dim);font-size:.92rem}ol{padding-left:20px;margin:8px 0 18px}
code{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:1px 5px;color:var(--text);word-break:break-all}
label{display:block;font-size:.9rem;margin:12px 0 6px}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--text);font:inherit}
input[name=pin]{letter-spacing:.4em;font-size:1.3rem;max-width:9em}
input:focus{outline:2px solid var(--accent);outline-offset:1px}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.problem{color:var(--bad)}.done{color:var(--good);font-weight:600}
a{color:var(--accent)}
</style></head><body><main>
<h1>Stream with Moonlight</h1>
<ol>
<li>In Moonlight, add a host: <code>` + html.EscapeString(host) + `</code></li>
<li>Select it to start pairing. Moonlight shows a four-digit PIN.</li>
<li>Enter that PIN here while Moonlight waits.</li>
</ol>
` + msg + `<form method="post" action="/moonlight">
<label for="pin">PIN from Moonlight</label>
<input id="pin" name="pin" inputmode="numeric" pattern="[0-9]{4}" maxlength="4" autocomplete="off" required autofocus>
<label for="name">Name for this device (optional)</label>
<input id="name" name="name" maxlength="64" autocomplete="off" placeholder="My laptop">
<button type="submit">Pair</button>
</form>
<p>Pairing lasts until KVM Box restarts: it keeps nothing between starts. <a href="/vnc.html?autoconnect=true&amp;resize=remote">Back to the desktop</a></p>
</main></body></html>
`))
}
