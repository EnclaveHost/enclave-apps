package main

// The home screen after sign-in: open the desktop in the browser, or set up Moonlight streaming, or sign out. The
// desktop itself is noVNC's page, which this gateway does not change.

import (
	"html"
	"net"
	"net/http"
)

func homePage(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	hd.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	w.Write([]byte(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>KVM Box</title>
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--text:#16181d;--dim:#5b616e;--line:#d5d8de;--accent:#1f6feb;--hover:#eef3fd}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--text:#e6e8eb;--dim:#9aa1ad;--line:#2d333b;--accent:#4c8dff;--hover:#1c2533}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif;padding:16px}
main{width:100%;max-width:460px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:1.25rem;margin:0 0 4px}p{margin:0 0 18px;color:var(--dim);font-size:.92rem}
a.choice{display:block;text-decoration:none;color:var(--text);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin:0 0 12px}
a.choice:hover,a.choice:focus{background:var(--hover);border-color:var(--accent);outline:none}
a.choice strong{display:block;font-size:1rem}a.choice span{color:var(--dim);font-size:.88rem}
a.primary{border-color:var(--accent)}
code{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:1px 5px;word-break:break-all}
form{margin:18px 0 0;text-align:right}button{background:none;border:0;color:var(--dim);font:inherit;font-size:.88rem;cursor:pointer;text-decoration:underline;padding:0}
</style></head><body><main>
<h1>KVM Box</h1><p>A Linux desktop with Firefox and FreeDoom. Nothing is kept between starts.</p>
<a class="choice primary" href="` + html.EscapeString(desktopPage) + `"><strong>Open the desktop</strong><span>In this browser, through noVNC.</span></a>
<a class="choice" href="/moonlight"><strong>Stream with Moonlight</strong><span>Pair a Moonlight client with <code>` + html.EscapeString(host) + `</code> for smoother video and sound.</span></a>
<form method="post" action="/signout"><button type="submit">Sign out</button></form>
</main></body></html>
`))
}
