package main

// The owner's sign-in for the desktop gateway: a page with a password field instead of the browser's Basic prompt,
// which cannot say why it asks again. A right password gets a session cookie; a wrong one gets the page back with the
// reason. Clients that are not browsers (the local Moonlight connector, scripts) may still send the password in an
// Authorization: Basic header, but nothing ever answers with WWW-Authenticate, so a browser never shows its prompt.
//
// Sessions live in this process's memory only: a restart of the guest signs everyone out, as it discards the desktop.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie  = "kvmbox_session"
	sessionTTL     = 12 * time.Hour
	maxSessions    = 64
	failureWindow  = 10 * time.Minute
	freeFailures   = 5               // wrong passwords allowed in a window before attempts are spaced out
	failureSpacing = 2 * time.Second // the space between attempts after that
	landingPage    = "/"             // the home screen (homepage.go): the desktop, Moonlight, sign out
	desktopPage    = "/vnc.html?autoconnect=true&resize=remote"
)

type ownerAuth struct {
	wanted   []byte // sha256 of the owner's password; replaced when the deployment's Secrets name one (secrets.go)
	source   string // where wanted came from: "build" or "secrets"
	mu       sync.Mutex
	sessions map[string]time.Time // token -> expiry
	failures []time.Time
	now      func() time.Time
}

func newOwnerAuth(wanted []byte) *ownerAuth {
	return &ownerAuth{wanted: wanted, source: "build", sessions: map[string]time.Time{}, now: time.Now}
}

func (a *ownerAuth) passwordRight(pass string) bool {
	sum := sha256.Sum256([]byte(pass))
	a.mu.Lock()
	wanted := a.wanted
	a.mu.Unlock()
	return subtle.ConstantTimeCompare(sum[:], wanted) == 1
}

// setWanted: the owner's password from now on. A change signs everyone out: a session opened with the old password
// is not one the owner's new password allowed.
func (a *ownerAuth) setWanted(sum []byte, source string) (changed bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if subtle.ConstantTimeCompare(sum, a.wanted) == 1 && a.source == source {
		return false
	}
	if subtle.ConstantTimeCompare(sum, a.wanted) != 1 {
		a.sessions = map[string]time.Time{}
	}
	a.wanted, a.source = append([]byte{}, sum...), source
	return true
}

func (a *ownerAuth) passwordSource() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.source
}

// authorized: a live session cookie, or the owner's Basic credentials from a client that sends them unasked.
func (a *ownerAuth) authorized(r *http.Request) bool {
	if c, e := r.Cookie(sessionCookie); e == nil && a.sessionLive(c.Value) {
		return true
	}
	user, pass, ok := r.BasicAuth()
	return ok && user == "owner" && a.passwordRight(pass)
}

func (a *ownerAuth) sessionLive(token string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[token]
	if !ok {
		return false
	}
	if !a.now().Before(exp) {
		delete(a.sessions, token)
		return false
	}
	return true
}

func (a *ownerAuth) newSession() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	token := hex.EncodeToString(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for t, exp := range a.sessions {
		if !now.Before(exp) {
			delete(a.sessions, t)
		}
	}
	for len(a.sessions) >= maxSessions { // the oldest goes first
		var oldest string
		var at time.Time
		for t, exp := range a.sessions {
			if oldest == "" || exp.Before(at) {
				oldest, at = t, exp
			}
		}
		delete(a.sessions, oldest)
	}
	a.sessions[token] = now.Add(sessionTTL)
	return token
}

// waitBeforeAttempt: how long until another password may be tried; 0 = now.
func (a *ownerAuth) waitBeforeAttempt() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	kept := a.failures[:0]
	for _, t := range a.failures {
		if now.Sub(t) < failureWindow {
			kept = append(kept, t)
		}
	}
	a.failures = kept
	if len(kept) < freeFailures {
		return 0
	}
	if wait := failureSpacing - now.Sub(kept[len(kept)-1]); wait > 0 {
		return wait
	}
	return 0
}

func (a *ownerAuth) recordFailure() {
	a.mu.Lock()
	a.failures = append(a.failures, a.now())
	a.mu.Unlock()
}

// safeNext: a path on this origin to return to after signing in, never another site.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") ||
		strings.HasPrefix(next, "/signin") || strings.ContainsAny(next, "\r\n") {
		return landingPage
	}
	return next
}

func secureCookie(r *http.Request) bool {
	// the platform's front ends TLS and forwards plain HTTP on the loopback: the browser always speaks HTTPS
	return r.Header.Get("X-Forwarded-Proto") != "http"
}

// ServeSignin: GET shows the page, POST checks the password.
func (a *ownerAuth) ServeSignin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if a.authorized(r) {
			http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
			return
		}
		signinPage(w, http.StatusOK, safeNext(r.URL.Query().Get("next")), "")
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if e := r.ParseForm(); e != nil {
			signinPage(w, http.StatusBadRequest, landingPage, "The form could not be read. Try again.")
			return
		}
		next := safeNext(r.PostForm.Get("next"))
		if wait := a.waitBeforeAttempt(); wait > 0 {
			signinPage(w, http.StatusTooManyRequests, next, "Too many wrong passwords. Wait a few seconds, then try again.")
			return
		}
		if !a.passwordRight(r.PostForm.Get("password")) {
			a.recordFailure()
			why := "That password is not right. It is the owner password set when this KVM Box image was built; set KVMBOX_OWNER_PASSWORD in the deployment's Secrets to use your own."
			if a.passwordSource() == "secrets" {
				why = "That password is not right. It is KVMBOX_OWNER_PASSWORD in this deployment's Secrets."
			}
			signinPage(w, http.StatusUnauthorized, next, why)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: a.newSession(), Path: "/", MaxAge: int(sessionTTL / time.Second),
			HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, next, http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
	}
}

// ServeSignout ends the session it is called with.
func (a *ownerAuth) ServeSignout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if c, e := r.Cookie(sessionCookie); e == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureCookie(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// refuse: a browser opening a page is sent to the sign-in page; anything else is told plainly, without a challenge.
func refuse(w http.ResponseWriter, r *http.Request) {
	navigation := r.Header.Get("Sec-Fetch-Mode") == "navigate" ||
		((r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.Contains(r.Header.Get("Accept"), "text/html"))
	if navigation {
		http.Redirect(w, r, "/signin?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Not signed in: open /signin in a browser.", http.StatusUnauthorized)
}

func signinPage(w http.ResponseWriter, status int, next, problem string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	// same-origin, not no-referrer: under no-referrer a browser sends "Origin: null" with the form, and the gateway
	// rightly refuses a request whose origin is not this site's
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	msg := ""
	if problem != "" {
		msg = `<p class="problem" role="alert">` + html.EscapeString(problem) + `</p>`
	}
	w.Write([]byte(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>KVM Box · sign in</title>
<style>
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--text:#16181d;--dim:#5b616e;--line:#d5d8de;--accent:#1f6feb;--bad:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161b22;--text:#e6e8eb;--dim:#9aa1ad;--line:#2d333b;--accent:#4c8dff;--bad:#ff7b72}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,sans-serif;padding:16px}
main{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:1.25rem;margin:0 0 4px}p{margin:0 0 16px;color:var(--dim);font-size:.92rem}
label{display:block;font-size:.9rem;margin-bottom:6px}
input[type=password]{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:transparent;color:var(--text);font:inherit}
input[type=password]:focus{outline:2px solid var(--accent);outline-offset:1px}
button{margin-top:16px;width:100%;padding:10px;border:0;border-radius:8px;background:var(--accent);color:#fff;font:inherit;font-weight:600;cursor:pointer}
.problem{color:var(--bad);margin:0 0 14px}.hint{margin:16px 0 0}a{color:var(--accent)}
</style></head><body><main>
<h1>KVM Box</h1><p>Sign in to open the desktop.</p>
` + msg + `<form method="post" action="/signin">
<input type="hidden" name="next" value="` + html.EscapeString(next) + `">
<label for="password">Owner password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Sign in</button>
</form><p class="hint">Streaming with Moonlight? After signing in, pair it at <a href="/moonlight">/moonlight</a>.</p></main></body></html>
`))
}
