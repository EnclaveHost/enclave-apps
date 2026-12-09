package main

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testPassword = "correct horse battery staple"

func testAuth() (*ownerAuth, *time.Time) {
	sum := sha256.Sum256([]byte(testPassword))
	a := newOwnerAuth(sum[:])
	clock := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return clock }
	return a, &clock
}

// gate is the gateway's order of checks, with a stand-in for everything behind it.
func gate(a *ownerAuth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
			http.Error(w, "Origin refused", 403)
			return
		}
		switch r.URL.Path {
		case "/signin":
			a.ServeSignin(w, r)
			return
		case "/signout":
			a.ServeSignout(w, r)
			return
		}
		if !a.authorized(r) {
			refuse(w, r)
			return
		}
		w.Write([]byte("desktop"))
	})
}

func post(h http.Handler, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://box.example/signin", strings.NewReader(form.Encode()))
	r.Host = "box.example"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://box.example")
	r.Header.Set("X-Forwarded-Proto", "https")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func get(h http.Handler, path string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://box.example"+path, nil)
	r.Host = "box.example"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func sessionOf(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func noChallenge(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if v := w.Header().Get("WWW-Authenticate"); v != "" {
		t.Fatalf("a response asked for the browser prompt: %q", v)
	}
}

func TestBrowserIsSentToTheSigninPageNotThePrompt(t *testing.T) {
	a, _ := testAuth()
	h := gate(a)
	w := get(h, "/vnc.html?autoconnect=true", map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate"})
	noChallenge(t, w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/signin?next=%2Fvnc.html%3Fautoconnect%3Dtrue" {
		t.Fatalf("want a redirect to the sign-in page, got %d %q", w.Code, w.Header().Get("Location"))
	}
	page := get(h, "/signin?next=%2Fvnc.html", nil)
	if page.Code != 200 || !strings.Contains(page.Body.String(), `type="password"`) || !strings.Contains(page.Body.String(), `value="/vnc.html"`) {
		t.Fatalf("sign-in page: %d %s", page.Code, page.Body.String())
	}
	noChallenge(t, page)
	// not a page: a plain refusal, still without the prompt
	api := get(h, "/api/desktop", map[string]string{"Accept": "application/json"})
	noChallenge(t, api)
	if api.Code != http.StatusUnauthorized {
		t.Fatalf("api without a session: %d", api.Code)
	}
}

func TestWrongPasswordSaysSo(t *testing.T) {
	a, _ := testAuth()
	w := post(gate(a), url.Values{"password": {"nope"}, "next": {"/vnc.html"}})
	noChallenge(t, w)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "That password is not right") {
		t.Fatalf("wrong password: %d %s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("a wrong password set a cookie")
	}
	if !strings.Contains(w.Body.String(), `value="/vnc.html"`) {
		t.Fatal("the page forgot where to go after signing in")
	}
}

func TestRightPasswordGivesASessionAndReturnsWhereItWasGoing(t *testing.T) {
	a, clock := testAuth()
	h := gate(a)
	w := post(h, url.Values{"password": {testPassword}, "next": {"/vnc.html?autoconnect=true"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vnc.html?autoconnect=true" {
		t.Fatalf("right password: %d %q", w.Code, w.Header().Get("Location"))
	}
	c := sessionOf(t, w)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	if got := get(h, "/vnc.html", map[string]string{"Accept": "text/html"}, c); got.Code != 200 || got.Body.String() != "desktop" {
		t.Fatalf("with the session: %d %s", got.Code, got.Body.String())
	}
	// a signed-in visit to the page goes straight on
	if got := get(h, "/signin", nil, c); got.Code != http.StatusSeeOther || got.Header().Get("Location") != landingPage {
		t.Fatalf("signed-in sign-in page: %d %q", got.Code, got.Header().Get("Location"))
	}
	// it expires
	*clock = clock.Add(sessionTTL)
	if got := get(h, "/api/desktop", nil, c); got.Code != http.StatusUnauthorized {
		t.Fatalf("expired session still accepted: %d", got.Code)
	}
}

func TestSignoutEndsTheSession(t *testing.T) {
	a, _ := testAuth()
	h := gate(a)
	c := sessionOf(t, post(h, url.Values{"password": {testPassword}}))
	r := httptest.NewRequest("POST", "https://box.example/signout", nil)
	r.Host = "box.example"
	r.AddCookie(c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/signin" {
		t.Fatalf("sign out: %d %q", w.Code, w.Header().Get("Location"))
	}
	if got := get(h, "/api/desktop", nil, c); got.Code != http.StatusUnauthorized {
		t.Fatalf("the session outlived sign-out: %d", got.Code)
	}
}

func TestScriptsMaySendTheOwnerPasswordUnasked(t *testing.T) {
	a, _ := testAuth()
	h := gate(a)
	r := httptest.NewRequest("GET", "https://box.example/api/desktop", nil)
	r.Host = "box.example"
	r.SetBasicAuth("owner", testPassword)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("basic credentials: %d", w.Code)
	}
	r.SetBasicAuth("someone", testPassword)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("another user name accepted: %d", w.Code)
	}
	noChallenge(t, w)
}

func TestAnotherSitesFormIsRefused(t *testing.T) {
	a, _ := testAuth()
	r := httptest.NewRequest("POST", "https://box.example/signin", strings.NewReader("password="+url.QueryEscape(testPassword)))
	r.Host = "box.example"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	gate(a).ServeHTTP(w, r)
	if w.Code != 403 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("cross-site sign-in: %d", w.Code)
	}
}

func TestNextNeverLeavesTheSite(t *testing.T) {
	for _, n := range []string{"", "https://evil.example/", "//evil.example/x", "/\\evil.example", "/signin?next=/x", "/x\r\nSet-Cookie: a=b", "javascript:alert(1)"} {
		if got := safeNext(n); got != landingPage {
			t.Errorf("safeNext(%q) = %q", n, got)
		}
	}
	for _, n := range []string{"/vnc.html", "/vnc.html?autoconnect=true&resize=remote", "/api/desktop"} {
		if got := safeNext(n); got != n {
			t.Errorf("safeNext(%q) = %q", n, got)
		}
	}
}

func TestRepeatedWrongPasswordsAreSpacedOut(t *testing.T) {
	a, clock := testAuth()
	h := gate(a)
	for i := 0; i < freeFailures; i++ {
		if w := post(h, url.Values{"password": {"nope"}}); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := post(h, url.Values{"password": {testPassword}}); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "Too many wrong passwords") {
		t.Fatalf("an attempt right after the free ones: %d", w.Code)
	}
	*clock = clock.Add(failureSpacing)
	if w := post(h, url.Values{"password": {testPassword}}); w.Code != http.StatusSeeOther {
		t.Fatalf("after the spacing the right password: %d", w.Code)
	}
	*clock = clock.Add(failureWindow)
	if a.waitBeforeAttempt() != 0 {
		t.Fatal("old failures still counted after the window")
	}
}

func TestPageEscapesWhatItEchoes(t *testing.T) {
	w := httptest.NewRecorder()
	signinPage(w, 200, `/x"><script>alert(1)</script>`, "")
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("next was not escaped")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("no content security policy")
	}
}

// A browser sends "Origin: null" with a form posted from a page whose referrer policy is no-referrer, and the gateway
// refuses that. The page must therefore let the browser name this site as the form's origin.
func TestTheFormIsPostedWithThisSitesOrigin(t *testing.T) {
	w := httptest.NewRecorder()
	signinPage(w, 200, landingPage, "")
	if p := w.Header().Get("Referrer-Policy"); p == "no-referrer" || p == "" {
		t.Fatalf("referrer policy %q makes a browser post the form with Origin: null", p)
	}
	a, _ := testAuth()
	r := httptest.NewRequest("POST", "https://box.example/signin", strings.NewReader("password="+url.QueryEscape(testPassword)))
	r.Host = "box.example"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "null")
	rec := httptest.NewRecorder()
	gate(a).ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("a null origin should still be refused, got %d", rec.Code)
	}
}
