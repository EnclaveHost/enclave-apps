package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTheHomeScreenOffersTheDesktopAndMoonlight(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "f9bb979a.app.enclave.host"
	w := httptest.NewRecorder()
	homePage(w, r)
	b := w.Body.String()
	for _, want := range []string{`href="/vnc.html?autoconnect=true&amp;resize=remote"`, `href="/moonlight"`, `action="/signout"`, "<code>f9bb979a.app.enclave.host</code>"} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %s", want)
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("no CSP")
	}
}

func TestSigningInLandsOnTheHomeScreen(t *testing.T) {
	if safeNext("") != "/" || safeNext("/signin") != "/" {
		t.Fatal("the default after sign-in is not the home screen")
	}
	if safeNext("/vnc.html?autoconnect=true") != "/vnc.html?autoconnect=true" {
		t.Fatal("a desktop link no longer returns to the desktop")
	}
}
