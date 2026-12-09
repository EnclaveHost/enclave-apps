package main

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTheSecretsNameTheOwnerPassword(t *testing.T) {
	sum := sha256.Sum256([]byte("mine"))
	if got, _ := ownerPasswordFrom(map[string]string{"KVMBOX_OWNER_PASSWORD": "mine"}); string(got) != string(sum[:]) {
		t.Fatal("the password's own hash")
	}
	if got, _ := ownerPasswordFrom(map[string]string{"KVMBOX_ACCESS_SHA256": strings.ToUpper(hexOf(sum[:]))}); string(got) != string(sum[:]) {
		t.Fatal("the hash given")
	}
	if got, err := ownerPasswordFrom(map[string]string{"OTHER": "x"}); got != nil || err != nil {
		t.Fatal("no password named")
	}
	if _, err := ownerPasswordFrom(map[string]string{"KVMBOX_ACCESS_SHA256": "nothex"}); err == nil {
		t.Fatal("a bad hash accepted")
	}
}

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	o := make([]byte, 0, 2*len(b))
	for _, c := range b {
		o = append(o, d[c>>4], d[c&15])
	}
	return string(o)
}

func signin(a *ownerAuth, pass string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/signin", strings.NewReader(url.Values{"password": {pass}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	a.ServeSignin(w, r)
	return w
}

func TestThePasswordInSecretsReplacesTheBuildsAndSignsOut(t *testing.T) {
	build := sha256.Sum256([]byte("built"))
	a := newOwnerAuth(build[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"secrets":{"KVMBOX_OWNER_PASSWORD":"from secrets"}}`))
	}))
	defer srv.Close()
	if signin(a, "built").Code != http.StatusSeeOther {
		t.Fatal("the build's password before the Secrets are read")
	}
	session := a.newSession()
	last := ""
	if !applySecrets(a, srv.URL, &last) {
		t.Fatal("the Secrets were not read")
	}
	if a.sessionLive(session) {
		t.Fatal("a session opened with the old password outlived the change")
	}
	if w := signin(a, "built"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "KVMBOX_OWNER_PASSWORD in this deployment") {
		t.Fatalf("the build's password still works, or the page does not say which one is asked: %d", w.Code)
	}
	if signin(a, "from secrets").Code != http.StatusSeeOther {
		t.Fatal("the password in Secrets")
	}
	// the same value again changes nothing: sessions stay
	session = a.newSession()
	applySecrets(a, srv.URL, &last)
	if !a.sessionLive(session) {
		t.Fatal("an unchanged password signed the owner out")
	}
}

func TestNoSecretsKeepsTheBuildsPassword(t *testing.T) {
	build := sha256.Sum256([]byte("built"))
	a := newOwnerAuth(build[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		w.Write([]byte(`{"error":"the relay answered 403"}`))
	}))
	defer srv.Close()
	last := ""
	if applySecrets(a, srv.URL, &last) || !strings.Contains(last, "503") {
		t.Fatalf("a refusal counted as read (%q)", last)
	}
	if applySecrets(a, "http://127.0.0.1:1/secrets", &last) {
		t.Fatal("nothing listening counted as read")
	}
	if w := signin(a, "built"); w.Code != http.StatusSeeOther {
		t.Fatal("the build's password stopped working")
	}
	if w := signin(a, "wrong"); !strings.Contains(w.Body.String(), "set KVMBOX_OWNER_PASSWORD") {
		t.Fatal("the page does not say how to use one's own password")
	}
}
