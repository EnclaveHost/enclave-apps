package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// a stand-in Sunshine: its admin API on /api/pin, with `pending` pairings waiting
func fakeSunshine(t *testing.T, pending int, accept bool) (got *map[string]string) {
	t.Helper()
	got = &map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "owner" || p != "s3cret" {
			w.WriteHeader(401)
			return
		}
		if r.Method == "GET" {
			list := []map[string]string{}
			for i := 0; i < pending; i++ {
				list = append(list, map[string]string{"id": "req-1"})
			}
			json.NewEncoder(w).Encode(map[string]any{"pairings": list})
			return
		}
		json.NewDecoder(r.Body).Decode(got)
		json.NewEncoder(w).Encode(map[string]any{"status": accept})
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pw"), []byte("s3cret\n"), 0o600)
	oldAPI, oldPw := sunshineAPI, sunshinePasswordFile
	sunshineAPI, sunshinePasswordFile = srv.URL, filepath.Join(dir, "pw")
	t.Cleanup(func() { sunshineAPI, sunshinePasswordFile = oldAPI, oldPw })
	return got
}

func postPair(pin, name string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/moonlight", strings.NewReader(url.Values{"pin": {pin}, "name": {name}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = "f9bb979a.app.enclave.host"
	w := httptest.NewRecorder()
	moonlightPage(w, r)
	return w
}

func TestThePageNamesTheHostToAddInMoonlight(t *testing.T) {
	r := httptest.NewRequest("GET", "/moonlight", nil)
	r.Host = "f9bb979a.app.enclave.host"
	w := httptest.NewRecorder()
	moonlightPage(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<code>f9bb979a.app.enclave.host</code>") || !strings.Contains(w.Body.String(), `name="pin"`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatal("no CSP")
	}
}

func TestAPinFromThePagePairsTheWaitingClient(t *testing.T) {
	got := fakeSunshine(t, 1, true)
	w := postPair("4821", "My laptop")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Paired.") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if (*got)["pin"] != "4821" || (*got)["pairing_id"] != "req-1" || (*got)["name"] != "My laptop" {
		t.Fatalf("Sunshine was asked %v", *got)
	}
}

func TestThePageSaysWhyPairingDidNotHappen(t *testing.T) {
	fakeSunshine(t, 0, true)
	if w := postPair("4821", ""); w.Code != 409 || !strings.Contains(w.Body.String(), "Start pairing in one Moonlight client") {
		t.Fatalf("no pending: %d %s", w.Code, w.Body.String())
	}
	fakeSunshine(t, 1, false)
	if w := postPair("4821", ""); w.Code != 400 || !strings.Contains(w.Body.String(), "did not accept that PIN") {
		t.Fatalf("refused: %d %s", w.Code, w.Body.String())
	}
	got := fakeSunshine(t, 1, true)
	for _, bad := range []string{"12", "12a4", "12345"} {
		if w := postPair(bad, ""); w.Code != 400 || !strings.Contains(w.Body.String(), "four digits") {
			t.Fatalf("%q: %d", bad, w.Code)
		}
	}
	if len(*got) != 0 {
		t.Fatal("a bad PIN reached Sunshine")
	}
}

func TestThePageEscapesWhatItEchoes(t *testing.T) {
	r := httptest.NewRequest("GET", "/moonlight", nil)
	r.Host = "<script>x</script>"
	w := httptest.NewRecorder()
	moonlightPage(w, r)
	if strings.Contains(w.Body.String(), "<script>x") {
		t.Fatal("unescaped host")
	}
}
