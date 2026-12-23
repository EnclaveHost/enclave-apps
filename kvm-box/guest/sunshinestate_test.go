package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKeyPair(t *testing.T, cn string) (string, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// a Sunshine directory as a boot leaves it: a fresh identity, this boot's admin login, no clients
func freshSunshine(t *testing.T, admin string) {
	sunshineDir = t.TempDir()
	cf, kf, sf := stateFiles()
	os.MkdirAll(filepath.Dir(cf), 0o700)
	c, k := testKeyPair(t, "fresh")
	os.WriteFile(cf, []byte(c), 0o644)
	os.WriteFile(kf, []byte(k), 0o600)
	os.WriteFile(sf, []byte(`{"username":"owner","password":"`+admin+`","salt":"s","root":{"uniqueid":"99E86C3C","named_devices":[]}}`), 0o600)
}

func TestStateSettingsAreAllOrNothing(t *testing.T) {
	key := strings.Repeat("ab", 32)
	if s, err := stateSettingsFrom(map[string]string{}); s != nil || err != nil {
		t.Fatalf("no URL: nothing kept, no complaint (%v %v)", s, err)
	}
	ok := map[string]string{"KVMBOX_STATE_URL": "https://sia.example/bucket/kvm/f9bb", "KVMBOX_STATE_KEY": key,
		"KVMBOX_STATE_ACCESS_KEY_ID": "AK", "KVMBOX_STATE_SECRET_ACCESS_KEY": "SK"}
	s, err := stateSettingsFrom(ok)
	if err != nil || s.Region != "us-east-1" || len(s.Key) != 32 {
		t.Fatalf("usable settings: %+v %v", s, err)
	}
	for name, bad := range map[string]map[string]string{
		"http":      {"KVMBOX_STATE_URL": "http://sia.example/bucket/x"},
		"no object": {"KVMBOX_STATE_URL": "https://sia.example/bucket"},
		"query":     {"KVMBOX_STATE_URL": "https://sia.example/bucket/x?y=1"},
		"short key": {"KVMBOX_STATE_KEY": "abcd"},
		"no secret": {"KVMBOX_STATE_SECRET_ACCESS_KEY": ""},
		"no key id": {"KVMBOX_STATE_ACCESS_KEY_ID": ""},
		"not hex":   {"KVMBOX_STATE_KEY": strings.Repeat("zz", 32)},
	} {
		m := map[string]string{}
		for k, v := range ok {
			m[k] = v
		}
		for k, v := range bad {
			m[k] = v
		}
		if s, err := stateSettingsFrom(m); err == nil {
			t.Errorf("%s: accepted %+v", name, s)
		}
	}
}

func TestSealedStateOpensOnlyWithItsKey(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	box, err := seal(k1, []byte("paired clients"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, []byte("paired clients")) {
		t.Fatal("the bucket would see the plaintext")
	}
	if p, err := unseal(k1, box); err != nil || string(p) != "paired clients" {
		t.Fatalf("own key: %q %v", p, err)
	}
	if _, err := unseal(k2, box); err == nil {
		t.Fatal("another key opened it")
	}
	box[len(box)-1] ^= 1
	if _, err := unseal(k1, box); err == nil {
		t.Fatal("a changed byte was accepted")
	}
}

func TestMergeKeepsThisBootsAdminLoginAndTakesTheSavedClients(t *testing.T) {
	cur := []byte(`{"username":"owner","password":"NEWHASH","salt":"NEWSALT","root":{"uniqueid":"X","named_devices":[]}}`)
	saved := &savedState{V: 1, Root: json.RawMessage(`{"uniqueid":"99E86C3C","named_devices":[{"name":"warden","cert":"C","uuid":"U"}]}`)}
	out, err := mergeState(cur, saved)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(out, &m)
	if m["password"] != "NEWHASH" || m["salt"] != "NEWSALT" {
		t.Fatalf("the admin login changed: %s", out)
	}
	root := m["root"].(map[string]any)
	if root["uniqueid"] != "99E86C3C" || len(root["named_devices"].([]any)) != 1 {
		t.Fatalf("the saved clients are not in: %s", out)
	}
	if _, err := mergeState(cur, &savedState{Root: json.RawMessage(`[1]`)}); err == nil {
		t.Fatal("a root that is not an object was merged")
	}
}

func TestSigV4MatchesAnIndependentSigner(t *testing.T) {
	st := &stateSettings{URL: "https://s3.example.test/bucket/kvm/f9bb979a", AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", Region: "us-east-1"}
	req, _ := http.NewRequest("PUT", st.URL, bytes.NewReader([]byte("sealed")))
	sigV4(req, []byte("sealed"), st, time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC))
	// computed with a separate Python implementation of SigV4 (hashlib/hmac) over the same request
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261223/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=22dc33d45b83d6d943b7346f36bb4a3b54d0888a8978223d71091640ae004f5a"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("signature\n got %s\nwant %s", got, want)
	}
}

// fakeS3 stores one object per path and refuses unsigned requests
type fakeS3 struct {
	mu   sync.Mutex
	objs map[string][]byte
	puts int
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") {
		http.Error(w, "unsigned", 403)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case "GET":
		b, ok := f.objs[r.URL.Path]
		if !ok {
			http.Error(w, "NoSuchKey", 404)
			return
		}
		w.Write(b)
	case "PUT":
		b, _ := io.ReadAll(r.Body)
		f.objs[r.URL.Path] = b
		f.puts++
	}
}

func TestAPairingSurvivesARestart(t *testing.T) {
	s3 := &fakeS3{objs: map[string][]byte{}}
	srv := httptest.NewTLSServer(s3)
	defer srv.Close()
	stateHTTP = srv.Client()
	secrets := map[string]string{"KVMBOX_STATE_URL": srv.URL + "/bucket/kvm/f9bb979a", "KVMBOX_STATE_KEY": hex.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		"KVMBOX_STATE_ACCESS_KEY_ID": "AK", "KVMBOX_STATE_SECRET_ACCESS_KEY": "SK"}
	st, _ := stateSettingsFrom(secrets)

	// boot 1: nothing saved; the boot's state is put, then a client pairs and that is put too
	freshSunshine(t, "BOOT1")
	restarts := 0
	k := &stateKeeper{settings: st, restart: func() error { restarts++; return nil }}
	if !k.tryRestore() || restarts != 0 {
		t.Fatalf("boot 1: nothing to restore, no restart (%d)", restarts)
	}
	k.saveIfChanged()
	_, _, sf := stateFiles()
	raw, _ := os.ReadFile(sf)
	os.WriteFile(sf, bytes.Replace(raw, []byte(`"named_devices":[]`), []byte(`"named_devices":[{"name":"warden","cert":"MOONLIGHT","uuid":"U1"}]`), 1), 0o600)
	k.saveIfChanged()
	k.saveIfChanged() // unchanged: no third put
	if s3.puts != 2 {
		t.Fatalf("puts: %d", s3.puts)
	}
	cf, _, _ := stateFiles()
	identity, _ := os.ReadFile(cf)
	for _, b := range s3.objs {
		if bytes.Contains(b, []byte("MOONLIGHT")) || bytes.Contains(b, []byte("BEGIN")) {
			t.Fatal("the bucket holds plaintext")
		}
	}

	// boot 2: a new identity and admin login; the restore brings back boot 1's identity and client, not its login
	freshSunshine(t, "BOOT2")
	k2 := &stateKeeper{settings: st, restart: func() error { restarts++; return nil }}
	if !k2.tryRestore() || restarts != 1 {
		t.Fatalf("boot 2: restored and Sunshine restarted (%d)", restarts)
	}
	cf2, _, sf2 := stateFiles()
	got, _ := os.ReadFile(cf2)
	if !bytes.Equal(got, identity) {
		t.Fatal("Sunshine's identity is not boot 1's")
	}
	state, _ := os.ReadFile(sf2)
	if !bytes.Contains(state, []byte("MOONLIGHT")) || !bytes.Contains(state, []byte("BOOT2")) || bytes.Contains(state, []byte("BOOT1")) {
		t.Fatalf("boot 2's state: %s", state)
	}

	// a key that does not open the object leaves the files and the object alone
	freshSunshine(t, "BOOT3")
	other := *st
	other.Key = bytes.Repeat([]byte{9}, 32)
	k3 := &stateKeeper{settings: &other, restart: func() error { restarts++; return nil }}
	before := len(s3.objs[strings.TrimPrefix(st.URL, srv.URL)])
	if !k3.tryRestore() || restarts != 1 {
		t.Fatal("a state this key cannot open restarted Sunshine")
	}
	_, _, sf3 := stateFiles()
	if s, _ := os.ReadFile(sf3); bytes.Contains(s, []byte("MOONLIGHT")) {
		t.Fatal("restored with the wrong key")
	}
	if len(s3.objs[strings.TrimPrefix(st.URL, srv.URL)]) != before {
		t.Fatal("the object changed")
	}
}
