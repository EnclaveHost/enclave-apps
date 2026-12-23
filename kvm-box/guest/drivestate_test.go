package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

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

func tarOf(t *testing.T, entries ...*tar.Header) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h.Format = tar.FormatPAX
		if h.ModTime.IsZero() {
			h.ModTime = time.Unix(1_800_000_000, 0)
		}
		tw.WriteHeader(h)
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(strings.Repeat("x", int(h.Size))))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestTheUpperLayerRoundTripsOverAFreshRoot(t *testing.T) {
	upper := t.TempDir()
	os.MkdirAll(filepath.Join(upper, "home/desktop/Documents"), 0o755)
	os.WriteFile(filepath.Join(upper, "home/desktop/Documents/notes.txt"), []byte("kept"), 0o640)
	os.Symlink("notes.txt", filepath.Join(upper, "home/desktop/Documents/link"))
	os.MkdirAll(filepath.Join(upper, "home/desktop/.cache/mozilla"), 0o755)
	os.WriteFile(filepath.Join(upper, "home/desktop/.cache/mozilla/big"), []byte("cache"), 0o600)
	os.MkdirAll(filepath.Join(upper, "vm-rw"), 0o700)
	os.WriteFile(filepath.Join(upper, "etc-machine-id-is-not-this"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(upper, "etc"), 0o755)
	os.WriteFile(filepath.Join(upper, "etc/machine-id"), []byte("per boot"), 0o444)
	var buf bytes.Buffer
	if err := archiveUpper(upper, &buf); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "home/desktop/Documents"), 0o755)
	os.WriteFile(filepath.Join(root, "home/desktop/Documents/notes.txt"), []byte("as built"), 0o644)
	n, err := applyArchive(root, bytes.NewReader(buf.Bytes()))
	if err != nil || n == 0 {
		t.Fatalf("apply: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "home/desktop/Documents/notes.txt")); string(b) != "kept" {
		t.Fatalf("the saved file is not back: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(root, "home/desktop/Documents/notes.txt")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if l, _ := os.Readlink(filepath.Join(root, "home/desktop/Documents/link")); l != "notes.txt" {
		t.Fatalf("link %q", l)
	}
	for _, gone := range []string{"home/desktop/.cache", "vm-rw", "etc/machine-id"} {
		if _, err := os.Lstat(filepath.Join(root, gone)); err == nil {
			t.Errorf("%s was saved", gone)
		}
	}
	a, _ := upperDigest(upper)
	os.WriteFile(filepath.Join(upper, "home/desktop/.cache/mozilla/big"), []byte("changed cache"), 0o600)
	b, _ := upperDigest(upper)
	os.WriteFile(filepath.Join(upper, "home/desktop/Documents/notes.txt"), []byte("edited"), 0o640)
	c, _ := upperDigest(upper)
	if a != b || b == c {
		t.Fatal("a cache change counted, or a file change did not")
	}
}

func TestDeletionsAndReplacedDirectoriesAreLaidDownAsTheOverlayRecordedThem(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "opt/app/old"), 0o755)
	os.WriteFile(filepath.Join(root, "opt/app/old/a"), []byte("1"), 0o644)
	os.WriteFile(filepath.Join(root, "opt/app/b"), []byte("2"), 0o644)
	os.WriteFile(filepath.Join(root, "etc/removed"), nil, 0o644)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/removed"), []byte("lower"), 0o644)
	arc := tarOf(t,
		&tar.Header{Name: "etc/removed", Typeflag: tar.TypeChar},                                                                             // a whiteout
		&tar.Header{Name: "opt/app/", Typeflag: tar.TypeDir, Mode: 0o755, PAXRecords: map[string]string{"SCHILY.xattr." + opaqueXattr: "y"}}, // replaced
		&tar.Header{Name: "opt/app/new", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3},
	)
	if _, err := applyArchive(root, bytes.NewReader(arc)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "etc/removed")); err == nil {
		t.Fatal("the deleted file is back")
	}
	entries, _ := os.ReadDir(filepath.Join(root, "opt/app"))
	if len(entries) != 1 || entries[0].Name() != "new" {
		t.Fatalf("the replaced directory holds %v", entries)
	}
	for _, bad := range []string{"../escape", "/../../etc/x", "a/../../b"} {
		if _, err := applyArchive(root, bytes.NewReader(tarOf(t, &tar.Header{Name: bad, Typeflag: tar.TypeReg, Mode: 0o644, Size: 1}))); err == nil {
			if _, err := os.Lstat(filepath.Join(filepath.Dir(root), "escape")); err == nil {
				t.Fatalf("%q wrote outside the root", bad)
			}
		}
	}
}

func TestEachRestoreOutcomeSaysWhetherTheGatewayMaySave(t *testing.T) {
	s3 := &fakeS3{objs: map[string][]byte{}}
	srv := httptest.NewTLSServer(s3)
	defer srv.Close()
	stateHTTP = srv.Client()
	dir := t.TempDir()
	restoredMark = filepath.Join(dir, "mark")
	applyRoot = t.TempDir()
	upperDir = t.TempDir()
	restoreWait = 50 * time.Millisecond
	nosleep := func(time.Duration) {}
	key := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	secrets := map[string]string{"KVMBOX_STATE_URL": srv.URL + "/bucket/kvm/f9bb979a", "KVMBOX_STATE_KEY": key,
		"KVMBOX_STATE_ACCESS_KEY_ID": "AK", "KVMBOX_STATE_SECRET_ACCESS_KEY": "SK"}
	have := func(m map[string]string) func() (map[string]string, error) {
		return func() (map[string]string, error) { return m, nil }
	}
	mark := func() string { b, _ := os.ReadFile(restoredMark); return strings.TrimSpace(string(b)) }

	if got := restoreDrive(func() (map[string]string, error) { return nil, errors.New("503 not released") }, nosleep); got != "keep" || mark() != "keep" {
		t.Fatalf("no Secrets: %s", got)
	}
	if got := restoreDrive(have(map[string]string{}), nosleep); got != "off" {
		t.Fatalf("no URL: %s", got)
	}
	if got := restoreDrive(have(secrets), nosleep); got != "ok" {
		t.Fatalf("nothing saved: %s", got)
	}
	// boot 1 saves its writes once, and not again while they are unchanged
	os.MkdirAll(filepath.Join(upperDir, "home/desktop/.config/sunshine/credentials"), 0o700)
	os.WriteFile(filepath.Join(upperDir, "home/desktop/.config/sunshine/sunshine_state.json"), []byte(`{"root":{"named_devices":[{"name":"warden"}]}}`), 0o600)
	k := &stateKeeper{}
	k.settings, _ = stateSettingsFrom(secrets)
	k.saveIfChanged()
	k.saveIfChanged()
	if s3.puts != 1 {
		t.Fatalf("puts %d", s3.puts)
	}
	for _, b := range s3.objs {
		if bytes.Contains(b, []byte("warden")) {
			t.Fatal("the bucket holds plaintext")
		}
	}
	// boot 2 lays it down
	if got := restoreDrive(have(secrets), nosleep); got != "ok" {
		t.Fatalf("saved: %s", got)
	}
	if b, _ := os.ReadFile(filepath.Join(applyRoot, "home/desktop/.config/sunshine/sunshine_state.json")); !bytes.Contains(b, []byte("warden")) {
		t.Fatalf("not restored: %q", b)
	}
	// another key: left alone, and the gateway saves nothing over it
	wrong := map[string]string{}
	for k, v := range secrets {
		wrong[k] = v
	}
	wrong["KVMBOX_STATE_KEY"] = strings.Repeat("09", 32)
	if got := restoreDrive(have(wrong), nosleep); got != "keep" {
		t.Fatalf("wrong key: %s", got)
	}
	os.WriteFile(filepath.Join(upperDir, "new-file"), []byte("x"), 0o600)
	k2 := &stateKeeper{}
	k2.settings, _ = stateSettingsFrom(wrong)
	k2.saveIfChanged()
	if s3.puts != 1 {
		t.Fatal("a boot that could not open the drive overwrote it")
	}
}
