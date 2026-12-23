package main

// Moonlight pairing that survives a restart. Sunshine keeps its identity (credentials/cacert.pem and cakey.pem) and
// the Moonlight clients it paired (root.named_devices in sunshine_state.json) under /home/desktop/.config/sunshine, and
// a guest whose host gives it no disk of its own (a whole VM on a Linux Shield host) starts every boot with a new
// identity and no clients: Moonlight then answers "The client is not authorized. Certificate verification failed"
// (401) until it is paired again. RISC Box keeps its machine across restarts in an S3 bucket the same way.
//
// When the deployment's Secrets name a bucket object and a key, this file keeps that state there, encrypted:
//
//	KVMBOX_STATE_URL                 https://ENDPOINT/BUCKET/OBJECT (path style), e.g. https://sia.enclave.host/kvm/f9bb979a
//	KVMBOX_STATE_ACCESS_KEY_ID       S3 credentials for that object (SigV4)
//	KVMBOX_STATE_SECRET_ACCESS_KEY
//	KVMBOX_STATE_REGION              optional, default us-east-1
//	KVMBOX_STATE_KEY                 64 hex: the AES-256-GCM key the object is sealed with
//
// The bucket sees only ciphertext; what is sealed is Sunshine's certificate, its private key and the paired clients'
// certificates, never the admin login (a new one is made at every boot, desktop-start.sh). At the first Secrets read of
// a boot the object is fetched, opened and merged into Sunshine's files, and Sunshine is restarted on them; from then on
// the state is sealed and put back whenever it changes (a pairing, an unpairing). Without these Secrets nothing is kept,
// as before.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	sunshineDir     = "/home/desktop/.config/sunshine"
	stateCheckEvery = 30 * time.Second
	stateHTTP       = &http.Client{Timeout: 60 * time.Second}
)

const stateAAD = "kvm-box-sunshine-state-v1"

type stateSettings struct {
	URL, AccessKeyID, SecretAccessKey, Region string
	Key                                       []byte
}

// stateSettingsFrom: the settings the Secrets name, nil when they name none, or why they are unusable.
func stateSettingsFrom(s map[string]string) (*stateSettings, error) {
	raw := strings.TrimSpace(s["KVMBOX_STATE_URL"])
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Count(strings.Trim(u.Path, "/"), "/") < 1 || u.RawQuery != "" {
		return nil, errors.New("KVMBOX_STATE_URL is https://ENDPOINT/BUCKET/OBJECT")
	}
	key, err := hex.DecodeString(strings.TrimSpace(s["KVMBOX_STATE_KEY"]))
	if err != nil || len(key) != 32 {
		return nil, errors.New("KVMBOX_STATE_KEY is 64 hex digits")
	}
	st := &stateSettings{URL: raw, AccessKeyID: strings.TrimSpace(s["KVMBOX_STATE_ACCESS_KEY_ID"]),
		SecretAccessKey: strings.TrimSpace(s["KVMBOX_STATE_SECRET_ACCESS_KEY"]), Region: strings.TrimSpace(s["KVMBOX_STATE_REGION"]), Key: key}
	if st.AccessKeyID == "" || st.SecretAccessKey == "" {
		return nil, errors.New("KVMBOX_STATE_ACCESS_KEY_ID and KVMBOX_STATE_SECRET_ACCESS_KEY are both needed")
	}
	if st.Region == "" {
		st.Region = "us-east-1"
	}
	return st, nil
}

// savedState is what is sealed: Sunshine's identity and its paired clients (root minus nothing; it holds no secret of
// the admin login, which lives in the state file's top-level fields).
type savedState struct {
	V    int             `json:"v"`
	Cert string          `json:"cert"`
	Key  string          `json:"key"`
	Root json.RawMessage `json:"root"`
}

func seal(key []byte, plain []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, g.Seal(nil, nonce, plain, []byte(stateAAD))...), nil
}

func unseal(key []byte, box []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	if len(box) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("the saved state is too short")
	}
	return g.Open(nil, box[:g.NonceSize()], box[g.NonceSize():], []byte(stateAAD))
}

func stateFiles() (cert, key, state string) {
	return filepath.Join(sunshineDir, "credentials", "cacert.pem"), filepath.Join(sunshineDir, "credentials", "cakey.pem"),
		filepath.Join(sunshineDir, "sunshine_state.json")
}

// readState: Sunshine's identity and paired clients as they are on disk now.
func readState() (*savedState, error) {
	cf, kf, sf := stateFiles()
	cert, err := os.ReadFile(cf)
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(kf)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(sf)
	if err != nil {
		return nil, err
	}
	var st map[string]json.RawMessage
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("sunshine_state.json: %v", err)
	}
	root := st["root"]
	if len(root) == 0 {
		root = json.RawMessage("{}")
	}
	return &savedState{V: 1, Cert: string(cert), Key: string(key), Root: root}, nil
}

// mergeState: Sunshine's state file with `saved`'s root (its unique id and paired clients) in place of its own, every
// other field (the admin login this boot made) kept as it is.
func mergeState(current []byte, saved *savedState) ([]byte, error) {
	var st map[string]json.RawMessage
	if err := json.Unmarshal(current, &st); err != nil {
		return nil, fmt.Errorf("sunshine_state.json: %v", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(saved.Root, &root); err != nil {
		return nil, errors.New("the saved state's root is not an object")
	}
	st["root"] = saved.Root
	return json.MarshalIndent(st, "", "  ")
}

// writeState puts `saved` into Sunshine's files, as the desktop user owns them.
func writeState(saved *savedState) error {
	if !strings.Contains(saved.Cert, "BEGIN CERTIFICATE") || !strings.Contains(saved.Key, "PRIVATE KEY") {
		return errors.New("the saved state holds no certificate and key")
	}
	if _, err := tls.X509KeyPair([]byte(saved.Cert), []byte(saved.Key)); err != nil {
		return fmt.Errorf("the saved certificate and key do not match: %v", err)
	}
	cf, kf, sf := stateFiles()
	current, err := os.ReadFile(sf)
	if err != nil {
		return err
	}
	merged, err := mergeState(current, saved)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{{cf, []byte(saved.Cert), 0o644}, {kf, []byte(saved.Key), 0o600}, {sf, merged, 0o600}} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			return err
		}
		tmp := f.path + ".new"
		if err := os.WriteFile(tmp, f.data, f.mode); err != nil {
			return err
		}
		_ = os.Chown(tmp, 1000, 1000)
		if err := os.Rename(tmp, f.path); err != nil {
			return err
		}
	}
	return nil
}

// ---- S3 (path style, SigV4)

func sigV4(req *http.Request, body []byte, st *stateSettings, now time.Time) {
	payload := sha256.Sum256(body)
	ph := hex.EncodeToString(payload[:])
	amz := now.UTC().Format("20060102T150405Z")
	day := amz[:8]
	req.Header.Set("x-amz-date", amz)
	req.Header.Set("x-amz-content-sha256", ph)
	host := req.URL.Host
	names := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	vals := map[string]string{"host": host, "x-amz-content-sha256": ph, "x-amz-date": amz}
	sort.Strings(names)
	var ch strings.Builder
	for _, n := range names {
		ch.WriteString(n + ":" + vals[n] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, ch.String(), signed, ph}, "\n")
	scope := day + "/" + st.Region + "/s3/aws4_request"
	ch2 := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(ch2[:])
	mac := func(k []byte, m string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(m)); return h.Sum(nil) }
	k := mac(mac(mac(mac([]byte("AWS4"+st.SecretAccessKey), day), st.Region), "s3"), "aws4_request")
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		st.AccessKeyID, scope, signed, hex.EncodeToString(mac(k, toSign))))
}

// getSaved: the sealed object, or nil when nothing was saved yet (404).
func getSaved(st *stateSettings) ([]byte, error) {
	req, _ := http.NewRequest("GET", st.URL, nil)
	sigV4(req, nil, st, time.Now())
	resp, err := stateHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 404 {
		return nil, nil
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %d", resp.StatusCode)
	}
	return b, nil
}

func putSaved(st *stateSettings, box []byte) error {
	req, _ := http.NewRequest("PUT", st.URL, bytes.NewReader(box))
	req.ContentLength = int64(len(box))
	req.Header.Set("Content-Type", "application/octet-stream")
	sigV4(req, box, st, time.Now())
	resp, err := stateHTTP.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("PUT %d", resp.StatusCode)
	}
	return nil
}

// ---- the keeper: restore once a boot, then put back whatever changes

type stateKeeper struct {
	mu       sync.Mutex
	settings *stateSettings
	restored bool
	lastSum  [32]byte
	restart  func() error // restarts Sunshine on the files written (its admin API)
	started  bool
}

var keeper = &stateKeeper{restart: restartSunshine}

// configure is called with every Secrets read; the first usable settings start the keeper.
func (k *stateKeeper) configure(secrets map[string]string) {
	st, err := stateSettingsFrom(secrets)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil {
		if k.settings == nil {
			log.Printf("helper: Moonlight pairing is not kept across restarts: %v", err)
		}
		return
	}
	k.settings = st
	if st != nil && !k.started {
		k.started = true
		go k.run()
	}
}

func (k *stateKeeper) run() {
	for !k.tryRestore() {
		time.Sleep(stateCheckEvery)
	}
	for {
		k.saveIfChanged()
		time.Sleep(stateCheckEvery)
	}
}

// tryRestore: true once this boot's restore is settled (restored, or nothing saved yet).
func (k *stateKeeper) tryRestore() bool {
	k.mu.Lock()
	st := k.settings
	k.mu.Unlock()
	if _, _, sf := stateFiles(); !exists(sf) {
		return false // Sunshine has not written its files yet
	}
	box, err := getSaved(st)
	if err != nil {
		log.Printf("helper: the saved Moonlight pairing could not be read (%v); asking again", err)
		return false
	}
	if box != nil {
		plain, err := unseal(st.Key, box)
		var saved savedState
		if err == nil {
			err = json.Unmarshal(plain, &saved)
		}
		if err == nil && saved.V != 1 {
			err = errors.New("an unknown version")
		}
		if err == nil {
			err = writeState(&saved)
		}
		if err != nil {
			// a state this key cannot open is not overwritten blindly: the owner may have changed the key
			log.Printf("helper: the saved Moonlight pairing is not used (%v); it stays in the bucket until a new pairing replaces it", err)
		} else if err := k.restart(); err != nil {
			log.Printf("helper: the saved Moonlight pairing is restored, but Sunshine did not restart on it (%v)", err)
		} else {
			log.Printf("helper: the saved Moonlight pairing is restored: Sunshine's identity and its paired clients are the last boot's")
		}
	}
	k.mu.Lock()
	k.restored = true
	if cur, err := readState(); err == nil {
		k.lastSum = stateSum(cur)
		if box == nil {
			k.lastSum = [32]byte{} // nothing saved yet: the first check puts this boot's state
		}
	}
	k.mu.Unlock()
	return true
}

func stateSum(s *savedState) [32]byte {
	b, _ := json.Marshal(s)
	return sha256.Sum256(b)
}

func (k *stateKeeper) saveIfChanged() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.restored || k.settings == nil {
		return
	}
	cur, err := readState()
	if err != nil {
		return
	}
	sum := stateSum(cur)
	if sum == k.lastSum {
		return
	}
	plain, _ := json.Marshal(cur)
	box, err := seal(k.settings.Key, plain)
	if err == nil {
		err = putSaved(k.settings, box)
	}
	if err != nil {
		log.Printf("helper: the Moonlight pairing was not saved (%v); trying again", err)
		return
	}
	k.lastSum = sum
	log.Printf("helper: the Moonlight pairing is saved (sealed) for the next restart")
}

// saveSoon: after a pairing, without waiting for the next check.
func (k *stateKeeper) saveSoon() { go func() { time.Sleep(3 * time.Second); k.saveIfChanged() }() }

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// restartSunshine asks Sunshine's admin API to restart, so it reads the files written.
func restartSunshine() error {
	pass, err := os.ReadFile(sunshinePasswordFile)
	if err != nil {
		return err
	}
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	req, _ := http.NewRequest("POST", sunshineAPI+"/api/restart", strings.NewReader("{}"))
	req.SetBasicAuth("owner", strings.TrimSpace(string(pass)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		// Sunshine drops the connection as it restarts
		if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "reset") {
			return nil
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("restart %d", resp.StatusCode)
	}
	return nil
}
