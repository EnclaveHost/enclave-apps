package main

// The desktop's drive survives a restart. A whole VM on a Linux Shield host has no disk that outlives it: vm-init
// mounts the verified root read-only under a tmpfs overlay, so every boot started from the image as built, with a new
// Sunshine identity and no paired Moonlight clients (Moonlight then answered "The client is not authorized.
// Certificate verification failed", 401), and none of the owner's files. RISC Box keeps its machine across restarts in
// an S3 bucket; KVM Box keeps its drive the same way: everything the guest wrote, exactly as the overlay records it
// (vm-init binds the overlay's upper layer read-only at /vm-rw), sealed and put in one object the Secrets name:
//
//	KVMBOX_STATE_URL                 https://ENDPOINT/BUCKET/OBJECT (path style)
//	KVMBOX_STATE_ACCESS_KEY_ID       S3 credentials for that object (SigV4)
//	KVMBOX_STATE_SECRET_ACCESS_KEY
//	KVMBOX_STATE_REGION              optional, default us-east-1
//	KVMBOX_STATE_KEY                 64 hex: the AES-256-GCM key the object is sealed with
//
// The bucket sees only ciphertext. `helper restore`, run by /vm/start before any desktop service, waits for the Secrets
// (the front serves them once the relay released them to this guest), fetches the object and lays it over the root:
// files, directories and links with their owners, modes and times, deletions (overlay whiteouts) and replaced
// directories (opaque ones). The gateway then seals the writes again and puts them back whenever they change (checked
// every few minutes, and right after a Moonlight pairing). Caches and the per-boot files are not kept. Open programs
// and their memory are not kept either: only the drive. Without these Secrets nothing is kept, as before.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	upperDir        = "/vm-rw/upper" // the overlay's upper layer (vm-init.c)
	applyRoot       = "/"
	restoredMark    = "/run/kvmbox-drive" // this boot's restore outcome: "ok" (save from now on) or "keep" (do not overwrite)
	stateCheckEvery = 3 * time.Minute
	stateHTTP       = &http.Client{Timeout: 10 * time.Minute}
	restoreWait     = 4 * time.Minute
)

const (
	stateAAD        = "kvm-box-drive-v1"
	maxArchiveBytes = 512 << 20 // compressed, before sealing: a drive bigger than this is not saved (and says so)
	opaqueXattr     = "trusted.overlay.opaque"
)

// skipped: what is not the owner's (the per-boot files /vm/start writes, caches the desktop rebuilds) and the mount
// point vm-init made (the first entry of the upper layer)
var skipped = []string{"vm-rw", "etc/machine-id", "etc/resolv.conf", "home/desktop/.cache", "var/cache", "var/tmp", "var/log", "root/.cache"}

func isSkipped(rel string) bool {
	for _, s := range skipped {
		if rel == s || strings.HasPrefix(rel, s+"/") {
			return true
		}
	}
	return false
}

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

// ---- the drive: the upper layer as a tar stream, and laid back over a root

// isWhiteout: overlayfs records a deleted lower file as a character device 0/0 of the same name
func isWhiteout(fi fs.FileInfo) bool {
	if fi.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Rdev == 0
}

func opaque(p string) bool {
	buf := make([]byte, 8)
	n, err := syscall.Getxattr(p, opaqueXattr, buf)
	return err == nil && n == 1 && buf[0] == 'y'
}

// archiveUpper writes the upper layer as gzip'd tar: regular files, directories, symlinks, whiteouts (TypeChar 0/0),
// opaque directories (a PAX record). Anything else (sockets, fifos, devices) is not the owner's data and is left out.
func archiveUpper(upper string, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	err := filepath.WalkDir(upper, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(upper, p)
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if isSkipped(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, _ := fi.Sys().(*syscall.Stat_t)
		h := &tar.Header{Name: rel, Mode: int64(fi.Mode().Perm() | fi.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky)), ModTime: fi.ModTime(), Format: tar.FormatPAX}
		if fi.Mode()&fs.ModeSetuid != 0 {
			h.Mode |= 0o4000
		}
		if fi.Mode()&fs.ModeSetgid != 0 {
			h.Mode |= 0o2000
		}
		if fi.Mode()&fs.ModeSticky != 0 {
			h.Mode |= 0o1000
		}
		h.Mode &= 0o7777
		if st != nil {
			h.Uid, h.Gid = int(st.Uid), int(st.Gid)
		}
		switch {
		case isWhiteout(fi):
			h.Typeflag = tar.TypeChar
		case fi.IsDir():
			h.Typeflag, h.Name = tar.TypeDir, rel+"/"
			if opaque(p) {
				h.PAXRecords = map[string]string{"SCHILY.xattr." + opaqueXattr: "y"}
			}
		case fi.Mode()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			h.Typeflag, h.Linkname = tar.TypeSymlink, t
		case fi.Mode().IsRegular():
			h.Typeflag, h.Size = tar.TypeReg, fi.Size()
		default:
			return nil
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, h.Size)
			f.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// upperDigest: what the upper layer holds (names, kinds, sizes, times, owners, modes), to tell whether it changed
func upperDigest(upper string) ([32]byte, error) {
	h := sha256.New()
	err := filepath.WalkDir(upper, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(upper, p)
		if rel != "." && isSkipped(filepath.ToSlash(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		st, _ := fi.Sys().(*syscall.Stat_t)
		var uid, gid uint32
		if st != nil {
			uid, gid = st.Uid, st.Gid
		}
		fmt.Fprintf(h, "%s\x00%v\x00%d\x00%d\x00%d:%d\x00%v\n", rel, fi.Mode(), fi.Size(), fi.ModTime().UnixNano(), uid, gid, d.IsDir() && opaque(p))
		return nil
	})
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, err
}

// within: root/rel, refused if rel climbs out of root
func within(root, rel string) (string, error) {
	clean := path.Clean("/" + strings.TrimSuffix(rel, "/"))
	if clean == "/" || strings.Contains(rel, "\x00") {
		return "", fmt.Errorf("an entry names %q", rel)
	}
	return filepath.Join(root, filepath.FromSlash(clean)), nil
}

// applyArchive lays a saved drive over root, in archive order (a directory before what is in it).
func applyArchive(root string, r io.Reader) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, err
	}
	tr := tar.NewReader(gz)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		rel := strings.TrimSuffix(h.Name, "/")
		if isSkipped(rel) {
			continue
		}
		dst, err := within(root, rel)
		if err != nil {
			return n, err
		}
		// what stands in the way of this entry goes (a deletion IS that, and nothing more)
		switch h.Typeflag {
		case tar.TypeChar:
			if err := os.RemoveAll(dst); err != nil {
				return n, err
			}
			n++
			continue
		case tar.TypeDir:
			if fi, err := os.Lstat(dst); err == nil && (!fi.IsDir() || h.PAXRecords["SCHILY.xattr."+opaqueXattr] == "y") {
				// a replaced directory shows only what the archive puts in it
				if err := os.RemoveAll(dst); err != nil {
					return n, err
				}
			}
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return n, err
			}
			os.Chmod(dst, fs.FileMode(h.Mode&0o777)|modeBits(h.Mode))
		case tar.TypeSymlink:
			if fi, err := os.Lstat(dst); err == nil && fi.IsDir() && fi.Mode()&fs.ModeSymlink == 0 {
				os.RemoveAll(dst)
			} else {
				os.Remove(dst)
			}
			if err := os.Symlink(h.Linkname, dst); err != nil {
				return n, err
			}
		case tar.TypeReg:
			if fi, err := os.Lstat(dst); err == nil && fi.IsDir() {
				os.RemoveAll(dst)
			}
			tmp := dst + ".kvmbox-restore"
			f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err != nil {
				return n, err
			}
			_, err = io.CopyN(f, tr, h.Size)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				os.Remove(tmp)
				return n, err
			}
			os.Chmod(tmp, fs.FileMode(h.Mode&0o777)|modeBits(h.Mode))
			os.Lchown(tmp, h.Uid, h.Gid)
			os.Chtimes(tmp, h.ModTime, h.ModTime)
			if err := os.Rename(tmp, dst); err != nil {
				return n, err
			}
			n++
			continue
		default:
			continue
		}
		os.Lchown(dst, h.Uid, h.Gid)
		if h.Typeflag != tar.TypeSymlink {
			os.Chtimes(dst, h.ModTime, h.ModTime)
		}
		n++
	}
}

func modeBits(m int64) fs.FileMode {
	var b fs.FileMode
	if m&0o4000 != 0 {
		b |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		b |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		b |= fs.ModeSticky
	}
	return b
}

// ---- restore (helper restore, before the desktop) and the keeper (in the gateway)

// restoreDrive: this boot's restore, run once by /vm/start. It always lets the boot go on: a drive that cannot be
// restored boots as the image was built, and says why. The outcome is left in restoredMark for the gateway.
func restoreDrive(readSecrets func() (map[string]string, error), sleep func(time.Duration)) string {
	mark := func(v, why string) string {
		os.WriteFile(restoredMark, []byte(v+"\n"), 0o600)
		log.Printf("helper restore: %s", why)
		return v
	}
	deadline := time.Now().Add(restoreWait)
	var secrets map[string]string
	for {
		s, err := readSecrets()
		if err == nil {
			secrets = s
			break
		}
		if time.Now().After(deadline) {
			// not knowing whether a drive was saved, never overwrite one: the gateway saves nothing this boot
			return mark("keep", fmt.Sprintf("the Secrets were not released in %v (%v): the drive is as built, and nothing is saved this boot", restoreWait, err))
		}
		sleep(5 * time.Second)
	}
	st, err := stateSettingsFrom(secrets)
	if err != nil {
		return mark("off", "the drive is not kept: "+err.Error())
	}
	if st == nil {
		return mark("off", "the Secrets name no KVMBOX_STATE_URL: the drive is not kept across restarts")
	}
	for try := 0; ; try++ {
		box, err := getSaved(st)
		if err != nil {
			if try < 5 {
				sleep(10 * time.Second)
				continue
			}
			return mark("keep", "the saved drive could not be read ("+err.Error()+"): the drive is as built, and nothing is saved this boot")
		}
		if box == nil {
			return mark("ok", "no drive saved yet: this boot's writes are saved from now on")
		}
		plain, err := unseal(st.Key, box)
		if err != nil {
			return mark("keep", "the saved drive does not open with KVMBOX_STATE_KEY: it is left in the bucket, and nothing is saved this boot")
		}
		n, err := applyArchive(applyRoot, bytes.NewReader(plain))
		if err != nil {
			return mark("keep", fmt.Sprintf("the saved drive was laid down only in part (%d entries; %v): nothing is saved this boot", n, err))
		}
		return mark("ok", fmt.Sprintf("the saved drive is restored (%d entries, %d bytes sealed)", n, len(box)))
	}
}

type stateKeeper struct {
	mu       sync.Mutex
	settings *stateSettings
	lastSum  [32]byte
	started  bool
}

var keeper = &stateKeeper{}

// configure is called with every Secrets read; the first usable settings start the keeper.
func (k *stateKeeper) configure(secrets map[string]string) {
	st, err := stateSettingsFrom(secrets)
	if err != nil || st == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.settings = st
	if !k.started {
		k.started = true
		go func() {
			for {
				k.saveIfChanged()
				time.Sleep(stateCheckEvery)
			}
		}()
	}
}

func (k *stateKeeper) saveIfChanged() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.settings == nil {
		return
	}
	if m, _ := os.ReadFile(restoredMark); strings.TrimSpace(string(m)) != "ok" {
		return // this boot did not settle its restore: saving now could overwrite the owner's drive with a fresh one
	}
	sum, err := upperDigest(upperDir)
	if err != nil || sum == k.lastSum {
		return
	}
	var buf bytes.Buffer
	if err := archiveUpper(upperDir, &buf); err != nil {
		log.Printf("helper: the drive was not saved (%v)", err)
		return
	}
	if buf.Len() > maxArchiveBytes {
		log.Printf("helper: the drive was not saved: its changes are %d MiB compressed, over %d MiB", buf.Len()>>20, maxArchiveBytes>>20)
		k.lastSum = sum
		return
	}
	box, err := seal(k.settings.Key, buf.Bytes())
	if err == nil {
		err = putSaved(k.settings, box)
	}
	if err != nil {
		log.Printf("helper: the drive was not saved (%v); trying again", err)
		return
	}
	k.lastSum = sum
	log.Printf("helper: the drive is saved (sealed, %d bytes) for the next restart", len(box))
}

// saveSoon: after a pairing, without waiting for the next check.
func (k *stateKeeper) saveSoon() { go func() { time.Sleep(3 * time.Second); k.saveIfChanged() }() }
