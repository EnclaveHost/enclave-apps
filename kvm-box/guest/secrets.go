package main

// The owner password from the deployment's Secrets. Where the platform's front releases them to the guest (a whole VM
// on a Linux Shield host, isolation/vmboot/front/secrets.go), it serves them on the guest's loopback; the gateway asks
// there and, when they name a password, uses it instead of the one fixed at build:
//
//	KVMBOX_OWNER_PASSWORD   the password itself
//	KVMBOX_ACCESS_SHA256    or its SHA-256, 64 hex
//
// The values are asked for again every few minutes, so a change in Secrets reaches a running desktop. Where nothing
// answers (another platform, or Secrets not released yet), the build's password stays.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const secretsURL = "http://127.0.0.1:9447/secrets"

var secretsClient = &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{Proxy: nil}}

// ownerPasswordFrom: the sha256 the Secrets name, or nil when they name none.
func ownerPasswordFrom(secrets map[string]string) ([]byte, error) {
	if p, ok := secrets["KVMBOX_OWNER_PASSWORD"]; ok && p != "" {
		sum := sha256.Sum256([]byte(p))
		return sum[:], nil
	}
	if h, ok := secrets["KVMBOX_ACCESS_SHA256"]; ok && h != "" {
		b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(h)))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("KVMBOX_ACCESS_SHA256 is not 64 hex")
		}
		return b, nil
	}
	return nil, nil
}

func fetchSecrets(url string) (map[string]string, error) {
	resp, err := secretsClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var body struct {
		Secrets map[string]string `json:"secrets"`
		Error   string            `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%d %s", resp.StatusCode, body.Error)
	}
	if body.Secrets == nil {
		body.Secrets = map[string]string{}
	}
	return body.Secrets, nil
}

const (
	secretsFirstRetry = 2 * time.Second
	secretsMaxRetry   = 2 * time.Minute
	secretsRefresh    = 5 * time.Minute
)

// followSecrets runs for the gateway's life. Each round asks once and applies what the Secrets name; a failure keeps
// whatever password is in force and retries sooner, backing off to secretsMaxRetry.
func followSecrets(auth *ownerAuth, url string, sleep func(time.Duration)) {
	wait := secretsFirstRetry
	lastErr := ""
	for {
		if applySecrets(auth, url, &lastErr) {
			wait = secretsFirstRetry
			sleep(secretsRefresh)
			continue
		}
		sleep(wait)
		if wait *= 2; wait > secretsMaxRetry {
			wait = secretsMaxRetry
		}
	}
}

// applySecrets: one round; true when the Secrets were read (whether or not they name a password).
func applySecrets(auth *ownerAuth, url string, lastErr *string) bool {
	secrets, err := fetchSecrets(url)
	if err == nil {
		keeper.configure(secrets) // the Moonlight pairing kept across restarts, when the Secrets name where (sunshinestate.go)
		var sum []byte
		if sum, err = ownerPasswordFrom(secrets); err == nil {
			*lastErr = ""
			if sum != nil && auth.setWanted(sum, "secrets") {
				log.Printf("helper: the owner password is now the one in the deployment's Secrets")
			}
			return true
		}
	}
	if e := err.Error(); e != *lastErr { // say each new reason once, not every retry
		*lastErr = e
		log.Printf("helper: the deployment's Secrets are not read (%v); the owner password in force (%s) stays", err, auth.passwordSource())
	}
	return false
}
