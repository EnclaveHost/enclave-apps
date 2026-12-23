// sia-s3/vm/launch runs sia-s3 inside its whole-VM guest. /vm/start starts it after the platform's front. It waits
// for the deployment's Secrets, which the front serves on the guest's loopback (GET http://127.0.0.1:9447/secrets, once
// the relay released them to this guest's attested report). It then runs the sia-s3 component under wasmtime, with
// those Secrets as environment variables. The app's own config (/vm/sia-s3.json) names them as "$NAME", and the app
// resolves them itself (sia-s3/src/config.rs).
//
// The app is restarted when it exits, and when the Secrets change (they are read again every few minutes), so a
// Secrets put reaches it without a new version. No secret value is ever logged.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"syscall"
	"time"
)

var name = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// reserved are names a Secret may not set: the ones this launcher gives the app, and the process basics.
var reserved = map[string]bool{"ENCLAVE_CONFIG": true, "ENCLAVE_PORTS": true, "ENCLAVE_MEM_MB": true, "ENCLAVE_EGRESS": true,
	"SIAS3_CONFIG": true, "PATH": true, "HOME": true, "LD_LIBRARY_PATH": true, "LD_PRELOAD": true}

// secrets reads the Secrets from the front. The answer is {"secrets": {NAME: value}}. Any other status is an error,
// carrying the front's own reason, which names no value.
func secrets(c *http.Client, url string) (map[string]string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("the front answered %d: %s", resp.StatusCode, e.Error)
	}
	var v struct {
		Secrets map[string]string `json:"secrets"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Secrets == nil {
		return nil, errors.New("the front's answer is not a set of Secrets")
	}
	out := map[string]string{}
	for k, s := range v.Secrets {
		if !name.MatchString(k) || reserved[k] || bytes.IndexByte([]byte(s), 0) >= 0 {
			log.Printf("Secret %q is not passed to the app: not a usable environment variable name or value", k)
			continue
		}
		out[k] = s
	}
	return out, nil
}

// argv is the wasmtime command line: the grants sia-s3 uses (a TCP listener on the loopback, outbound TCP, name
// lookups) and every Secret as an inherited environment variable. Nothing else of the guest reaches the app.
func argv(wasmtime, wasm string, memMiB int, env map[string]string) []string {
	a := []string{wasmtime, "run", "-S", "cli", "-S", "tcp", "-S", "inherit-network", "-S", "allow-ip-name-lookup",
		"-C", "cache=n", "-W", "max-memory-size=" + strconv.Itoa(memMiB<<20),
		"--env", "ENCLAVE_CONFIG", "--env", "ENCLAVE_PORTS", "--env", "ENCLAVE_MEM_MB"}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a = append(a, "--env", k)
	}
	return append(a, wasm)
}

func same(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func main() {
	url := flag.String("secrets", "http://127.0.0.1:9447/secrets", "the front's Secrets endpoint")
	wasmtime := flag.String("wasmtime", "/vm/wasmtime", "the wasmtime binary")
	wasm := flag.String("wasm", "/vm/sia-s3.wasm", "the sia-s3 component")
	config := flag.String("config", "/vm/sia-s3.json", "the app's config (Secrets named as $NAME)")
	port := flag.Int("port", 8000, "the loopback port the app listens on (the front's upstream)")
	memMiB := flag.Int("mem-mib", 4096, "the app's largest linear memory")
	every := flag.Duration("every", 5*time.Minute, "how often the Secrets are read again")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("sia-s3-launch: ")
	cfg, err := os.ReadFile(*config)
	if err != nil || !json.Valid(cfg) {
		log.Fatalf("the app config %s is not readable JSON", *config)
	}
	// the front is on the loopback: never through a proxy
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil}}

	wait := func() map[string]string {
		var last string
		for start := time.Now(); ; {
			s, err := secrets(c, *url)
			if err == nil {
				log.Printf("%d Secrets after %s", len(s), time.Since(start).Round(time.Second))
				return s
			}
			if err.Error() != last {
				log.Printf("waiting for the Secrets: %v", err)
				last = err.Error()
			}
			time.Sleep(10 * time.Second)
		}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	env := wait()
	for {
		cmd := exec.Command(*wasmtime)
		cmd.Args = argv(*wasmtime, *wasm, *memMiB, env)
		cmd.Env = []string{"PATH=/bin", "HOME=/tmp", "ENCLAVE_CONFIG=" + string(cfg),
			"ENCLAVE_PORTS=http:8000=" + strconv.Itoa(*port), "ENCLAVE_MEM_MB=" + strconv.Itoa(*memMiB)}
		for k, v := range env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Start(); err != nil {
			log.Fatalf("starting wasmtime: %v", err)
		}
		log.Printf("sia-s3 started (pid %d)", cmd.Process.Pid)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		tick := time.NewTicker(*every)
		restart := false
		for !restart {
			select {
			case err := <-done:
				log.Printf("sia-s3 exited (%v); starting it again in 5 s", err)
				time.Sleep(5 * time.Second)
				if s, err := secrets(c, *url); err == nil {
					env = s
				}
				restart = true
				done = nil
			case <-tick.C:
				s, err := secrets(c, *url)
				if err != nil {
					log.Printf("reading the Secrets again: %v (the app keeps the ones it has)", err)
				} else if !same(s, env) {
					log.Printf("the Secrets changed: restarting sia-s3")
					env, restart = s, true
				}
			case sig := <-stop:
				_ = cmd.Process.Signal(syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					_ = cmd.Process.Kill()
				}
				log.Printf("stopped (%v)", sig)
				return
			}
		}
		tick.Stop()
		if done != nil { // still running: the Secrets changed
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
	}
}
