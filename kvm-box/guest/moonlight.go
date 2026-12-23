package main

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

var tunnelSlots = make(chan struct{}, 32)
var moonlightTCP = map[int]bool{47984: true, 47989: true, 48010: true}
var moonlightUDP = map[int]bool{47998: true, 47999: true, 48000: true}

// Only fixed Sunshine ports are reachable. Authorization is checked by the gateway.
func moonlightTunnel(w http.ResponseWriter, r *http.Request) {
	port, _ := strconv.Atoi(r.URL.Query().Get("port"))
	transport := r.URL.Query().Get("transport")
	if r.Method != "GET" || r.Header.Get("Upgrade") != "kvm-box-tunnel" || (transport != "tcp" && transport != "udp") || (transport == "tcp" && !moonlightTCP[port]) || (transport == "udp" && !moonlightUDP[port]) {
		http.Error(w, "Invalid tunnel", 400)
		return
	}
	select {
	case tunnelSlots <- struct{}{}:
		defer func() { <-tunnelSlots }()
	default:
		http.Error(w, "Too many tunnels", 429)
		return
	}
	up, err := net.DialTimeout(transport, fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		http.Error(w, "Streaming server unavailable", 503)
		return
	}
	defer up.Close()
	client, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: kvm-box-tunnel\r\n\r\n")
	if rw.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	if transport == "tcp" {
		go func() { io.Copy(up, rw); done <- struct{}{} }()
		go func() { io.Copy(client, up); done <- struct{}{} }()
	} else {
		go func() {
			defer func() { done <- struct{}{} }()
			var h [2]byte
			buf := make([]byte, 65535)
			for {
				client.SetReadDeadline(time.Now().Add(90 * time.Second))
				if _, e := io.ReadFull(rw, h[:]); e != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(h[:]))
				if n == 0 {
					return
				}
				if _, e := io.ReadFull(rw, buf[:n]); e != nil {
					return
				}
				if _, e := up.Write(buf[:n]); e != nil {
					return
				}
			}
		}()
		go func() {
			defer func() { done <- struct{}{} }()
			buf := make([]byte, 65537)
			for {
				up.SetReadDeadline(time.Now().Add(90 * time.Second))
				n, e := up.Read(buf[2:])
				if e != nil {
					return
				}
				binary.BigEndian.PutUint16(buf[:2], uint16(n))
				client.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, e = client.Write(buf[:n+2]); e != nil {
					return
				}
			}
		}()
	}
	<-done
}

// Sunshine's admin credential never leaves the guest. Only its PIN operation is exposed.
var (
	sunshineAPI          = "https://127.0.0.1:47990"
	sunshinePasswordFile = "/run/sunshine-password"
)

// pairSunshine hands a Moonlight client's PIN to Sunshine for the ONE pairing it is waiting on. -> HTTP status, reply JSON
func pairSunshine(pin, name string) (int, []byte) {
	if len(pin) != 4 {
		return 400, []byte(`{"status":false,"error":"The PIN is the four digits Moonlight shows."}`)
	}
	for _, digit := range pin {
		if digit < '0' || digit > '9' {
			return 400, []byte(`{"status":false,"error":"The PIN is the four digits Moonlight shows."}`)
		}
	}
	if name == "" {
		name = "KVM Box owner"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	pass, err := os.ReadFile(sunshinePasswordFile)
	if err != nil {
		return 503, []byte(`{"status":false,"error":"Sunshine is not ready yet. Try again in a minute."}`)
	}
	// Loopback inside this measured guest; Sunshine uses a locally generated cert.
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	pending, _ := http.NewRequest("GET", sunshineAPI+"/api/pin", nil)
	pending.SetBasicAuth("owner", strings.TrimSpace(string(pass)))
	list, e := c.Do(pending)
	if e != nil {
		return 503, []byte(`{"status":false,"error":"Sunshine is unavailable."}`)
	}
	var requests struct {
		Pairings []struct {
			ID string `json:"id"`
		} `json:"pairings"`
	}
	e = json.NewDecoder(io.LimitReader(list.Body, 4096)).Decode(&requests)
	list.Body.Close()
	if e != nil || list.StatusCode != 200 {
		return 502, []byte(`{"status":false,"error":"The pending pairing could not be read."}`)
	}
	if len(requests.Pairings) != 1 {
		return 409, []byte(`{"status":false,"error":"Start pairing in one Moonlight client, then submit its PIN."}`)
	}
	payload, _ := json.Marshal(map[string]string{"pairing_id": requests.Pairings[0].ID, "pin": pin, "name": name})
	req, _ := http.NewRequest("POST", sunshineAPI+"/api/pin", strings.NewReader(string(payload)))
	req.SetBasicAuth("owner", strings.TrimSpace(string(pass)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 503, []byte(`{"status":false,"error":"Sunshine is unavailable."}`)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, body
}

func moonlightPair(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("X-KVM-Box-Request") != "1" {
		http.Error(w, "Explicit POST required", 403)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil {
		http.Error(w, "Invalid request", 400)
		return
	}
	var input struct {
		Pin  string `json:"pin"`
		Name string `json:"name"`
	}
	if json.Unmarshal(body, &input) != nil {
		http.Error(w, "Invalid PIN", 400)
		return
	}
	status, reply := pairSunshine(input.Pin, input.Name)
	if status == 200 {
		keeper.saveSoon() // a new client: put it where the next boot finds it
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(reply)
}
