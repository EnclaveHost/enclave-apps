package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecretsPassesUsableNamesOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"secrets":{"SIA_APP_KEY":"k","S3_ACCESS_KEY_ID":"a","PATH":"/evil","ENCLAVE_CONFIG":"{}","lower":"x","LD_PRELOAD":"/x.so"}}`))
	}))
	defer srv.Close()
	s, err := secrets(srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 2 || s["SIA_APP_KEY"] != "k" || s["S3_ACCESS_KEY_ID"] != "a" {
		t.Fatalf("got %v", s)
	}
}

func TestSecretsRefusalCarriesTheFrontsReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(503)
		w.Write([]byte(`{"error":"the relay has not released them yet"}`))
	}))
	defer srv.Close()
	_, err := secrets(srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "not released") {
		t.Fatalf("got %v", err)
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"other":1}`)) }))
	defer srv2.Close()
	if _, err := secrets(srv2.Client(), srv2.URL); err == nil {
		t.Fatal("an answer without secrets was taken")
	}
}

func TestArgvNamesEverySecretButNoValue(t *testing.T) {
	a := strings.Join(argv("/vm/wasmtime", "/vm/sia-s3.wasm", 4096, map[string]string{"B": "secret-b", "A": "secret-a"}), " ")
	want := "/vm/wasmtime run -S cli -S tcp -S inherit-network -S allow-ip-name-lookup -C cache=n -W max-memory-size=4294967296 " +
		"--env ENCLAVE_CONFIG --env ENCLAVE_PORTS --env ENCLAVE_MEM_MB --env A --env B /vm/sia-s3.wasm"
	if a != want {
		t.Fatalf("got  %s\nwant %s", a, want)
	}
	if strings.Contains(a, "secret-") {
		t.Fatal("a secret value is on the command line")
	}
}

func TestSame(t *testing.T) {
	if !same(map[string]string{"A": "1"}, map[string]string{"A": "1"}) || same(map[string]string{"A": "1"}, map[string]string{"A": "2"}) ||
		same(map[string]string{"A": "1"}, map[string]string{"B": "1"}) || same(map[string]string{}, map[string]string{"A": "1"}) {
		t.Fatal("same is wrong")
	}
}
