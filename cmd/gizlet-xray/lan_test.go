package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLANSubmitSuccessKeepsDoneStatus(t *testing.T) {
	vmess := `{"v":"2","ps":"Test-Node","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"tcp"}`
	sub := base64.StdEncoding.EncodeToString([]byte("vmess://" + base64.StdEncoding.EncodeToString([]byte(vmess))))
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sub))
	}))
	defer subServer.Close()

	tmp := t.TempDir()
	statePath = filepath.Join(tmp, "config.json")
	configPath = filepath.Join(tmp, "xray.config.json")
	xrayBin = "/bin/true"
	mu.Lock()
	state = State{}
	mu.Unlock()

	qrPath := filepath.Join(tmp, "qr.png")
	if err := os.WriteFile(qrPath, []byte("png"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &lanSession{Token: "tok123", QRPath: qrPath, Expires: time.Now().Add(time.Minute)}
	lanMu.Lock()
	lan = s
	lanMu.Unlock()
	t.Cleanup(func() {
		lanMu.Lock()
		lan = nil
		lanMu.Unlock()
		mu.Lock()
		state = State{}
		mu.Unlock()
	})

	form := url.Values{"url": {subServer.URL}}
	req := httptest.NewRequest(http.MethodPost, "/submit?t=tok123", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.168.1.20:5555"
	rec := httptest.NewRecorder()
	lanHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "导入成功") {
		t.Fatalf("submit response: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// The shutdown goroutine removes the QR image; the completion state stays.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(qrPath); os.IsNotExist(err) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(qrPath); !os.IsNotExist(err) {
		t.Fatalf("QR image was not removed after successful submit")
	}
	st := lanStatus()
	if st["active"] != false || st["done"] != true || st["success"] != true {
		t.Fatalf("unexpected status after submit: %v", st)
	}
	if st["node_count"] != 1 {
		t.Fatalf("node_count = %v, want 1", st["node_count"])
	}
	if _, expired := st["expired"]; expired {
		t.Fatalf("successful session must not report expired: %v", st)
	}
}

func TestLANSubmitFailureKeepsSessionAlive(t *testing.T) {
	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer badServer.Close()

	tmp := t.TempDir()
	statePath = filepath.Join(tmp, "config.json")
	configPath = filepath.Join(tmp, "xray.config.json")
	xrayBin = "/bin/true"
	qrPath := filepath.Join(tmp, "qr.png")
	if err := os.WriteFile(qrPath, []byte("png"), 0600); err != nil {
		t.Fatal(err)
	}
	s := &lanSession{Token: "tok456", QRPath: qrPath, Expires: time.Now().Add(time.Minute)}
	lanMu.Lock()
	lan = s
	lanMu.Unlock()
	t.Cleanup(func() {
		lanMu.Lock()
		lan = nil
		lanMu.Unlock()
	})

	form := url.Values{"url": {badServer.URL}}
	req := httptest.NewRequest(http.MethodPost, "/submit?t=tok456", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "192.168.1.21:5556"
	rec := httptest.NewRecorder()
	lanHandler(s).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "导入失败") {
		t.Fatalf("submit response: code=%d body=%s", rec.Code, fmt.Sprint(rec.Body.String()))
	}
	if _, err := os.Stat(qrPath); err != nil {
		t.Fatalf("QR image should remain for retry: %v", err)
	}
	st := lanStatus()
	if st["active"] != true || st["done"] == true {
		t.Fatalf("failed submit should keep session active: %v", st)
	}
}
