package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestBuildLatencyConfigAcceptedByXray(t *testing.T) {
	nodes := []Node{
		{Name: "xhttp", Outbound: map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"address": "example.com", "port": 443,
				"id": "11111111-2222-3333-4444-555555555555", "encryption": "none",
			},
			"streamSettings": map[string]any{
				"network": "xhttp", "security": "tls",
				"tlsSettings":   map[string]any{"serverName": "example.com"},
				"xhttpSettings": map[string]any{"path": "abc", "mode": "auto", "host": "cdn.example.com"},
			},
		}},
		{Name: "vision", Outbound: map[string]any{
			"protocol": "vless",
			"settings": map[string]any{
				"address": "example.com", "port": 443,
				"id": "11111111-2222-3333-4444-555555555555", "encryption": "none",
				"flow": "xtls-rprx-vision",
			},
			"streamSettings": map[string]any{
				"network": "tcp", "security": "tls",
				"tlsSettings": map[string]any{"serverName": "example.com"},
			},
		}},
	}
	ports := []int{23101, 23102}
	cfg, err := buildLatencyConfig(nodes, ports, latencyTargetHost, 443)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(cfg, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc["inbounds"].([]any)) != 2 || len(doc["outbounds"].([]any)) != 3 {
		t.Fatalf("unexpected latency config shape")
	}
	p := filepath.Join(t.TempDir(), "latency.json")
	if err := os.WriteFile(p, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	xray := filepath.Join("..", "..", "bin", "xray")
	var cmd []string
	if runtime.GOARCH == "arm64" {
		cmd = []string{xray}
	} else if qemu, err := exec.LookPath("qemu-aarch64-static"); err == nil {
		cmd = []string{qemu, xray}
	} else {
		t.Skip("no arm64 or qemu-aarch64-static available")
	}
	out, err := exec.Command(cmd[0], append(cmd[1:], "run", "-test", "-c", p)...).CombinedOutput()
	if err != nil {
		t.Fatalf("Xray rejected latency config: %v\n%s", err, out)
	}
}

// TestProbeLatencyThroughXray runs a real dokodemo-door path: a local TLS
// server plays the probe target, and Xray (freedom outbound) plays a node.
// This verifies the generated latency config and probe code end to end.
func TestProbeLatencyThroughXray(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == latencyProbePath {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	targetPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	localPort, err := freeLocalPort()
	if err != nil {
		t.Fatal(err)
	}
	node := Node{Name: "direct", Outbound: map[string]any{"protocol": "freedom"}}
	cfg, err := buildLatencyConfig([]Node{node}, []int{localPort}, "127.0.0.1", targetPort)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "latency.json")
	if err := os.WriteFile(cfgPath, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	xray := filepath.Join("..", "..", "bin", "xray")
	var args []string
	if runtime.GOARCH == "arm64" {
		args = []string{xray}
	} else if qemu, err := exec.LookPath("qemu-aarch64-static"); err == nil {
		args = []string{qemu, xray}
	} else {
		t.Skip("no arm64 or qemu-aarch64-static available")
	}
	proc := exec.Command(args[0], append(args[1:], "run", "-c", cfgPath)...)
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = proc.Process.Kill()
		_, _ = proc.Process.Wait()
	})
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("xray latency inbound did not become ready")
	}
	ms := probeLatency(localPort, "127.0.0.1")
	if ms <= 0 {
		t.Fatalf("probe latency failed: %d", ms)
	}
}

func TestSortNodesByLatency(t *testing.T) {
	nodes := []Node{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}
	lat := []int{120, -1, 45, -1}
	gotNodes, gotLat, selected := sortNodesByLatency(nodes, lat, "b")
	wantOrder := []string{"c", "a", "b", "d"}
	for i, name := range wantOrder {
		if gotNodes[i].Name != name || gotLat[i] != []int{45, 120, -1, -1}[i] {
			t.Fatalf("index %d: got %s/%d, want %s/%d", i, gotNodes[i].Name, gotLat[i], name, []int{45, 120, -1, -1}[i])
		}
	}
	if selected != 2 {
		t.Fatalf("selected = %d, want 2", selected)
	}
}

func TestLANStatusDoneNotExpired(t *testing.T) {
	lanMu.Lock()
	lan = &lanSession{
		Token: "tok", Done: true, Success: true, Received: true,
		Message: "已导入 3 个节点", NodeCnt: 3, Expires: time.Now().Add(-time.Second),
	}
	lanMu.Unlock()
	t.Cleanup(func() {
		lanMu.Lock()
		lan = nil
		lanMu.Unlock()
	})
	st := lanStatus()
	if st["done"] != true || st["success"] != true || st["node_count"] != 3 {
		t.Fatalf("unexpected done status: %v", st)
	}
	if st["message"] != "已导入 3 个节点" {
		t.Fatalf("message = %v", st["message"])
	}
	if _, ok := st["expired"]; ok {
		t.Fatalf("done session must not report expired: %v", st)
	}
}
