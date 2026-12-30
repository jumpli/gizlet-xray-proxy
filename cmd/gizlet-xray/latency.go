package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	latencyTargetHost = "www.google.com"
	latencyProbePath  = "/generate_204"
	latencyTimeout    = 6 * time.Second
	latencyWorkers    = 6
)

var (
	latencyMu      sync.Mutex
	latencyTesting bool
	testDone       int32
	testTotal      int32
)

type latencyResult struct {
	Running   bool  `json:"running"`
	Done      int   `json:"done"`
	Total     int   `json:"total"`
	Latencies []int `json:"latencies,omitempty"`
}

func latencyStatus() latencyResult {
	latencyMu.Lock()
	defer latencyMu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	out := latencyResult{
		Running: latencyTesting,
		Done:    int(atomic.LoadInt32(&testDone)),
		Total:   int(atomic.LoadInt32(&testTotal)),
	}
	if !latencyTesting {
		out.Latencies = append([]int(nil), state.Latencies...)
	}
	return out
}

// startLatencyTest measures real end-to-end latency of every node through the
// bundled Xray-core. A single Xray process with one dokodemo-door inbound per
// node keeps memory usage low on handheld devices.
func startLatencyTest() map[string]any {
	latencyMu.Lock()
	if latencyTesting {
		latencyMu.Unlock()
		return map[string]any{"ok": true, "started": false, "running": true}
	}
	mu.Lock()
	nodes := append([]Node(nil), state.Nodes...)
	mu.Unlock()
	if len(nodes) == 0 {
		latencyMu.Unlock()
		return map[string]any{"ok": false, "error": "no nodes to test"}
	}
	latencyTesting = true
	atomic.StoreInt32(&testDone, 0)
	atomic.StoreInt32(&testTotal, int32(len(nodes)))
	latencyMu.Unlock()

	go runLatencyTest(nodes)
	return map[string]any{"ok": true, "started": true, "total": len(nodes)}
}

func freeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func buildLatencyConfig(nodes []Node, ports []int, host string, targetPort int) ([]byte, error) {
	inbounds := make([]any, 0, len(nodes))
	outbounds := make([]any, 0, len(nodes)+1)
	rules := make([]any, 0, len(nodes))
	for i, n := range nodes {
		tag := fmt.Sprintf("in-%d", i)
		inbounds = append(inbounds, map[string]any{
			"tag":      tag,
			"listen":   "127.0.0.1",
			"port":     ports[i],
			"protocol": "dokodemo-door",
			"settings": map[string]any{
				"address": host,
				"port":    targetPort,
				"network": "tcp",
				"timeout": 10,
			},
		})
		ob := make(map[string]any, len(n.Outbound)+1)
		for k, v := range n.Outbound {
			ob[k] = v
		}
		ob["tag"] = fmt.Sprintf("out-%d", i)
		outbounds = append(outbounds, ob)
		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{tag},
			"outboundTag": fmt.Sprintf("out-%d", i),
		})
	}
	outbounds = append(outbounds, map[string]any{"tag": "direct", "protocol": "freedom"})
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"rules": rules},
	}
	return json.Marshal(cfg)
}

func probeLatency(port int, host string) int {
	start := time.Now()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	dialer := &net.Dialer{Timeout: latencyTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
	})
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(latencyTimeout + 3*time.Second))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
		latencyProbePath, host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return -1
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil || n < 12 || string(buf[:5]) != "HTTP/" {
		return -1
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

func runLatencyTest(nodes []Node) {
	defer func() {
		latencyMu.Lock()
		latencyTesting = false
		latencyMu.Unlock()
	}()

	ports := make([]int, len(nodes))
	for i := range nodes {
		p, err := freeLocalPort()
		if err != nil {
			log.Printf("latency test: allocate port: %v", err)
			return
		}
		ports[i] = p
	}
	cfg, err := buildLatencyConfig(nodes, ports, latencyTargetHost, 443)
	if err != nil {
		log.Printf("latency test: build config: %v", err)
		return
	}
	cfgPath := filepath.Join(filepath.Dir(statePath), "latency.config.json")
	if err := os.WriteFile(cfgPath, cfg, 0600); err != nil {
		log.Printf("latency test: write config: %v", err)
		return
	}
	defer os.Remove(cfgPath)

	cmd := exec.Command(xrayBin, "run", "-c", cfgPath)
	cmd.Env = append(os.Environ(), "GOMEMLIMIT=32MiB", "GOGC=40")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("latency test: start xray: %v", err)
		return
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()

	// Wait until the test inbounds are accepting connections.
	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0]), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		log.Printf("latency test: xray inbounds not ready")
		return
	}

	results := make([]int, len(nodes))
	jobs := make(chan int, len(nodes))
	for i := range nodes {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for w := 0; w < latencyWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = probeLatency(ports[i], latencyTargetHost)
				atomic.AddInt32(&testDone, 1)
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	selectedName := ""
	if state.Selected >= 0 && state.Selected < len(state.Nodes) {
		selectedName = state.Nodes[state.Selected].Name
	}
	state.Nodes, state.Latencies, state.Selected = sortNodesByLatency(nodes, results, selectedName)
	saveState()
	mu.Unlock()
	log.Printf("latency test finished: %d nodes", len(nodes))
}

// sortNodesByLatency ranks nodes by measured latency ascending; unreachable
// nodes (-1) go last while keeping their original relative order. The selected
// node is tracked by name so the active connection does not change.
func sortNodesByLatency(nodes []Node, results []int, selectedName string) ([]Node, []int, int) {
	type item struct {
		node Node
		ms   int
	}
	items := make([]item, len(nodes))
	for i, n := range nodes {
		ms := -1
		if i < len(results) {
			ms = results[i]
		}
		items[i] = item{node: n, ms: ms}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].ms, items[j].ms
		if a < 0 {
			a = math.MaxInt32
		}
		if b < 0 {
			b = math.MaxInt32
		}
		return a < b
	})
	out := make([]Node, len(items))
	lat := make([]int, len(items))
	selected := 0
	for i, it := range items {
		out[i] = it.node
		lat[i] = it.ms
		if selectedName != "" && it.node.Name == selectedName {
			selected = i
		}
	}
	return out, lat, selected
}
