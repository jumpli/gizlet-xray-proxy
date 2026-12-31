package main

import (
	"bufio"
	"encoding/json"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type State struct {
	SubscriptionURL string `json:"subscription_url"`
	Nodes           []Node `json:"nodes"`
	Latencies       []int  `json:"latencies,omitempty"`
	Selected        int    `json:"selected"`
	Global          bool   `json:"global"`
	Skipped         int    `json:"skipped"`
	UpdatedAt       int64  `json:"updated_at"`
	LastError       string `json:"last_error,omitempty"`
}

type Request struct {
	Cmd     string `json:"cmd"`
	URL     string `json:"url"`
	Index   int    `json:"index"`
	Enabled *bool  `json:"enabled"`
}

type Status struct {
	Engine          string `json:"engine"`
	Running         bool   `json:"running"`
	PID             int    `json:"pid"`
	Global          bool   `json:"global"`
	Mode            string `json:"mode"`
	Node            string `json:"node"`
	NodeCount       int    `json:"node_count"`
	Selected        int    `json:"selected"`
	Skipped         int    `json:"skipped"`
	UpdatedAt       int64  `json:"updated_at"`
	StartedAt       int64  `json:"started_at"`
	UptimeSeconds   int64  `json:"uptime_seconds"`
	SubscriptionURL string `json:"subscription_url"`
	LastError       string `json:"last_error,omitempty"`
	MixPort         int    `json:"mixed_port"`
	TPort           int    `json:"tproxy_port"`
	UID             int    `json:"uid"`
}

var (
	mu         sync.Mutex
	state      State
	statePath  string
	configPath string
	xrayBin    string
	ctrlSocket string
	xrayCmd    *exec.Cmd
	xrayDone   chan struct{}
	stopIntent atomic.Bool
	proxyMode  string
	startedAt  time.Time
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadState() {
	b, err := os.ReadFile(statePath)
	if err == nil {
		_ = json.Unmarshal(b, &state)
	}
	// A plain text file in the state dir lets the user paste a subscription URL
	// over SSH or a file manager without using the on-screen keyboard.
	if p := filepath.Join(filepath.Dir(statePath), "subscription.txt"); err == nil {
		if b, err := os.ReadFile(p); err == nil {
			link := strings.TrimSpace(string(b))
			if link != "" && link != state.SubscriptionURL {
				state.SubscriptionURL = link
				nodes, skipped, err := fetchSubscription(link)
				state.LastError = errStr(err)
				if err == nil {
					state.Nodes, state.Skipped, state.Selected, state.UpdatedAt = nodes, skipped, 0, time.Now().Unix()
					state.LastError = ""
				}
			}
		}
	}
	for i := range state.Nodes {
		state.Nodes[i].Name = cleanNodeName(state.Nodes[i].Name)
	}
	if state.Selected < 0 || state.Selected >= len(state.Nodes) {
		state.Selected = 0
	}
}

func saveState() {
	b, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err == nil {
		_ = os.Rename(tmp, statePath)
	}
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func xrayAlive() bool {
	if xrayCmd == nil || xrayCmd.Process == nil || xrayCmd.ProcessState != nil {
		return false
	}
	return xrayCmd.Process.Signal(syscall.Signal(0)) == nil
}

func currentStatus() Status {
	mu.Lock()
	defer mu.Unlock()
	alive := xrayAlive()
	st := Status{
		Engine:          "Xray-core " + xrayVersion,
		Running:         alive,
		Global:          state.Global,
		Mode:            proxyMode,
		NodeCount:       len(state.Nodes),
		Selected:        state.Selected,
		Skipped:         state.Skipped,
		UpdatedAt:       state.UpdatedAt,
		SubscriptionURL: state.SubscriptionURL,
		LastError:       state.LastError,
		MixPort:         defaultMixedPort,
		TPort:           defaultTProxyPort,
		UID:             os.Getuid(),
	}
	if st.Running {
		st.PID = xrayCmd.Process.Pid
		st.StartedAt = startedAt.Unix()
		st.UptimeSeconds = int64(time.Since(startedAt).Seconds())
	}
	if st.NodeCount > 0 {
		st.Node = state.Nodes[state.Selected].Name
	}
	return st
}

func stopEngine() {
	stopIntent.Store(true)
	if xrayCmd != nil && xrayCmd.Process != nil {
		_ = xrayCmd.Process.Signal(syscall.SIGTERM)
		done := xrayDone
		if done != nil {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_ = xrayCmd.Process.Kill()
				<-done
			}
		}
	}
	xrayCmd = nil
	xrayDone = nil
	startedAt = time.Time{}
}

func restartEngine() error {
	mu.Lock()
	defer mu.Unlock()

	stopEngine()
	if state.Global {
		mode, err := applyGlobal(os.Getuid(), defaultTProxyPort)
		if err != nil {
			state.LastError = "transparent proxy: " + err.Error()
			state.Global = false
			proxyMode = ""
			saveState()
			return err
		}
		proxyMode = mode
	} else {
		clearGlobal()
		proxyMode = ""
	}

	if len(state.Nodes) == 0 {
		saveState()
		return nil
	}
	node := state.Nodes[state.Selected]
	cfg, err := buildXrayConfig(node, proxyMode, defaultMixedPort, defaultTProxyPort)
	if err != nil {
		state.LastError = "config: " + err.Error()
		saveState()
		return err
	}
	if err := os.WriteFile(configPath, cfg, 0600); err != nil {
		state.LastError = "write config: " + err.Error()
		saveState()
		return err
	}

	cmd := exec.Command(xrayBin, "run", "-c", configPath)
	cmd.Env = append(os.Environ(),
		"XRAY_LOCATION_ASSET="+filepath.Dir(xrayBin),
		"GOMEMLIMIT=48MiB",
		"GOGC=40",
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		state.LastError = "start xray: " + err.Error()
		saveState()
		return err
	}
	xrayCmd = cmd
	xrayDone = make(chan struct{})
	startedAt = time.Now()
	stopIntent.Store(false)
	state.LastError = ""
	saveState()
	log.Printf("xray started pid=%d node=%q global=%v mode=%q", cmd.Process.Pid, node.Name, state.Global, proxyMode)
	go watchEngine(cmd, xrayDone)
	return nil
}

// watchEngine reaps the child and restarts it if it exits unexpectedly, so
// the proxy keeps running without the user having to toggle it back on.
func watchEngine(cmd *exec.Cmd, done chan struct{}) {
	err := cmd.Wait()
	close(done)
	if stopIntent.Load() {
		return
	}
	log.Printf("xray exited unexpectedly (%v); restarting", err)
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	if stopIntent.Load() || xrayCmd == cmd {
		return
	}
	if err := restartEngine(); err != nil {
		log.Printf("auto restart failed: %v", err)
	}
}

func refreshSubscription(link string) error {
	mu.Lock()
	state.SubscriptionURL = strings.TrimSpace(link)
	mu.Unlock()
	if state.SubscriptionURL == "" {
		mu.Lock()
		state.Nodes = nil
		state.Selected = 0
		state.UpdatedAt = 0
		state.LastError = ""
		saveState()
		mu.Unlock()
		return restartEngine()
	}
	nodes, skipped, err := fetchSubscription(state.SubscriptionURL)
	mu.Lock()
	if err != nil {
		state.LastError = err.Error()
		saveState()
		mu.Unlock()
		return err
	}
	state.Nodes = nodes
	state.Latencies = nil
	state.Skipped = skipped
	state.Selected = 0
	state.UpdatedAt = time.Now().Unix()
	state.LastError = ""
	saveState()
	mu.Unlock()
	return restartEngine()
}

func handleRequest(req Request) any {
	switch req.Cmd {
	case "status":
		return currentStatus()
	case "nodes":
		mu.Lock()
		defer mu.Unlock()
		names := make([]string, len(state.Nodes))
		for i, n := range state.Nodes {
			names[i] = n.Name
		}
		latencies := append([]int(nil), state.Latencies...)
		return map[string]any{"nodes": names, "latencies": latencies, "selected": state.Selected}
	case "test_latency":
		return startLatencyTest()
	case "test_status":
		return latencyStatus()
	case "refresh":
		mu.Lock()
		link := state.SubscriptionURL
		mu.Unlock()
		err := refreshSubscription(link)
		return map[string]any{"ok": err == nil, "error": errStr(err), "status": currentStatus()}
	case "set_subscription":
		err := refreshSubscription(req.URL)
		return map[string]any{"ok": err == nil, "error": errStr(err), "status": currentStatus()}
	case "select_node":
		mu.Lock()
		if req.Index < 0 || req.Index >= len(state.Nodes) {
			mu.Unlock()
			return map[string]any{"ok": false, "error": "node index out of range"}
		}
		state.Selected = req.Index
		saveState()
		mu.Unlock()
		err := restartEngine()
		return map[string]any{"ok": err == nil, "error": errStr(err), "status": currentStatus()}
	case "set_global":
		if req.Enabled == nil {
			return map[string]any{"ok": false, "error": "enabled is required"}
		}
		mu.Lock()
		state.Global = *req.Enabled
		saveState()
		mu.Unlock()
		err := restartEngine()
		return map[string]any{"ok": err == nil, "error": errStr(err), "status": currentStatus()}
	case "qr_start":
		resp, err := startLANSession()
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return resp
	case "qr_status":
		return lanStatus()
	case "qr_stop":
		stopLANSession()
		return map[string]any{"ok": true}
	case "reload":
		err := restartEngine()
		return map[string]any{"ok": err == nil, "error": errStr(err), "status": currentStatus()}
	default:
		return map[string]any{"ok": false, "error": "unknown command"}
	}
}

func startControlServer() {
	_ = os.Remove(ctrlSocket)
	ln, err := net.Listen("unix", ctrlSocket)
	if err != nil {
		log.Printf("control socket %s: %v", ctrlSocket, err)
		return
	}
	_ = os.Chmod(ctrlSocket, 0600)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				var req Request
				if err := json.Unmarshal([]byte(line), &req); err != nil {
					return
				}
				resp, _ := json.Marshal(handleRequest(req))
				_, _ = c.Write(append(resp, '\n'))
			}(conn)
		}
	}()
}

func main() {
	log.SetFlags(log.LstdFlags)
	home := envOr("HOME", "/tmp")
	stateDir := envOr("GIZLET_STATE_DIR", home)
	serviceDir := envOr("GIZLET_SERVICE_DIR", filepath.Dir(filepath.Dir(os.Args[0])))
	runtimeDir := envOr("GIZLET_RUNTIME_DIR", stateDir)
	_ = os.MkdirAll(stateDir, 0700)
	_ = os.MkdirAll(runtimeDir, 0700)

	statePath = filepath.Join(stateDir, "config.json")
	configPath = filepath.Join(stateDir, "xray.config.json")
	xrayBin = filepath.Join(serviceDir, "bin", "xray")
	if _, err := os.Stat(xrayBin); err != nil {
		xrayBin = filepath.Join(filepath.Dir(os.Args[0]), "xray")
	}
	ctrlSocket = filepath.Join(runtimeDir, "ctrl.sock")

	startedAt = time.Now()
	clearGlobal()
	loadState()
	startControlServer()
	if err := restartEngine(); err != nil {
		log.Printf("initial start: %v", err)
	}

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)
	<-sigs
	log.Printf("stopping, uptime=%s", time.Since(startedAt).Round(time.Second))
	mu.Lock()
	stopEngine()
	mu.Unlock()
	stopLANSession()
	clearGlobal()
	_ = os.Remove(ctrlSocket)
}
