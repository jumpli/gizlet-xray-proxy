package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

const nftTestUID = 12345

// TestHelperNftDial is re-executed as an unprivileged uid by
// TestNftablesTransparentRedirect. It must not run during a normal test pass.
func TestHelperNftDial(t *testing.T) {
	if os.Getenv("XRAY_NFT_DIAL_HELPER") != "1" {
		return
	}
	mode := os.Getenv("XRAY_NFT_DIAL_MODE")
	target := os.Getenv("XRAY_NFT_DIAL_TARGET")
	conn, err := net.DialTimeout("tcp", target, 2*time.Second)
	if mode == "refused" {
		if err == nil {
			conn.Close()
			t.Fatalf("dial %s succeeded, want refusal (bypass failed)", target)
		}
		return
	}
	if err != nil {
		t.Fatalf("dial %s: %v", target, err)
	}
	conn.Close()
}

func runNftDialHelper(t *testing.T, binPath, mode, target string) error {
	t.Helper()
	cmd := exec.Command(binPath, "-test.run=TestHelperNftDial$")
	cmd.Env = append(os.Environ(),
		"XRAY_NFT_DIAL_HELPER=1",
		"XRAY_NFT_DIAL_MODE="+mode,
		"XRAY_NFT_DIAL_TARGET="+target,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: nftTestUID, Gid: nftTestUID},
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func TestApplyGlobalUsesNftables(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if err := nftablesAvailable(); err != nil {
		t.Skipf("nftables unavailable: %v", err)
	}
	clearGlobal()
	t.Cleanup(clearGlobal)

	mode, err := applyGlobal(0, 18081)
	if err != nil {
		t.Fatalf("applyGlobal: %v", err)
	}
	if mode == "tun" {
		// TUN is preferred on kernels without netfilter.
		return
	}
	if mode != "redirect" {
		t.Fatalf("mode = %q, want redirect", mode)
	}
	if !hasNftablesRule() {
		t.Fatal("transparent rules were not installed with nftables")
	}
	clearGlobal()
	if hasNftablesRule() {
		t.Fatal("transparent rules still present after clearGlobal")
	}
}

func TestNftablesTransparentRedirect(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if err := nftablesAvailable(); err != nil {
		t.Skipf("nftables unavailable: %v", err)
	}
	_ = clearNftables()
	if err := clearNftables(); err != nil {
		t.Fatalf("clearNftables: %v", err)
	}
	t.Cleanup(func() { _ = clearNftables() })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	cidrs := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"}
	if err := applyNftables(0, port, cidrs); err != nil {
		t.Fatalf("applyNftables: %v", err)
	}
	if !hasNftablesRule() {
		t.Fatal("nftables table xray not found after apply")
	}

	// The test binary lives in a private temp dir; copy it somewhere the
	// unprivileged helper uid can execute.
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	binFile, err := os.CreateTemp("", "xray-nft-helper-*")
	if err != nil {
		t.Fatal(err)
	}
	binPath := binFile.Name()
	if _, err := binFile.Write(self); err != nil {
		t.Fatal(err)
	}
	binFile.Close()
	if err := os.Chmod(binPath, 0755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(binPath) })

	// Public destination: must be redirected to the local listener.
	accepted := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn.RemoteAddr().String()
			conn.Close()
		}
	}()
	if err := runNftDialHelper(t, binPath, "redirect", "203.0.113.1:65000"); err != nil {
		t.Fatalf("redirected dial failed: %v", err)
	}
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not receive redirected connection")
	}

	// Loopback destination must bypass the redirect (no connection accepted).
	if err := runNftDialHelper(t, binPath, "refused", "127.0.0.1:9"); err != nil {
		t.Fatalf("bypass dial unexpected: %v", err)
	}
	select {
	case addr := <-accepted:
		t.Fatalf("bypassed connection was wrongly redirected (from %s)", addr)
	case <-time.After(300 * time.Millisecond):
	}

	if err := clearNftables(); err != nil {
		t.Fatalf("clearNftables: %v", err)
	}
	if hasNftablesRule() {
		t.Fatal("nftables table xray still exists after clear")
	}
}
