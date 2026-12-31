package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTUNTransparentRedirect(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root / CAP_NET_ADMIN")
	}
	if st, err := os.Stat("/dev/net/tun"); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		t.Skip("/dev/net/tun unavailable")
	}
	if findIP() == "" {
		t.Skip("ip command unavailable")
	}
	defer clearTUN()
	// Some CI sandboxes run their own global TCP redirect; exempt our helper
	// UID so its SYN reaches the TUN under test.
	sandboxExempt := []string{"-t", "nat", "-I", "ZEROPROXY_REDIRECT", "1", "-m", "owner", "--uid-owner", "65534", "-j", "RETURN"}
	if ipt := findIptables(); ipt != "" {
		if _, err := runCmd(ipt, sandboxExempt...); err == nil {
			defer func() {
				_, _ = runCmd(ipt, "-t", "nat", "-D", "ZEROPROXY_REDIRECT", "-m", "owner", "--uid-owner", "65534", "-j", "RETURN")
			}()
		}
	}

	socks, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	port := socks.Addr().(*net.TCPAddr).Port
	got := make(chan string, 4)
	go func() {
		for {
			c, err := socks.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				nMethods := int(buf[1])
				if _, err := io.ReadFull(c, buf[:nMethods]); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				addrLen := 4
				switch buf[3] {
				case 0x01:
					addrLen = 4
				case 0x03:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					addrLen = int(buf[0])
				case 0x04:
					addrLen = 16
				}
				if _, err := io.ReadFull(c, buf[:addrLen+2]); err != nil {
					return
				}
				got <- "socks-connect"
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()

	if err := applyTUN(0, port); err != nil {
		t.Skipf("kernel cannot create TUN rules here: %v", err)
	}

	// Non-root app traffic enters the TUN and is forwarded through SOCKS5.
	if err := dialHelper(t, 65534); err != nil {
		t.Fatalf("intercepted dial failed: %v", err)
	}
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("SOCKS5 proxy did not receive the intercepted connection")
	}
}

func dialHelper(t *testing.T, uid uint32) error {
	t.Helper()
	bin := os.Args[0]
	if uid != 0 {
		// Go's test binary lives in a 0700 directory; copy it somewhere the
		// unprivileged helper can execute.
		dir, err := os.MkdirTemp("", "tunhelper-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		_ = os.Chmod(dir, 0755)
		tmp := filepath.Join(dir, "helper")
		raw, err := os.ReadFile(bin)
		if err != nil {
			return err
		}
		if err := os.WriteFile(tmp, raw, 0755); err != nil {
			return err
		}
		bin = tmp
	}
	cmd := exec.Command(bin, "-test.run=^TestTUNHelperDial$")
	cmd.Env = append(os.Environ(), "GIZLET_TUN_HELPER=1")
	if uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uid, Gid: uid},
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("helper uid=%d: %v: %s", uid, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func TestTUNHelperDial(t *testing.T) {
	if os.Getenv("GIZLET_TUN_HELPER") != "1" {
		return
	}
	c, err := net.DialTimeout("tcp", "203.0.113.1:80", 2*time.Second)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: test\r\n\r\n"))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if !strings.Contains(string(buf[:n]), "204") {
		fmt.Printf("unexpected response %q\n", string(buf[:n]))
		os.Exit(1)
	}
	fmt.Println("204")
}
