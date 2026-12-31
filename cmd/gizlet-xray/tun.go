package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	t2slog "github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	tunName       = "xraytun0"
	tunCIDR       = "10.237.0.1/30"
	tunMTU        = 1400
	tunTable      = "2022"
	tunRulePref   = "9000"
	tunBypassPref = "8999"
)

var (
	tunMu   sync.Mutex
	tunInst *tunRuntime
)

type tunRuntime struct {
	dev   device.Device
	stack *stack.Stack
	rules [][]string
}

type tunForwarder struct{}

func (*tunForwarder) HandleTCP(c adapter.TCPConn) { tunnel.TCPIn() <- c }
func (*tunForwarder) HandleUDP(c adapter.UDPConn) { tunnel.UDPIn() <- c }

// applyTUN creates a TUN interface, routes non-root, non-service traffic into
// it with policy routing, and feeds its packets through a userspace TCP/IP
// stack into Xray's local mixed (SOCKS5) inbound.
//
// This works on kernels without netfilter/iptables/nftables, which is the case
// on Gizlet OS XF45V. Root-owned system services and the proxy service itself
// bypass the TUN so management access and the proxy's own outbound never loop.
func applyTUN(uid, mixedPort int) error {
	tunMu.Lock()
	defer tunMu.Unlock()
	clearTUNLocked()

	ip := findIP()
	if ip == "" {
		return fmt.Errorf("ip command not found")
	}
	st, err := os.Stat("/dev/net/tun")
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return fmt.Errorf("/dev/net/tun unavailable")
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(tunName)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(ifr)))
	if errno != 0 {
		_ = unix.Close(fd)
		return fmt.Errorf("create TUN interface: %w", errno)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	rt := &tunRuntime{}
	apply := func(args ...string) error {
		out, err := runCmd(ip, args...)
		if err != nil {
			return fmt.Errorf("ip %s: %s (%w)", strings.Join(args, " "), out, err)
		}
		// Remember successful changes so clearTUN can undo them precisely.
		rt.rules = append(rt.rules, append([]string(nil), args...))
		return nil
	}

	if err := apply("addr", "add", tunCIDR, "dev", tunName); err != nil {
		clearTUNLocked()
		return err
	}
	if err := apply("link", "set", "dev", tunName, "mtu", strconv.Itoa(tunMTU), "up"); err != nil {
		clearTUNLocked()
		return err
	}
	// Higher-priority rules keep root system services and Xray itself direct.
	if err := apply("rule", "add", "pref", tunBypassPref, "uidrange", "0-0", "lookup", "main"); err != nil {
		clearTUNLocked()
		return err
	}
	if uid != 0 {
		if err := apply("rule", "add", "pref", tunBypassPref, "uidrange",
			fmt.Sprintf("%d-%d", uid, uid), "lookup", "main"); err != nil {
			clearTUNLocked()
			return err
		}
	}
	if err := apply("rule", "add", "pref", tunRulePref, "lookup", tunTable); err != nil {
		clearTUNLocked()
		return err
	}
	if err := apply("route", "add", "default", "dev", tunName, "table", tunTable); err != nil {
		clearTUNLocked()
		return err
	}
	// "throw" ends lookup in our table and falls through to the main table,
	// keeping LAN, gateway and loopback traffic direct without needing to know
	// which Wi-Fi interface is active.
	for _, cidr := range bypassCIDRs {
		if strings.Contains(cidr, ":") {
			continue
		}
		if err := apply("route", "add", "throw", cidr, "table", tunTable); err != nil {
			clearTUNLocked()
			return err
		}
	}

	t2slog.SetLevel(t2slog.WarnLevel)
	socks, err := proxy.NewSocks5(fmt.Sprintf("127.0.0.1:%d", mixedPort), "", "")
	if err != nil {
		clearTUNLocked()
		return err
	}
	proxy.SetDialer(socks)

	dev, err := fdbased.Open(strconv.Itoa(fd), tunMTU)
	if err != nil {
		clearTUNLocked()
		return fmt.Errorf("attach netstack to TUN: %w", err)
	}
	// From here on dev owns fd; clearTUNLocked closes it.
	ok = true
	rt.dev = dev
	s, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: &tunForwarder{},
		Options:          []option.Option{option.WithTCPModerateReceiveBuffer(true)},
	})
	if err != nil {
		clearTUNLocked()
		return fmt.Errorf("create userspace TCP/IP stack: %w", err)
	}
	rt.stack = s
	go s.Wait()
	tunInst = rt
	return nil
}

func clearTUN() {
	tunMu.Lock()
	defer tunMu.Unlock()
	clearTUNLocked()
}

func clearTUNLocked() {
	var added [][]string
	if tunInst != nil {
		added = tunInst.rules
		if tunInst.stack != nil {
			tunInst.stack.Close()
			tunInst.stack.Wait()
		}
		if tunInst.dev != nil {
			_ = tunInst.dev.Close()
		}
	}
	tunInst = nil
	ip := findIP()
	if ip == "" {
		return
	}
	// Undo the exact rules added by this process, then sweep any stale rules
	// left behind by an earlier crashed instance.
	for i := len(added) - 1; i >= 0; i-- {
		args := append([]string(nil), added[i]...)
		if args[0] == "add" {
			args[0] = "del"
			_, _ = runCmd(ip, args...)
		}
	}
	uid := os.Getuid()
	for _, u := range []string{"0-0", fmt.Sprintf("%d-%d", uid, uid)} {
		_, _ = runCmd(ip, "rule", "del", "pref", tunBypassPref, "uidrange", u, "lookup", "main")
	}
	for _, args := range tunStateRules() {
		_, _ = runCmd(ip, args...)
	}
}

// tunStateRules returns cleanup commands for stale TUN rules/routes left by a
// previous process (including after a crash).
func tunStateRules() [][]string {
	return [][]string{
		{"rule", "del", "pref", tunRulePref, "lookup", tunTable},
		{"route", "flush", "table", tunTable},
		{"link", "del", "dev", tunName},
	}
}
