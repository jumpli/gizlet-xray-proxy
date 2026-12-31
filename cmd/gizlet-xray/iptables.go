package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	mangleChain = "XRAY_TPROXY" // legacy chain from older builds
	natChain    = "XRAY_REDIRECT"
	fwMark      = "0x1/0x1"
	routeTable  = "100"
)

var bypassCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

func runCmd(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// findBinary resolves a system tool even when the service's PATH only has
// /usr/bin and /bin (Debian keeps ip and iptables in /usr/sbin).
func findBinary(names ...string) string {
	for _, name := range names {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/local/bin"} {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
				return p
			}
		}
	}
	return ""
}

func findIP() string {
	return findBinary("ip")
}

func findIptables() string {
	return findBinary("iptables", "iptables-nft", "iptables-legacy")
}

// applyGlobal installs transparent proxy rules for non-root app UIDs. Root
// owned system services (Launcher, Store, Wi-Fi, DNS) stay direct so the
// handheld always keeps management access even if the node is unreachable.
//
// TUN + policy routing is tried first: Gizlet OS XF45V's kernel has no
// netfilter support, so iptables and nftables both fail with "socket protocol
// not supported". On other kernels nftables netlink and iptables remain as
// fallbacks. Returns the mode recorded in the status response.
func applyGlobal(uid, port int) (string, error) {
	clearGlobal()
	var tunErr error
	if tunErr = applyTUN(uid, defaultMixedPort); tunErr == nil {
		return "tun", nil
	}

	cidrs := append([]string{}, bypassCIDRs...)
	if gw := defaultGateway(); gw != "" && !strings.Contains(gw, ":") {
		cidrs = append(cidrs, gw+"/32")
	}

	nftErr := applyNftables(uid, port, cidrs)
	if nftErr == nil {
		return "redirect", nil
	}
	// Make sure a failed batch did not leave a partial table behind.
	_ = clearNftables()

	if ipt := findIptables(); ipt != "" {
		if err := applyIptables(ipt, uid, port, cidrs); err == nil {
			return "redirect", nil
		} else {
			clearIptablesAt(ipt)
			return "", fmt.Errorf("TUN: %v; nftables: %s; iptables: %v", tunErr, summarizeNftError(nftErr), err)
		}
	}
	return "", fmt.Errorf("TUN: %v; nftables: %s; iptables not found", tunErr, summarizeNftError(nftErr))
}

// clearGlobal removes every rule this service installed. It is safe to call
// repeatedly and on startup before applying a fresh rule set.
func clearGlobal() {
	clearTUN()
	_ = clearNftables()
	if ipt := findIptables(); ipt != "" {
		clearIptablesAt(ipt)
	}
	if ip := findIP(); ip != "" {
		// Legacy TPROXY policy routing from older builds.
		runCmd(ip, "rule", "del", "fwmark", fwMark, "lookup", routeTable)
		runCmd(ip, "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", routeTable)
	}
}

func clearIptablesAt(ipt string) {
	runCmd(ipt, "-t", "mangle", "-D", "OUTPUT", "-j", mangleChain)
	runCmd(ipt, "-t", "mangle", "-F", mangleChain)
	runCmd(ipt, "-t", "mangle", "-X", mangleChain)
	runCmd(ipt, "-t", "nat", "-D", "OUTPUT", "-j", natChain)
	runCmd(ipt, "-t", "nat", "-F", natChain)
	runCmd(ipt, "-t", "nat", "-X", natChain)
}

func applyIptables(ipt string, uid, port int, cidrs []string) error {
	if out, err := runCmd(ipt, "-t", "nat", "-N", natChain); err != nil {
		return fmt.Errorf("create nat chain: %s (%w)", out, err)
	}
	args := [][]string{
		{"-t", "nat", "-A", natChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
	}
	if uid != 0 {
		args = append(args, []string{"-t", "nat", "-A", natChain, "-m", "owner", "--uid-owner", fmt.Sprint(uid), "-j", "RETURN"})
	}
	for _, cidr := range cidrs {
		if strings.Contains(cidr, ":") {
			continue
		}
		args = append(args, []string{"-t", "nat", "-A", natChain, "-d", cidr, "-j", "RETURN"})
	}
	args = append(args,
		[]string{"-t", "nat", "-A", natChain, "-p", "tcp", "-j", "REDIRECT", "--to-ports", fmt.Sprint(port)},
		[]string{"-t", "nat", "-A", "OUTPUT", "-j", natChain},
	)
	for _, a := range args {
		if out, err := runCmd(ipt, a...); err != nil {
			return fmt.Errorf("iptables %v: %s (%w)", a, out, err)
		}
	}
	return nil
}

func defaultGateway() string {
	ip := findIP()
	if ip == "" {
		return ""
	}
	out, err := runCmd(ip, "route", "show", "default")
	if err != nil {
		return ""
	}
	for _, f := range strings.Fields(out) {
		if strings.Contains(f, ".") && !strings.Contains(f, "/") && !strings.Contains(f, ":") {
			return f
		}
	}
	return ""
}

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return def
}
