package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	mangleChain = "XRAY_TPROXY"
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

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// probeTPROXY safely checks whether the kernel and iptables support TPROXY.
func probeTPROXY() bool {
	if !hasCommand("iptables") {
		return false
	}
	if _, err := runCmd("iptables", "-t", "mangle", "-N", mangleChain+"_probe"); err != nil {
		return false
	}
	defer runCmd("iptables", "-t", "mangle", "-X", mangleChain+"_probe")
	_, err := runCmd("iptables", "-t", "mangle", "-A", mangleChain+"_probe",
		"-p", "tcp", "-j", "TPROXY", "--on-port", "1081", "--tproxy-mark", fwMark)
	return err == nil
}

// clearGlobal removes every rule this service installed. It is safe to call
// repeatedly and on startup before applying a fresh rule set.
func clearGlobal() {
	if hasCommand("iptables") {
		runCmd("iptables", "-t", "mangle", "-D", "OUTPUT", "-j", mangleChain)
		runCmd("iptables", "-t", "mangle", "-F", mangleChain)
		runCmd("iptables", "-t", "mangle", "-X", mangleChain)
		runCmd("iptables", "-t", "nat", "-D", "OUTPUT", "-j", natChain)
		runCmd("iptables", "-t", "nat", "-F", natChain)
		runCmd("iptables", "-t", "nat", "-X", natChain)
	}
	if hasCommand("ip") {
		runCmd("ip", "rule", "del", "fwmark", fwMark, "lookup", routeTable)
		runCmd("ip", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", routeTable)
	}
}

// applyGlobal installs system-wide transparent proxy rules for non-root app
// UIDs. Root-owned system services (Launcher, Store, Wi-Fi, DNS) stay direct so
// the handheld always keeps management access even if the node is unreachable.
// Returns the mode passed to Xray's dokodemo-door ("tproxy" or "redirect").
func applyGlobal(uid, port int) (string, error) {
	clearGlobal()
	if !hasCommand("iptables") {
		return "", fmt.Errorf("iptables not found")
	}
	cidrs := append([]string{}, bypassCIDRs...)
	if gw := defaultGateway(); gw != "" && !strings.Contains(gw, ":") {
		cidrs = append(cidrs, gw+"/32")
	}

	if probeTPROXY() {
		if err := setupTPROXY(uid, port, cidrs); err != nil {
			clearGlobal()
			return "", err
		}
		return "tproxy", nil
	}
	if err := setupRedirect(uid, port, cidrs); err != nil {
		clearGlobal()
		return "", err
	}
	return "redirect", nil
}

func setupTPROXY(uid, port int, cidrs []string) error {
	base := []string{"-t", "mangle"}
	if out, err := runCmd("iptables", append(base, "-N", mangleChain)...); err != nil {
		return fmt.Errorf("create mangle chain: %s (%w)", out, err)
	}
	args := [][]string{
		{"-t", "mangle", "-A", mangleChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
		{"-t", "mangle", "-A", mangleChain, "-m", "owner", "--uid-owner", fmt.Sprint(uid), "-j", "RETURN"},
	}
	for _, cidr := range cidrs {
		args = append(args, []string{"-t", "mangle", "-A", mangleChain, "-d", cidr, "-j", "RETURN"})
	}
	args = append(args,
		[]string{"-t", "mangle", "-A", mangleChain, "-p", "tcp", "-j", "TPROXY", "--on-port", fmt.Sprint(port), "--tproxy-mark", fwMark},
		[]string{"-t", "mangle", "-A", mangleChain, "-p", "udp", "-j", "TPROXY", "--on-port", fmt.Sprint(port), "--tproxy-mark", fwMark},
		[]string{"-t", "mangle", "-A", "OUTPUT", "-j", mangleChain},
	)
	for _, a := range args {
		if out, err := runCmd("iptables", a...); err != nil {
			return fmt.Errorf("iptables %v: %s (%w)", a, out, err)
		}
	}
	if hasCommand("ip") {
		runCmd("ip", "rule", "add", "fwmark", fwMark, "lookup", routeTable)
		runCmd("ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", routeTable)
	}
	return nil
}

func setupRedirect(uid, port int, cidrs []string) error {
	if out, err := runCmd("iptables", "-t", "nat", "-N", natChain); err != nil {
		return fmt.Errorf("create nat chain: %s (%w)", out, err)
	}
	args := [][]string{
		{"-t", "nat", "-A", natChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
		{"-t", "nat", "-A", natChain, "-m", "owner", "--uid-owner", fmt.Sprint(uid), "-j", "RETURN"},
	}
	for _, cidr := range cidrs {
		args = append(args, []string{"-t", "nat", "-A", natChain, "-d", cidr, "-j", "RETURN"})
	}
	args = append(args,
		[]string{"-t", "nat", "-A", natChain, "-p", "tcp", "-j", "REDIRECT", "--to-ports", fmt.Sprint(port)},
		[]string{"-t", "nat", "-A", "OUTPUT", "-j", natChain},
	)
	for _, a := range args {
		if out, err := runCmd("iptables", a...); err != nil {
			return fmt.Errorf("iptables %v: %s (%w)", a, out, err)
		}
	}
	return nil
}

func defaultGateway() string {
	if !hasCommand("ip") {
		return ""
	}
	out, err := runCmd("ip", "route", "show", "default")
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
