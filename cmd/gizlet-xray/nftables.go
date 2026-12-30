package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const nftTableName = "xray"

// applyNftables installs a NAT output chain that redirects locally generated
// TCP connections (except root, the proxy service itself and local/LAN
// destinations) to Xray's dokodemo-door inbound. It talks to the kernel over
// netlink, so no iptables/nft binary is required on the device.
//
// The whole table, chain and rule set is submitted in one netlink batch, so a
// failure leaves no partial firewall state behind.
func applyNftables(uid, port int, cidrs []string) error {
	conn, err := nftables.New()
	if err != nil {
		return fmt.Errorf("open nftables netlink: %w", err)
	}

	tbl := conn.AddTable(&nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   nftTableName,
	})
	policy := nftables.ChainPolicyAccept
	chain := conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    tbl,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityNATDest,
		Policy:   &policy,
	})

	add := func(exprs ...expr.Any) {
		conn.AddRule(&nftables.Rule{Table: tbl, Chain: chain, Exprs: exprs})
	}

	// Keep root-owned system services (Launcher, Store, Wi-Fi, DNS) direct.
	add(
		&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Verdict{Kind: expr.VerdictReturn},
	)
	// Never redirect Xray's own outbound sockets.
	if uid != 0 {
		add(
			&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(uint32(uid))},
			&expr.Verdict{Kind: expr.VerdictReturn},
		)
	}
	// Local, private, CGNAT, multicast and gateway addresses stay direct.
	for _, cidr := range cidrs {
		ip, ipnet, err := net.ParseCIDR(cidr)
		if err != nil || ip.To4() == nil {
			continue
		}
		ip4 := ipnet.IP.To4()
		mask := ipnet.Mask
		if len(ip4) != 4 || len(mask) != 4 {
			continue
		}
		masked := make([]byte, 4)
		for i := 0; i < 4; i++ {
			masked[i] = ip4[i] & mask[i]
		}
		add(
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           append([]byte(nil), mask...),
				Xor:            []byte{0, 0, 0, 0},
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: masked},
			&expr.Verdict{Kind: expr.VerdictReturn},
		)
	}
	// Redirect all remaining TCP connections to the local dokodemo-door port.
	add(
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(uint16(port))},
		&expr.Redir{
			RegisterProtoMin: 1,
			RegisterProtoMax: 1,
			Flags:            unix.NF_NAT_RANGE_PROTO_SPECIFIED,
		},
	)

	if err := conn.Flush(); err != nil {
		return fmt.Errorf("install nftables rules: %w", err)
	}
	return nil
}

// clearNftables removes the service's nftables table. It is a no-op when the
// table does not exist.
func clearNftables() error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := conn.ListTables()
	if err != nil {
		return err
	}
	var target *nftables.Table
	for _, t := range tables {
		if t.Name == nftTableName && t.Family == nftables.TableFamilyIPv4 {
			target = t
			break
		}
	}
	if target == nil {
		return nil
	}
	conn.DelTable(target)
	if err := conn.Flush(); err != nil {
		return fmt.Errorf("delete nftables table: %w", err)
	}
	return nil
}

// nftablesAvailable reports whether the kernel accepts nftables netlink
// requests with the current privileges.
func nftablesAvailable() error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	_, err = conn.ListTables()
	if err != nil {
		return err
	}
	return nil
}

// hasNftablesRule returns true when the service table is currently installed.
func hasNftablesRule() bool {
	conn, err := nftables.New()
	if err != nil {
		return false
	}
	tables, err := conn.ListTables()
	if err != nil {
		return false
	}
	for _, t := range tables {
		if t.Name == nftTableName && t.Family == nftables.TableFamilyIPv4 {
			return true
		}
	}
	return false
}

// summarizeNftError keeps error messages short for the settings UI.
func summarizeNftError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if strings.Contains(s, "operation not permitted") || strings.Contains(s, "permission denied") {
		return "nftables permission denied (CAP_NET_ADMIN required)"
	}
	return s
}
