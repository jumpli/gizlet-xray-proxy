package main

import (
	"os"
	"strings"
	"testing"
)

func TestCleanNodeNameStripsEmoji(t *testing.T) {
	cases := map[string]string{
		"🇺🇸Las Vegas_847Mbps_x2.7_#1293":            "US Las Vegas_847Mbps_x2.7_#1293",
		"🇻🇳Phúc Điền_☁️CDN_54Mbps_x1.3_#228":        "VN Phúc Điền_CDN_54Mbps_x1.3_#228",
		"🇺🇸Buffalo DNS❌_☁️CDN_499Mbps_x1.6 _G_#737": "US Buffalo DNS_CDN_499Mbps_x1.6 _G_#737",
		"🇺🇦Kyiv_567Mbps_x2.1_#285":                  "UA Kyiv_567Mbps_x2.1_#285",
		"👨‍👩‍👧 家庭节点 ✨":                              "家庭节点",
		"🚀":                                         "node",
		"日本 东京 01":                                  "日本 东京 01",
		"vless-example.com:443":                     "vless-example.com:443",
	}
	for in, want := range cases {
		if got := cleanNodeName(in); got != want {
			t.Errorf("cleanNodeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseClashCleansEmojiNames(t *testing.T) {
	body := `proxies:
  - name: "🇺🇸Las Vegas_847Mbps_x2.7_#1293"
    type: vless
    server: example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    servername: example.com
  - name: "🇻🇳Phúc Điền_☁️CDN_54Mbps"
    type: vless
    server: example.org
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    servername: example.org
`
	nodes, skipped := parseClashYAML(body)
	if skipped != 0 || len(nodes) != 2 {
		t.Fatalf("parsed %d nodes, skipped %d", len(nodes), skipped)
	}
	if nodes[0].Name != "US Las Vegas_847Mbps_x2.7_#1293" {
		t.Fatalf("unexpected name %q", nodes[0].Name)
	}
	if nodes[1].Name != "VN Phúc Điền_CDN_54Mbps" {
		t.Fatalf("unexpected name %q", nodes[1].Name)
	}
}

func TestCleanNodeNameRealSubscription(t *testing.T) {
	path := os.Getenv("GIZLET_REAL_SUB")
	if path == "" {
		t.Skip("GIZLET_REAL_SUB not set")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nodes, skipped := parseClashYAML(string(b))
	if len(nodes) == 0 {
		t.Fatalf("no nodes parsed (skipped=%d)", skipped)
	}
	for _, n := range nodes {
		for _, r := range n.Name {
			if isEmojiRune(r) || isRegionalIndicator(r) || r == 0xFE0F || r == 0x200D {
				t.Fatalf("emoji leaked in cleaned name %q (U+%04X)", n.Name, r)
			}
		}
		if strings.TrimSpace(n.Name) == "" {
			t.Fatal("empty node name")
		}
	}
	t.Logf("checked %d node names, first 3: %q %q %q", len(nodes), nodes[0].Name, nodes[1].Name, nodes[2].Name)
}
