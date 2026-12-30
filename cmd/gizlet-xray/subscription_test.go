package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseBase64ShareLinks(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"VMess-Node","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"example.com"}`
	links := strings.Join([]string{
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)),
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&pbk=PUBKEY&sid=SHORT&sni=example.com&fp=chrome#VLESS-Reality",
		"trojan://secret@example.com:443?security=tls&sni=example.com&type=grpc&serviceName=grpc#Trojan-GRPC",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pass")) + "@example.com:8388#SS-Node",
	}, "\n")
	payload := base64.StdEncoding.EncodeToString([]byte(links))

	nodes, skipped, err := parseSubscription(payload)
	if err != nil {
		t.Fatalf("parseSubscription: %v", err)
	}
	if skipped != 0 || len(nodes) != 4 {
		t.Fatalf("got %d nodes, %d skipped; want 4/0", len(nodes), skipped)
	}
	for _, n := range nodes {
		cfg, err := buildXrayConfig(n, "tproxy", defaultMixedPort, defaultTProxyPort)
		if err != nil {
			t.Fatalf("build config for %s: %v", n.Name, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(cfg, &doc); err != nil {
			t.Fatalf("invalid config JSON for %s: %v", n.Name, err)
		}
		outbounds := doc["outbounds"].([]any)
		ob := outbounds[0].(map[string]any)
		if ob["tag"] != "proxy" || ob["protocol"] == "" {
			t.Fatalf("bad outbound for %s: %v", n.Name, ob)
		}
	}
	if nodes[0].Name != "VMess-Node" {
		t.Fatalf("vmess name = %q", nodes[0].Name)
	}
	if nodes[1].Outbound["protocol"] != "vless" {
		t.Fatalf("vless protocol = %v", nodes[1].Outbound["protocol"])
	}
}

func TestParseClashYAML(t *testing.T) {
	doc := `mixed-port: 7890
proxies:
  - name: "Clash-VLESS-WS"
    type: vless
    server: node.example.net
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: node.example.net
    client-fingerprint: chrome
    network: ws
    ws-opts:
      path: /vless
      headers:
        Host: node.example.net
  - name: "Clash-Trojan-HTTP"
    type: trojan
    server: trojan.example.net
    port: 443
    password: pw
    sni: trojan.example.net
    alpn:
      - h2
      - http/1.1
  - name: "Unsupported-Hysteria2"
    type: hysteria2
    server: h2.example.net
    port: 443
`
	nodes, skipped, err := parseSubscription(doc)
	if err != nil {
		t.Fatalf("parseSubscription: %v", err)
	}
	if len(nodes) != 2 || skipped != 1 {
		t.Fatalf("got %d nodes, %d skipped; want 2/1", len(nodes), skipped)
	}
	cfg, err := buildXrayConfig(nodes[0], "redirect", defaultMixedPort, defaultTProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatal(err)
	}
	ob := parsed["outbounds"].([]any)[0].(map[string]any)
	stream := ob["streamSettings"].(map[string]any)
	if stream["network"] != "ws" || stream["security"] != "tls" {
		t.Fatalf("unexpected stream settings: %v", stream)
	}
}

func TestPlanBuildXrayConfig(t *testing.T) {
	node := Node{Name: "plain", Outbound: map[string]any{
		"protocol": "freedom", "settings": map[string]any{},
	}}
	b, err := buildXrayConfig(node, "", defaultMixedPort, defaultTProxyPort)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc["inbounds"].([]any)) != 1 {
		t.Fatalf("non-global mode should only have mixed inbound")
	}
}

// TestGeneratedConfigsAcceptedByXray verifies each generated outbound against
// the real bundled Xray-core binary, so upstream config-format changes fail CI.
func TestGeneratedConfigsAcceptedByXray(t *testing.T) {
	xray := filepath.Join("..", "..", "bin", "xray")
	var cmd []string
	if runtime.GOARCH == "arm64" {
		cmd = []string{xray}
	} else if qemu, err := exec.LookPath("qemu-aarch64-static"); err == nil {
		cmd = append([]string{qemu}, xray)
	} else {
		t.Skip("no arm64 or qemu-aarch64-static available")
	}
	pub := base64.RawURLEncoding.EncodeToString(bytesRepeat(32))
	links := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&pbk=" + pub + "&sid=012345&sni=example.com&fp=chrome#VLESS-Reality",
		"trojan://secret@example.com:443?security=tls&sni=example.com&type=grpc&serviceName=grpc#Trojan-GRPC",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pass")) + "@example.com:8388#SS-Node",
	}, "\n")
	vmess := `{"v":"2","ps":"VMess-Node","add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"example.com"}`
	links = "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmess)) + "\n" + links

	nodes, _, err := parseSubscription(base64.StdEncoding.EncodeToString([]byte(links)))
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, n := range nodes {
		cfg, err := buildXrayConfig(n, "tproxy", defaultMixedPort, defaultTProxyPort)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(tmp, strings.ReplaceAll(n.Name, " ", "_")+".json")
		if err := os.WriteFile(p, cfg, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(cmd[0], append(append([]string{}, cmd[1:]...), "run", "-test", "-c", p)...).CombinedOutput()
		if err != nil {
			t.Fatalf("Xray rejected %s: %v\n%s", n.Name, err, out)
		}
	}
}

func bytesRepeat(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return b
}
