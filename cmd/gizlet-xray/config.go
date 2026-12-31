package main

import "encoding/json"

const (
	defaultMixedPort  = 1080
	defaultTProxyPort = 1081
	xrayVersion       = "26.12.22"
)

// buildXrayConfig produces a minimal, low-memory Xray configuration.
// No geosite.dat / geoip.dat is needed because global mode routes all traffic
// through the selected node except local/LAN addresses.
func buildXrayConfig(node Node, mode string, mixedPort, tproxyPort int) ([]byte, error) {
	outbound := cloneMap(node.Outbound)
	outbound["tag"] = "proxy"

	inbounds := []any{
		map[string]any{
			"listen":   "127.0.0.1",
			"port":     mixedPort,
			"protocol": "mixed",
			"tag":      "mixed-in",
			"settings": map[string]any{"udp": true},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		},
	}
	if mode != "" && mode != "tun" {
		inbounds = append(inbounds, map[string]any{
			"listen":   "0.0.0.0",
			"port":     tproxyPort,
			"protocol": "dokodemo-door",
			"tag":      "tproxy-in",
			"settings": map[string]any{
				"network":          "tcp,udp",
				"followRedirect":   true,
				"timeout":          0,
				"allowTransparent": mode == "tproxy",
			},
			"streamSettings": map[string]any{
				"sockopt": map[string]any{"tproxy": mode},
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		})
	}

	cfg := map[string]any{
		"log":      map[string]any{"loglevel": "warning"},
		"inbounds": inbounds,
		"outbounds": []any{
			outbound,
			map[string]any{"protocol": "freedom", "tag": "direct"},
			map[string]any{"protocol": "blackhole", "tag": "block"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{
					"type": "field",
					"ip": []string{
						"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
						"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
						"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
					},
					"outboundTag": "direct",
				},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
