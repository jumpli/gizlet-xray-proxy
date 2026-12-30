package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Node is a single usable proxy node. Outbound is a ready-to-use Xray outbound
// object without the "tag" field.
type Node struct {
	Name     string         `json:"name"`
	Outbound map[string]any `json:"outbound"`
}

// parseSubscription accepts Clash/Mihomo YAML, base64 share links or plain
// share links (vmess://, vless://, trojan://, ss://) and returns Xray nodes.
func parseSubscription(body string) ([]Node, int, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil, 0, fmt.Errorf("empty subscription body")
	}
	if len(body) > 8*1024*1024 {
		return nil, 0, fmt.Errorf("subscription too large")
	}

	if looksLikeClashYAML(body) {
		nodes, skipped := parseClashYAML(body)
		if len(nodes) > 0 {
			return nodes, skipped, nil
		}
	}

	decoded, ok := decodeMaybeBase64(body)
	if ok && strings.Contains(decoded, "://") {
		body = decoded
	}

	var nodes []Node
	skipped := 0
	placeholderMsg := ""
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		n, err := parseShareLink(line)
		if err != nil {
			skipped++
			continue
		}
		n.Name = cleanNodeName(n.Name)
		server, port := nodeHostPort(n.Outbound)
		if isPlaceholderHost(server, port) {
			if placeholderMsg == "" {
				placeholderMsg = n.Name
			}
			skipped++
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		if placeholderMsg != "" {
			return nil, skipped, fmt.Errorf("no supported proxy nodes found: %s", placeholderMsg)
		}
		return nil, skipped, fmt.Errorf("no supported proxy nodes found")
	}
	return nodes, skipped, nil
}

// Panels sometimes return a single "unsupported client" or "subscription
// expired" notice disguised as a vmess node at 192.0.2.1:1 (RFC 5737 test
// address). Such entries are never real proxies and must not be imported.
func isPlaceholderHost(server string, port int) bool {
	return port == 1 && strings.HasPrefix(server, "192.0.2.")
}

func nodeHostPort(outbound map[string]any) (string, int) {
	settings := mapObj(outbound, "settings")
	return mapStr(settings, "address"), mapInt(settings, "port", 0)
}

func looksLikeClashYAML(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "proxies:") || strings.HasPrefix(line, "Proxy:") {
			return true
		}
	}
	return false
}

func decodeMaybeBase64(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(clean)
		if err != nil {
			continue
		}
		out := string(b)
		if strings.Contains(out, "://") {
			return out, true
		}
	}
	return "", false
}

func b64Decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("invalid base64")
}

func fetchSubscription(rawURL string) ([]Node, int, error) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return nil, 0, fmt.Errorf("subscription URL must start with http:// or https://")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	// Panel /rss/ subscriptions identify the client by User-Agent and bind one
	// subscription to one client. Clash.Meta is a supported client and returns
	// the full Clash/Mihomo YAML, which this service parses natively.
	req.Header.Set("User-Agent", "Clash.Meta/1.19.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("subscription HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, 0, err
	}
	return parseSubscription(string(body))
}

func mapStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func mapInt(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(x); err == nil {
			return n
		}
	}
	return def
}

func mapBool(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true")
	case int:
		return x != 0
	}
	return false
}

func mapObj(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func parseClashYAML(body string) ([]Node, int) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		return nil, 0
	}
	var list []any
	if v, ok := doc["proxies"].([]any); ok {
		list = v
	} else if v, ok := doc["Proxy"].([]any); ok {
		list = v
	}
	var nodes []Node
	skipped := 0
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			skipped++
			continue
		}
		if isPlaceholderHost(mapStr(m, "server"), mapInt(m, "port", 0)) {
			skipped++
			continue
		}
		n, err := parseClashProxy(m)
		if err != nil {
			skipped++
			continue
		}
		nodes = append(nodes, n)
	}
	return nodes, skipped
}

func parseClashProxy(m map[string]any) (Node, error) {
	typ := strings.ToLower(mapStr(m, "type"))
	name := mapStr(m, "name")
	server := mapStr(m, "server")
	port := mapInt(m, "port", 0)
	if server == "" || port <= 0 || port > 65535 {
		return Node{}, fmt.Errorf("invalid server/port")
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", typ, server, port)
	}
	stream := make(map[string]any)
	applyTLS(stream, mapBool(m, "tls"), mapStr(m, "servername"), mapStr(m, "client-fingerprint"), alpnList(m["alpn"]), mapBool(m, "skip-cert-verify"))
	stream["network"] = clashNetwork(mapStr(m, "network"))
	applyClashTransport(stream, m)

	var outbound map[string]any
	switch typ {
	case "vmess":
		security := mapStr(m, "cipher")
		if security == "" || security == "auto" {
			security = "auto"
		}
		outbound = map[string]any{
			"protocol": "vmess",
			"settings": map[string]any{
				"address": server, "port": port,
				"id": mapStr(m, "uuid"), "security": security,
			},
		}
	case "vless":
		settings := map[string]any{"address": server, "port": port, "id": mapStr(m, "uuid"), "encryption": "none"}
		if f := mapStr(m, "flow"); f != "" {
			settings["flow"] = f
		}
		outbound = map[string]any{"protocol": "vless", "settings": settings}
	case "trojan":
		outbound = map[string]any{
			"protocol": "trojan",
			"settings": map[string]any{
				"address": server, "port": port, "password": mapStr(m, "password"),
			},
		}
		if mapStr(stream, "security") == "" {
			stream["security"] = "tls"
		}
	case "ss", "shadowsocks":
		outbound = map[string]any{
			"protocol": "shadowsocks",
			"settings": map[string]any{
				"address": server, "port": port,
				"method": mapStr(m, "cipher"), "password": mapStr(m, "password"),
			},
		}
		for _, k := range []string{"security", "network", "tlsSettings", "wsSettings", "grpcSettings", "sockopt"} {
			delete(stream, k)
		}
	case "http":
		outbound = map[string]any{
			"protocol": "http",
			"settings": map[string]any{
				"address": server, "port": port,
				"user": mapStr(m, "username"), "pass": mapStr(m, "password"),
			},
		}
	case "socks5", "socks":
		outbound = map[string]any{
			"protocol": "socks",
			"settings": map[string]any{"address": server, "port": port},
		}
	default:
		return Node{}, fmt.Errorf("unsupported clash type %q", typ)
	}
	if len(stream) > 0 {
		outbound["streamSettings"] = cleanStream(stream)
	}
	return Node{Name: cleanNodeName(name), Outbound: outbound}, nil
}

func clashNetwork(n string) string {
	switch strings.ToLower(n) {
	case "", "tcp":
		return "tcp"
	case "ws":
		return "ws"
	case "grpc":
		return "grpc"
	case "h2", "http2":
		return "h2"
	case "quic":
		return "quic"
	case "kcp":
		return "kcp"
	case "xhttp":
		return "xhttp"
	default:
		return "tcp"
	}
}

func applyClashTransport(stream, m map[string]any) {
	switch mapStr(stream, "network") {
	case "ws":
		opts := mapObj(m, "ws-opts")
		if opts == nil {
			opts = mapObj(m, "ws_opts")
		}
		if opts != nil {
			headers := map[string]any{}
			for k, v := range mapObj(opts, "headers") {
				headers[k] = fmt.Sprint(v)
			}
			stream["wsSettings"] = map[string]any{
				"path":    mapStr(opts, "path"),
				"headers": headers,
			}
		}
	case "grpc":
		opts := mapObj(m, "grpc-opts")
		service := mapStr(opts, "grpc-service-name")
		stream["grpcSettings"] = map[string]any{"serviceName": service}
	case "h2":
		opts := mapObj(m, "h2-opts")
		stream["httpSettings"] = map[string]any{
			"path": mapStr(opts, "path"),
			"host": stringsToAny(opts, "host"),
		}
	case "xhttp":
		opts := mapObj(m, "xhttp-opts")
		if opts == nil {
			opts = mapObj(m, "xhttp_opts")
		}
		if opts == nil {
			opts = map[string]any{}
		}
		xh := map[string]any{
			"path": mapStr(opts, "path"),
			"mode": mapStr(opts, "mode"),
		}
		if h := firstHost(opts["host"]); h != "" {
			xh["host"] = h
		}
		if hdr := headerMap(opts["headers"]); len(hdr) > 0 {
			xh["headers"] = hdr
		}
		stream["xhttpSettings"] = xh
	}
	if reality := mapObj(m, "reality-opts"); reality != nil {
		stream["realitySettings"] = map[string]any{
			"publicKey":   mapStr(reality, "public-key"),
			"shortId":     mapStr(reality, "short-id"),
			"serverName":  mapStr(m, "servername"),
			"fingerprint": mapStr(m, "client-fingerprint"),
		}
		stream["security"] = "reality"
	}
}

func firstHost(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(strings.Split(x, ",")[0])
	case []any:
		if len(x) > 0 {
			return fmt.Sprint(x[0])
		}
	case []string:
		if len(x) > 0 {
			return x[0]
		}
	}
	return ""
}

func headerMap(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		out[k] = fmt.Sprint(val)
	}
	return out
}

func stringsToAny(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	v := m[key]
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return nil
}

func parseShareLink(raw string) (Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Node{}, err
	}
	name := u.Fragment
	if name != "" {
		if dec, err := url.PathUnescape(name); err == nil {
			name = dec
		}
	}
	q := u.Query()
	switch strings.ToLower(u.Scheme) {
	case "vmess":
		return parseVmess(raw, name)
	case "vless":
		return parseVless(u, q, name)
	case "trojan":
		return parseTrojan(u, q, name)
	case "ss":
		return parseShadowsocks(u, name)
	default:
		return Node{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func parseVmess(raw, name string) (Node, error) {
	b, err := b64Decode(strings.TrimPrefix(raw, "vmess://"))
	if err != nil {
		return Node{}, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return Node{}, err
	}
	server := mapStr(m, "add")
	port := mapInt(m, "port", 0)
	if server == "" || port <= 0 {
		return Node{}, fmt.Errorf("invalid vmess address")
	}
	if name == "" {
		name = mapStr(m, "ps")
	}
	if name == "" {
		name = "vmess-" + server
	}
	security := mapStr(m, "scy")
	if security == "" || security == "auto" {
		security = "auto"
	}
	outbound := map[string]any{
		"protocol": "vmess",
		"settings": map[string]any{
			"address": server, "port": port,
			"id": mapStr(m, "id"), "security": security,
		},
	}
	stream := map[string]any{"network": clashNetwork(mapStr(m, "net"))}
	applyTLS(stream, strings.EqualFold(mapStr(m, "tls"), "tls"), mapStr(m, "sni"), mapStr(m, "fp"), splitAlpn(mapStr(m, "alpn")), false)
	ws := map[string]any{"path": mapStr(m, "path")}
	if h := mapStr(m, "host"); h != "" {
		ws["headers"] = map[string]any{"Host": h}
	}
	switch mapStr(stream, "network") {
	case "ws":
		stream["wsSettings"] = ws
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": mapStr(m, "path")}
	case "h2":
		stream["httpSettings"] = ws
	}
	if len(stream) > 0 {
		outbound["streamSettings"] = cleanStream(stream)
	}
	return Node{Name: name, Outbound: outbound}, nil
}

func parseVless(u *url.URL, q url.Values, name string) (Node, error) {
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 {
		port = 443
	}
	if host == "" || u.User == nil {
		return Node{}, fmt.Errorf("invalid vless link")
	}
	settings := map[string]any{
		"address": host, "port": port,
		"id": u.User.Username(), "encryption": defaultStr(q.Get("encryption"), "none"),
	}
	if flow := q.Get("flow"); flow != "" {
		settings["flow"] = flow
	}
	outbound := map[string]any{"protocol": "vless", "settings": settings}
	stream := applyQueryStream(q)
	if len(stream) > 0 {
		outbound["streamSettings"] = cleanStream(stream)
	}
	if name == "" {
		name = "vless-" + host
	}
	return Node{Name: name, Outbound: outbound}, nil
}

func parseTrojan(u *url.URL, q url.Values, name string) (Node, error) {
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 {
		port = 443
	}
	if host == "" || u.User == nil {
		return Node{}, fmt.Errorf("invalid trojan link")
	}
	outbound := map[string]any{
		"protocol": "trojan",
		"settings": map[string]any{
			"address": host, "port": port, "password": u.User.Username(),
		},
	}
	stream := applyQueryStream(q)
	if mapStr(stream, "security") == "" {
		stream["security"] = "tls"
	}
	outbound["streamSettings"] = cleanStream(stream)
	if name == "" {
		name = "trojan-" + host
	}
	return Node{Name: name, Outbound: outbound}, nil
}

func parseShadowsocks(u *url.URL, name string) (Node, error) {
	host := u.Hostname()
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 {
		return Node{}, fmt.Errorf("invalid ss link")
	}
	var userinfo string
	if u.User != nil {
		userinfo = u.User.String()
	} else {
		// Legacy: ss://base64(method:password@host:port)
		raw := strings.TrimPrefix(u.String(), "ss://")
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			raw = raw[:i]
		}
		b, err := b64Decode(raw)
		if err != nil {
			return Node{}, err
		}
		parsed, err := url.Parse("ss://" + string(b))
		if err != nil || parsed.User == nil {
			return Node{}, fmt.Errorf("invalid legacy ss link")
		}
		userinfo = parsed.User.String()
		host = parsed.Hostname()
		if p, err := strconv.Atoi(parsed.Port()); err == nil {
			port = p
		}
	}
	var method, password string
	if dec, err := b64Decode(userinfo); err == nil && strings.Contains(string(dec), ":") {
		parts := strings.SplitN(string(dec), ":", 2)
		method, password = parts[0], parts[1]
	} else if parts := strings.SplitN(userinfo, ":", 2); len(parts) == 2 {
		method, password = parts[0], parts[1]
	} else {
		return Node{}, fmt.Errorf("invalid ss userinfo")
	}
	if name == "" {
		name = "ss-" + host
	}
	return Node{Name: name, Outbound: map[string]any{
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"address": host, "port": port, "method": method, "password": password,
		},
	}}, nil
}

func defaultStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func applyQueryStream(q url.Values) map[string]any {
	stream := map[string]any{"network": clashNetwork(q.Get("type"))}
	applyTLS(stream, q.Get("security") == "tls" || q.Get("security") == "reality",
		defaultStr(q.Get("sni"), q.Get("host")), q.Get("fp"), splitAlpn(q.Get("alpn")), false)
	if q.Get("security") == "reality" {
		delete(stream, "tlsSettings")
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{
			"publicKey": q.Get("pbk"), "shortId": q.Get("sid"),
			"serverName":  defaultStr(q.Get("sni"), q.Get("host")),
			"fingerprint": q.Get("fp"), "spiderX": q.Get("spx"),
		}
	}
	switch mapStr(stream, "network") {
	case "ws":
		ws := map[string]any{"path": q.Get("path")}
		if h := q.Get("host"); h != "" {
			ws["headers"] = map[string]any{"Host": h}
		}
		stream["wsSettings"] = ws
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName")}
	case "h2":
		stream["httpSettings"] = map[string]any{"path": q.Get("path"), "host": []string{q.Get("host")}}
	case "quic":
		stream["quicSettings"] = map[string]any{"security": q.Get("quicSecurity"), "key": q.Get("key"), "header": map[string]any{"type": q.Get("mode")}}
	case "xhttp":
		xh := map[string]any{"path": q.Get("path"), "mode": q.Get("mode")}
		if h := firstHost(q.Get("host")); h != "" {
			xh["host"] = h
		}
		stream["xhttpSettings"] = xh
	}
	return stream
}

func splitAlpn(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func alpnList(v any) []string {
	switch x := v.(type) {
	case string:
		return splitAlpn(x)
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return out
	}
	return nil
}

func applyTLS(stream map[string]any, enabled bool, sni, fp string, alpn []string, skipVerify bool) {
	if !enabled {
		return
	}
	if mapStr(stream, "security") == "reality" {
		return
	}
	stream["security"] = "tls"
	tls := map[string]any{}
	if sni != "" {
		tls["serverName"] = sni
	}
	if fp != "" {
		tls["fingerprint"] = fp
	}
	if len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if skipVerify {
		tls["allowInsecure"] = true
	}
	stream["tlsSettings"] = tls
}

func cleanStream(stream map[string]any) map[string]any {
	delete(stream, "tls")
	delete(stream, "sni")
	delete(stream, "fp")
	delete(stream, "alpn")
	delete(stream, "skip-cert-verify")
	return stream
}
