package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const lanSessionTTL = 10 * time.Minute

type lanSession struct {
	Token    string
	URL      string
	QRPath   string
	Port     int
	Listener net.Listener
	Server   *http.Server
	Expires  time.Time
	Received bool
	Done     bool
	Success  bool
	Message  string
	Error    string
	NodeCnt  int
}

var (
	lanMu sync.Mutex
	lan   *lanSession
)

func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// lanIPv4 picks the address a phone on the same Wi-Fi can reach.
func lanIPv4() (string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	var fallback string
	for _, iface := range ifs {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			// Prefer RFC1918 addresses over other routable ones.
			if ip[0] == 192 && ip[1] == 168 || ip[0] == 10 ||
				ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 {
				return ip.String(), nil
			}
			if fallback == "" {
				fallback = ip.String()
			}
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("no LAN IPv4 address (connect to Wi-Fi first)")
}

func isPrivateAddr(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.IsLoopback() ||
			v4.IsLinkLocalUnicast() ||
			v4[0] == 10 ||
			v4[0] == 192 && v4[1] == 168 ||
			v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31
	}
	return ip.IsLoopback()
}

func lanPageHTML(token string) string {
	css := `body{font:16px/1.5 system-ui,-apple-system,sans-serif;background:#0b1626;color:#eaf2ff;margin:0;padding:24px}
    .box{max-width:520px;margin:0 auto;background:#15253d;border:1px solid #2a4369;border-radius:18px;padding:24px}
    h1{font-size:20px;margin:0 0 8px}p{color:#9fb7d8;margin:0 0 16px}
    input{width:100%;box-sizing:border-box;padding:14px;border-radius:10px;border:1px solid #3a5a8a;background:#0d1b2e;color:#fff;font:15px ui-monospace,monospace}
    button{width:100%;margin-top:14px;padding:14px;border:0;border-radius:10px;background:#1b6ef3;color:#fff;font-size:17px;font-weight:600}
    .ok{color:#66e6a8}.err{color:#ff8a8a}`
	head := "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>XRay 订阅导入</title><style>" + css + "</style><body><div class=\"box\">"
	return head + "<h1>XRay 全局代理 · 导入订阅</h1><p>粘贴你的订阅链接，提交后掌机会自动导入节点。</p>" +
		`<form method="post" action="/submit?t=` + token + `">` +
		`<input name="url" type="url" placeholder="https://..." autocomplete="off" autocapitalize="off" spellcheck="false" autofocus required>` +
		`<button type="submit">导入订阅</button></form></div></body></html>`
}

func lanResultHTML(ok bool, msg string) string {
	cls := "err"
	title := "导入失败"
	if ok {
		cls = "ok"
		title = "导入成功"
	}
	return "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
		"<body style=\"font:17px/1.6 system-ui;background:#0b1626;color:#eaf2ff;padding:48px 24px;text-align:center\">" +
		"<div class=\"" + cls + "\" style=\"font-size:22px;font-weight:700\">" + title + "</div>" +
		"<p style=\"color:#9fb7d8\">" + html.EscapeString(msg) + "</p>" +
		"<p style=\"color:#9fb7d8\">现在回到掌机即可选择节点。</p></body></html>"
}

func startLANSession() (map[string]any, error) {
	lanMu.Lock()
	defer lanMu.Unlock()

	if lan != nil {
		if !lan.Done && time.Now().Before(lan.Expires) {
			return map[string]any{
				"ok": true, "url": lan.URL, "qr_path": lan.QRPath,
				"port": lan.Port, "expires_in": int(time.Until(lan.Expires).Seconds()),
			}, nil
		}
		closeLANLocked()
	}

	ip, err := lanIPv4()
	if err != nil {
		return nil, err
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}

	var ln net.Listener
	var port int
	for p := 18080; p <= 18089; p++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", p))
		if err == nil {
			port = p
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("bind LAN port: %w", err)
	}

	url := fmt.Sprintf("http://%s:%d/?t=%s", ip, port, token)
	png, err := qrcode.Encode(url, qrcode.Medium, 384)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("encode QR: %w", err)
	}
	stateDir := filepath.Dir(statePath)
	qrPath := filepath.Join(stateDir, "qr-"+token+".png")
	if err := os.WriteFile(qrPath, png, 0600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("write QR: %w", err)
	}

	s := &lanSession{
		Token: token, URL: url, QRPath: qrPath, Port: port,
		Listener: ln, Expires: time.Now().Add(lanSessionTTL),
	}
	s.Server = &http.Server{Handler: lanHandler(s), ReadHeaderTimeout: 5 * time.Second}
	lan = s
	go func() {
		if err := s.Server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("LAN QR server: %v", err)
		}
	}()
	log.Printf("LAN QR session started url=%s qr=%s", url, qrPath)
	return map[string]any{
		"ok": true, "url": url, "qr_path": qrPath,
		"port": port, "expires_in": int(lanSessionTTL.Seconds()),
	}, nil
}

func lanHandler(s *lanSession) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isPrivateAddr(r.RemoteAddr) {
			log.Printf("LAN QR rejected remote=%s", r.RemoteAddr)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(s.Token)) != 1 {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(lanPageHTML(s.Token)))
		case "/submit":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			_ = r.ParseForm()
			link := strings.TrimSpace(r.FormValue("url"))
			err := refreshSubscription(link)
			nodeCnt := 0
			msg := ""
			lanMu.Lock()
			if err == nil {
				mu.Lock()
				s.NodeCnt = len(state.Nodes)
				nodeCnt = s.NodeCnt
				mu.Unlock()
				s.Received = true
				s.Done = true
				s.Success = true
				msg = fmt.Sprintf("已导入 %d 个节点", nodeCnt)
				s.Message = msg
			} else {
				s.Error = err.Error()
				// Keep the session alive on failure so the phone can retry.
			}
			lanMu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if err != nil {
				_, _ = w.Write([]byte(lanResultHTML(false, err.Error())))
			} else {
				_, _ = w.Write([]byte(lanResultHTML(true, msg)))
			}
			// One-shot session: shut down the listener and remove the QR image,
			// but keep the completion state for qr_status so the UI can report
			// success instead of mistaking it for an expired QR code.
			if err == nil {
				go func() {
					lanMu.Lock()
					if lan == s {
						shutdownLANLocked(s)
					}
					lanMu.Unlock()
				}()
			}
		default:
			http.NotFound(w, r)
		}
	})
}

func shutdownLANLocked(s *lanSession) {
	if s == nil {
		return
	}
	if s.Server != nil {
		_ = s.Server.Close()
	}
	if s.Listener != nil {
		_ = s.Listener.Close()
	}
	_ = os.Remove(s.QRPath)
}

func closeLANLocked() {
	if lan == nil {
		return
	}
	shutdownLANLocked(lan)
	lan = nil
}

func stopLANSession() {
	lanMu.Lock()
	defer lanMu.Unlock()
	closeLANLocked()
}

func lanStatus() map[string]any {
	lanMu.Lock()
	defer lanMu.Unlock()
	if lan == nil {
		return map[string]any{"active": false}
	}
	if lan.Done {
		return map[string]any{
			"active": false, "done": true, "success": lan.Success,
			"message": lan.Message, "node_count": lan.NodeCnt,
			"received": lan.Received, "error": lan.Error,
		}
	}
	left := int(time.Until(lan.Expires).Seconds())
	if left <= 0 {
		closeLANLocked()
		return map[string]any{"active": false, "expired": true}
	}
	return map[string]any{
		"active": true, "done": false, "expired": false,
		"url": lan.URL, "qr_path": lan.QRPath,
		"port": lan.Port, "expires_in": left,
		"received": lan.Received, "error": lan.Error, "node_count": lan.NodeCnt,
	}
}
