# XRay Global Proxy

A low-footprint background proxy service for Gizlet OS handhelds (including the Xifan XF45V / R36MAX2, RK3326, 1024×768). It imports a proxy subscription, lets you choose a node from the controller, and enables system-wide transparent proxying so every app on the handheld uses the node without per-app configuration.

## Why Xray-core

Among open-source V2Ray projects, **XTLS/Xray-core** is the best fit for Gizlet OS on RK3326 hardware:

| Core | arm64 binary | Idle RSS | Fit |
| --- | --- | --- | --- |
| **Xray-core v26.12.22** | 34 MiB static, no geo data needed | ~25–35 MiB | Best performance/size balance; VLESS/XTLS/REALITY, VMess, Trojan, Shadowsocks; Splice zero-copy forwarding; native `dokodemo-door` TPROXY/redirect + sniffing |
| sing-box | ~50 MiB | ~15–25 MiB | Lower heap, larger binary, not a V2Ray project |
| mihomo | ~45 MiB | ~30–60 MiB | Clash-native, but too heavy for a device that already OOMs at ~144 MiB |
| v2ray-core | ~40 MiB | ~35–55 MiB | Older protocol stack, no XTLS/REALITY |

The supervisor is a 6 MiB static Go binary with `GOGC=40` and `GOMEMLIMIT=48MiB` on Xray; geoip/geosite databases are intentionally omitted because global mode needs no domain rules.

## First working scope

- `kind = "service"`, `subcategories = ["network"]`, `capabilities = ["CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE"]`.
- Starts on boot, supervised by Gizlet OS systemd; settings program opens from the service's page.
- Subscription import from a URL, supporting **Clash/Mihomo YAML** (`proxies:`) and **v2ray share links** (base64 or plain `vmess://`, `vless://`, `trojan://`, `ss://`). Node names and selections are stored in `GIZLET_STATE_DIR/config.json`; no subscription content or credentials are committed.
- Global transparent mode: creates a `xraytun0` TUN interface and routes non-root app traffic into it with `ip rule` / `ip route` policy routing (IPv4 TCP and UDP), then feeds packets through a userspace TCP/IP stack into Xray's local mixed (SOCKS5) inbound. This works on kernels without netfilter support such as Gizlet OS XF45V, where both iptables and nftables fail with `socket protocol not supported`. On other kernels it falls back to nftables NAT or iptables REDIRECT. Root-owned system services (Launcher, Store, Wi-Fi, DNS), the proxy service itself, and local/LAN address ranges bypass the TUN so the handheld always keeps management access. On shutdown or disable, all rules and the interface are removed.
- Local mixed SOCKS5/HTTP inbound on `127.0.0.1:1080` for per-app use when global mode is off.
- Not included in this version: rule-based splitting / custom routing, multiple profiles, YAML editing in the GUI, Hysteria2/TUIC nodes (unsupported by Xray-core; skipped with a count).

## Controls

The settings program uses [gizlet/rayui](https://github.com/gizlet/rayui) and follows `GIZLET_SWAP_AB` and `GIZLET_LANG`:

| Input | Action |
| --- | --- |
| D-pad | Move focus, scroll node list, type on the on-screen keyboard |
| A | Confirm / open / select node |
| B | Back (or cancel in the keyboard / dialog) |
| FN | Exit settings to the Launcher |

You can also place a subscription URL in `$GIZLET_STATE_DIR/subscription.txt` (for example over SSH) and it is imported on startup.

## Build, test and package

Toolchain: Go 1.21+, Rust 1.88+, `aarch64-linux-gnu-gcc` (on non-arm64 hosts), `squashfs-tools`, `zip`, Python 3.11+.

```sh
./scripts/dev.sh build      # builds bin/gizlet-xray and bin/xray-settings
./scripts/dev.sh test       # gofmt, go vet, go test, cargo test, package checks
./scripts/dev.sh package    # writes dist/io.gizlet.xray-proxy-<version>-aarch64-unknown-linux-gnu-lite.gzl
./scripts/dev.sh run        # not available: this is a background service
```

`scripts/dev.sh` fetches Gizlet runtime 1's `libraylib.so.600` from the pinned release and verifies its SHA-256; the settings program links against it at runtime and does not ship a copy.

## Publishing

GitHub route: `.github/workflows/store-ci.yml` packages pull requests and publishes `0.1.0-dev.<run>` to the dev channel on every push to `main`. Tagging `v0.1.0` on `main` publishes the stable release. Store page: `https://gizlet.io/github.com/jumpli/gizlet-xray-proxy`.

## License and credits

- Project code: MIT — see [LICENSE](LICENSE).
- Bundled `bin/xray`: XTLS/Xray-core v26.12.22, MPL-2.0 — see [licenses/Xray-core-LICENSE.txt](licenses/Xray-core-LICENSE.txt).
- Settings UI: `rayui` v0.11.2 (MIT) and `gizlet-device-input` v2.3.0, linked against Gizlet runtime 1's `libraylib.so.600` (MIT).
- Icon: original artwork created for this project — see [ASSETS.md](ASSETS.md).
