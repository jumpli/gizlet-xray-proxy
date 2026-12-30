# XRay Global Proxy

A background XRay-core proxy service for Gizlet OS handhelds. Setup, controls, architecture and key files are in [README.md](README.md).

## Commands

Run these from the repository root. `./scripts/dev.sh test` must pass before each commit. Also run `./scripts/dev.sh package` after changing the build, packaging, assets or `gizlet.toml`.

| Command | Does |
| --- | --- |
| `./scripts/dev.sh build` | Builds the Go service entry and the Rust/rayui settings program for `aarch64-unknown-linux-gnu` |
| `./scripts/dev.sh test` | Runs `gofmt`, `go vet`, `go test`, `cargo test`, and verifies any `dist/*.gzl` given |
| `./scripts/dev.sh package` | Writes the `.gzl` declared in `gizlet.toml` to `dist/` |
| `./scripts/dev.sh run` | Fails: a service has no screen; install the `.gzl` on a handheld and open Services → XRay Global Proxy |

## Gizlet rules

- `gizlet.toml` describes the service for the Store and devices, as the [format specification](https://github.com/gizlet/gizlet/blob/main/docs/gizlet-toml.md) defines. Keep `id`, the package targets, `settings`, `capabilities` and the state layout compatible with released versions.
- Keep `version` plain, without a `-` or `+` suffix. Publishing is through the GitHub route in `.github/workflows/store-ci.yml`; do not add a `hosted` key or a second publishing workflow.
- Design the settings program for the D-pad, A and B at 640×480, 1024×768, a non-4:3 screen and a resized desktop window; `rayui` handles `GIZLET_SWAP_AB`, `GIZLET_LANG` and focus.
- Keep personal state (subscription URL, parsed nodes, generated Xray config) under `GIZLET_STATE_DIR`; keep the Unix control socket under `GIZLET_RUNTIME_DIR`. Never commit subscription URLs, node keys or credentials.
- The package directory is read-only and the service runs as its own non-root user with only the declared capabilities. `CAP_NET_ADMIN` rules must be cleaned up on disable, termination and startup.
- Ship only code and assets this project may redistribute. Record third-party assets in `ASSETS.md` and keep the license notices of copied code (`licenses/`).
- Keep `README.md` and this file current when commands, controls, structure or rules change.

Started with [gizlet/skill](https://github.com/gizlet/skill) at `a70f1e5bad84ff2441872714bd0200be826d4692`. Use its migration guide to adopt newer conventions.
