# Node-Quality

**English** | [简体中文](README_ZH.md)

[![Release](https://img.shields.io/github/v/release/xiecang/node-quality?sort=semver)](https://github.com/xiecang/node-quality/releases)
[![CI](https://github.com/xiecang/node-quality/actions/workflows/ci.yml/badge.svg)](https://github.com/xiecang/node-quality/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26.11%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/xiecang/node-quality/v2.svg)](https://pkg.go.dev/github.com/xiecang/node-quality/v2)

> A dual-core (**Mihomo** + **sing-box**) proxy converter and quality benchmark in Go. Measure sustained download throughput, long-lived AI stream stability (SSE & WebSocket), 17 AI/streaming unlocks, and exit IP purity from a single binary — or embed it as a stateless Go SDK. *(Formerly `speedtest-clash`)*

---

## Why `node-quality`?

Standard HTTP ping and short-download tests only verify basic reachability. They miss the issues that impact real-world reliability: proxies that silently drop long-lived AI streams during idle pauses, protocol discrepancies between test scripts and daily clients, and datacenter or flagged exit IPs that trigger frequent anti-bot challenges.

- **Mihomo + sing-box Dual Cores**: Supports VLESS Reality, Hysteria2, TUIC, AnyTLS, WireGuard, and other modern protocols with cross-core verification aligned with your daily client, shipped as a standalone binary that never modifies system routes or proxy settings.
- **Real Throughput & Long-Lived AI Session Stability**: Measures sustained download throughput alongside concurrent SSE and WebSocket idle-recovery tests to detect proxies that drop ChatGPT or Claude sessions mid-stream, while distinguishing node failures from local network jitter.
- **Exit IP Purity & Quality Scoring**: Classifies exit IPs as residential, mobile, datacenter, or proxy/VPN, distinguishes native from broadcast IP ranges, and produces a multi-source purity score and risk rating for AI, streaming, and risk-sensitive workloads.
- **17 AI & Streaming Unlocks (Standalone)**: Checks OpenAI, Claude, Gemini, Netflix (full catalog vs. originals only), Disney+, YouTube, Spotify, TikTok, Bahamut, Bilibili, and more with detected regions in a single command — no `probe-server` required.
- **Lossless Subscription Conversion & Filtering**: Merges and converts Clash YAML, sing-box JSON, Share URIs, and Base64 subscriptions with flexible filter expressions, enforces transport security policies, and skips malformed entries with per-node diagnostics.
- **CLI & Stateless Go SDK**: Supports aligned terminal tables (`-table`) and streaming JSONL (`-jsonl`) for automation, alongside a stateless Go SDK for direct integration into proxy pools and schedulers.

---

## CLI Output

### 1. Standalone 17-Service Unlocks & Exit IP Purity (Zero Probe Server)

![CLI output for service unlocks and exit IP purity](docs/assets/cli-services-ip.png)

A single standalone command evaluates both per-region service unlocks and exit IP quality: `KR-Node-05` exits on a clean native residential IP (`88/100`) unlocking all 8 services, `PL-Node-04` (`68/100`) and `SE-Node-03` (`44/100`) clearly separate native vs. broadcast datacenter ranges, and `US-Node-02` flags Google GeoIP routing an otherwise clean US residential IP to `RU`.

### 2. Sustained Throughput (`general`) & Subscription Cleanup (`convert -tolerate`)

![CLI output for general benchmark and convert tolerate](docs/assets/cli-general-convert.png)

<details>
<summary>View raw JSONL report sample (<code>evaluate -jsonl</code>)</summary>

```json
{
  "schema_version": 2,
  "core": "sing-box",
  "core_version": "1.14.6",
  "profile": "general",
  "status": "pass",
  "metrics": {
    "cold_health_median_ns": 330459795,
    "reused_health_median_ns": 126606742,
    "goodput_bytes_per_second": 23331340.67,
    "download_bytes": 33554432
  },
  "ip": [
    {
      "ip": "203.0.113.10",
      "provider": "ippure",
      "status": "pass",
      "country": "JP",
      "network_type": "residential",
      "native": true,
      "risk_score": 8,
      "reputation": 92
    }
  ]
}
```

</details>

---

## Compared to Legacy `speedtest-clash` (v0.x)

| Capability | `node-quality` v2 | Legacy `speedtest-clash` (v0.x) |
|---|---|---|
| **Proxy Engine** | Built-in **Mihomo + sing-box** dual cores | Single legacy Clash core |
| **AI Long-Session Test** | Long-lived **SSE + WebSocket** with idle-recovery checks | Single short HTTP download |
| **Unlock Detection** | **17 AI & streaming services** with regions & Netflix full/originals split | Basic ChatGPT check only |
| **Exit IP Purity** | Residential / mobile / datacenter / proxy detection + native flag + purity score | Country code only |
| **Broken Subscriptions** | Multi-format auto-detect + `-tolerate` per-node diagnostics | Opaque `0 valid` / `json: null` |
| **Integration** | Standalone CLI + streaming JSONL + Go SDK | CLI only |

---

## Quick Start

### 1. Download Pre-built Binary (Recommended)

Download static binaries for **Windows, macOS, and Linux** (`amd64` / `arm64`) from [GitHub Releases](https://github.com/xiecang/node-quality/releases).

### 2. Or Build from Source (Go 1.26.11+)

```sh
make build   # builds ./dist/node-quality with both Mihomo & sing-box cores
make verify  # vet + module check + cross-compile verification
make test
```

### 3. Run in 30 Seconds

#### Standalone (No Server Needed)

```sh
# Convert, filter, harden TLS, and skip broken nodes
node-quality convert \
  -source "https://sub1.example/clash|https://sub2.example/uri" \
  -tolerate \
  -filter 'has("HK|JP|US|SG") and not has("expired") and tls and udp' \
  -security strict \
  -format sing-box-json \
  -o outbounds.json

# Test 17 AI & streaming unlocks + exit IP purity directly in your terminal
node-quality evaluate \
  -source ./nodes.yaml \
  -profile services \
  -services OpenAI,Claude,Gemini,Netflix,Disney+,YouTube,Spotify,TikTok \
  -ip-checks builtin \
  -table
```

#### With Self-Hosted `probe-server` (Real Goodput + AI Long-Stream Soak)

```sh
# 1) Start probe-server on a test host
NODE_QUALITY_TOKEN="your-secret-token" \
  node-quality probe-server \
  -listen 0.0.0.0:8443 \
  -tls-cert /path/to/fullchain.pem \
  -tls-key /path/to/privkey.pem

# 2) Run speed + AI long-stream + IP purity benchmark
NODE_QUALITY_TOKEN="your-secret-token" \
  node-quality evaluate \
  -source ./nodes.yaml \
  -core sing-box \
  -probe-url https://probe.example:8443 \
  -profile ai \
  -security strict \
  -ai-concurrency 5 \
  -max-bytes-per-second 20971520 \
  -jsonl > reports.jsonl
```

---

## CLI Quick Reference

Run `node-quality -h` or `node-quality <subcommand> -h` for complete help.

| Subcommand | Purpose | Key Flags |
|---|---|---|
| `evaluate` | Benchmark speed, AI long-streams, IP purity, or 17 service unlocks | `-source`, `-core` (`mihomo`\|`sing-box`), `-profile` (`availability`\|`general`\|`ai`\|`services`), `-probe-url`, `-services`, `-ip-checks` (`builtin`\|providers), `-filter`, `-security`, `-ai-concurrency`, `-max-bytes-per-second`, `-table`, `-jsonl` |
| `convert` | Merge, filter, harden & convert subscriptions across formats | `-source` (`\|` multi-source), `-format` (`clash-yaml`\|`sing-box-json`\|`uri`\|`base64`), `-filter`, `-hide`, `-security` (`none`\|`tls`\|`strict`), `-tolerate`, `-ua`, `-proxy`, `-o` |
| `probe-server` | Run the self-hosted probe endpoint for accurate Goodput & AI stream tests | `-listen`, `-core`, `-max-bytes-per-second`, `-tls-cert`, `-tls-key` (requires `NODE_QUALITY_TOKEN` on non-loopback) |
| `capabilities` | Print embedded Mihomo/sing-box versions, profiles & build tags | — |

### Migrating from `speedtest-clash` (v0.x)

| Legacy `speedtest-clash` (v0.x) | `node-quality` v2 |
|---|---|
| `speedtest-clash -c <sub_url>` | `node-quality evaluate -source "<sub_url>" ...` or `node-quality convert -source "<sub_url>" -tolerate` |
| `-f "<regex>"` | `-filter 'has("<regex>")'` (see [`docs/FILTER.md`](docs/FILTER.md)) |
| `-concurrent N` | `-ai-concurrency N` + `-max-bytes-per-second <bytes>` |
| `-l <cloudflare_url>` | `node-quality probe-server` + `-probe-url <url>` (or `-profile services` with no server) |
| `-output result.yaml` | `convert -o out.yaml` / `evaluate -jsonl > reports.jsonl` |

---

## Go SDK Quick Example

```go
package main

import (
	"context"
	"fmt"

	nq "github.com/xiecang/node-quality/v2"
	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/security"
)

func main() {
	ctx := context.Background()

	// Decode Clash YAML / sing-box JSON / Base64 / Share URIs automatically
	decoded, err := codec.Decode([]byte(`proxies:
  - {name: hk-01, type: vless, server: hk.example, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true}
`))
	if err != nil {
		panic(err)
	}

	// Enforce encrypted transport & strict TLS verification
	safeNodes, err := security.Normalize(decoded.Nodes)
	if err != nil {
		panic(err)
	}

	// Evaluate Goodput + exit IP purity using the embedded sing-box core
	plan := nq.DefaultPlan()
	plan.Core = engine.SingBox
	plan.Profile = nq.ProfileGeneral
	plan.ProbeURL = "https://probe.example:8443"
	plan.ProbeToken = "your-secret-token"
	plan.IPChecks = nq.BuiltinIPChecks()

	budget := nq.NewBudget(50<<20, 4) // 50 MiB/s shared cap, 4 concurrent download nodes
	reports, err := nq.Evaluate(ctx, safeNodes, plan, budget)
	if err != nil {
		panic(err)
	}
	for _, r := range reports {
		fmt.Printf("node=%s status=%s goodput=%.2f MiB/s\n",
			r.NodeKey[:12], r.Status, r.Metrics.GoodputBytesPerSecond/(1<<20))
	}
}
```

---

## Deep-Dive Documentation

- [Filter Expression Syntax (`docs/FILTER.md`)](docs/FILTER.md) *(Chinese)*
- [Metrics, AI Streams, IP Purity & Fault Attribution (`docs/METRICS.md`)](docs/METRICS.md) *(Chinese)*
- [简体中文文档 (`README_ZH.md`)](README_ZH.md)
