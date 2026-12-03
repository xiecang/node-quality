# Node-Quality（原名 SpeedTest-Clash）

[English](README.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/xiecang/node-quality?sort=semver)](https://github.com/xiecang/node-quality/releases)
[![CI](https://github.com/xiecang/node-quality/actions/workflows/ci.yml/badge.svg)](https://github.com/xiecang/node-quality/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26.11%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Go Reference](https://pkg.go.dev/badge/github.com/xiecang/node-quality/v2.svg)](https://pkg.go.dev/github.com/xiecang/node-quality/v2)

> 基于 **Mihomo + sing-box** 双内核的 Go 代理无损转换与质量评测工具。单文件二进制开箱即用，全面评估代理节点的**真实下载速度、AI 长连接稳定性、17 项 AI/流媒体解锁以及出口 IP 纯净度**，同时提供无状态 Go SDK。

---

## 为什么选择 `node-quality`？

常规测速脚本通常只验证短连接延迟或单次下载，难以暴露真实使用中的关键问题：长对话中途静默断流、测速脚本与主力客户端协议表现不一致，以及高风险机房或代理池出口 IP 引发的频繁验证码与风控拦截。

- **Mihomo + sing-box 双内核加持**：覆盖 VLESS Reality、Hysteria2、TUIC、AnyTLS、WireGuard 等主流现代协议，支持双内核交叉验证以确保实测结果与主力客户端一致；单文件独立运行，不修改系统代理与本机路由。
- **真实吞吐与 AI 长连接稳定性评估**：在真实延迟与持续下载吞吐之外，针对 ChatGPT、Claude 等长对话场景执行 SSE 与 WebSocket 静默恢复压测，准确识别短连接正常但长会话断流的节点，并区分节点故障与本机网络波动。
- **出口 IP 纯净度检测与质量评分**：通过多源交叉评估识别住宅/家宽、移动、机房与代理池出口类型，区分原生与广播 IP，输出直观的质量评分与风险等级，为 AI、流媒体与风控敏感业务提供选型依据。
- **17 项 AI 与流媒体解锁（无需部署服务端）**：一条命令批量检测 OpenAI、Claude、Gemini、Netflix（区分全量与自制剧）、Disney+、YouTube、Spotify、TikTok、动画疯、B 站等 17 项服务并标注解锁地区，零服务端依赖即可运行。
- **多格式无损互转、规则筛选与异常清洗**：支持 Clash YAML、sing-box JSON、分享链接与 Base64 多源合并互转，提供灵活的表达式筛选与安全策略清洗（过滤明文代理及证书校验绕过），遇到异常节点自动跳过并输出逐条诊断信息。
- **独立 CLI 与无状态 Go SDK**：命令行同时支持对齐表格（`-table`）与流式 JSONL（`-jsonl`）输出，并开放无状态 Go SDK，便于接入自动化调度与节点池系统。

---

## 实测效果

### 1. 零服务端检测 17 项 AI / 流媒体解锁与出口 IP 纯净度

![实测输出：流媒体解锁与出口 IP 纯净度](docs/assets/cli-services-ip.png)

单条命令无需部署服务端，即可同时获得各服务解锁地区与出口 IP 质量评估：`KR-Node-05` 为原生住宅 IP（`88/100`）全解锁 8 项服务；`PL-Node-04`（`68/100`）与 `SE-Node-03`（`44/100`）清晰区分出原生机房与广播机房；`US-Node-02` 虽为原生美国住宅 IP，但可立即发现 Google 地区识别偏移至 `RU` 导致 Gemini 与 YouTube 受限。

### 2. 真实下载吞吐（`general`）与订阅清洗诊断（`convert -tolerate`）

![实测输出：真实测速与订阅清洗诊断](docs/assets/cli-general-convert.png)

<details>
<summary>查看原始 JSONL 报告片段（<code>evaluate -jsonl</code>）</summary>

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

## 对比旧版 `speedtest-clash` (v0.x)

| 能力 | `node-quality` v2 | 旧版 `speedtest-clash` (v0.x) |
|---|---|---|
| **代理内核** | 原生内置 **Mihomo + sing-box** 双内核 | 单一旧版 Clash 内核 |
| **AI 长对话稳定性** | 真实长连接 **SSE + WebSocket** 静默恢复压测 | 仅单次短连接下载 |
| **解锁检测** | **17 项 AI 与流媒体解锁**，带地区码与 Netflix 全量/自制剧区分 | 仅简单 ChatGPT 连通检测 |
| **出口 IP 纯净度** | 区分住宅/移动/机房/代理池 + 原生标识 + 质量评分与风险等级 | 仅国家代码 |
| **复杂订阅容错** | 多格式自动识别 + `-tolerate` 逐条报错诊断 | 常见黑盒 `有效: 0` / `json: null` |
| **集成方式** | 独立 CLI + 流式 JSONL + Go SDK | 仅 CLI |

---

## 快速开始

### 1. 直接下载预编译二进制（推荐）

前往 [GitHub Releases](https://github.com/xiecang/node-quality/releases) 下载对应平台（**Windows / macOS / Linux**，amd64 & arm64）解压即用。

### 2. 或从源码编译（Go 1.26.11+）

```sh
make build   # 构建 ./dist/node-quality（默认内置 Mihomo + sing-box 双内核）
make verify  # 静态检查 + 模块校验 + 跨平台编译验证
make test
```

### 3. 30 秒上手

#### 无需部署服务端（开箱即用）

```sh
# 合并多个订阅，跳过坏节点、按规则筛选并启用严格 TLS 后导出 sing-box 配置
node-quality convert \
  -source "https://sub1.example/clash|https://sub2.example/uri" \
  -tolerate \
  -filter 'has("香港|hk|日本|jp|美国|us") and not has("倍率") and tls and udp' \
  -security strict \
  -format sing-box-json \
  -o outbounds.json

# 零服务端直接测 17 项 AI / 流媒体解锁 + 出口 IP 纯净度，直接终端表格展示
node-quality evaluate \
  -source ./nodes.yaml \
  -profile services \
  -services OpenAI,Claude,Gemini,Netflix,Disney+,YouTube,Spotify,TikTok \
  -ip-checks builtin \
  -table
```

#### 配合自建 `probe-server`（真实吞吐 + AI 长连接压测）

```sh
# 1) 在测试服务器启动探针服务端
NODE_QUALITY_TOKEN="your-secret-token" \
  node-quality probe-server \
  -listen 0.0.0.0:8443 \
  -tls-cert /path/to/fullchain.pem \
  -tls-key /path/to/privkey.pem

# 2) 使用 sing-box 内核测试真实速度、AI 长连接与 IP 纯净度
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

## CLI 常用命令速查

随时运行 `node-quality -h` 或 `node-quality <子命令> -h` 查看全部参数。

| 子命令 | 用途 | 常用参数 |
|---|---|---|
| `evaluate` | 测速、AI 长连接稳定性、出口 IP 纯净度与 17 项解锁检测 | `-source`, `-core` (`mihomo`\|`sing-box`), `-profile` (`availability`\|`general`\|`ai`\|`services`), `-probe-url`, `-services`, `-ip-checks` (`builtin`\|指定源), `-filter`, `-security`, `-ai-concurrency`, `-max-bytes-per-second`, `-table`, `-jsonl` |
| `convert` | 多订阅合并、规则筛选、安全清洗与格式互转 | `-source`（支持 `\|` 多源）, `-format` (`clash-yaml`\|`sing-box-json`\|`uri`\|`base64`), `-filter`, `-hide`, `-security` (`none`\|`tls`\|`strict`), `-tolerate`, `-ua`, `-proxy`, `-o` |
| `probe-server` | 启动自建受控测速与长连接压测服务端 | `-listen`, `-core`, `-max-bytes-per-second`, `-tls-cert`, `-tls-key`（监听非回环地址需设置 `NODE_QUALITY_TOKEN`） |
| `capabilities` | 查看当前二进制内置内核版本、支持模式与构建特性 | — |

### 从旧版 `speedtest-clash` (v0.x) 迁移

| 旧版 `speedtest-clash` (v0.x) | 新版 `node-quality` v2 |
|---|---|
| `speedtest-clash -c <订阅URL>` | `node-quality evaluate -source "<订阅URL>" ...` 或 `node-quality convert -source "<订阅URL>" -tolerate` |
| `-f "<正则>"` | `-filter 'has("<正则>")'`（完整语法见 [`docs/FILTER.md`](docs/FILTER.md)） |
| `-concurrent N` | `-ai-concurrency N` + `-max-bytes-per-second <字节/秒>` |
| `-l <cloudflare_url>` | 自建 `node-quality probe-server` + `-probe-url <url>`（仅测解锁用 `-profile services` 无需服务端） |
| `-output result.yaml` | `convert -o out.yaml` / `evaluate -jsonl > reports.jsonl` |

---

## Go SDK 极简示例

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

	// 自动识别并解码 Clash YAML / sing-box JSON / Base64 / 分享链接
	decoded, err := codec.Decode([]byte(`proxies:
  - {name: hk-01, type: vless, server: hk.example, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true}
`))
	if err != nil {
		panic(err)
	}

	// 强制传输加密与严格 TLS 校验
	safeNodes, err := security.Normalize(decoded.Nodes)
	if err != nil {
		panic(err)
	}

	// 调用内置 sing-box 内核评估真实速度与出口 IP 纯净度
	plan := nq.DefaultPlan()
	plan.Core = engine.SingBox
	plan.Profile = nq.ProfileGeneral
	plan.ProbeURL = "https://probe.example:8443"
	plan.ProbeToken = "your-secret-token"
	plan.IPChecks = nq.BuiltinIPChecks()

	budget := nq.NewBudget(50<<20, 4) // 全局 50 MiB/s 共享限速，最多 4 节点并发下载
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

## 深入文档

- [筛选表达式语法参考（`docs/FILTER.md`）](docs/FILTER.md)
- [指标定义、AI 长连接测试、IP 纯净度与故障归因说明（`docs/METRICS.md`）](docs/METRICS.md)
- [English Documentation (`README.md`)](README.md)
