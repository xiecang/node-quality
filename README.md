# Node-Quality (原名 SpeedTest-Clash)

`node-quality` 是一个纯 Go 实现的代理节点多格式无损转换、双内核真实流量质量评估、流媒体/AI 服务解锁检测与受控探针引擎，可作为独立 CLI 工具运行，也可作为无状态的 Go SDK 嵌入上层系统。

## ✨ 特性

- **双内核原生嵌入，零外部进程依赖**：内置 **Mihomo** 与 **sing-box** 出站运行时，进程内直接拨号，无需外部可执行文件、不接管系统路由、不创建全局 TUN 网卡。
- **多协议多格式单趟无损互转**：支持 Clash YAML ↔ sing-box JSON ↔ 分享链接（URI）/ Base64 订阅无损互转，支持 `|` 拼接多订阅源并发拉取与递归 `proxy-providers`，覆盖 VLESS Reality、VMess、Trojan、Shadowsocks（含 ShadowTLS / v2ray-plugin / obfs）、Hysteria / Hysteria2（端口跳跃与混淆）、TUIC、AnyTLS、WireGuard Endpoints、Snell v4、SSH、Mieru、Naive、Masque、TrustTunnel 等协议；遇不可无损映射字段直接诊断报错，绝不静默丢弃配置。
- **真实长连接与吞吐质量评估**：支持 `availability`（连通性轻检）、`general`（5 次冷/热连接延迟 + 多流并发真实 Goodput 吞吐 + 出口 IP 画像）、`ai`（HTTP/1.1 SSE、HTTP/2 真协商 SSE、WebSocket 三路长连接主动静默窗口恢复压测）与 `services`（解锁检测）四种评估模式。
- **17 项主流 AI 与流媒体解锁检测**：内置 `openai-web`、`openai-mobile`、`anthropic`、`claude`、`gemini`、`muse-ai`、`youtube-premium`、`netflix`（区分全量 / 自制剧）、`disney-plus`、`prime-video`、`spotify`、`tiktok`、`bahamut`（动画疯）、`bilibili-cn`、`bilibili-hk-tw`、`imgur` 以及通用 `http` 检测，每节点 4 路并发执行并输出地区码（`region`）与判定细节（`detail`）；结果仅记录实测时间（`measured_at`），缓存有效期与刷新策略由调用方自由掌控（亦可通过可选 `ServiceCacheTTL` 在工具侧直接限龄复用）。
- **可配置传输安全策略（`security`）**：提供默认强制加密与严格 TLS 校验证书的 `security.DefaultPolicy()`，同时允许调用方通过 `security.Policy{RequireEncryption, StrictTLS}` 或 CLI `-security none|tls|strict` 按需放行明文代理或仅关闭证书校验绕过（`skip-cert-verify` / `insecure`）。
- **强类型表达式筛选与依赖链剪枝**：基于 [`expr-lang/expr`](https://github.com/expr-lang/expr) 字节码虚拟机与归一化节点视图（`filter.Env`），屏蔽 Clash 与 sing-box 字段命名差异，支持复杂表达式过滤、RE2 `matches` 正则匹配与代理链拓扑剪枝（`Prune`）。
- **严谨故障归因与共享带宽控速**：区分节点自身故障（`node`）、本机资源/网络异常（`environment`）、探针设施异常（`probe`）与未知链路故障（`unknown`）；内置多任务共享令牌桶 `Budget`，按应用层实读字节精确限速，CLI 支持 `-jsonl` 流式输出与解码/评估双缓冲流水线。

---

## 模块结构

| 包路径 | 职责说明 |
|---|---|
| `github.com/xiecang/node-quality/v2` | 质量评估与解锁检测核心入口（`Evaluate`、`CheckService`、`BuiltinUnlockChecks`、`Plan`、`Report`、`Budget`、`ServerHandler`） |
| `github.com/xiecang/node-quality/v2/codec` | Clash / sing-box / URI 编解码、订阅源并发/分片安全加载（含 `\|` 多源与递归 `proxy-providers`）、路由规则转换 |
| `github.com/xiecang/node-quality/v2/security` | 可配置的节点传输安全校验与规范化（加密传输策略、严格 TLS 校验、依赖图重算） |
| `github.com/xiecang/node-quality/v2/filter` | 基于 `expr` 的强类型表达式筛选与代理链依赖图剪枝（`Prune`） |
| `github.com/xiecang/node-quality/v2/engine` | 嵌入式 Mihomo 与 sing-box 批量出站生命周期管理、单次转换缓存、快速/二分故障节点隔离与配置校验 |
| `github.com/xiecang/node-quality/v2/probe` | 零缓冲受控探针服务端（`/api/v2/probe/{health,download,sse,ws}`） |

---

## 安装与构建

环境要求：**Go 1.26.11+**。编译时需启用双内核特性构建标签（`Makefile` 已默认配置）：

```sh
TAGS="with_quic,with_utls,with_wireguard,with_gvisor,with_clash_api"

# 构建二进制至 ./dist/node-quality
make build

# 运行格式、vet、单元测试与竞态检查
make verify
make test
make race
```

---

## CLI 使用与参数说明

查看顶层及各子命令完整帮助：

```sh
./dist/node-quality -h
./dist/node-quality <probe-server|evaluate|convert|capabilities> -h
```

### 1. `probe-server` — 启动受控探针服务

在测试目标机部署探针服务（非回环地址监听强制要求环境变量 `NODE_QUALITY_TOKEN`；支持直接配置 TLS 证书或置于支持 HTTP/2 与 WebSocket 的反向代理之后）：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-listen` | `127.0.0.1:8070` | 监听地址（非回环地址必须设置 `NODE_QUALITY_TOKEN`） |
| `-core` | `mihomo` | 服务端默认评估内核（`mihomo` 或 `sing-box`） |
| `-max-bytes-per-second` | `0` | 全局共享下载速率上限（字节/秒，`0` 表示不限速） |
| `-tls-cert` | `""` | TLS 证书文件路径（需与 `-tls-key` 成对指定） |
| `-tls-key` | `""` | TLS 私钥文件路径（需与 `-tls-cert` 成对指定） |

```sh
NODE_QUALITY_TOKEN="your-secret-token" \
  ./dist/node-quality probe-server \
  -listen 0.0.0.0:8443 \
  -tls-cert /path/to/fullchain.pem \
  -tls-key /path/to/privkey.pem
```

### 2. `convert` — 订阅转换、筛选与安全规范化

支持本地文件、`http(s)://` 订阅链接（支持 `|` 拼接多订阅并发拉取）、Base64 订阅、`inline:` 及 `data:` URI：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-source` | `""` | 订阅源路径、URL、inline/data URI（支持 `\|` 拼接多源） |
| `-format` | `clash-yaml` | 输出格式：`clash-yaml`、`sing-box-json`、`uri`、`base64` |
| `-filter` | `""` | `expr` 强类型节点筛选表达式（支持 `has()`、`fieldMatch()` 等快捷函数，详见 `docs/FILTER.md`） |
| `-hide` | `""` | `expr` 隐藏表达式（匹配节点在 `clash-yaml` 中写入 `hidden: true`，常配合前置跳板使用） |
| `-security` | `none` | 传输安全策略：`none`（不干预）、`tls`（清除证书跳过标记）、`strict`（强制加密 + 严格 TLS） |
| `-o` | `""` | 输出文件路径（留空则输出到标准输出） |
| `-ua` | `""` | 自定义拉取远程订阅的 `User-Agent` |
| `-proxy` | `""` | 拉取远程订阅所用 HTTP/SOCKS5 代理（支持 `\|` 与多源按位对应） |
| `-tolerate` | `false` | 宽容模式：跳过订阅中不支持的坏节点/部分失败源，并在 `stderr` 输出诊断统计 |

```sh
# 合并多个订阅，宽容跳过坏节点，按表达式筛选并启用严格安全策略后输出 sing-box JSON 到文件
./dist/node-quality convert \
  -source "https://sub1.example.com/clash|https://sub2.example.com/uri" \
  -tolerate \
  -filter 'has("香港|hk|日本|jp") and not has("倍率") and tls and udp' \
  -security strict \
  -format sing-box-json \
  -o singbox-outbounds.json
```

### 3. `evaluate` — 节点质量评估与解锁检测

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-source` | `""` | 订阅源路径、URL、inline/data URI（支持 `\|` 多源） |
| `-core` | `mihomo` | 原生评估内核：`mihomo` 或 `sing-box` |
| `-profile` | `general` | 评估模式：`availability`、`general`、`ai`、`services` |
| `-probe-url` | `""` | 探针服务基址（`availability`/`general`/`ai` 必填，`services` 可省略） |
| `-services` | `""` | `services` 模式下启用的解锁项：`all` 或逗号分隔名称/类型（如 `OpenAI,Netflix,Disney+`）；`services` 模式下留空默认全量 17 项 |
| `-service-cache-ttl` | `0` | 可选的解锁结果复用有效期（`0` 表示完全由调用方控制缓存过期） |
| `-filter` | `""` | `expr` 节点筛选表达式 |
| `-security` | `none` | 评估前安全过滤与规范化：`none`、`tls`、`strict` |
| `-ai-concurrency` | `5` | `ai` 模式并发长连接节点数 |
| `-max-bytes-per-second` | `0` | 共享下载速率上限（字节/秒，`0` 表示不限速） |
| `-jsonl` | `false` | 按批次流式逐行输出 JSON Lines（默认输出单个 `{schema_version, reports}` JSON 文档） |

```sh
# 1) 完整 AI 长连接与下载吞吐评估（流式 JSONL 输出）
NODE_QUALITY_TOKEN="your-secret-token" \
  ./dist/node-quality evaluate \
  -source ./nodes.yaml \
  -core sing-box \
  -probe-url https://probe.example.com:8443 \
  -profile ai \
  -security strict \
  -ai-concurrency 5 \
  -max-bytes-per-second 20971520 \
  -jsonl > reports.jsonl

# 2) 独立执行 AI 与流媒体解锁检测（无需部署探针服务）
./dist/node-quality evaluate \
  -source ./nodes.yaml \
  -profile services \
  -services OpenAI,Claude,Gemini,Netflix,Disney+,YouTube,Spotify > unlock.json
```

### 4. `capabilities` — 查询运行时能力

输出内置 Mihomo 与 sing-box 运行时的版本、支持协议列表及编解码能力 JSON：

```sh
./dist/node-quality capabilities
```

---

## Go SDK 示例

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

	// 1. 解析任意支持格式（Clash YAML / sing-box JSON / Base64 URI）并自动解析前置代理依赖链
	decoded, err := codec.Decode([]byte(`proxies:
  - {name: hk-01, type: vless, server: hk.example.com, port: 443, uuid: 00000000-0000-4000-8000-000000000001, tls: true}
`))
	if err != nil {
		panic(err)
	}

	// 2. 可选安全规范化（默认强制加密 + 严格 TLS；也可通过 security.Policy 按需放行）
	safeNodes, err := security.Normalize(decoded.Nodes)
	if err != nil {
		panic(err)
	}

	// 3. 无损导出为结构化 sing-box 出站 JSON
	sbBytes, err := codec.Encode(safeNodes, codec.SingBoxJSON)
	if err != nil {
		panic(err)
	}
	fmt.Printf("sing-box bytes: %d\n", len(sbBytes))

	// 4. 执行受控探针评估（多并发任务共享同一带宽预算）
	plan := nq.DefaultPlan()
	plan.Core = engine.SingBox
	plan.Profile = "general"
	plan.ProbeURL = "https://probe.example.com:8443"
	plan.ProbeToken = "your-secret-token"
	plan.Filter = `tls and port == 443`

	budget := nq.NewBudget(50<<20, 4) // 共享 50 MiB/s 上限，最多 4 节点并发下载
	reports, err := nq.Evaluate(ctx, safeNodes, plan, budget)
	if err != nil {
		panic(err)
	}
	for _, r := range reports {
		fmt.Printf("node=%s status=%s goodput=%.2f MiB/s\n",
			r.NodeKey[:12], r.Status, r.Metrics.GoodputBytesPerSecond/(1<<20))
	}

	// 5. 独立执行流媒体 / AI 解锁检测（结果仅写入 measured_at，过期时间由调用方自行判定）
	unlockPlan := nq.DefaultPlan()
	unlockPlan.Profile = "services"
	unlockPlan.ServiceChecks = nq.BuiltinUnlockChecks()
	unlockReports, err := nq.Evaluate(ctx, safeNodes, unlockPlan, budget)
	if err != nil {
		panic(err)
	}
	for _, r := range unlockReports {
		for name, res := range r.Services {
			fmt.Printf("node=%s service=%s status=%s region=%s detail=%s measured=%s\n",
				r.NodeKey[:12], name, res.Status, res.Region, res.Detail, res.MeasuredAt.Format("15:04:05"))
		}
	}
}
```

---

## 进阶文档

- [节点筛选表达式语法参考 (`docs/FILTER.md`)](docs/FILTER.md)
- [评估指标与故障归因定义 (`docs/METRICS.md`)](docs/METRICS.md)
