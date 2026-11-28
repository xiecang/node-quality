# 节点筛选语法参考

`filter` 包统一采用基于 [`github.com/expr-lang/expr`](https://github.com/expr-lang/expr) 的强类型布尔表达式（`Filter`）：编译期完成字段与类型检查、正则表达式预编译、安全嵌套路径解析与字节码生成；单条表达式最大长度 4096 字节、AST 节点上限 256，全部正则均基于 Go RE2（线性时间保证，免疫 ReDoS）。

---

## 归一化上下文变量（`filter.Env`）

表达式针对归一化的 `filter.Env` 求值，自动屏蔽 Clash YAML 与 sing-box JSON 的底层字段差异：

| 变量名 | 类型 | 说明 |
|---|---|---|
| `name` | `string` | 节点名称（调用 `MatchDisplay` / `PruneDisplay` 传入展示名映射时为展示名，否则同 `raw_name`） |
| `raw_name` | `string` | 始终为节点原始名称 |
| `type` | `string` | 归一化小写协议名：`ss`, `ssr`, `vmess`, `vless`, `trojan`, `hysteria`, `hysteria2`, `tuic`, `anytls`, `wireguard`, `socks5`, `http`, `mieru`, `snell`, `ssh`, `masque`, `sudoku`, `trusttunnel`, `direct` |
| `server` | `string` | 服务器域名或 IP（WireGuard 自动提取首个 Peer 地址） |
| `port` | `int` | 归一化固定端口号（仅配置端口跳跃范围而无单端口时为 `0`） |
| `network` | `string` | 归一化小写传输层：`tcp`, `ws`, `grpc`, `h2`, `http`, `httpupgrade`, `quic`, `xhttp`, `udp` |
| `tls` | `bool` | 是否启用传输加密（TLS / Reality / ECH / QUIC 内置 TLS / ShadowTLS） |
| `udp` | `bool` | 节点配置是否支持并开启 UDP 转发 |
| `relay` | `bool` | 是否包含前置链式代理依赖（`len(Dependencies) > 0`） |
| `hidden` | `bool` | 节点是否标记为隐藏 |
| `sni` | `string` | 归一化 TLS SNI（Clash `servername`/`sni` ↔ sing-box `tls.server_name`） |
| `alpn` | `[]string` | 归一化 ALPN 协议列表（Clash `alpn` ↔ sing-box `tls.alpn`） |
| `reality` | `bool` | 是否启用 Reality（Clash `reality-opts` ↔ sing-box `tls.reality`） |
| `ech` | `bool` | 是否启用 ECH（Clash `ech-opts` ↔ sing-box `tls.ech`） |
| `insecure` | `bool` | 是否跳过 TLS 证书校验（Clash `skip-cert-verify` ↔ sing-box `tls.insecure`） |
| `cipher` | `string` | 归一化对称加密算法（旧式 `AEAD_*` 自动归一为标准小写连字符名） |
| `host` | `string` | 归一化传输层 Host（WS/HTTP `Host`、`h2`/`xhttp`/`plugin-opts` `host` 等） |
| `path` | `string` | 归一化传输层路径或 gRPC `service_name` |
| `plugin` | `string` | 归一化小写插件名（如 `obfs`、`v2ray-plugin`、`shadow-tls`） |
| `config` | `map[string]any` | 原始节点配置字典（低频协议专有字段建议配合下方安全路径函数访问） |

---

## 内置快捷函数（编译期预编译）

除 `expr` 原生运算符（`and`/`&&`、`or`/`||`、`not`/`!`、`contains`、`startsWith`、`endsWith`、`matches`、`in`、`..`）外，内置 5 个高频快捷函数（常量参数在 `filter.Compile` 阶段即完成正则/路径校验与预编译，运行期零重复编译开销）：

| 函数签名 | 语义说明 | 示例 |
|---|---|---|
| `has(pattern)` | 对 `name` 执行**忽略大小写** RE2 部分匹配（等价 `name matches "(?i)..."`） | `has("hk\|香港") and not has("倍率")` |
| `imatch(text, pattern)` | 对任意字符串执行**忽略大小写** RE2 部分匹配 | `imatch(host, "^hk")`, `imatch(raw_name, "^jp")` |
| `field(path)` | 安全读取 `config` 嵌套路径（支持 `.`、`[0]`、`[-1]`、`["key"]`、`.length`），任意中间键缺失返回 `nil` 绝不报错 | `field("ws-opts.headers.Host") == "cdn.example.com"`, `field("alpn[-1]") == "h2"` |
| `hasField(path)` | 判断 `config` 嵌套路径是否存在非空值 | `hasField("xhttp-opts.download-settings")` |
| `fieldMatch(path, pattern)` | 安全深层路径 + 数组/对象子孙递归 RE2 匹配（默认忽略大小写，缺失返回 `false`）；`path == "$"` 搜索全 `config` | `fieldMatch("ws-opts.headers.Host", "^hk")`, `fieldMatch("$", "cloudflare")` |

---

## 常用语法示例

### 1. 日常简写（名称 + 能力组合）
```text
has("hk|香港|jp|日本") and not has("倍率|过期")
has("^(🇭🇰|🇸🇬)") and type == "ss"
tls and not insecure and udp and not relay
```

### 2. 协议、ALPN、Reality 与端口区间
```text
reality and "h3" in alpn
type in ["vless", "trojan", "hysteria2", "tuic", "anytls"] and port in [443, 8443]
network not in ["ws", "http"] and port in 10000..30000
```

### 3. 安全访问嵌套字段与全局匹配
```text
# 跨格式归一化属性（推荐优先使用）
imatch(sni, "cloudflare") or imatch(host, "^hk-cdn")

# 安全访问协议特有深层字段（缺失键不报错）
field("flow") == "xtls-rprx-vision"
fieldMatch("ws-opts.headers.Host", "^hk")
fieldMatch("$", "cloudflare")
```

---

## 独立匹配、依赖链剪枝与性能提示

- **`Selector.Match` / `Selector.MatchDisplay`**：逐节点独立返回 `[]bool`，由上层决定是否通过 `codec.DependencyClosure` 自动拉入未显式选中的前置依赖节点。
- **`Selector.Prune` / `Selector.PruneDisplay`**：对完整代理图执行 `O(N+E)` 拓扑剪枝——若前置跳板节点被筛选器拒绝，所有依赖该跳板的下游节点一并移除；`PruneDisplay` 可基于展示名匹配 `name` 同时保留原始 `raw_name`。
- **`Selector.NeedsConfig()`**：编译期 AST 静态分析表达式是否访问了节点底层配置字段；仅引用 `name`、`raw_name`、`hidden`、`relay`（包括仅使用 `has(...)`）的表达式返回 `false`，调用方可据此跳过数据库 `config_json` 读取与 JSON 反序列化。
