# 自托管信令服务（#17）

只做三件事：登记「码哈希 → 端点」、按哈希查询、超时即离线。
**不中转画面/输入/文件**，不存账号，日志里没有 IP 明文。

```
POST /announce   {"h","ep","sig","exp"}  → {"ok":true}
GET  /lookup?h=  → {"ep","sig","exp","last_seen"} / 404 {"err":"not_found"}
GET  /health     → {"ok":true,"records":N}
```

| 字段 | 含义 |
| --- | --- |
| `h` | `SHA256("remodedesk-signaling-code-v1" ‖ 九位码)` 的十六进制 |
| `ep` | 端点文本（如 `1.2.3.4:9000`）的十六进制 |
| `exp` | 过期时间（秒级时间戳），服务端限制在 `--ttl-max` 之内 |
| `sig` | `HMAC-SHA256(SHA256("remodedesk-signaling-v1" ‖ h), "h\|ep\|exp")` 的十六进制 |

签名键只由码哈希决定，所以服务端能拒掉被改坏的公告；**真正的身份绑定在连接阶段的
握手、密码和信任列表里**，不靠这里。服务端也看不到九位码本身，只有一个哈希。

## 客户端怎么用

```powershell
# 地址列表，逗号分隔，按顺序尝试；任一不可达 500ms 内换下一个
$env:RD_SIGNALING_URLS = "https://sig.example.com,http://192.168.1.2:9000"
# 服务端设了 --token 时填同一个值
$env:RD_SIGNALING_TOKEN = "换成你自己的令牌"

rd signaling               # 逐个探活
rd announce 1.2.3.4:9000   # 被控端登记（需要身份，先 rd init）
rd resolve 481883544       # 控制端查询
```

**默认不启用**：不设 `RD_SIGNALING_URLS` 就完全不走信令，只会用 mDNS / 局域网广播 /
MQTT（如果配了）/ 记忆地址。

## 1. 自建二进制（推荐，最可控）

```bash
cargo build --release -p rd-signaling

# 交叉编译到静态 musl（通用 VPS / GCP e2-micro）
rustup target add x86_64-unknown-linux-musl
cargo build --release -p rd-signaling --target x86_64-unknown-linux-musl

# Oracle Ampere / ARM NAS 必须用 aarch64，x86 二进制跑不了
rustup target add aarch64-unknown-linux-musl
cargo build --release -p rd-signaling --target aarch64-unknown-linux-musl
```

部署物都在本目录：`Dockerfile`（multi-arch）、`docker-compose.yml`、
`rd-signaling.service`（systemd 单元）。

```bash
./rd-signaling --port 9000 --token 换成随机串 --persist /var/lib/rd-signaling/records.jsonl
```

**公网务必加 `--token`**，否则扫描器几小时内就会找到它。也可以不设令牌，只绑内网或 WireGuard。

### 国内轻量服务器（2C2G，约 ¥38/年）

信令只用几十 MB 内存、带宽几乎为 0，**2C2G 严重过剩，1C512M 就够**。

- 用非标端口（如 9000）+ 直接 IP 访问，一般不涉及备案；绑域名 + 80/443 才需要 ICP 备案；
- 别把这个端口开放给陌生人乱用：设 `--token`，或只放行自家设备网段；
- 200M 是峰值带宽，受月流量包限制——但当信令用不了几个字节，当中继才要算流量。

## 2. Docker（群晖 / 威联通 / 任意 VPS）

```bash
docker compose up -d          # 见本目录 docker-compose.yml
```

## 3. Cloudflare Worker（不要信用卡，额度最大）

`worker/worker.js`，约 100 行，用 Workers KV 存记录（KV 自带 TTL 自动清理）。

```bash
cd deploy/signaling/worker
npm install -g wrangler
wrangler kv namespace create RD_KV          # 记下返回的 id，填进 wrangler.toml
wrangler secret put RD_TOKEN                # 可选：访问令牌
wrangler deploy
```

免费额度 10 万请求/天，按 15 分钟心跳算约 **1000 台设备持续在线**。

## 4. AWS Lambda（永久免费额度最稳）

`lambda/index.mjs`，用 DynamoDB 存记录（`exp` 字段交给 DynamoDB TTL 清理）。

- 建表：分区键 `h`（字符串），开启 TTL 属性 `exp`；
- 环境变量：`TABLE=<表名>`，可选 `RD_TOKEN`；
- 触发器：Function URL 或 API Gateway（HTTP API，代理全部路径）。

免费额度 100 万请求/月 ≈ **330 台设备持续在线**。

## 5. 三种后端对比

| | 自建二进制 | Cloudflare Worker | AWS Lambda |
| --- | --- | --- | --- |
| 要信用卡 | 不要（看厂商） | **不要** | 要 |
| 免费额度折算 | 无上限 | ~1000 台在线 | ~330 台在线 |
| 国内访问 | **最好**（自家 / 国内机） | 一般 | 一般 |
| 部署耗时 | 约 5 分钟 | 约 3 分钟 | 约 10 分钟 |
| 运维 | 自己重启 | 无 | 无 |

任一后端都只是「几百字节的 KV」，协议相同，客户端只认地址不认后端——换后端只要改
`RD_SIGNALING_URLS`。

## 现实问题

1. **免费额度不是承诺**：Oracle 会回收闲置实例，Cloudflare/AWS 条款也会变。
   所以信令必须能随时换地址：客户端支持多地址、按顺序降级。
2. **国内访问海外机房不稳**：信令只用于连接前的一次查询，200ms 延迟可接受；
   完全连不上就退到局域网 / 二维码 / MQTT。
3. **志愿节点**：`nodes.json` 里登记，人工审核 PR 加入；客户端**默认关闭**，
   用户手动选择。节点只是地址，不含任何托管承诺。
4. **安全提醒**：公网暴露的端口必须开 `--token`。服务端只接受签名正确的公告
   （防污染），但这不等于身份认证。

本项目**不运营任何公共信令实例**。
