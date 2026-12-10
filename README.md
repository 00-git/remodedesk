# remodedesk

免费、开源的 Windows 远程桌面与游戏串流工具。

不运营任何中心服务：局域网直连，或者用 STUN 打洞点对点连接。

## 特性

- **低延迟**：1080p60 端到端约 5 ms（局域网实测）
- **硬件编码**：NVIDIA NVENC 纹理零拷贝；无 NVENC 时自动降级到 openh264 软编
- **GPU 呈现**：YUV 上传 + shader 缩放 + 不等垂直同步的 SwapChain
- **NAT 打洞**：公共 STUN + 双向 UDP 打洞，不需要中转服务器
- **自适应节流**：接收端处理不过来时自动降速，延迟不会无限累积
- **单文件**：发布产物 1.4 MB，无任何非系统 DLL 依赖

## 用法

### 图形界面（最简单）

两边都运行 `rd gui`：

```
A 机（被控） 点「等待连接（被控端）」
             → 自动生成配对码，例如 654321
             → 告诉对方：我的 IP 是 192.168.1.10

B 机（控制） 地址填 192.168.1.10:9000，配对码填 654321
             点「连接对方（控制端）」
             → 画面出现在窗口下半部分，声音同步播放
```

### 命令行（同一局域网）

```
被控端： rd send 0.0.0.0:0 --listen 9000 --secure --audio
         打印：本机识别码 / 配对码 / 监听端口

控制端： rd play 0 --secure --audio --connect 192.168.1.10:9000 --code 424242
         （本机端口填 0 表示由系统分配）
```

- `--fps 144` / `--kbps 30000` 可覆盖默认的 60fps / 12Mbps
- 配对成功的设备会写进授权列表，之后不用再输配对码（`rd trust` 查看、删除即撤销）

### 跨网络（NAT 打洞，实验性）

两边各跑一次，把打印的公网地址发给对方：

```
A: rd punch 9900 223.y.y.y:PORT
B: rd punch 9900 223.x.x.x:PORT
```

都显示「打洞成功」后，在**同一个端口**开流（NAT 的映射按源端口记，换端口就失效）：

```
A: rd play 9900
B: rd send 223.y.y.y:PORT
```

对称型 NAT 打不通，会明确报错——那种只能靠中转，本项目不运营中转。

### 旧用法（控制端监听、被控端主动推）

```
被控端： rd send 192.168.1.10:9000
控制端： rd play 9000
```

### 加密连接说明

握手用 X25519 协商 + Ed25519 身份签名，之后帧与输入全部走 ChaCha20-Poly1305。
明文包一律丢弃，重放和篡改都会被拒绝。

### 虚拟显示器 / 虚拟手柄

本项目不自研驱动（自研需要代码签名证书，个人拿不到），
使用已经签过名的开源驱动：

```
rd drivers                            # 看装了没
scripts\install-drivers.ps1 -What all # 没装就装（下载官方包 + 打印 SHA256）
rd displays                           # 装好后确认虚拟显示器出现
```

详见 [NOTICE.md](NOTICE.md)。

## 构建

需要 Rust 1.85+。Windows 上有两条路：

```
# 本地开发（GNU 工具链，需要 MinGW，产物依赖 3 个 DLL）
cargo build --release

# 发布（MSVC + 静态 CRT，单文件零依赖）
RUSTFLAGS=-C target-feature=+crt-static cargo build --release
```

发布产物由 GitHub Actions 的 `release` 工作流派生（MSVC），
标签推送即可触发。

## 命令

| 命令 | 说明 |
| --- | --- |
| `rd displays` | 列出显示器 |
| `rd send <addr:port>` | 采集并推流（被控端） |
| `rd play <port>` | 收流并显示（控制端） |
| `rd id [--reset]` | 本机识别码、公钥指纹、身份文件 |
| `rd trust [list]` | 已授权设备 |
| `rd trust add <公钥hex> [备注名]` | 手动授权一台设备 |
| `rd trust rm <九位码>` | 撤销授权 |
| `rd crypto` | 握手与加密自检（真实运算，含吞吐） |
| `rd audio-test` | 系统声音采集测试（WASAPI loopback，3 秒） |
| `rd gui` | 主窗口（识别码、连接表单） |
| `rd punch <port> [peer]` | NAT 打洞 |
| `rd drivers` | 检测第三方驱动 |
| `rd bench-enc2 [nv12]` | 编码性能基准（合成运动画面） |
| `rd encoders` | 枚举系统里的 H.264 编码器 |
| `rd capture \| shot \| selftest` | 采集自检 |

## 性能

实测（1920x1080，局域网环回，60fps）：

| 环节 | 耗时 |
| --- | --- |
| 采集 → 到达（含 NVENC） | 3.7 ms |
| 解码（openh264） | 2.4 ms |
| GPU 上传 | 0.9 ms |
| 呈现 | 0.0 ms |
| **合计** | **~5 ms** |

启动到首帧约 0.45 秒。编码延迟 3.9 ms（p95 4.3）由硬件决定。

## 许可

MIT，见 [LICENSE](LICENSE)。第三方组件的许可与版权归属见 [NOTICE.md](NOTICE.md)。
