# AegisWOL Client Rust

[English](README.md) | **简体中文**

使用纯 Rust 编写的轻量、静态 **AegisWOL** 设备客户端，协议状态机不依赖系统墙上时钟，面向 **OpenWrt**、**小米 MiWiFi（XiaoQiang）** 与 **Debian**，支持 **ARM32**、**ARM64** 和 **x64** 架构。

---

## 支持矩阵（系统 × 架构）

| 系统 \ 架构 | `arm32` | `arm64` | `x64` | 构建产物 |
|---|---|---|---|---|
| **`openwrt`** | `armv7-unknown-linux-musleabi` | `aarch64-unknown-linux-musl` | `x86_64-unknown-linux-musl` | `.tar.gz` 包（procd + UCI + SDK Makefile） |
| **`miwifi`** | `armv7-unknown-linux-musleabi` | `aarch64-unknown-linux-musl` | *不适用* | `.tar.gz` 包（自包含 `/data/aegiswol`） |
| **`debian`** | `armv7-unknown-linux-musleabihf`（`armhf`） | `aarch64-unknown-linux-musl`（`arm64`） | `x86_64-unknown-linux-musl`（`amd64`） | `.deb` 包 + `.tar.gz` 包（加固的 systemd 单元） |

---

## 快速开始

### 1. OpenWrt

在路由器上解压 `aegiswol-client-<ver>-openwrt-<arch>.tar.gz`，然后执行：

```sh
sh install.sh
```

配置 `/etc/aegiswol/psk`（权限 `chmod 0600`）和 `/etc/config/aegiswol`，再通过 `procd` 启用：

```sh
printf '%s\n' '<32_BYTE_BASE64_PSK>' > /etc/aegiswol/psk
chmod 0600 /etc/aegiswol/psk

uci set aegiswol.main.enabled='1'
uci set aegiswol.main.server_url='https://wol.example.com'
uci set aegiswol.main.client_id='home-router-01'
uci set aegiswol.main.interface='br-lan'
uci commit aegiswol

/etc/init.d/aegiswol enable
/etc/init.d/aegiswol start
logread -e aegiswol
```

### 2. 小米 MiWiFi（XiaoQiang）

在路由器的 `/tmp` 下解压 `aegiswol-client-<ver>-miwifi-<arch>.tar.gz`，然后执行：

```sh
sh install.sh
vi /data/aegiswol/client.conf
/data/aegiswol/aegiswol.sh check
/data/aegiswol/aegiswol.sh start
/data/aegiswol/aegiswol.sh status
/data/aegiswol/aegiswol.sh enable   # 通过 UCI 防火墙钩子实现开机自启
```

小米 MiWiFi 专属说明与卸载步骤见 [`packaging/miwifi/README.md`](packaging/miwifi/README.md)。

### 3. Debian

安装 `.deb` 包（推荐）：

```sh
sudo dpkg -i aegiswol-client_<ver>_<amd64|arm64|armhf>.deb
sudoedit /etc/aegiswol/client.conf
sudo -u aegiswol /usr/bin/aegiswol-client check-config --config /etc/aegiswol/client.conf
sudo systemctl enable --now aegiswol-client.service
sudo journalctl -u aegiswol-client.service -f
```

或者解压 `aegiswol-client-<ver>-debian-<arch>.tar.gz` 后执行 `sudo sh install.sh`。
systemd 单元以非特权用户 `aegiswol` 运行，并授予 `CAP_NET_RAW`（使 `interface = ...` / `SO_BINDTODEVICE` 无需 root 即可生效），同时启用 `ProtectSystem=strict`。

---

## 命令行速查

```sh
# 校验配置与权限
aegiswol-client check-config --config /etc/aegiswol/client.conf

# 前台运行守护进程
aegiswol-client run --config /etc/aegiswol/client.conf

# 查看服务端 SPKI SHA-256 指纹（用于 tls_verify=pin）
aegiswol-client tls-pin https://wol.example.com

# 一次性局域网 Wake-on-LAN 唤醒测试
aegiswol-client wake --mac aa:bb:cc:dd:ee:ff --broadcast 192.168.1.255 --port 9 --interface br-lan

# 显示版本、Git 修订号、目标三元组与 TLS 支持情况
aegiswol-client version
```

---

## 特性亮点

- **100% 纯 Rust、musl 静态二进制**：无需任何 C/C++ 运行时或交叉编译器依赖（`rust-lld` + `musl` 静态链接）。可运行于 OpenWrt 18.06–24.10+、MiWiFi 以及 Debian/Ubuntu，零共享库依赖。
- **极小的资源占用**：单线程阻塞状态机（无 Tokio 运行时），约 1–2 MB RSS，剥离符号后的 ELF 体积很小。可选 `--no-default-features` 构建仅 HTTP 版本，适配 Flash 空间极其有限的设备。
- **完整遵循 AegisWOL v1 协议与安全规范**：
  - 采用 IETF `ChaCha20-Poly1305`（RFC 8439）AEAD，AAD 带域分隔（`AEGISWOL1\x00<domain>\x00<client_id>`）。
  - 严格的 RFC 4648 规范 Base64、拒绝重复键的 JSON 解析器、严格的 `req_nonce` 校验、`Psk` 在 drop 时清零、日志中绝不记录密钥。
  - **协议状态机**不依赖墙上时钟：退避、ACK TTL 与 `execute_within_ms` 仅使用 `CLOCK_MONOTONIC`，因此即使路由器时钟停留在 `1970-01-01`，轮询依然可用。`strict`/`auto` 模式下的 TLS 证书校验必然需要读取系统时钟（见下文 `tls_verify`）；`auto` 与 `no_time` 为无需时钟的选项。
  - HTTP 流式响应硬性上限 64 KiB、零自动重试、零 3xx 重定向，退避序列 `1->2->4->8->16->30s` 指数增长并叠加 ±25% 的 CSPRNG 抖动。
  - 32 项 FIFO 去重环形缓冲、常驻内存的未确认 `pending_acks`（跨轮询周期保留，**不**跨重启保留）、`execute_within_ms` 单调时间窗强制执行，并可选启用 Linux `SO_BINDTODEVICE`（`--interface br-lan`）以适配多网卡主机/路由器。
  - 启用 `--use-report` 时，若某次成功轮询产生了新的 ACK 或失败记录，会在该次轮询**之后**额外发送一次 `POST /api/v1/client/report`。`/poll` 每轮都会执行且从不被替代，因此单个未确认的 ACK 不会阻塞唤醒任务下发。
- **HTTP 与 HTTPS 双栈支持（含无时钟路由器）**：
  - 纯 Rust 的 `rustls` + `rustls-rustcrypto`，内置 Mozilla 根证书（`webpki-roots`）、支持 `--ca-cert`，并复用 HTTP/1.1 Keep-Alive 连接（稳态轮询期间零 TLS 握手）。
  - 五种可选 `tls_verify` 策略：`strict`（默认）、`auto`（当系统时钟停留在 1970 时自动回退到 `no_time`）、`no_time`（校验 CA 与主机名，忽略证书有效期）、`pin`（仅校验 SPKI SHA-256 指纹，不依赖 CA 与时钟，可用 `aegiswol-client tls-pin <url>` 获取指纹）以及 `none`（仅加密不校验）。无论采用哪种模式，AegisWOL 的 `ChaCha20-Poly1305` PSK AEAD 都会对每个载荷做认证。

---

## 从源码构建

需要 Rust 1.87 或更高版本（`Cargo.toml` 中的 `rust-version`）；已在 rustc 1.100 上验证。

```bash
# 首次安装目标平台
rustup target add \
  armv7-unknown-linux-musleabi \
  armv7-unknown-linux-musleabihf \
  aarch64-unknown-linux-musl \
  x86_64-unknown-linux-musl

# 运行格式检查、clippy 与测试（含 TLS / 不含 TLS）
make check

# 查看完整的 系统 × 架构 矩阵
make list-targets

# 构建全部 8 种合法的 系统 × 架构 组合，产物输出到 ./dist/
make build-all

# 构建仅 HTTP（不含 TLS）版本
make build-all-notls

# 按指定系统、架构或组合构建
make build-miwifi                         # miwifi/arm32 + miwifi/arm64
make build OS=miwifi ARCH=arm32           # 单个组合
make build OS=openwrt,debian ARCH=arm64,x64
make build OS=debian ARCH=x64 TLS=both    # 同时构建含 TLS 与不含 TLS 两个版本

# 也可直接调用 scripts/build.sh 进行更细粒度的控制
bash scripts/build.sh --target miwifi/arm32 --target debian/x64
bash scripts/build.sh --os miwifi --dry-run
```

---

## 许可证

MIT © 2026 Remik1r3n。详见 [LICENSE](LICENSE)。
