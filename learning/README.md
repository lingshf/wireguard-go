# WireGuard 学习指南（基于 wireguard-go）

> 分支：`learning`（fork：`lingshf/wireguard-go`，上游：`WireGuard/wireguard-go`）
> 学习路线中的位置：lwIP → **WireGuard** → etcd raft → MIT 6.5840
> 适合：刚接触 Linux 的读者；环境：Windows + WSL Ubuntu 24.04

本目录内容：

| 文件 | 作用 |
|---|---|
| `learning/README.md` | 本文：概念、使用、架构、代码地图、动手实验、改代码、调试 |
| `learning/demo.sh` | 一键实验：两个 network namespace 里各跑一个 wireguard-go，互 ping，抓包，打印状态 |
| `learning/uapi_get.py` | 直接读 UAPI socket 的小工具（能看到 `wg show` 不显示的自定义字段） |
| `device/peer.go`、`device/noise-protocol.go`、`device/uapi.go`、`device/device_test.go` | 样例功能“握手计数器”的源码改动（搜索 `[learning]`） |

---

## 1. WireGuard 是什么

WireGuard 是一个 **三层（IP 层）VPN**。它在系统里创建一个虚拟网卡（例如 `wg0`），
发往这块网卡的 IP 包会被**加密后装进 UDP 包**发给对端；对端解密后再把原始 IP 包交给自己的系统。

和 IPsec / OpenVPN 相比，它的特点是：

- **代码小**：Linux 内核实现约 4000 行，容易审计、容易读。
- **密码学固定**（不协商算法）：Curve25519（密钥交换）、ChaCha20-Poly1305（加密+认证）、BLAKE2s（哈希）、
  SipHash24（哈希表）、HKDF（密钥派生）。没有“算法协商”，也就没有降级攻击。
- **像 SSH 一样用公钥认证**：每个节点一对 Curve25519 密钥，配置里写对端公钥即可。
- **无连接、静默**：没有正确密钥的包一律丢弃且不回应，外人扫描看不到端口开着。

### 1.1 核心概念

| 概念 | 解释 | 在代码里 |
|---|---|---|
| **接口 Interface** | 一个虚拟网卡 + 一个私钥 + 一个 UDP 监听端口 | `device.Device` |
| **密钥 Keys** | 每个接口一对静态密钥（`wg genkey` / `wg pubkey`）；可选 PresharedKey 增加一层对称密钥（抗量子） | `device.staticIdentity`、`NoisePrivateKey`、`handshake.presharedKey` |
| **对端 Peer** | 用**公钥**标识的另一端，有 Endpoint、AllowedIPs、keepalive 等配置 | `device.Peer` |
| **Endpoint** | 对端的“外网”UDP 地址，如 `10.10.0.2:51820` | `peer.endpoint`、`conn.Endpoint` |
| **AllowedIPs / 加密路由（cryptokey routing）** | 发送时：目的 IP 落在哪个 peer 的 AllowedIPs 里，就用哪个 peer 的密钥加密发给它；接收时：解密后的源 IP 必须落在**该 peer** 的 AllowedIPs 里，否则丢弃 | `device.allowedips`（一棵前缀树 trie），`allowedips.Lookup()` |
| **Noise IK 握手** | 基于 Noise Protocol Framework 的 `Noise_IKpsk2` 模式：发起方发 Initiation（148 字节），响应方回 Response（92 字节），1 个 RTT 完成，双方派生出一对会话密钥 | `device/noise-protocol.go` |
| **会话密钥 Keypair** | 握手产物：一把发送密钥 + 一把接收密钥，有 previous/current/next 三个槽位用于平滑切换 | `device.Keypair`、`peer.keypairs` |
| **Cookie（抗 DoS）** | 负载高时，响应方不直接处理握手，而是回一个 Cookie Reply，要求对方带上 mac2 重发，证明 IP 真实 | `device/cookie.go` |
| **漫游 Roaming** | 收到一个**认证通过**的包后，把 peer 的 Endpoint 更新为这个包的来源地址。所以客户端换了 Wi-Fi / IP，隧道照样通 | `peer.SetEndpointFromPacket()` |
| **定时器 Timers** | 无状态的“状态机”：120 秒重新握手（`RekeyAfterTime`），180 秒拒绝旧密钥（`RejectAfterTime`），5 秒握手重传（`RekeyTimeout`），10 秒被动 keepalive（`KeepaliveTimeout`），可选 PersistentKeepalive（穿 NAT） | `device/timers.go`、`device/constants.go` |

### 1.2 一次握手长什么样（简化）

```text
Initiator（发起方 A）                             Responder（响应方 B）
  知道：自己静态私钥 S_a，B 的静态公钥 S_b          知道：S_b 私钥，A 的公钥 S_a
  生成临时密钥 E_a
  ── MessageInitiation(type=1) ────────────────────────▶
     sender_index, E_a(明文), Enc(S_a), Enc(TAI64N 时间戳), mac1, mac2
                                                      ConsumeMessageInitiation()
                                                      生成临时密钥 E_b
  ◀──────────────────────────── MessageResponse(type=2) ──
     sender_index, receiver_index, E_b, Enc(空), mac1, mac2
  ConsumeMessageResponse()                            CreateMessageResponse()
  BeginSymmetricSession() → 派生 send/recv 密钥        BeginSymmetricSession()
  ── 第一个数据包 / keepalive (type=4) ──────────────────▶   （B 收到后才确认新密钥）
```

数据包（type=4）格式：`type | receiver_index | counter(nonce) | ChaCha20-Poly1305(原始 IP 包)`。
`receiver_index` 让接收方 O(1) 找到对应的 keypair；`counter` 用于防重放（`replay/` 目录的滑动窗口）。

---

## 2. 三个项目的关系：wireguard-go、wireguard-tools、内核模块

```mermaid
flowchart LR
    subgraph User["用户空间"]
      wg["wg / wg-quick<br/>(wireguard-tools)"]
      wggo["wireguard-go 进程<br/>(本仓库)"]
    end
    subgraph Kernel["Linux 内核"]
      kmod["drivers/net/wireguard<br/>(内核模块，主线 5.6+)"]
      tun["/dev/net/tun (TUN 驱动)"]
      udp["UDP socket"]
    end
    wg -- "UAPI: /var/run/wireguard/IFACE.sock<br/>(文本 key=value 协议)" --> wggo
    wg -- "Netlink (genl)" --> kmod
    wggo -- "读写 IP 包" --> tun
    wggo -- "收发加密 UDP" --> udp
```

- **Linux 内核模块**（`drivers/net/wireguard`，Linux 5.6 起进入主线）：Linux 上的“正式”实现，性能最好。
  `ip link add wg0 type wireguard` 创建的就是它。你的 WSL 内核有 `CONFIG_WIREGUARD=m`。
- **wireguard-go**（本仓库）：**纯 Go 的用户空间实现**，用于 macOS、Windows、FreeBSD 以及没有内核模块的环境。
  它通过 TUN 设备拿到 IP 包，自己做加密，再用普通 UDP socket 发送。
  在 Linux 上运行它会打印一个“建议使用内核模块”的警告框——学习时可以忽略。**选它学习是因为改完 `go build` 就能跑，不需要编译内核。**
- **wireguard-tools**：命令行工具 `wg`（查看/修改配置）和 `wg-quick`（读 `/etc/wireguard/wg0.conf` 一键起接口、加地址、加路由）。
  `wg` 会先看 `/var/run/wireguard/<接口>.sock` 是否存在：存在就走 **UAPI**（跟 wireguard-go 说话），否则走 **Netlink**（跟内核模块说话）。
  所以同一个 `wg` 命令可以管理两种实现。

### 2.1 常用命令速查

```bash
wg genkey | tee priv.key | wg pubkey > pub.key   # 生成密钥对
wg show                                          # 查看所有接口状态
wg show wg0 latest-handshakes                    # 最近握手时间
wg set wg0 peer <PUBKEY> allowed-ips 10.0.0.2/32 endpoint 1.2.3.4:51820
wg showconf wg0                                  # 导出为配置文件格式
sudo wg-quick up wg0 / sudo wg-quick down wg0    # 读取 /etc/wireguard/wg0.conf
```

配置文件示例（`/etc/wireguard/wg0.conf`，给 `wg-quick` 用）：

```ini
[Interface]
PrivateKey = <本机私钥>
Address    = 192.168.77.1/24      # wg-quick 专有字段（wg 本身不懂）
ListenPort = 51820

[Peer]
PublicKey  = <对端公钥>
AllowedIPs = 192.168.77.2/32      # 加密路由表
Endpoint   = 10.10.0.2:51820
PersistentKeepalive = 25          # 可选：在 NAT 后面时每 25 秒发 keepalive
```

想让 `wg-quick` 使用 wireguard-go 而不是内核模块：`sudo WG_QUICK_USERSPACE_IMPLEMENTATION=wireguard-go wg-quick up wg0`。

---

## 3. 架构与代码地图

### 3.1 目录

| 目录/文件 | 内容 | 阅读优先级 |
|---|---|---|
| `main.go` | Linux/macOS 入口：解析参数、创建 TUN、`device.NewDevice`、打开 UAPI socket、守护进程化 | ★★★ 第 1 个读 |
| `device/` | **核心**：握手、加解密流水线、定时器、AllowedIPs、UAPI | ★★★ |
| `device/device.go` | `Device` 结构体、`NewDevice`、`Up/Down`、启动各个 goroutine | ★★★ |
| `device/peer.go` | `Peer` 结构体、`Start/Stop` | ★★★ |
| `device/send.go` | 发送路径 | ★★★ |
| `device/receive.go` | 接收路径 | ★★★ |
| `device/noise-protocol.go`、`noise-types.go`、`kdf_test.go` | Noise IK 握手 | ★★ |
| `device/timers.go`、`constants.go` | 定时器与协议常量 | ★★ |
| `device/allowedips.go` | 加密路由用的前缀树 | ★★ |
| `device/uapi.go` | 配置协议（`wg` 就是通过它读写配置的） | ★★ |
| `device/cookie.go`、`ratelimiter/` | 抗 DoS | ★ |
| `device/keypair.go`、`indextable.go`、`queueconstants_*.go`、`channels.go`、`pools.go` | 会话密钥、索引表、队列、内存池 | ★ |
| `replay/` | 防重放滑动窗口 | ★ |
| `tun/` | 各平台 TUN 设备（Linux 上含 GSO/GRO 卸载 `offload_linux.go`） | ★ |
| `conn/` | 各平台 UDP 收发（`bind_std.go`，批量 `sendmmsg/recvmmsg`） | ★ |
| `ipc/` | UAPI socket 的创建（Unix socket / Windows 命名管道） | ★ |
| `tests/netns.sh` | 官方的 namespace 集成测试（本文 demo 的“完整版”） | 参考 |

### 3.2 线程（goroutine）模型

`NewDevice` / `Up` 会启动：

- 每个 CPU 一个 `RoutineEncryption`、`RoutineDecryption`、`RoutineHandshake`（并行 worker）
- 一个 `RoutineReadFromTUN`（读 TUN）
- 每个 UDP 接收函数一个 `RoutineReceiveIncoming`
- 每个 peer 一个 `RoutineSequentialSender` 和 `RoutineSequentialReceiver`（保证**同一 peer 的包按顺序**发出/写回 TUN）

设计要点：**并行加解密，按 peer 串行出队**。包同时放进“并行加密队列”和“peer 顺序队列”，
顺序队列的消费者等待该包加密完成（`elem.Lock()` 解锁）再发送。

### 3.3 发送路径：TUN 读 → 加密 → UDP 发

```text
应用 ping 192.168.77.2
  → 内核路由到 TUN 网卡 wgdemo-a
  → device.RoutineReadFromTUN()            device/send.go   读一批 IP 包
      allowedips.Lookup(dst)                  按目的 IP 找 peer（加密路由）
  → peer.StagePackets() / SendStagedPackets()
      没有可用 keypair? → peer.SendHandshakeInitiation()  先握手，包暂存
      分配 nonce(counter)，放入 device.queue.encryption 和 peer.queue.outbound
  → device.RoutineEncryption()             keypair.send.Seal()  ChaCha20-Poly1305
  → peer.RoutineSequentialSender()         peer.SendBuffers() → conn.Bind.Send()  UDP 发出
```

### 3.4 接收路径：UDP 收 → 握手/解密 → TUN 写

```text
UDP 包到达 :51820
  → device.RoutineReceiveIncoming()        device/receive.go  按第 1 个字节分类
      type 1/2/3 (握手/cookie)  → device.queue.handshake
      type 4 (数据)            → indexTable.Lookup(receiver) 找 keypair
                                  → device.queue.decryption + peer.queue.inbound
  ├→ device.RoutineHandshake()
  │     Initiation: ConsumeMessageInitiation() → peer.SendHandshakeResponse()
  │                 (CreateMessageResponse + BeginSymmetricSession)
  │     Response:   ConsumeMessageResponse()   → peer.BeginSymmetricSession() → SendKeepalive()
  └→ device.RoutineDecryption()            keypair.receive.Open()
     → peer.RoutineSequentialReceiver()
          replayFilter.ValidateCounter()        防重放
          peer.SetEndpointFromPacket()          漫游：更新对端地址
          allowedips.Lookup(src) == peer ?      加密路由的“入站检查”
          device.tun.device.Write()             写回 TUN → 内核 → 应用
```

### 3.5 推荐阅读顺序

1. `main.go`：程序怎么起来的（TUN、UAPI、`device.NewDevice`）。
2. `device/device.go`：`NewDevice`、`Up`，看启动了哪些 goroutine。
3. `device/send.go`：`RoutineReadFromTUN` → `SendStagedPackets` → `RoutineEncryption` → `RoutineSequentialSender`。
4. `device/receive.go`：`RoutineReceiveIncoming` → `RoutineDecryption` → `RoutineSequentialReceiver`，然后 `RoutineHandshake`。
5. `device/noise-protocol.go`：对照 [WireGuard 白皮书](https://www.wireguard.com/papers/wireguard.pdf) 第 5 节读 `CreateMessageInitiation` / `ConsumeMessageInitiation` / `CreateMessageResponse` / `ConsumeMessageResponse` / `BeginSymmetricSession`。
6. `device/timers.go` + `constants.go`：每个 `timers*()` 函数在什么事件下调用。
7. `device/allowedips.go`、`device/uapi.go`。
8. `device/device_test.go` 的 `TestTwoDevicePing`：**不需要 root、不需要真实网卡**就能跑通两端互 ping（用 `tuntest.ChannelTUN` 假 TUN）。改代码后最快的验证手段。

---

## 4. 动手：在 WSL 里编译、运行、观察

> ⚠️ 一定在 WSL 的 Linux 家目录（`~`）里操作，**不要**放在 `/mnt/c/...`：Windows 盘符下文件权限、换行符、性能都会出问题。

### 4.1 安装依赖（需要 sudo 密码）

```bash
sudo apt update
sudo apt install -y git make golang-go wireguard-tools iproute2 iputils-ping tcpdump python3
go version
```

本仓库 `go.mod` 要求 `go 1.23.1`。Ubuntu 24.04 apt 里的 `golang-go` 是 1.22，版本不够。
Go 1.21+ 支持自动下载所需工具链，执行一次：

```bash
go env -w GOTOOLCHAIN=auto
go version            # 仍显示 1.22 没关系；在仓库目录里 go build 时会自动下载 1.23.x
```

（如果网络无法访问 `proxy.golang.org`，可以 `go env -w GOPROXY=https://goproxy.cn,direct`。）

### 4.2 获取代码并编译

```bash
cd ~
git clone -b learning https://github.com/lingshf/wireguard-go.git
cd wireguard-go
make                  # 等价于 go build -v -o wireguard-go
./wireguard-go --version
```

期望输出类似：

```text
wireguard-go v<版本号，来自 version.go 或 git describe>

Userspace WireGuard daemon for linux-amd64.
Information available at https://www.wireguard.com.
Copyright (C) Jason A. Donenfeld <Jason@zx2c4.com>.
```

### 4.3 先跑单元测试（不需要 root）

```bash
go test ./device/ -run 'TestTwoDevicePing|TestHandshakeCountUAPI' -v 2>&1 | tail -n 30
go test ./...         # 全部测试，几十秒
```

### 4.4 两个 namespace + 两个 wireguard-go 互 ping（需要 root）

**network namespace** 是 Linux 的“网络隔离盒子”：每个 namespace 有自己独立的网卡、IP、路由表。
我们用两个 namespace 模拟两台机器，用一对 veth（虚拟网线）连起来：

```text
  netns wgdemo-a                                     netns wgdemo-b
  wgdemo-a (TUN) 192.168.77.1   ═══ WireGuard 隧道 ═══  wgdemo-b (TUN) 192.168.77.2
  veth-a 10.10.0.1:51820  ───────── veth 网线 ─────────  veth-b 10.10.0.2:51820
```

**一键版：**

```bash
sudo ./learning/demo.sh ./wireguard-go learning
```

**手动版**（理解每一步，和 `demo.sh` 内容一致）：

```bash
# 1) 两个 namespace + veth
sudo ip netns add wgdemo-a
sudo ip netns add wgdemo-b
sudo ip link add veth-a netns wgdemo-a type veth peer name veth-b netns wgdemo-b
sudo ip -n wgdemo-a addr add 10.10.0.1/24 dev veth-a
sudo ip -n wgdemo-b addr add 10.10.0.2/24 dev veth-b
sudo ip -n wgdemo-a link set veth-a up
sudo ip -n wgdemo-b link set veth-b up

# 2) 各起一个 wireguard-go（-f 前台运行，日志打到终端；这里放后台并重定向）
sudo ip netns exec wgdemo-a env LOG_LEVEL=verbose ./wireguard-go -f wgdemo-a > /tmp/a.log 2>&1 &
sudo ip netns exec wgdemo-b env LOG_LEVEL=verbose ./wireguard-go -f wgdemo-b > /tmp/b.log 2>&1 &
ls -l /var/run/wireguard/            # 应看到 wgdemo-a.sock wgdemo-b.sock（UAPI）

# 3) 密钥 + 配置
umask 077
wg genkey | tee a.key | wg pubkey > a.pub
wg genkey | tee b.key | wg pubkey > b.pub
sudo ip netns exec wgdemo-a wg set wgdemo-a listen-port 51820 private-key a.key \
     peer $(cat b.pub) allowed-ips 192.168.77.2/32 endpoint 10.10.0.2:51820
sudo ip netns exec wgdemo-b wg set wgdemo-b listen-port 51820 private-key b.key \
     peer $(cat a.pub) allowed-ips 192.168.77.1/32 endpoint 10.10.0.1:51820
sudo ip -n wgdemo-a addr add 192.168.77.1/24 dev wgdemo-a
sudo ip -n wgdemo-b addr add 192.168.77.2/24 dev wgdemo-b
sudo ip -n wgdemo-a link set wgdemo-a up
sudo ip -n wgdemo-b link set wgdemo-b up

# 4) 另开一个终端抓“隧道外面”的包
sudo ip netns exec wgdemo-a tcpdump -n -i veth-a -X udp port 51820

# 5) 隧道里 ping
sudo ip netns exec wgdemo-a ping -c 3 192.168.77.2
sudo ip netns exec wgdemo-a wg show

# 6) 清理
sudo pkill -f 'wireguard-go -f wgdemo-'
sudo ip netns del wgdemo-a; sudo ip netns del wgdemo-b
```

**期望观察：**

- `ping` 成功（第一个包可能慢几毫秒，因为要先握手）。
- `wg show` 有 `latest handshake: N seconds ago` 和 `transfer: x B received, y B sent`。
- tcpdump 在 veth-a 上**看不到 ICMP**，只看到 `10.10.0.1.51820 > 10.10.0.2.51820: UDP, length 148`（握手 Initiation）、
  `length 92`（Response）、之后是 `length 128` 左右的数据包（84 字节 ICMP + 16 字节头 + 16 字节 Poly1305 tag + 填充）。`-X` 的十六进制里只有乱码——这就是加密。
  对比：`sudo ip netns exec wgdemo-a tcpdump -n -i wgdemo-a` 在 TUN 网卡上看到的是明文 ICMP。
- `/tmp/a.log` 中有 `Sending handshake initiation`、`Received handshake response`、`Sending keepalive packet` 等。

---

## 5. 改代码：样例功能“握手计数器”（before / after 对比）

### 5.1 功能说明

每次握手完成、派生出新的会话密钥（`BeginSymmetricSession`）时：

1. 给该 peer 的计数器 `handshakeCount` 加 1；
2. 在 verbose 日志里打印一行
   `peer(XXXX…XXXX) - [learning] Handshake #N completed as initiator|responder, new keypair index M`；
3. 在 UAPI `get` 输出里增加一个自定义字段 `handshake_count=N`。

`wg show` 只打印它认识的字段，所以用 `learning/uapi_get.py` 直接读 UAPI socket 查看。

### 5.2 改了哪些代码

```bash
git diff origin/master -- device/          # 或 git show <learning 分支上的提交>
```

| 文件 | 改动 |
|---|---|
| `device/peer.go` | `Peer` 结构体新增 `handshakeCount atomic.Uint64` |
| `device/noise-protocol.go` | `BeginSymmetricSession()` 末尾：`peer.handshakeCount.Add(1)` + `device.log.Verbosef(... "[learning] Handshake #%d completed as %s" ...)` |
| `device/uapi.go` | `IpcGetOperation()`：在 `rx_bytes` 后输出 `handshake_count=%d` |
| `device/device_test.go` | 新增 `TestHandshakeCountUAPI`：两端 ping 一次后，两边的 `handshake_count` 都 ≥ 1 |

为什么放在 `BeginSymmetricSession`？因为它是**发起方和响应方都会经过**的唯一“握手完成”点：
发起方在 `RoutineHandshake` 收到 Response 后调用；响应方在 `SendHandshakeResponse` 里创建 Response 后调用。

### 5.3 编译“改之前”和“改之后”两个版本

```bash
cd ~/wireguard-go
# 改之后（learning 分支）
make && cp wireguard-go /tmp/wg-learning

# 改之前（上游原版 = origin/master），用 git worktree 放到另一个目录，不影响当前目录
git fetch origin master
git worktree add /tmp/wg-stock origin/master
make -C /tmp/wg-stock
ls -l /tmp/wg-stock/wireguard-go /tmp/wg-learning
```

### 5.4 运行对比

```bash
sudo ./learning/demo.sh /tmp/wg-stock/wireguard-go stock
sudo ./learning/demo.sh /tmp/wg-learning learning
```

**改之前（stock）** 第 6、7 步输出：

```text
==> 6. raw UAPI get (learning/uapi_get.py) - look for handshake_count
private_key=(hidden)
listen_port=51820
public_key=...
preshared_key=0000...
protocol_version=1
endpoint=10.10.0.2:51820
last_handshake_time_sec=17xxxxxxxx
last_handshake_time_nsec=...
tx_bytes=...
rx_bytes=...
persistent_keepalive_interval=0
allowed_ip=192.168.77.2/32
errno=0

==> 7. handshake-related log lines
DEBUG: (wgdemo-a) ... peer(XXXX…XXXX) - Sending handshake initiation
DEBUG: (wgdemo-a) ... peer(XXXX…XXXX) - Received handshake response
DEBUG: (wgdemo-b) ... peer(YYYY…YYYY) - Received handshake initiation
DEBUG: (wgdemo-b) ... peer(YYYY…YYYY) - Sending handshake response
```

**改之后（learning）** 多出：

```text
rx_bytes=...
handshake_count=1                <── 新字段
persistent_keepalive_interval=0
...
DEBUG: (wgdemo-a) ... peer(XXXX…XXXX) - [learning] Handshake #1 completed as initiator, new keypair index 123456789
DEBUG: (wgdemo-b) ... peer(YYYY…YYYY) - [learning] Handshake #1 completed as responder, new keypair index 987654321
```

（时间戳、公钥缩写、index 每次都不同。）`wg show` 两个版本输出**相同**——说明加字段不会破坏 `wg` 工具的兼容性。

想看计数变成 2、3：保持 ping 运行超过 2 分钟（`RekeyAfterTime = 120s`）会自动重新握手；
或者把 `device/constants.go` 里的 `RekeyAfterTime` 临时改成 `time.Second * 10` 重新编译（只用于实验！）。

### 5.5 自己动手的练习

1. **日志**：在 `RoutineSequentialReceiver` 里 `peer.SetEndpointFromPacket` 前后比较新旧 endpoint，变化时打印 “roamed from A to B”，然后在实验中把 veth-b 的 IP 改成 10.10.0.3 观察漫游。
2. **加密路由**：在 `RoutineSequentialReceiver` 中 `allowedips.Lookup(src) != peer` 的分支已有日志 “Packet with disallowed source address”；把 b 端的 AllowedIPs 改窄，制造这条日志。
3. **UAPI 写**：仿照 `handlePeerLine` 增加一个可写字段（如 `reset_handshake_count=true`），用 `printf 'set=1\npublic_key=<hex>\nreset_handshake_count=true\n\n' | sudo socat - UNIX-CONNECT:/var/run/wireguard/wgdemo-a.sock` 测试（需 `sudo apt install socat`）。
4. **定时器**：把 `KeepaliveTimeout` 改短，用 tcpdump 观察 32 字节的 keepalive 包（`length 32`）。

改完的通用流程：**改代码 → `go vet ./device/` → `go test ./device/` → `make` → `sudo ./learning/demo.sh ./wireguard-go`**。

---

## 6. 调试

| 方法 | 怎么做 |
|---|---|
| 日志级别 | 环境变量 `LOG_LEVEL=verbose`（或 `debug`）/ `error`（默认）/ `silent`。只有 verbose 才能看到握手、keepalive 等 `Verbosef` 日志 |
| 前台运行 | `wireguard-go -f <iface>`：不 fork 成守护进程，日志直接打到终端，Ctrl-C 退出 |
| 看配置/状态 | `wg show`、`wg showconf <iface>`、`python3 learning/uapi_get.py <iface>` |
| 抓包 | 隧道外：`tcpdump -n -i veth-a udp port 51820`；隧道内：`tcpdump -n -i wgdemo-a`。Wireshark 自带 WireGuard 解析器（`wg` 协议），把抓包文件 `-w x.pcap` 拷到 Windows 打开即可看到消息类型/index/counter |
| 单元测试 | `go test ./device/ -run TestTwoDevicePing -v`：最快的“改动是否破坏了收发”回归 |
| 竞态检测 | `go test -race ./device/`（需要 gcc，已安装） |
| 断点调试 | 安装 Delve：`go install github.com/go-delve/delve/cmd/dlv@latest`（放在 `~/go/bin`）。调测试：`dlv test ./device -- -test.run TestTwoDevicePing`，然后 `break device.(*Peer).BeginSymmetricSession`、`continue`、`bt`、`print isInitiator`。调真实进程：`sudo ip netns exec wgdemo-a env LOG_LEVEL=verbose ~/go/bin/dlv exec ./wireguard-go -- -f wgdemo-a` |
| goroutine 堆栈 | 前台运行时按 `Ctrl-\`（SIGQUIT）打印所有 goroutine 的栈，能直观看到 3.2 节的那些 Routine |

常见问题：

- `ERROR: (wgdemo-a) ... Failed to create TUN device: ...`（如 `operation not permitted` / `no such file or directory`）→ 没用 sudo，或 WSL 内核没加载 tun：`sudo modprobe tun`。
- `wg: Unable to access interface: Protocol not supported` → `wg` 找不到 UAPI socket，检查 `/var/run/wireguard/`，以及 wireguard-go 是否还在运行。
- `go: go.mod requires go >= 1.23.1` → 没设置 `GOTOOLCHAIN=auto`（见 4.1）。
- 打印了“running wireguard-go is not required because this kernel has first class support for WireGuard”警告框 → 正常，学习时忽略。

---

## 7. 验证状态

在 WSL Ubuntu 24.04（内核 6.18，`CONFIG_TUN=m`、`CONFIG_WIREGUARD=m`、`CONFIG_NET_NS=y`、`CONFIG_VETH=y`，`/dev/net/tun` 存在）
从 GitHub 全新 clone `learning` 分支后：

| 项目 | 状态 |
|---|---|
| 脚本无 CRLF、`bash -n learning/demo.sh`、`python3 -m py_compile learning/uapi_get.py` | ✅ 已验证 |
| `demo.sh` 非 root 时报 `ERROR: run with sudo`；`uapi_get.py` 无参数时打印用法 | ✅ 已验证 |
| `uapi_get.py` 对模拟 UAPI 服务器的 `get=1` 交互、隐藏 `private_key`、显示 `handshake_count` | ✅ 已验证 |
| `make` 编译、`go test ./device/`（含 `TestHandshakeCountUAPI`） | ⏳ 待用户验证（环境未安装 Go） |
| 4.4 两个 namespace 互 ping、`wg show`、tcpdump 抓包 | ⏳ 待用户验证（需 sudo + `wireguard-tools`、`tcpdump`） |
| 5.4 stock vs learning 输出对比 | ⏳ 待用户验证 |
| 6 节 Delve 调试 | ⏳ 待用户验证 |

---

## 8. 延伸阅读

- 白皮书：<https://www.wireguard.com/papers/wireguard.pdf>（第 5 节协议，第 6 节定时器）
- 协议说明：<https://www.wireguard.com/protocol/>
- 跨平台 UAPI 配置协议：<https://www.wireguard.com/xplatform/>
- namespace 用法：<https://www.wireguard.com/netns/>
- Noise 框架：<https://noiseprotocol.org/noise.html>
- 内核实现：Linux 源码 `drivers/net/wireguard/`（`send.c`/`receive.c`/`noise.c` 与本仓库 `device/` 一一对应，读完 Go 版再读 C 版会很轻松）
