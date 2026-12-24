# 直连配对（免 VPN）实现说明

本文记录 3uFPSync-iOS 中“导入直连配对文件即可安装”的实现方式，方便后续工作区接手。当前实现不包含任何探测界面；导入 `classic lockdown` 或 `composite` 配对文件后，安装流程会优先尝试免 VPN 直连。

## 目标

- 导入包含 **classic lockdown** 记录的配对文件后，不依赖内置回环 / LocalDevVPN 完成安装。
- 兼容 `composite` 文件（同时含 classic lockdown 与 RPPairing 字段）。
- 直连失败且文件包含 RPPairing 字段时，回退到现有的 `tunnel_create_rppairing` + 内置回环路线。
- 不删除现有回环能力，只增加优先路线。

## 涉及文件

| 文件 | 作用 |
|---|---|
| `Shared/PairingRecord.swift` | 识别 `rppairing` / `lockdown` / `composite` 三种配对文件；新增 `hasLockdown`、`hasRPPairing` 判断。 |
| `FPSync/DirectLockdownTransport.swift` | 枚举 `en*` / `bridge*` 可用的本地 IPv4 地址；建立 ldprobe 风格的直连 socket。 |
| `FPSync/DirectTunnel.swift` | 用 classic lockdown 记录建立 lockdown session；启动 heartbeat；启动 CoreDeviceProxy；得到 RSD adapter + handshake。 |
| `FPSync/InstallEngine+Flow.swift` | 安装流程先尝试直连；失败且有 RPPairing 时回退现有远程配对隧道。 |
| `FPSync/InstallViewModel.swift` | 关闭旧的“传统配对只能读信息”警告（该限制已不成立）。 |
| `Tests/ProtocolTests/main.swift` | 增加 composite 识别与 `hasLockdown` / `hasRPPairing` 测试。 |

## 直连 socket 原理

实现是 `zhosix/ldprobe` 公开技术的独立 clean-room 实现，没有复制 AGPL 的 ldprobe 源码：

1. 枚举本机 IPv4 接口，只保留 `en*`（Wi-Fi）和 `bridge*`（个人热点桥接），排除 loopback、点对点、`pdp*` 蜂窝、`utun*` / `ipsec*` 和 `169.254.*`。
2. `socket(AF_INET6, SOCK_STREAM, 0)`。
3. `IPV6_V6ONLY = 0`，使用 IPv4-mapped 目标地址 `::ffff:<接口 IPv4>`。
4. `IPV6_BOUND_IF = lo0`，绕过沙盒对本地 62078 端口的投递限制。
5. 目标 `sockaddr_in6` 的端口设为 62078，`connect` 后轮询 `POLLOUT` 并检查 `SO_ERROR`，成功后恢复阻塞模式，交给 idevice FFI。

这要求设备上有可用的 **Wi-Fi 或已开启个人热点（`bridge100`）**。纯蜂窝 `pdp_ip0` 是点对点接口，不满足条件；飞行模式也不满足。

## 建立 RSD 隧道

`DirectTunnel.open` 的流程：

1. 从导入的配对文件中提取 classic lockdown 字段：
   `HostID`、`SystemBUID`、`HostCertificate`、`HostPrivateKey`、`RootCertificate`、`RootPrivateKey`、`DeviceCertificate`、`EscrowBag`、`WiFiMACAddress`、`UDID`。
2. `idevice_pairing_file_from_bytes` 解析 classic 记录。
3. 对每个候选接口：
   - 用 `DirectLockdownTransport.openSocket` 连接 62078；
   - `idevice_from_fd`；
   - `lockdownd_new`；
   - `lockdownd_start_session` 使用 classic 记录。
4. 通过 `lockdownd_start_service` 启动以下服务，并为每个服务用同一候选接口、同一 IP 另开直连 socket：
   - `com.apple.mobile.heartbeat`
   - `com.apple.internal.devicecompute.CoreDeviceProxy`
5. heartbeat 服务交给 `DirectHeartbeat` 线程持续回复 Marco/Polo；没有 heartbeat，iOS 会关闭 CoreDeviceProxy 隧道或 hang up。
6. CoreDeviceProxy 链路：
   - `core_device_proxy_new`
   - `core_device_proxy_get_server_rsd_port`
   - `core_device_proxy_create_tcp_adapter`
   - `adapter_connect`
   - `rsd_handshake_new`
7. 返回 `adapter`、`handshake` 和 heartbeat，后续 AFC、ATC、installation_proxy 流程完全复用现有代码。

## 安装流程

`InstallEngine+Flow.swift` 中：

1. `PairingKind.hasLockdown` 为真时，先调用 `DirectTunnel.open`。
2. 成功：直接进入原有设备信息、授权、IPA 处理、上传、安装流程。
3. 失败且 `hasRPPairing` 为假：直接抛出直连错误。
4. 失败且 `hasRPPairing` 为真：继续原有的 `rp_pairing_file_from_bytes` + `tunnel_create_rppairing` + 内置回环逻辑。
5. 关闭连接时停止 heartbeat，然后释放 RSD handshake 和 adapter。

日志中可以看到：

- `配对方式=直连（免 VPN）`
- `直连配对：尝试通过 en0（x.x.x.x）连接 lockdownd`
- `直连配对：已通过 en0 建立 CoreDeviceProxy 隧道`
- `配对隧道与 RSD 握手已建立：直连（免 VPN）`

## 重要限制

- **必须有 classic lockdown 记录**。只有 `private_key` / `public_key` / `identifier` / `alt_irk` 的 RPPairing 文件不能直连。
- **无 classic 记录时不能用本地回环生成它**：iOS 27 上设备本机 `lockdownd Pair` 会返回 `InvalidHostID`；本地无线配对只能生成 RPPairing。直连文件需要电脑上的 `idevice_pair` / iLoader / SideKite Pair 生成，或现成的 composite 文件。
- **iOS 27.2 风险**：ldprobe issue #1 报告 27.2 上 lockdownd 会 reset 所有 direct 连接；SideInstaller 的直连成功记录在 iOS 27.3.1。27.2 上即使有 composite 文件也可能失败。
- **免 Wi-Fi 只限个人热点场景**：有 Wi-Fi 或开启个人热点时可用；纯蜂窝 `pdp_ip0` 不行。
- **不包含探测界面**：不显示 ldprobe 探测页；直连只作为安装流程的一部分。
- **AGPL 注意**：ldprobe 是 AGPL-3.0，本实现是独立 socket 逻辑，不复制 ldprobe 源码；如果后续要直接引用 ldprobe 文件，需要重新评估许可证。

## 后续接手建议

1. 在 macOS/Xcode 27 上生成工程并构建：
   ```sh
   xcodegen generate
   xcodebuild -project FPSync.xcodeproj -scheme FPSync -sdk iphoneos build
   ```
   签名时必须带 `Support/FPSync.entitlements`；内置回环扩展仍用 `Support/FPSyncTunnel.entitlements`。
2. 先导入一个 **带 classic lockdown 记录的 composite 文件**，不要只导入纯 RPPairing 文件。
3. 在 iOS 27.3.1+ 且有 Wi-Fi 的设备上测试；27.2 上如失败，先看日志是 `直连配对失败` 还是 socket 连接阶段失败。
4. 若日志显示 direct 失败但 RPPairing 回退成功，确认 composite 文件里两半都存在。
5. 运行 `Tests/ProtocolTests` 确认 composite 检测逻辑；`Scripts/check-l10n.py` 不应受到新增日志影响（新增 UI 字符串应继续放入 `Shared/L10n.swift`）。
