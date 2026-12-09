# todeskcli 实现规范（Specification）

> 本规范基于 todeskcli 设计调研（2026-11-30 M0/M0.5 实测结果）编写，定义 `todeskcli` 的命令行契约、控制面 IPC 协议、数据面传输、Zig `0.17.1` 模块结构与分阶段验收门禁。
>
> 文档严格区分 **已实测确认** 与 **待验证 / 门禁**；任何代码实现前必须先解除对应门禁或补全 Golden Vectors。

---

## 1. 目标、路线演进与非目标

### 1.1 目标

`todeskcli` 是用 Zig `0.17.1` 编写的无界面（headless）ToDesk **控制端** CLI。通过连接本机已登录的 `ToDesk_Service`（`127.0.0.1:35600`）复用账号登录态与 Center 信令，优先提供以下能力：

- 查询服务与账号登录状态（`status`）、账号下设备列表（`device list`）；
- 查询、增删改端口映射规则（`portmap list` / `add` / `rm`）；
- 建立并保活端口映射隧道（`portmap up` / `portmap -L`）与 stdio 透传（`proxy`，供 SSH `ProxyCommand` 使用）；
- 通过远程终端交互、执行单次命令和向 Windows 设备传输文件（`terminal` / `exec` / `file`，见 §11）。

### 1.2 路线演进（M0 → M0.5 决策记录）

| 阶段 | 路线 | 结论 | 实测依据 |
| --- | --- | --- | --- |
| 原路线 A | 纯本地 IPC | 仅够控制面 | 实测 GUI 开启 `0.0.0.0:20000` 端口映射时，监听套接字（`fd=181`）、中继 TCP（`61.241.139.21:443/8081/23908`）与 ICE UDP 均在 `ToDesk` GUI 进程，不在 `ToDesk_Service` |
| 原路线 A+ | IPC 控制面 + `std.DynLib` 加载 `libzrtc.so` | **No-Go** | ① `/tmp/todeskipc` 实为 `libzrtc.so` 的 Chromium Mojo IPC（音视频共享内存），非控制面；② `libzrtc.so` 无 C API，暴露无头文件的 `libc++` ABI（`std::__1::basic_string`、`zuler::SharedPtr`、虚表及未知 `zuler::CONFIG`/`ADAPTERCONFIG` 布局），C++ shim 极脆 |
| **选定路线 B-WebRTC** | **`127.0.0.1:35600` 控制面 + `libdatachannel` / `forward.proto` 数据面** | **Go（分阶段交付）** | ① `127.0.0.1:35600` 明文 TCP+protobuf 帧已实测打通（注意：Linux 5.2.4.0 服务端仅维护单个 CLocalClient 槽位，GUI 常驻时接入会触发其断开重连，建议仅运行 ToDesk_Service）；② 端口映射返回 `licode_config`（Erizo `EIO=3` + WebRTC DataChannel）及 `forward.proto` 中继字段；③ M1 控制面可不依赖 C/C++ 库独立交付 |

### 1.3 非目标（Non-Goals）

- 远程桌面视频流、音频流、剪贴板同步、文件传输中心、图形界面；
- 账号密码登录、扫码/短信验证码/风控对抗、设备指纹注册逆向；
- 作为被控端（Host）运行；
- 多进程 `mux` 共享守护进程（MVP 阶段仅做单进程直连，后续按需演进）。

---

## 2. 固定决策（Fixed Decisions）

| 决策项 | 约定 |
| --- | --- |
| 语言与工具链 | Zig **0.17.1**，在 `build.zig.zon` 通过 `minimum_zig_version = "0.17.1"` 锁定 |
| 许可证 | **Apache-2.0**（与仓库根目录 `LICENSE` 一致）；所有 Zig 源文件首行标注 `// SPDX-License-Identifier: Apache-2.0` |
| 一等验收平台 | **Linux（`x86_64` / `aarch64`）**，基线为官方 ToDesk `5.2.4.0`（`/opt/todesk/bin/ToDesk_Service`）；macOS/Windows 保持代码可移植，各端本地 IPC 与服务差异在 §13 追踪 |
| 控制面通道 | 本地 TCP `127.0.0.1:35600`（`TODESKCLI_IPC_ADDR` 可覆盖），明文 `uint32_le(len) + protobuf` |
| 数据面传输 | 主选 `libdatachannel` **v0.24.6**（C API，经 `build.zig` 从源码静态编译 `libjuice`、`usrsctp`、`plog`、`mbedtls 3.6.6`，关闭 media 与 websocket）+ Licode/Erizo `EIO=3`；备选 `forward.proto` TCP 中继回退。支持 `-Dwebrtc=false` 编译零 C/C++ 依赖的纯控制面版本，及 `-Dsystem-libdatachannel=true` 链接系统库 |
| 并发模型 | 全程单 `std.Io` 实例（`std.process.Init.io`）；`libdatachannel` 回调线程严格隔离在 `rtc.zig` 内，通过静态 `Hub` 的有界 `std.Io.Queue` 向事件循环投递事件；**禁止调用 `rtcCleanup()`** |
| 会话模型 | 单进程直连隧道（不引入后台 `mux` 守护进程）；单次 `portmap` 命令内的多条 `-L` 规则复用同一条控制/数据隧道 |
| 安全与脱敏 | CLI 本地**不保存** ToDesk 账号密码、`token` 或 `cer`；任何日志级别（含 `-vv`）严禁打印 `cer`、token、ICE 凭据、SDP 凭据或转发载荷字节 |

---

## 3. 命令行契约（CLI Contract）

### 3.1 通用规则

- 语法：`todeskcli [GLOBAL OPTIONS] COMMAND [ARGS]`
- 全局选项：`-v`（`info` 级别日志）、`-vv`（`debug` 级别日志）、`--version`、`-h` / `--help`。默认日志级别为 `warn`。
- **流分离原则**：`stdout` 仅输出命令结果（表格、JSON、`proxy` 数据流或 `exec` 输出）；所有日志、进度、诊断、提示与错误均写入 `stderr`。
- 环境变量代理：`HTTP_PROXY` / `HTTPS_PROXY` 等默认忽略（避免本地 TLS 拦截代理破坏 WSS 信令）；设置 `TODESKCLI_USE_PROXY=1`（或 `true`/`yes`/`on`）时启用。

### 3.2 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功；或 `portmap` / `proxy` 转发期间收到 `SIGTERM` 后完成清理并正常退出 |
| `1` | 内部错误、本地配置读写/权限错误、`stdout` 写入失败或其他未分类错误 |
| `2` | 用法错误：非法参数、非法 `-L` 规范、模糊匹配到多个 `DEVICE` |
| `3` | 本机 `ToDesk_Service` 未登录账号（如 Center 返回 `code=10027` `"请先登陆"`） |
| `4` | 目标 `DEVICE` 不存在或离线；或指定的 `RULE_ID` 不存在 |
| `5` | 连接建立失败：`127.0.0.1:35600` 不可达 / 服务未运行、信令断开、ICE/DTLS/DataChannel 或中继建连超时（30 s） |
| `6` | 远端拒绝或操作超时：被控端拒绝转发、账号套餐/版本受限、规则操作 RPC 超时、单条流 `SYN` 超时 |
| `130` | 收到 `SIGINT` 中断退出 |

POSIX 下启动时忽略 `SIGPIPE`，将下游管道关闭暴露为可处理的写错误（`stdout` 写入失败以退出码 `1` 报告）。

### 3.3 `DEVICE` 解析规则

按以下优先级匹配目标设备，**不做前缀或模糊匹配**：

1. 精确匹配设备 ID（`device_id`）；
2. 否则按忽略大小写的精确匹配设备别名（来自 Center 设备列表 / `LocalDeviceAliasListReq`）；
3. 否则按忽略大小写的精确匹配本地配置别名（`config.json` 中的 `aliases`）；
4. 命中多台设备时：向 `stderr` 打印候选列表（ID、别名、在线状态）并以退出码 `2` 退出；
5. 未命中任何设备，或命中的设备处于离线状态时：以退出码 `4` 退出。

### 3.4 命令全表与输出规范

| 命令 | 里程碑 | 行为与输出约定 |
| --- | --- | --- |
| `todeskcli status [--json]` | M1 | 探测 `127.0.0.1:35600` 连通性、执行 `LocalAuthReq` 握手读取本机 `device_id`，并通过 `field 170`（`LocalPortMappingConnectReq` 自身设备）探测账号登录态。默认制表符输出关键状态；`--json` 在 `stdout` 输出单个 JSON 对象：`{"service_reachable":bool,"ipc_addr":str,"logged_in":bool,"device_id":str,"user_id":str,"account_name":str}` |
| `todeskcli server <start\|stop\|restart\|status> [--json] [--no-sudo] [--no-wait] [--dry-run]` | M1 | 管理本机 `ToDesk_Service` 系统守护进程（macOS `launchctl` / Linux `systemctl` / Windows `sc`），并在启动/停止/重启后等待 `127.0.0.1:35600` IPC 就绪或下线 |
| `todeskcli device list [--user USER_ID] [--team TEAM_ID] [--json]` | M1 | 列出当前账号下设备（`USER_ID` 优先取 `--user` / `TODESKCLI_USER_ID` / `config.json`，未配置时自动从本机非敏感 ToDesk 数据目录的 `devicealias.json` 或 `apps_<userid>.json` 提取；`TEAM_ID` 默认 `0` 表示个人设备）。表格列：`ID\tALIAS\tONLINE\tSAME_ACCOUNT\tGROUP`；`--json` 输出 JSON 数组：`[{"id":str,"alias":str,"online":bool,"same_account":bool,"group":str}]` |
| `todeskcli portmap list [DEVICE] [--user USER_ID] [--json]` | M1 | 查询指定设备或全部设备的端口映射规则。表格列：`RULE_ID\tDEVICE\tNAME\tPROTO\tLOCAL\tTARGET`；`--json` 输出 JSON 数组：`[{"rule_id":str,"device_id":str,"name":str,"proto":str,"bind":str,"local_port":u16,"target_host":str,"target_port":u16}]` |
| `todeskcli portmap add DEVICE -L [BIND:]LPORT:HOST:RPORT [--name NAME] [--proto tcp\|udp]` | M1 | 通过 `LocalMutatePortMappingRuleReq` 新增（或更新）端口映射规则。`BIND` 默认 `127.0.0.1`，`--proto` 默认 `tcp`；成功在 `stdout` 输出创建后的 `RULE_ID` |
| `todeskcli portmap rm DEVICE RULE_ID` | M1 | 通过 `LocalMutatePortMappingRuleReq`（`DELETE`）删除指定规则；`RULE_ID` 不存在返回退出码 `4` |
| `todeskcli portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect]` | M2 | 根据已有规则参数启动前台端口映射隧道；收到 `SIGINT`/`SIGTERM` 时清理退出 |
| `todeskcli portmap DEVICE -L [BIND:]LPORT:HOST:RPORT [-L ...] [--no-reconnect]` | M2 | 不依赖已存规则，直接按 `-L` 列表启动前台端口映射隧道（多条 `-L` 复用同一连接）。`BIND` 默认 `127.0.0.1`；`LPORT=0` 绑定临时端口并在 `stderr` 打印 `Listening on BIND:PORT -> HOST:RPORT` |
| `todeskcli proxy DEVICE HOST PORT` | M2.5 | 建立单条转发流并将 `stdin`/`stdout` 双向桥接到远端 `HOST:PORT`，供 SSH `ProxyCommand` 使用 |
| `todeskcli terminal DEVICE [SESSION_ID] [-p PASS\|--password-stdin]` | M3（条件） | 建立远程交互式 CMD/PTY 会话；`DEVICE` 支持账号内设备 ID/别名或外部 9 位设备代码（自动去除空格），支持 `-p` / `--password-stdin` / `TODESKCLI_PASSWORD` / 无回显密码输入与 `~.` 脱离 |
| `todeskcli exec DEVICE [-p PASS\|--password-stdin] [-t S] [--raw] [-j] [--] CMD...` | M3（条件） | 非交互式执行远端命令并通过 nonce 起止哨兵捕获输出与退出码；`-j`/`--json` 输出 `{"device_id":str,"command":str,"exit_code":N,"output":str}`，退出码透传给进程 |
| `todeskcli file upload DEVICE LOCAL_PATH REMOTE_PATH [OPTIONS]` / `todeskcli file download DEVICE REMOTE_PATH LOCAL_PATH [OPTIONS]` | M3 | 通过 Windows 远程终端传输单个文件。成功时在 stdout 输出传输字节数，目标已存在时失败。 |
| `todeskcli debug ipc-probe` / `todeskcli debug rtc-loopback` | M0.5 / M2 | 内部诊断命令，不构成稳定 CLI 契约 |

SSH `ProxyCommand` 集成示例（M2.5 文档化）：

```sshconfig
Host office-pc
    User me
    ProxyCommand todeskcli proxy DEV_ID 127.0.0.1 22
```

### 3.5 固定短别名

仅接受精确短别名，不做前缀缩写，确保后续新增命令不破坏既有语义：

| 短形式 | 完整形式 |
| --- | --- |
| `srv` / `service` | `server` |
| `dev` | `device` |
| `ls` | `list`（用于 `device ls`、`portmap ls`） |
| `pm` | `portmap` |
| `px` | `proxy` |
| `term` | `terminal` |
| `x` | `exec` |
| `-j` | `--json` |
| `-n` | `--no-reconnect` |
| `-t` | `--timeout` |

### 3.6 环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `TODESKCLI_CONFIG` | 显式指定配置文件路径 | 按 §4 解析 |
| `TODESKCLI_IPC_ADDR` | 覆盖本地 `ToDesk_Service` 控制面地址 | `127.0.0.1:35600` |
| `TODESKCLI_SERVICE_NAME` | 覆盖系统服务名 / label（用于 `server` 命令） | macOS `com.youqu.todesk.service` / Linux `todeskd.service` / Windows `ToDesk_Service` |
| `TODESKCLI_SERVICE_PLIST` | 覆盖 macOS LaunchDaemon plist 路径 | `/Library/LaunchDaemons/com.youqu.todesk.service.plist` |
| `TODESKCLI_USER_ID` | 指定数字 `userid`（用于 `device list` / `portmap list`） | 读取 `config.json` 或自动发现 |
| `TODESKCLI_PASSWORD` | 被控设备临时密码 / 安全密码（用于 `terminal`） | 交互无回显提示 |
| `TODESKCLI_USE_PROXY` | 设为 `1`/`true`/`yes`/`on` 时允许 WSS 信令走系统代理 | 忽略代理 |
| `TODESKCLI_TRANSPORT` | 强制数据面后端：`auto`、`webrtc`、`relay` | `auto` |

---

## 4. 本地配置

| 项 | 约定 |
| --- | --- |
| 路径解析 | `$TODESKCLI_CONFIG` → `$XDG_CONFIG_HOME/todeskcli/config.json` → `~/.config/todeskcli/config.json`（Windows 回退 `%APPDATA%/todeskcli/config.json`） |
| 权限校验（POSIX） | 目录 `0700`、文件 `0600`。若已存在的配置文件对组/其他用户可读，**拒绝读取**并以退出码 `1` 提示用户执行 `chmod 600 <path>`，绝不静默修改已有文件权限 |
| 原子写入 | 写 `config.json.tmp`（模式 `0600`）→ `fsync` → `rename` 覆盖 |

配置文件仅存放非敏感本地偏好，**禁止**写入任何 ToDesk 账号密码、会话 token 或 `cer`：

```json
{
  "ipc_addr": "127.0.0.1:35600",
  "user_id": "123456789",
  "transport": "auto",
  "aliases": {
    "office": "123456789"
  }
}
```

---

## 5. 控制面协议（`127.0.0.1:35600` 本地 IPC，M1）

### 5.1 帧格式与并发特性（已实测确认）

- 传输：纯明文 TCP，无 TLS、无魔数；
- 帧结构：`uint32_le(payload_len) + protobuf(LocalClientToServer | LocalServerToClient)`；
- 长度上限：单帧 `payload_len` 上限 **16 MiB**，超限视为协议错误并断开连接（退出码 `5`）；
- 并发安全：Linux `5.2.4.0` 实测确认，`ToDesk_Service` 的 `CNetService::SetLocalClient` 只维护单个 `CLocalClient*` 槽位；`todeskcli` 以 `LocalAuthReq(1, 2)`（`USER_SERVICE`）接入时会断开正在运行的 `ToDesk` GUI 连接，GUI 随后自动重连并在登录态刷新期间可能把主窗口拉到前台。无弹窗使用时应退出托盘 GUI 仅保留 `ToDesk_Service`；同时当目标为 9 位设备码且已提供密码（未显式指定 `--user`/`user_id`、`team_id=0`）时，CLI 跳过前置设备列表 IPC 查询，仅在取票阶段连接一次 `ToDesk_Service`。

### 5.2 握手与登录态绑定（含 Gate P1）

1. **已实测确认（Linux `5.2.4.0` 与 macOS `5.5.0.0`）**：建连后发送 `LocalClientToServer` field `1`（`LocalAuthReq`，实测字节 `06 00 00 00 0a 04 08 01 10 02`，内部 `field 1 = 1, field 2 = 2`），`ToDesk_Service` 立即返回 `LocalAuthRsp`（`field 1` → `CenterConnStatus` → `field 3` 为本机 `device_id`）及若干异步推送帧（`field 31` `LocalNetSettingNotify`、`field 10` `LocalWallpaperEvent`、`field 89` `LocalHttpDnsDomainIpListNotify`）。客户端按外层字段号消费握手响应并在等待 RPC 时过滤异步推送帧，不可硬编码帧数。
2. **Gate P1 已打通（macOS `5.5.0.0` 实测 + GUI 符号反汇编）**：
   - 本地 `127.0.0.1:35600` **无每连接登录屏障**：对已登录账号的 `ToDesk_Service` 直接发送 `field 170`（`LocalPortMappingConnectReq`，目标填本机 `device_id`）会收到 `msg_id=224`（`"连接对象不能是自己"`），发送 `field 124`（`GetSameAccountDeviceDetailReq`）会收到 `msg_id=84`（266 字节设备详情），证明可以直接拿票据；
   - 此前 `field 153`（`LocalGetDeviceListReq`）报 `10027` 是因为该消息须携带与当前会话匹配的 `userid`：从 `ToDesk` GUI `DeviceListLogic::GetTeamDeviceList` 反汇编及实测确认其内部 4 字段为 `field 1 (int64) = userid`、`field 2 (int64) = cursor (0)`、`field 3 (int32) = team_id (0=个人，-1 会报 10045 invalid teamid)`、`field 4 (int32) = 0`。`LocalAuthRsp` 仅返回本机 `device_id` 不下发 `userid`，CLI 在未显式配置 `user_id` 时会自动从本机 ToDesk 数据目录的 `devicealias.json` / `apps_<userid>.json` 识别当前数字 `userid`。
   - `field 57`（`LocalDeviceList`）为企业版 `center_b` 通道，个人账号下服务端为空指针不回包。

### 5.3 心跳与请求-响应多路复用

- 同一条 IPC 连接上，客户端启动独立读循环（或异步任务）接收服务端推送：
  - 主动推送消息（如 `LoginStateNotify`、ABTest 更新）更新连接状态缓存；
  - RPC 响应按 `LocalServerToClient` 对应的响应字段号/序列匹配挂起请求；
- 心跳：空闲或长连接维持期间每 `15 s` 发送 `LocalHeartbeat`（field `5`）；
- RPC 超时：默认 `15 s`，超时返回退出码 `6`（建连握手阶段超时返回退出码 `5`）。

### 5.4 消息清单（已实测 vs 待提取）

**外层 `LocalClientToServer` / `LocalServerToClient` 已实测字段号**：

| 外层字段号 | 方向 | 消息类型 | 实测状态与用途 |
| --- | --- | --- | --- |
| `1` | C→S | `LocalAuthReq` | **已实测**：本地客户端握手，`field 1=1, field 2=2` |
| `2` | C→S | `ConnIdReq` | **已实测**：跨账号/终端取票（`field 1=0x801` 远程 CMD，`field 2=dest_id`），返回 `msg_id=36` 中继与 Licode 票据 |
| `5` | C→S | `LocalHeartbeat` | **已提取**：本地连接保活心跳 |
| `124` | C→S | `GetSameAccountDeviceDetailReq` | **已实测**：`field 1 = device_id`，返回 `msg_id=84` 设备详情（无需 `userid`） |
| `153` | C→S | `LocalGetDeviceListReq` | **已实测确认**：`1:int64=userid, 2:int64=cursor(0), 3:int32=team_id(0), 4:int32=0` |
| `170` | C→S | `LocalPortMappingConnectReq` | **已实测**：`field 1 = dest_id`（无需 `userid`；目标填本机时返回 `msg_id=224` `"连接对象不能是自己"`） |
| `171` | C→S | `LocalPortMappingRuleListReq` | **已反汇编确认**：查询端口映射规则（`field 1=userid`, `field 2=destid`；任一为空时服务端静默忽略） |
| `172` | C→S | `LocalMutatePortMappingRuleReq` | **已实测**：增删改端口映射规则（外层 `1:userid, 2:action(CREATE=1/UPDATE=2/DELETE=3), 3:PortMappingRule{2:userid, ...}`） |
| `1` | S→C | `LocalAuthRsp` | **已实测**：内含 `CenterConnStatus`（`field 1`），其中 `field 3` 为本机 `device_id` |
| `10` / `31` / `89` | S→C | 异步推送帧 | **已反汇编并实测**：`10=LocalWallpaperEvent`、`31=LocalNetSettingNotify`、`89=LocalHttpDnsDomainIpListNotify`，RPC 等待时自动跳过 |
| `26` | S→C | `LocalCenterMessageNotify` | **已实测**：`1=msg_id`（`36`=通用/CMD 连接票据、`84`=设备详情、`175`=`GetDeviceListRes`、`224`=端口映射子信封 `{1:sub_op, 2:inner}`、`249`=错误/`ResultMsg`）, `2=sub_type`（`12`=Center 错误信封）, `3=payload`, `4=flag` |

**内部消息与关联符号（`LITE_RUNTIME`，无内嵌 `FileDescriptorProto`）**：

- 设备相关：`center.GetDeviceListRes`、`LocalDeviceAliasListReq`（`macid`、`userid`）、`LocalDeviceGroupList`（`companycode`）；
- 端口映射相关：`center.PortMappingRule`（`rule_id`、`rule_name`、`controlled_mac_id`、`target_ipv4`、`userid`）、`center.PortMappingConnectResult`（`licode_config`、`server`、`cer`、`connectid`、`touid`）；
- 会话与鉴权：`ConnIdReq`、`ConnectAuthConf`、`LoginStateNotify`。

> **编码前规则**：因上述消息编译自 `LITE_RUNTIME`（`MessageLite`），无内嵌 `.proto` 描述符，实现对应编解码前须通过反汇编 `_InternalParse` 符号与本地回环抓包还原精确字段号，先写入 `proto/` 目录参考定义及 `tests/vectors/` 用例，再更新 `src/proto/*.zig`。

---

## 6. 数据面协议：信令、WebRTC 与中继回退（M2）

### 6.1 票据提取（来自 `center.PortMappingConnectResult`）

向 `127.0.0.1:35600` 发送 `LocalPortMappingConnectReq`（field `170`）后，从返回的 `center.PortMappingConnectResult` 提取两条数据面路径所需的全部参数：

- **WebRTC 主路径**：`licode_config`（`ab_proto.LicodeConfig`，包含 `ecAddress`、`fingerPrint`、`room` 及 `IceServer` 列表）；
- **TCP 中继回退路径**：`server`、`cer`、`connectid`、`touid`（对应 `forward.proto`）。

### 6.2 Licode / Erizo 信令（WebSocket + `EIO=3` Socket.IO）

- 端点：`wss://{ecAddress}/socket.io/?EIO=3&transport=websocket`（经 `std.http.Client` 完成 RFC 6455 WebSocket 升级）。
- **`EIO=3` 与 `EIO=4` 的协议差异（关键实现约束）**：
  - 连接建立后服务端下发 `0{"sid":...,"pingInterval":N,"pingTimeout":M}`；
  - **`EIO=3` 由客户端主动按 `pingInterval` 发 `2`（ping），服务端回 `3`（pong）**（与 `uucli` 的 `EIO=4` 服务端主动发 ping 相反）；
  - 客户端紧接发 `40` 加入默认命名空间；
  - Socket.IO v2 数据包前缀：`42[event, payload]`（事件）、`43{id}[...]`（ACK）、`45{n}-[...]`（带二进制附件事件）。
- **核心事件流**：发送房间加入/发布请求（`publish` / `subscribe`），监听 `onAddStream` / `onRemoveStream`，通过 `connection_message_erizo` 交换 `offer` / `answer` / `candidate`。

### 6.3 WebRTC DataChannel（`libdatachannel` v0.24.6）与 Gate P2

- **Gate P2 阻塞项（M0.5-PoC 必解）**：实时 ABTest 全局 RTC 配置存在 `"quic":1`（`port_forwarding_trans` 为空）。PoC 阶段必须实测在信令/协商中关闭 QUIC（`quic=false`）时，官方 `5.2.4.0` 被控端是否允许回退到标准 SCTP DataChannel（`usrsctp`）。
- **建连时限与背压**：
  - 全链路建连（IPC 取票 → 信令 → ICE/DTLS → DataChannel 打开 → VirtualChannel 握手完成）总超时 **30 s**，超时退出码 `5`；
  - 发送背压：当通道 `bufferedAmount > 1 MiB` 时轮询让出（`5 ms` 间隔），单次发送等待超时 **30 s**；
  - `libdatachannel` 回调消息长度约定：文本消息 `size < 0` 时实际字节长度为 `-(size + 1)`，**严禁使用 `strlen`** 截断二进制或含 `\0` 载荷。

### 6.4 VirtualChannel 业务协议（待补全帧头向量）

挂接在 DataChannel 之上的业务层由三部分组成（符号已从 `ToDesk` 与 `libzrtc.so` 确认）：

1. **会话握手**：`proto.PortMappingClientToHost` / `proto.PortMappingHostToClient`（`auth_request`、`auth_result`、`close_event`、`close_response_event`）；
2. **端口转发协商**：`PeerHandshakeStringType_PortForwardingNego`；
3. **多路数据通道**：`TCP_PORTFORWARDING_CLIENT` ↔ `TCP_PORTFORWARDING_HOST`。

> **M2 前置条件**：VirtualChannel 二进制帧头（channel / stream_id / flag / length 布局）及 `PortMappingClientToHost` 内部字段号须在 M0.5-PoC / M2 初期通过反汇编与回环抓包确认，并固化为 `tests/vectors/` 测试向量。

### 6.5 中继回退数据面（`forward.proto` TCP Relay）

当 Gate P2 实测发现目标被控端强制 QUIC 且拒绝 SCTP 回退，或 `TODESKCLI_TRANSPORT=relay` 时，启用纯 TCP 中继路径：

- 协议基础：`forward.proto` 已在 ToDesk `5.2.4.0` 二进制（偏移 `0x35eaa62`）完整提取出 `FileDescriptorProto`，包含消息 `Forward`、`cer`、`ForwardConnect`、`ForwardMsg`、`DisConn`、`ServerDisConn`、`ForwardFd`、`ForwardBreak`、`ForwardDisConn`、`TunnelChanger`；
- 线帧格式（实测 `183.x:443` 与 `CTcpTransitClient` 反汇编确认）：5 字节大端头 `uint32_be(1 + body.len) + uint8(msg_type)` 后接 `forward.*` protobuf（`1=Forward, 2=ForwardConnect, 3=ForwardMsg, 4=ForwardDisConn, 5=DisConn, 6=ForwardFd`）；
- **抽象边界**：`transport.zig` 封装 `RelayTransport`（`forward.proto` TCP 中继 + 多路帧 `[u8:op][u32_be:stream_id][bytes:payload]`）及 `Backend` 选择（`auto` / `webrtc` / `relay`）；`tools/portmap.zig` 基于该抽象实现 `portmap up` / `portmap -L` 与 `proxy` stdio 桥接（已在 Loopback E2E 验证，同账号真机 VirtualChannel 字节布局仍在 Q4 追踪）。当 `-Dwebrtc=true` 接入 `rtc.zig` 时，`TODESKCLI_TRANSPORT=auto` 优先尝试 WebRTC 并在不可用时回退 `relay`。

---

## 7. 端口转发与 Proxy 行为规范（M2 / M2.5）

### 7.1 `-L` 规则解析与端口监听

- 语法：`[BIND:]LPORT:HOST:RPORT`；
  - `BIND` 省略时默认 `127.0.0.1`；IPv6 字面量需支持 `[::1]:2222:127.0.0.1:22`；
  - `LPORT` 范围为 `0..65535`，`RPORT` 范围为 `1..65535`；`LPORT=0` 时由内核分配可用端口；
  - 解析错误返回退出码 `2`；
- 监听成功（含隧道就绪后）向 `stderr` 输出：`Listening on BIND:PORT -> HOST:RPORT`。

### 7.2 单流生命周期与背压

- 每个接入的本地 TCP 连接分配递增的 `stream_id`（进程内单调唯一，不随重连归零）；
- 建流握手（发送打开目标 `HOST:RPORT` 请求至对端确认）超时 **12 s**；被控端拒绝或超时时关闭对应本地 socket，记录 `warn` 日志并保持主进程与其他流运行；
- **出站分片**：单帧数据载荷上限 **16 KiB**；
- **入站队列**：每条流维护容量为 **64 帧** 的有界队列；队列满则主动关闭该流，防止单条慢消费连接拖垮整个隧道；
- **并发上限**：单条 `-L` 规则最多 **128** 条并发活动流；超出后新接入连接立即关闭；
- 不支持 TCP 半关闭（任一方向 EOF/错误即发关闭帧并双向回收）。

### 7.3 自动重连（`portmap`）

- `portmap` 默认开启断线重连（`--no-reconnect` 关闭，断线即以退出码 `5` 退出）；`proxy` 始终不重连；
- 当已就绪的隧道断开（信令断开、ICE 失败、中继断开），立即关闭所有活动流并重置隧道状态，保留本地 TCP 监听套接字不断开；重连期间新接入的本地连接直接关闭；
- 退避策略：`1 s, 2 s, 4 s ...` 指数退避，上限 **60 s**；隧道持续就绪满 `60 s` 后退避重置为 `1 s`；
- 若重连时控制面返回退出码 `3`（未登录）或 `4`（设备离线/不存在），终止重试并立即以对应退出码退出。

### 7.4 `proxy` 模式（M2.5）

- `todeskcli proxy DEVICE HOST PORT` 建立控制面与数据面隧道后，打开一条指向远端 `HOST:RPORT` 的转发流；
- 将 `stdin` 复制到远端流，远端流数据复制到 `stdout`；`stdin` 读到 EOF 时触发流关闭流程；
- 远端流正常关闭且 `stdout` 刷写完毕后退出码为 `0`；`stdout` 写入失败返回退出码 `1`；建连/握手阶段失败返回 `5`/`6`。

### 7.5 信号与资源清理

- 收到 `SIGTERM`：关闭监听与数据面隧道、等待工作循环收尾后以退出码 **`0`** 退出；
- 收到 `SIGINT`：同上清理，以退出码 **`130`** 退出；
- 退出后不得残留监听端口、僵尸线程或未关闭文件描述符。

---

## 8. Zig 0.17.1 并发模型、构建系统与运行时约束

### 8.1 `std.Io` 并发模型

- 进程入口签名固定为 `pub fn main(init: std.process.Init) u8`；全局仅使用 `init.io`、`init.gpa`、`init.arena`、`init.environ_map`，标准流采用 `Io.File.Writer.initStreaming`（避免重定向追加写时偏移错乱）。
- 网络与 HTTP/WSS 升级通过 `std.Io.net` 与 `std.http.Client` 完成。
- **回调线程隔离**：`rtc.zig` 持有进程级静态 `Hub`（包含 `Io.Queue(Event)` 及 `active` / `closing` 原子状态）。`libdatachannel` 回调仅在 C allocator 堆上拷贝载荷并推入队列；调用 `Hub.shutdown` 后置 `closing=true`、关闭队列并等待 `active==0`，确保销毁 `Io` 前不再有回调访问 `Io`。
- **信号总线**：`interrupts.zig` 在 POSIX 下使用 self-pipe + 独立读取线程将 `SIGINT`/`SIGTERM` 转化为会话总线的 `.interrupt` 事件。

### 8.2 构建系统（`build.zig` 与 `build.zig.zon`）

- `build.zig.zon` 声明 `.minimum_zig_version = "0.17.1"`，按 lazy dependency 引入（M2 启用）：
  - `libdatachannel` `v0.24.6`
  - `libjuice`、`usrsctp`、`plog`、`mbedtls` `3.6.6`
- 构建选项（`b.option`）：
  - `-Dwebrtc=true|false`：控制是否链接 `libdatachannel` 栈。M1 阶段可传 `-Dwebrtc=false` 编译纯 Zig 零 C 依赖二进制；M2 起默认为 `true`；
  - `-Dsystem-libdatachannel=true|false`：链接系统动态库替代源码静态编译；
  - `-Dtest-filter=NAME`：按测试名称过滤单元测试；
  - `-Drelease-os=linux|macos|windows`：限定打包目标 OS。
- 构建步骤：
  - `zig build` / `zig build run`
  - `zig build test` / `zig build test-build`
  - `zig build release`：静态发布归档（首期重点验证 `x86_64-linux-musl`、`aarch64-linux-musl`，剥离调试符号并随附 `README.md`、`LICENSE`）。

### 8.3 Zig 0.17.1 运行时硬性约束

1. **线程栈大小**：在 Linux glibc 下，Zig `0.17.1` 为每个线程分配 256 KiB 静态 TLS 信号栈并计入线程栈空间；调用 `std.Thread.spawn` 时**不得指定小于 512 KiB 的 `.stack_size`**，一律使用默认配置 `.{}`（否则 `pthread_create` 触发 `EINVAL`）。
2. **禁止 `rtcCleanup()`**：`libdatachannel` 的 `rtcCleanup()` 会与其内部异步关闭线程死锁，进程退出时依赖 `Hub.shutdown` 与释放 peer/channel 句柄即可。
3. **Linux `termios` 结构错位（M3 适用）**：若实现 `terminal` 原始模式，Linux 平台必须使用 `std.os.linux.tcgetattr` / `tcsetattr`（`TCGETS`/`TCSETS`），禁止使用 `std.posix.tcgetattr`（Zig 0.17.1 `posix.termios` 为 44 字节而 glibc 为 60 字节，会在 `ReleaseSafe` 触发栈金丝雀崩溃）。
4. **`zig build test` 日志约束**：Zig 测试运行器将任何 `std.log.err` 输出判为测试失败；预期内的错误分支测试禁止触发 `std.log.err`。

---

## 9. 模块划分与边界

### 9.1 目录结构

```text
todeskcli/
├── build.zig
├── build.zig.zon
├── LICENSE                        # Apache-2.0
├── README.md
├── docs/
│   └── spec.md                    # 本规范
├── proto/                         # 从二进制提取的参考 .proto（local_proto / center / forward）
├── vendor/
│   └── mbedtls/                   # M2: mbedtls 用户配置头文件
├── tests/
│   └── vectors/                   # 脱敏的实机抓包与协议 Golden Vectors
└── src/
    ├── main.zig                   # 进程初始化、全局标志、短别名展开与命令分发
    ├── app.zig                    # 共享上下文（Io/Allocator/Env）、退出码与统一错误输出
    ├── config.zig                 # 配置路径解析、0600/0700 校验、原子写入
    ├── target.zig                 # DEVICE 解析与优先级匹配
    ├── output.zig                 # 表格对齐与 --json 序列化
    ├── interrupts.zig             # SIGINT/SIGTERM self-pipe 与 SIGPIPE 忽略
    ├── tty.zig                    # raw 模式、无回显密码读取、窗口尺寸与 ~. 脱离转义过滤器
    ├── crypto_ss.zig              # 纯 Zig SIP004 per-packet xchacha20-ietf-poly1305 AEAD
    ├── wire.zig                   # 纯 protobuf wire 编解码（varint / fixed / bytes），无 I/O
    ├── ipc.zig                    # 127.0.0.1:35600 连接、uint32_le 帧收发、心跳与响应复用
    ├── proto/
    │   ├── local.zig              # LocalClientToServer / LocalServerToClient / LocalAuthReq
    │   ├── device.zig             # 设备列表、别名与分组结构
    │   ├── portmap.zig            # 规则列表/变更/连接请求与 PortMappingConnectResult
    │   ├── terminal.zig           # AuthRequest/AuthResult/HostToClient/CmdPacket/CmdPty* 编解码
    │   └── forward.zig            # forward.proto 编解码（M2 中继回退）
    ├── ws.zig                     # RFC 6455 WebSocket 客户端（基于 std.http.Client）
    ├── erizo.zig                  # Engine.IO v3 / Socket.IO v2 与 Licode 事件机
    ├── c.h                        # b.addTranslateC 入口（libdatachannel C API）
    ├── rtc.zig                    # libdatachannel 绑定与静态 Hub（由 build_options.webrtc 门控）
    ├── relay.zig                  # forward.proto TCP 中继客户端（含 mtype=7/101/102）
    ├── cmd_session.zig            # ConnIdReq(0x801) 取票 → TCP 中继 → SIP004 鉴权与 CmdPacket 会话
    ├── transport.zig              # DataTransport 统一抽象（webrtc / relay）
    ├── session.zig                # 控制面取票 → 信令/传输建连 → VirtualChannel 握手 → 就绪路由
    ├── tools/
    │   └── portmap.zig            # portmap 多规则监听循环、退避重连与 proxy stdio 桥接引擎
    ├── e2e_test.zig               # 进程内 Fake IPC + 加密 Fake Relay E2E 测试
    └── cmd/
        ├── status.zig
        ├── server.zig
        ├── device.zig
        ├── portmap.zig
        ├── proxy.zig
        ├── terminal.zig           # 远程交互式终端（TTY raw + ~. 脱离 + SIP004 加密）
        ├── exec.zig               # 远程单次命令执行（x 别名，nonce 哨兵 + --json + 退出码透传）
        ├── file.zig               # 通过远程终端上传和下载单个文件
        └── debug.zig
```

### 9.2 模块边界与依赖约束

| 模块 | 职责 | 禁止行为（不做什么） |
| --- | --- | --- |
| `main.zig` | 全局参数、短别名归一化、分发 `cmd/*.run` | 不含具体子命令逻辑或协议细节 |
| `cmd/*.zig` | 参数解析、调用下层服务、输出表格或 JSON | 不直接读写 socket 或手写 wire bytes；命令间互不导入 |
| `app.zig` / `target.zig` / `config.zig` | 退出码映射、设备解析、本地配置 | 不触碰数据面传输 |
| `wire.zig` / `proto/*.zig` | 纯内存编解码 | **零 I/O**、零日志打印载荷 |
| `ipc.zig` | 控制面 framing、心跳与请求匹配 | 不解析业务语义（仅分发外层消息） |
| `ws.zig` / `erizo.zig` | WebSocket 与 `EIO=3` Socket.IO 状态机 | 不直接操作 `libdatachannel` 或本地监听端口 |
| `rtc.zig` | `libdatachannel` C API 与 `Hub` 队列封装 | 唯一允许 `@import("c")` 的模块；不在回调中执行业务逻辑 |
| `relay.zig` / `transport.zig` | `forward.proto` 中继与统一数据面抽象 | 不感知 `-L` 监听或命令行参数 |
| `session.zig` | 编排票据获取、传输建连、VirtualChannel 握手与重连状态 | 不直接解析 CLI 标志 |
| `tools/portmap.zig` | 本地 TCP 监听、流表、背压与 `stdin`/`stdout` 桥接 | 不直接发起控制面或信令握手 |

根模块（`main.zig`）的 `test` 块须显式引用全部子模块，防止 Zig 按需分析遗漏单元测试。

---

## 10. 测试策略与 Golden Vectors

- **离线可测性**：`zig build test` 全程离线运行，不依赖网络、真实 ToDesk 账号或本机运行中的 `ToDesk_Service`。
- **Golden Vectors（`tests/vectors/`）**：
  - 存放从本机 ToDesk `5.2.4.0` 提取并脱敏（剥离真实 token、`cer`、设备指纹）的二进制/JSON 向量；
  - 覆盖：varint 边界与长度校验、`LocalAuthReq` 字节序列、`LocalGetDeviceListReq` / 规则变更与连接响应帧、`PortMappingConnectResult`、`forward.proto` 帧、`EIO=3` Socket.IO 分包与附件帧、VirtualChannel 握手与端口转发数据帧。
- **单元测试**：
  - CLI 参数解析（`-L` 边界、短别名、退出码映射）、`DEVICE` 解析冲突/离线用例、配置权限 `0600` 拒绝用例；
  - WebSocket 帧掩码/分片/控制帧、Erizo `EIO=3` ping/pong 与事件解析、`wire.zig` 畸形输入防御（截断 varint、超长 length-delimited、越界嵌套）。
- **进程内 Loopback E2E（`src/e2e_test.zig`）**：
  - M1：启动进程内 Fake `ToDesk_Service` TCP 服务端，端到端测试 `status`、`device list`、`portmap list/add/rm` 与 `10027` 未登录退出码 `3`；
  - M2：在进程内串联 Fake `ToDesk_Service` + Fake `forward.proto` Relay + 本地 TCP echo server（及 `portmap list/add/rm`、`msg_id=224` `30043` 错误与缺失 `RULE_ID` 用例），完整测试 `portmap -L` 流转发与 `proxy` stdio EOF 收尾（见 `src/e2e_test.zig`）。
- **真机验收**：各里程碑真机验证步骤见 §12，仅在人工/本机有已登录 `ToDesk_Service` 时执行。

---

## 11. 远程终端（`terminal` / `exec` / `file`，M3）

### 11.1 准入门禁（Gate 3）

M3 **不预设必做**，仅在同时满足以下条件时启动：

1. M2（`portmap`）与 M2.5（`proxy`）已通过真机稳定性验收；
2. 对 `ToDesk` 二进制中 `[cmd][pty][client]`、`CmdRoomSession`、`CmdDcHandle` 实测后，确认其完全复用 M2 已打通的 `Erizo + DataChannel` 底座，且帧格式拆解与维护成本可控。

若 Gate 3 评估成本过高，则正式关闭 M3，`todeskcli` 对外将 **`portmap / proxy + ssh`** 作为远程终端与自动化命令执行的标准方案。

### 11.2 若通过 Gate 3 的约束边界

- **远程 CMD 认证与中继会话（已由 ToDesk `5.5.0.0` 实机与反汇编验证）**：
  - 控制面通过 `LocalClientToServer` `field 2`（`ConnIdReq { 1: 0x801, 2: target_id }`）取票，响应为 `field 26`（`msg_id=36`：`relay_host`, `relay_port`, `cer`），支持外部 9 位设备代码免绑定鉴权；
  - TCP 中继帧使用 `uint32_be(1 + body.len) + uint8(msg_type)`。消息类型包括 `1=Forward`、`6=ForwardFd`、`2=ForwardConnect`、`7=ForwardBreak`、`101=peer_data` 和 `102=peer_auth`。CMD 心跳的字段 `1` 填写 `ForwardFd` 分配给本端的连接 ID。
  - 对端负载采用 **SIP004 per-packet `xchacha20-ietf-poly1305`**：初始主密钥为 `EVP_BytesToKey_MD5(password ++ host_device_id)`（32B），每个密文包前附 32B 随机 `salt` 并通过 `HKDF-SHA1(master_key, salt, "ss-subkey")` 派生 32B 子密钥，以全零 24B nonce 加密；
  - CMD 认证请求（`mtype=102`）使用 `ForwardFd` 分配给本端的连接 ID。4 字节帧前缀按大端写入该 ID，`ClientToHost { 4: AuthRequest }` 的内层字段 `1` 填写该 ID 字节交换后的整数。对端返回 `HostToClient { 4: AuthResult }`，密码错误时可能回明文 `status=3`。认证成功且 `AuthResult.f12` 的 `session_key` 非空时，双方使用 `EVP_BytesToKey_MD5(session_key)` 派生后续通信密钥。
  - 数据帧（`mtype=101`）：默认不带 `4B peer_fd` 前缀（匹配 `CCMDClientConnection::processOutgoingMessage`；解码端兼容可选 `4B` 前缀），承载加密的 `ClientToHost { 27: CmdPacket }` / `HostToClient { 19: TextEvent, 27: CmdPacket }`。发送 `packet_type=0` 文本帧时按 proto3 规范省略默认值字段 `1`。`terminal` 在 `support_raw_terminal=true` 时进入 TTY raw 模式；在 `support_raw_terminal=false` 的经典 CMD 会话下保持规范行缓冲与本地回显，并支持 `~.` / `~?` / `~~` 行内脱离；`exec`（短别名 `x`）通过随机 hex nonce 哨兵（兼容 Windows `cmd.exe` `^` 转义与 POSIX `printf`）捕获输出与退出码，支持 `-t`/`--timeout`、`--raw` 及 `--json`（`{"device_id","command","exit_code","output"}`）。

### 11.3 文件传输（`file`）

- `file` 复用加密的 CMD 会话及 `exec` 的设备解析和密码选项。被控端须支持 ToDesk 终端并提供 Windows PowerShell。远程路径使用 UTF-8，最长 2048 字节。
- 上传每块最多 3 KiB，通过 PowerShell 命令参数发送，收到写入确认后再发下一块。下载按块接收数据，收到结束标记并核对字节数后才发布文件。
- 两个方向都先写临时文件。发布时如果目标已存在，命令报错。上传意外断开时，目标目录可能留有 `.todeskcli-*.part`。
- `-t` 或 `--timeout` 指定认证成功后的传输时限，默认 300 秒。

---

## 12. 里程碑、门禁与验收标准

| 里程碑 | 范围 | 退出 / 验收门禁 |
| --- | --- | --- |
| **M0** | 协议侦察与技术选型 | **已完成（2026-11-30）**：确认 `127.0.0.1:35600` 控制面、`uint32_le + protobuf` 帧格式、`libzrtc.so` No-Go、路线 B-WebRTC 可行性及 `forward.proto` 描述符位置 |
| **M0.5-PoC** | 解除核心协议门禁 | ① **Gate P1**：解开 `127.0.0.1:35600` 登录态绑定，使 `LocalGetDeviceListReq` 不再返回 `10027` 而返回真实设备列表；② **Gate P2**：拿到真实 `PortMappingConnectResult`，实测 `quic=false` 下 `libdatachannel`（或 `forward.proto` 中继）能否完成被控端数据通道握手；③ 固化第一批脱敏 Golden Vectors |
| **M1** | 控制面 MVP（`-Dwebrtc=false` 独立交付） | `zig build -Dwebrtc=false` 零 C/C++ 依赖编过；不启动官方 GUI 前提下，`todeskcli status`、`device list`、`portmap list/add/rm` 返回与官方客户端一致结果；`--json` 可被 `jq` 正确解析；M1 Loopback 测试全过 |
| **M2** | `portmap` 数据面隧道 | `zig build` 静态编译通过；对已登录同账号在线 Linux/Windows 被控端执行 `todeskcli portmap DEV -L 127.0.0.1:2222:127.0.0.1:22`，本机 `ssh -p 2222 user@127.0.0.1` 登录成功；传输大文件 SHA-256 一致；模拟断网 30 s 恢复后新 SSH 连接无需重启 CLI 即可成功；`Ctrl-C` / `SIGTERM` 退出无残留端口；E2E Loopback 测试全过 |
| **M2.5** | `proxy` 模式 | 在 `~/.ssh/config` 配置 `ProxyCommand todeskcli proxy DEV 127.0.0.1 22` 后可直接 `ssh <alias>` 交互登录与执行 `scp`；`stdin` EOF 与远端断连退出码符合 §3.2 |
| **M3** | 可选 `terminal` / `exec` | 仅在通过 **Gate 3** 后启动；交互 PTY、`Ctrl-C`、`~.` 脱离及 `exec --json` 退出码透传实机通过，否则按 §11.1 保持 `proxy + ssh` 标准路径 |
| **M4** | Linux 静态发布与 CI | `zig build release -Drelease-os=linux` 产出的 `x86_64-linux-musl` / `aarch64-linux-musl` 二进制无非系统动态库依赖（`ldd` 静态验证）；GitHub CI 自动执行 `zig fmt --check`、SPDX 头检查及离线 `zig build test` |

---

## 13. 未决问题与协议漂移日志（Open Questions & Drift Log）

| 编号 | 问题 / 风险 | 当前状态 | 解除方式与记录位置 |
| --- | --- | --- | --- |
| **Q1 (Gate P1)** | `127.0.0.1:35600` 登录态与 `field 153` 查询参数 | **已打通（macOS `5.5.0.0`）** | `127.0.0.1:35600` 无需额外登录绑定即可直接用 `field 170`/`124`；`field 153` 需传 `userid, cursor=0, team_id=-1, 0`；待带真实 `userid` 捕获一次 `msg_id=174` 固化 `GetDeviceListRes` 内部字段 |
| **Q2 (Gate P2)** | 实时 ABTest `"quic":1` 下被控端是否允许 `quic=false` 回退 SCTP DataChannel | **阻塞 M2 选型** | M0.5-PoC 用 `libdatachannel` 对真实 `licode_config` 建连实测；若被控端硬拒 SCTP，则 M2 主通路切换为 `forward.proto` TCP 中继 |
| **Q3** | `local_proto` 与 `center`（`LITE_RUNTIME`）各消息内部字段号尚未全部还原 | **部分已知** | 按命令优先级逐个反汇编 `_InternalParse` 并对照回环抓包，写入 `proto/*.proto` 与 `tests/vectors/` |
| **Q4** | VirtualChannel 帧头与 `PortMappingClientToHost` 字段布局 | **待提取** | 在 M0.5-PoC / M2 初期抓取本地 `ToDesk` GUI 端口映射内存/DataChannel 帧还原 |
| **Q5** | ToDesk 客户端版本升级导致字段号或 ABTest 协议漂移 | **长期风险** | 保留符号/描述符提取脚本在 `scripts/`（不入敏感数据），随官方版本升级核对并更新本节漂移表 |
| **Q6** | macOS / Windows 本机 `ToDesk_Service` IPC 端口与帧格式一致性 | **macOS `5.5.0.0` 已验证；Windows 未测** | 已在 macOS `5.5.0.0` 实测打通 `127.0.0.1:35600`（`LocalAuthReq` / `LocalAuthRsp` / `LocalCenterMessageNotify`）；Windows 仍待实测 |

### 协议漂移记录

| 日期 | ToDesk 基线版本 | 变更内容 |
| --- | --- | --- |
| 2026-11-30 | `5.2.4.0`（Linux） | 建立基线：确认 `127.0.0.1:35600` 帧格式与 `LocalClientToServer` 外层字段 `1/5/153/170/171/172`；确认 `/tmp/todeskipc` 为 Mojo IPC；确认 `libzrtc.so` 为 `libc++` ABI；确认 `forward.proto` 偏移 `0x35eaa62` 与 `EIO=3` Socket.IO |
| 2026-12-07 | `5.5.0.0`（macOS） | 实测确认 macOS 同样监听 `127.0.0.1:35600`；握手新增第 4 帧空推送 `field 10`；确认 `LocalServerToClient` `field 1`（`LocalAuthRsp`→`CenterConnStatus`→`field 3` 为本机 `device_id`）及 `field 26`（`LocalCenterMessageNotify`: `1=msg_id, 2=sub_type, 3=payload, 4=flag`） |
| 2026-12-07 | `5.5.0.0` → `5.4.1.0` | 实机验证 `ConnIdReq(0x801)` → TCP 中继 `ForwardConnect` → SIP004 per-packet `xchacha20-ietf-poly1305` `AuthRequest`/`AuthResult`（`mtype=102`, `f12` 128B `session_key` 重置密钥，`status=3` 明文拒绝）；明确 `AuthResult` 字段 `f3=host_name, f4=host_version, f6=host_os` |
| 2026-12-08 | `5.5.0.0`（macOS） | 实测确认 `msg_id=224` 使用子信封 `{ 1: sub_op, 2: inner }`（`20`=连接票据或 Center 错误如 `30043` 同账号限制、`50001` 限流；`20041`=`PortMappingRuleListRes` 仅读 `field 5` 规则；`20042`=规则变更结果）及 `field 172` 须携带 `userid`；确认 `mtype=101` 默认无 `4B` 前缀且 `CmdPacket` proto3 默认 `packet_type=0` 省略 |
| 2026-12-09 | `5.2.4.0`（Linux） | 反汇编确认 `ToDesk_Service` 的 `CNetService::SetLocalClient` 对 `USER_SERVICE(2)` 仅保留单槽位（接入会断开 `ToDesk` GUI 触发重连弹窗）；CLI 对已传密码的 9 位直连设备码跳过多余的 `LocalGetDeviceListReq` IPC 查询 |
| 2026-12-09 | `5.5.0.0`（macOS） | 反汇编与实测确认 `center.AddMachine` `field 17` 为同账号登录标记（`same_account`，写入 `DeviceAttribute+0xe4`）；`LocalPortMappingConnectReq`（`field 170`）仅含 `field 1=dest_id` 与 `field 2=int32` |
