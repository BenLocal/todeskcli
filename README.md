# todeskcli

用 Zig 编写的非官方 ToDesk 命令行工具。在终端里查看账号设备、打开远程终端、执行命令、传文件和转发端口。工具连接本机的 `ToDesk_Service`，复用 ToDesk 登录状态。

## 构建和安装

需要 Zig 0.17.1。本机先安装并启动 ToDesk，查询账号设备时请先在 ToDesk 客户端登录。

```sh
git clone https://github.com/BenLocal/todeskcli.git
cd todeskcli
zig build
./zig-out/bin/todeskcli --help
```

在 Linux 或 macOS 上，可以将二进制文件放到已加入 `PATH` 的目录。下面的示例使用 `~/.local/bin`。

```sh
mkdir -p ~/.local/bin
install -m 755 ./zig-out/bin/todeskcli ~/.local/bin/todeskcli
```

## 查询设备

```sh
todeskcli status --json
todeskcli device list --json
```

`status` 检查本机服务是否可达，`device list` 查询当前账号下的设备（包含是否在线及是否登录同一账号 `same_account`）。后面的示例使用 `123456789` 作为设备码。也可以用账号设备列表中的别名。账号未自动识别时，给 `device list` 加上 `--user USER_ID`。

## 打开终端和执行命令

被控端需要启用 ToDesk 远程终端。交互会话中，在新行输入 `~.` 退出。

```sh
todeskcli terminal 123456789
todeskcli exec 123456789 --timeout 30 --json -- whoami
```

`exec --json` 返回命令输出和退出码。需要通过脚本提供设备密码时，`terminal`、`exec` 和 `file` 都支持从标准输入读取一行密码（`--password-stdin`）。

## 上传和下载文件

`file` 通过 ToDesk 远程终端传输单个文件。Windows 被控端须能运行 Windows PowerShell。目标路径要包含文件名，已存在的文件会保留。

```sh
todeskcli file upload 123456789 ./report.zip 'C:\Users\Public\report.zip'
todeskcli file download 123456789 'C:\Users\Public\report.zip' ./report-copy.zip
```

`--timeout SECS` 可调整认证成功后的传输时限，默认 300 秒。上传按 3 KiB 分块确认，大文件可能较慢。

## 端口转发

在支持端口映射的 ToDesk 环境中，被控端需登录同一个 ToDesk 账号（`device list` 中 `same_account` 为 `yes` / `true`）。下面的命令把本机 `127.0.0.1:2222` 转发到远端设备的 `127.0.0.1:22`。远端需运行 SSH 服务。保持转发命令运行，再打开另一个终端连接。

```sh
todeskcli portmap 123456789 -L 127.0.0.1:2222:127.0.0.1:22
```

```sh
ssh -p 2222 user@127.0.0.1
```

`portmap list`、`add`、`rm` 和 `up` 用于管理和启动保存的规则。`proxy DEVICE HOST PORT` 可用作 SSH 的 `ProxyCommand`。

## 兼容性

- 在 Linux ToDesk 5.2.4.0 上已验证设备查询和连接 Windows ToDesk 5.4.1.0 的交互终端。
- 同一 Linux 主控端未能建立端口映射隧道。见 [已知问题](docs/known-issues.md)。
- 文件上传和下载已通过离线端到端测试，Windows 真机传输待验证。

## 开发

```sh
zig build test --summary all
```

查看[配置和命令规范](docs/spec.md)及 [Agent Skill](skills/todeskcli/SKILL.md)。项目使用 [Apache-2.0 许可证](LICENSE)。
