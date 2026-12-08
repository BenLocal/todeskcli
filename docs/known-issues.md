# 已知问题

## TODO Linux 主控端的 ToDesk 端口映射无法建立隧道

2026-12-08 实测，Ubuntu 上的 ToDesk 5.2.4.0 能列出同账号在线的 Windows 设备。运行 `todeskcli portmap list` 或 `todeskcli portmap DEVICE -L ...` 时，本机 `ToDesk_Service` 约两秒后关闭连接，CLI 没收到对应的规则响应或中继票据。临时转发没有开始监听。

此前偶发的“缺少 TCP 中继地址”是 CLI 把无关通知误当成了票据。过滤通知后，真机仍然返回 `EndOfStream`。本地模拟服务的转发测试通过。ToDesk 官方将端口映射的支持范围列为 Windows 和 macOS。 [ToDesk 端口映射指南](https://www.todesk.com/helpcenter/solo-485.html)

- [ ] 确认可用版本发起转发时怎样获取票据，以及 Linux 主控端是否有可用的入口。
- [ ] 用同账号在线设备验证 Linux 主控端收到正确的回复，并通过绑定在 `127.0.0.1` 的临时端口收发真实数据。
