---
name: todeskcli
description: Use the local todeskcli command to check ToDesk, list account devices, run a remote command, open an interactive terminal, or forward a port through a ToDesk device. Use when the user names ToDesk or todeskcli for one of these tasks, including 设备列表, 远程终端, and 端口转发.
---

# ToDesk CLI

Run `todeskcli` on the machine with the local ToDesk client and service. Check `todeskcli --version` to confirm the binary is installed. Run `todeskcli status --json` for service diagnostics, or `todeskcli device ls --json` to verify that the service can actually return account devices. For a particular device, use its 9-digit device code when available. Resolve an alias against the device list and confirm the target if multiple devices match.

## Remote commands and terminal

- For a single command, run `todeskcli exec DEVICE --timeout 30 --json -- 'COMMAND'`. Substitute a command for the remote shell. Check the command output and exit code before reporting success.
- For an interactive shell, run `todeskcli terminal DEVICE` in a PTY. If ToDesk asks for a device password, enter it at the hidden prompt or pass it through `--password-stdin` using the caller's secret input. Keep passwords out of command arguments, logs, and responses.
- Verify an interactive connection with the expected reply to a command such as `echo TODESKCLI_OK`. The `connected` line confirms authentication. For a session you opened, detach by sending `~.` at the start of a new line. Press Enter first when using a line-buffered shell.
- If account device lookup returns Center code `10027`, use the 9-digit device code and the device password. For operations that need account access, check the official client's sign-in state and use `--user USER_ID` if automatic discovery picked the wrong account.

## Port forwarding

- Start a temporary TCP mapping with `todeskcli portmap DEVICE -L 127.0.0.1:15432:REMOTE_HOST:REMOTE_PORT --no-reconnect`. Replace the device, remote host and port with the user's destination and choose a free local port. `REMOTE_HOST` is resolved from the remote device's side. Use `127.0.0.1` there for a service running on the remote device itself.
- Port forwarding requires the remote device to be signed into the same ToDesk account (`same_account: true` in `todeskcli device ls --json`, decoded from `center.AddMachine` `field 17`). Otherwise Center rejects ticket requests with error `30043`.
- Keep the command running while using the forwarded port. Verify it with a request to the intended application through the local port, then stop the process when the temporary mapping is no longer needed.
- Use `todeskcli portmap list DEVICE --json` to inspect saved rules. Use `todeskcli portmap --help` for `add`, `rm`, and `up` when the user requests a saved rule. Use `todeskcli proxy DEVICE HOST PORT` for a stdio bridge such as SSH `ProxyCommand`. Keep proxy stdout connected to the calling program.
- If `portmap` returns `failed reading portmap connect ticket: EndOfStream`, the local service closed the connection before returning a relay ticket. Check the service and account with the commands above. Report a tunnel as working only after the destination responds through it.

From the source checkout, `zig build -Dtest-filter=portmap test --summary all` tests rule management, relay forwarding, and stdio proxying with local fixtures. On Linux ToDesk 5.2.4.0, device listing worked, while the service closed both rule-list and relay-ticket requests before sending a matching reply. ToDesk documents port mapping for macOS and Windows on the same account. [ToDesk port mapping guide](https://www.todesk.com/helpcenter/solo-485.html)
