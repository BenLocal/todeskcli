// SPDX-License-Identifier: Apache-2.0
//! Process initialization, global options, fixed aliases, and command dispatch (spec §3, §8, §9).
const std = @import("std");
const build_options = @import("build_options");
const Io = std.Io;
const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const interrupts = @import("interrupts.zig");

const cmd_status = @import("cmd/status.zig");
const cmd_server = @import("cmd/server.zig");
const cmd_device = @import("cmd/device.zig");
const cmd_portmap = @import("cmd/portmap.zig");
const cmd_proxy = @import("cmd/proxy.zig");
const cmd_terminal = @import("cmd/terminal.zig");
const cmd_exec = @import("cmd/exec.zig");
const cmd_file = @import("cmd/file.zig");
const cmd_debug = @import("cmd/debug.zig");

pub const std_options: std.Options = .{ .log_level = .debug, .logFn = logFn };

fn logFn(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    if (@backingInt(level) > @backingInt(app_mod.log_level)) return;
    std.log.defaultLog(level, scope, format, args);
}

const usage_text =
    \\Usage: todeskcli [-v|-vv] COMMAND [ARGS]
    \\
    \\Commands:
    \\  status [--json]                         Check ToDesk_Service IPC and login state
    \\  server <start|stop|restart|status> [OPTIONS]
    \\                                          Control local ToDesk_Service daemon (launchd/systemd/sc)
    \\  device list [--user USER_ID] [--json]   List devices under the current account
    \\  portmap list [DEVICE] [--user USER_ID] [--json]
    \\                                          List port-mapping rules
    \\  portmap add DEVICE -L [BIND:]LPORT:HOST:RPORT [--name NAME] [--proto tcp|udp]
    \\                                          Create a port-mapping rule
    \\  portmap rm DEVICE RULE_ID               Remove a port-mapping rule
    \\  portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect]
    \\                                          Start a stored rule tunnel (M2)
    \\  portmap DEVICE -L [BIND:]LPORT:HOST:RPORT [-L ...] [--no-reconnect]
    \\                                          Start direct port-mapping tunnel (M2)
    \\  proxy DEVICE HOST PORT                  Bridge stdin/stdout to HOST:PORT (SSH ProxyCommand, M2.5)
    \\  terminal DEVICE [SESSION_ID] [-p PASS|--password-stdin] [-l|--list] [-k|--kill ID] [-e CHAR|none] [--shell TYPE]
    \\                                          Open remote interactive PTY shell (supports 9-digit code + password)
    \\  exec DEVICE [OPTIONS] [--] COMMAND...   Run a non-interactive remote command and return output/exit code
    \\  file <upload|download> DEVICE SOURCE DEST [OPTIONS]
    \\                                          Transfer a file to or from a Windows device
    \\  debug ipc-probe [--frames N] [--get-devices] [--user USER_ID] [--connect DEST_ID] [--send FIELD:HEX] [--show-values]
    \\                                          Inspect 127.0.0.1:35600 wire framing (Gate P1/P2)
    \\
    \\Short forms:
    \\  srv / service = server, dev = device, ls = list, pm = portmap, px = proxy, term = terminal, x = exec
    \\  -j = --json, -n = --no-reconnect
    \\
    \\Options:
    \\  -v, -vv      More logging (info, debug) on stderr
    \\  --version    Print version
    \\  -h, --help   Print this help
    \\
    \\Environment: TODESKCLI_CONFIG, TODESKCLI_IPC_ADDR (default 127.0.0.1:35600),
    \\  TODESKCLI_USER_ID, TODESKCLI_PASSWORD, TODESKCLI_SERVICE_NAME,
    \\  TODESKCLI_USE_PROXY=1, TODESKCLI_TRANSPORT (auto|webrtc|relay)
    \\
;

pub fn main(init: std.process.Init) u8 {
    interrupts.ignoreBrokenPipe();
    var out_buf: [4096]u8 = undefined;
    var err_buf: [1024]u8 = undefined;
    var out_w: Io.File.Writer = .initStreaming(.stdout(), init.io, &out_buf);
    var err_w: Io.File.Writer = .initStreaming(.stderr(), init.io, &err_buf);
    var app: App = .{
        .io = init.io,
        .gpa = init.gpa,
        .arena = init.arena.allocator(),
        .env = init.environ_map,
        .out = &out_w.interface,
        .err = &err_w.interface,
    };
    const args = init.minimal.args.toSlice(app.arena) catch return @backingInt(Exit.other);
    var code = run(&app, args[1..]);
    app.out.flush() catch {
        code = app.fail(.other, "cannot write stdout", .{});
    };
    if (out_w.err) |err| code = app.fail(.other, "cannot write stdout: {t}", .{err});
    app.err.flush() catch {};
    return @backingInt(code);
}

pub fn run(app: *App, all_args: []const [:0]const u8) Exit {
    var args = all_args;
    while (args.len != 0 and args[0].len > 1 and args[0][0] == '-') : (args = args[1..]) {
        const a = args[0];
        if (eql(a, "-v")) {
            app_mod.log_level = .info;
        } else if (eql(a, "-vv")) {
            app_mod.log_level = .debug;
        } else if (eql(a, "--version")) {
            app.out.print("todeskcli {s}\n", .{build_options.version}) catch {};
            return .ok;
        } else if (isFlag(a, "--help", "-h")) {
            app.out.writeAll(usage_text) catch {};
            return .ok;
        } else {
            return app.fail(.usage, "unknown option: {s}\n{s}", .{ a, usage_text });
        }
    }

    if (args.len == 0) {
        app.err.writeAll(usage_text) catch {};
        return .usage;
    }

    const cmd = args[0];
    const rest = args[1..];
    const res = if (eql(cmd, "status"))
        cmd_status.run(app, rest)
    else if (eql(cmd, "server") or eql(cmd, "srv") or eql(cmd, "service"))
        cmd_server.run(app, rest)
    else if (eql(cmd, "device") or eql(cmd, "dev"))
        cmd_device.run(app, rest)
    else if (eql(cmd, "portmap") or eql(cmd, "pm"))
        cmd_portmap.run(app, rest)
    else if (eql(cmd, "proxy") or eql(cmd, "px"))
        cmd_proxy.run(app, rest)
    else if (eql(cmd, "terminal") or eql(cmd, "term"))
        cmd_terminal.run(app, rest)
    else if (eql(cmd, "exec") or eql(cmd, "x"))
        cmd_exec.run(app, rest)
    else if (eql(cmd, "file"))
        cmd_file.run(app, rest)
    else if (eql(cmd, "debug"))
        cmd_debug.run(app, rest)
    else
        return app.fail(.usage, "unknown command: {s}\n{s}", .{ cmd, usage_text });

    return res catch |err| app.errorExit(err);
}

// --- Tests ------------------------------------------------------------------------------------

test {
    _ = @import("wire.zig");
    _ = @import("proto/local.zig");
    _ = @import("proto/device.zig");
    _ = @import("proto/portmap.zig");
    _ = @import("proto/terminal.zig");
    _ = @import("proto/forward.zig");
    _ = @import("ipc.zig");
    _ = @import("config.zig");
    _ = @import("target.zig");
    _ = @import("output.zig");
    _ = @import("app.zig");
    _ = @import("interrupts.zig");
    _ = @import("tty.zig");
    _ = @import("crypto_ss.zig");
    _ = @import("relay.zig");
    _ = @import("transport.zig");
    _ = @import("cmd_session.zig");
    _ = @import("tools/portmap.zig");
    _ = @import("cmd/status.zig");
    _ = @import("cmd/server.zig");
    _ = @import("cmd/device.zig");
    _ = @import("cmd/portmap.zig");
    _ = @import("cmd/proxy.zig");
    _ = @import("cmd/terminal.zig");
    _ = @import("cmd/exec.zig");
    _ = @import("cmd/file.zig");
    _ = @import("cmd/debug.zig");
    _ = @import("e2e_test.zig");
    _ = @import("prop_test.zig");
    _ = @import("invariants_test.zig");
}
