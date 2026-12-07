// SPDX-License-Identifier: Apache-2.0
//! `todeskcli terminal DEVICE [SESSION_ID]` (spec §3.4, §11):
//! Validates PTY options, resolves target device via 127.0.0.1:35600, reads terminal size,
//! and gates interactive `CmdRoomSession` execution on M2/M3 DataChannel readiness.
const std = @import("std");
const build_options = @import("build_options");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const target = @import("../target.zig");
const tty = @import("../tty.zig");
const local = @import("../proto/local.zig");
const proto_device = @import("../proto/device.zig");
const proto_term = @import("../proto/terminal.zig");

const usage_text =
    \\Usage: todeskcli terminal DEVICE [SESSION_ID] [OPTIONS]
    \\
    \\Options:
    \\  -l, --list           List remote PTY sessions on DEVICE
    \\  -k, --kill ID        Destroy remote PTY session ID
    \\  -j, --json           Output JSON (only with --list)
    \\  -e CHAR|none         Escape character for detach (default '~')
    \\  --shell TYPE         Shell type: auto, cmd, powershell, wsl, git_bash (default auto)
    \\  --user USER_ID       Override numeric account user ID
    \\  --team TEAM_ID       Override team ID (default 0)
    \\  -h, --help           Print this help
    \\
;

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    var device_query: ?[]const u8 = null;
    var session_id: ?[]const u8 = null;
    var list_mode = false;
    var kill_id: ?[]const u8 = null;
    var json_out = false;
    var escape: ?u8 = '~';
    var shell: proto_term.PtyShellType = .auto;
    var cli_user: ?[]const u8 = null;
    var team_id: i32 = 0;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (isFlag(a, "--list", "-l")) {
            list_mode = true;
        } else if (isFlag(a, "--json", "-j")) {
            json_out = true;
        } else if (isFlag(a, "--kill", "-k")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
            if (args[i].len == 0) return app.fail(.usage, "invalid session id: empty", .{});
            kill_id = args[i];
        } else if (eql(a, "-e")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after -e", .{});
            const v = args[i];
            if (eql(v, "none")) {
                escape = null;
            } else if (v.len == 1 and v[0] >= 0x21 and v[0] <= 0x7e) {
                escape = v[0];
            } else {
                return app.fail(.usage, "-e takes one printable ASCII character or `none`", .{});
            }
        } else if (eql(a, "--shell")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --shell", .{});
            shell = proto_term.PtyShellType.parse(args[i]) orelse {
                return app.fail(.usage, "invalid shell type (expected auto|cmd|powershell|wsl|git_bash): {s}", .{args[i]});
            };
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (eql(a, "--team")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --team", .{});
            team_id = std.fmt.parseInt(i32, args[i], 10) catch {
                return app.fail(.usage, "invalid numeric team id: {s}", .{args[i]});
            };
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for terminal: {s}", .{a});
        } else if (device_query == null) {
            device_query = a;
        } else if (session_id == null) {
            if (a.len == 0) return app.fail(.usage, "invalid session id: empty", .{});
            session_id = a;
        } else {
            return app.fail(.usage, "unexpected argument for terminal: {s}", .{a});
        }
    }

    const query = device_query orelse {
        return app.fail(.usage, "terminal requires a DEVICE\n{s}", .{usage_text});
    };
    const mode_count = @as(u8, @intFromBool(list_mode)) +
        @as(u8, @intFromBool(kill_id != null)) +
        @as(u8, @intFromBool(session_id != null));
    if (mode_count > 1) {
        return app.fail(.usage, "use only one of SESSION_ID, --list, or --kill", .{});
    }
    if (json_out and !list_mode) {
        return app.fail(.usage, "--json is only supported with --list", .{});
    }

    const cfg = try app.loadConfigBestEffort();
    const initial_uid_str = cli_user orelse app.resolveUserId(cfg, "");
    if (initial_uid_str.len == 0) {
        return app.fail(
            .usage,
            "terminal requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json",
            .{},
        );
    }
    const initial_uid = std.fmt.parseInt(u64, initial_uid_str, 10) catch {
        return app.fail(.usage, "invalid numeric user id: {s}", .{initial_uid_str});
    };

    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    const auth_info = try client.handshakeAuth(app.arena);
    const resolved_uid_str = if (cli_user != null or app.userId(cfg).len != 0)
        initial_uid_str
    else
        app.resolveUserId(cfg, auth_info.device_id);
    const uid = if (resolved_uid_str.len != 0)
        std.fmt.parseInt(u64, resolved_uid_str, 10) catch initial_uid
    else
        initial_uid;

    const req = try proto_device.encodeGetDeviceListReq(app.gpa, uid, 0, team_id, 0);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return app.fail(.connect, "failed reading device list response: {t}", .{err});
    };
    defer app.gpa.free(resp);

    const devices = proto_device.parseDeviceListResp(app.arena, resp) catch |err| switch (err) {
        error.NotSignedIn => {
            return app.fail(
                .not_signed_in,
                "Center rejected request with code {d} (not signed in or mismatched user_id={d})",
                .{ local.center_code.not_signed_in, uid },
            );
        },
        error.RemoteError => {
            if (local.parseErrorResp(resp)) |e| {
                return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
            }
            return app.fail(.remote, "remote error", .{});
        },
        else => return app.fail(.other, "cannot parse device list response: {t}", .{err}),
    };

    const resolved = try target.resolveDevice(app.arena, devices, cfg.aliases, query);
    const dev = switch (resolved) {
        .not_found => return app.fail(.no_device, "device not found: {s}", .{query}),
        .offline => |d| return app.fail(.no_device, "device is offline: {s} ({s})", .{
            d.id,
            if (d.alias.len != 0) d.alias else "-",
        }),
        .ambiguous => |cands| {
            try app.err.print("ambiguous device '{s}'; candidates:\n", .{query});
            for (cands) |c| {
                try app.err.print("  {s}\t{s}\t{s}\n", .{
                    c.id,
                    if (c.alias.len != 0) c.alias else "-",
                    if (c.online) "online" else "offline",
                });
            }
            return .usage;
        },
        .matched => |d| d,
    };

    const mode_str: []const u8 = if (list_mode)
        "list"
    else if (kill_id != null)
        "kill"
    else if (session_id != null)
        "attach"
    else
        "new";
    const sz = tty.size();
    const esc_str: []const u8 = if (escape) |c| &.{c} else "none";
    return app.fail(
        .other,
        "target device {s} ({s}) is online (mode={s}, shell={s}, esc={s}, tty={d}x{d}); remote PTY DataChannel (CmdRoomSession) is pending M2/M3 Gate 3 (webrtc={s})",
        .{
            dev.id,
            if (dev.alias.len != 0) dev.alias else "-",
            mode_str,
            shell.name(),
            esc_str,
            sz[0],
            sz[1],
            if (build_options.webrtc) "enabled" else "disabled",
        },
    );
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "terminal validates CLI flags, help, escape, shell, and mode conflicts" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();

    var out_w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out_w.deinit();
    var err_w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer err_w.deinit();

    var app: App = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .arena = arena_state.allocator(),
        .env = &env,
        .out = &out_w.writer,
        .err = &err_w.writer,
    };

    try testing.expectEqual(Exit.ok, try run(&app, &.{"--help"}));
    try testing.expect(std.mem.indexOf(u8, out_w.written(), "todeskcli terminal") != null);

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{}));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--json" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--list", "--kill", "s1" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "-e", "too-long" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--shell", "bogus" }));
}
