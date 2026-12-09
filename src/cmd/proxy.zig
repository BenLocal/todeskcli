// SPDX-License-Identifier: Apache-2.0
//! `todeskcli proxy DEVICE HOST PORT [--user USER_ID]` (spec §3.4, §7.4).
const std = @import("std");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const target = @import("../target.zig");
const tools_portmap = @import("../tools/portmap.zig");

const usage_text =
    \\Usage: todeskcli proxy DEVICE HOST PORT [--user USER_ID]
    \\
    \\Bridge stdin/stdout to HOST:PORT through DEVICE (for SSH ProxyCommand).
    \\
;

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    var cli_user: ?[]const u8 = null;
    var pos: [3][]const u8 = undefined;
    var pos_n: usize = 0;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for proxy: {s}", .{a});
        } else if (pos_n < 3) {
            pos[pos_n] = a;
            pos_n += 1;
        } else {
            return app.fail(.usage, "unexpected argument for proxy: {s}", .{a});
        }
    }

    if (pos_n != 3) {
        return app.fail(.usage, "usage: todeskcli proxy DEVICE HOST PORT [--user USER_ID]", .{});
    }
    const raw_dev = pos[0];
    const host = pos[1];
    if (host.len == 0 or std.mem.indexOfAny(u8, host, " \t\r\n") != null) {
        return app.fail(.usage, "invalid target host: {s}", .{host});
    }
    const port = std.fmt.parseInt(u16, pos[2], 10) catch {
        return app.fail(.usage, "invalid target port: {s}", .{pos[2]});
    };
    if (port == 0) return app.fail(.usage, "target port must be 1..65535", .{});

    const cfg = try app.loadConfigBestEffort();
    const backend = switch (tools_portmap.resolveBackend(app, cfg.transport)) {
        .ok => |b| b,
        .exit => |code| return code,
    };
    const addr = app.ipcAddr(cfg);
    const norm = try target.normalizeDeviceQuery(app.arena, raw_dev);

    const target_id = if (target.isDirectDeviceCode(norm))
        norm
    else blk: {
        var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
            return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
        };
        defer client.close();
        const auth_info = try client.handshakeAuth(app.arena);
        const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
        break :blk switch (try target.resolveAccountDeviceId(app, cfg, &client, user_id, raw_dev, false)) {
            .ok => |id| id,
            .exit => |code| return code,
        };
    };

    return tools_portmap.runProxy(app, addr, target_id, host, port, backend);
}
