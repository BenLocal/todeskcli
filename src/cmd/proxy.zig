// SPDX-License-Identifier: Apache-2.0
//! `todeskcli proxy DEVICE HOST PORT [--user USER_ID]` (spec §3.4, §7.4).
const std = @import("std");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const cmd_session = @import("../cmd_session.zig");
const ipc = @import("../ipc.zig");
const local = @import("../proto/local.zig");
const proto_device = @import("../proto/device.zig");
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
    const backend = try tools_portmap.resolveBackend(app, cfg.transport);
    const addr = app.ipcAddr(cfg);
    const norm = try cmd_session.normalizeDeviceQuery(app.arena, raw_dev);

    const target_id = if (cmd_session.isDirectDeviceCode(norm))
        norm
    else blk: {
        for (cfg.aliases) |al| {
            if (std.ascii.eqlIgnoreCase(al.name, norm)) {
                const mapped = try cmd_session.normalizeDeviceQuery(app.arena, al.device_id);
                if (cmd_session.isDirectDeviceCode(mapped)) break :blk mapped;
            }
        }
        var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
            return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
        };
        defer client.close();
        const auth_info = try client.handshakeAuth(app.arena);
        const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
        if (user_id.len == 0) {
            return app.fail(.usage, "resolving device alias '{s}' requires --user USER_ID or a 9-digit device code", .{raw_dev});
        }
        const uid = std.fmt.parseInt(u64, user_id, 10) catch {
            return app.fail(.usage, "invalid numeric user id: {s}", .{user_id});
        };
        const req = try proto_device.encodeGetDeviceListReq(app.gpa, uid, 0, 0, 0);
        defer app.gpa.free(req);
        try client.sendFrame(req);
        const resp = client.recvCenterNotify() catch |err| {
            return app.fail(.connect, "failed reading device list response: {t}", .{err});
        };
        defer app.gpa.free(resp);
        const devices = proto_device.parseDeviceListResp(app.arena, resp) catch |err| switch (err) {
            error.NotSignedIn => return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{local.center_code.not_signed_in}),
            error.RemoteError => {
                if (local.parseErrorResp(resp)) |e| return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
                return app.fail(.remote, "remote error", .{});
            },
            else => return app.fail(.other, "cannot parse device list response: {t}", .{err}),
        };
        break :blk switch (try target.resolveDevice(app.arena, devices, cfg.aliases, norm)) {
            .not_found => return app.fail(.no_device, "device not found: {s}", .{raw_dev}),
            .offline => |d| return app.fail(.no_device, "device is offline: {s} ({s})", .{ d.id, if (d.alias.len != 0) d.alias else "-" }),
            .ambiguous => return app.fail(.usage, "ambiguous device '{s}'", .{raw_dev}),
            .matched => |d| d.id,
        };
    };

    return tools_portmap.runProxy(app, addr, target_id, host, port, backend);
}
