// SPDX-License-Identifier: Apache-2.0
//! `todeskcli device list [--user USER_ID] [--json]` (spec §3.4, §5.4).
const std = @import("std");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const output = @import("../output.zig");
const proto_device = @import("../proto/device.zig");
const local = @import("../proto/local.zig");

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len == 0 or !(eql(args[0], "list") or eql(args[0], "ls"))) {
        return app.fail(.usage, "usage: todeskcli device list [--user USER_ID] [--team TEAM_ID] [--json]", .{});
    }
    var json_out = false;
    var cli_user: ?[]const u8 = null;
    var team_id: i32 = 0;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--json", "-j")) {
            json_out = true;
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
        } else {
            return app.fail(.usage, "unknown option for device list: {s}", .{a});
        }
    }

    const cfg = try app.loadConfigBestEffort();
    const initial_uid_str = cli_user orelse app.resolveUserId(cfg, "");
    if (initial_uid_str.len == 0) {
        return app.fail(
            .usage,
            "device list requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json",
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

    if (json_out) {
        try output.writeJson(app.out, devices);
    } else {
        try output.writeRow(app.out, &.{ "ID", "ALIAS", "ONLINE", "GROUP" });
        for (devices) |d| {
            try output.writeRow(app.out, &.{
                d.id,
                if (d.alias.len != 0) d.alias else "-",
                if (d.online) "online" else "offline",
                if (d.group.len != 0) d.group else "-",
            });
        }
    }
    return .ok;
}
