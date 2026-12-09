// SPDX-License-Identifier: Apache-2.0
//! `todeskcli status [--json]` (spec §3.4, §5.2).
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const output = @import("../output.zig");
const local = @import("../proto/local.zig");
const portmap = @import("../proto/portmap.zig");

pub const StatusInfo = struct {
    service_reachable: bool,
    ipc_addr: []const u8,
    logged_in: bool,
    device_id: []const u8,
    user_id: []const u8,
    account_name: []const u8,
};

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    var json_out = false;
    for (args) |a| {
        if (isFlag(a, "--json", "-j")) {
            json_out = true;
        } else {
            return app.fail(.usage, "unknown option for status: {s}", .{a});
        }
    }

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    const configured_uid = app.userId(cfg);

    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        const info: StatusInfo = .{
            .service_reachable = false,
            .ipc_addr = addr,
            .logged_in = false,
            .device_id = "",
            .user_id = configured_uid,
            .account_name = "",
        };
        if (json_out) {
            try output.writeJson(app.out, info);
        } else {
            try app.err.print("cannot reach ToDesk_Service at {s}: {t}\n", .{ addr, err });
        }
        return .connect;
    };
    defer client.close();

    const auth_info = try client.handshakeAuth(app.arena);
    const resolved_uid = app.resolveUserId(cfg, auth_info.device_id);

    // Probe Center login state without needing userid: send LocalPortMappingConnectReq (field 170)
    // targeting our own device_id. A signed-in daemon returns msg_id=224 ("连接对象不能是自己");
    // an unsigned-in daemon returns code=10027 ("请先登陆").
    var logged_in = false;
    if (auth_info.device_id.len != 0) {
        const req = try portmap.encodeConnectReq(app.gpa, auth_info.device_id);
        defer app.gpa.free(req);
        try client.sendFrame(req);

        if (client.recvCenterNotify()) |resp| {
            defer app.gpa.free(resp);
            if (local.parseErrorResp(resp)) |e| {
                logged_in = (e.code != local.center_code.not_signed_in);
            } else if (local.parseCenterNotify(resp)) |notify| {
                if (notify.msg_id == local.center_msg.port_mapping_connect_resp) {
                    if (portmap.parseInnerError(notify.payload)) |ie| {
                        logged_in = (ie.code != local.center_code.not_signed_in);
                    } else {
                        logged_in = true;
                    }
                } else {
                    logged_in = true;
                }
            }
        } else |_| {}
    }

    const info: StatusInfo = .{
        .service_reachable = true,
        .ipc_addr = addr,
        .logged_in = logged_in,
        .device_id = auth_info.device_id,
        .user_id = resolved_uid,
        .account_name = "",
    };

    if (json_out) {
        try output.writeJson(app.out, info);
    } else {
        try output.writeRow(app.out, &.{ "IPC", addr });
        try output.writeRow(app.out, &.{ "SERVICE", "reachable" });
        try output.writeRow(app.out, &.{ "DEVICE_ID", if (info.device_id.len != 0) info.device_id else "-" });
        if (info.user_id.len != 0) {
            try output.writeRow(app.out, &.{ "USER_ID", info.user_id });
        }
        try output.writeRow(app.out, &.{ "LOGGED_IN", if (logged_in) "yes" else "no (Center 10027)" });
    }
    return .ok;
}
