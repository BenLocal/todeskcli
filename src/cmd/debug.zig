// SPDX-License-Identifier: Apache-2.0
//! `todeskcli debug ipc-probe` (spec §3.4, §5.2): live Gate P1 & Gate P2 wire probe.
const std = @import("std");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const ipc = @import("../ipc.zig");
const local = @import("../proto/local.zig");
const device = @import("../proto/device.zig");
const portmap = @import("../proto/portmap.zig");

const SendSpec = struct {
    field: u32,
    hex_payload: []const u8,
};

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len == 0 or !eql(args[0], "ipc-probe")) {
        return app.fail(
            .usage,
            "usage: todeskcli debug ipc-probe [--frames N] [--get-devices] [--user USER_ID] [--connect DEST_ID] [--send FIELD:HEX] [--show-values]",
            .{},
        );
    }

    var handshake_frames: usize = ipc.handshake_frame_count;
    var get_devices = false;
    var cli_user: ?[]const u8 = null;
    var connect_dest: ?[]const u8 = null;
    var show_values = false;
    var sends: std.ArrayList(SendSpec) = .empty;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (eql(a, "--frames")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing number after --frames", .{});
            handshake_frames = std.fmt.parseInt(usize, args[i], 10) catch return app.fail(.usage, "invalid --frames: {s}", .{args[i]});
        } else if (eql(a, "--get-devices")) {
            get_devices = true;
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing USER_ID after --user", .{});
            cli_user = args[i];
        } else if (eql(a, "--connect")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing DEST_ID after --connect", .{});
            connect_dest = args[i];
        } else if (eql(a, "--show-values")) {
            show_values = true;
        } else if (eql(a, "--send")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing FIELD:HEX after --send", .{});
            const spec_str = args[i];
            const colon = std.mem.indexOfScalar(u8, spec_str, ':') orelse return app.fail(.usage, "expected FIELD:HEX, got: {s}", .{spec_str});
            const field = std.fmt.parseInt(u32, spec_str[0..colon], 10) catch return app.fail(.usage, "invalid field number in --send: {s}", .{spec_str});
            if (field == 0 or field > 0x1fff_ffff) return app.fail(.usage, "protobuf field number must be 1..536870911", .{});
            try sends.append(app.arena, .{ .field = field, .hex_payload = spec_str[colon + 1 ..] });
        } else {
            return app.fail(.usage, "unknown option for ipc-probe: {s}", .{a});
        }
    }

    const cfg = try app.loadConfigBestEffort();
    const uid_str = cli_user orelse app.resolveUserId(cfg, "");
    const uid: u64 = if (uid_str.len != 0)
        std.fmt.parseInt(u64, uid_str, 10) catch return app.fail(.usage, "invalid numeric user id: {s}", .{uid_str})
    else
        0;
    const addr = app.ipcAddr(cfg);

    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    const frames = try client.handshake(handshake_frames);
    defer client.freeFrames(frames);

    try app.out.print("Connected to {s}; received {d} handshake frame(s):\n", .{ addr, frames.len });
    for (frames, 0..) |f, idx| {
        try app.out.print("--- handshake[{d}] ({d} bytes) ---\n", .{ idx, f.len });
        try local.formatWireSummary(app.out, f, 3, show_values);
    }

    for (sends.items, 0..) |s, idx| {
        if (s.hex_payload.len % 2 != 0) return app.fail(.usage, "hex payload must have even length", .{});
        const raw = try app.arena.alloc(u8, s.hex_payload.len / 2);
        _ = std.fmt.hexToBytes(raw, s.hex_payload) catch return app.fail(.usage, "invalid hex payload in --send", .{});

        const msg = try local.encodeOuterBytes(app.gpa, s.field, raw);
        defer app.gpa.free(msg);
        try client.sendFrame(msg);
        try app.out.print("--- sent custom[{d}] field {d} ({d}B inner) ---\n", .{ idx, s.field, raw.len });

        if (client.recvFrame()) |resp| {
            defer app.gpa.free(resp);
            try app.out.print("--- reply custom[{d}] ({d} bytes) ---\n", .{ idx, resp.len });
            try local.formatWireSummary(app.out, resp, 3, show_values);
            if (local.parseErrorResp(resp)) |e| {
                try app.out.print("parsed ErrorResp: code={d} message=\"{s}\"\n", .{ e.code, e.message });
            }
        } else |err| {
            try app.out.print("--- reply custom[{d}] read error: {t} ---\n", .{ idx, err });
        }
    }

    if (connect_dest) |dest_id| {
        const req = try portmap.encodeConnectReq(app.gpa, dest_id);
        defer app.gpa.free(req);
        try client.sendFrame(req);

        const resp = client.recvCenterNotify() catch |err| {
            return app.fail(.connect, "failed reading LocalPortMappingConnectReq response: {t}", .{err});
        };
        defer app.gpa.free(resp);

        try app.out.print("--- connect response ({d} bytes) ---\n", .{resp.len});
        if (local.parseCenterNotify(resp)) |cn| {
            try app.out.print("CenterNotify: msg_id={d} sub_type={d} payload={d}B\n", .{ cn.msg_id, cn.sub_type, cn.payload.len });
        }
        try local.formatWireSummary(app.out, resp, 4, show_values);
        if (local.parseErrorResp(resp)) |e| {
            try app.out.print("parsed ErrorResp: code={d} message=\"{s}\"\n", .{ e.code, e.message });
            if (e.code == local.center_code.not_signed_in) return .not_signed_in;
        }
    }

    if (get_devices) {
        const req = try device.encodeGetDeviceListReq(app.gpa, uid, 0, 0, 0);
        defer app.gpa.free(req);
        try client.sendFrame(req);

        const resp = client.recvCenterNotify() catch |err| {
            return app.fail(.connect, "failed reading LocalGetDeviceListReq response: {t}", .{err});
        };
        defer app.gpa.free(resp);

        try app.out.print("--- get-devices response ({d} bytes) ---\n", .{resp.len});
        try local.formatWireSummary(app.out, resp, 4, show_values);
        if (local.parseErrorResp(resp)) |e| {
            try app.out.print("parsed ErrorResp: code={d} message=\"{s}\"\n", .{ e.code, e.message });
            if (e.code == local.center_code.not_signed_in) return .not_signed_in;
        }
    }

    return .ok;
}
