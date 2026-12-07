// SPDX-License-Identifier: Apache-2.0
//! `todeskcli portmap` subcommands (spec §3.4, §7).
//! Control-plane commands (`list`, `add`, `rm`) talk to 127.0.0.1:35600.
//! Data-plane commands (`up`, direct `-L`) validate args and await M2 Gate P2 (`-Dwebrtc=true` / relay).
const std = @import("std");
const build_options = @import("build_options");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const output = @import("../output.zig");
const local = @import("../proto/local.zig");
const pm = @import("../proto/portmap.zig");

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len == 0) {
        return app.fail(.usage, "usage: todeskcli portmap <list|add|rm|up|DEVICE -L SPEC>", .{});
    }
    const sub = args[0];
    if (eql(sub, "list") or eql(sub, "ls")) return runList(app, args[1..]);
    if (eql(sub, "add")) return runAdd(app, args[1..]);
    if (eql(sub, "rm")) return runRm(app, args[1..]);
    if (eql(sub, "up")) return runUp(app, args[1..]);
    return runDirect(app, args);
}

fn runList(app: *App, args: []const [:0]const u8) !Exit {
    var dev_query: ?[]const u8 = null;
    var cli_user: ?[]const u8 = null;
    var json_out = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--json", "-j")) {
            json_out = true;
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for portmap list: {s}", .{a});
        } else if (dev_query == null) {
            dev_query = a;
        } else {
            return app.fail(.usage, "unexpected argument for portmap list: {s}", .{a});
        }
    }

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    const auth_info = try client.handshakeAuth(app.arena);
    const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);

    const req = try pm.encodeRuleListReq(app.gpa, user_id, dev_query orelse "");
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        if (err == error.EndOfStream and (user_id.len == 0 or dev_query == null)) {
            return app.fail(.usage, "ToDesk_Service closed stream (field 171 requires non-empty --user USERID and DEVICE)", .{});
        }
        return app.fail(.connect, "failed reading portmap rule list: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (local.parseErrorResp(resp)) |e| {
        if (e.code == local.center_code.not_signed_in) {
            return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{e.code});
        }
        return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
    }

    const rules: []const pm.Rule = if (local.parseCenterNotify(resp)) |notify|
        pm.parseRuleListRes(app.arena, notify.payload) catch |err| switch (err) {
            error.RemoteError => return app.fail(.remote, "portmap list rejected by Center", .{}),
            else => return app.fail(.other, "cannot parse portmap rules: {t}", .{err}),
        }
    else
        &.{};

    if (json_out) {
        try output.writeJson(app.out, rules);
    } else {
        try output.writeRow(app.out, &.{ "RULE_ID", "DEVICE", "NAME", "PROTO", "LOCAL", "TARGET" });
        for (rules) |r| {
            const local_str = try std.fmt.allocPrint(app.arena, "{s}:{d}", .{ r.bind, r.local_port });
            const target_str = try std.fmt.allocPrint(app.arena, "{s}:{d}", .{ r.target_host, r.target_port });
            try output.writeRow(app.out, &.{
                r.rule_id,
                if (r.device_id.len != 0) r.device_id else "-",
                if (r.name.len != 0) r.name else "-",
                r.proto.name(),
                local_str,
                target_str,
            });
        }
    }
    return .ok;
}

fn runAdd(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len < 2) {
        return app.fail(.usage, "usage: todeskcli portmap add DEVICE -L [BIND:]LPORT:HOST:RPORT [--name NAME] [--proto tcp|udp]", .{});
    }
    const dev_query = args[0];
    var spec_opt: ?pm.ForwardSpec = null;
    var name_opt: ?[]const u8 = null;
    var proto: pm.Proto = .tcp;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (eql(a, "-L")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after -L", .{});
            spec_opt = pm.parseForwardSpec(args[i]) catch return app.fail(.usage, "invalid forward spec: {s}", .{args[i]});
        } else if (eql(a, "--name")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --name", .{});
            name_opt = args[i];
        } else if (eql(a, "--proto")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --proto", .{});
            proto = pm.Proto.parse(args[i]) orelse return app.fail(.usage, "invalid --proto (expected tcp or udp): {s}", .{args[i]});
        } else {
            return app.fail(.usage, "unknown option for portmap add: {s}", .{a});
        }
    }

    const spec = spec_opt orelse return app.fail(.usage, "portmap add requires -L [BIND:]LPORT:HOST:RPORT", .{});

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    _ = try client.handshakeAuth(app.arena);

    const req = try pm.encodeMutateRuleReq(app.gpa, .create, dev_query, null, name_opt, proto, spec);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return app.fail(.connect, "failed reading portmap add response: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (local.parseErrorResp(resp)) |e| {
        if (e.code == local.center_code.not_signed_in) {
            return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{e.code});
        }
        return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
    }
    return .ok;
}

fn runRm(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 2) {
        return app.fail(.usage, "usage: todeskcli portmap rm DEVICE RULE_ID", .{});
    }
    const dev_query = args[0];
    const rule_id = args[1];

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    _ = try client.handshakeAuth(app.arena);

    const req = try pm.encodeMutateRuleReq(app.gpa, .delete, dev_query, rule_id, null, .tcp, null);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return app.fail(.connect, "failed reading portmap rm response: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (local.parseErrorResp(resp)) |e| {
        if (e.code == local.center_code.not_signed_in) {
            return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{e.code});
        }
        return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
    }
    return .ok;
}

fn runUp(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len < 2) {
        return app.fail(.usage, "usage: todeskcli portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect]", .{});
    }
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--no-reconnect", "-n")) {
            continue;
        } else if (eql(a, "--bind")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --bind", .{});
        } else {
            return app.fail(.usage, "unknown option for portmap up: {s}", .{a});
        }
    }
    return app.fail(
        .other,
        "portmap data-plane tunnel is pending M2 Gate P2 (webrtc={s})",
        .{if (build_options.webrtc) "enabled" else "disabled"},
    );
}

fn runDirect(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len < 2) {
        return app.fail(.usage, "usage: todeskcli portmap DEVICE -L [BIND:]LPORT:HOST:RPORT [-L ...] [--no-reconnect]", .{});
    }
    var specs: std.ArrayList(pm.ForwardSpec) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (eql(a, "-L")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after -L", .{});
            const spec = pm.parseForwardSpec(args[i]) catch return app.fail(.usage, "invalid forward spec: {s}", .{args[i]});
            try specs.append(app.arena, spec);
        } else if (isFlag(a, "--no-reconnect", "-n")) {
            continue;
        } else {
            return app.fail(.usage, "unknown option for portmap: {s}", .{a});
        }
    }
    if (specs.items.len == 0) {
        return app.fail(.usage, "portmap requires at least one -L [BIND:]LPORT:HOST:RPORT", .{});
    }
    return app.fail(
        .other,
        "portmap data-plane tunnel is pending M2 Gate P2 (webrtc={s})",
        .{if (build_options.webrtc) "enabled" else "disabled"},
    );
}
