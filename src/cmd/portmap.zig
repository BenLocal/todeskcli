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
const config = @import("../config.zig");
const cmd_session = @import("../cmd_session.zig");
const target = @import("../target.zig");
const ipc = @import("../ipc.zig");
const output = @import("../output.zig");
const local = @import("../proto/local.zig");
const proto_device = @import("../proto/device.zig");
const pm = @import("../proto/portmap.zig");
const tools_portmap = @import("../tools/portmap.zig");

const usage_text =
    \\Usage:
    \\  todeskcli portmap list [DEVICE] [--user USER_ID] [--json]
    \\  todeskcli portmap add DEVICE -L [BIND:]LPORT:HOST:RPORT [--name NAME] [--proto tcp|udp] [--user USER_ID]
    \\  todeskcli portmap rm DEVICE RULE_ID [--user USER_ID]
    \\  todeskcli portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect] [--user USER_ID]
    \\  todeskcli portmap DEVICE -L [BIND:]LPORT:HOST:RPORT [-L ...] [--no-reconnect] [--user USER_ID]
    \\
;

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len == 0) {
        return app.fail(.usage, "{s}", .{usage_text});
    }
    const sub = args[0];
    if (isFlag(sub, "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }
    if (eql(sub, "list") or eql(sub, "ls")) return runList(app, args[1..]);
    if (eql(sub, "add")) return runAdd(app, args[1..]);
    if (eql(sub, "rm")) return runRm(app, args[1..]);
    if (eql(sub, "up")) return runUp(app, args[1..]);
    return runDirect(app, args);
}

const ResolvedDevice = union(enum) {
    ok: []const u8,
    exit: Exit,
};

fn resolveTargetDeviceId(
    app: *App,
    cfg: config.Config,
    client: *ipc.Client,
    user_id: []const u8,
    raw_query: []const u8,
    allow_offline: bool,
) !ResolvedDevice {
    const query = try cmd_session.normalizeDeviceQuery(app.arena, raw_query);
    if (cmd_session.isDirectDeviceCode(query)) return .{ .ok = query };
    for (cfg.aliases) |a| {
        if (std.ascii.eqlIgnoreCase(a.name, query)) {
            const norm = try cmd_session.normalizeDeviceQuery(app.arena, a.device_id);
            if (cmd_session.isDirectDeviceCode(norm)) return .{ .ok = norm };
        }
    }

    if (user_id.len == 0) {
        return .{ .exit = app.fail(.usage, "resolving device alias '{s}' requires --user USER_ID or a 9-digit device code", .{raw_query}) };
    }
    const uid = std.fmt.parseInt(u64, user_id, 10) catch {
        return .{ .exit = app.fail(.usage, "invalid numeric user id: {s}", .{user_id}) };
    };
    const req = try proto_device.encodeGetDeviceListReq(app.gpa, uid, 0, 0, 0);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return .{ .exit = app.fail(.connect, "failed reading device list response: {t}", .{err}) };
    };
    defer app.gpa.free(resp);

    const devices = proto_device.parseDeviceListResp(app.arena, resp) catch |err| switch (err) {
        error.NotSignedIn => return .{ .exit = app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{local.center_code.not_signed_in}) },
        error.RemoteError => {
            if (local.parseErrorResp(resp)) |e| {
                return .{ .exit = app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message }) };
            }
            return .{ .exit = app.fail(.remote, "remote error", .{}) };
        },
        else => return .{ .exit = app.fail(.other, "cannot parse device list response: {t}", .{err}) },
    };

    switch (try target.resolveDevice(app.arena, devices, cfg.aliases, query)) {
        .not_found => return .{ .exit = app.fail(.no_device, "device not found: {s}", .{raw_query}) },
        .offline => |d| if (allow_offline)
            return .{ .ok = d.id }
        else
            return .{ .exit = app.fail(.no_device, "device is offline: {s} ({s})", .{
                d.id,
                if (d.alias.len != 0) d.alias else "-",
            }) },
        .ambiguous => |cands| {
            try app.err.print("ambiguous device '{s}'; candidates:\n", .{raw_query});
            for (cands) |c| {
                try app.err.print("  {s}\t{s}\t{s}\n", .{
                    c.id,
                    if (c.alias.len != 0) c.alias else "-",
                    if (c.online) "online" else "offline",
                });
            }
            return .{ .exit = .usage };
        },
        .matched => |d| return .{ .ok = d.id },
    }
}

fn checkRemoteError(app: *App, resp: []const u8) ?Exit {
    if (local.parseErrorResp(resp)) |e| {
        if (e.code == local.center_code.not_signed_in) {
            return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{e.code});
        }
        return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
    }
    if (local.parseCenterNotify(resp)) |notify| {
        if (pm.parseInnerError(notify.payload)) |e| {
            if (e.code == local.center_code.not_signed_in) {
                return app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{e.code});
            }
            return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
        }
    }
    return null;
}

fn runList(app: *App, args: []const [:0]const u8) !Exit {
    var dev_query: ?[]const u8 = null;
    var cli_user: ?[]const u8 = null;
    var json_out = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (isFlag(a, "--json", "-j")) {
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
    if (user_id.len == 0) {
        return app.fail(.usage, "portmap list requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json", .{});
    }
    const target_id = if (dev_query) |dq| switch (try resolveTargetDeviceId(app, cfg, &client, user_id, dq, true)) {
        .ok => |id| id,
        .exit => |code| return code,
    } else blk: {
        if (auth_info.device_id.len == 0) {
            return app.fail(.usage, "portmap list requires DEVICE when local device_id is unavailable", .{});
        }
        break :blk auth_info.device_id;
    };

    const req = try pm.encodeRuleListReq(app.gpa, user_id, target_id);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        if (err == error.EndOfStream) {
            return app.fail(.usage, "ToDesk_Service closed stream (field 171 requires non-empty --user USERID and DEVICE)", .{});
        }
        return app.fail(.connect, "failed reading portmap rule list: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (checkRemoteError(app, resp)) |code| return code;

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
        return app.fail(.usage, "usage: todeskcli portmap add DEVICE -L [BIND:]LPORT:HOST:RPORT [--name NAME] [--proto tcp|udp] [--user USER_ID]", .{});
    }
    var dev_query: ?[]const u8 = null;
    var spec_opt: ?pm.ForwardSpec = null;
    var name_opt: ?[]const u8 = null;
    var proto: pm.Proto = .tcp;
    var cli_user: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (eql(a, "-L")) {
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
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for portmap add: {s}", .{a});
        } else if (dev_query == null) {
            dev_query = a;
        } else {
            return app.fail(.usage, "unexpected argument for portmap add: {s}", .{a});
        }
    }

    const raw_dev = dev_query orelse return app.fail(.usage, "portmap add requires DEVICE", .{});
    const spec = spec_opt orelse return app.fail(.usage, "portmap add requires -L [BIND:]LPORT:HOST:RPORT", .{});

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    const auth_info = try client.handshakeAuth(app.arena);
    const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
    if (user_id.len == 0) {
        return app.fail(.usage, "portmap add requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json", .{});
    }
    const target_id = switch (try resolveTargetDeviceId(app, cfg, &client, user_id, raw_dev, true)) {
        .ok => |id| id,
        .exit => |code| return code,
    };

    const req = try pm.encodeMutateRuleReq(app.gpa, .create, user_id, target_id, null, name_opt, proto, spec);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return app.fail(.connect, "failed reading portmap add response: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (checkRemoteError(app, resp)) |code| return code;
    if (local.parseCenterNotify(resp)) |notify| {
        const rid = pm.parseMutateRuleRes(app.arena, notify.payload) catch |err| switch (err) {
            error.RemoteError => return app.fail(.remote, "portmap add rejected by Center", .{}),
            else => return app.fail(.other, "cannot parse portmap add response: {t}", .{err}),
        };
        if (rid.len != 0) try app.out.print("{s}\n", .{rid});
    }
    return .ok;
}

fn runRm(app: *App, args: []const [:0]const u8) !Exit {
    var dev_query: ?[]const u8 = null;
    var rule_id: ?[]const u8 = null;
    var cli_user: ?[]const u8 = null;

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
            return app.fail(.usage, "unknown option for portmap rm: {s}", .{a});
        } else if (dev_query == null) {
            dev_query = a;
        } else if (rule_id == null) {
            rule_id = a;
        } else {
            return app.fail(.usage, "unexpected argument for portmap rm: {s}", .{a});
        }
    }

    const raw_dev = dev_query orelse return app.fail(.usage, "usage: todeskcli portmap rm DEVICE RULE_ID [--user USER_ID]", .{});
    const rid = rule_id orelse return app.fail(.usage, "usage: todeskcli portmap rm DEVICE RULE_ID [--user USER_ID]", .{});

    const cfg = try app.loadConfigBestEffort();
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };
    defer client.close();

    const auth_info = try client.handshakeAuth(app.arena);
    const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
    if (user_id.len == 0) {
        return app.fail(.usage, "portmap rm requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json", .{});
    }
    const target_id = switch (try resolveTargetDeviceId(app, cfg, &client, user_id, raw_dev, true)) {
        .ok => |id| id,
        .exit => |code| return code,
    };

    const req = try pm.encodeMutateRuleReq(app.gpa, .delete, user_id, target_id, rid, null, .tcp, null);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        return app.fail(.connect, "failed reading portmap rm response: {t}", .{err});
    };
    defer app.gpa.free(resp);

    if (checkRemoteError(app, resp)) |code| return code;
    if (local.parseCenterNotify(resp)) |notify| {
        _ = pm.parseMutateRuleRes(app.arena, notify.payload) catch |err| switch (err) {
            error.RemoteError => return app.fail(.remote, "portmap rm rejected by Center", .{}),
            else => return app.fail(.other, "cannot parse portmap rm response: {t}", .{err}),
        };
    }
    return .ok;
}

pub fn runUpWithOpts(app: *App, args: []const [:0]const u8, max_accepts: ?usize) !Exit {
    var dev_query: ?[]const u8 = null;
    var rule_id: ?[]const u8 = null;
    var bind_override: ?[]const u8 = null;
    var no_reconnect = false;
    var cli_user: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (isFlag(a, "--no-reconnect", "-n")) {
            no_reconnect = true;
        } else if (eql(a, "--bind")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --bind", .{});
            bind_override = args[i];
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for portmap up: {s}", .{a});
        } else if (dev_query == null) {
            dev_query = a;
        } else if (rule_id == null) {
            rule_id = a;
        } else {
            return app.fail(.usage, "unexpected argument for portmap up: {s}", .{a});
        }
    }

    const raw_dev = dev_query orelse return app.fail(.usage, "usage: todeskcli portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect] [--user USER_ID]", .{});
    const wanted_rule_id = rule_id orelse return app.fail(.usage, "usage: todeskcli portmap up DEVICE RULE_ID [--bind ADDR] [--no-reconnect] [--user USER_ID]", .{});

    const cfg = try app.loadConfigBestEffort();
    const backend = try tools_portmap.resolveBackend(app, cfg.transport);
    const addr = app.ipcAddr(cfg);
    var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
        return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
    };

    const auth_info = try client.handshakeAuth(app.arena);
    const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
    if (user_id.len == 0) {
        client.close();
        return app.fail(.usage, "portmap up requires --user USER_ID, TODESKCLI_USER_ID, or user_id in config.json", .{});
    }
    const target_id = switch (try resolveTargetDeviceId(app, cfg, &client, user_id, raw_dev, false)) {
        .ok => |id| id,
        .exit => |code| {
            client.close();
            return code;
        },
    };

    const req = try pm.encodeRuleListReq(app.gpa, user_id, target_id);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        client.close();
        return app.fail(.connect, "failed reading portmap rules for {s}: {t}", .{ target_id, err });
    };
    defer app.gpa.free(resp);
    client.close();

    if (checkRemoteError(app, resp)) |code| return code;
    const rules: []const pm.Rule = if (local.parseCenterNotify(resp)) |notify|
        pm.parseRuleListRes(app.arena, notify.payload) catch |err| switch (err) {
            error.RemoteError => return app.fail(.remote, "portmap rule lookup rejected by Center", .{}),
            else => return app.fail(.other, "cannot parse portmap rules: {t}", .{err}),
        }
    else
        &.{};

    var found: ?pm.Rule = null;
    for (rules) |r| {
        if (eql(r.rule_id, wanted_rule_id)) {
            found = r;
            break;
        }
    }
    const rule = found orelse {
        return app.fail(.no_device, "portmap rule not found: {s}", .{wanted_rule_id});
    };
    if (rule.target_host.len == 0 or rule.target_port == 0) {
        return app.fail(.other, "portmap rule {s} has empty target host/port", .{wanted_rule_id});
    }

    const specs = [_]pm.ForwardSpec{.{
        .bind = bind_override orelse (if (rule.bind.len != 0) rule.bind else "127.0.0.1"),
        .local_port = rule.local_port,
        .target_host = rule.target_host,
        .target_port = rule.target_port,
    }};
    return tools_portmap.runTunnel(app, .{
        .ipc_addr = addr,
        .target_id = target_id,
        .specs = &specs,
        .backend = backend,
        .no_reconnect = no_reconnect,
        .max_accepts = max_accepts,
    });
}

fn runUp(app: *App, args: []const [:0]const u8) !Exit {
    return runUpWithOpts(app, args, null);
}

pub fn runDirectWithOpts(app: *App, args: []const [:0]const u8, max_accepts: ?usize) !Exit {
    var dev_query: ?[]const u8 = null;
    var specs: std.ArrayList(pm.ForwardSpec) = .empty;
    var no_reconnect = false;
    var cli_user: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (eql(a, "-L")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after -L", .{});
            const spec = pm.parseForwardSpec(args[i]) catch return app.fail(.usage, "invalid forward spec: {s}", .{args[i]});
            try specs.append(app.arena, spec);
        } else if (isFlag(a, "--no-reconnect", "-n")) {
            no_reconnect = true;
        } else if (eql(a, "--user")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
            cli_user = args[i];
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for portmap: {s}", .{a});
        } else if (dev_query == null) {
            dev_query = a;
        } else {
            return app.fail(.usage, "unexpected argument for portmap: {s}", .{a});
        }
    }

    const raw_dev = dev_query orelse return app.fail(.usage, "usage: todeskcli portmap DEVICE -L [BIND:]LPORT:HOST:RPORT [-L ...] [--no-reconnect] [--user USER_ID]", .{});
    if (specs.items.len == 0) {
        return app.fail(.usage, "portmap requires at least one -L [BIND:]LPORT:HOST:RPORT", .{});
    }

    const cfg = try app.loadConfigBestEffort();
    const backend = try tools_portmap.resolveBackend(app, cfg.transport);
    const addr = app.ipcAddr(cfg);
    const norm = try cmd_session.normalizeDeviceQuery(app.arena, raw_dev);

    const target_id = if (cmd_session.isDirectDeviceCode(norm))
        norm
    else blk: {
        var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
            return app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err });
        };
        defer client.close();
        const auth_info = try client.handshakeAuth(app.arena);
        const user_id = cli_user orelse app.resolveUserId(cfg, auth_info.device_id);
        break :blk switch (try resolveTargetDeviceId(app, cfg, &client, user_id, raw_dev, false)) {
            .ok => |id| id,
            .exit => |code| return code,
        };
    };

    return tools_portmap.runTunnel(app, .{
        .ipc_addr = addr,
        .target_id = target_id,
        .specs = specs.items,
        .backend = backend,
        .no_reconnect = no_reconnect,
        .max_accepts = max_accepts,
    });
}

fn runDirect(app: *App, args: []const [:0]const u8) !Exit {
    return runDirectWithOpts(app, args, null);
}
