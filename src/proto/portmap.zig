// SPDX-License-Identifier: Apache-2.0
//! Port-mapping forward specs, rules, and verified center/local_proto/ab_proto codecs (spec §3.4, §5.4, §6.1, §7.1).
//! Verified from unstripped ToDesk 5.5.0.0:
//!   center.PortMappingRule:
//!     1:rule_id, 2:userid, 3:controlled_mac_id, 4:rule_name, 5:target_ipv4, 6..9:varint (ports/proto/status)
//!   center.PortMappingRuleListRes:
//!     1:code, 2:error_message, 3:userid, 4:controlled_mac_id, 5:repeated center.PortMappingRule
//!   center.PortMappingConnectResult:
//!     1:server, 2:port, 3:cer (secret), 5:touid, 7:connectid, 8:ab_proto.LicodeConfig
//!   ab_proto.LicodeConfig:
//!     1:ecAddress, 2:fingerPrint, 3:room, 4:flags
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");
const local = @import("local.zig");

pub const Proto = enum {
    tcp,
    udp,

    pub fn name(p: Proto) []const u8 {
        return switch (p) {
            .tcp => "tcp",
            .udp => "udp",
        };
    }

    pub fn parse(s: []const u8) ?Proto {
        if (std.ascii.eqlIgnoreCase(s, "tcp")) return .tcp;
        if (std.ascii.eqlIgnoreCase(s, "udp")) return .udp;
        return null;
    }
};

pub const MutateAction = enum(u64) {
    create = 1,
    update = 2,
    delete = 3,
};

pub const ForwardSpec = struct {
    bind: []const u8 = "127.0.0.1",
    local_port: u16,
    target_host: []const u8,
    target_port: u16,
};

pub const Rule = struct {
    rule_id: []const u8,
    device_id: []const u8,
    name: []const u8 = "",
    proto: Proto = .tcp,
    bind: []const u8 = "127.0.0.1",
    local_port: u16 = 0,
    target_host: []const u8 = "",
    target_port: u16 = 0,
};

pub const IceServer = struct {
    url: []const u8 = "",
    username: []const u8 = "",
    password: []const u8 = "",
};

pub const LicodeConfig = struct {
    ec_address: []const u8 = "",
    fingerprint: []const u8 = "",
    room: []const u8 = "",
    flags: u64 = 0,
    ice_servers: []const IceServer = &.{},
};

pub const ConnectResult = struct {
    server: []const u8 = "",
    port: u64 = 0,
    cer: []const u8 = "",
    touid: []const u8 = "",
    connectid: []const u8 = "",
    licode_config: ?LicodeConfig = null,
};

pub const SpecError = error{
    InvalidForwardSpec,
};

fn hasControlOrSpace(s: []const u8) bool {
    for (s) |c| {
        if (c <= ' ' or c == 0x7f) return true;
    }
    return false;
}

/// Parses `[BIND:]LPORT:HOST:RPORT`, supporting bracketed IPv6 bind addresses (`[::1]:2222:127.0.0.1:22`).
/// `LPORT` allows `0..65535`; `RPORT` requires `1..65535`.
pub fn parseForwardSpec(spec: []const u8) SpecError!ForwardSpec {
    if (spec.len == 0 or hasControlOrSpace(spec)) return error.InvalidForwardSpec;

    const last_colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidForwardSpec;
    const rport_str = spec[last_colon + 1 ..];
    const rport = std.fmt.parseInt(u16, rport_str, 10) catch return error.InvalidForwardSpec;
    if (rport == 0) return error.InvalidForwardSpec;

    const before_rport = spec[0..last_colon];
    if (before_rport.len == 0) return error.InvalidForwardSpec;

    var target_host: []const u8 = undefined;
    var before_host: []const u8 = undefined;
    if (before_rport[before_rport.len - 1] == ']') {
        const open_bracket = std.mem.lastIndexOfScalar(u8, before_rport, '[') orelse return error.InvalidForwardSpec;
        if (open_bracket == 0 or before_rport[open_bracket - 1] != ':') return error.InvalidForwardSpec;
        target_host = before_rport[open_bracket + 1 .. before_rport.len - 1];
        before_host = before_rport[0 .. open_bracket - 1];
    } else {
        const host_colon = std.mem.lastIndexOfScalar(u8, before_rport, ':') orelse return error.InvalidForwardSpec;
        target_host = before_rport[host_colon + 1 ..];
        before_host = before_rport[0..host_colon];
    }
    if (target_host.len == 0) return error.InvalidForwardSpec;

    var bind: []const u8 = "127.0.0.1";
    var lport_str: []const u8 = before_host;
    if (std.mem.lastIndexOfScalar(u8, before_host, ':')) |bind_colon| {
        const raw_bind = before_host[0..bind_colon];
        lport_str = before_host[bind_colon + 1 ..];
        if (raw_bind.len == 0) return error.InvalidForwardSpec;
        if (raw_bind[0] == '[' and raw_bind[raw_bind.len - 1] == ']') {
            bind = raw_bind[1 .. raw_bind.len - 1];
            if (bind.len == 0) return error.InvalidForwardSpec;
        } else {
            if (std.mem.indexOfAny(u8, raw_bind, "[]") != null) return error.InvalidForwardSpec;
            bind = raw_bind;
        }
    }

    const lport = std.fmt.parseInt(u16, lport_str, 10) catch return error.InvalidForwardSpec;
    return .{
        .bind = bind,
        .local_port = lport,
        .target_host = target_host,
        .target_port = rport,
    };
}

/// Encodes `LocalClientToServer` field 171 (`LocalPortMappingRuleListReq`).
/// Verified from `CLocalClient` disassembly: `field 1 = userid`, `field 2 = destid`.
/// NOTE: `ToDesk_Service` silently drops the request if either `userid` or `destid` is empty.
pub fn encodeRuleListReq(gpa: Allocator, userid: []const u8, dest_id: []const u8) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (userid.len != 0) try inner.bytes(1, userid);
    if (dest_id.len != 0) try inner.bytes(2, dest_id);
    return local.encodeOuterBytes(gpa, local.client_field.port_mapping_rule_list, inner.buf.items);
}

fn encodePortMappingRule(
    gpa: Allocator,
    userid: []const u8,
    dest_id: []const u8,
    rule_id: ?[]const u8,
    name: ?[]const u8,
    proto: Proto,
    spec: ?ForwardSpec,
) Allocator.Error![]u8 {
    var rule: wire.Builder = .init(gpa);
    errdefer rule.deinit();
    if (rule_id) |rid| try rule.bytes(1, rid);
    if (userid.len != 0) try rule.bytes(2, userid);
    if (dest_id.len != 0) try rule.bytes(3, dest_id);
    if (name) |n| try rule.bytes(4, n);
    if (spec) |s| {
        try rule.bytes(5, s.target_host);
        try rule.int(6, s.local_port);
        try rule.int(7, s.target_port);
    }
    try rule.int(8, if (proto == .udp) 2 else 1);
    return rule.toOwned();
}

/// Encodes `LocalClientToServer` field 172 (`LocalMutatePortMappingRuleReq`).
/// Verified fields: `1:userid(str)`, `2:action(varint)`, `3:center.PortMappingRule`.
pub fn encodeMutateRuleReq(
    gpa: Allocator,
    action: MutateAction,
    userid: []const u8,
    dest_id: []const u8,
    rule_id: ?[]const u8,
    name: ?[]const u8,
    proto: Proto,
    spec: ?ForwardSpec,
) Allocator.Error![]u8 {
    const rule_bytes = try encodePortMappingRule(gpa, userid, dest_id, rule_id, name, proto, spec);
    defer gpa.free(rule_bytes);

    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (userid.len != 0) try inner.bytes(1, userid);
    try inner.int(2, @backingInt(action));
    try inner.bytes(3, rule_bytes);
    return local.encodeOuterBytes(gpa, local.client_field.mutate_port_mapping_rule, inner.buf.items);
}

/// Encodes `LocalClientToServer` field 170 (`LocalPortMappingConnectReq`).
pub fn encodeConnectReq(gpa: Allocator, dest_id: []const u8) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    try inner.bytes(1, dest_id);
    return local.encodeOuterBytes(gpa, local.client_field.port_mapping_connect, inner.buf.items);
}

fn parseRule(arena: Allocator, bytes: []const u8) !?Rule {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var rule_id: []const u8 = "";
    var device_id: []const u8 = "";
    var name: []const u8 = "";
    var target_host: []const u8 = "";
    var lport: u16 = 0;
    var rport: u16 = 0;
    var proto: Proto = .tcp;

    var it: wire.Iterator = .init(bytes);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                rule_id = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .bytes) {
                device_id = try arena.dupe(u8, f.value.bytes);
            },
            4 => if (f.value == .bytes) {
                name = try arena.dupe(u8, f.value.bytes);
            },
            5 => if (f.value == .bytes) {
                target_host = try arena.dupe(u8, f.value.bytes);
            },
            6 => if (f.value == .varint and f.value.varint <= std.math.maxInt(u16)) {
                lport = @intCast(f.value.varint);
            },
            7 => if (f.value == .varint and f.value.varint <= std.math.maxInt(u16)) {
                rport = @intCast(f.value.varint);
            },
            8 => if (f.value == .varint and f.value.varint == 2) {
                proto = .udp;
            },
            else => {},
        }
    }
    if (rule_id.len == 0) return null;
    return .{
        .rule_id = rule_id,
        .device_id = device_id,
        .name = name,
        .proto = proto,
        .local_port = lport,
        .target_host = target_host,
        .target_port = rport,
    };
}

pub const Envelope = struct {
    sub_op: u64 = 0,
    inner: []const u8,
};

/// Unwraps `msg_id=224` outer `{ 1: sub_op, 2: inner }` envelope when `field 2` is valid protobuf,
/// falling back to direct `payload` for bare inner vectors.
pub fn unwrapEnvelope(payload: []const u8) Envelope {
    if (!wire.valid(payload)) return .{ .inner = payload };
    if (wire.uint(payload, 1)) |sub_op| {
        if (wire.blob(payload, 2)) |inner| {
            if (wire.valid(inner)) return .{ .sub_op = sub_op, .inner = inner };
        }
    }
    return .{ .inner = payload };
}

/// Extracts an inner Center error `{ 1: code, 2: message }` from a `msg_id=224` reply or its raw payload.
pub fn parseInnerError(payload: []const u8) ?local.ErrorResp {
    const env = unwrapEnvelope(payload);
    if (env.inner.len == 0 or !wire.valid(env.inner)) return null;
    const code = wire.uint(env.inner, 1) orelse return null;
    if (code == 0) return null;
    const raw_msg = wire.blob(env.inner, 2) orelse "";
    const msg = if (raw_msg.len != 0 and std.unicode.utf8ValidateSlice(raw_msg)) raw_msg else "";
    return .{ .code = code, .message = msg };
}

/// Decodes `center.PortMappingRuleListRes` payload from `LocalCenterMessageNotify.payload`.
pub fn parseRuleListRes(arena: Allocator, payload: []const u8) ![]const Rule {
    const env = unwrapEnvelope(payload);
    if (!wire.valid(env.inner)) return error.InvalidWire;
    if (wire.uint(env.inner, 1)) |code| {
        if (code != 0) return error.RemoteError;
    }

    var list: std.ArrayList(Rule) = .empty;
    var it: wire.Iterator = .init(env.inner);
    while (it.next() catch return error.InvalidWire) |f| {
        if (f.number == 5 and f.value == .bytes and wire.valid(f.value.bytes)) {
            if (try parseRule(arena, f.value.bytes)) |r| {
                try list.append(arena, r);
            }
        }
    }
    return list.items;
}

/// Decodes `PortMappingMutateRule` Center reply and returns created/updated `rule_id` if present.
pub fn parseMutateRuleRes(arena: Allocator, payload: []const u8) ![]const u8 {
    const env = unwrapEnvelope(payload);
    if (!wire.valid(env.inner)) return error.InvalidWire;
    if (wire.uint(env.inner, 1)) |code| {
        if (code != 0) return error.RemoteError;
    }

    var it: wire.Iterator = .init(env.inner);
    while (it.next() catch return error.InvalidWire) |f| {
        if (f.value != .bytes) continue;
        if ((f.number == 3 or f.number == 4 or f.number == 5) and wire.valid(f.value.bytes)) {
            if (wire.blob(f.value.bytes, 1)) |rid| {
                if (rid.len != 0 and std.unicode.utf8ValidateSlice(rid)) return arena.dupe(u8, rid);
            }
        }
        if ((f.number == 1 or f.number == 3) and f.value.bytes.len != 0 and std.unicode.utf8ValidateSlice(f.value.bytes)) {
            return arena.dupe(u8, f.value.bytes);
        }
    }
    return "";
}

fn parseLicodeConfig(arena: Allocator, bytes: []const u8) !LicodeConfig {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var cfg: LicodeConfig = .{};
    var it: wire.Iterator = .init(bytes);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                cfg.ec_address = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .bytes) {
                cfg.fingerprint = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .bytes) {
                cfg.room = try arena.dupe(u8, f.value.bytes);
            },
            4 => if (f.value == .varint) {
                cfg.flags = f.value.varint;
            },
            else => {},
        }
    }
    return cfg;
}

/// Decodes `center.PortMappingConnectResult` payload.
pub fn parseConnectResult(arena: Allocator, payload: []const u8) !ConnectResult {
    const env = unwrapEnvelope(payload);
    if (!wire.valid(env.inner)) return error.InvalidWire;
    if (parseInnerError(payload) != null) return error.RemoteError;
    var out: ConnectResult = .{};
    var it: wire.Iterator = .init(env.inner);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                out.server = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .varint) {
                out.port = f.value.varint;
            },
            3 => if (f.value == .bytes) {
                out.cer = try arena.dupe(u8, f.value.bytes);
            },
            5 => if (f.value == .bytes) {
                out.touid = try arena.dupe(u8, f.value.bytes);
            },
            7 => if (f.value == .bytes) {
                out.connectid = try arena.dupe(u8, f.value.bytes);
            },
            8 => if (f.value == .bytes) {
                out.licode_config = try parseLicodeConfig(arena, f.value.bytes);
            },
            else => {},
        }
    }
    return out;
}

// --- Tests ------------------------------------------------------------------------------------

test "parseForwardSpec handles default bind, IPv4, IPv6, and invalid specs" {
    const testing = std.testing;

    const s1 = try parseForwardSpec("2222:127.0.0.1:22");
    try testing.expectEqualStrings("127.0.0.1", s1.bind);
    try testing.expectEqual(@as(u16, 2222), s1.local_port);
    try testing.expectEqualStrings("127.0.0.1", s1.target_host);
    try testing.expectEqual(@as(u16, 22), s1.target_port);

    const s2 = try parseForwardSpec("0.0.0.0:0:internal.lan:8080");
    try testing.expectEqualStrings("0.0.0.0", s2.bind);
    try testing.expectEqual(@as(u16, 0), s2.local_port);
    try testing.expectEqualStrings("internal.lan", s2.target_host);
    try testing.expectEqual(@as(u16, 8080), s2.target_port);

    const s3 = try parseForwardSpec("[::1]:2222:[::1]:22");
    try testing.expectEqualStrings("::1", s3.bind);
    try testing.expectEqual(@as(u16, 2222), s3.local_port);
    try testing.expectEqualStrings("::1", s3.target_host);
    try testing.expectEqual(@as(u16, 22), s3.target_port);

    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec("2222:127.0.0.1:0"));
    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec("70000:127.0.0.1:22"));
    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec(":2222:127.0.0.1:22"));
    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec("2222::22"));
    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec("2222:127.0.0.1:22 "));
    try testing.expectError(error.InvalidForwardSpec, parseForwardSpec("not-a-spec"));
}

test "portmap control request encoders produce expected outer fields" {
    const testing = std.testing;

    const r1 = try encodeRuleListReq(testing.allocator, "USER1", "DEV1");
    defer testing.allocator.free(r1);
    try testing.expect(wire.hasField(r1, &.{171}));

    const r2 = try encodeMutateRuleReq(
        testing.allocator,
        .create,
        "USER1",
        "DEV1",
        null,
        "ssh",
        .tcp,
        try parseForwardSpec("2222:127.0.0.1:22"),
    );
    defer testing.allocator.free(r2);
    try testing.expect(wire.hasField(r2, &.{172}));
    const mutate_inner = wire.blob(r2, local.client_field.mutate_port_mapping_rule).?;
    try testing.expectEqualStrings("USER1", wire.blob(mutate_inner, 1).?);
    const rule_blob = wire.blob(mutate_inner, 3).?;
    try testing.expectEqualStrings("USER1", wire.blob(rule_blob, 2).?);

    const r3 = try encodeConnectReq(testing.allocator, "DEV1");
    defer testing.allocator.free(r3);
    try testing.expect(wire.hasField(r3, &.{170}));
}

test "parseRuleListRes and parseConnectResult decode verified binary fields" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // 1. PortMappingRuleListRes
    var rule_b: wire.Builder = .init(testing.allocator);
    defer rule_b.deinit();
    try rule_b.bytes(1, "rule-99");
    try rule_b.bytes(2, "10001");
    try rule_b.bytes(3, "123456789");
    try rule_b.bytes(4, "ssh");
    try rule_b.bytes(5, "127.0.0.1");
    try rule_b.int(6, 2222);
    try rule_b.int(7, 22);
    try rule_b.int(8, 1);

    var list_res: wire.Builder = .init(testing.allocator);
    defer list_res.deinit();
    try list_res.int(1, 0);
    try list_res.bytes(3, "10001");
    try list_res.bytes(5, rule_b.buf.items);

    const rules = try parseRuleListRes(arena, list_res.buf.items);
    try testing.expectEqual(@as(usize, 1), rules.len);
    try testing.expectEqualStrings("rule-99", rules[0].rule_id);
    try testing.expectEqualStrings("123456789", rules[0].device_id);
    try testing.expectEqualStrings("ssh", rules[0].name);
    try testing.expectEqual(@as(u16, 2222), rules[0].local_port);
    try testing.expectEqual(@as(u16, 22), rules[0].target_port);

    // 2. PortMappingConnectResult + LicodeConfig
    var licode: wire.Builder = .init(testing.allocator);
    defer licode.deinit();
    try licode.bytes(1, "ec.todesk.com:443");
    try licode.bytes(2, "fp-abc");
    try licode.bytes(3, "room-1");
    try licode.int(4, 1);

    var conn_res: wire.Builder = .init(testing.allocator);
    defer conn_res.deinit();
    try conn_res.bytes(1, "61.241.139.21");
    try conn_res.int(2, 443);
    try conn_res.bytes(3, "cer-blob");
    try conn_res.bytes(5, "touid-9");
    try conn_res.bytes(7, "conn-123");
    try conn_res.bytes(8, licode.buf.items);

    const parsed = try parseConnectResult(arena, conn_res.buf.items);
    try testing.expectEqualStrings("61.241.139.21", parsed.server);
    try testing.expectEqual(@as(u64, 443), parsed.port);
    try testing.expectEqualStrings("cer-blob", parsed.cer);
    try testing.expectEqualStrings("touid-9", parsed.touid);
    try testing.expectEqualStrings("conn-123", parsed.connectid);
    const lc = parsed.licode_config orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("ec.todesk.com:443", lc.ec_address);
    try testing.expectEqualStrings("fp-abc", lc.fingerprint);
    try testing.expectEqualStrings("room-1", lc.room);
    try testing.expectEqual(@as(u64, 1), lc.flags);

    // 3. Live msg_id=224 sub_op envelopes: 20041 rule list + 20 same-account error + 20 connect ticket
    var live_list_inner: wire.Builder = .init(testing.allocator);
    defer live_list_inner.deinit();
    try live_list_inner.bytes(3, "10001");
    try live_list_inner.bytes(4, "123456789");

    var live_list_env: wire.Builder = .init(testing.allocator);
    defer live_list_env.deinit();
    try live_list_env.int(1, 20041);
    try live_list_env.bytes(2, live_list_inner.buf.items);

    const empty_rules = try parseRuleListRes(arena, live_list_env.buf.items);
    try testing.expectEqual(@as(usize, 0), empty_rules.len);

    var wrapped_list_env: wire.Builder = .init(testing.allocator);
    defer wrapped_list_env.deinit();
    try wrapped_list_env.int(1, 20041);
    try wrapped_list_env.bytes(2, list_res.buf.items);
    const unwrapped_rules = try parseRuleListRes(arena, wrapped_list_env.buf.items);
    try testing.expectEqual(@as(usize, 1), unwrapped_rules.len);
    try testing.expectEqualStrings("rule-99", unwrapped_rules[0].rule_id);

    var err_inner: wire.Builder = .init(testing.allocator);
    defer err_inner.deinit();
    try err_inner.int(1, 30043);
    try err_inner.bytes(2, "请登录被控相同账号后连接");
    try err_inner.int(3, 20);
    var err_env: wire.Builder = .init(testing.allocator);
    defer err_env.deinit();
    try err_env.int(1, 20);
    try err_env.bytes(2, err_inner.buf.items);

    const inner_err = parseInnerError(err_env.buf.items) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 30043), inner_err.code);
    try testing.expectEqualStrings("请登录被控相同账号后连接", inner_err.message);
    try testing.expectError(error.RemoteError, parseConnectResult(arena, err_env.buf.items));

    var conn_env: wire.Builder = .init(testing.allocator);
    defer conn_env.deinit();
    try conn_env.int(1, 20);
    try conn_env.bytes(2, conn_res.buf.items);
    const parsed_env = try parseConnectResult(arena, conn_env.buf.items);
    try testing.expectEqualStrings("61.241.139.21", parsed_env.server);
    try testing.expectEqualStrings("cer-blob", parsed_env.cer);
}
