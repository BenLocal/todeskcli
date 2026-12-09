// SPDX-License-Identifier: Apache-2.0
//! Deterministic PRNG property-based tests for every historical bug fix and core protocol invariant.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const testing = std.testing;

const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const wire = @import("wire.zig");
const ipc = @import("ipc.zig");
const relay = @import("relay.zig");
const transport = @import("transport.zig");
const crypto_ss = @import("crypto_ss.zig");
const config = @import("config.zig");
const target = @import("target.zig");
const tty = @import("tty.zig");
const cmd_session = @import("cmd_session.zig");
const tools_portmap = @import("tools/portmap.zig");
const cmd_portmap = @import("cmd/portmap.zig");
const cmd_terminal = @import("cmd/terminal.zig");
const cmd_exec = @import("cmd/exec.zig");
const cmd_file = @import("cmd/file.zig");
const local = @import("proto/local.zig");
const forward = @import("proto/forward.zig");
const proto_device = @import("proto/device.zig");
const proto_portmap = @import("proto/portmap.zig");
const proto_term = @import("proto/terminal.zig");

fn randBytes(rng: std.Random, buf: []u8) []u8 {
    rng.bytes(buf);
    return buf;
}

fn randAscii(rng: std.Random, buf: []u8) []u8 {
    const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    for (buf) |*c| c.* = alphabet[rng.uintLessThan(usize, alphabet.len)];
    return buf;
}

fn randDigits(rng: std.Random, buf: []u8) []u8 {
    for (buf) |*c| c.* = '0' + rng.uintLessThan(u8, 10);
    return buf;
}

fn writeTcpFrame(stream: net.Stream, io: Io, payload: []const u8) !void {
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .little);
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(&hdr);
    if (payload.len > 0) try w.interface.writeAll(payload);
    try w.interface.flush();
}

fn readTcpFrame(gpa: Allocator, stream: net.Stream, io: Io) ![]u8 {
    var r = stream.reader(io, &.{});
    var hdr: [4]u8 = undefined;
    try r.interface.readSliceAll(&hdr);
    const len = std.mem.readInt(u32, &hdr, .little);
    const out = try gpa.alloc(u8, len);
    errdefer gpa.free(out);
    if (len > 0) try r.interface.readSliceAll(out);
    return out;
}

fn sendIpcAuthBanner(gpa: Allocator, conn: net.Stream, io: Io, device_id: []const u8) !void {
    const auth = try readTcpFrame(gpa, conn, io);
    defer gpa.free(auth);
    var status: wire.Builder = .init(gpa);
    defer status.deinit();
    try status.int(1, 2027);
    if (device_id.len != 0) try status.bytes(3, device_id);
    var rsp: wire.Builder = .init(gpa);
    defer rsp.deinit();
    try rsp.bytes(1, status.buf.items);
    const frame = try local.encodeOuterBytes(gpa, local.server_field.auth_rsp, rsp.buf.items);
    defer gpa.free(frame);
    try writeTcpFrame(conn, io, frame);
}

test "prop(aa6ef38): encodeGetDeviceListReq omits field 3 iff team_id==0 and sign-extends i32" {
    var prng = std.Random.DefaultPrng.init(0xaa6ef3801);
    const rng = prng.random();
    const boundary_i32 = [_]i32{ 0, 1, -1, 42, -42, std.math.minInt(i32), std.math.maxInt(i32) };

    for (0..300) |iter| {
        const uid = if (iter < 10) @as(u64, iter) else rng.int(u64);
        const cursor = if (iter < 10) @as(u64, 0) else rng.int(u64);
        const team_id = if (iter < boundary_i32.len) boundary_i32[iter] else rng.int(i32);
        const flag = if (iter < boundary_i32.len) boundary_i32[(iter + 3) % boundary_i32.len] else rng.int(i32);

        const req = try proto_device.encodeGetDeviceListReq(testing.allocator, uid, cursor, team_id, flag);
        defer testing.allocator.free(req);
        try testing.expect(wire.valid(req));

        const inner = wire.blob(req, local.client_field.get_device_list) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(if (uid == 0) @as(?u64, null) else uid, wire.uint(inner, 1));
        try testing.expectEqual(if (cursor == 0) @as(?u64, null) else cursor, wire.uint(inner, 2));
        if (team_id == 0) {
            try testing.expectEqual(@as(?u64, null), wire.uint(inner, 3));
        } else {
            try testing.expectEqual(@as(?u64, @bitCast(@as(i64, team_id))), wire.uint(inner, 3));
        }
        if (flag == 0) {
            try testing.expectEqual(@as(?u64, null), wire.uint(inner, 4));
        } else {
            try testing.expectEqual(@as(?u64, @bitCast(@as(i64, flag))), wire.uint(inner, 4));
        }
    }
}

test "prop(aa6ef38): parseDeviceListResp msg_id 174/175 equivalence, group permutation invariance, password redaction" {
    var prng = std.Random.DefaultPrng.init(0xaa6ef3802);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..100) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();

        const n_groups = rng.uintLessThan(usize, 8);
        const n_devs = rng.uintLessThan(usize, 16);
        const group_ids = try arena.alloc(u64, n_groups);
        const group_names = try arena.alloc([]const u8, n_groups);
        for (0..n_groups) |gi| {
            group_ids[gi] = @as(u64, gi + 1) * 17 + 1;
            const gbuf = try arena.alloc(u8, 1 + rng.uintLessThan(usize, 10));
            group_names[gi] = randAscii(rng, gbuf);
        }

        const expected = try arena.alloc(proto_device.Device, n_devs);
        const dev_gids = try arena.alloc(u64, n_devs);
        for (0..n_devs) |di| {
            const id_buf = try arena.alloc(u8, 9);
            _ = randDigits(rng, id_buf);
            const alias_buf = try arena.alloc(u8, rng.uintLessThan(usize, 12));
            const alias = randAscii(rng, alias_buf);
            var gname: []const u8 = "";
            var gid: u64 = 0;
            if (n_groups > 0 and rng.boolean()) {
                const gidx = rng.uintLessThan(usize, n_groups);
                gid = group_ids[gidx];
                gname = group_names[gidx];
            }
            dev_gids[di] = gid;
            expected[di] = .{
                .id = id_buf,
                .alias = alias,
                .online = rng.boolean(),
                .same_account = rng.boolean(),
                .group = gname,
            };
        }

        // Encode groups AFTER machines in one payload and BEFORE machines in another.
        var res_a: wire.Builder = .init(testing.allocator);
        defer res_a.deinit();
        var res_b: wire.Builder = .init(testing.allocator);
        defer res_b.deinit();

        for (0..n_groups) |gi| {
            var grp: wire.Builder = .init(testing.allocator);
            defer grp.deinit();
            try grp.int(1, group_ids[gi]);
            try grp.bytes(2, group_names[gi]);
            try res_b.bytes(4, grp.buf.items);
        }
        for (expected, dev_gids) |dev, gid| {
            var mach: wire.Builder = .init(testing.allocator);
            defer mach.deinit();
            try mach.bytes(1, dev.id);
            try mach.bytes(2, "SUPER_SECRET_DEVICE_PASS_NEVER_SURFACE");
            if (dev.alias.len != 0) try mach.bytes(3, dev.alias);
            if (gid != 0) try mach.int(4, gid);
            try mach.int(6, @intFromBool(dev.online));
            if (dev.same_account) try mach.int(17, 1);
            try res_a.bytes(3, mach.buf.items);
            try res_b.bytes(3, mach.buf.items);
        }
        for (0..n_groups) |gi| {
            var grp: wire.Builder = .init(testing.allocator);
            defer grp.deinit();
            try grp.int(1, group_ids[gi]);
            try grp.bytes(2, group_names[gi]);
            try res_a.bytes(4, grp.buf.items);
        }

        var n175: wire.Builder = .init(testing.allocator);
        defer n175.deinit();
        try n175.int(1, 175);
        try n175.bytes(3, res_a.buf.items);
        const f175 = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n175.buf.items);
        defer testing.allocator.free(f175);

        var n174: wire.Builder = .init(testing.allocator);
        defer n174.deinit();
        try n174.int(1, 174);
        try n174.bytes(3, res_b.buf.items);
        const f174 = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n174.buf.items);
        defer testing.allocator.free(f174);

        const d175 = try proto_device.parseDeviceListResp(arena, f175);
        const d174 = try proto_device.parseDeviceListResp(arena, f174);
        try testing.expectEqual(expected.len, d175.len);
        try testing.expectEqual(expected.len, d174.len);
        for (expected, d175, d174) |exp, a, b| {
            try testing.expectEqualStrings(exp.id, a.id);
            try testing.expectEqualStrings(exp.id, b.id);
            try testing.expectEqualStrings(exp.alias, a.alias);
            try testing.expectEqualStrings(exp.alias, b.alias);
            try testing.expectEqual(exp.online, a.online);
            try testing.expectEqual(exp.online, b.online);
            try testing.expectEqual(exp.same_account, a.same_account);
            try testing.expectEqual(exp.same_account, b.same_account);
            try testing.expectEqualStrings(exp.group, a.group);
            try testing.expectEqualStrings(exp.group, b.group);
            try testing.expect(std.mem.indexOf(u8, a.alias, "SUPER_SECRET") == null);
            try testing.expect(std.mem.indexOf(u8, a.group, "SUPER_SECRET") == null);
        }

        // Unexpected msg_ids must be rejected
        const bad_mid: u64 = 300 + rng.uintLessThan(u64, 500);
        var n_bad: wire.Builder = .init(testing.allocator);
        defer n_bad.deinit();
        try n_bad.int(1, bad_mid);
        try n_bad.bytes(3, res_a.buf.items);
        const f_bad = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n_bad.buf.items);
        defer testing.allocator.free(f_bad);
        try testing.expectError(error.UnexpectedResponse, proto_device.parseDeviceListResp(arena, f_bad));
    }
}

test "prop(aa6ef38): parseErrorResp soundness and completeness for msg_id=249 and sub_type=12" {
    var prng = std.Random.DefaultPrng.init(0xaa6ef3803);
    const rng = prng.random();

    for (0..300) |_| {
        const is_err_envelope = rng.boolean();
        const msg_id: u64 = if (is_err_envelope and rng.boolean()) 249 else (10 + rng.uintLessThan(u64, 230));
        const sub_type: u64 = if (is_err_envelope and msg_id != 249) 12 else rng.uintLessThan(u64, 11);
        const code: u64 = if (rng.uintLessThan(u8, 8) == 0) 0 else (1 + rng.uintLessThan(u64, 50000));
        const depth = rng.uintLessThan(usize, 5);

        var msg_buf: [24]u8 = undefined;
        const msg = randAscii(rng, msg_buf[0 .. 1 + rng.uintLessThan(usize, 20)]);

        var inner: wire.Builder = .init(testing.allocator);
        defer inner.deinit();
        if (code != 0) try inner.int(1, code);
        try inner.bytes(2, msg);

        for (0..depth) |_| {
            const wrapped = try wire.wrapBytes(testing.allocator, 4, inner.buf.items);
            defer testing.allocator.free(wrapped);
            inner.buf.clearRetainingCapacity();
            try inner.buf.appendSlice(testing.allocator, wrapped);
        }

        var notify: wire.Builder = .init(testing.allocator);
        defer notify.deinit();
        try notify.int(1, msg_id);
        if (sub_type != 0) try notify.int(2, sub_type);
        try notify.bytes(3, inner.buf.items);

        const frame = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, notify.buf.items);
        defer testing.allocator.free(frame);

        const got = local.parseErrorResp(frame);
        if (!is_err_envelope or code == 0 or depth > 3) {
            try testing.expect(got == null);
        } else {
            const e = got orelse return error.TestUnexpectedResult;
            try testing.expectEqual(code, e.code);
            try testing.expectEqualStrings(msg, e.message);
        }
    }
}

test "prop(aa6ef38): Linux termios struct size and non-TTY ENOTTY safety" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try testing.expectEqual(@as(usize, 44), @sizeOf(std.posix.termios));

    var fds: [2]std.posix.fd_t = undefined;
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.pipe2(&fds, .{ .CLOEXEC = true })));
    defer {
        _ = std.os.linux.close(fds[0]);
        _ = std.os.linux.close(fds[1]);
    }
    for (0..20) |_| {
        try testing.expectError(error.NotATerminal, tty.Raw.enter(fds[0]));
        try testing.expectError(error.NotATerminal, tty.Raw.noEcho(fds[0]));
    }
}

test "prop(f046620): msg_id=224 envelope transparency, field 4 never parsed as rule, parseInnerError soundness" {
    var prng = std.Random.DefaultPrng.init(0xf04662001);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..150) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();

        // Build a synthetic PortMappingRule and ALSO place valid serialized rule bytes inside field 4 (mac_id)
        var fake_mac_rule: wire.Builder = .init(testing.allocator);
        defer fake_mac_rule.deinit();
        try fake_mac_rule.bytes(1, "phantom-rule-in-f4");
        try fake_mac_rule.bytes(3, "999999999");

        var real_rule: wire.Builder = .init(testing.allocator);
        defer real_rule.deinit();
        var rid_buf: [10]u8 = undefined;
        const rid = randAscii(rng, rid_buf[0 .. 3 + rng.uintLessThan(usize, 7)]);
        try real_rule.bytes(1, rid);
        try real_rule.bytes(3, "123456789");
        try real_rule.bytes(4, "svc");
        try real_rule.bytes(5, "127.0.0.1");
        const lp: u16 = 1024 + rng.uintLessThan(u16, 60000);
        const rp: u16 = 1 + rng.uintLessThan(u16, 65000);
        try real_rule.int(6, lp);
        try real_rule.int(7, rp);
        try real_rule.int(8, if (rng.boolean()) 1 else 2);

        var bare_list: wire.Builder = .init(testing.allocator);
        defer bare_list.deinit();
        try bare_list.int(1, 0);
        try bare_list.bytes(4, fake_mac_rule.buf.items);
        const has_rule = rng.boolean();
        if (has_rule) try bare_list.bytes(5, real_rule.buf.items);

        var env_list: wire.Builder = .init(testing.allocator);
        defer env_list.deinit();
        try env_list.int(1, 20041);
        try env_list.bytes(2, bare_list.buf.items);

        const r_bare = try proto_portmap.parseRuleListRes(arena, bare_list.buf.items);
        const r_env = try proto_portmap.parseRuleListRes(arena, env_list.buf.items);
        try testing.expectEqual(r_bare.len, r_env.len);
        try testing.expectEqual(@as(usize, if (has_rule) 1 else 0), r_bare.len);
        if (has_rule) {
            try testing.expectEqualStrings(rid, r_bare[0].rule_id);
            try testing.expectEqualStrings(rid, r_env[0].rule_id);
            try testing.expectEqual(lp, r_env[0].local_port);
            try testing.expectEqual(rp, r_env[0].target_port);
        }

        // Random bytes fuzz must never panic or leak
        var fuzz: [64]u8 = undefined;
        const fslice = randBytes(rng, fuzz[0..rng.uintLessThan(usize, fuzz.len)]);
        _ = proto_portmap.unwrapEnvelope(fslice);
        _ = proto_portmap.parseInnerError(fslice);
        _ = proto_portmap.parseRuleListRes(arena, fslice) catch {};
        _ = proto_portmap.parseConnectResult(arena, fslice) catch {};
        _ = proto_portmap.parseMutateRuleRes(arena, fslice) catch {};
    }
}

test "prop(f046620): encodeMutateRuleReq outer and inner userid parity across actions and fields" {
    var prng = std.Random.DefaultPrng.init(0xf04662002);
    const rng = prng.random();

    for (0..200) |_| {
        var uid_buf: [12]u8 = undefined;
        const uid = if (rng.uintLessThan(u8, 4) == 0) "" else randDigits(rng, uid_buf[0 .. 4 + rng.uintLessThan(usize, 8)]);
        var dev_buf: [9]u8 = undefined;
        const dev = randDigits(rng, &dev_buf);
        const action: proto_portmap.MutateAction = if (rng.boolean()) .create else .delete;
        const rid: ?[]const u8 = if (action == .delete) "rule-7" else null;
        const proto: proto_portmap.Proto = if (rng.boolean()) .tcp else .udp;
        const spec: ?proto_portmap.ForwardSpec = if (action == .create) .{
            .bind = "127.0.0.1",
            .local_port = rng.int(u16),
            .target_host = "10.0.0.1",
            .target_port = 1 + rng.uintLessThan(u16, 65534),
        } else null;

        const req = try proto_portmap.encodeMutateRuleReq(testing.allocator, action, uid, dev, rid, "nm", proto, spec);
        defer testing.allocator.free(req);
        const outer = wire.blob(req, local.client_field.mutate_port_mapping_rule) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(?u64, @backingInt(action)), wire.uint(outer, 2));
        const rule = wire.blob(outer, 3) orelse return error.TestUnexpectedResult;
        if (uid.len == 0) {
            try testing.expect(wire.blob(outer, 1) == null);
            try testing.expect(wire.blob(rule, 2) == null);
        } else {
            try testing.expectEqualStrings(uid, wire.blob(outer, 1).?);
            try testing.expectEqualStrings(uid, wire.blob(rule, 2).?);
        }
        try testing.expectEqualStrings(dev, wire.blob(rule, 3).?);
    }
}

test "prop(d3e8ae0): encodeClientCmdText omits packet_type=0 and encodeClientCmdCommand round-trips" {
    var prng = std.Random.DefaultPrng.init(0xd3e8ae001);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..300) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        var text_buf: [128]u8 = undefined;
        const text = randBytes(rng, text_buf[0..rng.uintLessThan(usize, text_buf.len)]);
        const flag = rng.boolean();
        const code = rng.int(u32);

        const t_c2h = try proto_term.encodeClientCmdText(testing.allocator, text, flag);
        defer testing.allocator.free(t_c2h);
        const t_inner = wire.blob(t_c2h, proto_term.peer_field.c2h_cmd_event) orelse return error.TestUnexpectedResult;
        try testing.expect(!wire.hasField(t_inner, &.{1}));
        try testing.expectEqual(text.len != 0, wire.hasField(t_inner, &.{2}));
        try testing.expectEqual(flag, wire.hasField(t_inner, &.{4}));
        const parsed_t = try proto_term.parsePacket(arena, t_inner);
        try testing.expectEqual(@as(u32, 0), parsed_t.packet_type);
        try testing.expectEqualStrings(text, parsed_t.text);
        try testing.expectEqual(flag, parsed_t.flag);

        const c_c2h = try proto_term.encodeClientCmdCommand(testing.allocator, code, flag);
        defer testing.allocator.free(c_c2h);
        const c_inner = wire.blob(c_c2h, proto_term.peer_field.c2h_cmd_event) orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(?u64, 1), wire.uint(c_inner, 1));
        try testing.expectEqual(code != 0, wire.hasField(c_inner, &.{3}));
        const parsed_c = try proto_term.parsePacket(arena, c_inner);
        try testing.expectEqual(@as(u32, 1), parsed_c.packet_type);
        try testing.expectEqual(@as(u64, code), parsed_c.seq);
        try testing.expectEqual(flag, parsed_c.flag);
    }
}

test "prop(d3e8ae0 + 7f366a9): relay_fd vs peer_fd separation, unprefixed outgoing mtype=101, NUL-sliced session_key" {
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0x7f366a901);
    const rng = prng.random();

    for (0..8) |_| {
        const rfd: u32 = 1000 + rng.uintLessThan(u32, 0xffff_0000);
        const pfd: u32 = 1 + rng.uintLessThan(u32, 999);
        var key_prefix_buf: [16]u8 = undefined;
        const key_prefix = randAscii(rng, key_prefix_buf[0 .. 4 + rng.uintLessThan(usize, 12)]);
        var suffix_buf: [16]u8 = undefined;
        const suffix = randBytes(rng, &suffix_buf);
        const full_sess_key = try std.mem.concat(testing.allocator, u8, &.{ key_prefix, "\x00", suffix });
        defer testing.allocator.free(full_sess_key);

        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        const Ctx = struct {
            rfd: u32,
            pfd: u32,
            sess_key: []const u8,
            key_prefix: []const u8,
            rport: u16,

            fn serveIpc(s: *net.Server, s_io: Io, rport: u16) !void {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                try sendIpcAuthBanner(testing.allocator, conn, s_io, "111222333");
                const req = try readTcpFrame(testing.allocator, conn, s_io);
                testing.allocator.free(req);
                const ticket = try proto_term.encodeTestCmdConnRes(testing.allocator, "127.0.0.1", rport, "cer-p", "234567890");
                defer testing.allocator.free(ticket);
                try writeTcpFrame(conn, s_io, ticket);
            }

            fn serveRelay(s: *relay.TestServer, s_io: Io, ctx: @This()) !void {
                const conn = try s.srv.accept(s_io);
                defer conn.close(s_io);

                const f_auth = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                defer f_auth.deinit(testing.allocator);

                const fd_body = try forward.encodeForwardConnect(testing.allocator, ctx.rfd);
                defer testing.allocator.free(fd_body);
                try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_body);

                const peer_body = try forward.encodeForwardConnect(testing.allocator, ctx.pfd);
                defer testing.allocator.free(peer_body);
                try relay.TestServer.writeFrame(conn, s_io, .forward_connect, peer_body);

                // Expect peer_auth prefixed by relay_fd (NOT peer_fd), and AuthRequest.f1 == bswap(relay_fd)
                const pa = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                defer pa.deinit(testing.allocator);
                try testing.expectEqual(relay.MsgType.peer_auth, pa.msg_type);
                const stripped = try relay.Client.stripPeerPrefix(pa.body);
                try testing.expectEqual(ctx.rfd, stripped.peer_fd);

                const init_key = crypto_ss.masterKeyForAuth("pw-x", "234567890");
                const dec_pa = try crypto_ss.decryptPacket(testing.allocator, init_key, stripped.payload);
                defer testing.allocator.free(dec_pa);
                const ar = wire.blob(dec_pa, proto_term.peer_field.c2h_auth_request) orelse return error.ProtocolError;
                try testing.expectEqual(@as(?u64, @byteSwap(ctx.rfd)), wire.uint(ar, 1));

                // Send encrypted AuthResult with NUL-padded session_key
                const ok_plain = try proto_term.encodeTestHostAuthResult(testing.allocator, .ok, 1, "win", "5.5", ctx.sess_key);
                defer testing.allocator.free(ok_plain);
                const ok_enc = try crypto_ss.encryptPacket(testing.allocator, s_io, init_key, ok_plain);
                defer testing.allocator.free(ok_enc);
                const pa_out = try testing.allocator.alloc(u8, 4 + ok_enc.len);
                defer testing.allocator.free(pa_out);
                std.mem.writeInt(u32, pa_out[0..4], ctx.pfd, .big);
                @memcpy(pa_out[4..], ok_enc);
                try relay.TestServer.writeFrame(conn, s_io, .peer_auth, pa_out);

                // Expect unprefixed mtype=101 encrypted with evpBytesToKey(key_prefix)
                const rekey = crypto_ss.evpBytesToKey(ctx.key_prefix);
                const pd = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                defer pd.deinit(testing.allocator);
                try testing.expectEqual(relay.MsgType.peer_data, pd.msg_type);
                const dec_pd = try crypto_ss.decryptPacket(testing.allocator, rekey, pd.body);
                defer testing.allocator.free(dec_pd);
                const pkt = wire.blob(dec_pd, proto_term.peer_field.c2h_cmd_event) orelse return error.ProtocolError;
                try testing.expectEqualStrings("ping-prop", wire.blob(pkt, 2).?);

                // Expect CMD heartbeat mtype=7 using relay_fd
                const hb = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                defer hb.deinit(testing.allocator);
                try testing.expectEqual(relay.MsgType.forward_break, hb.msg_type);
                try testing.expectEqual(@as(?u64, ctx.rfd), wire.uint(hb.body, 1));
            }
        };

        const ctx: Ctx = .{ .rfd = rfd, .pfd = pfd, .sess_key = full_sess_key, .key_prefix = key_prefix, .rport = relay_srv.port() };
        var t_ipc = try io.concurrent(Ctx.serveIpc, .{ &ipc_srv, io, relay_srv.port() });
        defer t_ipc.cancel(io) catch {};
        var t_rel = try io.concurrent(Ctx.serveRelay, .{ &relay_srv, io, ctx });
        defer t_rel.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer };

        const opened = try cmd_session.Session.open(&app, .{
            .ipc_addr = addr,
            .target_id = "234567890",
            .target_alias = "",
            .external_device = true,
            .password = "pw-x",
        }, null);
        try testing.expect(opened == .ok);
        var sess = opened.ok;
        defer sess.close();
        try sess.sendCmdText("ping-prop", false);
        try sess.sendHeartbeat();

        try t_ipc.await(io);
        try t_rel.await(io);
    }

    // Verify relay_fd == 0 rejection in Session.open and peer_fd heartbeat in RelayTransport
    {
        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        const ZeroFd = struct {
            fn serveIpc(s: *net.Server, s_io: Io, rport: u16) !void {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                try sendIpcAuthBanner(testing.allocator, conn, s_io, "111222333");
                const req = try readTcpFrame(testing.allocator, conn, s_io);
                testing.allocator.free(req);
                const ticket = try proto_term.encodeTestCmdConnRes(testing.allocator, "127.0.0.1", rport, "cer-z", "234567890");
                defer testing.allocator.free(ticket);
                try writeTcpFrame(conn, s_io, ticket);
            }

            fn serveRelay(s: *relay.TestServer, s_io: Io) !void {
                // 1. Send ForwardConnect without ForwardFd (relay_fd=0) -> Session.open rejects
                {
                    const conn = try s.srv.accept(s_io);
                    defer conn.close(s_io);
                    const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    f.deinit(testing.allocator);
                    const peer_body = try forward.encodeForwardConnect(testing.allocator, 9);
                    defer testing.allocator.free(peer_body);
                    try relay.TestServer.writeFrame(conn, s_io, .forward_connect, peer_body);
                    while (true) {
                        const rf = relay.TestServer.readFrame(testing.allocator, conn, s_io) catch break;
                        rf.deinit(testing.allocator);
                        if (rf.msg_type == .forward_disconn) break;
                    }
                }
                // 2. RelayTransport.sendHeartbeat uses peer_fd (99), not relay_fd (777)
                {
                    const conn = try s.srv.accept(s_io);
                    defer conn.close(s_io);
                    const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    f.deinit(testing.allocator);
                    const fd_b = try forward.encodeForwardConnect(testing.allocator, 777);
                    defer testing.allocator.free(fd_b);
                    try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_b);
                    const pf_b = try forward.encodeForwardConnect(testing.allocator, 99);
                    defer testing.allocator.free(pf_b);
                    try relay.TestServer.writeFrame(conn, s_io, .forward_connect, pf_b);
                    const hb = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    defer hb.deinit(testing.allocator);
                    try testing.expectEqual(relay.MsgType.forward_break, hb.msg_type);
                    try testing.expectEqual(@as(?u64, 99), wire.uint(hb.body, 1));
                }
            }
        };

        var t_ipc = try io.concurrent(ZeroFd.serveIpc, .{ &ipc_srv, io, relay_srv.port() });
        defer t_ipc.cancel(io) catch {};
        var t_rel = try io.concurrent(ZeroFd.serveRelay, .{ &relay_srv, io });
        defer t_rel.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer };

        const res = try cmd_session.Session.open(&app, .{
            .ipc_addr = addr,
            .target_id = "234567890",
            .target_alias = "",
            .external_device = true,
            .password = "pw",
        }, null);
        try testing.expect(res == .exit);
        try testing.expectEqual(Exit.connect, res.exit);

        var tr = try transport.RelayTransport.connect(testing.allocator, io, "127.0.0.1", relay_srv.port(), "cer");
        defer tr.close();
        try tr.sendHeartbeat();

        try t_ipc.await(io);
        try t_rel.await(io);
    }
}

test "prop(7f366a9): resolveTarget decision table for 9-digit fallback vs explicit_user and Center errors" {
    const io = testing.io;
    for ([_]struct {
        query: []const u8,
        explicit_user: ?[]const u8,
        server_mode: enum { not_signed_in, eof, remote_10045, empty_list },
        want_ok_external: ?bool,
        want_exit: ?Exit,
    }{
        .{ .query = "123 456 789", .explicit_user = null, .server_mode = .not_signed_in, .want_ok_external = true, .want_exit = null },
        .{ .query = "123 456 789", .explicit_user = null, .server_mode = .eof, .want_ok_external = true, .want_exit = null },
        .{ .query = "123 456 789", .explicit_user = null, .server_mode = .empty_list, .want_ok_external = true, .want_exit = null },
        .{ .query = "123 456 789", .explicit_user = null, .server_mode = .remote_10045, .want_ok_external = null, .want_exit = .remote },
        .{ .query = "123 456 789", .explicit_user = "10001", .server_mode = .not_signed_in, .want_ok_external = null, .want_exit = .not_signed_in },
        .{ .query = "123 456 789", .explicit_user = "10001", .server_mode = .eof, .want_ok_external = null, .want_exit = .connect },
        .{ .query = "linux-host", .explicit_user = null, .server_mode = .not_signed_in, .want_ok_external = null, .want_exit = .not_signed_in },
        .{ .query = "linux-host", .explicit_user = null, .server_mode = .eof, .want_ok_external = null, .want_exit = .connect },
    }) |sc| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const root = try tmp.dir.realPathFileAlloc(io, ".", arena);

        var env: std.process.Environ.Map = .init(arena);
        try env.put("HOME", root);
        try env.put("TODESKCLI_CONFIG", "/nonexistent/cfg.json");
        const data_dir = switch (builtin.os.tag) {
            .windows => "ToDesk",
            .macos => "Library/Application Support/ToDesk",
            else => ".local/share/todesk",
        };
        try tmp.dir.createDirPath(io, data_dir);
        const acct = try std.fs.path.join(arena, &.{ data_dir, "apps_10001.json" });
        try tmp.dir.writeFile(io, .{ .sub_path = acct, .data = "[]" });

        var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

        const Srv = struct {
            fn run(s: *net.Server, s_io: Io, mode: @TypeOf(sc.server_mode)) !void {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                try sendIpcAuthBanner(testing.allocator, conn, s_io, "111222333");
                const req = try readTcpFrame(testing.allocator, conn, s_io);
                testing.allocator.free(req);
                switch (mode) {
                    .eof => return,
                    .empty_list => {
                        const empty = try proto_device.encodeTestDeviceListResp(testing.allocator, &.{});
                        defer testing.allocator.free(empty);
                        try writeTcpFrame(conn, s_io, empty);
                    },
                    .not_signed_in, .remote_10045 => {
                        const code: u64 = if (mode == .not_signed_in) 10027 else 10045;
                        var rm: wire.Builder = .init(testing.allocator);
                        defer rm.deinit();
                        try rm.int(1, code);
                        try rm.bytes(2, "err");
                        var n: wire.Builder = .init(testing.allocator);
                        defer n.deinit();
                        try n.int(1, 249);
                        try n.int(2, 12);
                        try n.bytes(3, rm.buf.items);
                        const f = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
                        defer testing.allocator.free(f);
                        try writeTcpFrame(conn, s_io, f);
                    },
                }
            }
        };
        var task = try io.concurrent(Srv.run, .{ &srv, io, sc.server_mode });
        defer task.cancel(io) catch {};

        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena, .env = &env, .out = &out_w.writer, .err = &err_w.writer, .ipc_override = addr };

        const res = try cmd_session.resolveTarget(&app, .{
            .raw_query = sc.query,
            .cli_user = sc.explicit_user,
            .cli_pass = null,
            .prompt_password = false,
        });
        try task.await(io);
        if (sc.want_ok_external) |ext| {
            try testing.expect(res == .ok);
            try testing.expectEqual(ext, res.ok.external_device);
        } else {
            try testing.expect(res == .exit);
            try testing.expectEqual(sc.want_exit.?, res.exit);
        }
    }

    // With an explicit password and no explicit user/team, a 9-digit device code must skip IPC completely.
    var tmp_skip = testing.tmpDir(.{});
    defer tmp_skip.cleanup();
    var arena_skip_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_skip_state.deinit();
    const arena_skip = arena_skip_state.allocator();
    const root_skip = try tmp_skip.dir.realPathFileAlloc(io, ".", arena_skip);
    var env_skip: std.process.Environ.Map = .init(arena_skip);
    try env_skip.put("HOME", root_skip);
    try env_skip.put("TODESKCLI_CONFIG", "/nonexistent/cfg.json");
    var out_skip: Io.Writer.Allocating = .init(testing.allocator);
    defer out_skip.deinit();
    var err_skip: Io.Writer.Allocating = .init(testing.allocator);
    defer err_skip.deinit();
    var app_skip: App = .{
        .io = io,
        .gpa = testing.allocator,
        .arena = arena_skip,
        .env = &env_skip,
        .out = &out_skip.writer,
        .err = &err_skip.writer,
        .ipc_override = "127.0.0.1:1",
    };
    const skipped = try cmd_session.resolveTarget(&app_skip, .{
        .raw_query = "123 456 789",
        .cli_user = null,
        .cli_pass = "pw",
    });
    try testing.expect(skipped == .ok);
    try testing.expect(skipped.ok.external_device);
    try testing.expectEqualStrings("123456789", skipped.ok.target_id);
    try testing.expectEqualStrings("pw", skipped.ok.password.?);
}

test "prop(d3e8ae0): processClassicLine algebraic oracle and LineSplitter chunk-split invariance" {
    var prng = std.Random.DefaultPrng.init(0xd3e8ae002);
    const rng = prng.random();

    for (0..400) |_| {
        const esc: ?u8 = if (rng.uintLessThan(u8, 4) == 0) null else if (rng.boolean()) '~' else '!';
        var buf: [40]u8 = undefined;
        const base_len = rng.uintLessThan(usize, 24);
        var raw = randAscii(rng, buf[0..base_len]);
        if (esc) |c| {
            switch (rng.uintLessThan(u8, 5)) {
                0 => {
                    buf[0] = c;
                    buf[1] = '.';
                    raw = buf[0..2];
                },
                1 => {
                    buf[0] = c;
                    buf[1] = '?';
                    raw = buf[0..2];
                },
                2 => if (base_len >= 2) {
                    buf[0] = c;
                    buf[1] = c;
                },
                else => {},
            }
        }
        const eol: []const u8 = switch (rng.uintLessThan(u8, 3)) {
            0 => "",
            1 => "\n",
            else => "\r\n",
        };
        const full = try std.mem.concat(testing.allocator, u8, &.{ raw, eol });
        defer testing.allocator.free(full);

        const act = cmd_terminal.processClassicLine(full, esc);
        if (esc) |c| {
            if (raw.len == 2 and raw[0] == c and raw[1] == '.') {
                try testing.expectEqual(cmd_terminal.ClassicLineAction.detach, act);
                continue;
            }
            if (raw.len == 2 and raw[0] == c and raw[1] == '?') {
                try testing.expectEqual(cmd_terminal.ClassicLineAction.help, act);
                continue;
            }
            if (raw.len >= 2 and raw[0] == c and raw[1] == c) {
                try testing.expectEqualStrings(raw[1..], act.send);
                continue;
            }
        }
        try testing.expectEqualStrings(raw, act.send);
    }

    // LineSplitter chunk-split invariance
    const stream = "alpha\nbeta\r\n\ngamma\r\ndelta";
    var splitter: cmd_terminal.LineSplitter = .{};
    defer splitter.deinit(testing.allocator);
    var collected: std.ArrayList([]u8) = .empty;
    defer {
        for (collected.items) |it| testing.allocator.free(it);
        collected.deinit(testing.allocator);
    }
    var pos: usize = 0;
    while (pos < stream.len) {
        const step = @min(1 + rng.uintLessThan(usize, 5), stream.len - pos);
        try splitter.append(testing.allocator, stream[pos .. pos + step]);
        pos += step;
        while (splitter.nextLine()) |ln| try collected.append(testing.allocator, try testing.allocator.dupe(u8, ln));
        splitter.compact();
    }
    try testing.expectEqual(@as(usize, 4), collected.items.len);
    try testing.expectEqualStrings("alpha\n", collected.items[0]);
    try testing.expectEqualStrings("beta\r\n", collected.items[1]);
    try testing.expectEqualStrings("\n", collected.items[2]);
    try testing.expectEqualStrings("gamma\r\n", collected.items[3]);
    try testing.expectEqualStrings("delta", splitter.remaining());
}

test "prop(d3e8ae0): readVec yields short writes immediately without waiting for full buffer" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0xd3e8ae003);
    const rng = prng.random();

    var fds: [2]std.posix.fd_t = undefined;
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.pipe2(&fds, .{ .CLOEXEC = true })));
    const rf: Io.File = .{ .handle = fds[0], .flags = .{ .nonblocking = false } };
    const wf: Io.File = .{ .handle = fds[1], .flags = .{ .nonblocking = false } };
    defer rf.close(io);
    defer wf.close(io);

    var rbuf: [4096]u8 = undefined;
    var r = rf.readerStreaming(io, &rbuf);
    var chunk: [4096]u8 = undefined;
    var msg: [64]u8 = undefined;

    for (0..25) |_| {
        const k = 1 + rng.uintLessThan(usize, 63);
        const payload = randAscii(rng, msg[0..k]);
        var w = wf.writerStreaming(io, &.{});
        try w.interface.writeAll(payload);
        try w.interface.flush();

        var iov: [1][]u8 = .{&chunk};
        const n = try r.interface.readVec(&iov);
        try testing.expectEqual(k, n);
        try testing.expectEqualStrings(payload, chunk[0..n]);
    }
}

test "prop(0465b8e): discoverToDeskUserId Linux 4-dir priority order, relative XDG rejection, empty-env isolation" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0x0465b8e01);
    const rng = prng.random();

    for (0..16) |iter| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const root = try tmp.dir.realPathFileAlloc(io, ".", arena);

        var env: std.process.Environ.Map = .init(arena);
        if (iter == 0) {
            try testing.expect(config.discoverToDeskUserId(arena, io, &env, "") == null);
            continue;
        }
        try env.put("HOME", root);

        const xdg_cfg_rel = rng.boolean();
        const xdg_data_rel = rng.boolean();
        const xdg_cfg_abs = try std.fs.path.join(arena, &.{ root, "xcfg" });
        const xdg_data_abs = try std.fs.path.join(arena, &.{ root, "xdata" });
        try env.put("XDG_CONFIG_HOME", if (xdg_cfg_rel) "rel-cfg" else xdg_cfg_abs);
        try env.put("XDG_DATA_HOME", if (xdg_data_rel) "rel-data" else xdg_data_abs);

        // Populate all 4 possible directories randomly and check strict priority oracle
        const specs = [_]struct { active: bool, rel: []const u8, uid: []const u8 }{
            .{ .active = !xdg_cfg_rel and rng.boolean(), .rel = "xcfg/todesk", .uid = "11111" },
            .{ .active = rng.boolean(), .rel = ".config/todesk", .uid = "22222" },
            .{ .active = !xdg_data_rel and rng.boolean(), .rel = "xdata/todesk", .uid = "33333" },
            .{ .active = rng.boolean(), .rel = ".local/share/todesk", .uid = "44444" },
        };
        var expected: ?[]const u8 = null;
        for (specs) |sp| {
            if (!sp.active) continue;
            if (expected == null) expected = sp.uid;
            try tmp.dir.createDirPath(io, sp.rel);
            const fname = try std.fmt.allocPrint(arena, "{s}/apps_{s}.json", .{ sp.rel, sp.uid });
            try tmp.dir.writeFile(io, .{ .sub_path = fname, .data = "[]" });
        }
        const got = config.discoverToDeskUserId(arena, io, &env, "");
        if (expected) |exp| {
            try testing.expectEqualStrings(exp, got orelse "");
        } else {
            try testing.expect(got == null);
        }
    }
}

test "prop(7f366a9): recvCmdTicketResponse and portmap.recvResponse skip interleaved noise without leaking" {
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0x7f366a902);
    const rng = prng.random();

    for (0..16) |iter| {
        const k_noise = (iter * 7) % 70; // covers <64 and >=64
        const is_cmd = (iter % 2 == 0);
        const resp_kind: tools_portmap.Response = switch (iter % 3) {
            0 => .connect,
            1 => .rule_list,
            else => .rule_mutation,
        };

        var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

        const NoiseSrv = struct {
            fn run(s: *net.Server, s_io: Io, k: usize, cmd_mode: bool, rk: tools_portmap.Response, seed: u64) !void {
                var r = std.Random.DefaultPrng.init(seed);
                const rand = r.random();
                const conn = try s.accept(s_io);
                defer conn.close(s_io);

                for (0..k) |_| {
                    const kind = rand.uintLessThan(u8, 3);
                    if (kind == 0) {
                        const push = try local.encodeOuterBytes(testing.allocator, local.server_field.abtest_push, "x");
                        defer testing.allocator.free(push);
                        try writeTcpFrame(conn, s_io, push);
                    } else if (kind == 1) {
                        var n: wire.Builder = .init(testing.allocator);
                        defer n.deinit();
                        try n.int(1, 248);
                        try n.bytes(3, "notice");
                        const f = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
                        defer testing.allocator.free(f);
                        try writeTcpFrame(conn, s_io, f);
                    } else {
                        var env: wire.Builder = .init(testing.allocator);
                        defer env.deinit();
                        try env.int(1, 20005);
                        try env.bytes(2, "");
                        var n: wire.Builder = .init(testing.allocator);
                        defer n.deinit();
                        try n.int(1, local.center_msg.port_mapping_connect_resp);
                        try n.bytes(3, env.buf.items);
                        const f = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
                        defer testing.allocator.free(f);
                        try writeTcpFrame(conn, s_io, f);
                    }
                }
                if (k < 64) {
                    if (cmd_mode) {
                        const ok = try proto_term.encodeTestCmdConnRes(testing.allocator, "127.0.0.1", 443, "cer", "123456789");
                        defer testing.allocator.free(ok);
                        try writeTcpFrame(conn, s_io, ok);
                    } else {
                        var env: wire.Builder = .init(testing.allocator);
                        defer env.deinit();
                        try env.int(1, @backingInt(rk));
                        try env.bytes(2, "");
                        var n: wire.Builder = .init(testing.allocator);
                        defer n.deinit();
                        try n.int(1, local.center_msg.port_mapping_connect_resp);
                        try n.bytes(3, env.buf.items);
                        const ok = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
                        defer testing.allocator.free(ok);
                        try writeTcpFrame(conn, s_io, ok);
                    }
                }
            }
        };

        var task = try io.concurrent(NoiseSrv.run, .{ &srv, io, k_noise, is_cmd, resp_kind, rng.int(u64) });
        defer task.cancel(io) catch {};
        var client = try ipc.Client.connect(testing.allocator, io, addr);
        defer client.close();

        const res = if (is_cmd) cmd_session.recvCmdTicketResponse(&client) else tools_portmap.recvResponse(&client, resp_kind);
        if (k_noise >= 64) {
            try testing.expectError(error.UnexpectedResponse, res);
        } else {
            const frame = try res;
            testing.allocator.free(frame);
        }
        try task.await(io);
    }
}

test "prop(7f366a9): Session.open closes failed relays and retries invalid_password at most once" {
    const io = testing.io;
    for ([_]struct { first_status: proto_term.AuthStatus, second_status: proto_term.AuthStatus, provide_retry: bool, expected_calls: usize, want_ok: bool }{
        .{ .first_status = .invalid_password, .second_status = .ok, .provide_retry = true, .expected_calls = 1, .want_ok = true },
        .{ .first_status = .invalid_password, .second_status = .invalid_password, .provide_retry = true, .expected_calls = 1, .want_ok = false },
        .{ .first_status = .invalid_password, .second_status = .ok, .provide_retry = false, .expected_calls = 0, .want_ok = false },
        .{ .first_status = .access_denied, .second_status = .ok, .provide_retry = true, .expected_calls = 0, .want_ok = false },
    }) |sc| {
        const attempts: usize = if (sc.first_status == .invalid_password and sc.provide_retry) 2 else 1;
        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        const Helper = struct {
            var retry_calls: usize = 0;
            var give_retry: bool = false;

            fn prompt(_: *App) !?[]const u8 {
                retry_calls += 1;
                return if (give_retry) "retry-pw" else null;
            }

            fn runIpc(s: *net.Server, s_io: Io, rport: u16, count: usize) !void {
                for (0..count) |_| {
                    const conn = try s.accept(s_io);
                    defer conn.close(s_io);
                    try sendIpcAuthBanner(testing.allocator, conn, s_io, "111222333");
                    const req = try readTcpFrame(testing.allocator, conn, s_io);
                    testing.allocator.free(req);
                    const ticket = try proto_term.encodeTestCmdConnRes(testing.allocator, "127.0.0.1", rport, "cer", "234567890");
                    defer testing.allocator.free(ticket);
                    try writeTcpFrame(conn, s_io, ticket);
                }
            }

            fn runRelay(s: *relay.TestServer, s_io: Io, s1: proto_term.AuthStatus, s2: proto_term.AuthStatus, count: usize) !void {
                for (0..count) |idx| {
                    const conn = try s.srv.accept(s_io);
                    defer conn.close(s_io);
                    const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    f.deinit(testing.allocator);
                    const fd_b = try forward.encodeForwardConnect(testing.allocator, 42);
                    defer testing.allocator.free(fd_b);
                    try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_b);
                    const pf_b = try forward.encodeForwardConnect(testing.allocator, 1);
                    defer testing.allocator.free(pf_b);
                    try relay.TestServer.writeFrame(conn, s_io, .forward_connect, pf_b);

                    const pa = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    pa.deinit(testing.allocator);

                    const st = if (idx == 0) s1 else s2;
                    const ar = try proto_term.encodeTestHostAuthResult(testing.allocator, st, 1, "win", "5.5", "k");
                    defer testing.allocator.free(ar);
                    const pw: []const u8 = if (idx == 0) "init-pw" else "retry-pw";
                    const key = crypto_ss.masterKeyForAuth(pw, "234567890");
                    const enc = try crypto_ss.encryptPacket(testing.allocator, s_io, key, ar);
                    defer testing.allocator.free(enc);
                    const out = try testing.allocator.alloc(u8, 4 + enc.len);
                    defer testing.allocator.free(out);
                    std.mem.writeInt(u32, out[0..4], 1, .big);
                    @memcpy(out[4..], enc);
                    try relay.TestServer.writeFrame(conn, s_io, .peer_auth, out);

                    // Verify client cleanly sends forward_disconn / closes socket on failure
                    while (true) {
                        const rf = relay.TestServer.readFrame(testing.allocator, conn, s_io) catch break;
                        rf.deinit(testing.allocator);
                        if (rf.msg_type == .forward_disconn) break;
                    }
                }
            }
        };

        Helper.retry_calls = 0;
        Helper.give_retry = sc.provide_retry;

        var t_ipc = try io.concurrent(Helper.runIpc, .{ &ipc_srv, io, relay_srv.port(), attempts });
        defer t_ipc.cancel(io) catch {};
        var t_rel = try io.concurrent(Helper.runRelay, .{ &relay_srv, io, sc.first_status, sc.second_status, attempts });
        defer t_rel.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer };

        const opened = try cmd_session.Session.open(&app, .{
            .ipc_addr = addr,
            .target_id = "234567890",
            .target_alias = "",
            .external_device = true,
            .password = "init-pw",
        }, if (sc.provide_retry) &Helper.prompt else null);
        if (sc.want_ok) {
            try testing.expect(opened == .ok);
            var s = opened.ok;
            s.close();
        } else {
            try testing.expect(opened == .exit);
        }
        try testing.expectEqual(sc.expected_calls, Helper.retry_calls);
        try t_ipc.await(io);
        try t_rel.await(io);
    }
}

test "prop(7f366a9): tty.readPasswordFromFile strips CR, caps at 256B, preserves trailing stdin" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0x7f366a903);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..25) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        var fds: [2]std.posix.fd_t = undefined;
        try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.pipe2(&fds, .{ .CLOEXEC = true })));
        const rf: Io.File = .{ .handle = fds[0], .flags = .{ .nonblocking = false } };
        const wf: Io.File = .{ .handle = fds[1], .flags = .{ .nonblocking = false } };
        defer rf.close(io);

        var pw_buf: [320]u8 = undefined;
        const pw_len = rng.uintLessThan(usize, 300);
        const pw = randAscii(rng, pw_buf[0..pw_len]);
        const tail = "next-cmd\n";
        const use_crlf = rng.boolean();

        {
            defer wf.close(io);
            var w = wf.writerStreaming(io, &.{});
            try w.interface.writeAll(pw);
            try w.interface.writeAll(if (use_crlf) "\r\n" else "\n");
            try w.interface.writeAll(tail);
            try w.interface.flush();
        }

        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        const got_pw = try tty.readPasswordFromFile(arena, io, rf, &err_w.writer, "Prompt:");
        try testing.expectEqualStrings(pw[0..@min(pw_len, 256)], got_pw);

        var r = rf.readerStreaming(io, &.{});
        var rem_buf: [32]u8 = undefined;
        const n = try r.interface.readSliceShort(&rem_buf);
        try testing.expectEqualStrings(tail, rem_buf[0..n]);
    }
}

test "prop(f06679c): portmap EndOfStream maps to Exit.connect, never Exit.usage" {
    const io = testing.io;
    for ([_][]const [:0]const u8{
        &.{ "portmap", "list", "123456789", "--user", "10001" },
        &.{ "portmap", "add", "123456789", "--user", "10001", "-L", "2222:127.0.0.1:22" },
        &.{ "portmap", "rm", "123456789", "r1", "--user", "10001" },
        &.{ "portmap", "up", "123456789", "r1", "--user", "10001" },
        &.{ "portmap", "123456789", "-L", "2222:127.0.0.1:22" },
    }) |args| {
        var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

        const EofSrv = struct {
            fn run(s: *net.Server, s_io: Io) !void {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                try sendIpcAuthBanner(testing.allocator, conn, s_io, "123456789");
                const req = try readTcpFrame(testing.allocator, conn, s_io);
                testing.allocator.free(req);
                // Immediately close without replying
            }
        };
        var task = try io.concurrent(EofSrv.run, .{ &srv, io });
        defer task.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        try env.put("TODESKCLI_CONFIG", "/nonexistent/cfg.json");
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer, .ipc_override = addr };

        const exit = try cmd_portmap.run(&app, args[1..]);
        try testing.expectEqual(Exit.connect, exit);
        try task.await(io);
    }
}

test "prop: wire Builder/Iterator round-trip and random-byte fuzz totality" {
    var prng = std.Random.DefaultPrng.init(0x517e0001);
    const rng = prng.random();

    for (0..300) |_| {
        const f1: u32 = 1 + rng.uintLessThan(u32, 0x1fff_ffff);
        const f2: u32 = 1 + rng.uintLessThan(u32, 0x1fff_ffff);
        const v1 = rng.int(u64);
        var bbuf: [32]u8 = undefined;
        const blob_v = randBytes(rng, bbuf[0..rng.uintLessThan(usize, bbuf.len)]);

        var b: wire.Builder = .init(testing.allocator);
        defer b.deinit();
        try b.int(f1, v1);
        try b.bytes(f2, blob_v);
        try testing.expect(wire.valid(b.buf.items));
        if (f1 != f2) {
            try testing.expectEqual(@as(?u64, v1), wire.uint(b.buf.items, f1));
            try testing.expectEqualSlices(u8, blob_v, wire.blob(b.buf.items, f2).?);
        }
    }

    var fuzz: [128]u8 = undefined;
    for (0..2000) |_| {
        const slice = randBytes(rng, fuzz[0..rng.uintLessThan(usize, fuzz.len)]);
        const ok = wire.valid(slice);
        if (!ok) {
            try testing.expect(wire.uint(slice, 1) == null);
            try testing.expect(wire.blob(slice, 1) == null);
            try testing.expect(!wire.hasField(slice, &.{ 1, 2, 3 }));
        }
    }
}

test "prop: crypto_ss SIP004 round-trip and 100% single-bit tamper rejection" {
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0xc2790001);
    const rng = prng.random();

    for (0..120) |_| {
        var pw_buf: [24]u8 = undefined;
        var id_buf: [9]u8 = undefined;
        const pw = randAscii(rng, pw_buf[0..rng.uintLessThan(usize, 24)]);
        const id = randDigits(rng, &id_buf);
        const key = crypto_ss.masterKeyForAuth(pw, id);

        var pt_buf: [512]u8 = undefined;
        const pt = randBytes(rng, pt_buf[0..rng.uintLessThan(usize, pt_buf.len)]);
        const ct = try crypto_ss.encryptPacket(testing.allocator, io, key, pt);
        defer testing.allocator.free(ct);

        const dec = try crypto_ss.decryptPacket(testing.allocator, key, ct);
        defer testing.allocator.free(dec);
        try testing.expectEqualSlices(u8, pt, dec);

        // Flip 1 random bit anywhere in salt, ciphertext, or tag -> must fail auth
        const bit_idx = rng.uintLessThan(usize, ct.len * 8);
        ct[bit_idx / 8] ^= @as(u8, 1) << @intCast(bit_idx % 8);
        try testing.expectError(error.AuthenticationFailed, crypto_ss.decryptPacket(testing.allocator, key, ct));
    }
}

test "prop: ipc and relay framing coalesced vs fragmented stream invariance" {
    const io = testing.io;
    var prng = std.Random.DefaultPrng.init(0xf2a3e001);
    const rng = prng.random();

    for (0..8) |_| {
        var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

        var payloads: [6][64]u8 = undefined;
        var lens: [6]usize = undefined;
        for (0..6) |idx| {
            lens[idx] = rng.uintLessThan(usize, 64);
            _ = randBytes(rng, payloads[idx][0..lens[idx]]);
        }

        const FragSrv = struct {
            fn run(s: *net.Server, s_io: Io, p: *const [6][64]u8, l: *const [6]usize, seed: u64) !void {
                var r = std.Random.DefaultPrng.init(seed);
                const rand = r.random();
                const conn = try s.accept(s_io);
                defer conn.close(s_io);

                // Concatenate all 6 IPC frames, then send in random 1..7-byte TCP fragments!
                var stream_bytes: std.ArrayList(u8) = .empty;
                defer stream_bytes.deinit(testing.allocator);
                for (0..6) |idx| {
                    var hdr: [4]u8 = undefined;
                    std.mem.writeInt(u32, &hdr, @intCast(l[idx]), .little);
                    try stream_bytes.appendSlice(testing.allocator, &hdr);
                    try stream_bytes.appendSlice(testing.allocator, p[idx][0..l[idx]]);
                }
                var pos: usize = 0;
                var w = conn.writer(s_io, &.{});
                while (pos < stream_bytes.items.len) {
                    const step = @min(1 + rand.uintLessThan(usize, 7), stream_bytes.items.len - pos);
                    try w.interface.writeAll(stream_bytes.items[pos .. pos + step]);
                    try w.interface.flush();
                    pos += step;
                }
            }
        };

        var task = try io.concurrent(FragSrv.run, .{ &srv, io, &payloads, &lens, rng.int(u64) });
        defer task.cancel(io) catch {};
        var client = try ipc.Client.connect(testing.allocator, io, addr);
        defer client.close();

        for (0..6) |idx| {
            const got = try client.recvFrame();
            defer testing.allocator.free(got);
            try testing.expectEqualSlices(u8, payloads[idx][0..lens[idx]], got);
        }
        try task.await(io);
    }
}

test "prop: MuxFrame, OpenPayload, ForwardSpec, normalizeDeviceQuery, EscapeFilter chunk invariance" {
    var prng = std.Random.DefaultPrng.init(0x11112222);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..250) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();

        // MuxFrame + OpenPayload
        const sid = rng.int(u32);
        var host_buf: [32]u8 = undefined;
        const host = randAscii(rng, host_buf[0 .. 1 + rng.uintLessThan(usize, 20)]);
        const port: u16 = 1 + rng.uintLessThan(u16, 65534);
        const op_p = try transport.encodeOpenPayload(testing.allocator, host, port);
        defer testing.allocator.free(op_p);
        const mf = try transport.encodeMuxFrame(testing.allocator, .open, sid, op_p);
        defer testing.allocator.free(mf);
        const pmf = try transport.parseMuxFrame(mf);
        try testing.expectEqual(sid, pmf.stream_id);
        const tgt = try transport.parseOpenPayload(pmf.payload);
        try testing.expectEqualStrings(host, tgt.host);
        try testing.expectEqual(port, tgt.port);

        // ForwardSpec round-trip
        const lp = rng.int(u16);
        const spec_s = try std.fmt.allocPrint(arena, "{d}:{s}:{d}", .{ lp, host, port });
        const fspec = try proto_portmap.parseForwardSpec(spec_s);
        try testing.expectEqual(lp, fspec.local_port);
        try testing.expectEqualStrings(host, fspec.target_host);
        try testing.expectEqual(port, fspec.target_port);

        // normalizeDeviceQuery invariance
        var d9: [9]u8 = undefined;
        _ = randDigits(rng, &d9);
        const spaced = try std.fmt.allocPrint(arena, " {s}-{s} {s}", .{ d9[0..3], d9[3..6], d9[6..9] });
        try testing.expectEqualStrings(&d9, try target.normalizeDeviceQuery(arena, spaced));

        // EscapeFilter chunk-split invariance vs 1-byte-at-a-time oracle
        var in_buf: [48]u8 = undefined;
        for (&in_buf) |*c| {
            c.* = switch (rng.uintLessThan(u8, 6)) {
                0 => '~',
                1 => '\r',
                2 => '\n',
                3 => '?',
                4 => 'x',
                else => 'a',
            };
        }
        // Avoid `.` right after `~` so both run full input
        for (1..in_buf.len) |idx| {
            if (in_buf[idx] == '.') in_buf[idx] = 'x';
        }
        var f_oracle: tty.EscapeFilter = .{};
        var out_oracle: std.ArrayList(u8) = .empty;
        defer out_oracle.deinit(testing.allocator);
        var help_oracle: usize = 0;
        for (in_buf) |b| {
            const st = try f_oracle.feed(&.{b}, &out_oracle, testing.allocator);
            if (st.event == .help) help_oracle += 1;
        }

        var f_chunked: tty.EscapeFilter = .{};
        var out_chunked: std.ArrayList(u8) = .empty;
        defer out_chunked.deinit(testing.allocator);
        var help_chunked: usize = 0;
        var pos: usize = 0;
        while (pos < in_buf.len) {
            const n = @min(1 + rng.uintLessThan(usize, 9), in_buf.len - pos);
            var off: usize = 0;
            while (off < n) {
                const st = try f_chunked.feed(in_buf[pos + off .. pos + n], &out_chunked, testing.allocator);
                off += st.consumed;
                if (st.event == .help) help_chunked += 1;
            }
            pos += n;
        }
        try testing.expectEqual(help_oracle, help_chunked);
        try testing.expectEqualStrings(out_oracle.items, out_chunked.items);
    }
}

test "prop: exec SentinelScanner equivalence, echo-immunity, and prefix-invariance" {
    var prng = std.Random.DefaultPrng.init(0xe4ec0001);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..200) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        var rb: [6]u8 = undefined;
        rng.bytes(&rb);
        const nonce = std.fmt.bytesToHex(rb, .lower);
        const host_os: u32 = if (rng.boolean()) 1 else 2;
        const wrapped = try cmd_exec.buildWrappedCommand(arena, host_os, &nonce, "echo hi");
        const start_literal = try std.fmt.allocPrint(arena, "__TDS_{s}", .{nonce});
        const end_literal = try std.fmt.allocPrint(arena, "__TDE_{s}", .{nonce});
        try testing.expect(std.mem.indexOf(u8, wrapped, start_literal) == null);
        try testing.expect(std.mem.indexOf(u8, wrapped, end_literal) == null);

        var body_buf: [64]u8 = undefined;
        const body = randAscii(rng, body_buf[0 .. 1 + rng.uintLessThan(usize, 40)]);
        const code: i32 = rng.int(i32);
        const full = try std.fmt.allocPrint(arena, "{s}__TDS_{s}\r\n{s}\r\n__TDE_{s}:{d}\r\n", .{
            wrapped, nonce, body, nonce, code,
        });

        var scanner = cmd_exec.SentinelScanner.init(&nonce).?;
        var acc: std.ArrayList(u8) = .empty;
        defer acc.deinit(testing.allocator);
        var pos: usize = 0;
        var seen_ready = false;
        while (pos < full.len) {
            const step = @min(1 + rng.uintLessThan(usize, 7), full.len - pos);
            try acc.appendSlice(testing.allocator, full[pos .. pos + step]);
            pos += step;
            const ready = scanner.feed(acc.items);
            if (!ready) {
                try testing.expect((try cmd_exec.extractSentinelResult(testing.allocator, acc.items, &nonce)) == null);
            } else {
                seen_ready = true;
            }
        }
        try testing.expect(seen_ready);
        const parsed = (try cmd_exec.extractSentinelResult(testing.allocator, full, &nonce)).?;
        defer testing.allocator.free(parsed.output);
        try testing.expectEqual(code, parsed.exit_code);
        const exp = try std.fmt.allocPrint(arena, "{s}\n", .{body});
        try testing.expectEqualStrings(exp, parsed.output);
    }
}

test "prop: file transfer command length bound and echo-immunity" {
    var prng = std.Random.DefaultPrng.init(0xf11e0001);
    const rng = prng.random();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    for (0..150) |_| {
        _ = arena_state.reset(.retain_capacity);
        const arena = arena_state.allocator();
        var rb: [12]u8 = undefined;
        rng.bytes(&rb);
        const nonce = std.fmt.bytesToHex(rb, .lower);
        const tag = try std.fmt.allocPrint(arena, "__TDF_{s}:", .{nonce});

        var path_buf: [cmd_file.max_remote_path_bytes]u8 = undefined;
        const path_len = 1 + rng.uintLessThan(usize, cmd_file.max_remote_path_bytes);
        const path = randAscii(rng, path_buf[0..path_len]);
        const enc_path = try arena.alloc(u8, std.base64.standard.Encoder.calcSize(path.len));
        _ = std.base64.standard.Encoder.encode(enc_path, path);

        var data_buf: [cmd_file.chunk_size]u8 = undefined;
        const dlen = rng.uintLessThan(usize, cmd_file.chunk_size + 1);
        const data = randBytes(rng, data_buf[0..dlen]);
        var enc_data_buf: [cmd_file.encoded_chunk_size]u8 = undefined;
        const enc_data = std.base64.standard.Encoder.encode(&enc_data_buf, data);

        var cmd_buf: [8193]u8 = undefined;
        const cmd = try cmd_file.formatCommand(&cmd_buf, nonce, enc_path, cmd_file.upload_chunk_body, .{
            nonce, enc_data, std.math.maxInt(u64),
        });
        try testing.expect(cmd.len <= 8191);
        try testing.expect(std.mem.indexOf(u8, cmd, tag) == null);
    }
}
