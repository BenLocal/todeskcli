// SPDX-License-Identifier: Apache-2.0
//! In-process Fake ToDesk_Service E2E tests (spec §10):
//! Mimics ToDesk 5.5.0.0 live behavior: LocalAuthReq exact bytes, 4+1 handshake frames
//! (field 1 LocalAuthRsp + 2x field 31 ABTest + field 10 sync + field 89 HttpDns),
//! field 170 self-connect status probe (msg_id=224 vs 10027), field 153 device list
//! with (userid, cursor=0, team_id=0, 0), and debug ipc-probe (--connect / --get-devices).
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const testing = std.testing;

const main = @import("main.zig");
const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const wire = @import("wire.zig");
const relay = @import("relay.zig");
const transport = @import("transport.zig");
const crypto_ss = @import("crypto_ss.zig");
const local = @import("proto/local.zig");
const forward = @import("proto/forward.zig");
const proto_device = @import("proto/device.zig");
const proto_portmap = @import("proto/portmap.zig");
const proto_term = @import("proto/terminal.zig");
const cmd_status = @import("cmd/status.zig");
const cmd_exec = @import("cmd/exec.zig");
const cmd_session = @import("cmd_session.zig");
const tools_portmap = @import("tools/portmap.zig");

const Mode = enum {
    not_signed_in,
    signed_in,
    portmap_same_account_err,
};

fn writeTcpFrame(stream: net.Stream, io: Io, payload: []const u8) !void {
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .little);
    var wbuf: [4096]u8 = undefined;
    var w = stream.writer(io, &wbuf);
    try w.interface.writeAll(&hdr);
    try w.interface.writeAll(payload);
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

fn sendNotSignedIn(gpa: Allocator, conn: net.Stream, io: Io) !void {
    var result_msg: wire.Builder = .init(gpa);
    defer result_msg.deinit();
    try result_msg.int(1, local.center_code.not_signed_in);
    try result_msg.bytes(2, "请先登陆");
    try result_msg.int(3, local.center_msg.result_msg);

    var notify: wire.Builder = .init(gpa);
    defer notify.deinit();
    try notify.int(1, local.center_msg.result_msg);
    try notify.int(2, 12);
    try notify.bytes(3, result_msg.buf.items);

    const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
    defer gpa.free(resp);
    try writeTcpFrame(conn, io, resp);
}

fn fakeServiceOnce(srv: *net.Server, io: Io, gpa: Allocator, mode: Mode) !void {
    return fakeServiceWithRelay(srv, io, gpa, mode, 0, 1);
}

fn fakeServiceWithRelay(srv: *net.Server, io: Io, gpa: Allocator, mode: Mode, relay_port: u16, connections: usize) !void {
    for (0..connections) |_| {
        const conn = try srv.accept(io);
        defer conn.close(io);

        // 1. Expect exact LocalAuthReq(1, 2)
        const auth = try readTcpFrame(gpa, conn, io);
        defer gpa.free(auth);
        try testing.expectEqualSlices(u8, &.{ 0x0a, 0x04, 0x08, 0x01, 0x10, 0x02 }, auth);

        // 2. Send 5 handshake/push frames matching live ToDesk 5.5.0.0:
        var cc_status: wire.Builder = .init(gpa);
        defer cc_status.deinit();
        try cc_status.int(1, 2027);
        try cc_status.bytes(3, "987123456");

        var auth_rsp: wire.Builder = .init(gpa);
        defer auth_rsp.deinit();
        try auth_rsp.bytes(1, cc_status.buf.items);

        const hs0 = try local.encodeOuterBytes(gpa, local.server_field.auth_rsp, auth_rsp.buf.items);
        defer gpa.free(hs0);
        try writeTcpFrame(conn, io, hs0);

        const hs1 = try local.encodeOuterBytes(gpa, local.server_field.abtest_push, "{\"quic\":1}");
        defer gpa.free(hs1);
        try writeTcpFrame(conn, io, hs1);

        const hs2 = try local.encodeOuterBytes(gpa, local.server_field.abtest_push, "abtest-extra");
        defer gpa.free(hs2);
        try writeTcpFrame(conn, io, hs2);

        const hs3 = try local.encodeOuterBytes(gpa, local.server_field.sync_push, &.{});
        defer gpa.free(hs3);
        try writeTcpFrame(conn, io, hs3);

        const hs4 = try local.encodeOuterBytes(gpa, local.server_field.httpdns_push, "push-89");
        defer gpa.free(hs4);
        try writeTcpFrame(conn, io, hs4);

        // 3. Handle sequential requests on this persistent connection until EOF.
        while (true) {
            const req = readTcpFrame(gpa, conn, io) catch |err| switch (err) {
                error.EndOfStream => break,
                else => return err,
            };
            defer gpa.free(req);

            if (wire.hasField(req, &.{local.client_field.port_mapping_connect})) {
                switch (mode) {
                    .not_signed_in => try sendNotSignedIn(gpa, conn, io),
                    .portmap_same_account_err => {
                        // The Linux service can push message 189 before the connect reply.
                        var notice: wire.Builder = .init(gpa);
                        defer notice.deinit();
                        try notice.int(1, 189);
                        try notice.bytes(3, "\x0a\x09" ++ "123456789" ++ "\x18\x01\x22\x00\xf0\x06\x01");
                        const pushed = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notice.buf.items);
                        defer gpa.free(pushed);
                        try writeTcpFrame(conn, io, pushed);

                        var inner: wire.Builder = .init(gpa);
                        defer inner.deinit();
                        try inner.int(1, 30043);
                        try inner.bytes(2, "请登录被控相同账号后连接");
                        try inner.int(3, 20);

                        var env: wire.Builder = .init(gpa);
                        defer env.deinit();
                        try env.int(1, 20);
                        try env.bytes(2, inner.buf.items);

                        var notify: wire.Builder = .init(gpa);
                        defer notify.deinit();
                        try notify.int(1, local.center_msg.port_mapping_connect_resp);
                        try notify.bytes(3, env.buf.items);

                        const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                        defer gpa.free(resp);
                        try writeTcpFrame(conn, io, resp);
                    },
                    .signed_in => {
                        if (relay_port != 0) {
                            var res: wire.Builder = .init(gpa);
                            defer res.deinit();
                            try res.bytes(1, "127.0.0.1");
                            try res.int(2, relay_port);
                            try res.bytes(3, "cer-pm-e2e");

                            var env: wire.Builder = .init(gpa);
                            defer env.deinit();
                            try env.int(1, 20);
                            try env.bytes(2, res.buf.items);

                            var notify: wire.Builder = .init(gpa);
                            defer notify.deinit();
                            try notify.int(1, local.center_msg.port_mapping_connect_resp);
                            try notify.bytes(3, env.buf.items);

                            const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                            defer gpa.free(resp);
                            try writeTcpFrame(conn, io, resp);
                        } else {
                            var inner: wire.Builder = .init(gpa);
                            defer inner.deinit();
                            try inner.int(1, 20);
                            try inner.bytes(2, "连接对象不能是自己");

                            var notify: wire.Builder = .init(gpa);
                            defer notify.deinit();
                            try notify.int(1, local.center_msg.port_mapping_connect_resp);
                            try notify.bytes(3, inner.buf.items);

                            const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                            defer gpa.free(resp);
                            try writeTcpFrame(conn, io, resp);
                        }
                    },
                }
            } else if (wire.hasField(req, &.{local.client_field.port_mapping_rule_list})) {
                const inner = wire.blob(req, local.client_field.port_mapping_rule_list) orelse return error.TestUnexpectedResult;
                const uid = wire.blob(inner, 1) orelse return error.TestUnexpectedResult;
                const dev = wire.blob(inner, 2) orelse return error.TestUnexpectedResult;
                switch (mode) {
                    .not_signed_in => try sendNotSignedIn(gpa, conn, io),
                    .signed_in, .portmap_same_account_err => {
                        // Message 224 also carries other operations, including 20005.
                        var notice: wire.Builder = .init(gpa);
                        defer notice.deinit();
                        try notice.int(1, local.center_msg.port_mapping_connect_resp);
                        try notice.bytes(3, "\x08\xa5\x9c\x01\x12\x0b\x0a\x05" ++ "10001" ++ "\x12\x02[]");
                        const pushed = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notice.buf.items);
                        defer gpa.free(pushed);
                        try writeTcpFrame(conn, io, pushed);

                        var rule: wire.Builder = .init(gpa);
                        defer rule.deinit();
                        try rule.bytes(1, "rule-1");
                        try rule.bytes(2, uid);
                        try rule.bytes(3, dev);
                        try rule.bytes(4, "ssh");
                        try rule.bytes(5, "127.0.0.1");
                        try rule.int(6, 2222);
                        try rule.int(7, 22);
                        try rule.int(8, 1);

                        var list_res: wire.Builder = .init(gpa);
                        defer list_res.deinit();
                        try list_res.int(1, 0);
                        try list_res.bytes(3, uid);
                        try list_res.bytes(4, dev);
                        try list_res.bytes(5, rule.buf.items);

                        var env: wire.Builder = .init(gpa);
                        defer env.deinit();
                        try env.int(1, 20041);
                        try env.bytes(2, list_res.buf.items);

                        var notify: wire.Builder = .init(gpa);
                        defer notify.deinit();
                        try notify.int(1, local.center_msg.port_mapping_connect_resp);
                        try notify.bytes(3, env.buf.items);

                        const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                        defer gpa.free(resp);
                        try writeTcpFrame(conn, io, resp);
                    },
                }
            } else if (wire.hasField(req, &.{local.client_field.mutate_port_mapping_rule})) {
                const inner = wire.blob(req, local.client_field.mutate_port_mapping_rule) orelse return error.TestUnexpectedResult;
                const uid = wire.blob(inner, 1) orelse return error.TestUnexpectedResult;
                if (uid.len == 0) return error.TestUnexpectedResult;
                const rule_blob = wire.blob(inner, 3) orelse return error.TestUnexpectedResult;
                const rule_uid = wire.blob(rule_blob, 2) orelse return error.TestUnexpectedResult;
                if (rule_uid.len == 0) return error.TestUnexpectedResult;

                switch (mode) {
                    .not_signed_in => try sendNotSignedIn(gpa, conn, io),
                    .signed_in, .portmap_same_account_err => {
                        var created_rule: wire.Builder = .init(gpa);
                        defer created_rule.deinit();
                        try created_rule.bytes(1, "rule-new");

                        var mut_res: wire.Builder = .init(gpa);
                        defer mut_res.deinit();
                        try mut_res.int(1, 0);
                        try mut_res.bytes(3, created_rule.buf.items);

                        var env: wire.Builder = .init(gpa);
                        defer env.deinit();
                        try env.int(1, 20042);
                        try env.bytes(2, mut_res.buf.items);

                        var notify: wire.Builder = .init(gpa);
                        defer notify.deinit();
                        try notify.int(1, local.center_msg.port_mapping_connect_resp);
                        try notify.bytes(3, env.buf.items);

                        const resp = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                        defer gpa.free(resp);
                        try writeTcpFrame(conn, io, resp);
                    },
                }
            } else if (wire.hasField(req, &.{local.client_field.get_device_list})) {
                const inner = wire.blob(req, local.client_field.get_device_list) orelse return error.TestUnexpectedResult;
                if (wire.uint(inner, 1) == null) return error.TestUnexpectedResult;
                if (wire.uint(inner, 3)) |tid| {
                    if (tid != 0) return error.TestUnexpectedResult;
                }

                switch (mode) {
                    .not_signed_in => try sendNotSignedIn(gpa, conn, io),
                    .signed_in, .portmap_same_account_err => {
                        const resp = try proto_device.encodeTestDeviceListResp(gpa, &.{
                            .{ .id = "123456789", .alias = "linux-host", .online = true, .group = "ops" },
                            .{ .id = "987654321", .alias = "win-host", .online = false, .group = "dev" },
                        });
                        defer gpa.free(resp);
                        try writeTcpFrame(conn, io, resp);
                    },
                }
            } else if (wire.hasField(req, &.{local.client_field.conn_req})) {
                const inner = wire.blob(req, local.client_field.conn_req) orelse return error.TestUnexpectedResult;
                if (wire.uint(inner, 1) != proto_term.conn_type_cmd) return error.TestUnexpectedResult;
                const dest = wire.blob(inner, 2) orelse return error.TestUnexpectedResult;

                switch (mode) {
                    .not_signed_in => try sendNotSignedIn(gpa, conn, io),
                    .signed_in, .portmap_same_account_err => {
                        var notify: wire.Builder = .init(gpa);
                        defer notify.deinit();
                        try notify.int(1, 248);
                        try notify.bytes(3, "unrelated Center notification");
                        const push = try local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
                        defer gpa.free(push);
                        try writeTcpFrame(conn, io, push);

                        const resp = try proto_term.encodeTestCmdConnRes(gpa, "127.0.0.1", relay_port, "cer-e2e-ticket", dest);
                        defer gpa.free(resp);
                        try writeTcpFrame(conn, io, resp);
                    },
                }
            }
        }
    }
}

const RunResult = struct {
    exit: Exit,
    stdout: []u8,
    stderr: []u8,

    fn deinit(r: RunResult, gpa: Allocator) void {
        gpa.free(r.stdout);
        gpa.free(r.stderr);
    }
};

fn invokeCli(io: Io, gpa: Allocator, ipc_addr: []const u8, argv: []const [:0]const u8) !RunResult {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(arena);
    try env.put("TODESKCLI_CONFIG", "/nonexistent/todeskcli-test-config.json");

    var out_w: std.Io.Writer.Allocating = .init(gpa);
    errdefer out_w.deinit();
    var err_w: std.Io.Writer.Allocating = .init(gpa);
    errdefer err_w.deinit();

    var app: App = .{
        .io = io,
        .gpa = gpa,
        .arena = arena,
        .env = &env,
        .out = &out_w.writer,
        .err = &err_w.writer,
        .ipc_override = ipc_addr,
    };

    const exit = main.run(&app, argv);
    return .{
        .exit = exit,
        .stdout = try out_w.toOwnedSlice(),
        .stderr = try err_w.toOwnedSlice(),
    };
}

test "E2E: device list without user_id returns Exit.usage (2)" {
    const res = try invokeCli(testing.io, testing.allocator, "127.0.0.1:1", &.{ "device", "list" });
    defer res.deinit(testing.allocator);
    try testing.expectEqual(Exit.usage, res.exit);
    try testing.expect(std.mem.indexOf(u8, res.stderr, "--user") != null);
}

test "E2E: device list returns Exit.not_signed_in (3) on Center 10027" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .not_signed_in });
    const res = try invokeCli(io, testing.allocator, addr, &.{ "device", "list", "--user", "10001", "--json" });
    defer res.deinit(testing.allocator);
    try server_task.await(io);

    try testing.expectEqual(Exit.not_signed_in, res.exit);
    try testing.expectEqualStrings("", res.stdout);
    try testing.expect(std.mem.indexOf(u8, res.stderr, "10027") != null);
}

test "E2E: device list returns valid JSON when signed in" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
    const res = try invokeCli(io, testing.allocator, addr, &.{ "dev", "ls", "--user", "10001", "-j" });
    defer res.deinit(testing.allocator);
    try server_task.await(io);

    try testing.expectEqual(Exit.ok, res.exit);

    const parsed = try std.json.parseFromSlice([]const proto_device.Device, testing.allocator, res.stdout, .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 2), parsed.value.len);
    try testing.expectEqualStrings("123456789", parsed.value[0].id);
    try testing.expectEqualStrings("linux-host", parsed.value[0].alias);
    try testing.expect(parsed.value[0].online);
    try testing.expect(!parsed.value[1].online);
}

test "E2E: status --json probes via field 170 self-connect and reports unreachable" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    const port = srv.socket.address.getPort();

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{port});

    // 1. Not signed in
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .not_signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "status", "--json" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        const parsed = try std.json.parseFromSlice(cmd_status.StatusInfo, testing.allocator, res.stdout, .{});
        defer parsed.deinit();
        try testing.expect(parsed.value.service_reachable);
        try testing.expect(!parsed.value.logged_in);
        try testing.expectEqualStrings("987123456", parsed.value.device_id);
    }

    // 2. Signed in (field 170 self-connect returns msg_id=224 -> logged_in=true)
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "status", "--json" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        const parsed = try std.json.parseFromSlice(cmd_status.StatusInfo, testing.allocator, res.stdout, .{});
        defer parsed.deinit();
        try testing.expect(parsed.value.service_reachable);
        try testing.expect(parsed.value.logged_in);
        try testing.expectEqualStrings("987123456", parsed.value.device_id);
    }

    // 3. Closed server -> Exit.connect (5)
    srv.deinit(io);
    const down = try invokeCli(io, testing.allocator, addr, &.{ "status", "--json" });
    defer down.deinit(testing.allocator);
    try testing.expectEqual(Exit.connect, down.exit);
    const parsed_down = try std.json.parseFromSlice(cmd_status.StatusInfo, testing.allocator, down.stdout, .{});
    defer parsed_down.deinit();
    try testing.expect(!parsed_down.value.service_reachable);
}

test "E2E: debug ipc-probe --connect and --get-devices work against Fake IPC" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "debug", "ipc-probe", "--frames", "5", "--connect", "987123456" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stdout, "CenterNotify: msg_id=224") != null);
    }

    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .not_signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "debug", "ipc-probe", "--frames", "5", "--user", "10001", "--get-devices" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.not_signed_in, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stdout, "received 5 handshake frame(s)") != null);
        try testing.expect(std.mem.indexOf(u8, res.stdout, "code=10027") != null);
    }
}

const FakePeerOpts = struct {
    target_id: []const u8,
    expected_pass: []const u8,
    session_key: []const u8 = "rekey-e2e-secret",
    mode: enum { terminal_greet, exec_echo, file_transfer } = .terminal_greet,
    exec_output: []const u8 = "fake-user",
    exec_exit_code: i32 = 0,
    file_steps: []const FakeFileStep = &.{},
};

const FakeFileStep = struct {
    command_parts: []const []const u8,
    replies: []const []const u8 = &.{"OK"},
};

fn sendPrefixedRelayFrame(conn: net.Stream, io: Io, gpa: Allocator, msg_type: relay.MsgType, peer_fd: u32, payload: []const u8) !void {
    const body = try gpa.alloc(u8, 4 + payload.len);
    defer gpa.free(body);
    std.mem.writeInt(u32, body[0..4], peer_fd, .big);
    @memcpy(body[4..], payload);
    try relay.TestServer.writeFrame(conn, io, msg_type, body);
}

fn extractNonceFromWrappedCmd(cmd_text: []const u8) ?[]const u8 {
    const marker = "'__TDS_' '";
    const start = std.mem.indexOf(u8, cmd_text, marker) orelse return null;
    const rest = cmd_text[start + marker.len ..];
    const end = std.mem.indexOfScalar(u8, rest, '\'') orelse return null;
    return rest[0..end];
}

fn serveEncryptedPeerOnce(ts: *relay.TestServer, io: Io, gpa: Allocator, opts: FakePeerOpts) !void {
    const conn = try ts.srv.accept(io);
    defer conn.close(io);

    const f_auth = try relay.TestServer.readFrame(gpa, conn, io);
    defer f_auth.deinit(gpa);
    if (f_auth.msg_type != .forward or wire.blob(f_auth.body, 1) == null) return error.ProtocolError;

    const fd_body = try forward.encodeForwardConnect(gpa, 42);
    defer gpa.free(fd_body);
    try relay.TestServer.writeFrame(conn, io, .forward_fd, fd_body);

    const peer_body = try forward.encodeForwardConnect(gpa, 1);
    defer gpa.free(peer_body);
    try relay.TestServer.writeFrame(conn, io, .forward_connect, peer_body);

    const p_auth = try relay.TestServer.readFrame(gpa, conn, io);
    defer p_auth.deinit(gpa);
    if (p_auth.msg_type != .peer_auth) return error.ProtocolError;
    const auth_in = try relay.Client.stripPeerPrefix(p_auth.body);
    try testing.expectEqual(@as(u32, 42), auth_in.peer_fd);

    var master_key = try crypto_ss.masterKeyForAuth(gpa, opts.expected_pass, opts.target_id);
    defer std.crypto.secureZero(u8, &master_key);

    const decrypted = crypto_ss.decryptPacket(gpa, master_key, auth_in.payload) catch {
        const deny = try proto_term.encodeTestHostAuthResult(gpa, .invalid_password, 0, "", "", "");
        defer gpa.free(deny);
        try sendPrefixedRelayFrame(conn, io, gpa, .peer_auth, 1, deny);
        return;
    };
    defer gpa.free(decrypted);

    const auth_req = wire.blob(decrypted, proto_term.peer_field.c2h_auth_request) orelse return error.ProtocolError;
    try testing.expectEqual(@as(?u64, @byteSwap(@as(u32, 42))), wire.uint(auth_req, 1));
    const req_pw = wire.blob(auth_req, 4) orelse "";
    if (!std.mem.eql(u8, req_pw, opts.expected_pass)) {
        const deny = try proto_term.encodeTestHostAuthResult(gpa, .invalid_password, 0, "", "", "");
        defer gpa.free(deny);
        try sendPrefixedRelayFrame(conn, io, gpa, .peer_auth, 1, deny);
        return;
    }

    const ok_plain = try proto_term.encodeTestHostAuthResult(gpa, .ok, if (opts.mode == .file_transfer) 1 else 2, "fake-linux", "5.5.0.0", opts.session_key);
    defer gpa.free(ok_plain);
    const ok_enc = try crypto_ss.encryptPacket(gpa, io, master_key, ok_plain);
    defer gpa.free(ok_enc);
    try sendPrefixedRelayFrame(conn, io, gpa, .peer_auth, 1, ok_enc);

    var sess_key = if (opts.session_key.len != 0) crypto_ss.evpBytesToKey(opts.session_key) else master_key;
    defer std.crypto.secureZero(u8, &sess_key);

    switch (opts.mode) {
        .terminal_greet => {
            const greet_plain = try proto_term.encodeTestHostCmdText(gpa, "welcome-term\n");
            defer gpa.free(greet_plain);
            const greet_enc = try crypto_ss.encryptPacket(gpa, io, sess_key, greet_plain);
            defer gpa.free(greet_enc);
            try sendPrefixedRelayFrame(conn, io, gpa, .peer_data, 1, greet_enc);

            const dc = try forward.encodeForwardDisConn(gpa, 1);
            defer gpa.free(dc);
            try relay.TestServer.writeFrame(conn, io, .forward_disconn, dc);
        },
        .exec_echo => {
            while (true) {
                const df = relay.TestServer.readFrame(gpa, conn, io) catch break;
                defer df.deinit(gpa);
                if (df.msg_type == .forward_disconn) break;
                if (df.msg_type != .peer_data) continue;

                const pt = try crypto_ss.decryptPacket(gpa, sess_key, df.body);
                defer gpa.free(pt);

                const pkt_bytes = wire.blob(pt, proto_term.peer_field.c2h_cmd_event) orelse return error.ProtocolError;
                var arena_state: std.heap.ArenaAllocator = .init(gpa);
                defer arena_state.deinit();
                const pkt = try proto_term.parsePacket(arena_state.allocator(), pkt_bytes);
                const nonce = extractNonceFromWrappedCmd(pkt.text) orelse "missingnonce";

                const reply_text = try std.fmt.allocPrint(
                    gpa,
                    "__TDS_{s}\n{s}\n__TDE_{s}:{d}\n",
                    .{ nonce, opts.exec_output, nonce, opts.exec_exit_code },
                );
                defer gpa.free(reply_text);

                const reply_plain = try proto_term.encodeTestHostCmdText(gpa, reply_text);
                defer gpa.free(reply_plain);
                const reply_enc = try crypto_ss.encryptPacket(gpa, io, sess_key, reply_plain);
                defer gpa.free(reply_enc);
                try sendPrefixedRelayFrame(conn, io, gpa, .peer_data, 1, reply_enc);
                break;
            }
        },
        .file_transfer => {
            for (opts.file_steps) |step| {
                const frame = try relay.TestServer.readFrame(gpa, conn, io);
                defer frame.deinit(gpa);
                try testing.expectEqual(relay.MsgType.peer_data, frame.msg_type);
                const pt = try crypto_ss.decryptPacket(gpa, sess_key, frame.body);
                defer gpa.free(pt);
                const packet = wire.blob(pt, proto_term.peer_field.c2h_cmd_event) orelse return error.ProtocolError;
                const cmd = wire.blob(packet, 2) orelse return error.ProtocolError;
                for (step.command_parts) |part| {
                    try testing.expect(std.mem.indexOf(u8, cmd, part) != null);
                }
                if (step.replies.len == 0) continue;

                const split_tag = "$tag='__TDF_'+'";
                const start = (std.mem.indexOf(u8, cmd, split_tag) orelse return error.ProtocolError) + split_tag.len;
                const end = std.mem.indexOfScalarPos(u8, cmd, start, '\'') orelse return error.ProtocolError;
                var reply: Io.Writer.Allocating = .init(gpa);
                defer reply.deinit();
                try reply.writer.print("C:\\>{s}", .{cmd});
                for (step.replies) |record| {
                    try reply.writer.print("__TDF_{s}{s}\r\n", .{ cmd[start..end], record });
                }
                const output = reply.written();
                const split = cmd.len + "C:\\>__T".len;
                for ([_][]const u8{ output[0..split], output[split..] }) |fragment| {
                    const plain = try proto_term.encodeTestHostCmdText(gpa, fragment);
                    defer gpa.free(plain);
                    const enc = try crypto_ss.encryptPacket(gpa, io, sess_key, plain);
                    defer gpa.free(enc);
                    try sendPrefixedRelayFrame(conn, io, gpa, .peer_data, 1, enc);
                }
            }
        },
    }
}

test "E2E: terminal resolves target device, authenticates over SIP004 relay, and handles passwords cleanly" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    // 1. Offline device -> Exit.no_device (4)
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "term", "win-host", "--user", "10001" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.no_device, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "offline") != null);
    }

    // 2. Unknown device -> Exit.no_device (4)
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "terminal", "missing-box", "--user", "10001" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.no_device, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "not found") != null);
    }

    // 3. Account device -> SIP004 auth + session rekey + encrypted remote output
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "123456789",
            .expected_pass = "",
            .mode = .terminal_greet,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 2 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "term", "linux-host", "--user", "10001", "--shell", "auto" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        try testing.expectEqualStrings("welcome-term\n", res.stdout);
    }

    // 4. External 9-digit device code + valid password -> no password leakage
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .terminal_greet,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "terminal", "234 567 890", "-p", "secret-pass" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        try testing.expectEqualStrings("welcome-term\n", res.stdout);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "secret-pass") == null);
    }

    // 5. External 9-digit device code + wrong password -> Exit.remote (6)
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .terminal_greet,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "terminal", "234 567 890", "-p", "bad-pass" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.remote, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "invalid password") != null);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "bad-pass") == null);
    }
}

test "E2E: terminal uses a device code if Center rejects the discovered account" {
    const io = testing.io;
    const gpa = testing.allocator;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const home = try tmp.dir.realPathFileAlloc(io, ".", arena);
    var err_w: Io.Writer.Allocating = .init(gpa);
    defer err_w.deinit();

    var env: std.process.Environ.Map = .init(arena);
    try env.put("HOME", home);
    try env.put("TODESKCLI_CONFIG", "/nonexistent/todeskcli-test-config.json");
    const data_dir = switch (@import("builtin").os.tag) {
        .windows => "ToDesk",
        .macos => "Library/Application Support/ToDesk",
        else => ".local/share/todesk",
    };
    if (@import("builtin").os.tag == .windows) try env.put("APPDATA", home);
    try tmp.dir.createDirPath(io, data_dir);
    const account_file = try std.fs.path.join(arena, &.{ data_dir, "apps_10001.json" });
    try tmp.dir.writeFile(io, .{ .sub_path = account_file, .data = "[]" });

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});
    var app: App = .{ .io = io, .gpa = gpa, .arena = arena, .env = &env, .out = &err_w.writer, .err = &err_w.writer, .ipc_override = addr };

    var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, gpa, .not_signed_in, 0, 2 });
    errdefer _ = server_task.cancel(io) catch {};
    const direct = try cmd_session.resolveTarget(&app, .{ .raw_query = "123 456 789", .cli_pass = "secret-pass" });
    try testing.expect(direct == .ok);
    try testing.expect(direct.ok.external_device);
    try testing.expectEqualStrings("123456789", direct.ok.target_id);
    try testing.expectEqualStrings("secret-pass", direct.ok.password.?);
    try testing.expectEqualStrings("", err_w.written());

    const alias = try cmd_session.resolveTarget(&app, .{ .raw_query = "linux-host" });
    try testing.expect(alias == .exit);
    try testing.expectEqual(Exit.not_signed_in, alias.exit);
    try server_task.await(io);
}

test "E2E: terminal retries authentication when an interactive password is supplied" {
    const io = testing.io;
    const gpa = testing.allocator;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    var relay_srv = try relay.TestServer.init(io);
    defer relay_srv.deinit(io);

    const Peer = struct {
        fn serve(s: *relay.TestServer, task_io: Io, alloc: Allocator) !void {
            const opts: FakePeerOpts = .{ .target_id = "123456789", .expected_pass = "secret-pass" };
            try serveEncryptedPeerOnce(s, task_io, alloc, opts);
            try serveEncryptedPeerOnce(s, task_io, alloc, opts);
        }

        fn readPassword(app: *App) !?[]const u8 {
            try app.err.writeAll("asked for device password\n");
            return "secret-pass";
        }
    };
    var relay_task = try io.concurrent(Peer.serve, .{ &relay_srv, io, gpa });
    errdefer _ = relay_task.cancel(io) catch {};
    var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, gpa, .signed_in, relay_srv.port(), 2 });
    errdefer _ = server_task.cancel(io) catch {};

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var err_w: Io.Writer.Allocating = .init(gpa);
    defer err_w.deinit();
    var env: std.process.Environ.Map = .init(arena);
    var app: App = .{ .io = io, .gpa = gpa, .arena = arena, .env = &env, .out = &err_w.writer, .err = &err_w.writer };
    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    const opened = try cmd_session.Session.open(&app, .{
        .ipc_addr = addr,
        .target_id = "123456789",
        .target_alias = "linux-host",
        .external_device = false,
        .password = null,
    }, Peer.readPassword);
    try testing.expect(opened == .ok);
    var session = opened.ok;
    defer session.close();
    const event = try session.recvEvent(arena);
    try testing.expect(event == .output);
    try testing.expectEqualStrings("welcome-term\n", event.output);
    try testing.expectEqualStrings("authentication failed: invalid password for 123456789\nasked for device password\n", err_w.written());
    try server_task.await(io);
    try relay_task.await(io);
}

test "E2E: exec executes remote commands via encrypted relay, formats JSON, and propagates exit codes" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    // 1. Plain stdout execution
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .exec_echo,
            .exec_output = "fake-user",
            .exec_exit_code = 0,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "exec", "234 567 890", "-p", "secret-pass", "--", "whoami" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        try testing.expectEqualStrings("fake-user\n", res.stdout);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "secret-pass") == null);
    }

    // 2. Short alias `x` with `--json`
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "123456789",
            .expected_pass = "",
            .mode = .exec_echo,
            .exec_output = "ok-json",
            .exec_exit_code = 0,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 2 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "x", "linux-host", "--user", "10001", "--json", "--", "echo", "ok" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        const parsed = try std.json.parseFromSlice(cmd_exec.JsonResult, testing.allocator, res.stdout, .{});
        defer parsed.deinit();
        try testing.expectEqualStrings("123456789", parsed.value.device_id);
        try testing.expectEqualStrings("echo ok", parsed.value.command);
        try testing.expectEqual(@as(i32, 0), parsed.value.exit_code);
        try testing.expectEqualStrings("ok-json\n", parsed.value.output);
    }

    // 3. Non-zero exit code propagation
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .exec_echo,
            .exec_output = "cmd-failed",
            .exec_exit_code = 42,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "exec", "234567890", "-p", "secret-pass", "--", "false" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(@as(u8, 42), @backingInt(res.exit));
        try testing.expectEqualStrings("cmd-failed\n", res.stdout);
    }

    // 4. Wrong password -> Exit.remote (6)
    {
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, testing.allocator, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .exec_echo,
        } });
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "exec", "234567890", "-p", "wrong", "--", "id" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);
        try relay_task.await(io);

        try testing.expectEqual(Exit.remote, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "invalid password") != null);
    }
}

test "E2E: file transfers binary chunks and keeps incomplete or existing destinations safe" {
    const io = testing.io;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", arena);
    const path = try std.fmt.allocPrintSentinel(arena, "{s}/sample.bin", .{dir}, 0);
    const partial = try std.fmt.allocPrintSentinel(arena, "{s}/partial.bin", .{dir}, 0);
    const remote = "C:\\ToDesk files\\汉字 & %!.bin";
    const encoder = std.base64.standard.Encoder;
    var path_buf: [encoder.calcSize(remote.len)]u8 = undefined;
    const encoded_path = encoder.encode(&path_buf, remote);

    var data: [3075]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i);
    var first_buf: [encoder.calcSize(3072)]u8 = undefined;
    const first = encoder.encode(&first_buf, data[0..3072]);
    var last_buf: [encoder.calcSize(3)]u8 = undefined;
    const last = encoder.encode(&last_buf, data[3072..]);
    const first_record = try std.fmt.allocPrint(arena, "DATA:{s}", .{first});
    const last_record = try std.fmt.allocPrint(arena, "DATA:{s}", .{last});
    try tmp.dir.writeFile(io, .{ .sub_path = "sample.bin", .data = &data });

    const options = [_][:0]const u8{ "-p", "secret-pass", "-t", "5" };
    const upload = [_][:0]const u8{ "file", "upload", "234567890", path, remote } ++ options;
    const download = [_][:0]const u8{ "file", "download", "234567890", remote, path } ++ options;
    const download_partial = [_][:0]const u8{ "file", "download", "234567890", remote, partial } ++ options;

    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    for ([_]struct {
        args: []const [:0]const u8,
        steps: []const FakeFileStep,
        exit: Exit,
        stdout: []const u8 = "",
        err_substring: []const u8 = "",
        remove_local_before: bool = false,
    }{
        .{
            .args = &upload,
            .steps = &.{
                .{ .command_parts = &.{ encoded_path, "'CreateNew'" } },
                .{ .command_parts = &.{ first, "$f.Length -ne 0" } },
                .{ .command_parts = &.{ last, "$f.Length -ne 3072" } },
                .{ .command_parts = &.{ "Length -ne 3075", "[IO.File]::Move($tmp,$p)" } },
            },
            .exit = .ok,
            .stdout = "Uploaded 3075 bytes\n",
        },
        .{
            .args = &upload,
            .steps = &.{.{ .command_parts = &.{encoded_path}, .replies = &.{"EXISTS"} }},
            .exit = .remote,
            .err_substring = "remote destination already exists",
        },
        .{
            .args = &upload,
            .steps = &.{
                .{ .command_parts = &.{"'CreateNew'"} },
                .{ .command_parts = &.{first}, .replies = &.{"ERROR"} },
                .{ .command_parts = &.{"[IO.File]::Delete($tmp)"}, .replies = &.{} },
            },
            .exit = .remote,
            .err_substring = "Windows could not read or write the remote file",
        },
        .{
            .args = &download,
            .steps = &.{.{ .command_parts = &.{ encoded_path, "[IO.File]::OpenRead($p)" }, .replies = &.{ "DATA:eA==", "DONE:1" } }},
            .exit = .other,
            .err_substring = "local destination already exists",
        },
        .{
            .args = &download_partial,
            .steps = &.{.{ .command_parts = &.{encoded_path}, .replies = &.{first_record} }},
            .exit = .remote,
            .err_substring = "closed before the transfer completed",
        },
        .{
            .args = &download,
            .steps = &.{.{ .command_parts = &.{encoded_path}, .replies = &.{ first_record, last_record, "DONE:3075" } }},
            .exit = .ok,
            .stdout = "Downloaded 3075 bytes\n",
            .remove_local_before = true,
        },
    }) |scenario| {
        if (scenario.remove_local_before) try tmp.dir.deleteFile(io, "sample.bin");
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);
        var relay_task = try io.concurrent(serveEncryptedPeerOnce, .{ &relay_srv, io, gpa, FakePeerOpts{
            .target_id = "234567890",
            .expected_pass = "secret-pass",
            .mode = .file_transfer,
            .file_steps = scenario.steps,
        } });
        defer relay_task.cancel(io) catch {};
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, gpa, .signed_in, relay_srv.port(), 1 });
        defer server_task.cancel(io) catch {};

        const res = try invokeCli(io, gpa, addr, scenario.args);
        defer res.deinit(gpa);
        try server_task.await(io);
        try relay_task.await(io);
        try testing.expectEqual(scenario.exit, res.exit);
        try testing.expectEqualStrings(scenario.stdout, res.stdout);
        try testing.expect(std.mem.indexOf(u8, res.stderr, scenario.err_substring) != null);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "secret-pass") == null);

        const actual = try tmp.dir.readFileAlloc(io, "sample.bin", gpa, .limited(data.len + 1));
        defer gpa.free(actual);
        try testing.expectEqualSlices(u8, &data, actual);
        try testing.expectError(error.FileNotFound, tmp.dir.access(io, "partial.bin", .{}));
    }
}

fn serveTcpEchoOnce(srv: *net.Server, io: Io, expected_port: u16) !void {
    _ = expected_port;
    const conn = try srv.accept(io);
    defer conn.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    var w = conn.writer(io, &wbuf);
    var buf: [2048]u8 = undefined;
    while (true) {
        var iov: [1][]u8 = .{&buf};
        const n = r.interface.readVec(&iov) catch break;
        if (n == 0) continue;
        w.interface.writeAll(buf[0..n]) catch break;
        w.interface.flush() catch break;
    }
}

fn servePortmapRelayOnce(ts: *relay.TestServer, io: Io, gpa: Allocator) !void {
    const conn = try ts.srv.accept(io);
    defer conn.close(io);

    const f_auth = try relay.TestServer.readFrame(gpa, conn, io);
    defer f_auth.deinit(gpa);
    if (f_auth.msg_type != .forward or wire.blob(f_auth.body, 1) == null) return error.ProtocolError;

    const fd_body = try forward.encodeForwardConnect(gpa, 77);
    defer gpa.free(fd_body);
    try relay.TestServer.writeFrame(conn, io, .forward_fd, fd_body);

    const peer_body = try forward.encodeForwardConnect(gpa, 1);
    defer gpa.free(peer_body);
    try relay.TestServer.writeFrame(conn, io, .forward_connect, peer_body);

    var target_sock: ?net.Stream = null;
    defer if (target_sock) |s| s.close(io);

    while (true) {
        const rf = relay.TestServer.readFrame(gpa, conn, io) catch break;
        defer rf.deinit(gpa);
        if (rf.msg_type == .forward_disconn) break;
        if (rf.msg_type != .forward_msg) continue;

        const fm = try forward.parseForwardMsg(rf.body);
        const mux = try transport.parseMuxFrame(fm.msg);
        switch (mux.op) {
            .open => {
                const tgt = try transport.parseOpenPayload(mux.payload);
                const addr = try net.IpAddress.parse(tgt.host, tgt.port);
                target_sock = try addr.connect(io, .{ .mode = .stream });

                const ok_mux = try transport.encodeMuxFrame(gpa, .open_ok, mux.stream_id, "");
                defer gpa.free(ok_mux);
                const ok_fm = try forward.encodeForwardMsg(gpa, 1, ok_mux, 0);
                defer gpa.free(ok_fm);
                try relay.TestServer.writeFrame(conn, io, .forward_msg, ok_fm);
            },
            .data => {
                if (target_sock) |s| {
                    var wbuf: [4096]u8 = undefined;
                    var w = s.writer(io, &wbuf);
                    try w.interface.writeAll(mux.payload);
                    try w.interface.flush();

                    var rbuf: [4096]u8 = undefined;
                    var r = s.reader(io, &rbuf);
                    var echo_buf: [2048]u8 = undefined;
                    var echo_iov: [1][]u8 = .{&echo_buf};
                    const n = r.interface.readVec(&echo_iov) catch 0;
                    if (n > 0) {
                        const d_mux = try transport.encodeMuxFrame(gpa, .data, mux.stream_id, echo_buf[0..n]);
                        defer gpa.free(d_mux);
                        const d_fm = try forward.encodeForwardMsg(gpa, 1, d_mux, 0);
                        defer gpa.free(d_fm);
                        try relay.TestServer.writeFrame(conn, io, .forward_msg, d_fm);
                    }
                }
            },
            .close => {
                if (target_sock) |s| {
                    s.close(io);
                    target_sock = null;
                }
                const c_mux = try transport.encodeMuxFrame(gpa, .close, mux.stream_id, "");
                defer gpa.free(c_mux);
                const c_fm = try forward.encodeForwardMsg(gpa, 1, c_mux, 0);
                defer gpa.free(c_fm);
                try relay.TestServer.writeFrame(conn, io, .forward_msg, c_fm);
                break;
            },
            else => {},
        }
    }
}

test "E2E: portmap list, add, rm decode msg_id=224 envelopes and send user_id" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    // 1. list -> decodes msg_id=224 { 1: 20041, 2: PortMappingRuleListRes }
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "portmap", "list", "123456789", "--user", "10001", "--json" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        const parsed = try std.json.parseFromSlice([]const proto_portmap.Rule, testing.allocator, res.stdout, .{});
        defer parsed.deinit();
        try testing.expectEqual(@as(usize, 1), parsed.value.len);
        try testing.expectEqualStrings("rule-1", parsed.value[0].rule_id);
        try testing.expectEqual(@as(u16, 2222), parsed.value[0].local_port);
    }

    // 2. add -> sends user_id & prints created rule_id
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "pm", "add", "123456789", "--user", "10001", "-L", "2222:127.0.0.1:22", "--name", "ssh" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
        try testing.expectEqualStrings("rule-new\n", res.stdout);
    }

    // 3. rm -> sends user_id
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "pm", "rm", "123456789", "rule-new", "--user", "10001" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.ok, res.exit);
    }
}

test "E2E: portmap surfaces Center 30043 same-account error and missing rule_id cleanly" {
    const io = testing.io;
    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);

    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});

    // 1. Center 30043 -> Exit.remote (6) with Chinese message
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .portmap_same_account_err });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "portmap", "123456789", "-L", "2222:127.0.0.1:22" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.remote, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "30043") != null);
    }

    // 2. portmap up missing RULE_ID -> Exit.no_device (4)
    {
        var server_task = try io.concurrent(fakeServiceWithRelay, .{ &srv, io, testing.allocator, .signed_in, 0, 1 });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "portmap", "up", "linux-host", "no-such-rule", "--user", "10001" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.no_device, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "portmap rule not found") != null);
    }
}

test "E2E: portmap -L forwards TCP echo stream over forward.proto relay and proxy bridges stdio" {
    const io = testing.io;

    // 1. Direct portmap tunnel (`portmap -L 0:127.0.0.1:<echo_port>`)
    {
        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var ipc_addr_buf: [64]u8 = undefined;
        const ipc_addr = try std.fmt.bufPrint(&ipc_addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});

        var echo_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer echo_srv.deinit(io);
        const echo_port = echo_srv.socket.address.getPort();

        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var ipc_task = try io.concurrent(fakeServiceWithRelay, .{ &ipc_srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        errdefer _ = ipc_task.cancel(io) catch {};
        var echo_task = try io.concurrent(serveTcpEchoOnce, .{ &echo_srv, io, echo_port });
        errdefer _ = echo_task.cancel(io) catch {};
        var relay_task = try io.concurrent(servePortmapRelayOnce, .{ &relay_srv, io, testing.allocator });
        errdefer _ = relay_task.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        try env.put("TODESKCLI_CONFIG", "/nonexistent/todeskcli-test-config.json");
        var out_w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{
            .io = io,
            .gpa = testing.allocator,
            .arena = arena_state.allocator(),
            .env = &env,
            .out = &out_w.writer,
            .err = &err_w.writer,
            .ipc_override = ipc_addr,
        };

        var ready_ev: Io.Event = .unset;
        var bound_port = std.atomic.Value(u16).init(0);
        var ext_stop = std.atomic.Value(bool).init(false);
        const specs = [_]proto_portmap.ForwardSpec{.{
            .bind = "127.0.0.1",
            .local_port = 0,
            .target_host = "127.0.0.1",
            .target_port = echo_port,
        }};

        var tunnel_task = try io.concurrent(tools_portmap.runTunnel, .{ &app, tools_portmap.TunnelOpts{
            .ipc_addr = ipc_addr,
            .target_id = "123456789",
            .specs = &specs,
            .backend = .relay,
            .no_reconnect = true,
            .max_accepts = 1,
            .external_stop = &ext_stop,
            .ready_ev = &ready_ev,
            .first_bound_port = &bound_port,
        } });
        errdefer {
            ext_stop.store(true, .release);
            _ = tunnel_task.await(io) catch {};
        }

        try ready_ev.wait(io);
        const local_addr = try net.IpAddress.parseIp4("127.0.0.1", bound_port.load(.acquire));
        var client = try local_addr.connect(io, .{ .mode = .stream });
        {
            var cwbuf: [256]u8 = undefined;
            var cw = client.writer(io, &cwbuf);
            try cw.interface.writeAll("ping-tunnel-e2e");
            try cw.interface.flush();

            var crbuf: [256]u8 = undefined;
            var cr = client.reader(io, &crbuf);
            var got: [15]u8 = undefined;
            try cr.interface.readSliceAll(&got);
            try testing.expectEqualStrings("ping-tunnel-e2e", &got);
        }
        client.close(io);

        const tunnel_exit = try tunnel_task.await(io);
        try testing.expectEqual(Exit.ok, tunnel_exit);
        try testing.expect(std.mem.indexOf(u8, err_w.written(), "Listening on 127.0.0.1:") != null);

        try ipc_task.await(io);
        try relay_task.await(io);
        try echo_task.await(io);
    }

    // 2. Proxy stdio bridge (`runProxyIo` -> Fake Relay -> TCP Echo)
    {
        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var ipc_addr_buf: [64]u8 = undefined;
        const ipc_addr = try std.fmt.bufPrint(&ipc_addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});

        var echo_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer echo_srv.deinit(io);
        const echo_port = echo_srv.socket.address.getPort();

        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        var ipc_task = try io.concurrent(fakeServiceWithRelay, .{ &ipc_srv, io, testing.allocator, .signed_in, relay_srv.port(), 1 });
        var echo_task = try io.concurrent(serveTcpEchoOnce, .{ &echo_srv, io, echo_port });
        var relay_task = try io.concurrent(servePortmapRelayOnce, .{ &relay_srv, io, testing.allocator });

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        try env.put("TODESKCLI_CONFIG", "/nonexistent/todeskcli-test-config.json");
        var out_w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var in_r = std.Io.Reader.fixed("hello-proxy-e2e");
        var app: App = .{
            .io = io,
            .gpa = testing.allocator,
            .arena = arena_state.allocator(),
            .env = &env,
            .out = &out_w.writer,
            .err = &err_w.writer,
            .ipc_override = ipc_addr,
        };

        const exit = try tools_portmap.runProxyIo(&app, ipc_addr, "123456789", "127.0.0.1", echo_port, .relay, &in_r, &out_w.writer);
        try testing.expectEqual(Exit.ok, exit);
        try testing.expectEqualStrings("hello-proxy-e2e", out_w.written());

        try ipc_task.await(io);
        try relay_task.await(io);
        try echo_task.await(io);
    }
}
