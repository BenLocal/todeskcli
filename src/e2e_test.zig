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
const local = @import("proto/local.zig");
const proto_device = @import("proto/device.zig");
const cmd_status = @import("cmd/status.zig");

const Mode = enum {
    not_signed_in,
    signed_in,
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

    // 3. Handle next request
    const req = readTcpFrame(gpa, conn, io) catch |err| switch (err) {
        error.EndOfStream => return,
        else => return err,
    };
    defer gpa.free(req);

    if (wire.hasField(req, &.{local.client_field.port_mapping_connect})) {
        switch (mode) {
            .not_signed_in => try sendNotSignedIn(gpa, conn, io),
            .signed_in => {
                // Mimic ToDesk 5.5.0.0 msg_id=224 self-connect error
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
            .signed_in => {
                const resp = try proto_device.encodeTestDeviceListResp(gpa, &.{
                    .{ .id = "123456789", .alias = "linux-host", .online = true, .group = "ops" },
                    .{ .id = "987654321", .alias = "win-host", .online = false, .group = "dev" },
                });
                defer gpa.free(resp);
                try writeTcpFrame(conn, io, resp);
            },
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

test "E2E: terminal resolves target device (offline, unknown, and online M3 gate)" {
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

    // 3. Online device -> resolves ID/alias and hits M2/M3 DataChannel gate
    {
        var server_task = try io.concurrent(fakeServiceOnce, .{ &srv, io, testing.allocator, .signed_in });
        const res = try invokeCli(io, testing.allocator, addr, &.{ "term", "linux-host", "--user", "10001", "--shell", "auto" });
        defer res.deinit(testing.allocator);
        try server_task.await(io);

        try testing.expectEqual(Exit.other, res.exit);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "123456789") != null);
        try testing.expect(std.mem.indexOf(u8, res.stderr, "CmdRoomSession") != null);
    }
}
