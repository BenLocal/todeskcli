// SPDX-License-Identifier: Apache-2.0
//! Local TCP IPC client for ToDesk_Service (127.0.0.1:35600, spec §5).
//! Framing: uint32_le(payload_len) + protobuf(LocalClientToServer / LocalServerToClient).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const wire = @import("wire.zig");
const local = @import("proto/local.zig");

pub const default_addr = "127.0.0.1:35600";
pub const max_frame_len: u32 = 16 * 1024 * 1024;
pub const handshake_frame_count: usize = 3;

pub const Error = error{
    InvalidAddress,
    FrameTooLarge,
    EndOfStream,
    UnexpectedResponse,
};

pub fn setTcpNoDelay(stream: net.Stream) void {
    if (builtin.os.tag == .windows) return;
    const on: c_int = 1;
    std.posix.setsockopt(
        stream.socket.handle,
        std.posix.IPPROTO.TCP,
        std.posix.TCP.NODELAY,
        std.mem.asBytes(&on),
    ) catch {};
}

/// Parses `IPv4:PORT` or `[IPv6]:PORT`.
pub fn parseHostPort(addr_str: []const u8) Error!net.IpAddress {
    if (addr_str.len == 0) return error.InvalidAddress;
    if (addr_str[0] == '[') {
        const close_idx = std.mem.indexOfScalar(u8, addr_str, ']') orelse return error.InvalidAddress;
        if (close_idx + 2 > addr_str.len or addr_str[close_idx + 1] != ':') return error.InvalidAddress;
        const host = addr_str[1..close_idx];
        const port_str = addr_str[close_idx + 2 ..];
        const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidAddress;
        return net.IpAddress.parse(host, port) catch return error.InvalidAddress;
    }
    const colon = std.mem.lastIndexOfScalar(u8, addr_str, ':') orelse return error.InvalidAddress;
    const host = addr_str[0..colon];
    if (std.mem.indexOfScalar(u8, host, ':') != null) return error.InvalidAddress;
    const port_str = addr_str[colon + 1 ..];
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidAddress;
    return net.IpAddress.parse(host, port) catch return error.InvalidAddress;
}

pub const Client = struct {
    io: Io,
    gpa: Allocator,
    stream: net.Stream,
    rx_buf: [16384]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,

    pub fn connect(gpa: Allocator, io: Io, addr_str: []const u8) !Client {
        const addr = try parseHostPort(addr_str);
        const stream = try addr.connect(io, .{ .mode = .stream });
        setTcpNoDelay(stream);
        return .{
            .io = io,
            .gpa = gpa,
            .stream = stream,
        };
    }

    pub fn close(c: *Client) void {
        c.stream.close(c.io);
    }

    /// Sends a single `uint32_le(len) + payload` frame.
    pub fn sendFrame(c: *Client, payload: []const u8) !void {
        if (payload.len > max_frame_len) return error.FrameTooLarge;
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(payload.len), .little);

        var wbuf: [4096]u8 = undefined;
        var w = c.stream.writer(c.io, &wbuf);
        w.interface.writeAll(&len_buf) catch return w.err orelse error.WriteFailed;
        w.interface.writeAll(payload) catch return w.err orelse error.WriteFailed;
        w.interface.flush() catch return w.err orelse error.WriteFailed;
    }

    fn readExact(c: *Client, out: []u8) !void {
        var pos: usize = 0;
        const avail = c.rx_tail - c.rx_head;
        if (avail > 0) {
            const take = @min(avail, out.len);
            @memcpy(out[0..take], c.rx_buf[c.rx_head..][0..take]);
            c.rx_head += take;
            pos += take;
            if (pos == out.len) return;
        }
        c.rx_head = 0;
        c.rx_tail = 0;

        var r = c.stream.reader(c.io, &.{});
        const rem = out.len - pos;
        if (rem >= c.rx_buf.len) {
            r.interface.readSliceAll(out[pos..]) catch |err| switch (err) {
                error.EndOfStream => return error.EndOfStream,
                error.ReadFailed => return r.err orelse error.ReadFailed,
            };
            return;
        }
        while (pos < out.len) {
            var iov: [1][]u8 = .{&c.rx_buf};
            const n = r.interface.readVec(&iov) catch |err| switch (err) {
                error.EndOfStream => return error.EndOfStream,
                error.ReadFailed => return r.err orelse error.ReadFailed,
            };
            if (n == 0) continue;
            const take = @min(n, out.len - pos);
            @memcpy(out[pos..][0..take], c.rx_buf[0..take]);
            pos += take;
            if (take < n) {
                c.rx_head = take;
                c.rx_tail = n;
                return;
            }
        }
    }

    /// Reads one `uint32_le(len) + payload` frame; caller owns returned slice via `c.gpa`.
    pub fn recvFrame(c: *Client) ![]u8 {
        var len_buf: [4]u8 = undefined;
        try c.readExact(&len_buf);
        const len = std.mem.readInt(u32, &len_buf, .little);
        if (len > max_frame_len) return error.FrameTooLarge;

        const out = try c.gpa.alloc(u8, len);
        errdefer c.gpa.free(out);
        if (len > 0) try c.readExact(out);
        return out;
    }

    /// Sends `LocalAuthReq(1, 2)` and reads until `LocalAuthRsp` (field 1) arrives,
    /// skipping any preceding async push frames. Any trailing ABTest/sync pushes are skipped
    /// by `recvCenterNotify`.
    pub fn handshakeAuth(c: *Client, arena: Allocator) !local.AuthRspInfo {
        const auth = try local.encodeLocalAuthReq(c.gpa, 1, 2);
        defer c.gpa.free(auth);
        try c.sendFrame(auth);

        const max_skip = 32;
        for (0..max_skip) |_| {
            const frame = try c.recvFrame();
            defer c.gpa.free(frame);
            if (try local.parseAuthRsp(arena, frame)) |info| {
                return info;
            }
            if (!local.isAsyncPush(frame)) return error.UnexpectedResponse;
        }
        return error.UnexpectedResponse;
    }

    /// Reads up to 64 frames until `matchFn(ctx, frame)` returns true, freeing skipped frames.
    pub fn recvMatching(c: *Client, ctx: anytype, comptime matchFn: fn (@TypeOf(ctx), []const u8) bool) ![]u8 {
        for (0..64) |_| {
            const frame = try c.recvFrame();
            if (matchFn(ctx, frame)) return frame;
            c.gpa.free(frame);
        }
        return error.UnexpectedResponse;
    }

    fn isCenterNotify(_: void, frame: []const u8) bool {
        return wire.hasField(frame, &.{local.server_field.center_notify});
    }

    /// Reads the next `LocalCenterMessageNotify` (field 26) response frame, skipping any
    /// unsolicited server push frames (such as ABTest field 31, sync field 10, field 89, etc.).
    /// Caller owns the returned slice.
    pub fn recvCenterNotify(c: *Client) ![]u8 {
        return c.recvMatching({}, isCenterNotify);
    }

    /// Sends `LocalAuthReq(1, 2)` and reads up to `expected_frames` raw frames (for `debug ipc-probe`).
    /// Returned frames (and outer slice) are allocated on `c.gpa`.
    pub fn handshake(c: *Client, expected_frames: usize) ![][]u8 {
        const auth = try local.encodeLocalAuthReq(c.gpa, 1, 2);
        defer c.gpa.free(auth);
        try c.sendFrame(auth);

        var frames: std.ArrayList([]u8) = .empty;
        errdefer {
            for (frames.items) |f| c.gpa.free(f);
            frames.deinit(c.gpa);
        }
        for (0..expected_frames) |_| {
            const frame = c.recvFrame() catch |err| switch (err) {
                error.EndOfStream => if (frames.items.len > 0) break else return err,
                else => return err,
            };
            try frames.append(c.gpa, frame);
        }
        return frames.toOwnedSlice(c.gpa);
    }

    pub fn freeFrames(c: *Client, frames: [][]u8) void {
        for (frames) |f| c.gpa.free(f);
        c.gpa.free(frames);
    }
};

// --- Tests ------------------------------------------------------------------------------------

test "parseHostPort supports IPv4 and bracketed IPv6" {
    const testing = std.testing;

    const a1 = try parseHostPort("127.0.0.1:35600");
    try testing.expectEqual(@as(u16, 35600), a1.getPort());

    const a2 = try parseHostPort("[::1]:35600");
    try testing.expectEqual(@as(u16, 35600), a2.getPort());

    try testing.expectError(error.InvalidAddress, parseHostPort("127.0.0.1"));
    try testing.expectError(error.InvalidAddress, parseHostPort("[::1:35600"));
    try testing.expectError(error.InvalidAddress, parseHostPort(""));
}

test "ipc Client rejects oversized sendFrame and handles loopback roundtrip" {
    const testing = std.testing;
    const io = testing.io;

    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const EchoServer = struct {
        fn run(s: *net.Server, s_io: Io) !void {
            const conn = try s.accept(s_io);
            defer conn.close(s_io);

            var r = conn.reader(s_io, &.{});
            var hdr: [4]u8 = undefined;
            try r.interface.readSliceAll(&hdr);
            const len = std.mem.readInt(u32, &hdr, .little);
            const payload = try testing.allocator.alloc(u8, len);
            defer testing.allocator.free(payload);
            try r.interface.readSliceAll(payload);

            var wbuf: [256]u8 = undefined;
            var w = conn.writer(s_io, &wbuf);
            try w.interface.writeAll(&hdr);
            try w.interface.writeAll(payload);
            try w.interface.flush();
        }
    };

    var task = try io.concurrent(EchoServer.run, .{ &srv, io });
    var addr_buf: [64]u8 = undefined;
    const addr_str = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{port});
    var client = try Client.connect(testing.allocator, io, addr_str);
    defer client.close();

    // Oversized frame rejection (use page_allocator to avoid 32 MiB DebugAllocator poisoning).
    const big = try std.heap.page_allocator.alloc(u8, max_frame_len + 1);
    defer std.heap.page_allocator.free(big);
    try testing.expectError(error.FrameTooLarge, client.sendFrame(big));

    // Normal frame echo
    try client.sendFrame(&.{ 0x0a, 0x04, 0x08, 0x01, 0x10, 0x02 });
    const got = try client.recvFrame();
    defer testing.allocator.free(got);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x04, 0x08, 0x01, 0x10, 0x02 }, got);

    try task.await(io);
}

test "handshakeAuth and recvCenterNotify skip field 31 and field 10 pushes" {
    const testing = std.testing;
    const io = testing.io;

    var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const PushServer = struct {
        fn writeFrame(stream: net.Stream, s_io: Io, payload: []const u8) !void {
            var hdr: [4]u8 = undefined;
            std.mem.writeInt(u32, &hdr, @intCast(payload.len), .little);
            var wbuf: [256]u8 = undefined;
            var w = stream.writer(s_io, &wbuf);
            try w.interface.writeAll(&hdr);
            try w.interface.writeAll(payload);
            try w.interface.flush();
        }

        fn run(s: *net.Server, s_io: Io) !void {
            const conn = try s.accept(s_io);
            defer conn.close(s_io);

            // Read auth req
            var r = conn.reader(s_io, &.{});
            var hdr: [4]u8 = undefined;
            try r.interface.readSliceAll(&hdr);
            const len = std.mem.readInt(u32, &hdr, .little);
            const auth = try testing.allocator.alloc(u8, len);
            defer testing.allocator.free(auth);
            try r.interface.readSliceAll(auth);

            // Send field 1 AuthRsp, then 2x field 31, then field 10, then field 26
            var status: wire.Builder = .init(testing.allocator);
            defer status.deinit();
            try status.bytes(3, "112233445");
            var ar: wire.Builder = .init(testing.allocator);
            defer ar.deinit();
            try ar.bytes(1, status.buf.items);
            const f1 = try local.encodeOuterBytes(testing.allocator, local.server_field.auth_rsp, ar.buf.items);
            defer testing.allocator.free(f1);
            try writeFrame(conn, s_io, f1);

            const f31 = try local.encodeOuterBytes(testing.allocator, local.server_field.abtest_push, "ab");
            defer testing.allocator.free(f31);
            try writeFrame(conn, s_io, f31);
            try writeFrame(conn, s_io, f31);

            const f10 = try local.encodeOuterBytes(testing.allocator, local.server_field.sync_push, &.{});
            defer testing.allocator.free(f10);
            try writeFrame(conn, s_io, f10);

            var err_inner: wire.Builder = .init(testing.allocator);
            defer err_inner.deinit();
            try err_inner.int(1, 10027);
            try err_inner.bytes(2, "请先登陆");
            var cn: wire.Builder = .init(testing.allocator);
            defer cn.deinit();
            try cn.int(1, 249);
            try cn.bytes(3, err_inner.buf.items);
            const f26 = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, cn.buf.items);
            defer testing.allocator.free(f26);
            try writeFrame(conn, s_io, f26);
        }
    };

    var task = try io.concurrent(PushServer.run, .{ &srv, io });
    var addr_buf: [64]u8 = undefined;
    const addr_str = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{port});
    var client = try Client.connect(testing.allocator, io, addr_str);
    defer client.close();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const info = try client.handshakeAuth(arena_state.allocator());
    try testing.expectEqualStrings("112233445", info.device_id);

    const resp = try client.recvCenterNotify();
    defer testing.allocator.free(resp);
    const e = local.parseErrorResp(resp) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10027), e.code);

    try task.await(io);
}
