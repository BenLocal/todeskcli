// SPDX-License-Identifier: Apache-2.0
//! Pure-Zig `forward.proto` TCP relay client (spec §6.5).
//! Verified wire framing: `uint32_be(1 + body.len) + uint8(msg_type) + protobuf(forward.*)`
//! Never logs `cer` tickets, tokens, or forwarded payload bytes.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const ipc = @import("ipc.zig");
const wire = @import("wire.zig");
const forward = @import("proto/forward.zig");

pub const max_frame_len: u32 = 16 * 1024 * 1024;

pub const MsgType = enum(u8) {
    forward = 1,
    forward_connect = 2,
    forward_msg = 3,
    forward_disconn = 4,
    disconn = 5,
    forward_fd = 6,
    forward_break = 7,
    cmd_close = 8,
    peer_data = 101,
    peer_auth = 102,
    _,
};

pub const PeerPayload = struct {
    peer_fd: u32,
    payload: []const u8,
};

pub const Frame = struct {
    msg_type: MsgType,
    body: []u8,

    pub fn deinit(f: Frame, gpa: Allocator) void {
        gpa.free(f.body);
    }
};

pub const Error = error{
    InvalidAddress,
    FrameTooLarge,
    ProtocolError,
    EndOfStream,
    PeerDisconnected,
};

pub const Client = struct {
    io: Io,
    gpa: Allocator,
    stream: net.Stream,
    relay_fd: u64 = 0,
    peer_fd: u64 = 0,
    rx_buf: [32768]u8 = undefined,
    rx_head: usize = 0,
    rx_tail: usize = 0,

    pub fn connect(gpa: Allocator, io: Io, host: []const u8, port: u16) !Client {
        if (host.len == 0 or port == 0) return error.InvalidAddress;
        const addr = net.IpAddress.parse(host, port) catch return error.InvalidAddress;
        const stream = try addr.connect(io, .{ .mode = .stream });
        ipc.setTcpNoDelay(stream);
        return .{
            .io = io,
            .gpa = gpa,
            .stream = stream,
        };
    }

    pub fn close(c: *Client) void {
        c.stream.close(c.io);
    }

    pub fn shutdown(c: *Client) void {
        c.stream.shutdown(c.io, .both) catch {};
    }

    /// Sends a single frame assembled from `parts` with zero heap allocations.
    pub fn sendFrameParts(c: *Client, msg_type: MsgType, parts: []const []const u8) !void {
        var body_len: usize = 0;
        for (parts) |p| {
            if (p.len > max_frame_len - body_len) return error.FrameTooLarge;
            body_len += p.len;
        }
        var hdr: [5]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(1 + body_len), .big);
        hdr[4] = @backingInt(msg_type);

        var wbuf: [16384]u8 = undefined;
        var w = c.stream.writer(c.io, &wbuf);
        w.interface.writeAll(&hdr) catch return w.err orelse error.WriteFailed;
        for (parts) |p| {
            if (p.len > 0) w.interface.writeAll(p) catch return w.err orelse error.WriteFailed;
        }
        w.interface.flush() catch return w.err orelse error.WriteFailed;
    }

    pub fn sendFrame(c: *Client, msg_type: MsgType, body: []const u8) !void {
        return c.sendFrameParts(msg_type, &.{body});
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

    /// Reads one `uint32_be(1 + len) + u8(type) + body` frame; caller owns `frame.body`.
    pub fn recvFrame(c: *Client) !Frame {
        var hdr: [5]u8 = undefined;
        try c.readExact(&hdr);
        const total = std.mem.readInt(u32, hdr[0..4], .big);
        if (total == 0) return error.ProtocolError;
        const body_len = total - 1;
        if (body_len > max_frame_len) return error.FrameTooLarge;

        const body = try c.gpa.alloc(u8, body_len);
        errdefer c.gpa.free(body);
        if (body_len > 0) try c.readExact(body);
        return .{
            .msg_type = @fromBackingInt(@intCast(hdr[4])),
            .body = body,
        };
    }

    /// Sends `Forward { 1: cer }` and waits for `ForwardFd` (`6`) + `ForwardConnect` (`2`).
    pub fn handshake(c: *Client, cer: []const u8) !void {
        const auth = try forward.encodeForwardAuth(c.gpa, cer);
        defer c.gpa.free(auth);
        try c.sendFrame(.forward, auth);

        for (0..16) |_| {
            const frame = try c.recvFrame();
            defer frame.deinit(c.gpa);
            switch (frame.msg_type) {
                .forward_fd => {
                    if (wire.uint(frame.body, 1)) |fd| c.relay_fd = fd;
                },
                .forward_connect => {
                    c.peer_fd = wire.uint(frame.body, 1) orelse 0;
                    return;
                },
                .forward_disconn, .disconn => return error.PeerDisconnected,
                else => {},
            }
        }
        return error.ProtocolError;
    }

    pub fn sendPayload(c: *Client, payload: []const u8, flag: u64) !void {
        if (flag == 0) {
            var prefix_buf: [24]u8 = undefined;
            const prefix = forward.encodeForwardMsgPrefix(&prefix_buf, c.peer_fd, payload.len);
            return c.sendFrameParts(.forward_msg, &.{ prefix, payload });
        }
        const msg = try forward.encodeForwardMsg(c.gpa, c.peer_fd, payload, flag);
        defer c.gpa.free(msg);
        try c.sendFrame(.forward_msg, msg);
    }

    pub fn sendHeartbeat(c: *Client, fd: u64) !void {
        const msg = try forward.encodeForwardConnect(c.gpa, fd);
        defer c.gpa.free(msg);
        try c.sendFrame(.forward_break, msg);
    }

    /// Sends a frame prefixed with a 32-bit big-endian relay connection ID (zero heap allocs).
    pub fn sendPrefixedPeerFrame(c: *Client, msg_type: MsgType, fd: u64, encrypted_payload: []const u8) !void {
        if (fd > std.math.maxInt(u32)) return error.ProtocolError;
        var prefix: [4]u8 = undefined;
        std.mem.writeInt(u32, &prefix, @intCast(fd), .big);
        return c.sendFrameParts(msg_type, &.{ &prefix, encrypted_payload });
    }

    pub fn sendPeerAuth(c: *Client, encrypted_payload: []const u8) !void {
        return c.sendPrefixedPeerFrame(.peer_auth, c.relay_fd, encrypted_payload);
    }

    pub fn sendPeerData(c: *Client, encrypted_payload: []const u8) !void {
        return c.sendFrame(.peer_data, encrypted_payload);
    }

    pub fn stripPeerPrefix(body: []const u8) !PeerPayload {
        if (body.len < 4) return error.ProtocolError;
        return .{
            .peer_fd = std.mem.readInt(u32, body[0..4], .big),
            .payload = body[4..],
        };
    }

    pub fn disconnectPeer(c: *Client) void {
        if (c.peer_fd == 0) return;
        const req = forward.encodeForwardDisConn(c.gpa, c.peer_fd) catch return;
        defer c.gpa.free(req);
        c.sendFrame(.forward_disconn, req) catch {};
    }
};

// --- Test Helpers & Tests ---------------------------------------------------------------------

const testing = std.testing;

/// Reusable in-process Fake TCP Relay used by unit tests and `e2e_test.zig`.
pub const TestServer = struct {
    srv: net.Server,

    pub fn init(io: Io) !TestServer {
        const addr = try net.IpAddress.parseIp4("127.0.0.1", 0);
        return .{ .srv = try addr.listen(io, .{ .reuse_address = true }) };
    }

    pub fn port(t: *const TestServer) u16 {
        return t.srv.socket.address.getPort();
    }

    pub fn deinit(t: *TestServer, io: Io) void {
        t.srv.deinit(io);
    }

    pub fn writeFrame(stream: net.Stream, io: Io, msg_type: MsgType, body: []const u8) !void {
        var hdr: [5]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], @intCast(1 + body.len), .big);
        hdr[4] = @backingInt(msg_type);
        var wbuf: [4096]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll(&hdr);
        if (body.len > 0) try w.interface.writeAll(body);
        try w.interface.flush();
    }

    pub fn readFrame(gpa: Allocator, stream: net.Stream, io: Io) !Frame {
        var r = stream.reader(io, &.{});
        var hdr: [5]u8 = undefined;
        try r.interface.readSliceAll(&hdr);
        const total = std.mem.readInt(u32, hdr[0..4], .big);
        if (total == 0) return error.ProtocolError;
        const body = try gpa.alloc(u8, total - 1);
        errdefer gpa.free(body);
        if (body.len > 0) try r.interface.readSliceAll(body);
        return .{ .msg_type = @fromBackingInt(@intCast(hdr[4])), .body = body };
    }
};

test "relay Client performs 5-byte BE Forward handshake and ForwardMsg round-trip" {
    const io = testing.io;
    var ts = try TestServer.init(io);
    defer ts.deinit(io);

    const ServerTask = struct {
        fn run(s: *TestServer, s_io: Io) !void {
            const conn = try s.srv.accept(s_io);
            defer conn.close(s_io);

            const f1 = try TestServer.readFrame(testing.allocator, conn, s_io);
            defer f1.deinit(testing.allocator);
            try testing.expectEqual(MsgType.forward, f1.msg_type);
            try testing.expectEqualStrings("cer-loopback", wire.blob(f1.body, 1).?);

            const fd_body = try forward.encodeForwardConnect(testing.allocator, 3080485);
            defer testing.allocator.free(fd_body);
            try TestServer.writeFrame(conn, s_io, .forward_fd, fd_body);

            const peer_body = try forward.encodeForwardConnect(testing.allocator, 1);
            defer testing.allocator.free(peer_body);
            try TestServer.writeFrame(conn, s_io, .forward_connect, peer_body);

            const f2 = try TestServer.readFrame(testing.allocator, conn, s_io);
            defer f2.deinit(testing.allocator);
            try testing.expectEqual(MsgType.forward_msg, f2.msg_type);
            const decoded = try forward.parseForwardMsg(f2.body);
            try testing.expectEqual(@as(u64, 1), decoded.fd);
            try testing.expectEqualStrings("ping-peer", decoded.msg);

            const f3 = try TestServer.readFrame(testing.allocator, conn, s_io);
            defer f3.deinit(testing.allocator);
            try testing.expectEqual(MsgType.forward_disconn, f3.msg_type);
        }
    };

    var task = try io.concurrent(ServerTask.run, .{ &ts, io });
    errdefer _ = task.cancel(io) catch {};

    var client = try Client.connect(testing.allocator, io, "127.0.0.1", ts.port());
    defer client.close();

    try client.handshake("cer-loopback");
    try testing.expectEqual(@as(u64, 3080485), client.relay_fd);
    try testing.expectEqual(@as(u64, 1), client.peer_fd);

    try client.sendPayload("ping-peer", 0);
    client.disconnectPeer();
    try task.await(io);
}
