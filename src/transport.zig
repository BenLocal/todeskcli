// SPDX-License-Identifier: Apache-2.0
//! Data-plane mux framing and transport backends for `portmap` and `proxy` (spec §6.5, §7).
//! Pure Zig zero-C default (`-Dwebrtc=false`) over `forward.proto` TCP relay.
//! Never logs `cer` tickets or forwarded payload bytes.
const std = @import("std");
const build_options = @import("build_options");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const relay = @import("relay.zig");
const wire = @import("wire.zig");
const forward = @import("proto/forward.zig");

const log = std.log.scoped(.transport);

pub const Backend = enum {
    auto,
    webrtc,
    relay,

    pub fn parse(s: []const u8) ?Backend {
        if (std.ascii.eqlIgnoreCase(s, "auto")) return .auto;
        if (std.ascii.eqlIgnoreCase(s, "webrtc")) return .webrtc;
        if (std.ascii.eqlIgnoreCase(s, "relay")) return .relay;
        return null;
    }
};

pub const MuxOp = enum(u8) {
    open = 1,
    open_ok = 2,
    open_err = 3,
    data = 4,
    close = 5,
    _,
};

pub const mux_header_len: usize = 5;

pub const MuxFrame = struct {
    op: MuxOp,
    stream_id: u32,
    payload: []const u8,
};

pub const OpenTarget = struct {
    host: []const u8,
    port: u16,
};

pub const MuxError = error{
    MalformedMuxFrame,
    HostTooLong,
    InvalidTarget,
};

pub const SelectError = error{
    WebRtcNotBuilt,
    NoRelayEndpoint,
};

pub fn encodeMuxFrame(gpa: Allocator, op: MuxOp, stream_id: u32, payload: []const u8) Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, mux_header_len + payload.len);
    out[0] = @backingInt(op);
    std.mem.writeInt(u32, out[1..5], stream_id, .big);
    if (payload.len > 0) @memcpy(out[5..], payload);
    return out;
}

pub fn encodeOpenPayload(gpa: Allocator, host: []const u8, port: u16) (Allocator.Error || MuxError)![]u8 {
    if (host.len == 0 or port == 0) return error.InvalidTarget;
    if (host.len > 512) return error.HostTooLong;
    const out = try gpa.alloc(u8, 2 + host.len);
    std.mem.writeInt(u16, out[0..2], port, .big);
    @memcpy(out[2..], host);
    return out;
}

pub fn parseMuxFrame(bytes: []const u8) MuxError!MuxFrame {
    if (bytes.len < mux_header_len) return error.MalformedMuxFrame;
    const raw_op = bytes[0];
    if (raw_op == 0) return error.MalformedMuxFrame;
    return .{
        .op = @fromBackingInt(@as(u8, raw_op)),
        .stream_id = std.mem.readInt(u32, bytes[1..5], .big),
        .payload = bytes[5..],
    };
}

pub fn parseOpenPayload(payload: []const u8) MuxError!OpenTarget {
    if (payload.len < 3) return error.InvalidTarget;
    const port = std.mem.readInt(u16, payload[0..2], .big);
    const host = payload[2..];
    if (port == 0 or host.len == 0) return error.InvalidTarget;
    if (host.len > 512) return error.HostTooLong;
    return .{ .host = host, .port = port };
}

/// Validates requested backend against build flags and ticket relay fields.
pub fn selectRelayBackend(backend: Backend, relay_host: []const u8, relay_port: u64, cer: []const u8) SelectError!void {
    if (backend == .webrtc and !build_options.webrtc) return error.WebRtcNotBuilt;
    if (relay_host.len == 0 or relay_port == 0 or relay_port > std.math.maxInt(u16) or cer.len == 0) {
        return error.NoRelayEndpoint;
    }
}

pub const OwnedMuxFrame = struct {
    op: MuxOp,
    stream_id: u32,
    backing: []u8,
    offset: usize,
    end: usize,

    pub fn payload(f: OwnedMuxFrame) []const u8 {
        return f.backing[f.offset..f.end];
    }

    pub fn deinit(f: OwnedMuxFrame, gpa: Allocator) void {
        gpa.free(f.backing);
    }
};

pub const RelayTransport = struct {
    gpa: Allocator,
    io: Io,
    relay_client: relay.Client,
    write_lock: Io.Mutex = .init,

    pub fn connect(gpa: Allocator, io: Io, host: []const u8, port: u16, cer: []const u8) !RelayTransport {
        var rc = try relay.Client.connect(gpa, io, host, port);
        errdefer rc.close();
        try rc.handshake(cer);
        log.debug("portmap relay connected host={s}:{d} relay_fd={d} peer_fd={d}", .{
            host, port, rc.relay_fd, rc.peer_fd,
        });
        return .{
            .gpa = gpa,
            .io = io,
            .relay_client = rc,
        };
    }

    pub fn close(t: *RelayTransport) void {
        const locked = if (t.write_lock.lock(t.io)) |_| true else |_| false;
        t.relay_client.disconnectPeer();
        if (locked) t.write_lock.unlock(t.io);
        t.relay_client.close();
    }

    pub fn shutdown(t: *RelayTransport) void {
        t.relay_client.shutdown();
    }

    pub fn sendMux(t: *RelayTransport, op: MuxOp, stream_id: u32, payload: []const u8) !void {
        var mux_hdr: [mux_header_len]u8 = undefined;
        mux_hdr[0] = @backingInt(op);
        std.mem.writeInt(u32, mux_hdr[1..5], stream_id, .big);

        var fmsg_buf: [24]u8 = undefined;
        const fmsg_prefix = forward.encodeForwardMsgPrefix(&fmsg_buf, t.relay_client.peer_fd, mux_header_len + payload.len);

        try t.write_lock.lock(t.io);
        defer t.write_lock.unlock(t.io);
        try t.relay_client.sendFrameParts(.forward_msg, &.{ fmsg_prefix, &mux_hdr, payload });
    }

    pub fn sendOpen(t: *RelayTransport, stream_id: u32, host: []const u8, port: u16) !void {
        if (host.len == 0 or port == 0) return error.InvalidTarget;
        if (host.len > 512) return error.HostTooLong;
        var open_buf: [2 + 512]u8 = undefined;
        std.mem.writeInt(u16, open_buf[0..2], port, .big);
        @memcpy(open_buf[2..][0..host.len], host);
        try t.sendMux(.open, stream_id, open_buf[0 .. 2 + host.len]);
    }

    pub fn sendHeartbeat(t: *RelayTransport) !void {
        try t.write_lock.lock(t.io);
        defer t.write_lock.unlock(t.io);
        try t.relay_client.sendHeartbeat(t.relay_client.peer_fd);
    }

    /// Receives the next mux frame, skipping heartbeats and non-mux control noise.
    /// Returns `null` when the peer or relay closes cleanly.
    pub fn recvMux(t: *RelayTransport, gpa: Allocator) !?OwnedMuxFrame {
        while (true) {
            const frame = t.relay_client.recvFrame() catch |err| switch (err) {
                error.EndOfStream => return null,
                else => return err,
            };
            var keep_body = false;
            defer if (!keep_body) frame.deinit(t.gpa);

            switch (frame.msg_type) {
                .forward_break => continue,
                .forward_disconn, .disconn, .cmd_close => return null,
                .forward_msg => {
                    const fmsg = forward.parseForwardMsg(frame.body) catch {
                        log.debug("ignoring non-protobuf ForwardMsg len={d}", .{frame.body.len});
                        continue;
                    };
                    const mux = parseMuxFrame(fmsg.msg) catch {
                        log.debug("ignoring malformed mux payload len={d}", .{fmsg.msg.len});
                        continue;
                    };
                    const base = @intFromPtr(frame.body.ptr);
                    const start = @intFromPtr(mux.payload.ptr) - base;
                    if (gpa.ptr == t.gpa.ptr and gpa.vtable == t.gpa.vtable) {
                        keep_body = true;
                        return .{
                            .op = mux.op,
                            .stream_id = mux.stream_id,
                            .backing = frame.body,
                            .offset = start,
                            .end = start + mux.payload.len,
                        };
                    } else {
                        const copy = try gpa.dupe(u8, mux.payload);
                        return .{
                            .op = mux.op,
                            .stream_id = mux.stream_id,
                            .backing = copy,
                            .offset = 0,
                            .end = copy.len,
                        };
                    }
                },
                else => log.debug("ignoring relay mtype={d} len={d}", .{ @backingInt(frame.msg_type), frame.body.len }),
            }
        }
    }
};

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "MuxFrame and OpenPayload codecs round-trip and reject malformed inputs" {
    const open_payload = try encodeOpenPayload(testing.allocator, "127.0.0.1", 22);
    defer testing.allocator.free(open_payload);
    const target = try parseOpenPayload(open_payload);
    try testing.expectEqualStrings("127.0.0.1", target.host);
    try testing.expectEqual(@as(u16, 22), target.port);

    const frame = try encodeMuxFrame(testing.allocator, .open, 42, open_payload);
    defer testing.allocator.free(frame);
    const parsed = try parseMuxFrame(frame);
    try testing.expectEqual(MuxOp.open, parsed.op);
    try testing.expectEqual(@as(u32, 42), parsed.stream_id);
    try testing.expectEqualSlices(u8, open_payload, parsed.payload);

    try testing.expectError(error.MalformedMuxFrame, parseMuxFrame("abcd"));
    try testing.expectError(error.MalformedMuxFrame, parseMuxFrame(&.{ 0, 0, 0, 0, 1 }));
    try testing.expectError(error.InvalidTarget, parseOpenPayload(&.{ 0, 22 }));
    try testing.expectError(error.InvalidTarget, encodeOpenPayload(testing.allocator, "", 22));
    try testing.expectError(error.InvalidTarget, encodeOpenPayload(testing.allocator, "127.0.0.1", 0));
}

test "Backend.parse and selectRelayBackend enforce options and relay availability" {
    try testing.expectEqual(Backend.auto, Backend.parse("AUTO").?);
    try testing.expectEqual(Backend.relay, Backend.parse("relay").?);
    try testing.expectEqual(Backend.webrtc, Backend.parse("webrtc").?);
    try testing.expect(Backend.parse("quic") == null);

    try selectRelayBackend(.auto, "127.0.0.1", 443, "cer-ok");
    try testing.expectError(error.NoRelayEndpoint, selectRelayBackend(.relay, "", 443, "cer-ok"));
    if (!build_options.webrtc) {
        try testing.expectError(error.WebRtcNotBuilt, selectRelayBackend(.webrtc, "127.0.0.1", 443, "cer-ok"));
    }
}

test "RelayTransport exchanges mux open/data/close over Fake Relay" {
    const io = testing.io;
    var ts = try relay.TestServer.init(io);
    defer ts.deinit(io);

    const Server = struct {
        fn run(s: *relay.TestServer, s_io: Io) !void {
            const conn = try s.srv.accept(s_io);
            defer conn.close(s_io);

            const f_auth = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
            defer f_auth.deinit(testing.allocator);
            try testing.expectEqual(relay.MsgType.forward, f_auth.msg_type);
            try testing.expectEqualStrings("cer-loop", wire.blob(f_auth.body, 1).?);

            const fd_body = try forward.encodeForwardConnect(testing.allocator, 100);
            defer testing.allocator.free(fd_body);
            try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_body);

            const peer_body = try forward.encodeForwardConnect(testing.allocator, 1);
            defer testing.allocator.free(peer_body);
            try relay.TestServer.writeFrame(conn, s_io, .forward_connect, peer_body);

            const f_open = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
            defer f_open.deinit(testing.allocator);
            const fm_open = try forward.parseForwardMsg(f_open.body);
            const mux_open = try parseMuxFrame(fm_open.msg);
            try testing.expectEqual(MuxOp.open, mux_open.op);
            try testing.expectEqual(@as(u32, 7), mux_open.stream_id);
            const tgt = try parseOpenPayload(mux_open.payload);
            try testing.expectEqualStrings("127.0.0.1", tgt.host);
            try testing.expectEqual(@as(u16, 2222), tgt.port);

            const ok_mux = try encodeMuxFrame(testing.allocator, .open_ok, 7, "");
            defer testing.allocator.free(ok_mux);
            const ok_fm = try forward.encodeForwardMsg(testing.allocator, 1, ok_mux, 0);
            defer testing.allocator.free(ok_fm);
            try relay.TestServer.writeFrame(conn, s_io, .forward_msg, ok_fm);

            const dc = try forward.encodeForwardDisConn(testing.allocator, 1);
            defer testing.allocator.free(dc);
            try relay.TestServer.writeFrame(conn, s_io, .forward_disconn, dc);
        }
    };

    var task = try io.concurrent(Server.run, .{ &ts, io });
    errdefer _ = task.cancel(io) catch {};

    var tr = try RelayTransport.connect(testing.allocator, io, "127.0.0.1", ts.port(), "cer-loop");
    defer tr.close();

    try tr.sendOpen(7, "127.0.0.1", 2222);
    const got = (try tr.recvMux(testing.allocator)) orelse return error.TestUnexpectedResult;
    defer got.deinit(testing.allocator);
    try testing.expectEqual(MuxOp.open_ok, got.op);
    try testing.expectEqual(@as(u32, 7), got.stream_id);
    try testing.expectEqualStrings("", got.payload());

    try testing.expect((try tr.recvMux(testing.allocator)) == null);
    try task.await(io);
}
