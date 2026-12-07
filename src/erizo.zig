// SPDX-License-Identifier: Apache-2.0
//! Engine.IO v3 / Socket.IO v2 & Licode/Erizo signaling client (spec §6.2).
//! Unlike uucli's EIO=4, ToDesk's Licode uses EIO=3: the client sends `2` (ping) on `pingInterval`
//! and expects `3` (pong) from the server. Room tokens, SDP, and ICE credentials are never logged.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const ws = @import("ws.zig");

pub const OpenInfo = struct {
    sid: []const u8 = "",
    pingInterval: u64 = 25000,
    pingTimeout: u64 = 5000,
};

pub const Frame = union(enum) {
    /// `0{json}`: Engine.IO open
    open: []const u8,
    /// `1` or `41`: Engine.IO / Socket.IO close
    closed,
    /// `2...`: Engine.IO ping
    ping: []const u8,
    /// `3...`: Engine.IO pong
    pong: []const u8,
    /// `40...`: Socket.IO namespace connected
    connected,
    /// `42[...]`
    event: []const u8,
    /// `43{id}[...]`
    ack: struct { id: u64, json: []const u8 },
    /// `45{n}-[...]`: binary event followed by `n` attachments
    binary_event: struct { count: usize, json: []const u8 },
    /// `46{n}-{id}[...]`: binary ack followed by `n` attachments
    binary_ack: struct { count: usize, id: u64, json: []const u8 },
    other,
};

pub const ParseError = error{
    MalformedFrame,
};

pub fn buildUrl(arena: Allocator, ec_address: []const u8) Allocator.Error![]const u8 {
    if (std.mem.startsWith(u8, ec_address, "ws://") or std.mem.startsWith(u8, ec_address, "wss://")) {
        const trimmed = std.mem.trimEnd(u8, ec_address, "/");
        return std.fmt.allocPrint(arena, "{s}/socket.io/?EIO=3&transport=websocket", .{trimmed});
    }
    const trimmed = std.mem.trimEnd(u8, ec_address, "/");
    return std.fmt.allocPrint(arena, "wss://{s}/socket.io/?EIO=3&transport=websocket", .{trimmed});
}

pub fn parseFrame(t: []const u8) ParseError!Frame {
    if (t.len == 0) return .other;
    if (std.mem.eql(u8, t, "41") or std.mem.eql(u8, t, "1")) return .closed;
    if (std.mem.startsWith(u8, t, "40")) return .connected;
    if (t[0] == '0') return .{ .open = t[1..] };
    if (t[0] == '2') return .{ .ping = t[1..] };
    if (t[0] == '3') return .{ .pong = t[1..] };
    if (std.mem.startsWith(u8, t, "42")) {
        const begin = std.mem.indexOfScalar(u8, t, '[') orelse return error.MalformedFrame;
        return .{ .event = t[begin..] };
    }
    if (std.mem.startsWith(u8, t, "43")) {
        const begin = std.mem.indexOfScalar(u8, t, '[') orelse return error.MalformedFrame;
        const id = std.fmt.parseInt(u64, t[2..begin], 10) catch return error.MalformedFrame;
        return .{ .ack = .{ .id = id, .json = t[begin..] } };
    }
    if (std.mem.startsWith(u8, t, "45") or std.mem.startsWith(u8, t, "46")) {
        const dash = std.mem.indexOfScalar(u8, t, '-') orelse return error.MalformedFrame;
        const count = std.fmt.parseInt(usize, t[2..dash], 10) catch return error.MalformedFrame;
        const begin = std.mem.indexOfScalar(u8, t, '[') orelse return error.MalformedFrame;
        if (begin < dash) return error.MalformedFrame;
        if (t[1] == '5') return .{ .binary_event = .{ .count = count, .json = t[begin..] } };
        const id = std.fmt.parseInt(u64, t[dash + 1 .. begin], 10) catch return error.MalformedFrame;
        return .{ .binary_ack = .{ .count = count, .id = id, .json = t[begin..] } };
    }
    return .other;
}

pub fn parseOpenInfo(arena: Allocator, json_text: []const u8) !OpenInfo {
    if (json_text.len == 0) return .{};
    return std.json.parseFromSliceLeaky(OpenInfo, arena, json_text, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

pub const ErizoMessage = struct {
    kind: []const u8,
    sdp: []const u8 = "",
    candidate: []const u8 = "",
    sdp_mid: []const u8 = "",
    sdp_mline_index: u32 = 0,
};

pub const SignalEvent = union(enum) {
    on_add_stream,
    on_remove_stream,
    erizo_message: ErizoMessage,
    other: []const u8,
};

fn jsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

/// Parses a Socket.IO event JSON array (`["name", payload]`) into a typed `SignalEvent`.
/// Strings in the returned value are allocated in `arena`.
pub fn parseSignalEvent(arena: Allocator, event_json: []const u8) !SignalEvent {
    const val = try std.json.parseFromSliceLeaky(std.json.Value, arena, event_json, .{
        .allocate = .alloc_always,
    });
    if (val != .array or val.array.items.len == 0) return error.MalformedFrame;
    const name = switch (val.array.items[0]) {
        .string => |s| s,
        else => return error.MalformedFrame,
    };

    if (std.mem.eql(u8, name, "onAddStream")) return .on_add_stream;
    if (std.mem.eql(u8, name, "onRemoveStream")) return .on_remove_stream;

    if (std.mem.eql(u8, name, "connection_message_erizo") or std.mem.eql(u8, name, "signaling_message_erizo")) {
        if (val.array.items.len < 2 or val.array.items[1] != .object) return error.MalformedFrame;
        const body = val.array.items[1].object;
        const msg_obj = if (body.get("mess")) |m| switch (m) {
            .object => |o| o,
            else => body,
        } else body;

        const kind = jsonString(msg_obj, "type") orelse return .{ .other = name };
        var em: ErizoMessage = .{ .kind = kind };
        if (jsonString(msg_obj, "sdp")) |s| em.sdp = s;
        if (msg_obj.get("candidate")) |cval| {
            switch (cval) {
                .string => |cs| {
                    em.candidate = cs;
                    if (jsonString(msg_obj, "sdpMid") orelse jsonString(msg_obj, "sdp_mid")) |mid| em.sdp_mid = mid;
                    if (msg_obj.get("sdpMLineIndex") orelse msg_obj.get("sdp_mline_index")) |idx| {
                        if (idx == .integer and idx.integer >= 0) em.sdp_mline_index = @intCast(idx.integer);
                    }
                },
                .object => |co| {
                    if (jsonString(co, "candidate")) |cs| em.candidate = cs;
                    if (jsonString(co, "sdpMid") orelse jsonString(co, "sdp_mid")) |mid| em.sdp_mid = mid;
                    if (co.get("sdpMLineIndex") orelse co.get("sdp_mline_index")) |idx| {
                        if (idx == .integer and idx.integer >= 0) em.sdp_mline_index = @intCast(idx.integer);
                    }
                },
                else => {},
            }
        }
        return .{ .erizo_message = em };
    }

    return .{ .other = name };
}

pub const Client = struct {
    gpa: Allocator,
    io: Io,
    sock: ws.Socket,
    ping_interval_ms: u64 = 25000,
    ping_timeout_ms: u64 = 5000,

    /// Connects to an `EIO=3` Socket.IO endpoint, reads `0{open}` and ensures `40` connected.
    pub fn connect(gpa: Allocator, io: Io, http: *std.http.Client, url: []const u8) !Client {
        var sock = try ws.Socket.connect(io, http, url, &.{});
        errdefer sock.deinit();

        var client: Client = .{
            .gpa = gpa,
            .io = io,
            .sock = sock,
        };

        var got_open = false;
        var got_connected = false;
        for (0..8) |_| {
            const msg = try client.sock.receive(gpa);
            defer gpa.free(msg.data);
            if (msg.opcode != .text) continue;
            const frame = try parseFrame(msg.data);
            switch (frame) {
                .open => |json_text| {
                    var arena_state: std.heap.ArenaAllocator = .init(gpa);
                    defer arena_state.deinit();
                    const info = parseOpenInfo(arena_state.allocator(), json_text) catch OpenInfo{};
                    client.ping_interval_ms = info.pingInterval;
                    client.ping_timeout_ms = info.pingTimeout;
                    got_open = true;
                },
                .connected => {
                    got_connected = true;
                    if (got_open) break;
                },
                .closed => return error.Closed,
                else => {},
            }
            if (got_open and got_connected) break;
        }
        if (!got_open) return error.HandshakeFailed;
        if (!got_connected) try client.sock.send(.text, "40");
        return client;
    }

    pub fn deinit(c: *Client) void {
        c.sock.deinit();
    }

    /// Sends an Engine.IO v3 client-initiated ping (`"2"`).
    pub fn sendPing(c: *Client) !void {
        try c.sock.send(.text, "2");
    }

    /// Sends `42["<event>", <raw_json_payload>]`.
    pub fn emitEvent(c: *Client, event_name: []const u8, raw_json_payload: []const u8) !void {
        const packet = try std.fmt.allocPrint(c.gpa, "42[{f},{s}]", .{
            std.json.fmt(event_name, .{}),
            raw_json_payload,
        });
        defer c.gpa.free(packet);
        try c.sock.send(.text, packet);
    }

    /// Sends `42<ack_id>["<event>", <raw_json_payload>]`.
    pub fn emitAckEvent(c: *Client, ack_id: u64, event_name: []const u8, raw_json_payload: []const u8) !void {
        const packet = try std.fmt.allocPrint(c.gpa, "42{d}[{f},{s}]", .{
            ack_id,
            std.json.fmt(event_name, .{}),
            raw_json_payload,
        });
        defer c.gpa.free(packet);
        try c.sock.send(.text, packet);
    }

    pub fn sendOffer(c: *Client, stream_id: u64, sdp: []const u8) !void {
        const payload = try std.json.Stringify.valueAlloc(c.gpa, .{
            .streamId = stream_id,
            .mess = .{
                .type = "offer",
                .sdp = sdp,
            },
        }, .{});
        defer c.gpa.free(payload);
        try c.emitEvent("connection_message_erizo", payload);
    }

    pub fn sendCandidate(c: *Client, stream_id: u64, candidate: []const u8, mid: []const u8, mline_index: u32) !void {
        const payload = try std.json.Stringify.valueAlloc(c.gpa, .{
            .streamId = stream_id,
            .mess = .{
                .type = "candidate",
                .candidate = .{
                    .candidate = candidate,
                    .sdpMid = mid,
                    .sdpMLineIndex = mline_index,
                },
            },
        }, .{});
        defer c.gpa.free(payload);
        try c.emitEvent("connection_message_erizo", payload);
    }

    pub const Received = struct {
        raw: []u8,
        frame: Frame,

        pub fn deinit(r: Received, gpa: Allocator) void {
            gpa.free(r.raw);
        }
    };

    /// Receives and classifies the next text frame from the WebSocket.
    pub fn nextFrame(c: *Client) !Received {
        while (true) {
            const msg = try c.sock.receive(c.gpa);
            if (msg.opcode != .text) {
                c.gpa.free(msg.data);
                continue;
            }
            const frame = parseFrame(msg.data) catch |err| {
                c.gpa.free(msg.data);
                return err;
            };
            return .{ .raw = msg.data, .frame = frame };
        }
    }
};

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "buildUrl constructs EIO=3 Socket.IO URLs" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings(
        "wss://ec.todesk.com:443/socket.io/?EIO=3&transport=websocket",
        try buildUrl(arena, "ec.todesk.com:443"),
    );
    try testing.expectEqualStrings(
        "ws://127.0.0.1:9000/socket.io/?EIO=3&transport=websocket",
        try buildUrl(arena, "ws://127.0.0.1:9000/"),
    );
}

test "parseFrame covers EIO=3 and Socket.IO v2 packet types" {
    switch (try parseFrame("0{\"sid\":\"x\",\"pingInterval\":25000,\"pingTimeout\":5000}")) {
        .open => |j| try testing.expect(std.mem.indexOf(u8, j, "\"sid\":\"x\"") != null),
        else => return error.TestUnexpectedResult,
    }
    try testing.expectEqual(Frame.connected, try parseFrame("40"));
    try testing.expectEqual(Frame.closed, try parseFrame("41"));
    try testing.expectEqual(Frame.closed, try parseFrame("1"));
    switch (try parseFrame("2probe")) {
        .ping => |p| try testing.expectEqualStrings("probe", p),
        else => return error.TestUnexpectedResult,
    }
    switch (try parseFrame("3")) {
        .pong => |p| try testing.expectEqualStrings("", p),
        else => return error.TestUnexpectedResult,
    }
    switch (try parseFrame("42[\"onAddStream\",{}]")) {
        .event => |j| try testing.expectEqualStrings("[\"onAddStream\",{}]", j),
        else => return error.TestUnexpectedResult,
    }
    switch (try parseFrame("4312[\"ok\"]")) {
        .ack => |a| {
            try testing.expectEqual(@as(u64, 12), a.id);
            try testing.expectEqualStrings("[\"ok\"]", a.json);
        },
        else => return error.TestUnexpectedResult,
    }
    switch (try parseFrame("451-[\"ev\",{}]")) {
        .binary_event => |b| try testing.expectEqual(@as(usize, 1), b.count),
        else => return error.TestUnexpectedResult,
    }
    switch (try parseFrame("462-7[\"ack\"]")) {
        .binary_ack => |b| {
            try testing.expectEqual(@as(usize, 2), b.count);
            try testing.expectEqual(@as(u64, 7), b.id);
        },
        else => return error.TestUnexpectedResult,
    }
    try testing.expectError(error.MalformedFrame, parseFrame("42no-bracket"));
}

test "erizo loopback exercises EIO=3 open, client ping/pong, publish emit, and answer parsing" {
    const io = testing.io;
    var ts = try ws.TestServer.init(io);
    defer ts.deinit(io);

    const ServerTask = struct {
        fn run(s: *ws.TestServer, s_io: Io) !void {
            const stream = try s.accept(s_io);
            defer stream.close(s_io);
            var rbuf: [4096]u8 = undefined;
            var r = stream.reader(s_io, &rbuf);

            // EIO=3 open + namespace connected
            try ws.TestServer.writeServerFrame(stream, s_io, true, .text, "0{\"sid\":\"abc\",\"pingInterval\":15000,\"pingTimeout\":4000}");
            try ws.TestServer.writeServerFrame(stream, s_io, true, .text, "40");

            // Expect client ping "2" and reply pong "3"
            const ping_msg = try ws.TestServer.readMaskedFrame(testing.allocator, &r.interface);
            defer testing.allocator.free(ping_msg.data);
            try testing.expectEqualStrings("2", ping_msg.data);
            try ws.TestServer.writeServerFrame(stream, s_io, true, .text, "3");

            // Expect publish event
            const pub_msg = try ws.TestServer.readMaskedFrame(testing.allocator, &r.interface);
            defer testing.allocator.free(pub_msg.data);
            try testing.expect(std.mem.startsWith(u8, pub_msg.data, "42[\"publish\","));

            // Send Erizo answer event
            try ws.TestServer.writeServerFrame(
                stream,
                s_io,
                true,
                .text,
                "42[\"connection_message_erizo\",{\"streamId\":1,\"mess\":{\"type\":\"answer\",\"sdp\":\"v=0\\r\\n\"}}]",
            );
            try ws.TestServer.writeServerFrame(stream, s_io, true, .close, &.{ 0x03, 0xe8 });
        }
    };

    var task = try io.concurrent(ServerTask.run, .{ &ts, io });
    errdefer _ = task.cancel(io) catch {};

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var http: std.http.Client = .{ .allocator = testing.allocator, .io = io };
    defer http.deinit();

    var base_buf: [64]u8 = undefined;
    const base = try std.fmt.bufPrint(&base_buf, "ws://127.0.0.1:{d}", .{ts.port()});
    const url = try buildUrl(arena, base);

    var client = try Client.connect(testing.allocator, io, &http, url);
    defer client.deinit();
    try testing.expectEqual(@as(u64, 15000), client.ping_interval_ms);

    try client.sendPing();
    const pong_rec = try client.nextFrame();
    defer pong_rec.deinit(testing.allocator);
    try testing.expect(pong_rec.frame == .pong);

    try client.emitEvent("publish", "{\"state\":\"erizo\"}");
    const ans_rec = try client.nextFrame();
    defer ans_rec.deinit(testing.allocator);
    const ev = try parseSignalEvent(arena, ans_rec.frame.event);
    switch (ev) {
        .erizo_message => |m| {
            try testing.expectEqualStrings("answer", m.kind);
            try testing.expectEqualStrings("v=0\r\n", m.sdp);
        },
        else => return error.TestUnexpectedResult,
    }

    try task.await(io);
}
