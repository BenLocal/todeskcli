// SPDX-License-Identifier: Apache-2.0
//! `forward.proto` TCP relay fallback codec (spec §6.5).
//! Verified from ToDesk 5.5.0.0 `forward::*::_InternalSerialize`:
//!   forward.Forward:        1:cer (bytes/str, never logged)
//!   forward.ForwardConnect: 1:fd (varint)
//!   forward.ForwardMsg:     1:fd (varint), 2:msg (bytes), 3:flag (varint)
//!   forward.ForwardFd:      1:fd (varint)
//!   forward.ForwardDisConn: 1:fd (varint)
//!   forward.DisConn:        1:code (varint), 2:id (bytes), 3:varint, 4:varint, 5:xxx3, 6:xxx4
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");

pub const ForwardMsg = struct {
    fd: u64 = 0,
    msg: []const u8 = "",
    flag: u64 = 0,
};

pub const DisConn = struct {
    code: u64 = 0,
    id: []const u8 = "",
};

pub fn encodeForwardAuth(gpa: Allocator, cer: []const u8) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.bytes(1, cer);
    return b.toOwned();
}

pub fn encodeForwardConnect(gpa: Allocator, fd: u64) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.int(1, fd);
    return b.toOwned();
}

pub fn encodeForwardMsg(gpa: Allocator, fd: u64, msg: []const u8, flag: u64) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.int(1, fd);
    try b.bytes(2, msg);
    if (flag != 0) try b.int(3, flag);
    return b.toOwned();
}

pub fn encodeForwardDisConn(gpa: Allocator, fd: u64) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.int(1, fd);
    return b.toOwned();
}

pub fn parseForwardMsg(data: []const u8) !ForwardMsg {
    if (!wire.valid(data)) return error.InvalidWire;
    var out: ForwardMsg = .{};
    var it: wire.Iterator = .init(data);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.fd = f.value.varint;
            },
            2 => if (f.value == .bytes) {
                out.msg = f.value.bytes;
            },
            3 => if (f.value == .varint) {
                out.flag = f.value.varint;
            },
            else => {},
        }
    }
    return out;
}

pub fn parseDisConn(data: []const u8) !DisConn {
    if (!wire.valid(data)) return error.InvalidWire;
    var out: DisConn = .{};
    var it: wire.Iterator = .init(data);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.code = f.value.varint;
            },
            2 => if (f.value == .bytes) {
                out.id = f.value.bytes;
            },
            else => {},
        }
    }
    return out;
}

// --- Tests ------------------------------------------------------------------------------------

test "forward.proto codecs round-trip Forward, ForwardConnect, ForwardMsg, ForwardDisConn, DisConn" {
    const testing = std.testing;

    const auth = try encodeForwardAuth(testing.allocator, "cer-xyz");
    defer testing.allocator.free(auth);
    try testing.expectEqualStrings("cer-xyz", wire.blob(auth, 1).?);

    const conn = try encodeForwardConnect(testing.allocator, 42);
    defer testing.allocator.free(conn);
    try testing.expectEqual(@as(?u64, 42), wire.uint(conn, 1));

    const msg = try encodeForwardMsg(testing.allocator, 7, "hello", 3);
    defer testing.allocator.free(msg);
    const parsed_msg = try parseForwardMsg(msg);
    try testing.expectEqual(@as(u64, 7), parsed_msg.fd);
    try testing.expectEqualStrings("hello", parsed_msg.msg);
    try testing.expectEqual(@as(u64, 3), parsed_msg.flag);

    const disconn_req = try encodeForwardDisConn(testing.allocator, 7);
    defer testing.allocator.free(disconn_req);
    try testing.expectEqual(@as(?u64, 7), wire.uint(disconn_req, 1));

    var dc_b: wire.Builder = .init(testing.allocator);
    defer dc_b.deinit();
    try dc_b.int(1, 5);
    try dc_b.bytes(2, "conn-9");
    const dc_parsed = try parseDisConn(dc_b.buf.items);
    try testing.expectEqual(@as(u64, 5), dc_parsed.code);
    try testing.expectEqualStrings("conn-9", dc_parsed.id);
}
