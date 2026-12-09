// SPDX-License-Identifier: Apache-2.0
//! `forward.proto` TCP relay fallback codec (spec §6.5).
//! Verified from ToDesk 5.5.0.0 `forward::*::_InternalSerialize`:
//!   forward.Forward:        1:cer (bytes/str, never logged)
//!   forward.ForwardConnect: 1:fd (varint)
//!   forward.ForwardMsg:     1:fd (varint), 2:msg (bytes), 3:flag (varint)
//!   forward.ForwardFd:      1:fd (varint)
//!   forward.ForwardDisConn: 1:fd (varint)
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");

pub const ForwardMsg = struct {
    fd: u64 = 0,
    msg: []const u8 = "",
    flag: u64 = 0,
};

pub fn encodeForwardAuth(gpa: Allocator, cer: []const u8) Allocator.Error![]u8 {
    return wire.wrapBytes(gpa, 1, cer);
}

fn encodeFd(gpa: Allocator, fd: u64) Allocator.Error![]u8 {
    var tmp: [10]u8 = undefined;
    const vn = wire.encodeVarint(&tmp, fd);
    const out = try gpa.alloc(u8, 1 + vn);
    out[0] = 0x08;
    @memcpy(out[1..], tmp[0..vn]);
    return out;
}

pub fn encodeForwardConnect(gpa: Allocator, fd: u64) Allocator.Error![]u8 {
    return encodeFd(gpa, fd);
}

pub fn encodeForwardDisConn(gpa: Allocator, fd: u64) Allocator.Error![]u8 {
    return encodeFd(gpa, fd);
}

/// Encodes `ForwardMsg` header `{ 1: fd, 2: <len-prefix> }` on the stack for zero-copy `writeVec`.
pub fn encodeForwardMsgPrefix(buf: *[24]u8, fd: u64, msg_len: usize) []const u8 {
    buf[0] = 0x08; // field 1, wire type 0
    var vn: [10]u8 = undefined;
    const n1 = wire.encodeVarint(&vn, fd);
    @memcpy(buf[1 .. 1 + n1], vn[0..n1]);
    buf[1 + n1] = 0x12; // field 2, wire type 2
    const n2 = wire.encodeVarint(&vn, msg_len);
    @memcpy(buf[2 + n1 .. 2 + n1 + n2], vn[0..n2]);
    return buf[0 .. 2 + n1 + n2];
}

pub fn encodeForwardMsg(gpa: Allocator, fd: u64, msg: []const u8, flag: u64) Allocator.Error![]u8 {
    var hdr: [24]u8 = undefined;
    const prefix = encodeForwardMsgPrefix(&hdr, fd, msg.len);
    if (flag == 0) {
        const out = try gpa.alloc(u8, prefix.len + msg.len);
        @memcpy(out[0..prefix.len], prefix);
        if (msg.len > 0) @memcpy(out[prefix.len..], msg);
        return out;
    }
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.buf.appendSlice(gpa, prefix);
    try b.buf.appendSlice(gpa, msg);
    try b.int(3, flag);
    return b.toOwned();
}

pub fn parseForwardMsg(data: []const u8) !ForwardMsg {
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

// --- Tests ------------------------------------------------------------------------------------

test "forward.proto codecs round-trip Forward, ForwardConnect, ForwardMsg, and ForwardDisConn" {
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
}
