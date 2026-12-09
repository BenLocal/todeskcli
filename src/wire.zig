// SPDX-License-Identifier: Apache-2.0
//! Pure protobuf wire-format encoder and decoder (zero I/O, spec §5 & §9).
//! Payloads are never logged.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub fn encodeVarint(buf: *[10]u8, value: u64) usize {
    var n = value;
    var i: usize = 0;
    while (n >= 0x80) : (n >>= 7) {
        buf[i] = @as(u8, @truncate(n)) | 0x80;
        i += 1;
    }
    buf[i] = @truncate(n);
    return i + 1;
}

/// Allocates one exact buffer containing `{ field: payload }` (wire type 2).
pub fn wrapBytes(gpa: Allocator, field: u32, payload: []const u8) Allocator.Error![]u8 {
    std.debug.assert(field != 0 and field <= 0x1fff_ffff);
    var k: [10]u8 = undefined;
    var l: [10]u8 = undefined;
    const kn = encodeVarint(&k, (@as(u64, field) << 3) | 2);
    const ln = encodeVarint(&l, payload.len);
    const out = try gpa.alloc(u8, kn + ln + payload.len);
    @memcpy(out[0..kn], k[0..kn]);
    @memcpy(out[kn .. kn + ln], l[0..ln]);
    if (payload.len != 0) @memcpy(out[kn + ln ..], payload);
    return out;
}

pub const Builder = struct {
    gpa: Allocator,
    buf: std.ArrayList(u8) = .empty,

    pub fn init(gpa: Allocator) Builder {
        return .{ .gpa = gpa };
    }

    pub fn deinit(b: *Builder) void {
        b.buf.deinit(b.gpa);
    }

    pub fn toOwned(b: *Builder) Allocator.Error![]u8 {
        return b.buf.toOwnedSlice(b.gpa);
    }

    pub fn varint(b: *Builder, value: u64) Allocator.Error!void {
        var tmp: [10]u8 = undefined;
        const n = encodeVarint(&tmp, value);
        try b.buf.appendSlice(b.gpa, tmp[0..n]);
    }

    /// Varint field (wire type 0).
    pub fn int(b: *Builder, field: u32, value: u64) Allocator.Error!void {
        std.debug.assert(field != 0 and field <= 0x1fff_ffff);
        try b.varint(@as(u64, field) << 3);
        try b.varint(value);
    }

    /// Length-delimited field (wire type 2).
    pub fn bytes(b: *Builder, field: u32, value: []const u8) Allocator.Error!void {
        std.debug.assert(field != 0 and field <= 0x1fff_ffff);
        try b.varint((@as(u64, field) << 3) | 2);
        try b.varint(value.len);
        try b.buf.appendSlice(b.gpa, value);
    }
};

pub const Value = union(enum) {
    varint: u64,
    fixed64: [8]u8,
    bytes: []const u8,
    fixed32: [4]u8,
};

pub const Field = struct {
    number: u32,
    value: Value,
};

pub const DecodeError = error{
    Truncated,
    VarintOverflow,
    InvalidField,
    UnsupportedWireType,
};

pub const Iterator = struct {
    data: []const u8,
    pos: usize = 0,

    pub fn init(data: []const u8) Iterator {
        return .{ .data = data };
    }

    pub fn readVarint(it: *Iterator) DecodeError!u64 {
        var result: u64 = 0;
        var shift: u7 = 0;
        while (shift < 70) : (shift += 7) {
            if (it.pos >= it.data.len) return error.Truncated;
            const byte = it.data[it.pos];
            it.pos += 1;
            if (shift == 63 and byte > 1) return error.VarintOverflow;
            result |= @as(u64, byte & 0x7f) << @intCast(shift);
            if (byte & 0x80 == 0) return result;
        }
        return error.VarintOverflow;
    }

    fn take(it: *Iterator, len: u64) DecodeError![]const u8 {
        if (len > it.data.len - it.pos) return error.Truncated;
        const n: usize = @intCast(len);
        defer it.pos += n;
        return it.data[it.pos..][0..n];
    }

    pub fn next(it: *Iterator) DecodeError!?Field {
        if (it.pos >= it.data.len) return null;
        const key = try it.readVarint();
        const number = key >> 3;
        if (number == 0 or number > 0x1fff_ffff) return error.InvalidField;
        const value: Value = switch (key & 7) {
            0 => .{ .varint = try it.readVarint() },
            1 => .{ .fixed64 = (try it.take(8))[0..8].* },
            2 => .{ .bytes = try it.take(try it.readVarint()) },
            5 => .{ .fixed32 = (try it.take(4))[0..4].* },
            else => return error.UnsupportedWireType,
        };
        return .{ .number = @intCast(number), .value = value };
    }
};

/// True if `data` decodes completely without wire errors.
pub fn valid(data: []const u8) bool {
    var it: Iterator = .init(data);
    while (it.next() catch return false) |_| {}
    return true;
}

/// Last varint field `n` (protobuf scalar semantics), or null if missing or invalid wire message.
pub fn uint(data: []const u8, n: u32) ?u64 {
    var out: ?u64 = null;
    var it: Iterator = .init(data);
    while (it.next() catch return null) |f| {
        if (f.number == n and f.value == .varint) out = f.value.varint;
    }
    return out;
}

/// Last length-delimited field `n`, or null if missing or invalid wire message.
pub fn blob(data: []const u8, n: u32) ?[]const u8 {
    var out: ?[]const u8 = null;
    var it: Iterator = .init(data);
    while (it.next() catch return null) |f| {
        if (f.number == n and f.value == .bytes) out = f.value.bytes;
    }
    return out;
}

/// True if a valid message contains any field in `numbers`.
pub fn hasField(data: []const u8, numbers: []const u32) bool {
    var found = false;
    var it: Iterator = .init(data);
    while (it.next() catch return false) |f| {
        if (!found) {
            for (numbers) |n| {
                if (f.number == n) {
                    found = true;
                    break;
                }
            }
        }
    }
    return found;
}

// --- Tests ------------------------------------------------------------------------------------

test "varint boundaries and exact LocalAuthReq bytes" {
    const testing = std.testing;

    var inner: Builder = .init(testing.allocator);
    defer inner.deinit();
    try inner.int(1, 1);
    try inner.int(2, 2);

    const bytes = try wrapBytes(testing.allocator, 1, inner.buf.items);
    defer testing.allocator.free(bytes);

    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x04, 0x08, 0x01, 0x10, 0x02 }, bytes);

    // Boundary varints: 0, 127, 128, max u64, and fixed wire decode
    var b: Builder = .init(testing.allocator);
    defer b.deinit();
    try b.int(1, 0);
    try b.int(2, 127);
    try b.int(3, 128);
    try b.int(4, std.math.maxInt(u64));
    try b.varint((@as(u64, 5) << 3) | 5);
    try b.buf.appendSlice(testing.allocator, &.{ 1, 2, 3, 4 });
    try b.varint((@as(u64, 6) << 3) | 1);
    try b.buf.appendSlice(testing.allocator, &.{ 1, 2, 3, 4, 5, 6, 7, 8 });
    try b.bytes(7, "abc");

    const encoded = try b.toOwned();
    defer testing.allocator.free(encoded);

    try testing.expect(valid(encoded));
    try testing.expectEqual(@as(?u64, 0), uint(encoded, 1));
    try testing.expectEqual(@as(?u64, 127), uint(encoded, 2));
    try testing.expectEqual(@as(?u64, 128), uint(encoded, 3));
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), uint(encoded, 4));
    try testing.expectEqualSlices(u8, "abc", blob(encoded, 7).?);
    try testing.expect(hasField(encoded, &.{ 5, 99 }));
    try testing.expect(!hasField(encoded, &.{99}));
}

test "decode errors: truncated, overflow, field 0, unsupported wire type" {
    const testing = std.testing;

    // Truncated varint
    var it1: Iterator = .init(&.{ 0x08, 0x80 });
    try testing.expectError(error.Truncated, it1.next());

    // Varint overflow (> 64 bits)
    var it2: Iterator = .init(&.{ 0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 });
    try testing.expectError(error.VarintOverflow, it2.next());

    // Invalid field 0
    var it3: Iterator = .init(&.{ 0x00, 0x01 });
    try testing.expectError(error.InvalidField, it3.next());

    // Unsupported wire type 3 (start group) and 4 (end group)
    var it4: Iterator = .init(&.{0x0b});
    try testing.expectError(error.UnsupportedWireType, it4.next());
    var it5: Iterator = .init(&.{0x0c});
    try testing.expectError(error.UnsupportedWireType, it5.next());

    // Truncated length-delimited payload
    var it6: Iterator = .init(&.{ 0x0a, 0x05, 0x01, 0x02 });
    try testing.expectError(error.Truncated, it6.next());

    try testing.expect(!valid(&.{ 0x0a, 0x05, 0x01 }));
}
