// SPDX-License-Identifier: Apache-2.0
//! Formatting helpers for stdout JSON and tab-separated table rows (spec §3.1, §3.4).
const std = @import("std");
const Io = std.Io;

pub fn writeJson(w: *Io.Writer, value: anytype) !void {
    try std.json.Stringify.value(value, .{}, w);
    try w.writeByte('\n');
}

pub fn writeRow(w: *Io.Writer, cols: []const []const u8) !void {
    for (cols, 0..) |col, i| {
        if (i != 0) try w.writeByte('\t');
        try w.writeAll(col);
    }
    try w.writeByte('\n');
}

test "writeJson and writeRow emit single-line output" {
    const testing = std.testing;
    var buf: std.Io.Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();

    try writeRow(&buf.writer, &.{ "ID", "ALIAS", "ONLINE" });
    try testing.expectEqualStrings("ID\tALIAS\tONLINE\n", buf.written());

    buf.clearRetainingCapacity();
    try writeJson(&buf.writer, .{ .ok = true, .count = @as(u32, 2) });
    try testing.expectEqualStrings("{\"ok\":true,\"count\":2}\n", buf.written());
}
