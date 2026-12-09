// SPDX-License-Identifier: Apache-2.0
//! Device list structures and LocalGetDeviceListReq / center::GetDeviceListRes codec (spec §3.4, §5.4).
//! Verified from live ToDesk 5.5.0.0:
//!   LocalClientToServer field 153 (LocalGetDeviceListReq): 1:userid, 2:cursor, 3:team_id (0=personal), 4:flag
//!   center.GetDeviceListRes (inside LocalCenterMessageNotify field 26, msg_id=175):
//!     field 1 (varint) = userid / cursor
//!     field 2 (varint) = next_cursor (-1 when complete)
//!     field 3 (repeated center.AddMachine): 1:id, 2:pass (ignored), 3:mark(alias), 4:group_id, 5:text, 6:online, 17:same_account
//!     field 4 (repeated center.EditGroup):  1:group_id, 2:groupname
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");
const local = @import("local.zig");

pub const Device = struct {
    id: []const u8,
    alias: []const u8 = "",
    online: bool = false,
    same_account: bool = false,
    group: []const u8 = "",
};

/// Encodes `LocalClientToServer` field 153 (`LocalGetDeviceListReq`).
pub fn encodeGetDeviceListReq(
    gpa: Allocator,
    user_id: u64,
    cursor: u64,
    team_id: i32,
    flag: i32,
) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (user_id != 0) try inner.int(1, user_id);
    if (cursor != 0) try inner.int(2, cursor);
    if (team_id != 0) try inner.int(3, @bitCast(@as(i64, team_id)));
    if (flag != 0) try inner.int(4, @bitCast(@as(i64, flag)));
    return local.encodeOuterBytes(gpa, local.client_field.get_device_list, inner.buf.items);
}

const GroupEntry = struct {
    id: u64,
    name: []const u8,
};

const RawMachine = struct {
    dev: Device,
    gid: ?u64,
};

fn parseEditGroup(arena: Allocator, bytes: []const u8) Allocator.Error!?GroupEntry {
    var gid: ?u64 = null;
    var name: []const u8 = "";

    var it: wire.Iterator = .init(bytes);
    while (it.next() catch return null) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                gid = f.value.varint;
            },
            2 => if (f.value == .bytes) {
                name = try arena.dupe(u8, f.value.bytes);
            },
            else => {},
        }
    }
    const id = gid orelse return null;
    return .{ .id = id, .name = name };
}

fn parseAddMachine(arena: Allocator, bytes: []const u8) Allocator.Error!?RawMachine {
    var id: []const u8 = "";
    var alias: []const u8 = "";
    var online: bool = false;
    var same_account: bool = false;
    var group_id: ?u64 = null;

    var it: wire.Iterator = .init(bytes);
    while (it.next() catch return null) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                id = try arena.dupe(u8, f.value.bytes);
            },
            // field 2 is `pass`: never parsed or stored.
            3 => if (f.value == .bytes) {
                alias = try arena.dupe(u8, f.value.bytes);
            },
            4 => if (f.value == .varint) {
                group_id = f.value.varint;
            },
            6 => if (f.value == .varint) {
                online = f.value.varint != 0;
            },
            17 => if (f.value == .varint) {
                same_account = f.value.varint != 0;
            },
            else => {},
        }
    }
    if (id.len == 0) return null;
    return .{
        .dev = .{ .id = id, .alias = alias, .online = online, .same_account = same_account },
        .gid = group_id,
    };
}

/// Decodes a `LocalServerToClient` device-list response frame (`LocalCenterMessageNotify` field 26, `msg_id=175`).
/// Returns `error.NotSignedIn` when Center returns `code=10027`, or `error.RemoteError` for other
/// Center error envelopes.
pub fn parseDeviceListResp(arena: Allocator, frame: []const u8) ![]const Device {
    if (local.parseErrorResp(frame)) |err_resp| {
        if (err_resp.code == local.center_code.not_signed_in) return error.NotSignedIn;
        return error.RemoteError;
    }
    const notify = local.parseCenterNotify(frame) orelse return error.UnexpectedResponse;
    if (notify.msg_id != local.center_msg.get_device_list and notify.msg_id != local.center_msg.get_device_list_legacy) {
        return error.UnexpectedResponse;
    }
    if (notify.payload.len == 0) return &.{};

    var groups: std.AutoHashMapUnmanaged(u64, []const u8) = .empty;
    var raw: std.ArrayList(RawMachine) = .empty;
    var it: wire.Iterator = .init(notify.payload);
    while (it.next() catch return error.InvalidWire) |f| {
        if (f.value != .bytes) continue;
        switch (f.number) {
            3 => if (try parseAddMachine(arena, f.value.bytes)) |m| {
                try raw.append(arena, m);
            },
            4 => if (try parseEditGroup(arena, f.value.bytes)) |g| {
                try groups.put(arena, g.id, g.name);
            },
            else => {},
        }
    }

    const out = try arena.alloc(Device, raw.items.len);
    for (raw.items, 0..) |m, idx| {
        var d = m.dev;
        if (m.gid) |gid| d.group = groups.get(gid) orelse "";
        out[idx] = d;
    }
    return out;
}

/// Helper used by unit and Fake-IPC E2E tests to construct a `LocalCenterMessageNotify`
/// (`field 26`, `msg_id=174`) carrying exact `center::GetDeviceListRes` bytes.
pub fn encodeTestDeviceListResp(gpa: Allocator, devices: []const Device) Allocator.Error![]u8 {
    var res: wire.Builder = .init(gpa);
    defer res.deinit();

    var unique_groups: std.ArrayList([]const u8) = .empty;
    defer unique_groups.deinit(gpa);

    for (devices) |dev| {
        var gid: u64 = 0;
        if (dev.group.len != 0) {
            for (unique_groups.items, 1..) |g, idx| {
                if (std.mem.eql(u8, g, dev.group)) {
                    gid = idx;
                    break;
                }
            }
            if (gid == 0) {
                try unique_groups.append(gpa, dev.group);
                gid = unique_groups.items.len;
            }
        }

        var machine: wire.Builder = .init(gpa);
        defer machine.deinit();
        try machine.bytes(1, dev.id);
        if (dev.alias.len != 0) try machine.bytes(3, dev.alias);
        if (gid != 0) try machine.int(4, gid);
        if (dev.online) try machine.int(6, 1);
        if (dev.same_account) try machine.int(17, 1);
        try res.bytes(3, machine.buf.items);
    }

    for (unique_groups.items, 1..) |gname, idx| {
        var grp: wire.Builder = .init(gpa);
        defer grp.deinit();
        try grp.int(1, idx);
        try grp.bytes(2, gname);
        try res.bytes(4, grp.buf.items);
    }

    var notify: wire.Builder = .init(gpa);
    defer notify.deinit();
    try notify.int(1, local.center_msg.get_device_list);
    try notify.bytes(3, res.buf.items);
    return local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
}

// --- Tests ------------------------------------------------------------------------------------

test "encodeGetDeviceListReq omits zero team_id and encodes non-zero team_id inside field 153" {
    const testing = std.testing;
    const personal = try encodeGetDeviceListReq(testing.allocator, 12345, 0, 0, 0);
    defer testing.allocator.free(personal);

    const inner_p = wire.blob(personal, local.client_field.get_device_list) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u64, 12345), wire.uint(inner_p, 1));
    try testing.expectEqual(@as(?u64, null), wire.uint(inner_p, 2));
    try testing.expectEqual(@as(?u64, null), wire.uint(inner_p, 3));

    const team_req = try encodeGetDeviceListReq(testing.allocator, 12345, 0, -1, 0);
    defer testing.allocator.free(team_req);
    const inner_t = wire.blob(team_req, local.client_field.get_device_list) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), wire.uint(inner_t, 3));
}

test "parseDeviceListResp decodes AddMachine + EditGroup and maps 10027" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const frame = try encodeTestDeviceListResp(testing.allocator, &.{
        .{ .id = "123456789", .alias = "office-linux", .online = true, .same_account = true, .group = "work" },
        .{ .id = "987654321", .alias = "backup", .online = false, .group = "" },
        .{ .id = "555666777", .alias = "lab", .online = true, .group = "work" },
    });
    defer testing.allocator.free(frame);

    const devs = try parseDeviceListResp(arena, frame);
    try testing.expectEqual(@as(usize, 3), devs.len);
    try testing.expectEqualStrings("123456789", devs[0].id);
    try testing.expectEqualStrings("office-linux", devs[0].alias);
    try testing.expect(devs[0].online);
    try testing.expect(devs[0].same_account);
    try testing.expectEqualStrings("work", devs[0].group);
    try testing.expect(!devs[1].online);
    try testing.expect(!devs[1].same_account);
    try testing.expectEqualStrings("", devs[1].group);
    try testing.expect(!devs[2].same_account);
    try testing.expectEqualStrings("work", devs[2].group);

    // 10027 error mapping (real LocalCenterMessageNotify msg_id=249 wrapper)
    var inner_err: wire.Builder = .init(testing.allocator);
    defer inner_err.deinit();
    try inner_err.int(1, 10027);
    try inner_err.bytes(2, "请先登陆");
    var notify: wire.Builder = .init(testing.allocator);
    defer notify.deinit();
    try notify.int(1, local.center_msg.result_msg);
    try notify.int(2, 12);
    try notify.bytes(3, inner_err.buf.items);
    const err_frame = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, notify.buf.items);
    defer testing.allocator.free(err_frame);

    try testing.expectError(error.NotSignedIn, parseDeviceListResp(arena, err_frame));
}
