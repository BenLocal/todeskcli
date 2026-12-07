// SPDX-License-Identifier: Apache-2.0
//! Device target resolution (spec §3.3): exact ID -> case-insensitive device alias -> local alias.
//! No prefix or fuzzy matching.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Device = @import("proto/device.zig").Device;
const Config = @import("config.zig").Config;

pub const Resolution = union(enum) {
    matched: Device,
    ambiguous: []const Device,
    offline: Device,
    not_found,
};

fn finalizeSingle(dev: Device) Resolution {
    return if (dev.online) .{ .matched = dev } else .{ .offline = dev };
}

pub fn resolveDevice(
    arena: Allocator,
    devices: []const Device,
    local_aliases: []const Config.Alias,
    query: []const u8,
) Allocator.Error!Resolution {
    if (query.len == 0) return .not_found;

    // 1. Exact match on device ID
    for (devices) |d| {
        if (std.mem.eql(u8, d.id, query)) return finalizeSingle(d);
    }

    // 2. Exact case-insensitive match on remote device alias
    var matches: std.ArrayList(Device) = .empty;
    for (devices) |d| {
        if (d.alias.len != 0 and std.ascii.eqlIgnoreCase(d.alias, query)) {
            try matches.append(arena, d);
        }
    }
    if (matches.items.len == 1) return finalizeSingle(matches.items[0]);
    if (matches.items.len > 1) return .{ .ambiguous = matches.items };

    // 3. Exact case-insensitive match on local config alias -> lookup device_id
    for (local_aliases) |a| {
        if (std.ascii.eqlIgnoreCase(a.name, query)) {
            for (devices) |d| {
                if (std.mem.eql(u8, d.id, a.device_id)) {
                    try matches.append(arena, d);
                }
            }
        }
    }
    if (matches.items.len == 1) return finalizeSingle(matches.items[0]);
    if (matches.items.len > 1) return .{ .ambiguous = matches.items };

    return .not_found;
}

// --- Tests ------------------------------------------------------------------------------------

test "resolveDevice covers ID, remote alias, local alias, ambiguous, offline, and not_found" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const devs = [_]Device{
        .{ .id = "111", .alias = "OfficePC", .online = true },
        .{ .id = "222", .alias = "DupName", .online = true },
        .{ .id = "333", .alias = "DupName", .online = false },
        .{ .id = "444", .alias = "Sleepy", .online = false },
    };
    const aliases = [_]Config.Alias{
        .{ .name = "my-box", .device_id = "111" },
    };

    // Exact ID
    switch (try resolveDevice(arena, &devs, &aliases, "111")) {
        .matched => |d| try testing.expectEqualStrings("111", d.id),
        else => return error.TestUnexpectedResult,
    }
    // Case-insensitive remote alias
    switch (try resolveDevice(arena, &devs, &aliases, "officepc")) {
        .matched => |d| try testing.expectEqualStrings("111", d.id),
        else => return error.TestUnexpectedResult,
    }
    // Local config alias
    switch (try resolveDevice(arena, &devs, &aliases, "MY-BOX")) {
        .matched => |d| try testing.expectEqualStrings("111", d.id),
        else => return error.TestUnexpectedResult,
    }
    // Ambiguous
    switch (try resolveDevice(arena, &devs, &aliases, "dupname")) {
        .ambiguous => |list| try testing.expectEqual(@as(usize, 2), list.len),
        else => return error.TestUnexpectedResult,
    }
    // Offline
    switch (try resolveDevice(arena, &devs, &aliases, "sleepy")) {
        .offline => |d| try testing.expectEqualStrings("444", d.id),
        else => return error.TestUnexpectedResult,
    }
    // Prefix does NOT match
    try testing.expectEqual(Resolution.not_found, try resolveDevice(arena, &devs, &aliases, "office"));
}
