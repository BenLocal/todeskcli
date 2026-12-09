// SPDX-License-Identifier: Apache-2.0
//! Device target resolution (spec §3.3): exact ID -> case-insensitive device alias -> local alias.
//! No prefix or fuzzy matching.
const std = @import("std");
const Allocator = std.mem.Allocator;
const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const ipc = @import("ipc.zig");
const local = @import("proto/local.zig");
const proto_device = @import("proto/device.zig");
const Device = proto_device.Device;
const Config = @import("config.zig").Config;

pub const Resolution = union(enum) {
    matched: Device,
    ambiguous: []const Device,
    offline: Device,
    not_found,
};

/// Strips spaces/hyphens only if the stripped result is a 9-digit ToDesk device code.
pub fn normalizeDeviceQuery(arena: Allocator, raw: []const u8) Allocator.Error![]const u8 {
    var digits: [16]u8 = undefined;
    var n: usize = 0;
    for (raw) |c| {
        if (c == ' ' or c == '-') continue;
        if (!std.ascii.isDigit(c) or n >= 9) return raw;
        digits[n] = c;
        n += 1;
    }
    if (n == 9) return arena.dupe(u8, digits[0..9]);
    return raw;
}

pub fn isDirectDeviceCode(s: []const u8) bool {
    if (s.len != 9) return false;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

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

    // 3. Exact case-insensitive match on local config alias -> lookup normalized device_id
    for (local_aliases) |a| {
        if (std.ascii.eqlIgnoreCase(a.name, query)) {
            const norm_id = try normalizeDeviceQuery(arena, a.device_id);
            for (devices) |d| {
                if (std.mem.eql(u8, d.id, norm_id)) {
                    try matches.append(arena, d);
                }
            }
        }
    }
    if (matches.items.len == 1) return finalizeSingle(matches.items[0]);
    if (matches.items.len > 1) return .{ .ambiguous = matches.items };

    return .not_found;
}

pub const FetchDevicesOutcome = union(enum) {
    ok: []const Device,
    not_signed_in,
    end_of_stream,
    exit: Exit,
};

pub fn fetchDevices(app: *App, client: *ipc.Client, uid: u64, team_id: i32) !FetchDevicesOutcome {
    const req = try proto_device.encodeGetDeviceListReq(app.gpa, uid, 0, team_id, 0);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = client.recvCenterNotify() catch |err| {
        if (err == error.EndOfStream) return .end_of_stream;
        return .{ .exit = app.fail(.connect, "failed reading device list response: {t}", .{err}) };
    };
    defer app.gpa.free(resp);

    const devices = proto_device.parseDeviceListResp(app.arena, resp) catch |err| switch (err) {
        error.NotSignedIn => return .not_signed_in,
        error.RemoteError => {
            if (app.failCenterError(resp, false)) |code| return .{ .exit = code };
            return .{ .exit = app.fail(.remote, "remote error", .{}) };
        },
        else => return .{ .exit = app.fail(.other, "cannot parse device list response: {t}", .{err}) },
    };
    return .{ .ok = devices };
}

pub const MatchOutcome = union(enum) {
    ok: Device,
    not_found,
    exit: Exit,
};

pub fn matchDevice(
    app: *App,
    devices: []const Device,
    local_aliases: []const Config.Alias,
    raw_query: []const u8,
    query: []const u8,
    allow_offline: bool,
) !MatchOutcome {
    switch (try resolveDevice(app.arena, devices, local_aliases, query)) {
        .not_found => return .not_found,
        .offline => |d| if (allow_offline)
            return .{ .ok = d }
        else
            return .{ .exit = app.fail(.no_device, "device is offline: {s} ({s})", .{
                d.id,
                if (d.alias.len != 0) d.alias else "-",
            }) },
        .ambiguous => |cands| {
            try app.err.print("ambiguous device '{s}'; candidates:\n", .{raw_query});
            for (cands) |c| {
                try app.err.print("  {s}\t{s}\t{s}\n", .{
                    c.id,
                    if (c.alias.len != 0) c.alias else "-",
                    if (c.online) "online" else "offline",
                });
            }
            return .{ .exit = .usage };
        },
        .matched => |d| return .{ .ok = d },
    }
}

pub const ResolvedId = union(enum) {
    ok: []const u8,
    exit: Exit,
};

/// Resolves a device query on an already-authenticated IPC connection using spec §3.3.
/// Used by `portmap` and `proxy`.
pub fn resolveAccountDeviceId(
    app: *App,
    cfg: Config,
    client: *ipc.Client,
    user_id: []const u8,
    raw_query: []const u8,
    allow_offline: bool,
) !ResolvedId {
    const query = try normalizeDeviceQuery(app.arena, raw_query);
    if (isDirectDeviceCode(query)) return .{ .ok = query };
    if (user_id.len == 0) {
        return .{ .exit = app.fail(.usage, "resolving device alias '{s}' requires --user USER_ID or a 9-digit device code", .{raw_query}) };
    }
    const uid = std.fmt.parseInt(u64, user_id, 10) catch {
        return .{ .exit = app.fail(.usage, "invalid numeric user id: {s}", .{user_id}) };
    };
    const devices = switch (try fetchDevices(app, client, uid, 0)) {
        .ok => |devs| devs,
        .not_signed_in => return .{ .exit = app.fail(.not_signed_in, "ToDesk_Service not signed in (code {d})", .{local.center_code.not_signed_in}) },
        .end_of_stream => return .{ .exit = app.fail(.connect, "failed reading device list response: EndOfStream", .{}) },
        .exit => |code| return .{ .exit = code },
    };
    return switch (try matchDevice(app, devices, cfg.aliases, raw_query, query, allow_offline)) {
        .ok => |d| .{ .ok = d.id },
        .not_found => .{ .exit = app.fail(.no_device, "device not found: {s}", .{raw_query}) },
        .exit => |code| .{ .exit = code },
    };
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
