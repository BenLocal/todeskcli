// SPDX-License-Identifier: Apache-2.0
//! Local non-sensitive configuration (spec §4): path resolution, 0600/0700 checks, atomic writes.
//! Never stores ToDesk passwords, session tokens, or `cer` credentials.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Environ = std.process.Environ;

const is_windows = builtin.os.tag == .windows;
const private_file_perms: Io.File.Permissions = if (is_windows) .default_file else .fromMode(0o600);
const private_dir_perms: Io.File.Permissions = if (is_windows) .default_dir else .fromMode(0o700);

fn isInsecure(perms: Io.File.Permissions) bool {
    return if (is_windows) false else (perms.toMode() & 0o077 != 0);
}

pub const Config = struct {
    ipc_addr: []const u8 = "",
    user_id: []const u8 = "",
    transport: []const u8 = "auto",
    aliases: []const Alias = &.{},

    pub const Alias = struct {
        name: []const u8,
        device_id: []const u8,
    };
};

pub const Error = error{
    InsecurePermissions,
    InvalidConfig,
    NoConfigPath,
};

const max_size = 1 << 20;

/// `$TODESKCLI_CONFIG`, else `$XDG_CONFIG_HOME/todeskcli/config.json`,
/// else `~/.config/todeskcli/config.json` (or `%APPDATA%/todeskcli/config.json` on Windows).
pub fn resolvePath(arena: Allocator, env: *const Environ.Map) (Error || Allocator.Error)![]const u8 {
    if (env.get("TODESKCLI_CONFIG")) |p| {
        if (p.len != 0) return arena.dupe(u8, p);
    }
    if (env.get("XDG_CONFIG_HOME")) |x| {
        if (x.len != 0 and std.fs.path.isAbsolute(x)) {
            return std.fs.path.join(arena, &.{ x, "todeskcli", "config.json" });
        }
    }
    if (is_windows) {
        if (env.get("APPDATA")) |a| {
            if (a.len != 0 and std.fs.path.isAbsolute(a)) {
                return std.fs.path.join(arena, &.{ a, "todeskcli", "config.json" });
            }
        }
        if (env.get("USERPROFILE")) |u| {
            if (u.len != 0) return std.fs.path.join(arena, &.{ u, ".config", "todeskcli", "config.json" });
        }
    }
    const home = env.get("HOME") orelse return error.NoConfigPath;
    if (home.len == 0) return error.NoConfigPath;
    return std.fs.path.join(arena, &.{ home, ".config", "todeskcli", "config.json" });
}

/// Loads config from `path`; missing file returns default `Config{}`.
/// Refuses files readable/writable by group/other on POSIX without silently chmod-ing them.
pub fn load(arena: Allocator, io: Io, path: []const u8) !Config {
    const file = Io.Dir.cwd().openFile(io, path, .{}) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    defer file.close(io);

    const st = try file.stat(io);
    if (isInsecure(st.permissions)) return error.InsecurePermissions;

    var buf: [4096]u8 = undefined;
    var r = file.reader(io, &buf);
    const bytes = r.interface.allocRemaining(arena, .limited(max_size)) catch |err| switch (err) {
        error.ReadFailed => return r.err.?,
        else => return err,
    };
    if (std.mem.trim(u8, bytes, " \t\r\n").len == 0) return .{};

    return std.json.parseFromSliceLeaky(Config, arena, bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        else => return error.InvalidConfig,
    };
}

/// Atomically writes `path.tmp` (mode 0600), fsyncs, and renames over `path`.
pub fn save(io: Io, path: []const u8, cfg: Config) !void {
    const cwd = Io.Dir.cwd();
    if (std.fs.path.dirname(path)) |dir| {
        _ = try cwd.createDirPathStatus(io, dir, private_dir_perms);
    }

    var tmp_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{path});
    {
        const file = try cwd.createFile(io, tmp, .{ .permissions = private_file_perms });
        defer file.close(io);
        if (!is_windows) try file.setPermissions(io, private_file_perms);

        var buf: [2048]u8 = undefined;
        var w = file.writer(io, &buf);
        std.json.Stringify.value(cfg, .{ .whitespace = .indent_2 }, &w.interface) catch return w.err orelse error.WriteFailed;
        w.interface.writeByte('\n') catch return w.err orelse error.WriteFailed;
        w.interface.flush() catch return w.err orelse error.WriteFailed;
        try file.sync(io);
    }
    try cwd.rename(tmp, cwd, path, io);
}

fn isValidNumericUserId(s: []const u8) bool {
    if (s.len == 0 or std.mem.eql(u8, s, "0")) return false;
    var all_zero = true;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return false;
        if (c != '0') all_zero = false;
    }
    return !all_zero;
}

/// Extracts `userid` from ToDesk's local `devicealias.json` (`[{"deviceid":"...","userid":"...","frequency":N}]`).
/// Prefers the entry matching `local_device_id`; otherwise picks the entry with highest `frequency`.
pub fn parseDeviceAliasUserId(arena: Allocator, json_bytes: []const u8, local_device_id: []const u8) ?[]const u8 {
    if (std.mem.trim(u8, json_bytes, " \t\r\n").len == 0) return null;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, json_bytes, .{
        .allocate = .alloc_always,
    }) catch return null;
    if (val != .array) return null;

    var best_uid: ?[]const u8 = null;
    var best_freq: i64 = -1;
    for (val.array.items) |item| {
        if (item != .object) continue;
        const uid_val = item.object.get("userid") orelse continue;
        const uid = switch (uid_val) {
            .string => |s| s,
            else => continue,
        };
        if (!isValidNumericUserId(uid)) continue;

        if (local_device_id.len != 0) {
            if (item.object.get("deviceid")) |dv| {
                if (dv == .string and std.mem.eql(u8, dv.string, local_device_id)) {
                    return uid;
                }
            }
        }
        const freq: i64 = if (item.object.get("frequency")) |fv| switch (fv) {
            .integer => |n| n,
            else => 0,
        } else 0;
        if (best_uid == null or freq > best_freq) {
            best_uid = uid;
            best_freq = freq;
        }
    }
    return best_uid;
}

/// Extracts a numeric `userid` from per-account JSON filenames (`apps_<id>.json`, `gamehistory_<id>.json`).
pub fn extractUserIdFromFilename(name: []const u8) ?[]const u8 {
    const prefixes = [_][]const u8{ "apps_", "gamehistory_" };
    for (prefixes) |prefix| {
        if (std.mem.startsWith(u8, name, prefix) and std.mem.endsWith(u8, name, ".json")) {
            const inner = name[prefix.len .. name.len - ".json".len];
            if (isValidNumericUserId(inner)) return inner;
        }
    }
    return null;
}

fn appendCandidateToDeskDirs(arena: Allocator, env: *const Environ.Map, out: *std.ArrayList([]const u8)) !void {
    switch (builtin.os.tag) {
        .macos => {
            if (env.get("HOME")) |home| {
                if (home.len != 0) {
                    try out.append(arena, try std.fs.path.join(arena, &.{ home, "Library", "Application Support", "ToDesk" }));
                }
            }
        },
        .windows => {
            if (env.get("APPDATA")) |appdata| {
                if (appdata.len != 0) try out.append(arena, try std.fs.path.join(arena, &.{ appdata, "ToDesk" }));
            }
            if (env.get("LOCALAPPDATA")) |localdata| {
                if (localdata.len != 0) try out.append(arena, try std.fs.path.join(arena, &.{ localdata, "ToDesk" }));
            }
        },
        else => {
            if (env.get("XDG_CONFIG_HOME")) |xdg| {
                if (xdg.len != 0 and std.fs.path.isAbsolute(xdg)) {
                    try out.append(arena, try std.fs.path.join(arena, &.{ xdg, "todesk" }));
                }
            }
            if (env.get("HOME")) |home| {
                if (home.len != 0) {
                    try out.append(arena, try std.fs.path.join(arena, &.{ home, ".config", "todesk" }));
                }
            }
            if (env.get("XDG_DATA_HOME")) |xdg| {
                if (std.fs.path.isAbsolute(xdg)) {
                    try out.append(arena, try std.fs.path.join(arena, &.{ xdg, "todesk" }));
                }
            }
            if (env.get("HOME")) |home| {
                if (home.len != 0) {
                    try out.append(arena, try std.fs.path.join(arena, &.{ home, ".local", "share", "todesk" }));
                }
            }
        },
    }
}

/// Auto-discovers the active numeric `userid` from non-sensitive files in the local ToDesk user data
/// directory (`devicealias.json` or `apps_<userid>.json`). Never reads encrypted configs or tokens.
/// Directories are resolved strictly from `env` so hermetic tests with an empty env remain isolated.
pub fn discoverToDeskUserId(arena: Allocator, io: Io, env: *const Environ.Map, local_device_id: []const u8) ?[]const u8 {
    var dirs: std.ArrayList([]const u8) = .empty;
    appendCandidateToDeskDirs(arena, env, &dirs) catch return null;

    const cwd = Io.Dir.cwd();
    for (dirs.items) |dir_path| {
        const alias_path = std.fs.path.join(arena, &.{ dir_path, "devicealias.json" }) catch continue;
        if (cwd.readFileAlloc(io, alias_path, arena, .limited(max_size))) |bytes| {
            if (parseDeviceAliasUserId(arena, bytes, local_device_id)) |uid| {
                return arena.dupe(u8, uid) catch null;
            }
        } else |_| {}

        var dir = cwd.openDir(io, dir_path, .{ .iterate = true }) catch continue;
        defer dir.close(io);
        var it = dir.iterate();
        while (it.next(io) catch null) |entry| {
            if (entry.kind != .file) continue;
            if (extractUserIdFromFilename(entry.name)) |uid| {
                return arena.dupe(u8, uid) catch null;
            }
        }
    }
    return null;
}

// --- Tests ------------------------------------------------------------------------------------

test "resolvePath honors TODESKCLI_CONFIG, XDG_CONFIG_HOME, and HOME" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: Environ.Map = .init(arena);
    try env.put("HOME", "/home/alice");
    try testing.expectEqualStrings("/home/alice/.config/todeskcli/config.json", try resolvePath(arena, &env));

    try env.put("XDG_CONFIG_HOME", "/xdg");
    try testing.expectEqualStrings("/xdg/todeskcli/config.json", try resolvePath(arena, &env));

    try env.put("TODESKCLI_CONFIG", "/custom/td.json");
    try testing.expectEqualStrings("/custom/td.json", try resolvePath(arena, &env));
}

test "save atomic round-trip and insecure permissions check" {
    const testing = std.testing;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", arena);
    const cfg_path = try std.fs.path.join(arena, &.{ dir_path, "sub", "config.json" });

    // Missing file yields defaults
    const empty = try load(arena, io, cfg_path);
    try testing.expectEqualStrings("auto", empty.transport);

    // Save + load round-trip
    try save(io, cfg_path, .{
        .ipc_addr = "127.0.0.1:35600",
        .user_id = "1234567",
        .transport = "webrtc",
        .aliases = &.{.{ .name = "office", .device_id = "123456" }},
    });
    const loaded = try load(arena, io, cfg_path);
    try testing.expectEqualStrings("127.0.0.1:35600", loaded.ipc_addr);
    try testing.expectEqualStrings("1234567", loaded.user_id);
    try testing.expectEqualStrings("webrtc", loaded.transport);
    try testing.expectEqual(@as(usize, 1), loaded.aliases.len);
    try testing.expectEqualStrings("office", loaded.aliases[0].name);

    // POSIX: 0644 must be rejected with InsecurePermissions
    if (!is_windows) {
        const f = try Io.Dir.cwd().openFile(io, cfg_path, .{});
        defer f.close(io);
        try f.setPermissions(io, .fromMode(0o644));
        try testing.expectError(error.InsecurePermissions, load(arena, io, cfg_path));
    }
}

test "discoverToDeskUserId finds Linux data directories" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const testing = std.testing;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const home = try tmp.dir.realPathFileAlloc(io, ".", arena);

    var env: Environ.Map = .init(arena);
    try env.put("HOME", home);
    try tmp.dir.createDirPath(io, ".local/share/todesk");
    try tmp.dir.writeFile(io, .{ .sub_path = ".local/share/todesk/apps_10001.json", .data = "[]" });
    try testing.expectEqualStrings("10001", discoverToDeskUserId(arena, io, &env, "") orelse "");

    const xdg_data = try std.fs.path.join(arena, &.{ home, "xdg-data" });
    try env.put("XDG_DATA_HOME", xdg_data);
    try tmp.dir.createDirPath(io, "xdg-data/todesk");
    try tmp.dir.writeFile(io, .{ .sub_path = "xdg-data/todesk/apps_20002.json", .data = "[]" });
    try testing.expectEqualStrings("20002", discoverToDeskUserId(arena, io, &env, "") orelse "");
}

test "parseDeviceAliasUserId and extractUserIdFromFilename discover numeric user_id safely" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const sample =
        \\[
        \\  {"deviceid": "111222333", "frequency": 1, "userid": "10001"},
        \\  {"deviceid": "444555666", "frequency": 5, "userid": "20002"}
        \\]
    ;
    try testing.expectEqualStrings("10001", parseDeviceAliasUserId(arena, sample, "111222333").?);
    try testing.expectEqualStrings("20002", parseDeviceAliasUserId(arena, sample, "").?);
    try testing.expect(parseDeviceAliasUserId(arena, "[]", "") == null);
    try testing.expect(parseDeviceAliasUserId(arena, "[{\"userid\":\"0\"}]", "") == null);

    try testing.expectEqualStrings("1234567", extractUserIdFromFilename("apps_1234567.json").?);
    try testing.expectEqualStrings("998877", extractUserIdFromFilename("gamehistory_998877.json").?);
    try testing.expect(extractUserIdFromFilename("apps_abc.json") == null);
    try testing.expect(extractUserIdFromFilename("apps_0.json") == null);

    var empty_env: Environ.Map = .init(arena);
    try testing.expect(discoverToDeskUserId(arena, testing.io, &empty_env, "") == null);
}
