// SPDX-License-Identifier: Apache-2.0
//! `todeskcli server <start|stop|restart|status>` daemon lifecycle control (launchd / systemd / sc).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("../ipc.zig");
const output = @import("../output.zig");

pub const Platform = enum { macos, linux, windows, other };

pub const Action = enum { start, stop, restart, status };

pub const ServiceInfo = struct {
    service: []const u8,
    manager: []const u8,
    running: bool,
    loaded: bool,
    state: []const u8,
    pid: ?u32,
};

pub const StatusOutput = struct {
    service: []const u8,
    manager: []const u8,
    running: bool,
    state: []const u8,
    pid: ?u32,
    ipc_addr: []const u8,
    ipc_reachable: bool,
};

const macos_default_service = "com.youqu.todesk.service";
const macos_default_plist = "/Library/LaunchDaemons/com.youqu.todesk.service.plist";
const linux_default_service = "todeskd.service";
const windows_default_service = "ToDesk_Service";

const wait_timeout_ms: u32 = 5000;
const wait_poll_ms: i64 = 200;

const usage_text =
    \\Usage: todeskcli server <start|stop|restart|status> [OPTIONS]
    \\
    \\Actions:
    \\  status      Inspect ToDesk_Service OS daemon and IPC state
    \\  start       Start ToDesk_Service via launchctl / systemctl / sc
    \\  stop        Stop ToDesk_Service via launchctl / systemctl / sc
    \\  restart     Restart ToDesk_Service
    \\
    \\Options:
    \\  -j, --json      Output JSON (for status)
    \\  --no-sudo       Do not prepend sudo when invoking launchctl / systemctl
    \\  --no-wait       Return immediately without waiting for IPC readiness
    \\  --dry-run       Print the command without executing it
    \\  -h, --help      Print this help
    \\
    \\Environment:
    \\  TODESKCLI_SERVICE_NAME   Override service label / unit name
    \\  TODESKCLI_SERVICE_PLIST  Override macOS LaunchDaemon plist path
    \\
;

pub fn currentPlatform() Platform {
    return switch (builtin.os.tag) {
        .macos => .macos,
        .linux => .linux,
        .windows => .windows,
        else => .other,
    };
}

pub fn defaultServiceName(platform: Platform) []const u8 {
    return switch (platform) {
        .macos => macos_default_service,
        .linux => linux_default_service,
        .windows => windows_default_service,
        .other => "",
    };
}

pub fn managerName(platform: Platform) []const u8 {
    return switch (platform) {
        .macos => "launchd",
        .linux => "systemd",
        .windows => "sc",
        .other => "unsupported",
    };
}

pub fn isSafeServiceName(s: []const u8) bool {
    if (s.len == 0 or s[0] == '-') return false;
    for (s) |c| {
        if (c < 0x21 or c > 0x7e or c == '/') return false;
    }
    return true;
}

pub fn isSafePlistPath(s: []const u8) bool {
    if (s.len == 0 or s[0] == '-') return false;
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn isRoot() bool {
    return switch (builtin.os.tag) {
        .linux => std.os.linux.geteuid() == 0,
        .macos => std.c.geteuid() == 0,
        else => true,
    };
}

pub fn buildActionArgv(
    arena: Allocator,
    platform: Platform,
    action: Action,
    service: []const u8,
    plist: []const u8,
    loaded: bool,
    use_sudo: bool,
) ![]const []const u8 {
    if (action == .status or platform == .other) return error.UnsupportedPlatform;

    var argv: std.ArrayList([]const u8) = .empty;
    switch (platform) {
        .macos => {
            if (use_sudo) try argv.append(arena, "sudo");
            try argv.append(arena, "launchctl");
            const target = try std.fmt.allocPrint(arena, "system/{s}", .{service});
            switch (action) {
                .start => if (loaded) {
                    try argv.append(arena, "kickstart");
                    try argv.append(arena, target);
                } else {
                    try argv.append(arena, "bootstrap");
                    try argv.append(arena, "system");
                    try argv.append(arena, plist);
                },
                .stop => {
                    try argv.append(arena, "bootout");
                    try argv.append(arena, target);
                },
                .restart => if (loaded) {
                    try argv.append(arena, "kickstart");
                    try argv.append(arena, "-k");
                    try argv.append(arena, target);
                } else {
                    try argv.append(arena, "bootstrap");
                    try argv.append(arena, "system");
                    try argv.append(arena, plist);
                },
                .status => unreachable,
            }
        },
        .linux => {
            if (use_sudo) try argv.append(arena, "sudo");
            try argv.append(arena, "systemctl");
            try argv.append(arena, switch (action) {
                .start => "start",
                .stop => "stop",
                .restart => "restart",
                .status => unreachable,
            });
            try argv.append(arena, service);
        },
        .windows => {
            try argv.append(arena, "sc");
            try argv.append(arena, switch (action) {
                .stop => "stop",
                .start, .restart => "start",
                .status => unreachable,
            });
            try argv.append(arena, service);
        },
        .other => unreachable,
    }
    return argv.items;
}

pub fn parseLaunchctlPrint(stdout: []const u8, service: []const u8) ServiceInfo {
    var info: ServiceInfo = .{
        .service = service,
        .manager = "launchd",
        .running = false,
        .loaded = true,
        .state = "unknown",
        .pid = null,
    };
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.startsWith(u8, line, "state = ")) {
            info.state = std.mem.trim(u8, line["state = ".len..], " \t\r");
        } else if (std.mem.startsWith(u8, line, "pid = ")) {
            const val = std.mem.trim(u8, line["pid = ".len..], " \t\r");
            if (std.fmt.parseInt(u32, val, 10)) |p| {
                if (p > 0) info.pid = p;
            } else |_| {}
        }
    }
    info.running = std.mem.eql(u8, info.state, "running") or info.pid != null;
    return info;
}

pub fn parseSystemctlShow(stdout: []const u8, service: []const u8) ServiceInfo {
    var load_state: []const u8 = "";
    var active_state: []const u8 = "unknown";
    var sub_state: []const u8 = "";
    var pid: ?u32 = null;

    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.startsWith(u8, line, "LoadState=")) {
            load_state = line["LoadState=".len..];
        } else if (std.mem.startsWith(u8, line, "ActiveState=")) {
            active_state = line["ActiveState=".len..];
        } else if (std.mem.startsWith(u8, line, "SubState=")) {
            sub_state = line["SubState=".len..];
        } else if (std.mem.startsWith(u8, line, "MainPID=")) {
            if (std.fmt.parseInt(u32, line["MainPID=".len..], 10)) |p| {
                if (p > 0) pid = p;
            } else |_| {}
        }
    }
    const state = if (sub_state.len != 0) sub_state else active_state;
    return .{
        .service = service,
        .manager = "systemd",
        .running = std.mem.eql(u8, active_state, "active"),
        .loaded = !std.mem.eql(u8, load_state, "not-found"),
        .state = state,
        .pid = pid,
    };
}

pub fn parseScQuery(stdout: []const u8, service: []const u8) ServiceInfo {
    var state: []const u8 = "unknown";
    var running = false;
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.indexOf(u8, line, "STATE") != null) {
            if (std.mem.indexOf(u8, line, "RUNNING") != null) {
                state = "running";
                running = true;
            } else if (std.mem.indexOf(u8, line, "STOPPED") != null) {
                state = "stopped";
            } else if (std.mem.indexOf(u8, line, "START_PENDING") != null) {
                state = "start_pending";
            } else if (std.mem.indexOf(u8, line, "STOP_PENDING") != null) {
                state = "stop_pending";
                running = true;
            }
        }
    }
    return .{
        .service = service,
        .manager = "sc",
        .running = running,
        .loaded = !std.mem.eql(u8, state, "unknown"),
        .state = state,
        .pid = null,
    };
}

fn queryService(arena: Allocator, io: Io, platform: Platform, service: []const u8) ServiceInfo {
    switch (platform) {
        .macos => {
            const target = std.fmt.allocPrint(arena, "system/{s}", .{service}) catch return .{
                .service = service,
                .manager = "launchd",
                .running = false,
                .loaded = false,
                .state = "unknown",
                .pid = null,
            };
            const res = std.process.run(arena, io, .{ .argv = &.{ "launchctl", "print", target } }) catch {
                return .{ .service = service, .manager = "launchd", .running = false, .loaded = false, .state = "stopped", .pid = null };
            };
            if (!res.term.success()) {
                return .{ .service = service, .manager = "launchd", .running = false, .loaded = false, .state = "stopped", .pid = null };
            }
            return parseLaunchctlPrint(res.stdout, service);
        },
        .linux => {
            const res = std.process.run(arena, io, .{
                .argv = &.{ "systemctl", "show", "--no-pager", "-p", "LoadState,ActiveState,SubState,MainPID", service },
            }) catch {
                return .{ .service = service, .manager = "systemd", .running = false, .loaded = false, .state = "unknown", .pid = null };
            };
            if (!res.term.success()) {
                return .{ .service = service, .manager = "systemd", .running = false, .loaded = false, .state = "stopped", .pid = null };
            }
            return parseSystemctlShow(res.stdout, service);
        },
        .windows => {
            const res = std.process.run(arena, io, .{ .argv = &.{ "sc", "query", service } }) catch {
                return .{ .service = service, .manager = "sc", .running = false, .loaded = false, .state = "unknown", .pid = null };
            };
            if (!res.term.success()) {
                return .{ .service = service, .manager = "sc", .running = false, .loaded = false, .state = "stopped", .pid = null };
            }
            return parseScQuery(res.stdout, service);
        },
        .other => return .{ .service = service, .manager = "unsupported", .running = false, .loaded = false, .state = "unsupported", .pid = null },
    }
}

fn probeIpc(gpa: Allocator, io: Io, addr: []const u8) bool {
    var client = ipc.Client.connect(gpa, io, addr) catch return false;
    client.close();
    return true;
}

fn waitForIpc(gpa: Allocator, io: Io, addr: []const u8, want_reachable: bool) bool {
    const steps: u32 = wait_timeout_ms / @as(u32, @intCast(wait_poll_ms));
    for (0..steps) |_| {
        if (probeIpc(gpa, io, addr) == want_reachable) return true;
        io.sleep(.fromMilliseconds(wait_poll_ms), .awake) catch return false;
    }
    return probeIpc(gpa, io, addr) == want_reachable;
}

fn execInteractive(io: Io, argv: []const []const u8) !std.process.Child.Term {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    return child.wait(io);
}

fn plistExists(io: Io, path: []const u8) bool {
    _ = Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return true;
}

fn printCommand(w: *Io.Writer, argv: []const []const u8) !void {
    for (argv, 0..) |arg, i| {
        if (i != 0) try w.writeByte(' ');
        try w.writeAll(arg);
    }
    try w.writeByte('\n');
}

fn printStatusText(app: *App, info: ServiceInfo, addr: []const u8, ipc_ok: bool) !void {
    try output.writeRow(app.out, &.{ "SERVICE", info.service });
    try output.writeRow(app.out, &.{ "MANAGER", info.manager });
    try output.writeRow(app.out, &.{ "STATE", info.state });
    if (info.pid) |pid| {
        const pid_str = try std.fmt.allocPrint(app.arena, "{d}", .{pid});
        try output.writeRow(app.out, &.{ "PID", pid_str });
    }
    try output.writeRow(app.out, &.{ "IPC", if (ipc_ok) addr else "unreachable" });
}

fn parseAction(arg: []const u8) ?Action {
    if (eql(arg, "start")) return .start;
    if (eql(arg, "stop")) return .stop;
    if (eql(arg, "restart")) return .restart;
    if (eql(arg, "status")) return .status;
    return null;
}

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len == 0 or isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    const action = parseAction(args[0]) orelse {
        return app.fail(.usage, "unknown server action: {s}\n{s}", .{ args[0], usage_text });
    };

    var json_out = false;
    var no_sudo = false;
    var no_wait = false;
    var dry_run = false;
    for (args[1..]) |a| {
        if (isFlag(a, "--json", "-j")) {
            json_out = true;
        } else if (eql(a, "--no-sudo")) {
            no_sudo = true;
        } else if (eql(a, "--no-wait")) {
            no_wait = true;
        } else if (eql(a, "--dry-run")) {
            dry_run = true;
        } else if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else {
            return app.fail(.usage, "unknown option for server: {s}", .{a});
        }
    }

    if (action != .status and json_out) {
        return app.fail(.usage, "--json is only supported with `server status`", .{});
    }

    const platform = currentPlatform();
    if (platform == .other and !dry_run) {
        return app.fail(.other, "unsupported operating system for service management", .{});
    }

    const service = if (app.env.get("TODESKCLI_SERVICE_NAME")) |v| blk: {
        if (v.len == 0) break :blk defaultServiceName(platform);
        if (!isSafeServiceName(v)) return app.fail(.usage, "invalid TODESKCLI_SERVICE_NAME: {s}", .{v});
        break :blk v;
    } else defaultServiceName(platform);

    const plist = if (app.env.get("TODESKCLI_SERVICE_PLIST")) |v| blk: {
        if (v.len == 0) break :blk macos_default_plist;
        if (!isSafePlistPath(v)) return app.fail(.usage, "invalid TODESKCLI_SERVICE_PLIST: {s}", .{v});
        break :blk v;
    } else macos_default_plist;

    const cfg = try app.loadConfigBestEffort();
    const ipc_addr = app.ipcAddr(cfg);

    if (action == .status) {
        const info = queryService(app.arena, app.io, platform, service);
        const ipc_ok = probeIpc(app.gpa, app.io, ipc_addr);
        if (json_out) {
            try output.writeJson(app.out, StatusOutput{
                .service = info.service,
                .manager = info.manager,
                .running = info.running,
                .state = info.state,
                .pid = info.pid,
                .ipc_addr = ipc_addr,
                .ipc_reachable = ipc_ok,
            });
        } else {
            try printStatusText(app, info, ipc_addr, ipc_ok);
        }
        return if (info.running or ipc_ok) .ok else .connect;
    }

    if (dry_run) {
        const dry_platform: Platform = if (platform == .other) .linux else platform;
        const dry_service = if (service.len != 0) service else defaultServiceName(dry_platform);
        const use_sudo = !no_sudo and (dry_platform == .macos or dry_platform == .linux) and !isRoot();
        if (dry_platform == .windows and action == .restart) {
            const stop_argv = try buildActionArgv(app.arena, .windows, .stop, dry_service, plist, true, false);
            const start_argv = try buildActionArgv(app.arena, .windows, .start, dry_service, plist, true, false);
            try printCommand(app.out, stop_argv);
            try printCommand(app.out, start_argv);
            return .ok;
        }
        const assumed_loaded = switch (dry_platform) {
            .macos => if (platform == .macos) queryService(app.arena, app.io, .macos, dry_service).loaded else true,
            else => true,
        };
        const argv = try buildActionArgv(app.arena, dry_platform, action, dry_service, plist, assumed_loaded, use_sudo);
        try printCommand(app.out, argv);
        return .ok;
    }

    const before = queryService(app.arena, app.io, platform, service);
    const ipc_before = probeIpc(app.gpa, app.io, ipc_addr);

    switch (action) {
        .start => {
            if (before.running and ipc_before) {
                try app.out.print("ToDesk_Service ({s}) is already running\n", .{service});
                return .ok;
            }
            if (platform == .macos and !before.loaded and !plistExists(app.io, plist)) {
                return app.fail(.other, "LaunchDaemon plist not found: {s}", .{plist});
            }
        },
        .stop => {
            if (!before.running and (platform != .macos or !before.loaded) and !ipc_before) {
                try app.out.print("ToDesk_Service ({s}) is already stopped\n", .{service});
                return .ok;
            }
        },
        .restart => {
            if (platform == .macos and !before.loaded and !plistExists(app.io, plist)) {
                return app.fail(.other, "LaunchDaemon plist not found: {s}", .{plist});
            }
        },
        .status => unreachable,
    }

    const use_sudo = !no_sudo and (platform == .macos or platform == .linux) and !isRoot();

    if (platform == .windows and action == .restart) {
        if (before.running) {
            const stop_argv = try buildActionArgv(app.arena, .windows, .stop, service, plist, true, false);
            _ = try execInteractive(app.io, stop_argv);
            _ = waitForIpc(app.gpa, app.io, ipc_addr, false);
        }
        const start_argv = try buildActionArgv(app.arena, .windows, .start, service, plist, true, false);
        const term = try execInteractive(app.io, start_argv);
        if (!term.success()) return app.fail(.other, "sc start failed ({f})", .{term});
    } else {
        const argv = try buildActionArgv(app.arena, platform, action, service, plist, before.loaded, use_sudo);
        const term = try execInteractive(app.io, argv);
        if (!term.success()) {
            if (platform == .macos and !before.loaded and (action == .start or action == .restart)) {
                return app.fail(
                    .other,
                    "launchctl bootstrap failed ({f}); if the service is disabled, try: sudo launchctl enable system/{s}",
                    .{ term, service },
                );
            }
            return app.fail(.other, "{s} {s} failed ({f})", .{ managerName(platform), @tagName(action), term });
        }
    }

    const want_ipc = action != .stop;
    const settled = if (no_wait) probeIpc(app.gpa, app.io, ipc_addr) == want_ipc else waitForIpc(app.gpa, app.io, ipc_addr, want_ipc);

    const after = queryService(app.arena, app.io, platform, service);
    const ipc_after = probeIpc(app.gpa, app.io, ipc_addr);
    try printStatusText(app, after, ipc_addr, ipc_after);

    if (!no_wait and !settled) {
        return app.fail(.connect, "timed out waiting for {s} IPC ({s}) to become {s}", .{
            service,
            ipc_addr,
            if (want_ipc) "reachable" else "stopped",
        });
    }
    return .ok;
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "isSafeServiceName and isSafePlistPath validate overrides" {
    try testing.expect(isSafeServiceName("com.youqu.todesk.service"));
    try testing.expect(isSafeServiceName("todeskd.service"));
    try testing.expect(!isSafeServiceName(""));
    try testing.expect(!isSafeServiceName("-evil"));
    try testing.expect(!isSafeServiceName("bad/slash"));
    try testing.expect(!isSafeServiceName("has space"));

    try testing.expect(isSafePlistPath("/Library/LaunchDaemons/com.youqu.todesk.service.plist"));
    try testing.expect(!isSafePlistPath(""));
    try testing.expect(!isSafePlistPath("-flag"));
    try testing.expect(!isSafePlistPath("bad\nline"));
}

test "parseLaunchctlPrint parses state and pid" {
    const running_out =
        \\system/com.youqu.todesk.service = {
        \\    active count = 5
        \\    state = running
        \\    runs = 1
        \\    pid = 24189
        \\}
    ;
    const r1 = parseLaunchctlPrint(running_out, macos_default_service);
    try testing.expect(r1.loaded);
    try testing.expect(r1.running);
    try testing.expectEqualStrings("running", r1.state);
    try testing.expectEqual(@as(?u32, 24189), r1.pid);

    const waiting_out =
        \\system/com.youqu.todesk.service = {
        \\    state = waiting
        \\}
    ;
    const r2 = parseLaunchctlPrint(waiting_out, macos_default_service);
    try testing.expect(r2.loaded);
    try testing.expect(!r2.running);
    try testing.expectEqualStrings("waiting", r2.state);
    try testing.expectEqual(@as(?u32, null), r2.pid);
}

test "parseSystemctlShow parses LoadState, ActiveState, SubState, and MainPID" {
    const active =
        \\LoadState=loaded
        \\ActiveState=active
        \\SubState=running
        \\MainPID=4321
    ;
    const s1 = parseSystemctlShow(active, linux_default_service);
    try testing.expect(s1.loaded);
    try testing.expect(s1.running);
    try testing.expectEqualStrings("running", s1.state);
    try testing.expectEqual(@as(?u32, 4321), s1.pid);

    const missing =
        \\LoadState=not-found
        \\ActiveState=inactive
        \\SubState=dead
        \\MainPID=0
    ;
    const s2 = parseSystemctlShow(missing, linux_default_service);
    try testing.expect(!s2.loaded);
    try testing.expect(!s2.running);
    try testing.expectEqualStrings("dead", s2.state);
    try testing.expectEqual(@as(?u32, null), s2.pid);
}

test "parseScQuery parses Windows service state" {
    const running_out =
        \\SERVICE_NAME: ToDesk_Service
        \\        STATE              : 4  RUNNING
    ;
    const w1 = parseScQuery(running_out, windows_default_service);
    try testing.expect(w1.loaded);
    try testing.expect(w1.running);
    try testing.expectEqualStrings("running", w1.state);

    const stopped_out =
        \\SERVICE_NAME: ToDesk_Service
        \\        STATE              : 1  STOPPED
    ;
    const w2 = parseScQuery(stopped_out, windows_default_service);
    try testing.expect(w2.loaded);
    try testing.expect(!w2.running);
    try testing.expectEqualStrings("stopped", w2.state);
}

fn expectArgv(expected: []const []const u8, actual: []const []const u8) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |e, a| try testing.expectEqualStrings(e, a);
}

test "buildActionArgv generates launchd, systemd, and sc argument vectors" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mac_start_loaded = try buildActionArgv(arena, .macos, .start, "com.youqu.todesk.service", macos_default_plist, true, true);
    try expectArgv(&.{ "sudo", "launchctl", "kickstart", "system/com.youqu.todesk.service" }, mac_start_loaded);

    const mac_start_unloaded = try buildActionArgv(arena, .macos, .start, "com.youqu.todesk.service", macos_default_plist, false, false);
    try expectArgv(&.{ "launchctl", "bootstrap", "system", macos_default_plist }, mac_start_unloaded);

    const mac_restart_loaded = try buildActionArgv(arena, .macos, .restart, "com.youqu.todesk.service", macos_default_plist, true, true);
    try expectArgv(&.{ "sudo", "launchctl", "kickstart", "-k", "system/com.youqu.todesk.service" }, mac_restart_loaded);

    const mac_stop = try buildActionArgv(arena, .macos, .stop, "com.youqu.todesk.service", macos_default_plist, true, true);
    try expectArgv(&.{ "sudo", "launchctl", "bootout", "system/com.youqu.todesk.service" }, mac_stop);

    const lin_restart = try buildActionArgv(arena, .linux, .restart, "todeskd.service", "", true, false);
    try expectArgv(&.{ "systemctl", "restart", "todeskd.service" }, lin_restart);

    const win_start = try buildActionArgv(arena, .windows, .start, "ToDesk_Service", "", true, true);
    try expectArgv(&.{ "sc", "start", "ToDesk_Service" }, win_start);
}

test "server run handles help, usage errors, and dry-run" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();

    var out_w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out_w.deinit();
    var err_w: std.Io.Writer.Allocating = .init(testing.allocator);
    defer err_w.deinit();

    var app: App = .{
        .io = testing.io,
        .gpa = testing.allocator,
        .arena = arena_state.allocator(),
        .env = &env,
        .out = &out_w.writer,
        .err = &err_w.writer,
    };

    try testing.expectEqual(Exit.ok, try run(&app, &.{"--help"}));
    try testing.expect(std.mem.indexOf(u8, out_w.written(), "todeskcli server") != null);

    out_w.clearRetainingCapacity();
    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{"bogus"}));
    try testing.expect(std.mem.indexOf(u8, err_w.written(), "unknown server action") != null);

    out_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.ok, try run(&app, &.{ "stop", "--no-sudo", "--dry-run" }));
    try testing.expect(out_w.written().len > 0);
}
