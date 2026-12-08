// SPDX-License-Identifier: Apache-2.0
//! `todeskcli exec DEVICE [OPTIONS] [--] COMMAND...` (alias `x`):
//! Executes a non-interactive command on a remote ToDesk device over encrypted CMD relay,
//! captures stdout between unique sentinel markers, and propagates the remote exit code.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const cmd_session = @import("../cmd_session.zig");

const usage_text =
    \\Usage: todeskcli exec DEVICE [OPTIONS] [--] COMMAND [ARGS...]
    \\
    \\Run a command non-interactively on a remote ToDesk device and print its output.
    \\DEVICE may be an account device ID/alias, local config alias, or an external
    \\9-digit ToDesk device code (spaces like "123 456 789" are normalized).
    \\
    \\Options:
    \\  -p, --password PASS  Device temporary or security password (or TODESKCLI_PASSWORD)
    \\  --password-stdin     Read password line from stdin
    \\  -t, --timeout SECS   Maximum wait time in seconds (default 30)
    \\  -j, --json           Output JSON: {"device_id","command","exit_code","output"}
    \\  --raw                Send COMMAND without sentinel wrapper (collect until close/timeout)
    \\  --user USER_ID       Override numeric account user ID
    \\  --team TEAM_ID       Override team ID (default 0)
    \\  -h, --help           Print this help
    \\
;

pub const JsonResult = struct {
    device_id: []const u8,
    command: []const u8,
    exit_code: i32,
    output: []const u8,
};

pub const ParsedSentinel = struct {
    output: []u8,
    exit_code: i32,
};

/// Formats 6 random bytes as 12 lowercase hex characters.
pub fn formatNonce(bytes: [6]u8) [12]u8 {
    const hex = "0123456789abcdef";
    var out: [12]u8 = undefined;
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex[b >> 4];
        out[i * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

/// Wraps `cmd_line` so echoed input never contains literal `__TDS_<nonce>` / `__TDE_<nonce>`.
pub fn buildWrappedCommand(
    arena: Allocator,
    host_os: u32,
    nonce: []const u8,
    cmd_line: []const u8,
) Allocator.Error![]u8 {
    if (host_os == 1) {
        // Windows cmd.exe: caret escapes disappear only during execution output.
        return std.fmt.allocPrint(
            arena,
            "echo __TDS_^{s} & {s} & call echo __TDE_^{s}:%ERRORLEVEL%\r\n",
            .{ nonce, cmd_line, nonce },
        );
    }
    return std.fmt.allocPrint(
        arena,
        "printf '%s%s\\n' '__TDS_' '{s}'; {s}; printf '\\n%s%s:%d\\n' '__TDE_' '{s}' $?\n",
        .{ nonce, cmd_line, nonce },
    );
}

/// Extracts output strictly between `__TDS_<nonce>` line and `__TDE_<nonce>:<code\n>`,
/// normalizing `\r\n` to `\n`. Returns null if the complete end sentinel line has not arrived.
pub fn extractSentinelResult(gpa: Allocator, raw: []const u8, nonce: []const u8) Allocator.Error!?ParsedSentinel {
    var end_prefix_buf: [32]u8 = undefined;
    const end_prefix = std.fmt.bufPrint(&end_prefix_buf, "__TDE_{s}:", .{nonce}) catch unreachable;

    const end_idx = std.mem.indexOf(u8, raw, end_prefix) orelse return null;
    const code_slice_all = raw[end_idx + end_prefix.len ..];
    const line_end_rel = std.mem.indexOfAny(u8, code_slice_all, "\r\n") orelse return null;
    const code_trimmed = std.mem.trim(u8, code_slice_all[0..line_end_rel], " \t\r");
    const exit_code = std.fmt.parseInt(i32, code_trimmed, 10) catch return null;

    var start_prefix_buf: [32]u8 = undefined;
    const start_prefix = std.fmt.bufPrint(&start_prefix_buf, "__TDS_{s}", .{nonce}) catch unreachable;

    var body_start: usize = 0;
    if (std.mem.indexOf(u8, raw[0..end_idx], start_prefix)) |s_idx| {
        const after = s_idx + start_prefix.len;
        if (std.mem.indexOfScalarPos(u8, raw[0..end_idx], after, '\n')) |nl| {
            body_start = nl + 1;
        } else {
            body_start = after;
        }
    }

    var body_end = end_idx;
    while (body_end > body_start and (raw[body_end - 1] == '\n' or raw[body_end - 1] == '\r')) {
        body_end -= 1;
    }

    // Preserve a single trailing newline when body is non-empty and had line output.
    const inner = raw[body_start..body_end];
    var clean: std.ArrayList(u8) = .empty;
    errdefer clean.deinit(gpa);
    for (inner) |c| {
        if (c == '\r') continue;
        try clean.append(gpa, c);
    }
    const trimmed_end = std.mem.trimEnd(u8, clean.items, " \t\n");
    const out = if (trimmed_end.len == 0)
        try gpa.dupe(u8, "")
    else
        try std.fmt.allocPrint(gpa, "{s}\n", .{trimmed_end});
    clean.deinit(gpa);
    return .{ .output = out, .exit_code = exit_code };
}

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    var device_query_raw: ?[]const u8 = null;
    var cmd_parts: std.ArrayList([]const u8) = .empty;
    var timeout_s: u32 = 30;
    var json_out = false;
    var raw_mode = false;
    var cli_user: ?[]const u8 = null;
    var team_id: i32 = 0;
    var cli_pass: ?[]const u8 = null;
    var pass_stdin = false;
    var rest_positional = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (!rest_positional and eql(a, "--")) {
            rest_positional = true;
            continue;
        }
        if (!rest_positional and a.len > 0 and a[0] == '-') {
            if (isFlag(a, "--help", "-h")) {
                try app.out.writeAll(usage_text);
                return .ok;
            } else if (isFlag(a, "--json", "-j")) {
                json_out = true;
            } else if (eql(a, "--raw")) {
                raw_mode = true;
            } else if (eql(a, "--password-stdin")) {
                pass_stdin = true;
            } else if (isFlag(a, "--password", "-p")) {
                i += 1;
                if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
                cli_pass = args[i];
            } else if (isFlag(a, "--timeout", "-t")) {
                i += 1;
                if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
                timeout_s = std.fmt.parseInt(u32, args[i], 10) catch {
                    return app.fail(.usage, "invalid timeout seconds: {s}", .{args[i]});
                };
                if (timeout_s == 0) return app.fail(.usage, "--timeout must be >= 1", .{});
            } else if (eql(a, "--user")) {
                i += 1;
                if (i >= args.len) return app.fail(.usage, "missing argument after --user", .{});
                cli_user = args[i];
            } else if (eql(a, "--team")) {
                i += 1;
                if (i >= args.len) return app.fail(.usage, "missing argument after --team", .{});
                team_id = std.fmt.parseInt(i32, args[i], 10) catch {
                    return app.fail(.usage, "invalid numeric team id: {s}", .{args[i]});
                };
            } else {
                return app.fail(.usage, "unknown option for exec: {s}", .{a});
            }
            continue;
        }
        if (device_query_raw == null) {
            device_query_raw = a;
        } else {
            try cmd_parts.append(app.arena, a);
        }
    }

    const raw_query = device_query_raw orelse {
        return app.fail(.usage, "exec requires a DEVICE and COMMAND\n{s}", .{usage_text});
    };
    if (cmd_parts.items.len == 0) {
        return app.fail(.usage, "exec requires a COMMAND\n{s}", .{usage_text});
    }
    if (cli_pass != null and pass_stdin) {
        return app.fail(.usage, "use only one of --password or --password-stdin", .{});
    }

    const cmd_line = try std.mem.join(app.arena, " ", cmd_parts.items);

    const resolved_target = switch (try cmd_session.resolveTarget(app, .{
        .raw_query = raw_query,
        .cli_user = cli_user,
        .team_id = team_id,
        .cli_pass = cli_pass,
        .pass_stdin = pass_stdin,
    })) {
        .ok => |t| t,
        .exit => |code| return code,
    };

    var session = switch (try cmd_session.Session.open(app, resolved_target, null)) {
        .ok => |s| s,
        .exit => |code| return code,
    };
    defer session.close();

    var rand_bytes: [6]u8 = undefined;
    app.io.random(&rand_bytes);
    const nonce = formatNonce(rand_bytes);

    const wire_cmd = if (raw_mode)
        try std.fmt.allocPrint(app.arena, "{s}{s}", .{ cmd_line, if (session.host_os == 1) "\r\n" else "\n" })
    else
        try buildWrappedCommand(app.arena, session.host_os, &nonce, cmd_line);

    var cap_mu: Io.Mutex = .init;
    var captured: std.ArrayList(u8) = .empty;
    defer captured.deinit(app.gpa);
    var stop_flag = std.atomic.Value(bool).init(false);
    var finished_ev: Io.Event = .unset;
    var parsed_result: ?ParsedSentinel = null;
    defer if (parsed_result) |r| app.gpa.free(r.output);

    const Reader = struct {
        fn run(
            s: *cmd_session.Session,
            mu: *Io.Mutex,
            cap: *std.ArrayList(u8),
            stop: *std.atomic.Value(bool),
            done_ev: *Io.Event,
            is_raw: bool,
            marker_nonce: *const [12]u8,
            out_parsed: *?ParsedSentinel,
        ) void {
            defer done_ev.set(s.io);
            var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
            defer arena_state.deinit();

            var end_prefix_buf: [32]u8 = undefined;
            const end_prefix = std.fmt.bufPrint(&end_prefix_buf, "__TDE_{s}:", .{marker_nonce}) catch unreachable;

            while (!stop.load(.acquire)) {
                _ = arena_state.reset(.retain_capacity);
                const ev = s.recvEvent(arena_state.allocator()) catch break;
                switch (ev) {
                    .closed => break,
                    .output => |bytes| {
                        mu.lock(s.io) catch break;
                        defer mu.unlock(s.io);
                        cap.appendSlice(s.gpa, bytes) catch break;
                        if (!is_raw and std.mem.indexOf(u8, cap.items, end_prefix) != null) {
                            if (extractSentinelResult(s.gpa, cap.items, marker_nonce) catch null) |res| {
                                out_parsed.* = res;
                                stop.store(true, .release);
                                return;
                            }
                        }
                    },
                }
            }
        }
    };

    var reader_task = try app.io.concurrent(Reader.run, .{
        &session, &cap_mu, &captured, &stop_flag, &finished_ev, raw_mode, &nonce, &parsed_result,
    });
    errdefer reader_task.cancel(app.io);

    session.sendCmdText(wire_cmd, false) catch |err| {
        stop_flag.store(true, .release);
        session.shutdown();
        reader_task.cancel(app.io);
        return app.fail(.connect, "failed sending remote command: {t}", .{err});
    };

    var timed_out = false;
    finished_ev.waitTimeout(app.io, .{ .duration = .{
        .raw = Io.Duration.fromSeconds(@intCast(timeout_s)),
        .clock = .awake,
    } }) catch |err| switch (err) {
        error.Timeout => timed_out = true,
        error.Canceled => return .interrupted,
    };

    stop_flag.store(true, .release);
    session.shutdown();
    reader_task.cancel(app.io);

    if (!raw_mode and parsed_result == null) {
        if (timed_out) {
            return app.fail(.remote, "command timed out after {d}s on {s}", .{ timeout_s, session.target_id });
        }
        return app.fail(.remote, "remote session closed before command completed on {s}", .{session.target_id});
    }

    const final_output: []const u8, const exit_code: i32 = if (parsed_result) |res|
        .{ res.output, res.exit_code }
    else
        .{ captured.items, 0 };

    if (json_out) {
        const json = try std.json.Stringify.valueAlloc(app.arena, JsonResult{
            .device_id = session.target_id,
            .command = cmd_line,
            .exit_code = exit_code,
            .output = final_output,
        }, .{});
        try app.out.print("{s}\n", .{json});
    } else if (final_output.len != 0) {
        try app.out.writeAll(final_output);
        if (final_output[final_output.len - 1] != '\n') try app.out.writeByte('\n');
    }

    if (exit_code == 0) return .ok;
    const clamped: u8 = @intCast(@min(@max(exit_code, 1), 255));
    return @fromBackingInt(@intCast(clamped));
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "buildWrappedCommand and extractSentinelResult isolate command stdout and exit code" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const posix_cmd = try buildWrappedCommand(arena, 2, "a1b2c3d4e5f6", "whoami");
    try testing.expect(std.mem.indexOf(u8, posix_cmd, "__TDS_a1b2c3d4e5f6") == null);
    try testing.expect(std.mem.indexOf(u8, posix_cmd, "__TDE_a1b2c3d4e5f6") == null);

    const win_cmd = try buildWrappedCommand(arena, 1, "a1b2c3d4e5f6", "whoami");
    try testing.expect(std.mem.indexOf(u8, win_cmd, "__TDS_a1b2c3d4e5f6") == null);
    try testing.expect(std.mem.indexOf(u8, win_cmd, "%ERRORLEVEL%") != null);

    const raw_stream =
        "Microsoft Windows\r\n" ++
        "C:\\>echo __TDS_^a1b2c3d4e5f6 & whoami & call echo __TDE_^a1b2c3d4e5f6:%ERRORLEVEL%\r\n" ++
        "__TDS_a1b2c3d4e5f6\r\n" ++
        "desktop\\alice\r\n" ++
        "__TDE_a1b2c3d4e5f6:0\r\n" ++
        "C:\\>";
    const res = (try extractSentinelResult(testing.allocator, raw_stream, "a1b2c3d4e5f6")).?;
    defer testing.allocator.free(res.output);
    try testing.expectEqual(@as(i32, 0), res.exit_code);
    try testing.expectEqualStrings("desktop\\alice\n", res.output);

    const nonzero = (try extractSentinelResult(testing.allocator, "__TDS_001122334455\nerr\n__TDE_001122334455:42\n", "001122334455")).?;
    defer testing.allocator.free(nonzero.output);
    try testing.expectEqual(@as(i32, 42), nonzero.exit_code);
    try testing.expectEqualStrings("err\n", nonzero.output);
}

test "exec validates CLI options, help, timeout, and missing arguments" {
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
    try testing.expect(std.mem.indexOf(u8, out_w.written(), "todeskcli exec") != null);

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{}));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{"123456789"}));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "-t", "0", "whoami" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "-p", "pw", "--password-stdin", "whoami" }));
}
