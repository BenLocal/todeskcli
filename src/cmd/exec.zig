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
const output = @import("../output.zig");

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

/// Incremental O(n) detector for `__TDE_<nonce>:...\n` over growing capture buffers.
pub const SentinelScanner = struct {
    end_prefix_buf: [32]u8 = undefined,
    end_prefix_len: usize = 0,
    scanned_up_to: usize = 0,
    found_prefix_at: ?usize = null,

    pub fn init(nonce: []const u8) ?SentinelScanner {
        if (nonce.len == 0 or nonce.len > 25) return null;
        var s: SentinelScanner = .{};
        const prefix = std.fmt.bufPrint(&s.end_prefix_buf, "__TDE_{s}:", .{nonce}) catch return null;
        s.end_prefix_len = prefix.len;
        return s;
    }

    pub fn feed(s: *SentinelScanner, buf: []const u8) bool {
        const prefix = s.end_prefix_buf[0..s.end_prefix_len];
        if (s.found_prefix_at == null) {
            const start = s.scanned_up_to -| (s.end_prefix_len - 1);
            if (std.mem.indexOfPos(u8, buf, start, prefix)) |idx| {
                s.found_prefix_at = idx;
            }
            s.scanned_up_to = buf.len;
        }
        const pos = s.found_prefix_at orelse return false;
        const after = pos + s.end_prefix_len;
        return std.mem.indexOfAnyPos(u8, buf, after, "\r\n") != null;
    }

    pub fn resetAfterFalseMatch(s: *SentinelScanner) void {
        if (s.found_prefix_at) |pos| {
            s.scanned_up_to = pos + s.end_prefix_len;
            s.found_prefix_at = null;
        }
    }
};

/// Wraps `cmd_line` so echoed input never contains literal `__TDS_<nonce>` / `__TDE_<nonce>`.
pub fn buildWrappedCommand(
    arena: Allocator,
    host_os: u32,
    nonce: []const u8,
    cmd_line: []const u8,
) Allocator.Error![]u8 {
    if (host_os == 1) {
        // Windows cmd.exe: caret escapes disappear only during execution output;
        // `%%ERRORLEVEL%%` defers expansion until after `cmd_line` executes via `call`.
        return std.fmt.allocPrint(
            arena,
            "echo __TDS_^{s} & {s} & call echo __TDE_^{s}:%%ERRORLEVEL%%\r\n",
            .{ nonce, cmd_line, nonce },
        );
    }
    return std.fmt.allocPrint(
        arena,
        "printf '%s%s\\n' '__TDS_' '{s}'; {s}; printf '\\n%s%s:%d\\n' '__TDE_' '{s}' $?\n",
        .{ nonce, cmd_line, nonce },
    );
}

fn parseRemoteExitCode(s: []const u8) ?i32 {
    const v = std.fmt.parseInt(i64, s, 10) catch return null;
    if (v >= std.math.minInt(i32) and v <= std.math.maxInt(i32)) return @intCast(v);
    if (v >= 0 and v <= std.math.maxInt(u32)) return @bitCast(@as(u32, @intCast(v)));
    return null;
}

/// Extracts output strictly between `__TDS_<nonce>` line and `__TDE_<nonce>:<code\n>`,
/// normalizing `\r\n` to `\n`. Returns null if the complete end sentinel line has not arrived.
pub fn extractSentinelResult(gpa: Allocator, raw: []const u8, nonce: []const u8) Allocator.Error!?ParsedSentinel {
    if (nonce.len == 0 or nonce.len > 25) return null;
    var end_prefix_buf: [32]u8 = undefined;
    const end_prefix = std.fmt.bufPrint(&end_prefix_buf, "__TDE_{s}:", .{nonce}) catch return null;

    var search_pos: usize = 0;
    while (std.mem.indexOfPos(u8, raw, search_pos, end_prefix)) |end_idx| : (search_pos = end_idx + end_prefix.len) {
        const code_slice_all = raw[end_idx + end_prefix.len ..];
        const line_end_rel = std.mem.indexOfAny(u8, code_slice_all, "\r\n") orelse return null;
        const code_trimmed = std.mem.trim(u8, code_slice_all[0..line_end_rel], " \t\r");
        const exit_code = parseRemoteExitCode(code_trimmed) orelse continue;

        var start_prefix_buf: [32]u8 = undefined;
        const start_prefix = std.fmt.bufPrint(&start_prefix_buf, "__TDS_{s}", .{nonce}) catch return null;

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

        const inner = raw[body_start..body_end];
        const cr_count = std.mem.count(u8, inner, "\r");
        const clean_len = inner.len - cr_count;
        if (clean_len == 0) {
            return .{ .output = try gpa.dupe(u8, ""), .exit_code = exit_code };
        }
        const out = try gpa.alloc(u8, clean_len + 1);
        if (cr_count == 0) {
            @memcpy(out[0..clean_len], inner);
        } else {
            var dst: usize = 0;
            for (inner) |c| {
                if (c != '\r') {
                    out[dst] = c;
                    dst += 1;
                }
            }
        }
        out[clean_len] = '\n';
        return .{ .output = out, .exit_code = exit_code };
    }
    return null;
}

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    var target: cmd_session.ResolveOpts = .{ .raw_query = "" };
    var device_query_raw: ?[]const u8 = null;
    var cmd_parts: std.ArrayList([]const u8) = .empty;
    var timeout_s: u32 = 30;
    var json_out = false;
    var raw_mode = false;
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
            } else if (cmd_session.parseTargetFlag(app, &target, args, &i) catch return .usage) {
                // handled by parseTargetFlag
            } else if (isFlag(a, "--timeout", "-t")) {
                i += 1;
                if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
                timeout_s = std.fmt.parseInt(u32, args[i], 10) catch {
                    return app.fail(.usage, "invalid timeout seconds: {s}", .{args[i]});
                };
                if (timeout_s == 0) return app.fail(.usage, "--timeout must be >= 1", .{});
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

    target.raw_query = device_query_raw orelse {
        return app.fail(.usage, "exec requires a DEVICE and COMMAND\n{s}", .{usage_text});
    };
    if (cmd_parts.items.len == 0) {
        return app.fail(.usage, "exec requires a COMMAND\n{s}", .{usage_text});
    }
    if (target.cli_pass != null and target.pass_stdin) {
        return app.fail(.usage, "use only one of --password or --password-stdin", .{});
    }

    const cmd_line = try std.mem.join(app.arena, " ", cmd_parts.items);

    const resolved_target = switch (try cmd_session.resolveTarget(app, target)) {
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
    const nonce = std.fmt.bytesToHex(rand_bytes, .lower);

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

            var scanner = SentinelScanner.init(marker_nonce).?;
            while (!stop.load(.acquire)) {
                _ = arena_state.reset(.retain_capacity);
                const ev = s.recvEvent(arena_state.allocator()) catch break;
                switch (ev) {
                    .closed => break,
                    .output => |bytes| {
                        mu.lock(s.io) catch break;
                        defer mu.unlock(s.io);
                        cap.appendSlice(s.gpa, bytes) catch break;
                        if (!is_raw and scanner.feed(cap.items)) {
                            if (extractSentinelResult(s.gpa, cap.items, marker_nonce) catch null) |res| {
                                out_parsed.* = res;
                                stop.store(true, .release);
                                return;
                            }
                            scanner.resetAfterFalseMatch();
                        }
                    },
                }
            }
        }
    };

    var reader_task = try app.io.concurrent(Reader.run, .{
        &session, &cap_mu, &captured, &stop_flag, &finished_ev, raw_mode, &nonce, &parsed_result,
    });
    var reader_done = false;
    defer if (!reader_done) {
        stop_flag.store(true, .release);
        session.shutdown();
        reader_task.cancel(app.io);
    };

    session.sendCmdText(wire_cmd, false) catch |err| {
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
    reader_done = true;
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
        try output.writeJson(app.out, JsonResult{
            .device_id = session.target_id,
            .command = cmd_line,
            .exit_code = exit_code,
            .output = final_output,
        });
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
    try testing.expect(std.mem.indexOf(u8, win_cmd, "%%ERRORLEVEL%%") != null);

    const raw_stream =
        "Microsoft Windows\r\n" ++
        "C:\\>echo __TDS_^a1b2c3d4e5f6 & whoami & call echo __TDE_^a1b2c3d4e5f6:%%ERRORLEVEL%%\r\n" ++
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
