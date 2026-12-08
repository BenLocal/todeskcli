// SPDX-License-Identifier: Apache-2.0
//! `todeskcli terminal DEVICE [SESSION_ID]` (spec §3.4, §5.4, §11):
//! Connects to a remote ToDesk CMD/PTY session over `ConnIdReq(0x801)`, `forward.proto` TCP relay,
//! and SIP004 `xchacha20-ietf-poly1305` encryption, bridging local TTY I/O cleanly.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const cmd_session = @import("../cmd_session.zig");
const tty = @import("../tty.zig");
const proto_term = @import("../proto/terminal.zig");

pub const normalizeDeviceQuery = cmd_session.normalizeDeviceQuery;
pub const isDirectDeviceCode = cmd_session.isDirectDeviceCode;

pub const ClassicLineAction = union(enum) {
    detach,
    help,
    send: []const u8,
};

/// Parses one line read in cooked (non-PTY) interactive mode for escape commands
/// (`~.`, `~?`, `~~...`) after stripping trailing `\r`/`\n`.
pub fn processClassicLine(raw_line: []const u8, esc: ?u8) ClassicLineAction {
    var line = raw_line;
    if (line.len > 0 and line[line.len - 1] == '\n') line = line[0 .. line.len - 1];
    if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
    if (esc) |c| {
        if (line.len == 2 and line[0] == c and line[1] == '.') return .detach;
        if (line.len == 2 and line[0] == c and line[1] == '?') return .help;
        if (line.len >= 2 and line[0] == c and line[1] == c) return .{ .send = line[1..] };
    }
    return .{ .send = line };
}

fn printClassicHelp(err_w: *Io.Writer, esc: u8) void {
    err_w.print("\nSupported escapes:\n  {c}.  terminate connection\n  {c}{c} send {c} literally\n  {c}?  this help\n", .{
        esc, esc, esc, esc, esc,
    }) catch {};
    err_w.flush() catch {};
}

fn promptDevicePassword(app: *App) !?[]const u8 {
    const password = try tty.readPassword(app.arena, app.io, app.err, "Device password (Enter to cancel): ");
    return if (password.len == 0) null else password;
}

const usage_text =
    \\Usage: todeskcli terminal DEVICE [SESSION_ID] [OPTIONS]
    \\
    \\DEVICE may be an account device ID/alias, local config alias, or an external
    \\9-digit ToDesk device code (spaces like "123 456 789" are normalized).
    \\
    \\Options:
    \\  -l, --list           List remote PTY sessions on DEVICE
    \\  -k, --kill ID        Destroy remote PTY session ID
    \\  -j, --json           Output JSON (only with --list)
    \\  -p, --password PASS  Device temporary or security password (or TODESKCLI_PASSWORD)
    \\  --password-stdin     Read password line from stdin
    \\  -e CHAR|none         Escape character for detach (default '~')
    \\  --shell TYPE         Shell type: auto, cmd, powershell, wsl, git_bash (default auto)
    \\  --user USER_ID       Override numeric account user ID
    \\  --team TEAM_ID       Override team ID (default 0)
    \\  -h, --help           Print this help
    \\
;

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }

    var device_query_raw: ?[]const u8 = null;
    var session_id: ?[]const u8 = null;
    var list_mode = false;
    var kill_id: ?[]const u8 = null;
    var json_out = false;
    var escape: ?u8 = '~';
    var shell: proto_term.PtyShellType = .auto;
    var cli_user: ?[]const u8 = null;
    var team_id: i32 = 0;
    var cli_pass: ?[]const u8 = null;
    var pass_stdin = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isFlag(a, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (isFlag(a, "--list", "-l")) {
            list_mode = true;
        } else if (isFlag(a, "--json", "-j")) {
            json_out = true;
        } else if (eql(a, "--password-stdin")) {
            pass_stdin = true;
        } else if (isFlag(a, "--password", "-p")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
            cli_pass = args[i];
        } else if (isFlag(a, "--kill", "-k")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after {s}", .{a});
            if (args[i].len == 0) return app.fail(.usage, "invalid session id: empty", .{});
            kill_id = args[i];
        } else if (eql(a, "-e")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after -e", .{});
            const v = args[i];
            if (eql(v, "none")) {
                escape = null;
            } else if (v.len == 1 and v[0] >= 0x21 and v[0] <= 0x7e) {
                escape = v[0];
            } else {
                return app.fail(.usage, "-e takes one printable ASCII character or `none`", .{});
            }
        } else if (eql(a, "--shell")) {
            i += 1;
            if (i >= args.len) return app.fail(.usage, "missing argument after --shell", .{});
            shell = proto_term.PtyShellType.parse(args[i]) orelse {
                return app.fail(.usage, "invalid shell type (expected auto|cmd|powershell|wsl|git_bash): {s}", .{args[i]});
            };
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
        } else if (a.len > 0 and a[0] == '-') {
            return app.fail(.usage, "unknown option for terminal: {s}", .{a});
        } else if (device_query_raw == null) {
            device_query_raw = a;
        } else if (session_id == null) {
            if (a.len == 0) return app.fail(.usage, "invalid session id: empty", .{});
            session_id = a;
        } else {
            return app.fail(.usage, "unexpected argument for terminal: {s}", .{a});
        }
    }

    const raw_query = device_query_raw orelse {
        return app.fail(.usage, "terminal requires a DEVICE\n{s}", .{usage_text});
    };
    const mode_count = @as(u8, @intFromBool(list_mode)) +
        @as(u8, @intFromBool(kill_id != null)) +
        @as(u8, @intFromBool(session_id != null));
    if (mode_count > 1) {
        return app.fail(.usage, "use only one of SESSION_ID, --list, or --kill", .{});
    }
    if (json_out and !list_mode) {
        return app.fail(.usage, "--json is only supported with --list", .{});
    }
    if (cli_pass != null and pass_stdin) {
        return app.fail(.usage, "use only one of --password or --password-stdin", .{});
    }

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

    const stdin = Io.File.stdin();
    const is_tty = stdin.isTty(app.io) catch false;
    const retry_password = if (is_tty and cli_pass == null and !pass_stdin) &promptDevicePassword else null;
    var session = switch (try cmd_session.Session.open(app, resolved_target, retry_password)) {
        .ok => |s| s,
        .exit => |code| return code,
    };
    defer session.close();

    if (list_mode or kill_id != null) {
        return app.fail(.usage, "--list and --kill require raw PTY session negotiation; omit both for interactive shell (shell={s})", .{shell.name()});
    }

    tty.initConsole();
    const use_raw = is_tty and session.support_raw_terminal;
    var raw_tty: ?tty.Raw = if (use_raw) (tty.Raw.enter(stdin.handle) catch null) else null;
    defer if (raw_tty) |r| r.restore();

    if (is_tty) {
        const esc_str: []const u8 = if (escape) |c| &.{c} else "none";
        if (use_raw) {
            if (session.host_name.len != 0) {
                try app.err.print("connected to {s} ({s}; detach with {s}.)\r\n", .{ session.target_id, session.host_name, esc_str });
            } else {
                try app.err.print("connected to {s} (detach with {s}.)\r\n", .{ session.target_id, esc_str });
            }
        } else {
            if (session.host_name.len != 0) {
                try app.err.print("connected to {s} ({s}, classic cmd; detach with {s}.)\n", .{ session.target_id, session.host_name, esc_str });
            } else {
                try app.err.print("connected to {s} (classic cmd; detach with {s}.)\n", .{ session.target_id, esc_str });
            }
            try app.err.writeAll("Type a command and press Enter.\n");
        }
        try app.err.flush();
    }

    var done_event: Io.Event = .unset;
    var detached = std.atomic.Value(bool).init(false);
    var stop_flag = std.atomic.Value(bool).init(false);

    const Workers = struct {
        fn recvLoop(
            s: *cmd_session.Session,
            out: *Io.Writer,
            stop: *std.atomic.Value(bool),
            done: *Io.Event,
        ) void {
            defer done.set(s.io);
            var arena_state: std.heap.ArenaAllocator = .init(s.gpa);
            defer arena_state.deinit();
            while (!stop.load(.acquire)) {
                _ = arena_state.reset(.retain_capacity);
                const ev = s.recvEvent(arena_state.allocator()) catch break;
                switch (ev) {
                    .closed => break,
                    .output => |bytes| {
                        out.writeAll(bytes) catch break;
                        out.flush() catch break;
                    },
                }
            }
            stop.store(true, .release);
        }

        fn heartbeatLoop(
            s: *cmd_session.Session,
            stop: *std.atomic.Value(bool),
        ) void {
            while (!stop.load(.acquire)) {
                s.io.sleep(Io.Duration.fromSeconds(15), .awake) catch break;
                if (stop.load(.acquire)) break;
                s.sendHeartbeat() catch break;
            }
        }

        fn stdinLoop(
            s: *cmd_session.Session,
            err_w: *Io.Writer,
            esc: ?u8,
            in_is_tty: bool,
            det: *std.atomic.Value(bool),
            stop: *std.atomic.Value(bool),
            done: *Io.Event,
        ) void {
            defer done.set(s.io);
            var filter: tty.EscapeFilter = .{ .escape = esc };
            var filtered: std.ArrayList(u8) = .empty;
            defer filtered.deinit(s.gpa);

            var rbuf: [1024]u8 = undefined;
            var r = Io.File.stdin().readerStreaming(s.io, &rbuf);
            var chunk: [256]u8 = undefined;
            while (!stop.load(.acquire)) {
                var iov: [1][]u8 = .{&chunk};
                const n = r.interface.readVec(&iov) catch break;
                if (n == 0) continue;
                filtered.clearRetainingCapacity();
                const ev = filter.feed(chunk[0..n], &filtered, s.gpa) catch break;
                if (filtered.items.len != 0) {
                    s.sendCmdText(filtered.items, false) catch break;
                }
                switch (ev) {
                    .detach => {
                        det.store(true, .release);
                        stop.store(true, .release);
                        return;
                    },
                    .help => {
                        if (esc) |c| {
                            const nl: []const u8 = if (in_is_tty) "\r\n" else "\n";
                            err_w.print("{s}Supported escapes:{s}  {c}.  terminate connection{s}  {c}{c} send {c} literally{s}  {c}?  this help{s}", .{
                                nl, nl, c, nl, c, c, c, nl, c, nl,
                            }) catch {};
                            err_w.flush() catch {};
                        }
                    },
                    .none => {},
                }
            }
            if (!in_is_tty) {
                // Non-TTY stdin EOF: wait briefly for remote output before closing.
                s.io.sleep(Io.Duration.fromMilliseconds(800), .awake) catch {};
            }
            stop.store(true, .release);
        }

        fn sendClassicLine(
            s: *cmd_session.Session,
            err_w: *Io.Writer,
            esc: ?u8,
            det: *std.atomic.Value(bool),
            stop: *std.atomic.Value(bool),
            raw_line: []const u8,
            line_buf: *std.ArrayList(u8),
        ) enum { cont, detach } {
            switch (processClassicLine(raw_line, esc)) {
                .detach => {
                    det.store(true, .release);
                    stop.store(true, .release);
                    return .detach;
                },
                .help => {
                    if (esc) |c| printClassicHelp(err_w, c);
                    return .cont;
                },
                .send => |text| {
                    const eol: []const u8 = if (s.host_os == 1) "\r\n" else "\n";
                    line_buf.clearRetainingCapacity();
                    line_buf.appendSlice(s.gpa, text) catch return .detach;
                    line_buf.appendSlice(s.gpa, eol) catch return .detach;
                    s.sendCmdText(line_buf.items, false) catch return .detach;
                    return .cont;
                },
            }
        }

        fn lineStdinLoop(
            s: *cmd_session.Session,
            err_w: *Io.Writer,
            esc: ?u8,
            det: *std.atomic.Value(bool),
            stop: *std.atomic.Value(bool),
            done: *Io.Event,
        ) void {
            defer done.set(s.io);
            var pending: std.ArrayList(u8) = .empty;
            defer pending.deinit(s.gpa);
            var send_buf: std.ArrayList(u8) = .empty;
            defer send_buf.deinit(s.gpa);

            var rbuf: [1024]u8 = undefined;
            var r = Io.File.stdin().readerStreaming(s.io, &rbuf);
            var chunk: [256]u8 = undefined;
            while (!stop.load(.acquire)) {
                var iov: [1][]u8 = .{&chunk};
                const n = r.interface.readVec(&iov) catch break;
                if (n == 0) continue;
                pending.appendSlice(s.gpa, chunk[0..n]) catch break;

                while (std.mem.indexOfScalar(u8, pending.items, '\n')) |nl_idx| {
                    const raw_line = pending.items[0 .. nl_idx + 1];
                    const action = sendClassicLine(s, err_w, esc, det, stop, raw_line, &send_buf);
                    const rest_len = pending.items.len - (nl_idx + 1);
                    if (rest_len > 0) {
                        std.mem.copyForwards(u8, pending.items[0..rest_len], pending.items[nl_idx + 1 ..]);
                    }
                    pending.items.len = rest_len;
                    if (action == .detach) return;
                }
            }
            if (!stop.load(.acquire) and pending.items.len != 0) {
                if (sendClassicLine(s, err_w, esc, det, stop, pending.items, &send_buf) == .detach) return;
            }
            stop.store(true, .release);
        }
    };

    var recv_task = try app.io.concurrent(Workers.recvLoop, .{ &session, app.out, &stop_flag, &done_event });
    errdefer recv_task.cancel(app.io);
    var hb_task = try app.io.concurrent(Workers.heartbeatLoop, .{ &session, &stop_flag });
    errdefer hb_task.cancel(app.io);
    var in_task = if (is_tty and !use_raw)
        try app.io.concurrent(Workers.lineStdinLoop, .{ &session, app.err, escape, &detached, &stop_flag, &done_event })
    else
        try app.io.concurrent(Workers.stdinLoop, .{ &session, app.err, escape, is_tty, &detached, &stop_flag, &done_event });
    errdefer in_task.cancel(app.io);

    done_event.wait(app.io) catch {};
    stop_flag.store(true, .release);
    session.shutdown();

    in_task.cancel(app.io);
    hb_task.cancel(app.io);
    recv_task.cancel(app.io);

    if (raw_tty) |r| {
        r.restore();
        raw_tty = null;
    }
    if (detached.load(.acquire)) {
        try app.err.writeAll("\ndetached.\n");
    } else if (is_tty) {
        try app.err.writeAll("\nconnection closed.\n");
    }
    return .ok;
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "normalizeDeviceQuery normalizes 9-digit device codes with spaces/hyphens only" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("123456789", try normalizeDeviceQuery(arena, "123 456 789"));
    try testing.expectEqualStrings("234567890", try normalizeDeviceQuery(arena, "234-567-890"));
    try testing.expect(isDirectDeviceCode("123456789"));
    try testing.expectEqualStrings("linux-host", try normalizeDeviceQuery(arena, "linux-host"));
    try testing.expect(!isDirectDeviceCode("linux-host"));
    try testing.expect(!isDirectDeviceCode("12345678"));
}

test "terminal validates CLI flags, help, password conflict, escape, shell, and mode conflicts" {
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
    try testing.expect(std.mem.indexOf(u8, out_w.written(), "todeskcli terminal") != null);

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{}));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--json" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--list", "--kill", "s1" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "-p", "abc", "--password-stdin" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "-e", "too-long" }));

    err_w.clearRetainingCapacity();
    try testing.expectEqual(Exit.usage, try run(&app, &.{ "123456789", "--shell", "bogus" }));
}

test "processClassicLine handles detach, help, escaped tilde, normal lines, and custom escapes" {
    try testing.expectEqual(ClassicLineAction.detach, processClassicLine("~.\n", '~'));
    try testing.expectEqual(ClassicLineAction.detach, processClassicLine("~.\r\n", '~'));
    try testing.expectEqual(ClassicLineAction.help, processClassicLine("~?\n", '~'));

    switch (processClassicLine("~~dir\n", '~')) {
        .send => |s| try testing.expectEqualStrings("~dir", s),
        else => return error.TestUnexpectedResult,
    }
    switch (processClassicLine("echo hello\r\n", '~')) {
        .send => |s| try testing.expectEqualStrings("echo hello", s),
        else => return error.TestUnexpectedResult,
    }
    switch (processClassicLine("\n", '~')) {
        .send => |s| try testing.expectEqualStrings("", s),
        else => return error.TestUnexpectedResult,
    }
    try testing.expectEqual(ClassicLineAction.detach, processClassicLine("!.\n", '!'));
    switch (processClassicLine("~.\n", null)) {
        .send => |s| try testing.expectEqualStrings("~.", s),
        else => return error.TestUnexpectedResult,
    }
}
