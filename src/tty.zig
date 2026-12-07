// SPDX-License-Identifier: Apache-2.0
//! Cross-platform local terminal raw mode, window sizing, and SSH-style escape filter (spec §11.2).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const posix = std.posix;
const linux = std.os.linux;
const windows = std.os.windows;

const is_windows = builtin.os.tag == .windows;

const Win32 = struct {
    const ENABLE_PROCESSED_INPUT: windows.DWORD = 0x0001;
    const ENABLE_LINE_INPUT: windows.DWORD = 0x0002;
    const ENABLE_ECHO_INPUT: windows.DWORD = 0x0004;
    const ENABLE_VIRTUAL_TERMINAL_INPUT: windows.DWORD = 0x0200;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: windows.DWORD = 0x0004;

    const SMALL_RECT = extern struct { Left: i16, Top: i16, Right: i16, Bottom: i16 };
    const COORD = extern struct { X: i16, Y: i16 };
    const CONSOLE_SCREEN_BUFFER_INFO = extern struct {
        dwSize: COORD,
        dwCursorPosition: COORD,
        wAttributes: u16,
        srWindow: SMALL_RECT,
        dwMaximumWindowSize: COORD,
    };

    extern "kernel32" fn GetConsoleMode(hConsoleHandle: windows.HANDLE, lpMode: *windows.DWORD) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn SetConsoleMode(hConsoleHandle: windows.HANDLE, dwMode: windows.DWORD) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn GetConsoleScreenBufferInfo(hConsoleOutput: windows.HANDLE, lpConsoleScreenBufferInfo: *CONSOLE_SCREEN_BUFFER_INFO) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn SetConsoleOutputCP(wCodePageID: windows.UINT) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn SetConsoleCP(wCodePageID: windows.UINT) callconv(.winapi) windows.BOOL;
    extern "kernel32" fn FlushConsoleInputBuffer(hConsoleInput: windows.HANDLE) callconv(.winapi) windows.BOOL;
};

/// Configures UTF-8 and VT output on Windows consoles; no-op on POSIX.
pub fn initConsole() void {
    if (!is_windows) return;
    _ = Win32.SetConsoleOutputCP(65001);
    _ = Win32.SetConsoleCP(65001);
    for ([_]windows.HANDLE{ Io.File.stdout().handle, Io.File.stderr().handle }) |h| {
        var mode: windows.DWORD = 0;
        if (Win32.GetConsoleMode(h, &mode) != .FALSE) {
            _ = Win32.SetConsoleMode(h, mode | Win32.ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

/// On Linux uses kernel syscalls directly (`posix.termios` is the 44-byte kernel struct, avoiding
/// glibc's 60-byte `termios` overrun in `ReleaseSafe`).
fn getAttr(fd: posix.fd_t) !posix.termios {
    if (builtin.os.tag != .linux) return posix.tcgetattr(fd);
    var t: posix.termios = undefined;
    return switch (linux.errno(linux.tcgetattr(fd, &t))) {
        .SUCCESS => t,
        .NOTTY => error.NotATerminal,
        else => error.Unexpected,
    };
}

fn setAttr(fd: posix.fd_t, when: posix.TCSA, t: posix.termios) !void {
    if (builtin.os.tag != .linux) return posix.tcsetattr(fd, when, t);
    return switch (linux.errno(linux.tcsetattr(fd, when, &t))) {
        .SUCCESS => {},
        .NOTTY => error.NotATerminal,
        else => error.Unexpected,
    };
}

pub const Raw = if (is_windows) struct {
    handle: Io.File.Handle,
    saved_in: windows.DWORD,
    out_handle: ?windows.HANDLE = null,
    saved_out: windows.DWORD = 0,

    pub fn enter(handle: Io.File.Handle) !Raw {
        var saved_in: windows.DWORD = 0;
        if (Win32.GetConsoleMode(handle, &saved_in) == .FALSE) return error.NotATerminal;
        _ = Win32.FlushConsoleInputBuffer(handle);
        const raw_in = (saved_in & ~(Win32.ENABLE_LINE_INPUT | Win32.ENABLE_ECHO_INPUT | Win32.ENABLE_PROCESSED_INPUT)) |
            Win32.ENABLE_VIRTUAL_TERMINAL_INPUT;
        if (Win32.SetConsoleMode(handle, raw_in) == .FALSE) return error.Unexpected;

        var out_handle: ?windows.HANDLE = null;
        var saved_out: windows.DWORD = 0;
        const out_h = Io.File.stdout().handle;
        if (Win32.GetConsoleMode(out_h, &saved_out) != .FALSE) {
            if (Win32.SetConsoleMode(out_h, saved_out | Win32.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != .FALSE) {
                out_handle = out_h;
            }
        }
        return .{
            .handle = handle,
            .saved_in = saved_in,
            .out_handle = out_handle,
            .saved_out = saved_out,
        };
    }

    pub fn noEcho(handle: Io.File.Handle) !Raw {
        var saved_in: windows.DWORD = 0;
        if (Win32.GetConsoleMode(handle, &saved_in) == .FALSE) return error.NotATerminal;
        if (Win32.SetConsoleMode(handle, saved_in & ~Win32.ENABLE_ECHO_INPUT) == .FALSE) return error.Unexpected;
        return .{ .handle = handle, .saved_in = saved_in };
    }

    pub fn restore(r: Raw) void {
        _ = Win32.SetConsoleMode(r.handle, r.saved_in);
        if (r.out_handle) |oh| _ = Win32.SetConsoleMode(oh, r.saved_out);
    }
} else struct {
    fd: posix.fd_t,
    saved: posix.termios,

    pub fn enter(fd: posix.fd_t) !Raw {
        const saved = try getAttr(fd);
        var raw = saved;
        raw.iflag.IGNBRK = false;
        raw.iflag.BRKINT = false;
        raw.iflag.PARMRK = false;
        raw.iflag.ISTRIP = false;
        raw.iflag.INLCR = false;
        raw.iflag.IGNCR = false;
        raw.iflag.ICRNL = false;
        raw.iflag.IXON = false;
        raw.oflag.OPOST = false;
        raw.lflag.ECHO = false;
        raw.lflag.ECHONL = false;
        raw.lflag.ICANON = false;
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.cflag.CSIZE = .CS8;
        raw.cflag.PARENB = false;
        raw.cc[@backingInt(posix.V.MIN)] = 1;
        raw.cc[@backingInt(posix.V.TIME)] = 0;
        try setAttr(fd, .FLUSH, raw);
        return .{ .fd = fd, .saved = saved };
    }

    pub fn noEcho(fd: posix.fd_t) !Raw {
        const saved = try getAttr(fd);
        var t = saved;
        t.lflag.ECHO = false;
        try setAttr(fd, .NOW, t);
        return .{ .fd = fd, .saved = saved };
    }

    pub fn restore(r: Raw) void {
        setAttr(r.fd, .NOW, r.saved) catch {};
    }
};

/// Reads a single password line from stdin (disabling terminal echo when stdin is a TTY).
pub fn readPassword(arena: Allocator, io: Io, err_w: *Io.Writer, prompt: []const u8) ![]const u8 {
    const stdin = Io.File.stdin();
    const is_tty = stdin.isTty(io) catch false;
    var saved: ?Raw = null;
    if (is_tty) {
        try err_w.writeAll(prompt);
        try err_w.flush();
        saved = Raw.noEcho(stdin.handle) catch null;
    }
    defer if (saved) |s| {
        s.restore();
        err_w.writeByte('\n') catch {};
        err_w.flush() catch {};
    };

    var rbuf: [256]u8 = undefined;
    var r = stdin.readerStreaming(io, &rbuf);
    var line: std.ArrayList(u8) = .empty;
    while (line.items.len < 256) {
        const byte = r.interface.takeByte() catch |err| switch (err) {
            error.EndOfStream => break,
            else => return r.err orelse err,
        };
        if (byte == '\n') break;
        if (byte != '\r') try line.append(arena, byte);
    }
    return line.items;
}

/// Returns `{ cols, rows }` of the attached terminal, falling back to `80x24`.
pub fn size() [2]u16 {
    if (is_windows) {
        var info: Win32.CONSOLE_SCREEN_BUFFER_INFO = undefined;
        if (Win32.GetConsoleScreenBufferInfo(Io.File.stdout().handle, &info) != .FALSE) {
            const cols = @as(i32, info.srWindow.Right) - @as(i32, info.srWindow.Left) + 1;
            const rows = @as(i32, info.srWindow.Bottom) - @as(i32, info.srWindow.Top) + 1;
            if (cols > 0 and rows > 0) return .{ @intCast(cols), @intCast(rows) };
        }
        return .{ 80, 24 };
    }
    var ws: posix.winsize = .{ .row = 0, .col = 0, .xpixel = 0, .ypixel = 0 };
    const ok = if (builtin.os.tag == .linux)
        linux.errno(linux.ioctl(0, linux.T.IOCGWINSZ, @intFromPtr(&ws))) == .SUCCESS
    else
        std.c.ioctl(0, posix.T.IOCGWINSZ, @intFromPtr(&ws)) == 0;
    if (ok and ws.col != 0 and ws.row != 0) return .{ ws.col, ws.row };
    return .{ 80, 24 };
}

/// SSH-style escape sequence state machine (`~.` to detach, `~~` for literal `~`, `~?` for help).
pub const EscapeFilter = struct {
    escape: ?u8 = '~',
    at_line_start: bool = true,
    pending_escape: bool = false,

    pub const Event = enum {
        none,
        detach,
        help,
    };

    pub fn feed(f: *EscapeFilter, input: []const u8, out: *std.ArrayList(u8), gpa: Allocator) Allocator.Error!Event {
        const esc = f.escape orelse {
            try out.appendSlice(gpa, input);
            return .none;
        };
        for (input) |c| {
            if (f.pending_escape) {
                f.pending_escape = false;
                if (c == '.') return .detach;
                if (c == '?') {
                    f.at_line_start = false;
                    return .help;
                }
                if (c == esc) {
                    try out.append(gpa, esc);
                    f.at_line_start = false;
                    continue;
                }
                try out.append(gpa, esc);
                try out.append(gpa, c);
                f.at_line_start = (c == '\r' or c == '\n');
                continue;
            }
            if (f.at_line_start and c == esc) {
                f.pending_escape = true;
                continue;
            }
            try out.append(gpa, c);
            f.at_line_start = (c == '\r' or c == '\n');
        }
        return .none;
    }
};

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "EscapeFilter handles ~., ~~, ~?, mid-line ~., split reads, and disabled mode" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);

    // Line-start ~. triggers detach
    var f1: EscapeFilter = .{};
    try testing.expectEqual(EscapeFilter.Event.detach, try f1.feed("~.", &out, testing.allocator));
    try testing.expectEqual(@as(usize, 0), out.items.len);

    // Split across chunks
    out.clearRetainingCapacity();
    var f2: EscapeFilter = .{};
    try testing.expectEqual(EscapeFilter.Event.none, try f2.feed("cmd\r~", &out, testing.allocator));
    try testing.expectEqualStrings("cmd\r", out.items);
    out.clearRetainingCapacity();
    try testing.expectEqual(EscapeFilter.Event.detach, try f2.feed(".", &out, testing.allocator));

    // Mid-line a~. passes straight through; ~~ collapses to ~; ~x forwards ~x; ~? yields help
    out.clearRetainingCapacity();
    var f3: EscapeFilter = .{};
    try testing.expectEqual(EscapeFilter.Event.none, try f3.feed("a~.\n~~\r~x\n", &out, testing.allocator));
    try testing.expectEqualStrings("a~.\n~\r~x\n", out.items);
    try testing.expectEqual(EscapeFilter.Event.help, try f3.feed("~?", &out, testing.allocator));

    // Disabled escape passes everything verbatim
    out.clearRetainingCapacity();
    var f4: EscapeFilter = .{ .escape = null };
    try testing.expectEqual(EscapeFilter.Event.none, try f4.feed("~.", &out, testing.allocator));
    try testing.expectEqualStrings("~.", out.items);
}

test "size returns non-zero terminal dimensions" {
    const s = size();
    try testing.expect(s[0] > 0 and s[1] > 0);
}
