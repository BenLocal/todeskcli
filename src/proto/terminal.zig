// SPDX-License-Identifier: Apache-2.0
//! Pure protobuf codec for ToDesk remote terminal PTY packets (`proto::CmdPacket`, spec §11.2).
//! Verified enum names and outer `CmdPacket` wrapper tags (`5:payload, 6:pty_session_payload,
//! 7:pty_stream_payload`) from ToDesk 5.5.0.0. Zero I/O; never logs PTY stream payloads.
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");

pub const PtySessionAction = enum(u32) {
    unspecified = 0,
    list = 1,
    new = 2,
    attach = 3,
    detach = 4,
    destroy = 5,
    destroy_all = 6,
    rename = 7,
    screen_snapshot = 8,
    scrollback_chunk = 9,
    sync_complete = 10,
    _,
};

pub const PtyShellType = enum(u32) {
    unspecified = 0,
    auto = 1,
    cmd = 2,
    powershell = 3,
    wsl = 4,
    git_bash = 5,
    _,

    pub fn parse(s: []const u8) ?PtyShellType {
        if (std.ascii.eqlIgnoreCase(s, "auto")) return .auto;
        if (std.ascii.eqlIgnoreCase(s, "cmd")) return .cmd;
        if (std.ascii.eqlIgnoreCase(s, "powershell") or std.ascii.eqlIgnoreCase(s, "pwsh")) return .powershell;
        if (std.ascii.eqlIgnoreCase(s, "wsl")) return .wsl;
        if (std.ascii.eqlIgnoreCase(s, "git_bash") or std.ascii.eqlIgnoreCase(s, "git-bash")) return .git_bash;
        return null;
    }

    pub fn name(s: PtyShellType) []const u8 {
        return switch (s) {
            .unspecified => "unspecified",
            .auto => "auto",
            .cmd => "cmd",
            .powershell => "powershell",
            .wsl => "wsl",
            .git_bash => "git_bash",
            _ => "unknown",
        };
    }
};

pub const CmdPtySessionInfo = struct {
    session_id: []const u8 = "",
    name: []const u8 = "",
    shell: PtyShellType = .unspecified,
    cols: u32 = 0,
    rows: u32 = 0,
    running: bool = false,
};

pub const CmdPtySessionPayload = struct {
    action: PtySessionAction = .unspecified,
    session_id: []const u8 = "",
    cols: u32 = 0,
    rows: u32 = 0,
    shell: PtyShellType = .unspecified,
    sessions: []const CmdPtySessionInfo = &.{},
};

pub const CmdPtyStreamPayload = struct {
    session_id: []const u8 = "",
    data: []const u8 = "",
    exit_code: ?i32 = null,
};

pub const CmdPacket = struct {
    packet_type: u32 = 0,
    seq: u64 = 0,
    pty_session: ?CmdPtySessionPayload = null,
    pty_stream: ?CmdPtyStreamPayload = null,
};

pub const packet_type_pty_session: u32 = 6;
pub const packet_type_pty_stream: u32 = 7;

fn encodeSessionInfo(gpa: Allocator, info: CmdPtySessionInfo) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    if (info.session_id.len != 0) try b.bytes(1, info.session_id);
    if (info.name.len != 0) try b.bytes(2, info.name);
    if (@backingInt(info.shell) != 0) try b.int(3, @backingInt(info.shell));
    if (info.cols != 0) try b.int(4, info.cols);
    if (info.rows != 0) try b.int(5, info.rows);
    if (info.running) try b.int(6, 1);
    return b.toOwned();
}

pub fn encodeSessionPacket(gpa: Allocator, seq: u64, payload: CmdPtySessionPayload) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (@backingInt(payload.action) != 0) try inner.int(1, @backingInt(payload.action));
    if (payload.session_id.len != 0) try inner.bytes(2, payload.session_id);
    if (payload.cols != 0) try inner.int(3, payload.cols);
    if (payload.rows != 0) try inner.int(4, payload.rows);
    if (@backingInt(payload.shell) != 0) try inner.int(5, @backingInt(payload.shell));
    for (payload.sessions) |s| {
        const s_bytes = try encodeSessionInfo(gpa, s);
        defer gpa.free(s_bytes);
        try inner.bytes(6, s_bytes);
    }

    var pkt: wire.Builder = .init(gpa);
    errdefer pkt.deinit();
    try pkt.int(1, packet_type_pty_session);
    if (seq != 0) try pkt.int(2, seq);
    try pkt.bytes(6, inner.buf.items);
    return pkt.toOwned();
}

pub fn encodeStreamPacket(gpa: Allocator, seq: u64, payload: CmdPtyStreamPayload) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (payload.session_id.len != 0) try inner.bytes(1, payload.session_id);
    if (payload.data.len != 0) try inner.bytes(2, payload.data);
    if (payload.exit_code) |ec| try inner.int(3, @bitCast(@as(i64, ec)));

    var pkt: wire.Builder = .init(gpa);
    errdefer pkt.deinit();
    try pkt.int(1, packet_type_pty_stream);
    if (seq != 0) try pkt.int(2, seq);
    try pkt.bytes(7, inner.buf.items);
    return pkt.toOwned();
}

fn parseSessionInfo(arena: Allocator, bytes: []const u8) !CmdPtySessionInfo {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: CmdPtySessionInfo = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                out.session_id = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .bytes) {
                out.name = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .varint) {
                out.shell = @fromBackingInt(@intCast(@as(u32, @truncate(f.value.varint))));
            },
            4 => if (f.value == .varint) {
                out.cols = @truncate(f.value.varint);
            },
            5 => if (f.value == .varint) {
                out.rows = @truncate(f.value.varint);
            },
            6 => if (f.value == .varint) {
                out.running = f.value.varint != 0;
            },
            else => {},
        }
    }
    return out;
}

fn parseSessionPayload(arena: Allocator, bytes: []const u8) !CmdPtySessionPayload {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: CmdPtySessionPayload = .{};
    var sessions: std.ArrayList(CmdPtySessionInfo) = .empty;
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.action = @fromBackingInt(@intCast(@as(u32, @truncate(f.value.varint))));
            },
            2 => if (f.value == .bytes) {
                out.session_id = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .varint) {
                out.cols = @truncate(f.value.varint);
            },
            4 => if (f.value == .varint) {
                out.rows = @truncate(f.value.varint);
            },
            5 => if (f.value == .varint) {
                out.shell = @fromBackingInt(@intCast(@as(u32, @truncate(f.value.varint))));
            },
            6 => if (f.value == .bytes) {
                try sessions.append(arena, try parseSessionInfo(arena, f.value.bytes));
            },
            else => {},
        }
    }
    out.sessions = sessions.items;
    return out;
}

fn parseStreamPayload(arena: Allocator, bytes: []const u8) !CmdPtyStreamPayload {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: CmdPtyStreamPayload = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                out.session_id = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .bytes) {
                out.data = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .varint) {
                out.exit_code = @truncate(@as(i64, @bitCast(f.value.varint)));
            },
            else => {},
        }
    }
    return out;
}

pub fn parsePacket(arena: Allocator, bytes: []const u8) !CmdPacket {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: CmdPacket = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.packet_type = @truncate(f.value.varint);
            },
            2 => if (f.value == .varint) {
                out.seq = f.value.varint;
            },
            6 => if (f.value == .bytes) {
                out.pty_session = try parseSessionPayload(arena, f.value.bytes);
            },
            7 => if (f.value == .bytes) {
                out.pty_stream = try parseStreamPayload(arena, f.value.bytes);
            },
            else => {},
        }
    }
    return out;
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "PtyShellType parses supported names and rejects unknown values" {
    try testing.expectEqual(PtyShellType.auto, PtyShellType.parse("auto").?);
    try testing.expectEqual(PtyShellType.powershell, PtyShellType.parse("PowerShell").?);
    try testing.expectEqual(PtyShellType.powershell, PtyShellType.parse("pwsh").?);
    try testing.expectEqual(PtyShellType.git_bash, PtyShellType.parse("git-bash").?);
    try testing.expectEqualStrings("git_bash", PtyShellType.git_bash.name());
    try testing.expect(PtyShellType.parse("fish") == null);
}

test "encodeSessionPacket and parsePacket round-trip session actions and info lists" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkt_bytes = try encodeSessionPacket(testing.allocator, 42, .{
        .action = .list,
        .session_id = "s-1",
        .cols = 120,
        .rows = 40,
        .shell = .wsl,
        .sessions = &.{
            .{ .session_id = "s-1", .name = "zsh", .shell = .auto, .cols = 120, .rows = 40, .running = true },
        },
    });
    defer testing.allocator.free(pkt_bytes);

    const decoded = try parsePacket(arena, pkt_bytes);
    try testing.expectEqual(packet_type_pty_session, decoded.packet_type);
    try testing.expectEqual(@as(u64, 42), decoded.seq);
    const sess = decoded.pty_session orelse return error.TestUnexpectedResult;
    try testing.expectEqual(PtySessionAction.list, sess.action);
    try testing.expectEqualStrings("s-1", sess.session_id);
    try testing.expectEqual(@as(u32, 120), sess.cols);
    try testing.expectEqual(@as(u32, 40), sess.rows);
    try testing.expectEqual(PtyShellType.wsl, sess.shell);
    try testing.expectEqual(@as(usize, 1), sess.sessions.len);
    try testing.expectEqualStrings("zsh", sess.sessions[0].name);
    try testing.expect(sess.sessions[0].running);
}

test "encodeStreamPacket and parsePacket round-trip PTY stream data and exit code" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkt_bytes = try encodeStreamPacket(testing.allocator, 9, .{
        .session_id = "s-1",
        .data = "ls -la\r",
        .exit_code = 0,
    });
    defer testing.allocator.free(pkt_bytes);

    const decoded = try parsePacket(arena, pkt_bytes);
    try testing.expectEqual(packet_type_pty_stream, decoded.packet_type);
    try testing.expectEqual(@as(u64, 9), decoded.seq);
    const stream = decoded.pty_stream orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("s-1", stream.session_id);
    try testing.expectEqualStrings("ls -la\r", stream.data);
    try testing.expectEqual(@as(?i32, 0), stream.exit_code);
}
