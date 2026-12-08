// SPDX-License-Identifier: Apache-2.0
//! Pure protobuf codec for ToDesk remote terminal PTY packets (`proto::CmdPacket`, spec §11.2).
//! Verified enum names and outer `CmdPacket` wrapper tags (`5:payload, 6:pty_session_payload,
//! 7:pty_stream_payload`) from ToDesk 5.5.0.0. Zero I/O; never logs PTY stream payloads.
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");
const local = @import("local.zig");

pub const conn_type_cmd: u32 = 0x801;

/// Relay & Licode ticket returned in `LocalCenterMessageNotify` (`msg_id=36`) for `ConnIdReq(0x801)`.
/// Secret fields (`cer`, `licode_room`) must never be logged.
pub const CmdConnTicket = struct {
    relay_host: []const u8 = "",
    relay_port: u16 = 0,
    cer: []const u8 = "",
    target_id: []const u8 = "",
    connect_id: []const u8 = "",
    ec_address: []const u8 = "",
    licode_room: []const u8 = "",
    licode_fingerprint: []const u8 = "",
};

/// Encodes `LocalClientToServer` field 2 (`ConnIdReq { 1: 0x801, 2: dest_id }`) for remote terminal.
pub fn encodeCmdConnIdReq(gpa: Allocator, dest_id: []const u8) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    try inner.int(1, conn_type_cmd);
    try inner.bytes(2, dest_id);
    return local.encodeOuterBytes(gpa, local.client_field.conn_req, inner.buf.items);
}

/// Decodes `LocalServerToClient` field 26 (`msg_id=36`) response to `ConnIdReq(0x801)`.
pub fn parseCmdConnRes(arena: Allocator, frame: []const u8) !CmdConnTicket {
    if (local.parseErrorResp(frame)) |err_resp| {
        if (err_resp.code == local.center_code.not_signed_in) return error.NotSignedIn;
        return error.RemoteError;
    }
    const notify = local.parseCenterNotify(frame) orelse return error.UnexpectedResponse;
    if (notify.msg_id != local.center_msg.cmd_conn_res or notify.payload.len == 0) {
        return error.UnexpectedResponse;
    }
    if (!wire.valid(notify.payload)) return error.InvalidWire;

    var ticket: CmdConnTicket = .{};
    var it: wire.Iterator = .init(notify.payload);
    while (it.next() catch return error.InvalidWire) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                ticket.relay_host = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .varint and f.value.varint <= std.math.maxInt(u16)) {
                ticket.relay_port = @intCast(f.value.varint);
            },
            3 => if (f.value == .bytes) {
                ticket.cer = try arena.dupe(u8, f.value.bytes);
            },
            5 => if (f.value == .bytes) {
                ticket.target_id = try arena.dupe(u8, f.value.bytes);
            },
            16 => if (f.value == .bytes) {
                ticket.connect_id = try arena.dupe(u8, f.value.bytes);
            },
            23 => if (f.value == .bytes and wire.valid(f.value.bytes)) {
                var lc: wire.Iterator = .init(f.value.bytes);
                while (lc.next() catch null) |lf| {
                    if (lf.value != .bytes) continue;
                    switch (lf.number) {
                        1 => ticket.ec_address = try arena.dupe(u8, lf.value.bytes),
                        2 => ticket.licode_room = try arena.dupe(u8, lf.value.bytes),
                        3 => ticket.licode_fingerprint = try arena.dupe(u8, lf.value.bytes),
                        else => {},
                    }
                }
            },
            else => {},
        }
    }
    return ticket;
}

/// Builds a synthetic `LocalCenterMessageNotify` (`msg_id=36`) ticket for Fake-IPC E2E tests.
pub fn encodeTestCmdConnRes(
    gpa: Allocator,
    relay_host: []const u8,
    relay_port: u16,
    cer: []const u8,
    target_id: []const u8,
) Allocator.Error![]u8 {
    var payload: wire.Builder = .init(gpa);
    defer payload.deinit();
    try payload.bytes(1, relay_host);
    try payload.int(2, relay_port);
    try payload.bytes(3, cer);
    try payload.bytes(5, target_id);

    var notify: wire.Builder = .init(gpa);
    defer notify.deinit();
    try notify.int(1, local.center_msg.cmd_conn_res);
    try notify.bytes(3, payload.buf.items);
    return local.encodeOuterBytes(gpa, local.server_field.center_notify, notify.buf.items);
}

pub const peer_field = struct {
    pub const c2h_auth_request: u32 = 4;
    pub const c2h_cmd_event: u32 = 27;

    pub const h2c_auth_result: u32 = 4;
    pub const h2c_text_event: u32 = 19;
    pub const h2c_cmd_event: u32 = 27;
};

pub const AuthStatus = enum(u32) {
    ok = 0,
    access_denied = 1,
    access_denied_2 = 2,
    invalid_password = 3,
    version_mismatch = 4,
    _,
};

pub const AuthRequest = struct {
    relay_fd: u64 = 0,
    client_version: []const u8 = "5.5.0.0",
    client_device_id: []const u8 = "",
    password: []const u8 = "",
    auth_flag: u32 = 1,
    client_os: u32 = 3,
};

pub const AuthResult = struct {
    status: AuthStatus = .ok,
    host_version: []const u8 = "",
    host_info: []const u8 = "",
    host_name: []const u8 = "",
    host_os: u32 = 0,
    session_key: []const u8 = "",
    support_ai_term: bool = false,
    support_raw_terminal: bool = false,
};

pub const TextEvent = struct {
    text: []const u8 = "",
    extra: []const u8 = "",
    flag: u64 = 0,
};

pub const CmdPacketPayload = struct {
    kind: u32 = 0,
    data: []const u8 = "",
};

pub const HostToClient = struct {
    auth_result: ?AuthResult = null,
    text_event: ?TextEvent = null,
    cmd_packet: ?CmdPacket = null,
};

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
    text: []const u8 = "",
    seq: u64 = 0,
    flag: bool = false,
    payload: ?CmdPacketPayload = null,
    pty_session: ?CmdPtySessionPayload = null,
    pty_stream: ?CmdPtyStreamPayload = null,
};

pub const packet_type_text: u32 = 0;
pub const packet_type_command: u32 = 1;
pub const packet_type_payload: u32 = 2;
pub const packet_type_pty_session: u32 = 6;
pub const packet_type_pty_stream: u32 = 7;

/// Encodes `ClientToHost { 4 (auth_request): AuthRequest }`. Never logs `password`.
pub fn encodeClientAuthRequest(gpa: Allocator, req: AuthRequest) Allocator.Error![]u8 {
    var ar: wire.Builder = .init(gpa);
    defer ar.deinit();

    const fd_be: u32 = @byteSwap(@as(u32, @truncate(req.relay_fd)));
    if (fd_be != 0) try ar.int(1, fd_be);
    if (req.client_version.len != 0) try ar.bytes(2, req.client_version);
    if (req.client_device_id.len != 0) try ar.bytes(3, req.client_device_id);
    if (req.password.len != 0) try ar.bytes(4, req.password);
    if (req.auth_flag != 0) try ar.int(6, req.auth_flag);
    if (req.client_os != 0) try ar.int(9, req.client_os);

    var c2h: wire.Builder = .init(gpa);
    errdefer c2h.deinit();
    try c2h.bytes(peer_field.c2h_auth_request, ar.buf.items);
    return c2h.toOwned();
}

/// Encodes `ClientToHost { 27 (cmd_event): CmdPacket { 2: cmd_text, 4: flag } }`.
/// Omits field `1` when `packet_type_text == 0` (proto3 canonical encoding).
pub fn encodeClientCmdText(gpa: Allocator, cmd_text: []const u8, flag: bool) Allocator.Error![]u8 {
    var pkt: wire.Builder = .init(gpa);
    defer pkt.deinit();
    if (cmd_text.len != 0) try pkt.bytes(2, cmd_text);
    if (flag) try pkt.int(4, 1);

    var c2h: wire.Builder = .init(gpa);
    errdefer c2h.deinit();
    try c2h.bytes(peer_field.c2h_cmd_event, pkt.buf.items);
    return c2h.toOwned();
}

/// Encodes `ClientToHost { 27 (cmd_event): CmdPacket { 1: 1, 3: cmd_code, 4: flag } }`.
pub fn encodeClientCmdCommand(gpa: Allocator, cmd_code: u32, flag: bool) Allocator.Error![]u8 {
    var pkt: wire.Builder = .init(gpa);
    defer pkt.deinit();
    try pkt.int(1, packet_type_command);
    if (cmd_code != 0) try pkt.int(3, cmd_code);
    if (flag) try pkt.int(4, 1);

    var c2h: wire.Builder = .init(gpa);
    errdefer c2h.deinit();
    try c2h.bytes(peer_field.c2h_cmd_event, pkt.buf.items);
    return c2h.toOwned();
}

/// Encodes `ClientToHost { 27 (cmd_event): CmdPacket { 1: 2, 5: CmdPacketPayload { 1: kind, 2: data } } }`.
pub fn encodeClientCmdPayload(gpa: Allocator, kind: u32, data: []const u8) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    if (kind != 0) try inner.int(1, kind);
    if (data.len != 0) try inner.bytes(2, data);

    var pkt: wire.Builder = .init(gpa);
    defer pkt.deinit();
    try pkt.int(1, packet_type_payload);
    try pkt.bytes(5, inner.buf.items);

    var c2h: wire.Builder = .init(gpa);
    errdefer c2h.deinit();
    try c2h.bytes(peer_field.c2h_cmd_event, pkt.buf.items);
    return c2h.toOwned();
}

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
    if (seq != 0) try pkt.int(3, seq);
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
    if (seq != 0) try pkt.int(3, seq);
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

fn parseCmdPacketPayload(arena: Allocator, bytes: []const u8) !CmdPacketPayload {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: CmdPacketPayload = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.kind = @truncate(f.value.varint);
            },
            2 => if (f.value == .bytes) {
                out.data = try arena.dupe(u8, f.value.bytes);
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
            2 => if (f.value == .bytes) {
                out.text = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .varint) {
                out.seq = f.value.varint;
            },
            4 => if (f.value == .varint) {
                out.flag = f.value.varint != 0;
            },
            5 => if (f.value == .bytes) {
                out.payload = try parseCmdPacketPayload(arena, f.value.bytes);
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

fn parseAuthResult(arena: Allocator, bytes: []const u8) !AuthResult {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: AuthResult = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.status = @fromBackingInt(@intCast(@as(u32, @truncate(f.value.varint))));
            },
            3 => if (f.value == .bytes) {
                out.host_name = try arena.dupe(u8, f.value.bytes);
            },
            4 => if (f.value == .bytes) {
                out.host_version = try arena.dupe(u8, f.value.bytes);
            },
            5 => if (f.value == .bytes) {
                out.host_info = try arena.dupe(u8, f.value.bytes);
            },
            6 => if (f.value == .varint) {
                out.host_os = @truncate(f.value.varint);
            },
            11 => if (f.value == .bytes and wire.valid(f.value.bytes)) {
                // PeerHandshakeInfo capability entries: nested messages with { 1: cap_id, 2: bool }.
                var p: wire.Iterator = .init(f.value.bytes);
                while (p.next() catch null) |pf| {
                    if (pf.value != .bytes or !wire.valid(pf.value.bytes)) continue;
                    const cap_id = wire.uint(pf.value.bytes, 1) orelse continue;
                    const cap_val = (wire.uint(pf.value.bytes, 2) orelse 0) != 0;
                    if (cap_id == 0x74) out.support_ai_term = cap_val;
                    if (cap_id == 0x7b) out.support_raw_terminal = cap_val;
                }
            },
            12 => if (f.value == .bytes) {
                out.session_key = try arena.dupe(u8, f.value.bytes);
            },
            else => {},
        }
    }
    return out;
}

fn parseTextEvent(arena: Allocator, bytes: []const u8) !TextEvent {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: TextEvent = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            1 => if (f.value == .bytes) {
                out.text = try arena.dupe(u8, f.value.bytes);
            },
            2 => if (f.value == .bytes) {
                out.extra = try arena.dupe(u8, f.value.bytes);
            },
            3 => if (f.value == .varint) {
                out.flag = f.value.varint;
            },
            else => {},
        }
    }
    return out;
}

pub fn parseHostToClient(arena: Allocator, bytes: []const u8) !HostToClient {
    if (!wire.valid(bytes)) return error.InvalidWire;
    var out: HostToClient = .{};
    var it: wire.Iterator = .init(bytes);
    while (try it.next()) |f| {
        switch (f.number) {
            peer_field.h2c_auth_result => if (f.value == .bytes) {
                out.auth_result = try parseAuthResult(arena, f.value.bytes);
            },
            peer_field.h2c_text_event => if (f.value == .bytes) {
                out.text_event = try parseTextEvent(arena, f.value.bytes);
            },
            peer_field.h2c_cmd_event => if (f.value == .bytes) {
                out.cmd_packet = try parsePacket(arena, f.value.bytes);
            },
            else => {},
        }
    }
    return out;
}

/// Builds a synthetic `HostToClient { 4: AuthResult }` for tests.
pub fn encodeTestHostAuthResult(
    gpa: Allocator,
    status: AuthStatus,
    host_os: u32,
    host_name: []const u8,
    host_version: []const u8,
    session_key: []const u8,
) Allocator.Error![]u8 {
    var ar: wire.Builder = .init(gpa);
    defer ar.deinit();
    try ar.int(1, @backingInt(status));
    if (host_name.len != 0) try ar.bytes(3, host_name);
    if (host_version.len != 0) try ar.bytes(4, host_version);
    if (host_os != 0) try ar.int(6, host_os);
    if (session_key.len != 0) try ar.bytes(12, session_key);

    var h2c: wire.Builder = .init(gpa);
    errdefer h2c.deinit();
    try h2c.bytes(peer_field.h2c_auth_result, ar.buf.items);
    return h2c.toOwned();
}

/// Builds a synthetic `HostToClient { 27: CmdPacket { 1: 0, 2: text } }` for tests.
pub fn encodeTestHostCmdText(gpa: Allocator, text: []const u8) Allocator.Error![]u8 {
    var pkt: wire.Builder = .init(gpa);
    defer pkt.deinit();
    try pkt.int(1, packet_type_text);
    if (text.len != 0) try pkt.bytes(2, text);

    var h2c: wire.Builder = .init(gpa);
    errdefer h2c.deinit();
    try h2c.bytes(peer_field.h2c_cmd_event, pkt.buf.items);
    return h2c.toOwned();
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

test "encodeCmdConnIdReq and parseCmdConnRes round-trip ConnIdReq(0x801) and msg_id=36 tickets" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const req = try encodeCmdConnIdReq(testing.allocator, "123456789");
    defer testing.allocator.free(req);
    const inner = wire.blob(req, local.client_field.conn_req) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u64, conn_type_cmd), wire.uint(inner, 1));
    try testing.expectEqualStrings("123456789", wire.blob(inner, 2).?);

    const resp = try encodeTestCmdConnRes(testing.allocator, "127.0.0.1", 443, "cer-secret-blob", "123456789");
    defer testing.allocator.free(resp);

    const ticket = try parseCmdConnRes(arena, resp);
    try testing.expectEqualStrings("127.0.0.1", ticket.relay_host);
    try testing.expectEqual(@as(u16, 443), ticket.relay_port);
    try testing.expectEqualStrings("cer-secret-blob", ticket.cer);
    try testing.expectEqualStrings("123456789", ticket.target_id);
}

test "encodeClientAuthRequest, encodeClientCmdText, and parseHostToClient round-trip" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const auth_c2h = try encodeClientAuthRequest(testing.allocator, .{
        .relay_fd = 1,
        .client_device_id = "111222333",
        .password = "pw-test",
    });
    defer testing.allocator.free(auth_c2h);
    const auth_inner = wire.blob(auth_c2h, peer_field.c2h_auth_request) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(?u64, 0x01000000), wire.uint(auth_inner, 1));
    try testing.expectEqualStrings("111222333", wire.blob(auth_inner, 3).?);
    try testing.expectEqualStrings("pw-test", wire.blob(auth_inner, 4).?);

    const cmd_c2h = try encodeClientCmdText(testing.allocator, "whoami\r\n", true);
    defer testing.allocator.free(cmd_c2h);
    const cmd_inner = wire.blob(cmd_c2h, peer_field.c2h_cmd_event) orelse return error.TestUnexpectedResult;
    const cmd_parsed = try parsePacket(arena, cmd_inner);
    try testing.expectEqual(packet_type_text, cmd_parsed.packet_type);
    try testing.expectEqualStrings("whoami\r\n", cmd_parsed.text);
    try testing.expect(cmd_parsed.flag);

    const cmd_ctrl_c2h = try encodeClientCmdCommand(testing.allocator, 3, true);
    defer testing.allocator.free(cmd_ctrl_c2h);
    const cmd_ctrl_inner = wire.blob(cmd_ctrl_c2h, peer_field.c2h_cmd_event) orelse return error.TestUnexpectedResult;
    const cmd_ctrl_parsed = try parsePacket(arena, cmd_ctrl_inner);
    try testing.expectEqual(packet_type_command, cmd_ctrl_parsed.packet_type);
    try testing.expectEqual(@as(u64, 3), cmd_ctrl_parsed.seq);
    try testing.expect(cmd_ctrl_parsed.flag);

    const h2c_auth_bytes = try encodeTestHostAuthResult(testing.allocator, .ok, 1, "fake-host", "5.5.0.0", "sess-k");
    defer testing.allocator.free(h2c_auth_bytes);
    const h2c_auth = try parseHostToClient(arena, h2c_auth_bytes);
    const ar = h2c_auth.auth_result orelse return error.TestUnexpectedResult;
    try testing.expectEqual(AuthStatus.ok, ar.status);
    try testing.expectEqual(@as(u32, 1), ar.host_os);
    try testing.expectEqualStrings("fake-host", ar.host_name);
    try testing.expectEqualStrings("5.5.0.0", ar.host_version);
    try testing.expectEqualStrings("sess-k", ar.session_key);

    const h2c_cmd_bytes = try encodeTestHostCmdText(testing.allocator, "desktop\\user\r\n");
    defer testing.allocator.free(h2c_cmd_bytes);
    const h2c_cmd = try parseHostToClient(arena, h2c_cmd_bytes);
    const cp = h2c_cmd.cmd_packet orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("desktop\\user\r\n", cp.text);
}
