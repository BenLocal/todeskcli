// SPDX-License-Identifier: Apache-2.0
//! local_proto outer framing and handshake/error inspection (spec §5).
//! Verified outer field numbers from ToDesk 5.2.4.0 / 5.5.0.0 live capture & disassembly.
const std = @import("std");
const Allocator = std.mem.Allocator;
const wire = @import("../wire.zig");

/// Verified `local_proto.LocalClientToServer` outer field numbers (spec §5.4).
pub const client_field = struct {
    pub const auth_req: u32 = 1;
    pub const conn_req: u32 = 2;
    pub const heartbeat: u32 = 5;
    pub const get_same_account_device_detail: u32 = 124;
    pub const get_device_list: u32 = 153;
    pub const port_mapping_connect: u32 = 170;
    pub const port_mapping_rule_list: u32 = 171;
    pub const mutate_port_mapping_rule: u32 = 172;
};

/// Verified `local_proto.LocalServerToClient` outer field numbers (spec §5.4).
pub const server_field = struct {
    pub const auth_rsp: u32 = 1;
    pub const heartbeat: u32 = 5;
    pub const center_conn_status: u32 = 6;
    pub const sync_push: u32 = 10;
    pub const center_notify: u32 = 26;
    pub const abtest_push: u32 = 31;
    pub const httpdns_push: u32 = 89;
};

/// Verified `LocalCenterMessageNotify.msg_id` values.
pub const center_msg = struct {
    pub const cmd_conn_res: u64 = 36;
    pub const device_detail_resp: u64 = 84;
    pub const get_device_list: u64 = 175; // 0xaf (live 5.5.0.0)
    pub const get_device_list_legacy: u64 = 174; // 0xae
    pub const port_mapping_connect_resp: u64 = 224;
    pub const result_msg: u64 = 249; // 0xf9
};

/// Known `LocalCenterMessageNotify.sub_type` values.
pub const center_sub_type = struct {
    pub const error_result: u64 = 12;
};

/// Known Center error codes returned inside `LocalCenterMessageNotify` (`msg_id=249`).
pub const center_code = struct {
    pub const not_signed_in: u64 = 10027;
};

pub const AuthRspInfo = struct {
    device_id: []const u8 = "",
};

pub const CenterNotify = struct {
    msg_id: u64 = 0,
    sub_type: u64 = 0,
    payload: []const u8 = "",
    flag: u64 = 0,
};

pub const ErrorResp = struct {
    code: u64 = 0,
    message: []const u8 = "",
};

/// Wraps an inner protobuf payload into `LocalClientToServer` at `field_num`.
pub fn encodeOuterBytes(gpa: Allocator, field_num: u32, payload: []const u8) Allocator.Error![]u8 {
    var b: wire.Builder = .init(gpa);
    errdefer b.deinit();
    try b.bytes(field_num, payload);
    return b.toOwned();
}

/// Builds `LocalClientToServer` { 1 (LocalAuthReq): { 1: field1, 2: field2 } }.
/// Default `(1, 2)` matches the verified capture `0a 04 08 01 10 02` (spec §5.2).
pub fn encodeLocalAuthReq(gpa: Allocator, field1: u64, field2: u64) Allocator.Error![]u8 {
    var inner: wire.Builder = .init(gpa);
    defer inner.deinit();
    try inner.int(1, field1);
    try inner.int(2, field2);
    return encodeOuterBytes(gpa, client_field.auth_req, inner.buf.items);
}

/// Builds `LocalClientToServer` { 5 (HeartBeatNotify): {} }.
pub fn encodeHeartbeat(gpa: Allocator) Allocator.Error![]u8 {
    return encodeOuterBytes(gpa, client_field.heartbeat, &.{});
}

fn isPrintableAscii(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |c| {
        if (c < 0x20 or c > 0x7e) return false;
    }
    return true;
}

/// Extracts `device_id` from `LocalServerToClient` field 1 (`LocalAuthRsp`) -> field 1 (`CenterConnStatus`) -> field 3.
pub fn parseAuthRsp(arena: Allocator, frame: []const u8) Allocator.Error!?AuthRspInfo {
    const auth_rsp_bytes = wire.blob(frame, server_field.auth_rsp) orelse return null;
    if (!wire.valid(auth_rsp_bytes)) return null;

    var info: AuthRspInfo = .{};
    if (wire.blob(auth_rsp_bytes, 1)) |status_bytes| {
        if (wire.blob(status_bytes, 3)) |raw_id| {
            if (isPrintableAscii(raw_id)) {
                info.device_id = try arena.dupe(u8, raw_id);
            }
        }
    }
    return info;
}

/// Decodes `LocalServerToClient` field 26 (`LocalCenterMessageNotify`).
pub fn parseCenterNotify(frame: []const u8) ?CenterNotify {
    const notify_bytes = wire.blob(frame, server_field.center_notify) orelse return null;
    if (!wire.valid(notify_bytes)) return null;

    var out: CenterNotify = .{};
    var it: wire.Iterator = .init(notify_bytes);
    while (it.next() catch return null) |f| {
        switch (f.number) {
            1 => if (f.value == .varint) {
                out.msg_id = f.value.varint;
            },
            2 => if (f.value == .varint) {
                out.sub_type = f.value.varint;
            },
            3 => if (f.value == .bytes) {
                out.payload = f.value.bytes;
            },
            4 => if (f.value == .varint) {
                out.flag = f.value.varint;
            },
            else => {},
        }
    }
    return out;
}

fn scanErrorFields(data: []const u8, depth: usize) ?ErrorResp {
    if (depth > 3 or !wire.valid(data)) return null;
    var out: ErrorResp = .{};
    var has_code = false;
    var it: wire.Iterator = .init(data);
    while (it.next() catch null) |f| {
        switch (f.value) {
            .varint => |v| {
                if (!has_code) {
                    out.code = v;
                    has_code = true;
                }
            },
            .bytes => |b| {
                if (out.message.len == 0 and isReadableUtf8(b)) {
                    out.message = b;
                } else if (depth < 3 and wire.valid(b)) {
                    if (scanErrorFields(b, depth + 1)) |nested| return nested;
                }
            },
            else => {},
        }
    }
    if (has_code and out.code != 0) return out;
    return null;
}

/// Extracts a Center error envelope from `LocalCenterMessageNotify` (field 26).
/// Errors arrive either as `msg_id=249` or with `sub_type=12` (ResultMsg attached to an RPC msg_id).
pub fn parseErrorResp(frame: []const u8) ?ErrorResp {
    if (parseCenterNotify(frame)) |notify| {
        if (notify.msg_id == center_msg.result_msg or notify.sub_type == center_sub_type.error_result) {
            if (notify.payload.len > 0) return scanErrorFields(notify.payload, 0);
            return null;
        }
        if (notify.msg_id != 0) return null;
        // msg_id == 0: legacy/synthetic field-26 error envelope
        const payload = wire.blob(frame, server_field.center_notify) orelse return null;
        return scanErrorFields(payload, 0);
    }
    return null;
}

/// True for unsolicited server push frames (heartbeat, sync_push, abtest_push, center_conn_status)
/// that do not carry `auth_rsp` (field 1) or `center_notify` (field 26).
pub fn isAsyncPush(frame: []const u8) bool {
    if (!wire.valid(frame)) return false;
    if (wire.hasField(frame, &.{ server_field.auth_rsp, server_field.center_notify })) return false;
    return wire.hasField(frame, &.{
        server_field.heartbeat,
        server_field.center_conn_status,
        server_field.sync_push,
        server_field.abtest_push,
        server_field.httpdns_push,
    });
}

fn isReadableUtf8(bytes: []const u8) bool {
    if (bytes.len == 0 or !std.unicode.utf8ValidateSlice(bytes)) return false;
    for (bytes) |c| {
        if (c < 0x20 and c != '\t' and c != '\n' and c != '\r') return false;
    }
    return true;
}

/// Writes a safe structural summary of a protobuf message for `debug ipc-probe`.
/// When `show_values` is false (the default), string/bytes payloads only report length so
/// tokens/credentials are never printed.
pub fn formatWireSummary(writer: anytype, data: []const u8, max_depth: usize, show_values: bool) !void {
    try writeWireNode(writer, data, 0, max_depth, show_values);
}

fn writeWireNode(writer: anytype, data: []const u8, depth: usize, max_depth: usize, show_values: bool) !void {
    if (!wire.valid(data)) {
        try writer.print("<invalid protobuf, {d} bytes>\n", .{data.len});
        return;
    }
    var it: wire.Iterator = .init(data);
    while (it.next() catch return) |f| {
        for (0..depth) |_| try writer.writeAll("  ");
        switch (f.value) {
            .varint => |v| try writer.print("field {d} (varint) = {d}\n", .{ f.number, v }),
            .fixed32 => |v| try writer.print("field {d} (fixed32) = 0x{x:0>8}\n", .{ f.number, std.mem.readInt(u32, &v, .little) }),
            .fixed64 => |v| try writer.print("field {d} (fixed64) = 0x{x:0>16}\n", .{ f.number, std.mem.readInt(u64, &v, .little) }),
            .bytes => |b| {
                const nested = depth < max_depth and b.len > 0 and wire.valid(b);
                if (nested) {
                    try writer.print("field {d} (bytes, {d}B, nested):\n", .{ f.number, b.len });
                    try writeWireNode(writer, b, depth + 1, max_depth, show_values);
                } else if (show_values and isReadableUtf8(b)) {
                    const preview_len = @min(b.len, 96);
                    try writer.print("field {d} (string, {d}B) = \"{s}\"{s}\n", .{
                        f.number,
                        b.len,
                        b[0..preview_len],
                        if (b.len > preview_len) "..." else "",
                    });
                } else {
                    try writer.print("field {d} (bytes, {d}B)\n", .{ f.number, b.len });
                }
            },
        }
    }
}

// --- Tests ------------------------------------------------------------------------------------

test "encodeLocalAuthReq and encodeHeartbeat match verified wire format" {
    const testing = std.testing;

    const auth = try encodeLocalAuthReq(testing.allocator, 1, 2);
    defer testing.allocator.free(auth);
    try testing.expectEqualSlices(u8, &.{ 0x0a, 0x04, 0x08, 0x01, 0x10, 0x02 }, auth);

    const hb = try encodeHeartbeat(testing.allocator);
    defer testing.allocator.free(hb);
    try testing.expectEqualSlices(u8, &.{ 0x2a, 0x00 }, hb);
}

test "parseAuthRsp extracts 9-digit device_id from LocalAuthRsp" {
    const testing = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    var status: wire.Builder = .init(testing.allocator);
    defer status.deinit();
    try status.int(1, 2027);
    try status.bytes(3, "987654321");

    var auth_rsp: wire.Builder = .init(testing.allocator);
    defer auth_rsp.deinit();
    try auth_rsp.bytes(1, status.buf.items);

    const frame = try encodeOuterBytes(testing.allocator, server_field.auth_rsp, auth_rsp.buf.items);
    defer testing.allocator.free(frame);

    const parsed = (try parseAuthRsp(arena_state.allocator(), frame)) orelse return error.TestUnexpectedResult;
    try testing.expectEqualStrings("987654321", parsed.device_id);
    try testing.expect(!isAsyncPush(frame));
}

test "parseCenterNotify and parseErrorResp match live 5.5.0.0 10027 frame" {
    const testing = std.testing;

    var result_msg: wire.Builder = .init(testing.allocator);
    defer result_msg.deinit();
    try result_msg.int(1, 10027);
    try result_msg.bytes(2, "请先登陆");
    try result_msg.int(3, 249);

    var notify: wire.Builder = .init(testing.allocator);
    defer notify.deinit();
    try notify.int(1, center_msg.result_msg);
    try notify.int(2, 12);
    try notify.bytes(3, result_msg.buf.items);

    const frame = try encodeOuterBytes(testing.allocator, server_field.center_notify, notify.buf.items);
    defer testing.allocator.free(frame);

    const cn = parseCenterNotify(frame) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 249), cn.msg_id);
    try testing.expectEqual(@as(u64, 12), cn.sub_type);

    const err_resp = parseErrorResp(frame) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10027), err_resp.code);
    try testing.expectEqualStrings("请先登陆", err_resp.message);
    try testing.expect(!isAsyncPush(frame));
}

test "parseErrorResp handles sub_type=12 error envelopes on RPC msg_ids without false-positiving business replies" {
    const testing = std.testing;

    var result_msg: wire.Builder = .init(testing.allocator);
    defer result_msg.deinit();
    try result_msg.int(1, 10045);
    try result_msg.bytes(2, "invalid teamid");

    var err_notify: wire.Builder = .init(testing.allocator);
    defer err_notify.deinit();
    try err_notify.int(1, center_msg.get_device_list);
    try err_notify.int(2, center_sub_type.error_result);
    try err_notify.bytes(3, result_msg.buf.items);

    const err_frame = try encodeOuterBytes(testing.allocator, server_field.center_notify, err_notify.buf.items);
    defer testing.allocator.free(err_frame);

    const parsed = parseErrorResp(err_frame) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 10045), parsed.code);
    try testing.expectEqualStrings("invalid teamid", parsed.message);

    // Non-error business reply with msg_id=175 and sub_type=0 must NOT match parseErrorResp
    var ok_payload: wire.Builder = .init(testing.allocator);
    defer ok_payload.deinit();
    try ok_payload.int(1, 1234567);
    var ok_notify: wire.Builder = .init(testing.allocator);
    defer ok_notify.deinit();
    try ok_notify.int(1, center_msg.get_device_list);
    try ok_notify.bytes(3, ok_payload.buf.items);

    const ok_frame = try encodeOuterBytes(testing.allocator, server_field.center_notify, ok_notify.buf.items);
    defer testing.allocator.free(ok_frame);
    try testing.expect(parseErrorResp(ok_frame) == null);
}

test "isAsyncPush identifies field 10 and field 31 pushes" {
    const testing = std.testing;

    const push10 = try encodeOuterBytes(testing.allocator, server_field.sync_push, &.{});
    defer testing.allocator.free(push10);
    try testing.expect(isAsyncPush(push10));

    const push31 = try encodeOuterBytes(testing.allocator, server_field.abtest_push, "ab");
    defer testing.allocator.free(push31);
    try testing.expect(isAsyncPush(push31));
}

test "formatWireSummary redacts byte values by default" {
    const testing = std.testing;

    var b: wire.Builder = .init(testing.allocator);
    defer b.deinit();
    try b.int(1, 42);
    try b.bytes(2, "secret-token");
    const msg = try b.toOwned();
    defer testing.allocator.free(msg);

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();

    try formatWireSummary(&out.writer, msg, 3, false);
    const hidden = out.written();
    try testing.expect(std.mem.indexOf(u8, hidden, "field 1 (varint) = 42") != null);
    try testing.expect(std.mem.indexOf(u8, hidden, "field 2 (bytes, 12B)") != null);
    try testing.expect(std.mem.indexOf(u8, hidden, "secret-token") == null);
}
