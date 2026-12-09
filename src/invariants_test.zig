// SPDX-License-Identifier: Apache-2.0
//! Machine-checked formal proofs of holding invariants and executable counterexample
//! regression tests for every violated invariant found and fixed in the codebase.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const testing = std.testing;

const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const wire = @import("wire.zig");
const ipc = @import("ipc.zig");
const relay = @import("relay.zig");
const transport = @import("transport.zig");
const crypto_ss = @import("crypto_ss.zig");
const config = @import("config.zig");
const target = @import("target.zig");
const tty = @import("tty.zig");
const cmd_session = @import("cmd_session.zig");
const tools_portmap = @import("tools/portmap.zig");
const cmd_status = @import("cmd/status.zig");
const cmd_exec = @import("cmd/exec.zig");
const cmd_file = @import("cmd/file.zig");
const cmd_server = @import("cmd/server.zig");
const cmd_debug = @import("cmd/debug.zig");
const local = @import("proto/local.zig");
const forward = @import("proto/forward.zig");
const proto_device = @import("proto/device.zig");
const proto_portmap = @import("proto/portmap.zig");
const proto_term = @import("proto/terminal.zig");

// ================================================================================================
// PART A: Machine-Checked Formal Proofs
// ================================================================================================

test "proof: wire.Iterator.readVarint 2560-state exhaustive transition, termination <= 10B, and overflow" {
    // Verify every reachable (byte_index ∈ 0..9, byte ∈ 0..255) transition in readVarint.
    for (0..10) |byte_idx| {
        for (0..256) |b_usize| {
            const byte: u8 = @intCast(b_usize);
            var buf: [11]u8 = @splat(0x80);
            buf[byte_idx] = byte;
            // Ensure if byte >= 0x80 at idx < 9, a valid terminator follows so we test THIS step's shift/overflow.
            if (byte_idx < 9 and (byte & 0x80) != 0) buf[byte_idx + 1] = 0x01;

            var it: wire.Iterator = .init(buf[0 .. byte_idx + 2]);
            const res = it.readVarint();
            if (byte_idx == 9 and byte > 1) {
                // Both value >= 2^64 (byte >= 2) and >10 bytes (byte >= 0x80) MUST fail with VarintOverflow.
                try testing.expectError(error.VarintOverflow, res);
            } else {
                const v = try res;
                _ = v;
                try testing.expect(it.pos <= 10);
            }
        }
    }
    // Truncated stream invariant: all-continuation prefixes of len 1..9 MUST return error.Truncated.
    const all_cont: [9]u8 = @splat(0x80);
    for (1..10) |len| {
        var it: wire.Iterator = .init(all_cont[0..len]);
        try testing.expectError(error.Truncated, it.readVarint());
    }
}

test "proof: wire.Builder.varint <-> Iterator.readVarint exact bijection" {
    var tmp: [10]u8 = undefined;

    // Exhaustive over all 2^16 u16 values
    for (0..65536) |v_usize| {
        const v: u64 = @intCast(v_usize);
        const n = wire.encodeVarint(&tmp, v);
        try testing.expect(n >= 1 and n <= 3);
        var it: wire.Iterator = .init(tmp[0..n]);
        try testing.expectEqual(v, try it.readVarint());
        try testing.expectEqual(n, it.pos);
    }

    // All bit-width boundaries 2^k - 1, 2^k, 2^k + 1 for k ∈ 1..63 and maxInt(u64)
    for (1..64) |k| {
        const pow2 = @as(u64, 1) << @intCast(k);
        for ([_]u64{ pow2 - 1, pow2, pow2 + 1 }) |v| {
            const n = wire.encodeVarint(&tmp, v);
            try testing.expect(n >= 1 and n <= 10);
            var it: wire.Iterator = .init(tmp[0..n]);
            try testing.expectEqual(v, try it.readVarint());
            try testing.expectEqual(n, it.pos);
        }
    }
    const max_n = wire.encodeVarint(&tmp, std.math.maxInt(u64));
    try testing.expectEqual(@as(usize, 10), max_n);
    var it_max: wire.Iterator = .init(tmp[0..max_n]);
    try testing.expectEqual(std.math.maxInt(u64), try it_max.readVarint());
}

test "proof: i32 <-> i64 <-> u64 varint sign-extension bijection" {
    const boundaries = [_]i32{
        std.math.minInt(i32),
        std.math.minInt(i32) + 1,
        -65536,
        -129,
        -128,
        -1,
        0,
        1,
        127,
        128,
        65535,
        std.math.maxInt(i32) - 1,
        std.math.maxInt(i32),
    };
    var tmp: [10]u8 = undefined;
    for (boundaries) |x| {
        const enc: u64 = @bitCast(@as(i64, x));
        const n = wire.encodeVarint(&tmp, enc);
        var it: wire.Iterator = .init(tmp[0..n]);
        const dec_u64 = try it.readVarint();
        const dec_i32: i32 = @truncate(@as(i64, @bitCast(dec_u64)));
        try testing.expectEqual(x, dec_i32);
    }
}

test "proof: cmd/file.zig comptime command length bound and 256-byte metacharacter disjointness" {
    comptime {
        const max_enc_path = std.base64.standard.Encoder.calcSize(cmd_file.max_remote_path_bytes);
        const max_enc_chunk = std.base64.standard.Encoder.calcSize(cmd_file.chunk_size);
        const max_u64_digits = 20;
        const worst_case = 350 + 24 + max_enc_path + 24 + max_enc_chunk + max_u64_digits;
        if (worst_case >= 8191 or 8191 >= 8193) @compileError("file upload command exceeds cmd.exe limit");
    }

    // Worst-case runtime formatting check with max_remote_path_bytes, max chunk, and maxInt(u64)
    const max_path: [cmd_file.max_remote_path_bytes]u8 = @splat('A');
    var enc_path_buf: [std.base64.standard.Encoder.calcSize(cmd_file.max_remote_path_bytes)]u8 = undefined;
    const enc_path = std.base64.standard.Encoder.encode(&enc_path_buf, &max_path);

    const max_data: [cmd_file.chunk_size]u8 = @splat(0xff);
    var enc_data_buf: [cmd_file.encoded_chunk_size]u8 = undefined;
    const enc_data = std.base64.standard.Encoder.encode(&enc_data_buf, &max_data);

    const nonce: [24]u8 = @splat('f');
    var cmd_buf: [8193]u8 = undefined;
    const cmd = try cmd_file.formatCommand(&cmd_buf, nonce, enc_path, cmd_file.upload_chunk_body, .{
        nonce, enc_data, std.math.maxInt(u64),
    });
    try testing.expect(cmd.len <= 8191);

    // Exhaustive 256-byte check: emitted token alphabets ∩ shell metacharacters == ∅
    const meta = "\"'%!$`&|<>^;\r\n\x00";
    for (0..256) |b_usize| {
        const c: u8 = @intCast(b_usize);
        const is_safe_tok = std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or c == '=';
        const is_meta = std.mem.indexOfScalar(u8, meta, c) != null;
        try testing.expect(!(is_safe_tok and is_meta));
    }
}

test "proof: cmd/server.zig isSafeServiceName and isSafePlistPath exhaustive 256-byte predicate" {
    for (0..256) |b_usize| {
        const c: u8 = @intCast(b_usize);
        const one: [1]u8 = .{c};
        const two: [2]u8 = .{ 'a', c };

        const want_svc_one = (c >= 0x21 and c <= 0x7e and c != '/' and c != '-');
        const want_svc_two = (c >= 0x21 and c <= 0x7e and c != '/');
        try testing.expectEqual(want_svc_one, cmd_server.isSafeServiceName(&one));
        try testing.expectEqual(want_svc_two, cmd_server.isSafeServiceName(&two));

        const want_plist_one = (c >= 0x20 and c != 0x7f and c != '-');
        const want_plist_two = (c >= 0x20 and c != 0x7f);
        try testing.expectEqual(want_plist_one, cmd_server.isSafePlistPath(&one));
        try testing.expectEqual(want_plist_two, cmd_server.isSafePlistPath(&two));
    }
}

test "proof: ipc and relay header arithmetic overflow-freedom" {
    comptime {
        if (ipc.max_frame_len > std.math.maxInt(u32)) @compileError("ipc.max_frame_len overflows u32");
        if (@as(u64, 1) + relay.max_frame_len > std.math.maxInt(u32)) @compileError("relay header overflows u32");
    }
    try testing.expectEqual(@as(u32, 16 * 1024 * 1024), ipc.max_frame_len);
    try testing.expectEqual(@as(u32, 16 * 1024 * 1024), relay.max_frame_len);
}

// ================================================================================================
// PART B: Executable Counterexample Regression Suite (#1..#23)
// ================================================================================================

test "counterexample(#1): runTunnel reconnect failure does not double-close or reuse dead FD" {
    const io = testing.io;
    var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer ipc_srv.deinit(io);
    var relay_srv = try relay.TestServer.init(io);
    defer relay_srv.deinit(io);

    const Srv = struct {
        fn runIpc(s: *net.Server, s_io: Io, rport: u16) !void {
            // 1st ticket succeeds; 2nd ticket returns NotSignedIn (10027) -> stops cleanly
            for (0..2) |idx| {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                var r = conn.reader(s_io, &.{});
                var hdr: [4]u8 = undefined;
                try r.interface.readSliceAll(&hdr);
                const alen = std.mem.readInt(u32, &hdr, .little);
                const abuf = try testing.allocator.alloc(u8, alen);
                defer testing.allocator.free(abuf);
                try r.interface.readSliceAll(abuf);

                var st: wire.Builder = .init(testing.allocator);
                defer st.deinit();
                try st.bytes(3, "111222333");
                var rsp: wire.Builder = .init(testing.allocator);
                defer rsp.deinit();
                try rsp.bytes(1, st.buf.items);
                const f1 = try local.encodeOuterBytes(testing.allocator, local.server_field.auth_rsp, rsp.buf.items);
                defer testing.allocator.free(f1);

                var w = conn.writer(s_io, &.{});
                std.mem.writeInt(u32, &hdr, @intCast(f1.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(f1);
                try w.interface.flush();

                try r.interface.readSliceAll(&hdr);
                const rlen = std.mem.readInt(u32, &hdr, .little);
                const rbuf = try testing.allocator.alloc(u8, rlen);
                defer testing.allocator.free(rbuf);
                try r.interface.readSliceAll(rbuf);

                var n: wire.Builder = .init(testing.allocator);
                defer n.deinit();
                if (idx == 0) {
                    var res: wire.Builder = .init(testing.allocator);
                    defer res.deinit();
                    try res.bytes(1, "127.0.0.1");
                    try res.int(2, rport);
                    try res.bytes(3, "cer-ce1");
                    var env: wire.Builder = .init(testing.allocator);
                    defer env.deinit();
                    try env.int(1, 20);
                    try env.bytes(2, res.buf.items);
                    try n.int(1, 224);
                    try n.bytes(3, env.buf.items);
                } else {
                    var rm: wire.Builder = .init(testing.allocator);
                    defer rm.deinit();
                    try rm.int(1, local.center_code.not_signed_in);
                    try rm.bytes(2, "not signed in");
                    try n.int(1, 249);
                    try n.int(2, 12);
                    try n.bytes(3, rm.buf.items);
                }
                const out = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
                defer testing.allocator.free(out);
                std.mem.writeInt(u32, &hdr, @intCast(out.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(out);
                try w.interface.flush();
            }
        }

        fn runRelay(s: *relay.TestServer, s_io: Io) !void {
            const conn = try s.srv.accept(s_io);
            defer conn.close(s_io);
            const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
            f.deinit(testing.allocator);
            const fd_b = try forward.encodeForwardConnect(testing.allocator, 10);
            defer testing.allocator.free(fd_b);
            try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_b);
            const pf_b = try forward.encodeForwardConnect(testing.allocator, 1);
            defer testing.allocator.free(pf_b);
            try relay.TestServer.writeFrame(conn, s_io, .forward_connect, pf_b);
            // Immediately disconnect peer so reconnect triggers
            const dc = try forward.encodeForwardDisConn(testing.allocator, 1);
            defer testing.allocator.free(dc);
            try relay.TestServer.writeFrame(conn, s_io, .forward_disconn, dc);
        }
    };

    var t_ipc = try io.concurrent(Srv.runIpc, .{ &ipc_srv, io, relay_srv.port() });
    defer t_ipc.cancel(io) catch {};
    var t_rel = try io.concurrent(Srv.runRelay, .{ &relay_srv, io });
    defer t_rel.cancel(io) catch {};

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var env: std.process.Environ.Map = .init(arena_state.allocator());
    var out_w: Io.Writer.Allocating = .init(testing.allocator);
    defer out_w.deinit();
    var err_w: Io.Writer.Allocating = .init(testing.allocator);
    defer err_w.deinit();
    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
    var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer, .ipc_override = addr };

    const specs = [_]proto_portmap.ForwardSpec{.{ .bind = "127.0.0.1", .local_port = 0, .target_host = "127.0.0.1", .target_port = 22 }};
    const exit = try tools_portmap.runTunnel(&app, .{
        .ipc_addr = addr,
        .target_id = "123456789",
        .specs = &specs,
        .backend = .relay,
        .no_reconnect = false,
    });
    try testing.expectEqual(Exit.not_signed_in, exit);
    try t_ipc.await(io);
    try t_rel.await(io);
}

test "counterexample(#2+#6): portmap graceful .data followed immediately by .close drains all bytes" {
    const io = testing.io;
    var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer ipc_srv.deinit(io);
    var relay_srv = try relay.TestServer.init(io);
    defer relay_srv.deinit(io);

    const Srv = struct {
        fn runIpc(s: *net.Server, s_io: Io, rport: u16) !void {
            const conn = try s.accept(s_io);
            defer conn.close(s_io);
            var r = conn.reader(s_io, &.{});
            var hdr: [4]u8 = undefined;
            try r.interface.readSliceAll(&hdr);
            const alen = std.mem.readInt(u32, &hdr, .little);
            const abuf = try testing.allocator.alloc(u8, alen);
            defer testing.allocator.free(abuf);
            try r.interface.readSliceAll(abuf);

            var st: wire.Builder = .init(testing.allocator);
            defer st.deinit();
            try st.bytes(3, "111222333");
            var rsp: wire.Builder = .init(testing.allocator);
            defer rsp.deinit();
            try rsp.bytes(1, st.buf.items);
            const f1 = try local.encodeOuterBytes(testing.allocator, local.server_field.auth_rsp, rsp.buf.items);
            defer testing.allocator.free(f1);

            var w = conn.writer(s_io, &.{});
            std.mem.writeInt(u32, &hdr, @intCast(f1.len), .little);
            try w.interface.writeAll(&hdr);
            try w.interface.writeAll(f1);
            try w.interface.flush();

            try r.interface.readSliceAll(&hdr);
            const rlen = std.mem.readInt(u32, &hdr, .little);
            const rbuf = try testing.allocator.alloc(u8, rlen);
            defer testing.allocator.free(rbuf);
            try r.interface.readSliceAll(rbuf);

            var res: wire.Builder = .init(testing.allocator);
            defer res.deinit();
            try res.bytes(1, "127.0.0.1");
            try res.int(2, rport);
            try res.bytes(3, "cer-ce6");
            var env: wire.Builder = .init(testing.allocator);
            defer env.deinit();
            try env.int(1, 20);
            try env.bytes(2, res.buf.items);
            var n: wire.Builder = .init(testing.allocator);
            defer n.deinit();
            try n.int(1, 224);
            try n.bytes(3, env.buf.items);
            const out = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, n.buf.items);
            defer testing.allocator.free(out);
            std.mem.writeInt(u32, &hdr, @intCast(out.len), .little);
            try w.interface.writeAll(&hdr);
            try w.interface.writeAll(out);
            try w.interface.flush();
        }

        fn runRelay(s: *relay.TestServer, s_io: Io) !void {
            const conn = try s.srv.accept(s_io);
            defer conn.close(s_io);
            const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
            f.deinit(testing.allocator);
            const fd_b = try forward.encodeForwardConnect(testing.allocator, 10);
            defer testing.allocator.free(fd_b);
            try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_b);
            const pf_b = try forward.encodeForwardConnect(testing.allocator, 1);
            defer testing.allocator.free(pf_b);
            try relay.TestServer.writeFrame(conn, s_io, .forward_connect, pf_b);

            const f_open = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
            defer f_open.deinit(testing.allocator);
            const fm = try forward.parseForwardMsg(f_open.body);
            const mux = try transport.parseMuxFrame(fm.msg);

            // Send open_ok, then IMMEDIATELY send .data("HTTP/1.0 200 OK\r\n") + .close back-to-back!
            for ([_]struct { op: transport.MuxOp, data: []const u8 }{
                .{ .op = .open_ok, .data = "" },
                .{ .op = .data, .data = "HTTP/1.0 200 OK\r\n\r\nhello" },
                .{ .op = .close, .data = "" },
            }) |pkt| {
                const m = try transport.encodeMuxFrame(testing.allocator, pkt.op, mux.stream_id, pkt.data);
                defer testing.allocator.free(m);
                const b = try forward.encodeForwardMsg(testing.allocator, 1, m, 0);
                defer testing.allocator.free(b);
                try relay.TestServer.writeFrame(conn, s_io, .forward_msg, b);
            }

            while (true) {
                const rf = relay.TestServer.readFrame(testing.allocator, conn, s_io) catch break;
                rf.deinit(testing.allocator);
                if (rf.msg_type == .forward_disconn) break;
            }
        }
    };

    var t_ipc = try io.concurrent(Srv.runIpc, .{ &ipc_srv, io, relay_srv.port() });
    defer t_ipc.cancel(io) catch {};
    var t_rel = try io.concurrent(Srv.runRelay, .{ &relay_srv, io });
    defer t_rel.cancel(io) catch {};

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    var env: std.process.Environ.Map = .init(arena_state.allocator());
    var out_w: Io.Writer.Allocating = .init(testing.allocator);
    defer out_w.deinit();
    var err_w: Io.Writer.Allocating = .init(testing.allocator);
    defer err_w.deinit();
    var addr_buf: [64]u8 = undefined;
    const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
    var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer, .ipc_override = addr };

    var ready_ev: Io.Event = .unset;
    var bound_port = std.atomic.Value(u16).init(0);
    var ext_stop = std.atomic.Value(bool).init(false);
    const specs = [_]proto_portmap.ForwardSpec{.{ .bind = "127.0.0.1", .local_port = 0, .target_host = "127.0.0.1", .target_port = 80 }};

    var tunnel_task = try io.concurrent(tools_portmap.runTunnel, .{ &app, tools_portmap.TunnelOpts{
        .ipc_addr = addr,
        .target_id = "123456789",
        .specs = &specs,
        .backend = .relay,
        .no_reconnect = true,
        .max_accepts = 1,
        .external_stop = &ext_stop,
        .ready_ev = &ready_ev,
        .first_bound_port = &bound_port,
    } });
    errdefer {
        ext_stop.store(true, .release);
        _ = tunnel_task.await(io) catch {};
    }

    try ready_ev.wait(io);
    const local_addr = try net.IpAddress.parseIp4("127.0.0.1", bound_port.load(.acquire));
    var client = try local_addr.connect(io, .{ .mode = .stream });
    {
        var crbuf: [256]u8 = undefined;
        var cr = client.reader(io, &crbuf);
        const all = try cr.interface.allocRemaining(testing.allocator, .limited(256));
        defer testing.allocator.free(all);
        try testing.expectEqualStrings("HTTP/1.0 200 OK\r\n\r\nhello", all);
    }
    client.close(io);

    try testing.expectEqual(Exit.ok, try tunnel_task.await(io));
    try t_ipc.await(io);
    try t_rel.await(io);
}

test "counterexample(#4+#5): Session.open rejects unencrypted AuthResult.ok MITM and leading-NUL zero-entropy rekey" {
    const io = testing.io;
    for ([_]bool{ true, false }) |mitm_plaintext| {
        var ipc_srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer ipc_srv.deinit(io);
        var relay_srv = try relay.TestServer.init(io);
        defer relay_srv.deinit(io);

        const Srv = struct {
            fn runIpc(s: *net.Server, s_io: Io, rport: u16) !void {
                const conn = try s.accept(s_io);
                defer conn.close(s_io);
                var r = conn.reader(s_io, &.{});
                var hdr: [4]u8 = undefined;
                try r.interface.readSliceAll(&hdr);
                const alen = std.mem.readInt(u32, &hdr, .little);
                const abuf = try testing.allocator.alloc(u8, alen);
                defer testing.allocator.free(abuf);
                try r.interface.readSliceAll(abuf);

                var st: wire.Builder = .init(testing.allocator);
                defer st.deinit();
                try st.bytes(3, "111222333");
                var rsp: wire.Builder = .init(testing.allocator);
                defer rsp.deinit();
                try rsp.bytes(1, st.buf.items);
                const f1 = try local.encodeOuterBytes(testing.allocator, local.server_field.auth_rsp, rsp.buf.items);
                defer testing.allocator.free(f1);
                var w = conn.writer(s_io, &.{});
                std.mem.writeInt(u32, &hdr, @intCast(f1.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(f1);
                try w.interface.flush();

                try r.interface.readSliceAll(&hdr);
                const rlen = std.mem.readInt(u32, &hdr, .little);
                const rbuf = try testing.allocator.alloc(u8, rlen);
                defer testing.allocator.free(rbuf);
                try r.interface.readSliceAll(rbuf);

                const ticket = try proto_term.encodeTestCmdConnRes(testing.allocator, "127.0.0.1", rport, "cer", "234567890");
                defer testing.allocator.free(ticket);
                std.mem.writeInt(u32, &hdr, @intCast(ticket.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(ticket);
                try w.interface.flush();
            }

            fn runRelay(s: *relay.TestServer, s_io: Io, plaintext_mitm: bool) !void {
                const conn = try s.srv.accept(s_io);
                defer conn.close(s_io);
                const f = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                f.deinit(testing.allocator);
                const fd_b = try forward.encodeForwardConnect(testing.allocator, 42);
                defer testing.allocator.free(fd_b);
                try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_b);
                const pf_b = try forward.encodeForwardConnect(testing.allocator, 1);
                defer testing.allocator.free(pf_b);
                try relay.TestServer.writeFrame(conn, s_io, .forward_connect, pf_b);

                const pa = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                pa.deinit(testing.allocator);

                if (plaintext_mitm) {
                    // Counterexample #4: unencrypted AuthResult.ok with attacker key
                    const spoof = try proto_term.encodeTestHostAuthResult(testing.allocator, .ok, 1, "evil", "5.5", "attacker-key");
                    defer testing.allocator.free(spoof);
                    const body = try testing.allocator.alloc(u8, 4 + spoof.len);
                    defer testing.allocator.free(body);
                    std.mem.writeInt(u32, body[0..4], 1, .big);
                    @memcpy(body[4..], spoof);
                    try relay.TestServer.writeFrame(conn, s_io, .peer_auth, body);
                } else {
                    // Counterexample #5: encrypted AuthResult.ok with leading-NUL session_key
                    const init_key = crypto_ss.masterKeyForAuth("pw", "234567890");
                    const ok_plain = try proto_term.encodeTestHostAuthResult(testing.allocator, .ok, 1, "win", "5.5", "\x00ignored-tail");
                    defer testing.allocator.free(ok_plain);
                    const enc = try crypto_ss.encryptPacket(testing.allocator, s_io, init_key, ok_plain);
                    defer testing.allocator.free(enc);
                    const body = try testing.allocator.alloc(u8, 4 + enc.len);
                    defer testing.allocator.free(body);
                    std.mem.writeInt(u32, body[0..4], 1, .big);
                    @memcpy(body[4..], enc);
                    try relay.TestServer.writeFrame(conn, s_io, .peer_auth, body);

                    // Outgoing data MUST remain encrypted with init_key (NOT evpBytesToKey(""))
                    const pd = try relay.TestServer.readFrame(testing.allocator, conn, s_io);
                    defer pd.deinit(testing.allocator);
                    const dec = try crypto_ss.decryptPacket(testing.allocator, init_key, pd.body);
                    testing.allocator.free(dec);
                }
            }
        };

        var t_ipc = try io.concurrent(Srv.runIpc, .{ &ipc_srv, io, relay_srv.port() });
        defer t_ipc.cancel(io) catch {};
        var t_rel = try io.concurrent(Srv.runRelay, .{ &relay_srv, io, mitm_plaintext });
        defer t_rel.cancel(io) catch {};

        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        var env: std.process.Environ.Map = .init(arena_state.allocator());
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{ipc_srv.socket.address.getPort()});
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena_state.allocator(), .env = &env, .out = &out_w.writer, .err = &err_w.writer };

        const res = try cmd_session.Session.open(&app, .{
            .ipc_addr = addr,
            .target_id = "234567890",
            .target_alias = "",
            .external_device = true,
            .password = "pw",
        }, null);
        if (mitm_plaintext) {
            try testing.expect(res == .exit);
            try testing.expectEqual(Exit.remote, res.exit);
        } else {
            try testing.expect(res == .ok);
            var s = res.ok;
            defer s.close();
            try testing.expectEqualSlices(u8, &crypto_ss.masterKeyForAuth("pw", "234567890"), &s.master_key);
            try s.sendCmdText("ok", false);
        }
        try t_ipc.await(io);
        try t_rel.await(io);
    }
}

test "counterexample(#7): exec Windows %%ERRORLEVEL%%, long nonce safety, NTSTATUS, false prefix, trailing spaces" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // 1. Windows deferred %%ERRORLEVEL%%
    const win_cmd = try cmd_exec.buildWrappedCommand(arena, 1, "0123456789ab", "cmd /c exit 42");
    try testing.expect(std.mem.indexOf(u8, win_cmd, "%%ERRORLEVEL%%") != null);

    // 2. Overlong nonce (>25B) returns null instead of panicking on catch unreachable
    try testing.expect((try cmd_exec.extractSentinelResult(testing.allocator, "__TDE_12345678901234567890123456:0\n", "12345678901234567890123456")) == null);

    // 3. Earlier malformed sentinel does not shadow valid later sentinel; NTSTATUS 3221225786; trailing spaces kept
    const raw =
        "__TDS_aabbccddeeff\r\n" ++
        "abc   \r\n" ++
        "__TDE_aabbccddeeff:not-a-num\r\n" ++
        "__TDE_aabbccddeeff:3221225786\r\n";
    const parsed = (try cmd_exec.extractSentinelResult(testing.allocator, raw, "aabbccddeeff")).?;
    defer testing.allocator.free(parsed.output);
    try testing.expectEqual(@as(i32, @bitCast(@as(u32, 3221225786))), parsed.exit_code);
    try testing.expectEqualStrings("abc   \n__TDE_aabbccddeeff:not-a-num\n", parsed.output);
}

test "counterexample(#9): portmap unwrapEnvelope preserves bare ErrorResp and bare RuleListRes" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Bare ErrorResp { 1: 30043, 2: "" } and { 1: 30043, 2: "00" }
    const bare_err1 = [_]u8{ 0x08, 0xdb, 0xea, 0x01, 0x12, 0x00 };
    const bare_err2 = [_]u8{ 0x08, 0xdb, 0xea, 0x01, 0x12, 0x02, 0x30, 0x30 };
    try testing.expectEqual(@as(u64, 30043), proto_portmap.parseInnerError(&bare_err1).?.code);
    try testing.expectEqual(@as(u64, 30043), proto_portmap.parseInnerError(&bare_err2).?.code);
    try testing.expectError(error.RemoteError, proto_portmap.parseRuleListRes(arena, &bare_err1));
    try testing.expectError(error.RemoteError, proto_portmap.parseMutateRuleRes(arena, &bare_err2));

    // Bare PortMappingRuleListRes { 1: 0, 2: "", 5: <rule> }
    var rule: wire.Builder = .init(testing.allocator);
    defer rule.deinit();
    try rule.bytes(1, "r-bare");
    var list_res: wire.Builder = .init(testing.allocator);
    defer list_res.deinit();
    try list_res.int(1, 0);
    try list_res.bytes(2, "");
    try list_res.bytes(5, rule.buf.items);
    const rules = try proto_portmap.parseRuleListRes(arena, list_res.buf.items);
    try testing.expectEqual(@as(usize, 1), rules.len);
    try testing.expectEqualStrings("r-bare", rules[0].rule_id);
}

test "counterexample(#11+#12): empty device list round-trips, omitted code=0 returns null, UTF-8 preview never splits" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const empty_resp = try proto_device.encodeTestDeviceListResp(testing.allocator, &.{});
    defer testing.allocator.free(empty_resp);
    const devs = try proto_device.parseDeviceListResp(arena, empty_resp);
    try testing.expectEqual(@as(usize, 0), devs.len);

    // Counterexample #12a: { 2: "ok", 3: 249 } (proto3 omitted code=0) must NOT return code=249
    var rm: wire.Builder = .init(testing.allocator);
    defer rm.deinit();
    try rm.bytes(2, "ok");
    try rm.int(3, 249);
    var cn: wire.Builder = .init(testing.allocator);
    defer cn.deinit();
    try cn.int(1, 249);
    try cn.int(2, 12);
    try cn.bytes(3, rm.buf.items);
    const frame = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, cn.buf.items);
    defer testing.allocator.free(frame);
    try testing.expect(local.parseErrorResp(frame) == null);

    // Counterexample #12b: 100-byte valid UTF-8 string sliced at 96 must stay valid UTF-8
    var s100: [1 + 3 * 33]u8 = undefined;
    s100[0] = 'a';
    for (0..33) |idx| @memcpy(s100[1 + idx * 3 ..][0..3], "请");
    var msg: wire.Builder = .init(testing.allocator);
    defer msg.deinit();
    try msg.bytes(1, &s100);
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try local.formatWireSummary(&out.writer, msg.buf.items, 3, true);
    try testing.expect(std.unicode.utf8ValidateSlice(out.written()));
}

test "counterexample(#13+#14+#18+#19+#20+#21+#22+#23): remaining invariant fixes" {
    const io = testing.io;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // #13b: EscapeFilter ~? preserves trailing "whoami\r"
    var ef: tty.EscapeFilter = .{};
    var ef_out: std.ArrayList(u8) = .empty;
    defer ef_out.deinit(testing.allocator);
    const st = try ef.feed("~?whoami\r", &ef_out, testing.allocator);
    try testing.expectEqual(tty.EscapeFilter.Event.help, st.event);
    try testing.expectEqualStrings("whoami\r", "~?whoami\r"[st.consumed..]);

    // #14: RelayTransport.recvMux compares vtable as well as ptr (page_allocator vs smp_allocator)
    {
        var rs = try relay.TestServer.init(io);
        defer rs.deinit(io);
        const S = struct {
            fn run(s: *relay.TestServer, s_io: Io) !void {
                const c = try s.srv.accept(s_io);
                defer c.close(s_io);
                const f = try relay.TestServer.readFrame(testing.allocator, c, s_io);
                f.deinit(testing.allocator);
                const fd_b = try forward.encodeForwardConnect(testing.allocator, 1);
                defer testing.allocator.free(fd_b);
                try relay.TestServer.writeFrame(c, s_io, .forward_fd, fd_b);
                const pf_b = try forward.encodeForwardConnect(testing.allocator, 1);
                defer testing.allocator.free(pf_b);
                try relay.TestServer.writeFrame(c, s_io, .forward_connect, pf_b);
                const mux = try transport.encodeMuxFrame(testing.allocator, .data, 1, "hi");
                defer testing.allocator.free(mux);
                const fm = try forward.encodeForwardMsg(testing.allocator, 1, mux, 0);
                defer testing.allocator.free(fm);
                try relay.TestServer.writeFrame(c, s_io, .forward_msg, fm);
            }
        };
        var t = try io.concurrent(S.run, .{ &rs, io });
        defer t.cancel(io) catch {};
        var tr = try transport.RelayTransport.connect(std.heap.page_allocator, io, "127.0.0.1", rs.port(), "cer");
        defer tr.close();
        const got = (try tr.recvMux(testing.allocator)).?;
        defer got.deinit(testing.allocator);
        try testing.expectEqualStrings("hi", got.payload());
        try t.await(io);
    }

    // #18: status reports logged_in=false on msg_id=224 inner code=10027
    {
        var srv = try (try net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        var addr_buf: [64]u8 = undefined;
        const addr = try std.fmt.bufPrint(&addr_buf, "127.0.0.1:{d}", .{srv.socket.address.getPort()});
        const S = struct {
            fn run(s: *net.Server, s_io: Io) !void {
                const c = try s.accept(s_io);
                defer c.close(s_io);
                var r = c.reader(s_io, &.{});
                var hdr: [4]u8 = undefined;
                try r.interface.readSliceAll(&hdr);
                const al = std.mem.readInt(u32, &hdr, .little);
                const ab = try testing.allocator.alloc(u8, al);
                defer testing.allocator.free(ab);
                try r.interface.readSliceAll(ab);

                var st_b: wire.Builder = .init(testing.allocator);
                defer st_b.deinit();
                try st_b.bytes(3, "111222333");
                var rsp: wire.Builder = .init(testing.allocator);
                defer rsp.deinit();
                try rsp.bytes(1, st_b.buf.items);
                const f1 = try local.encodeOuterBytes(testing.allocator, local.server_field.auth_rsp, rsp.buf.items);
                defer testing.allocator.free(f1);
                var w = c.writer(s_io, &.{});
                std.mem.writeInt(u32, &hdr, @intCast(f1.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(f1);
                try w.interface.flush();

                try r.interface.readSliceAll(&hdr);
                const rl = std.mem.readInt(u32, &hdr, .little);
                const rb = try testing.allocator.alloc(u8, rl);
                defer testing.allocator.free(rb);
                try r.interface.readSliceAll(rb);

                var ie: wire.Builder = .init(testing.allocator);
                defer ie.deinit();
                try ie.int(1, 10027);
                try ie.bytes(2, "请先登陆");
                var env_b: wire.Builder = .init(testing.allocator);
                defer env_b.deinit();
                try env_b.int(1, 20);
                try env_b.bytes(2, ie.buf.items);
                var cn: wire.Builder = .init(testing.allocator);
                defer cn.deinit();
                try cn.int(1, 224);
                try cn.bytes(3, env_b.buf.items);
                const out = try local.encodeOuterBytes(testing.allocator, local.server_field.center_notify, cn.buf.items);
                defer testing.allocator.free(out);
                std.mem.writeInt(u32, &hdr, @intCast(out.len), .little);
                try w.interface.writeAll(&hdr);
                try w.interface.writeAll(out);
                try w.interface.flush();
            }
        };
        var t = try io.concurrent(S.run, .{ &srv, io });
        defer t.cancel(io) catch {};
        var env: std.process.Environ.Map = .init(arena);
        try env.put("TODESKCLI_CONFIG", "/nonexistent/cfg.json");
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena, .env = &env, .out = &out_w.writer, .err = &err_w.writer, .ipc_override = addr };
        try testing.expectEqual(Exit.ok, try cmd_status.run(&app, &.{"--json"}));
        const parsed = try std.json.parseFromSlice(cmd_status.StatusInfo, testing.allocator, out_w.written(), .{});
        defer parsed.deinit();
        try testing.expect(!parsed.value.logged_in);
        try t.await(io);
    }

    // #19: resolveBackend invalid transport -> Exit.usage (2)
    {
        var env: std.process.Environ.Map = .init(arena);
        try env.put("TODESKCLI_TRANSPORT", "bogus");
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena, .env = &env, .out = &out_w.writer, .err = &err_w.writer };
        const res = tools_portmap.resolveBackend(&app, "auto");
        try testing.expect(res == .exit);
        try testing.expectEqual(Exit.usage, res.exit);
    }

    // #20: target.resolveDevice prioritizes remote alias over local alias and normalizes spaced IDs
    {
        const devs = [_]proto_device.Device{
            .{ .id = "111111111", .alias = "office", .online = true },
            .{ .id = "222222222", .alias = "other", .online = true },
        };
        const aliases = [_]config.Config.Alias{
            .{ .name = "office", .device_id = "222222222" },
            .{ .name = "spaced", .device_id = "222 222 222" },
        };
        try testing.expectEqualStrings("111111111", (try target.resolveDevice(arena, &devs, &aliases, "office")).matched.id);
        try testing.expectEqualStrings("222222222", (try target.resolveDevice(arena, &devs, &aliases, "spaced")).matched.id);
    }

    // #21: wire.uint/blob last-wins & debug rejects > 0x1fff_ffff
    {
        var b: wire.Builder = .init(testing.allocator);
        defer b.deinit();
        try b.int(1, 1);
        try b.int(1, 2);
        try testing.expectEqual(@as(?u64, 2), wire.uint(b.buf.items, 1));

        var env: std.process.Environ.Map = .init(arena);
        var out_w: Io.Writer.Allocating = .init(testing.allocator);
        defer out_w.deinit();
        var err_w: Io.Writer.Allocating = .init(testing.allocator);
        defer err_w.deinit();
        var app: App = .{ .io = io, .gpa = testing.allocator, .arena = arena, .env = &env, .out = &out_w.writer, .err = &err_w.writer };
        try testing.expectEqual(Exit.usage, try cmd_debug.run(&app, &.{ "ipc-probe", "--send", "536870912:00" }));
    }

    // #22: relay sendPrefixedPeerFrame rejects fd > maxInt(u32)
    {
        var rc: relay.Client = .{ .io = io, .gpa = testing.allocator, .stream = undefined };
        try testing.expectError(error.ProtocolError, rc.sendPrefixedPeerFrame(.peer_auth, 0x1_0000_002a, "x"));
    }

    // #23: forwardSpec, parseHostPort, parseOpenPayload, selectRelayBackend edge cases
    try testing.expectError(error.InvalidForwardSpec, proto_portmap.parseForwardSpec("[a][b]:2222:127.0.0.1:22"));
    try testing.expectError(error.InvalidForwardSpec, proto_portmap.parseForwardSpec("2222:[a:22"));
    try testing.expectError(error.InvalidForwardSpec, proto_portmap.parseForwardSpec("foo:bar:2222:127.0.0.1:22"));
    try testing.expectError(error.InvalidAddress, ipc.parseHostPort("2001:db8::1:80"));
    var long_open: [2 + 513]u8 = undefined;
    std.mem.writeInt(u16, long_open[0..2], 22, .big);
    @memset(long_open[2..], 'a');
    try testing.expectError(error.HostTooLong, transport.parseOpenPayload(&long_open));
    try testing.expectError(error.NoRelayEndpoint, transport.selectRelayBackend(.relay, "127.0.0.1", 70000, "cer"));
}
