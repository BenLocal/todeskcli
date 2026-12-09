// SPDX-License-Identifier: Apache-2.0
//! Micro- and loopback-benchmarks for todeskcli hot paths (`zig build bench`).
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const forward = @import("proto/forward.zig");
const crypto_ss = @import("crypto_ss.zig");
const relay = @import("relay.zig");
const transport = @import("transport.zig");
const cmd_exec = @import("cmd/exec.zig");
const cmd_terminal = @import("cmd/terminal.zig");

fn nsNow(io: Io) i128 {
    return Io.Clock.now(.awake, io).nanoseconds;
}

fn report(w: *Io.Writer, name: []const u8, elapsed_ns: i128, iters: u64, bytes: u64) !void {
    const ns_f: f64 = @floatFromInt(@max(elapsed_ns, 1));
    const ms = ns_f / 1_000_000.0;
    const ns_per_op = ns_f / @as(f64, @floatFromInt(@max(iters, 1)));
    if (bytes > 0) {
        const mb_s = (@as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0)) / (ns_f / 1_000_000_000.0);
        try w.print("{s:<36} {d:>9.2} ms  {d:>10.1} ns/op  {d:>8.1} MiB/s\n", .{ name, ms, ns_per_op, mb_s });
    } else {
        try w.print("{s:<36} {d:>9.2} ms  {d:>10.1} ns/op\n", .{ name, ms, ns_per_op });
    }
}

fn benchExecScanNaive(gpa: Allocator, io: Io) !i128 {
    const chunks = 4096;
    const chunk_len = 1024;
    var chunk: [chunk_len]u8 = @splat('A');
    chunk[chunk_len - 1] = '\n';
    const end_prefix = "__TDE_a1b2c3d4e5f6:";

    var cap: std.ArrayList(u8) = .empty;
    defer cap.deinit(gpa);

    const t0 = nsNow(io);
    for (0..chunks) |_| {
        try cap.appendSlice(gpa, &chunk);
        if (std.mem.indexOf(u8, cap.items, end_prefix) != null) unreachable;
    }
    try cap.appendSlice(gpa, "__TDE_a1b2c3d4e5f6:0\n");
    const found = std.mem.indexOf(u8, cap.items, end_prefix) != null;
    std.mem.doNotOptimizeAway(found);
    return nsNow(io) - t0;
}

fn benchExecScanFast(gpa: Allocator, io: Io) !i128 {
    const chunks = 4096;
    const chunk_len = 1024;
    var chunk: [chunk_len]u8 = @splat('A');
    chunk[chunk_len - 1] = '\n';

    var cap: std.ArrayList(u8) = .empty;
    defer cap.deinit(gpa);
    var scanner = cmd_exec.SentinelScanner.init("a1b2c3d4e5f6").?;

    const t0 = nsNow(io);
    for (0..chunks) |_| {
        try cap.appendSlice(gpa, &chunk);
        if (scanner.feed(cap.items)) unreachable;
    }
    try cap.appendSlice(gpa, "__TDE_a1b2c3d4e5f6:0\n");
    const found = scanner.feed(cap.items);
    std.mem.doNotOptimizeAway(found);
    return nsNow(io) - t0;
}

fn benchTerminalLineShiftNaive(gpa: Allocator, io: Io) !i128 {
    const line_count = 4000;
    const line = "0123456789abcdef0123456789abcdef\n";
    var pending: std.ArrayList(u8) = .empty;
    defer pending.deinit(gpa);
    for (0..line_count) |_| try pending.appendSlice(gpa, line);

    const t0 = nsNow(io);
    var total: usize = 0;
    while (std.mem.indexOfScalar(u8, pending.items, '\n')) |nl_idx| {
        total += nl_idx;
        const rest_len = pending.items.len - (nl_idx + 1);
        if (rest_len > 0) {
            std.mem.copyForwards(u8, pending.items[0..rest_len], pending.items[nl_idx + 1 ..]);
        }
        pending.items.len = rest_len;
    }
    std.mem.doNotOptimizeAway(total);
    return nsNow(io) - t0;
}

fn benchTerminalLineFast(gpa: Allocator, io: Io) !i128 {
    const line_count = 4000;
    const line = "0123456789abcdef0123456789abcdef\n";
    var splitter: cmd_terminal.LineSplitter = .{};
    defer splitter.deinit(gpa);
    for (0..line_count) |_| try splitter.append(gpa, line);

    const t0 = nsNow(io);
    var total: usize = 0;
    while (splitter.nextLine()) |ln| total += ln.len;
    splitter.compact();
    std.mem.doNotOptimizeAway(total);
    return nsNow(io) - t0;
}

fn benchWireProto(gpa: Allocator, io: Io) !i128 {
    const iters: u64 = 100_000;
    const payload = "0123456789abcdef0123456789abcdef";
    const t0 = nsNow(io);
    var acc: u64 = 0;
    for (0..iters) |i| {
        const msg = try forward.encodeForwardMsg(gpa, i + 1, payload, 1);
        defer gpa.free(msg);
        const parsed = try forward.parseForwardMsg(msg);
        acc +%= parsed.fd +% parsed.msg.len +% parsed.flag;
    }
    std.mem.doNotOptimizeAway(acc);
    return nsNow(io) - t0;
}

fn benchCryptoSsFast(gpa: Allocator, io: Io) !i128 {
    const iters: u64 = 2000;
    const key = crypto_ss.masterKeyForAuth("secret-pw", "123456789");
    var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
    io.random(&seed);
    var csprng = std.Random.DefaultCsprng.init(seed);

    var pt: [16 * 1024]u8 = undefined;
    for (&pt, 0..) |*b, i| b.* = @truncate(i);
    var ct_buf: [crypto_ss.salt_len + pt.len + crypto_ss.tag_len]u8 = undefined;
    var dec_buf: std.ArrayList(u8) = .empty;
    defer dec_buf.deinit(gpa);

    const t0 = nsNow(io);
    var acc: u8 = 0;
    for (0..iters) |_| {
        crypto_ss.encryptPacketInto(&ct_buf, csprng.random(), key, &pt);
        const dec = try crypto_ss.decryptPacketInto(&dec_buf, gpa, key, &ct_buf);
        acc ^= dec[0];
    }
    std.mem.doNotOptimizeAway(acc);
    return nsNow(io) - t0;
}

fn benchLoopbackMux(gpa: Allocator, io: Io) !i128 {
    const chunks: u64 = 1024; // 16 MiB
    const chunk_len = 16 * 1024;
    var srv = try (try Io.net.IpAddress.parseIp4("127.0.0.1", 0)).listen(io, .{ .reuse_address = true });
    defer srv.deinit(io);
    const port = srv.socket.address.getPort();

    const EchoRelay = struct {
        fn run(s: *Io.net.Server, s_io: Io, alloc: Allocator) !void {
            const conn = try s.accept(s_io);
            defer conn.close(s_io);

            var r = conn.reader(s_io, &.{});
            var hdr: [5]u8 = undefined;
            try r.interface.readSliceAll(&hdr);
            const auth_len = std.mem.readInt(u32, hdr[0..4], .big) - 1;
            const auth_buf = try alloc.alloc(u8, auth_len);
            defer alloc.free(auth_buf);
            if (auth_len > 0) try r.interface.readSliceAll(auth_buf);

            const fd_body = try forward.encodeForwardConnect(alloc, 42);
            defer alloc.free(fd_body);
            try relay.TestServer.writeFrame(conn, s_io, .forward_fd, fd_body);

            const peer_body = try forward.encodeForwardConnect(alloc, 1);
            defer alloc.free(peer_body);
            try relay.TestServer.writeFrame(conn, s_io, .forward_connect, peer_body);

            var rbuf: [32 * 1024]u8 = undefined;
            var wbuf: [32 * 1024]u8 = undefined;
            var sr = conn.reader(s_io, &rbuf);
            var sw = conn.writer(s_io, &wbuf);
            var scratch: [32 * 1024]u8 = undefined;
            for (0..chunks) |_| {
                try sr.interface.readSliceAll(&hdr);
                const total = std.mem.readInt(u32, hdr[0..4], .big);
                const body = scratch[0 .. total - 1];
                if (body.len > 0) try sr.interface.readSliceAll(body);
                try sw.interface.writeAll(&hdr);
                if (body.len > 0) try sw.interface.writeAll(body);
                try sw.interface.flush();
            }
        }
    };

    var task = try io.concurrent(EchoRelay.run, .{ &srv, io, gpa });
    var task_done = false;
    defer if (!task_done) {
        task.cancel(io) catch {};
    };

    var tr = try transport.RelayTransport.connect(gpa, io, "127.0.0.1", port, "cer-bench");
    defer tr.close();

    const payload = try gpa.alloc(u8, chunk_len);
    defer gpa.free(payload);
    @memset(payload, 0x5a);

    const Receiver = struct {
        fn run(t: *transport.RelayTransport, alloc: Allocator) !u64 {
            var got: u64 = 0;
            for (0..chunks) |_| {
                const frame = (try t.recvMux(alloc)) orelse return error.UnexpectedEof;
                defer frame.deinit(alloc);
                got += frame.payload().len;
            }
            return got;
        }
    };

    const t0 = nsNow(io);
    var rx_task = try io.concurrent(Receiver.run, .{ &tr, gpa });
    var rx_done = false;
    defer if (!rx_done) {
        _ = rx_task.cancel(io) catch {};
    };
    for (0..chunks) |_| {
        try tr.sendMux(.data, 1, payload);
    }
    const rx_bytes = try rx_task.await(io);
    rx_done = true;
    std.mem.doNotOptimizeAway(rx_bytes);
    const elapsed = nsNow(io) - t0;
    try task.await(io);
    task_done = true;
    return elapsed;
}

pub fn main(init: std.process.Init) !void {
    var out_buf: [4096]u8 = undefined;
    var out_w: Io.File.Writer = .initStreaming(.stdout(), init.io, &out_buf);
    const w = &out_w.interface;
    const gpa = init.gpa;
    const io = init.io;

    try w.print("todeskcli benchmark ({s})\n", .{@tagName(@import("builtin").mode)});
    try w.print("{s:<36} {s:>12}  {s:>15}  {s:>14}\n", .{ "Benchmark", "Elapsed", "Latency", "Throughput" });

    const exec_naive = try benchExecScanNaive(gpa, io);
    const exec_fast = try benchExecScanFast(gpa, io);
    try report(w, "exec_scan_naive (4MiB/1KiB)", exec_naive, 4096, 4 * 1024 * 1024);
    try report(w, "exec_scan_fast (4MiB/1KiB)", exec_fast, 4096, 4 * 1024 * 1024);

    const term_naive = try benchTerminalLineShiftNaive(gpa, io);
    const term_fast = try benchTerminalLineFast(gpa, io);
    try report(w, "terminal_line_shift_naive (4k)", term_naive, 4000, 4000 * 33);
    try report(w, "terminal_line_fast (4k)", term_fast, 4000, 4000 * 33);

    try report(w, "wire_forward_roundtrip (100k)", try benchWireProto(gpa, io), 100_000, 0);
    try report(w, "crypto_ss_16k_fast (2k)", try benchCryptoSsFast(gpa, io), 2000, 2000 * 16 * 1024);
    try report(w, "loopback_relay_mux (16MiB/16KiB)", try benchLoopbackMux(gpa, io), 1024, 16 * 1024 * 1024);
    try w.print("speedup exec_scan: {d:.1}x, terminal_line: {d:.1}x\n", .{
        @as(f64, @floatFromInt(exec_naive)) / @as(f64, @floatFromInt(@max(exec_fast, 1))),
        @as(f64, @floatFromInt(term_naive)) / @as(f64, @floatFromInt(@max(term_fast, 1))),
    });
    try w.flush();
}
