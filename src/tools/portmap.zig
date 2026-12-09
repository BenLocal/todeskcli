// SPDX-License-Identifier: Apache-2.0
//! Port-mapping tunnel engine and stdio proxy bridge (spec §6.5, §7, §9.1).
//! Orchestrates Control-Plane ticket acquisition (`field 170`), `forward.proto` TCP relay
//! transport, bounded stream queues (`64` frames, `16 KiB` chunks, `128` max streams),
//! exponential reconnect backoff (`1 s..60 s`), and `SIGINT`/`SIGTERM` cleanup.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const net = std.Io.net;
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const ipc = @import("../ipc.zig");
const interrupts = @import("../interrupts.zig");
const transport = @import("../transport.zig");
const local = @import("../proto/local.zig");
const pm = @import("../proto/portmap.zig");

const log = std.log.scoped(.portmap);

pub const max_chunk_size: usize = 16 * 1024;
pub const max_streams_per_rule: usize = 128;
pub const stream_queue_capacity: usize = 64;
pub const stream_open_timeout_s: i64 = 12;
pub const heartbeat_interval_s: i64 = 15;
pub const max_backoff_s: u32 = 60;
pub const stable_reset_s: i64 = 60;

pub const TicketOutcome = union(enum) {
    ok: pm.ConnectResult,
    exit: Exit,
};

pub const Response = enum(u64) {
    connect = 20,
    rule_list = 20041,
    rule_mutation = 20042,
};

fn matchPortmapResponse(response: Response, frame: []const u8) bool {
    const notify = local.parseCenterNotify(frame) orelse return false;
    if (local.parseErrorResp(frame) != null) return true;
    if (notify.msg_id == local.center_msg.port_mapping_connect_resp) {
        const envelope = pm.unwrapEnvelope(notify.payload);
        if (envelope.sub_op == 0 or envelope.sub_op == @backingInt(response)) return true;
    }
    return false;
}

/// Wait for the matching Center response, ignoring unsolicited notifications.
/// The caller owns the returned frame.
pub fn recvResponse(client: *ipc.Client, response: Response) ![]u8 {
    return client.recvMatching(response, matchPortmapResponse);
}

pub const BackendOutcome = union(enum) {
    ok: transport.Backend,
    exit: Exit,
};

pub fn resolveBackend(app: *App, cfg_transport: []const u8) BackendOutcome {
    if (app.env.get("TODESKCLI_TRANSPORT")) |ev| {
        if (ev.len != 0) {
            return .{ .ok = transport.Backend.parse(ev) orelse return .{
                .exit = app.fail(.usage, "invalid TODESKCLI_TRANSPORT (expected auto|webrtc|relay): {s}", .{ev}),
            } };
        }
    }
    if (cfg_transport.len != 0) {
        return .{ .ok = transport.Backend.parse(cfg_transport) orelse return .{
            .exit = app.fail(.usage, "invalid transport in config.json (expected auto|webrtc|relay): {s}", .{cfg_transport}),
        } };
    }
    return .{ .ok = .auto };
}

/// Requests a `LocalPortMappingConnectReq` (`field 170`) ticket from `ToDesk_Service`.
pub fn acquirePortmapTicket(
    app: *App,
    ipc_addr: []const u8,
    target_id: []const u8,
    backend: transport.Backend,
) !TicketOutcome {
    if (backend == .webrtc) {
        transport.selectRelayBackend(backend, "0.0.0.0", 1, "x") catch {
            return .{ .exit = app.fail(.other, "TODESKCLI_TRANSPORT=webrtc requires building with -Dwebrtc=true", .{}) };
        };
    }

    var client = ipc.Client.connect(app.gpa, app.io, ipc_addr) catch |err| {
        return .{ .exit = app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ ipc_addr, err }) };
    };
    defer client.close();

    _ = try client.handshakeAuth(app.arena);
    const req = try pm.encodeConnectReq(app.gpa, target_id);
    defer app.gpa.free(req);
    try client.sendFrame(req);

    const resp = recvResponse(&client, .connect) catch |err| {
        return .{ .exit = app.fail(.connect, "failed reading portmap connect ticket: {t}", .{err}) };
    };
    defer app.gpa.free(resp);

    if (app.failCenterError(resp, true)) |code| return .{ .exit = code };

    const notify = local.parseCenterNotify(resp) orelse {
        return .{ .exit = app.fail(.remote, "unexpected response to portmap connect request", .{}) };
    };

    const ticket = pm.parseConnectResult(app.arena, notify.payload) catch |err| switch (err) {
        error.RemoteError => return .{ .exit = app.fail(.remote, "portmap connect rejected by Center", .{}) },
        else => return .{ .exit = app.fail(.remote, "cannot parse portmap connect ticket: {t}", .{err}) },
    };

    transport.selectRelayBackend(backend, ticket.server, ticket.port, ticket.cer) catch |err| switch (err) {
        error.WebRtcNotBuilt => return .{ .exit = app.fail(.other, "TODESKCLI_TRANSPORT=webrtc requires -Dwebrtc=true", .{}) },
        error.NoRelayEndpoint => return .{ .exit = app.fail(.remote, "Center did not return a TCP relay endpoint for {s}", .{target_id}) },
    };
    if (ticket.port > std.math.maxInt(u16)) {
        return .{ .exit = app.fail(.remote, "invalid relay port {d}", .{ticket.port}) };
    }
    return .{ .ok = ticket };
}

const StreamState = struct {
    id: u32,
    gpa: Allocator,
    io: Io,
    sock: net.Stream,
    queue: Io.Queue(transport.OwnedMuxFrame),
    queue_buf: [stream_queue_capacity]transport.OwnedMuxFrame = undefined,
    open_ev: Io.Event = .unset,
    open_ok: std.atomic.Value(bool) = .init(false),
    closed: std.atomic.Value(bool) = .init(false),
    refs: std.atomic.Value(u32) = .init(2),

    fn create(gpa: Allocator, io: Io, id: u32, sock: net.Stream) Allocator.Error!*StreamState {
        const s = try gpa.create(StreamState);
        s.* = .{
            .id = id,
            .gpa = gpa,
            .io = io,
            .sock = sock,
            .queue = .init(&s.queue_buf),
        };
        s.queue = .init(&s.queue_buf);
        return s;
    }

    fn retain(s: *StreamState) void {
        _ = s.refs.fetchAdd(1, .monotonic);
    }

    fn release(s: *StreamState) void {
        if (s.refs.fetchSub(1, .acq_rel) == 1) s.destroyFinal();
    }

    fn closeQueueOnly(s: *StreamState) void {
        s.queue.close(s.io);
        s.open_ev.set(s.io);
    }

    fn shutdownAndCloseQueue(s: *StreamState) void {
        if (!s.closed.swap(true, .acq_rel)) {
            s.queue.close(s.io);
            s.sock.shutdown(s.io, .both) catch {};
            s.open_ev.set(s.io);
        }
    }

    fn destroyFinal(s: *StreamState) void {
        s.shutdownAndCloseQueue();
        // Drain any remaining buffered frames after queue.close().
        var one: [1]transport.OwnedMuxFrame = undefined;
        while (true) {
            const n = s.queue.getUncancelable(s.io, &one, 1) catch break;
            if (n == 0) break;
            one[0].deinit(s.gpa);
        }
        s.sock.close(s.io);
        s.gpa.destroy(s);
    }
};

const RelaySession = struct {
    gpa: Allocator,
    io: Io,
    tr: transport.RelayTransport,
    mu: Io.Mutex = .init,
    streams: std.AutoHashMapUnmanaged(u32, *StreamState) = .empty,
    next_stream_id: *std.atomic.Value(u32),
    stream_group: Io.Group = .init,
    dead: std.atomic.Value(bool) = .init(false),
    done_ev: Io.Event = .unset,

    fn openAndRegisterStream(
        self: *RelaySession,
        sock: net.Stream,
    ) !?*StreamState {
        try self.mu.lock(self.io);
        defer self.mu.unlock(self.io);
        if (self.dead.load(.acquire)) return null;
        if (self.streams.count() >= max_streams_per_rule) return null;

        var id: u32 = 0;
        var tries: usize = 0;
        while (tries < max_streams_per_rule + 4) : (tries += 1) {
            const cand = self.next_stream_id.fetchAdd(1, .monotonic);
            if (cand != 0 and !self.streams.contains(cand)) {
                id = cand;
                break;
            }
        }
        if (id == 0) return null;

        const st = try StreamState.create(self.gpa, self.io, id, sock);
        errdefer st.destroyFinal();
        try self.streams.put(self.gpa, id, st);
        return st;
    }

    fn lookupStream(self: *RelaySession, id: u32) ?*StreamState {
        self.mu.lock(self.io) catch return null;
        defer self.mu.unlock(self.io);
        const st = self.streams.get(id) orelse return null;
        st.retain();
        return st;
    }

    fn takeStream(self: *RelaySession, id: u32) ?*StreamState {
        self.mu.lock(self.io) catch return null;
        defer self.mu.unlock(self.io);
        if (self.streams.fetchRemove(id)) |kv| return kv.value;
        return null;
    }

    fn closeAllStreams(self: *RelaySession) void {
        self.dead.store(true, .release);
        self.mu.lock(self.io) catch return;
        defer self.mu.unlock(self.io);
        var it = self.streams.valueIterator();
        while (it.next()) |st_ptr| {
            st_ptr.*.shutdownAndCloseQueue();
        }
    }

    fn destroy(self: *RelaySession) void {
        self.closeAllStreams();
        self.tr.shutdown();
        self.stream_group.await(self.io) catch {};
        self.mu.lock(self.io) catch {};
        var it = self.streams.valueIterator();
        while (it.next()) |st_ptr| {
            st_ptr.*.release();
        }
        self.streams.deinit(self.gpa);
        self.mu.unlock(self.io);
        self.tr.close();
        self.gpa.destroy(self);
    }

    fn runStream(self: *RelaySession, st: *StreamState, spec: pm.ForwardSpec) Io.Cancelable!void {
        defer {
            if (self.takeStream(st.id)) |in_map| {
                in_map.release();
            }
            st.release();
        }

        self.tr.sendOpen(st.id, spec.target_host, spec.target_port) catch {
            st.shutdownAndCloseQueue();
            return;
        };

        st.open_ev.waitTimeout(self.io, .{ .duration = .{
            .raw = Io.Duration.fromSeconds(stream_open_timeout_s),
            .clock = .awake,
        } }) catch {
            log.warn("stream {d} SYN timed out for {s}:{d}", .{ st.id, spec.target_host, spec.target_port });
            self.tr.sendMux(.close, st.id, &.{}) catch {};
            st.shutdownAndCloseQueue();
            return;
        };

        if (!st.open_ok.load(.acquire) or st.closed.load(.acquire)) {
            st.shutdownAndCloseQueue();
            return;
        }

        const Writer = struct {
            fn loop(stream: *StreamState) void {
                var wbuf: [max_chunk_size]u8 = undefined;
                var w = stream.sock.writer(stream.io, &wbuf);
                var batch: [16]transport.OwnedMuxFrame = undefined;
                var failed = false;
                while (!stream.closed.load(.acquire)) {
                    const n = stream.queue.get(stream.io, &batch, 1) catch break;
                    for (batch[0..n]) |frame| {
                        defer frame.deinit(stream.gpa);
                        if (!failed and !stream.closed.load(.acquire)) {
                            const data = frame.payload();
                            if (data.len > 0) {
                                w.interface.writeAll(data) catch {
                                    failed = true;
                                };
                            }
                        }
                    }
                    if (failed or stream.closed.load(.acquire)) break;
                    w.interface.flush() catch break;
                }
                if (!failed and !stream.closed.load(.acquire)) {
                    stream.sock.shutdown(stream.io, .send) catch {};
                } else {
                    stream.shutdownAndCloseQueue();
                }
            }
        };

        var writer_task = self.io.concurrent(Writer.loop, .{st}) catch {
            st.shutdownAndCloseQueue();
            return;
        };

        var rbuf: [max_chunk_size]u8 = undefined;
        var r = st.sock.reader(self.io, &rbuf);
        var buf: [max_chunk_size]u8 = undefined;
        while (!st.closed.load(.acquire) and !self.dead.load(.acquire)) {
            var iov: [1][]u8 = .{&buf};
            const n = r.interface.readVec(&iov) catch break;
            if (n == 0) continue;
            self.tr.sendMux(.data, st.id, buf[0..n]) catch break;
        }
        self.tr.sendMux(.close, st.id, &.{}) catch {};
        writer_task.await(self.io);
        st.shutdownAndCloseQueue();
    }

    fn recvLoop(self: *RelaySession) Io.Cancelable!void {
        defer {
            self.closeAllStreams();
            self.done_ev.set(self.io);
        }
        while (!self.dead.load(.acquire)) {
            const mux = self.tr.recvMux(self.gpa) catch |err| {
                log.info("portmap relay read ended: {t}", .{err});
                break;
            } orelse break;
            var consumed = false;
            defer if (!consumed) mux.deinit(self.gpa);

            switch (mux.op) {
                .open_ok => {
                    if (self.lookupStream(mux.stream_id)) |st| {
                        defer st.release();
                        st.open_ok.store(true, .release);
                        st.open_ev.set(self.io);
                    }
                },
                .open_err => {
                    if (self.lookupStream(mux.stream_id)) |st| {
                        defer st.release();
                        log.warn("remote rejected stream {d}", .{mux.stream_id});
                        st.open_ok.store(false, .release);
                        st.open_ev.set(self.io);
                        st.shutdownAndCloseQueue();
                    }
                },
                .data => {
                    if (self.lookupStream(mux.stream_id)) |st| {
                        defer st.release();
                        const pushed = st.queue.put(self.io, &.{mux}, 0) catch 0;
                        if (pushed == 1) {
                            consumed = true;
                        } else {
                            log.warn("closing slow stream {d} (queue full)", .{mux.stream_id});
                            self.tr.sendMux(.close, mux.stream_id, &.{}) catch {};
                            st.shutdownAndCloseQueue();
                        }
                    }
                },
                .close => {
                    if (self.lookupStream(mux.stream_id)) |st| {
                        defer st.release();
                        st.closeQueueOnly();
                    }
                },
                else => {},
            }
        }
    }

    fn heartbeatLoop(self: *RelaySession) Io.Cancelable!void {
        app_mod.runHeartbeat(self.io, &self.tr, heartbeat_interval_s, &self.dead);
    }
};

pub const TunnelOpts = struct {
    ipc_addr: []const u8,
    target_id: []const u8,
    specs: []const pm.ForwardSpec,
    backend: transport.Backend = .auto,
    no_reconnect: bool = false,
    /// Optional accept limit used by deterministic E2E tests.
    max_accepts: ?usize = null,
    /// Optional shutdown check hook/event for testing.
    external_stop: ?*const std.atomic.Value(bool) = null,
    /// Optional readiness notification for loopback E2E tests.
    ready_ev: ?*Io.Event = null,
    first_bound_port: ?*std.atomic.Value(u16) = null,
};

const ListenerState = struct {
    spec: pm.ForwardSpec,
    srv: net.Server,
    accepts: std.atomic.Value(usize) = .init(0),
};

const TunnelController = struct {
    gpa: Allocator,
    io: Io,
    mu: Io.Mutex = .init,
    active_session: ?*RelaySession = null,
    next_stream_id: std.atomic.Value(u32) = .init(1),
    stop: std.atomic.Value(bool) = .init(false),
    max_accepts: ?usize = null,
    external_stop: ?*const std.atomic.Value(bool) = null,

    fn shouldStop(c: *const TunnelController) bool {
        if (c.stop.load(.acquire) or interrupts.shutdownRequested()) return true;
        if (c.external_stop) |ext| {
            if (ext.load(.acquire)) return true;
        }
        return false;
    }

    fn acceptLoop(c: *TunnelController, l: *ListenerState) Io.Cancelable!void {
        while (!c.shouldStop()) {
            const client = l.srv.accept(c.io) catch break;
            ipc.setTcpNoDelay(client);
            if (c.shouldStop()) {
                client.close(c.io);
                break;
            }

            c.mu.lock(c.io) catch {
                client.close(c.io);
                break;
            };
            const sess_opt = c.active_session;
            if (sess_opt == null) {
                c.mu.unlock(c.io);
                client.close(c.io);
                continue;
            }
            const sess = sess_opt.?;
            const st = sess.openAndRegisterStream(client) catch null;
            if (st == null) {
                c.mu.unlock(c.io);
                client.close(c.io);
                continue;
            }
            sess.stream_group.concurrent(c.io, RelaySession.runStream, .{ sess, st.?, l.spec }) catch {
                c.mu.unlock(c.io);
                if (sess.takeStream(st.?.id)) |in_map| in_map.release();
                st.?.release();
                continue;
            };
            c.mu.unlock(c.io);

            const n = l.accepts.fetchAdd(1, .acq_rel) + 1;
            if (c.max_accepts) |limit| {
                if (n >= limit) break;
            }
        }
    }
};

fn parseBindAddress(bind_host: []const u8, port: u16) !net.IpAddress {
    return net.IpAddress.parse(bind_host, port) catch return error.InvalidAddress;
}

fn allListenersReachedLimit(listeners: []const ListenerState, max_accepts: ?usize) bool {
    const limit = max_accepts orelse return false;
    for (listeners) |*l| {
        if (l.accepts.load(.acquire) < limit) return false;
    }
    return true;
}

pub fn runTunnel(app: *App, opts: TunnelOpts) !Exit {
    interrupts.installShutdownHandlers();

    const initial_ticket = switch (try acquirePortmapTicket(app, opts.ipc_addr, opts.target_id, opts.backend)) {
        .ok => |t| t,
        .exit => |code| return code,
    };

    var current_tr: ?transport.RelayTransport = transport.RelayTransport.connect(
        app.gpa,
        app.io,
        initial_ticket.server,
        @intCast(initial_ticket.port),
        initial_ticket.cer,
    ) catch |err| {
        return app.fail(.connect, "cannot connect portmap relay {s}:{d}: {t}", .{ initial_ticket.server, initial_ticket.port, err });
    };
    errdefer if (current_tr) |*t| t.close();

    // Bind local TCP listeners once relay is ready; keep listeners open across reconnects (spec §7.3).
    const listeners = try app.gpa.alloc(ListenerState, opts.specs.len);
    var bound_count: usize = 0;
    errdefer {
        for (listeners[0..bound_count]) |*l| l.srv.deinit(app.io);
        app.gpa.free(listeners);
    }
    for (opts.specs, 0..) |sp, idx| {
        const addr = parseBindAddress(sp.bind, sp.local_port) catch {
            return app.fail(.usage, "invalid bind IP address: {s}", .{sp.bind});
        };
        const srv = addr.listen(app.io, .{ .reuse_address = true }) catch |err| {
            return app.fail(.other, "cannot listen on {s}:{d}: {t}", .{ sp.bind, sp.local_port, err });
        };
        listeners[idx] = .{ .spec = sp, .srv = srv };
        bound_count += 1;
        const bound_port = srv.socket.address.getPort();
        if (idx == 0) {
            if (opts.first_bound_port) |p_out| p_out.store(bound_port, .release);
        }
        try app.err.print("Listening on {s}:{d} -> {s}:{d}\n", .{ sp.bind, bound_port, sp.target_host, sp.target_port });
    }
    try app.err.flush();

    var ctrl: TunnelController = .{
        .gpa = app.gpa,
        .io = app.io,
        .max_accepts = opts.max_accepts,
        .external_stop = opts.external_stop,
    };

    var accept_group: Io.Group = .init;
    for (listeners) |*l| {
        try accept_group.concurrent(app.io, TunnelController.acceptLoop, .{ &ctrl, l });
    }
    errdefer {
        ctrl.stop.store(true, .release);
        for (listeners) |*l| l.srv.deinit(app.io);
        accept_group.cancel(app.io);
    }

    var backoff_s: u32 = 1;
    var final_exit: Exit = .ok;

    while (!ctrl.shouldStop()) {
        const tr = current_tr orelse break;
        current_tr = null;

        const sess = try app.gpa.create(RelaySession);
        sess.* = .{
            .gpa = app.gpa,
            .io = app.io,
            .tr = tr,
            .next_stream_id = &ctrl.next_stream_id,
        };

        const connected_at = Io.Clock.awake.now(app.io);

        ctrl.mu.lock(app.io) catch {
            sess.destroy();
            break;
        };
        ctrl.active_session = sess;
        ctrl.mu.unlock(app.io);

        var session_group: Io.Group = .init;
        try session_group.concurrent(app.io, RelaySession.recvLoop, .{sess});
        try session_group.concurrent(app.io, RelaySession.heartbeatLoop, .{sess});
        if (opts.ready_ev) |ev| ev.set(app.io);

        // Wait for session close or accept limit without leaking/reusing closed transports.
        while (!ctrl.shouldStop()) {
            sess.done_ev.waitTimeout(app.io, .{ .duration = .{
                .raw = Io.Duration.fromMilliseconds(200),
                .clock = .awake,
            } }) catch |err| switch (err) {
                error.Timeout => {
                    if (allListenersReachedLimit(listeners, opts.max_accepts)) {
                        sess.mu.lock(app.io) catch {};
                        const open_streams = sess.streams.count();
                        sess.mu.unlock(app.io);
                        if (open_streams == 0) {
                            ctrl.stop.store(true, .release);
                            break;
                        }
                    }
                    continue;
                },
                error.Canceled => {
                    ctrl.stop.store(true, .release);
                    break;
                },
            };
            break;
        }

        ctrl.mu.lock(app.io) catch {};
        ctrl.active_session = null;
        ctrl.mu.unlock(app.io);

        sess.closeAllStreams();
        sess.tr.shutdown();
        session_group.cancel(app.io);
        sess.destroy();

        if (allListenersReachedLimit(listeners, opts.max_accepts)) {
            ctrl.stop.store(true, .release);
            break;
        }
        if (ctrl.shouldStop()) break;
        if (opts.no_reconnect) {
            final_exit = .connect;
            break;
        }

        const now = Io.Clock.awake.now(app.io);
        if (connected_at.durationTo(now).toSeconds() >= stable_reset_s) {
            backoff_s = 1;
        }

        while (!ctrl.shouldStop()) {
            log.warn("tunnel disconnected; reconnecting in {d}s", .{backoff_s});
            var slept_ms: u32 = 0;
            const target_ms = backoff_s * 1000;
            while (slept_ms < target_ms and !ctrl.shouldStop()) : (slept_ms += 200) {
                app.io.sleep(Io.Duration.fromMilliseconds(200), .awake) catch break;
            }
            if (ctrl.shouldStop()) break;
            backoff_s = @min(backoff_s * 2, max_backoff_s);

            // Re-acquire fresh ticket; terminal control errors stop retries immediately (spec §7.3).
            const next_ticket = switch (try acquirePortmapTicket(app, opts.ipc_addr, opts.target_id, opts.backend)) {
                .ok => |t| t,
                .exit => |code| {
                    if (code == .not_signed_in or code == .no_device) {
                        final_exit = code;
                        break;
                    }
                    continue;
                },
            };
            current_tr = transport.RelayTransport.connect(
                app.gpa,
                app.io,
                next_ticket.server,
                @intCast(next_ticket.port),
                next_ticket.cer,
            ) catch |err| {
                log.warn("relay reconnect failed: {t}", .{err});
                continue;
            };
            break;
        }
    }

    ctrl.stop.store(true, .release);
    for (listeners[0..bound_count]) |*l| l.srv.deinit(app.io);
    accept_group.cancel(app.io);
    app.gpa.free(listeners);

    if (interrupts.sigintReceived()) return .interrupted;
    if (interrupts.sigtermReceived()) return .ok;
    return final_exit;
}

/// Bridges arbitrary `Io.Reader` / `Io.Writer` (e.g. stdio) over one multiplexed stream (`stream_id=1`).
pub fn runProxyIo(
    app: *App,
    ipc_addr: []const u8,
    target_id: []const u8,
    host: []const u8,
    port: u16,
    backend: transport.Backend,
    in_reader: *Io.Reader,
    out_writer: *Io.Writer,
) !Exit {
    const ticket = switch (try acquirePortmapTicket(app, ipc_addr, target_id, backend)) {
        .ok => |t| t,
        .exit => |code| return code,
    };

    var tr = transport.RelayTransport.connect(app.gpa, app.io, ticket.server, @intCast(ticket.port), ticket.cer) catch |err| {
        return app.fail(.connect, "cannot connect proxy relay {s}:{d}: {t}", .{ ticket.server, ticket.port, err });
    };
    defer tr.close();

    const stream_id: u32 = 1;
    tr.sendOpen(stream_id, host, port) catch |err| {
        return app.fail(.connect, "failed sending proxy open frame: {t}", .{err});
    };

    var open_ev: Io.Event = .unset;
    var done_ev: Io.Event = .unset;
    var stop_flag = std.atomic.Value(bool).init(false);
    var open_ok = std.atomic.Value(bool).init(false);
    var write_failed = std.atomic.Value(bool).init(false);

    const Workers = struct {
        fn recvLoop(
            relay_tr: *transport.RelayTransport,
            gpa: Allocator,
            io: Io,
            sid: u32,
            out_w: *Io.Writer,
            o_ev: *Io.Event,
            o_ok: *std.atomic.Value(bool),
            d_ev: *Io.Event,
            stop: *std.atomic.Value(bool),
            w_fail: *std.atomic.Value(bool),
        ) void {
            defer {
                o_ev.set(io);
                stop.store(true, .release);
                d_ev.set(io);
            }
            while (!stop.load(.acquire)) {
                const mux = relay_tr.recvMux(gpa) catch break orelse break;
                defer mux.deinit(gpa);
                if (mux.stream_id != sid) continue;
                switch (mux.op) {
                    .open_ok => {
                        o_ok.store(true, .release);
                        o_ev.set(io);
                    },
                    .open_err => {
                        o_ok.store(false, .release);
                        o_ev.set(io);
                        break;
                    },
                    .data => {
                        if (mux.payload().len != 0) {
                            out_w.writeAll(mux.payload()) catch {
                                w_fail.store(true, .release);
                                break;
                            };
                            out_w.flush() catch {
                                w_fail.store(true, .release);
                                break;
                            };
                        }
                    },
                    .close => break,
                    else => {},
                }
            }
        }

        fn heartbeatLoop(relay_tr: *transport.RelayTransport, io: Io, stop: *std.atomic.Value(bool)) void {
            app_mod.runHeartbeat(io, relay_tr, heartbeat_interval_s, stop);
        }

        fn stdinLoop(
            relay_tr: *transport.RelayTransport,
            sid: u32,
            r: *Io.Reader,
            stop: *std.atomic.Value(bool),
        ) void {
            var buf: [max_chunk_size]u8 = undefined;
            while (!stop.load(.acquire)) {
                var iov: [1][]u8 = .{&buf};
                const n = r.readVec(&iov) catch break;
                if (n == 0) continue;
                relay_tr.sendMux(.data, sid, buf[0..n]) catch break;
            }
            relay_tr.sendMux(.close, sid, &.{}) catch {};
        }
    };

    var recv_task = try app.io.concurrent(Workers.recvLoop, .{
        &tr, app.gpa, app.io, stream_id, out_writer, &open_ev, &open_ok, &done_ev, &stop_flag, &write_failed,
    });
    errdefer recv_task.cancel(app.io);

    var timed_out = false;
    open_ev.waitTimeout(app.io, .{ .duration = .{
        .raw = Io.Duration.fromSeconds(stream_open_timeout_s),
        .clock = .awake,
    } }) catch |err| switch (err) {
        error.Timeout => timed_out = true,
        error.Canceled => {
            stop_flag.store(true, .release);
            tr.shutdown();
            recv_task.cancel(app.io);
            return .interrupted;
        },
    };

    if (timed_out or !open_ok.load(.acquire)) {
        stop_flag.store(true, .release);
        tr.shutdown();
        recv_task.cancel(app.io);
        if (timed_out) return app.fail(.remote, "proxy open timed out for {s}:{d}", .{ host, port });
        return app.fail(.remote, "remote device rejected proxy stream to {s}:{d}", .{ host, port });
    }

    var hb_task = try app.io.concurrent(Workers.heartbeatLoop, .{ &tr, app.io, &stop_flag });
    errdefer hb_task.cancel(app.io);
    var in_task = try app.io.concurrent(Workers.stdinLoop, .{ &tr, stream_id, in_reader, &stop_flag });
    errdefer in_task.cancel(app.io);

    done_ev.wait(app.io) catch {};
    stop_flag.store(true, .release);
    tr.shutdown();

    in_task.cancel(app.io);
    hb_task.cancel(app.io);
    recv_task.cancel(app.io);

    if (write_failed.load(.acquire)) return app.fail(.other, "failed writing proxy stdout", .{});
    return .ok;
}

pub fn runProxy(
    app: *App,
    ipc_addr: []const u8,
    target_id: []const u8,
    host: []const u8,
    port: u16,
    backend: transport.Backend,
) !Exit {
    var rbuf: [max_chunk_size]u8 = undefined;
    var r = Io.File.stdin().readerStreaming(app.io, &rbuf);
    return runProxyIo(app, ipc_addr, target_id, host, port, backend, &r.interface, app.out);
}
