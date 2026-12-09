// SPDX-License-Identifier: Apache-2.0
//! Shared remote CMD/PTY session client over local IPC (`ConnIdReq 0x801`),
//! `forward.proto` TCP relay, and SIP004 `xchacha20-ietf-poly1305` AEAD.
//! Used by `terminal`, `exec`, and `file`. Never logs passwords, `cer`, keys, or payloads.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const app_mod = @import("app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const ipc = @import("ipc.zig");
const relay = @import("relay.zig");
const target = @import("target.zig");
const tty = @import("tty.zig");
const crypto_ss = @import("crypto_ss.zig");
const wire = @import("wire.zig");
const local = @import("proto/local.zig");
const proto_term = @import("proto/terminal.zig");

const log = std.log.scoped(.cmd_session);

pub const normalizeDeviceQuery = target.normalizeDeviceQuery;
pub const isDirectDeviceCode = target.isDirectDeviceCode;

pub const ResolveOpts = struct {
    raw_query: []const u8,
    cli_user: ?[]const u8 = null,
    team_id: i32 = 0,
    cli_pass: ?[]const u8 = null,
    pass_stdin: bool = false,
    prompt_password: bool = true,
};

/// Parses shared `--user`, `--team`, `-p`/`--password`, `--password-stdin` flags.
/// Returns `true` if `args[i.*]` was consumed, `false` if unknown, or `error.Usage` after `app.fail(.usage, ...)`.
pub fn parseTargetFlag(app: *App, opts: *ResolveOpts, args: []const [:0]const u8, i: *usize) error{Usage}!bool {
    const a = args[i.*];
    if (eql(a, "--password-stdin")) {
        opts.pass_stdin = true;
        return true;
    }
    if (isFlag(a, "--password", "-p")) {
        i.* += 1;
        if (i.* >= args.len) {
            _ = app.fail(.usage, "missing argument after {s}", .{a});
            return error.Usage;
        }
        opts.cli_pass = args[i.*];
        return true;
    }
    if (eql(a, "--user")) {
        i.* += 1;
        if (i.* >= args.len) {
            _ = app.fail(.usage, "missing argument after --user", .{});
            return error.Usage;
        }
        opts.cli_user = args[i.*];
        return true;
    }
    if (eql(a, "--team")) {
        i.* += 1;
        if (i.* >= args.len) {
            _ = app.fail(.usage, "missing argument after --team", .{});
            return error.Usage;
        }
        opts.team_id = std.fmt.parseInt(i32, args[i.*], 10) catch {
            _ = app.fail(.usage, "invalid numeric team id: {s}", .{args[i.*]});
            return error.Usage;
        };
        return true;
    }
    return false;
}

pub const ResolvedTarget = struct {
    ipc_addr: []const u8,
    target_id: []const u8,
    target_alias: []const u8,
    external_device: bool,
    password: ?[]const u8,
};

pub const TargetResolution = union(enum) {
    ok: ResolvedTarget,
    exit: Exit,
};

pub fn resolvePassword(
    app: *App,
    cli_pass: ?[]const u8,
    pass_stdin: bool,
    prompt_if_tty: bool,
) !?[]const u8 {
    if (cli_pass) |p| return p;
    if (pass_stdin) return try tty.readPassword(app.arena, app.io, app.err, "");
    if (app.env.get("TODESKCLI_PASSWORD")) |ep| {
        if (ep.len != 0) return ep;
    }
    if (prompt_if_tty) {
        if (Io.File.stdin().isTty(app.io) catch false) {
            return tty.readPassword(app.arena, app.io, app.err, "Password (leave blank if none): ") catch null;
        }
    }
    return null;
}

pub fn resolveTarget(app: *App, opts: ResolveOpts) !TargetResolution {
    const query = try normalizeDeviceQuery(app.arena, opts.raw_query);
    const direct_code = isDirectDeviceCode(query);

    const cfg = try app.loadConfigBestEffort();
    const explicit_user = opts.cli_user != null or app.userId(cfg).len != 0;
    const can_use_device_code = direct_code and !explicit_user;
    const initial_uid_str = opts.cli_user orelse app.resolveUserId(cfg, "");
    if (initial_uid_str.len == 0 and !direct_code) {
        return .{ .exit = app.fail(
            .usage,
            "requires --user USER_ID, TODESKCLI_USER_ID, user_id in config.json, or a 9-digit device code",
            .{},
        ) };
    }
    const initial_uid: ?u64 = if (initial_uid_str.len != 0)
        std.fmt.parseInt(u64, initial_uid_str, 10) catch {
            return .{ .exit = app.fail(.usage, "invalid numeric user id: {s}", .{initial_uid_str}) };
        }
    else
        null;

    // Read explicit password flag/stdin/env before prompting so stdin isn't consumed ambiguously.
    var password = try resolvePassword(app, opts.cli_pass, opts.pass_stdin, false);
    const addr = app.ipcAddr(cfg);
    var target_id: []const u8 = query;
    var target_alias: []const u8 = "";
    var external_device = false;

    const skip_account_lookup = can_use_device_code and password != null and opts.team_id == 0;
    if (if (skip_account_lookup) null else initial_uid) |uid_hint| lookup: {
        var client = ipc.Client.connect(app.gpa, app.io, addr) catch |err| {
            return .{ .exit = app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ addr, err }) };
        };
        defer client.close();

        const auth_info = try client.handshakeAuth(app.arena);
        const uid = if (explicit_user or auth_info.device_id.len == 0)
            uid_hint
        else blk: {
            const resolved_uid_str = app.resolveUserId(cfg, auth_info.device_id);
            break :blk if (resolved_uid_str.len != 0)
                std.fmt.parseInt(u64, resolved_uid_str, 10) catch uid_hint
            else
                uid_hint;
        };

        const devices = switch (try target.fetchDevices(app, &client, uid, opts.team_id)) {
            .ok => |devs| devs,
            .end_of_stream => {
                if (can_use_device_code) {
                    external_device = true;
                    break :lookup;
                }
                return .{ .exit = app.fail(.connect, "failed reading device list response: EndOfStream", .{}) };
            },
            .not_signed_in => {
                if (can_use_device_code) {
                    external_device = true;
                    break :lookup;
                }
                return .{ .exit = app.fail(
                    .not_signed_in,
                    "Center rejected request with code {d} (not signed in or mismatched user_id={d})",
                    .{ local.center_code.not_signed_in, uid },
                ) };
            },
            .exit => |code| return .{ .exit = code },
        };

        switch (try target.matchDevice(app, devices, cfg.aliases, opts.raw_query, query, false)) {
            .not_found => {
                if (!direct_code) {
                    return .{ .exit = app.fail(.no_device, "device not found: {s}", .{opts.raw_query}) };
                }
                external_device = true;
            },
            .ok => |d| {
                target_id = d.id;
                target_alias = d.alias;
            },
            .exit => |code| return .{ .exit = code },
        }
    } else {
        external_device = true;
    }

    if (password == null and external_device and opts.prompt_password) {
        password = try resolvePassword(app, null, false, true);
    }

    return .{ .ok = .{
        .ipc_addr = addr,
        .target_id = target_id,
        .target_alias = target_alias,
        .external_device = external_device,
        .password = password,
    } };
}

pub const Event = union(enum) {
    output: []const u8,
    closed: void,
};

pub const OpenResult = union(enum) {
    ok: Session,
    exit: Exit,
};

fn matchCmdTicket(_: void, frame: []const u8) bool {
    const notify = local.parseCenterNotify(frame) orelse return false;
    if (notify.msg_id == local.center_msg.cmd_conn_res or local.parseErrorResp(frame) != null) return true;
    log.debug("skipping Center message {d} while waiting for CMD ticket", .{notify.msg_id});
    return false;
}

pub fn recvCmdTicketResponse(client: *ipc.Client) ![]u8 {
    return client.recvMatching({}, matchCmdTicket);
}

const AuthAttempt = union(enum) {
    ok: Session,
    exit: Exit,
    invalid_password,
};

pub const Session = struct {
    gpa: Allocator,
    io: Io,
    relay_client: relay.Client,
    master_key: [crypto_ss.key_len]u8,
    csprng: std.Random.DefaultCsprng,
    target_id: []const u8,
    target_alias: []const u8,
    external_device: bool,
    host_os: u32 = 0,
    host_name: []const u8 = "",
    host_version: []const u8 = "",
    support_raw_terminal: bool = false,
    write_lock: Io.Mutex = .init,

    pub fn open(app: *App, info: ResolvedTarget, retry_password: ?*const fn (*App) anyerror!?[]const u8) !OpenResult {
        var current = info;
        var prompt = retry_password;
        while (true) {
            switch (try openOnce(app, current)) {
                .ok => |session| return .{ .ok = session },
                .exit => |code| return .{ .exit = code },
                .invalid_password => {
                    const code = app.fail(.remote, "authentication failed: invalid password for {s}", .{info.target_id});
                    const read_password = prompt orelse return .{ .exit = code };
                    current.password = (try read_password(app)) orelse return .{ .exit = code };
                    prompt = null;
                },
            }
        }
    }

    fn openOnce(app: *App, info: ResolvedTarget) !AuthAttempt {
        var ticket_client = ipc.Client.connect(app.gpa, app.io, info.ipc_addr) catch |err| {
            return .{ .exit = app.fail(.connect, "cannot reach ToDesk_Service at {s}: {t}", .{ info.ipc_addr, err }) };
        };
        defer ticket_client.close();

        const auth_info = try ticket_client.handshakeAuth(app.arena);
        const conn_req = try proto_term.encodeCmdConnIdReq(app.gpa, info.target_id);
        defer app.gpa.free(conn_req);
        try ticket_client.sendFrame(conn_req);

        const conn_resp = recvCmdTicketResponse(&ticket_client) catch |err| {
            return .{ .exit = app.fail(.connect, "failed reading ConnIdReq ticket response: {t}", .{err}) };
        };
        defer app.gpa.free(conn_resp);

        const ticket = proto_term.parseCmdConnRes(app.arena, conn_resp) catch |err| switch (err) {
            error.NotSignedIn => return .{ .exit = app.fail(.not_signed_in, "ToDesk_Service is not signed in (code 10027)", .{}) },
            error.RemoteError => {
                if (local.parseErrorResp(conn_resp)) |e| {
                    return .{ .exit = app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message }) };
                }
                return .{ .exit = app.fail(.remote, "ConnIdReq rejected by Center", .{}) };
            },
            else => return .{ .exit = app.fail(.remote, "cannot parse ConnIdReq ticket: {t}", .{err}) },
        };

        if (ticket.relay_host.len == 0 or ticket.relay_port == 0 or ticket.cer.len == 0) {
            return .{ .exit = app.fail(.remote, "Center did not return a TCP relay ticket for {s}", .{info.target_id}) };
        }

        var rc = relay.Client.connect(app.gpa, app.io, ticket.relay_host, ticket.relay_port) catch |err| {
            return .{ .exit = app.fail(.connect, "cannot connect to relay {s}:{d}: {t}", .{ ticket.relay_host, ticket.relay_port, err }) };
        };
        var keep_relay = false;
        defer if (!keep_relay) rc.close();

        rc.handshake(ticket.cer) catch |err| switch (err) {
            error.PeerDisconnected => return .{ .exit = app.fail(.remote, "relay rejected or peer {s} disconnected during handshake", .{info.target_id}) },
            else => return .{ .exit = app.fail(.connect, "relay handshake failed on {s}:{d}: {t}", .{ ticket.relay_host, ticket.relay_port, err }) },
        };
        defer if (!keep_relay) rc.disconnectPeer();
        if (rc.relay_fd == 0) {
            return .{ .exit = app.fail(.connect, "relay did not assign a local connection ID", .{}) };
        }

        log.debug("relay connected host={s}:{d} relay_fd={d} peer_fd={d}", .{
            ticket.relay_host, ticket.relay_port, rc.relay_fd, rc.peer_fd,
        });

        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        app.io.random(&seed);
        var csprng = std.Random.DefaultCsprng.init(seed);
        defer std.crypto.secureZero(u8, &seed);

        var master_key = crypto_ss.masterKeyForAuth(info.password orelse "", info.target_id);
        defer std.crypto.secureZero(u8, &master_key);

        const auth_plain = try proto_term.encodeClientAuthRequest(app.gpa, .{
            .relay_fd = rc.relay_fd,
            .client_device_id = auth_info.device_id,
            .password = info.password orelse "",
        });
        defer {
            std.crypto.secureZero(u8, auth_plain);
            app.gpa.free(auth_plain);
        }

        const auth_enc = try crypto_ss.encryptPacketWithRandom(app.gpa, csprng.random(), master_key, auth_plain);
        defer app.gpa.free(auth_enc);

        rc.sendPeerAuth(auth_enc) catch |err| {
            return .{ .exit = app.fail(.connect, "failed sending peer auth request: {t}", .{err}) };
        };

        // Wait for HostToClient AuthResult (mtype=102).
        for (0..16) |_| {
            const frame = rc.recvFrame() catch |err| switch (err) {
                error.EndOfStream => return .{ .exit = app.fail(.remote, "peer {s} disconnected during authentication", .{info.target_id}) },
                else => return .{ .exit = app.fail(.connect, "failed reading peer auth response: {t}", .{err}) },
            };
            defer frame.deinit(app.gpa);

            switch (frame.msg_type) {
                .forward_break => continue,
                .forward_disconn, .disconn, .cmd_close => {
                    return .{ .exit = app.fail(.remote, "peer {s} closed connection during authentication", .{info.target_id}) };
                },
                .peer_auth => {
                    const prefixed = relay.Client.stripPeerPrefix(frame.body) catch {
                        return .{ .exit = app.fail(.remote, "malformed auth response from {s}", .{info.target_id}) };
                    };
                    log.debug("recv peer_auth len={d}", .{prefixed.payload.len});

                    var decrypted_buf: ?[]u8 = null;
                    defer if (decrypted_buf) |b| {
                        std.crypto.secureZero(u8, b);
                        app.gpa.free(b);
                    };

                    const h2c_bytes: []const u8 = blk: {
                        if (prefixed.payload.len >= crypto_ss.salt_len + crypto_ss.tag_len) {
                            if (crypto_ss.decryptPacket(app.gpa, master_key, prefixed.payload)) |pt| {
                                decrypted_buf = pt;
                                break :blk pt;
                            } else |_| {}
                        }
                        // Fallback ONLY for unencrypted error AuthResult (e.g. status=3 invalid_password).
                        break :blk prefixed.payload;
                    };

                    const h2c = proto_term.parseHostToClient(app.arena, h2c_bytes) catch {
                        return .{ .exit = app.fail(.remote, "cannot decrypt or parse auth response from {s} (check password)", .{info.target_id}) };
                    };
                    const ar = h2c.auth_result orelse {
                        return .{ .exit = app.fail(.remote, "unexpected auth response from {s}", .{info.target_id}) };
                    };
                    const first_nul = std.mem.indexOfScalar(u8, ar.session_key, 0);
                    const key_cstr = if (first_nul) |idx| ar.session_key[0..idx] else ar.session_key;
                    log.debug("auth status={d} host_os={d} host_name={s} host_ver={s} raw_term={} key_len={d} key_nul={?d}", .{
                        @backingInt(ar.status),
                        ar.host_os,
                        ar.host_name,
                        ar.host_version,
                        ar.support_raw_terminal,
                        ar.session_key.len,
                        first_nul,
                    });

                    switch (ar.status) {
                        .ok => {
                            if (decrypted_buf == null) {
                                return .{ .exit = app.fail(.remote, "rejected unencrypted auth success from {s}", .{info.target_id}) };
                            }
                            if (key_cstr.len != 0) {
                                master_key = crypto_ss.evpBytesToKey(key_cstr);
                            }
                            keep_relay = true;
                            return .{ .ok = .{
                                .gpa = app.gpa,
                                .io = app.io,
                                .relay_client = rc,
                                .master_key = master_key,
                                .csprng = csprng,
                                .target_id = info.target_id,
                                .target_alias = info.target_alias,
                                .external_device = info.external_device,
                                .host_os = ar.host_os,
                                .host_name = ar.host_name,
                                .host_version = ar.host_version,
                                .support_raw_terminal = ar.support_raw_terminal,
                            } };
                        },
                        .invalid_password => return .invalid_password,
                        .access_denied, .access_denied_2 => return .{ .exit = app.fail(.remote, "authentication failed: access denied by {s}", .{info.target_id}) },
                        .version_mismatch => return .{ .exit = app.fail(.remote, "authentication failed: protocol version mismatch", .{}) },
                        _ => return .{ .exit = app.fail(.remote, "authentication failed with status {d}", .{@backingInt(ar.status)}) },
                    }
                },
                else => {},
            }
        }
        return .{ .exit = app.fail(.remote, "timed out waiting for auth response from {s}", .{info.target_id}) };
    }

    pub fn close(s: *Session) void {
        const locked = if (s.write_lock.lock(s.io)) |_| true else |_| false;
        s.relay_client.disconnectPeer();
        if (locked) s.write_lock.unlock(s.io);
        std.crypto.secureZero(u8, &s.master_key);
        s.relay_client.close();
    }

    pub fn shutdown(s: *Session) void {
        s.relay_client.shutdown();
    }

    fn sendEncryptedPeerData(s: *Session, kind: []const u8, plain: []const u8) !void {
        // Lock covers both csprng.random() and relay_client write serialization.
        try s.write_lock.lock(s.io);
        defer s.write_lock.unlock(s.io);

        const enc = try crypto_ss.encryptPacketWithRandom(s.gpa, s.csprng.random(), s.master_key, plain);
        defer s.gpa.free(enc);

        log.debug("send peer_data kind={s} plain_len={d} enc_len={d}", .{ kind, plain.len, enc.len });
        try s.relay_client.sendPeerData(enc);
    }

    pub fn sendCmdText(s: *Session, text: []const u8, flag: bool) !void {
        const c2h = try proto_term.encodeClientCmdText(s.gpa, text, flag);
        defer s.gpa.free(c2h);
        try s.sendEncryptedPeerData("text", c2h);
    }

    pub fn sendHeartbeat(s: *Session) !void {
        try s.write_lock.lock(s.io);
        defer s.write_lock.unlock(s.io);
        try s.relay_client.sendHeartbeat(s.relay_client.relay_fd);
    }

    /// Reads the next peer output event, ignoring heartbeats and empty control frames.
    pub fn recvEvent(s: *Session, arena: Allocator) !Event {
        while (true) {
            const frame = s.relay_client.recvFrame() catch |err| switch (err) {
                error.EndOfStream => return .closed,
                else => return err,
            };
            defer frame.deinit(s.gpa);

            log.debug("recv frame mtype={d} len={d}", .{ @backingInt(frame.msg_type), frame.body.len });
            switch (frame.msg_type) {
                .forward_break => continue,
                .forward_disconn, .disconn, .cmd_close => return .closed,
                .peer_data => {
                    const prefixed = relay.Client.stripPeerPrefix(frame.body) catch |err| {
                        log.debug("peer_data strip failed ({t}, len={d})", .{ err, frame.body.len });
                        continue;
                    };
                    const pt = crypto_ss.decryptPacket(s.gpa, s.master_key, prefixed.payload) catch |err| {
                        log.debug("peer_data decrypt failed ({t}, peer_fd={d}, len={d})", .{ err, prefixed.peer_fd, prefixed.payload.len });
                        continue;
                    };
                    defer {
                        std.crypto.secureZero(u8, pt);
                        s.gpa.free(pt);
                    }

                    if (app_mod.log_level == .debug) {
                        var field_buf: [128]u8 = undefined;
                        var fbs = std.Io.Writer.fixed(&field_buf);
                        var fit = wire.Iterator.init(pt);
                        var count: usize = 0;
                        while (fit.next() catch null) |fld| {
                            if (count < 16) {
                                if (count > 0) fbs.writeByte(',') catch {};
                                fbs.print("{d}", .{fld.number}) catch {};
                            }
                            count += 1;
                        }
                        log.debug("h2c pt_len={d} peer_fd={d} fields=[{s}] (total={d})", .{
                            pt.len, prefixed.peer_fd, fbs.buffered(), count,
                        });
                    }

                    const h2c = proto_term.parseHostToClient(arena, pt) catch |err| {
                        log.debug("h2c parse failed ({t}, pt_len={d})", .{ err, pt.len });
                        continue;
                    };
                    var single: []const u8 = "";
                    var out_buf: std.ArrayList(u8) = .empty;
                    const pushSlice = struct {
                        fn add(a: Allocator, first: *[]const u8, list: *std.ArrayList(u8), data: []const u8) !void {
                            if (data.len == 0) return;
                            if (list.items.len == 0 and first.*.len == 0) {
                                first.* = data;
                            } else {
                                if (list.items.len == 0) try list.appendSlice(a, first.*);
                                try list.appendSlice(a, data);
                            }
                        }
                    }.add;

                    if (h2c.cmd_packet) |cp| {
                        log.debug("h2c cmd_packet type={d} text_len={d} has_payload={} has_pty_stream={}", .{
                            cp.packet_type,
                            cp.text.len,
                            cp.payload != null,
                            cp.pty_stream != null,
                        });
                        try pushSlice(arena, &single, &out_buf, cp.text);
                        if (cp.payload) |p| try pushSlice(arena, &single, &out_buf, p.data);
                        if (cp.pty_stream) |ps| try pushSlice(arena, &single, &out_buf, ps.data);
                    }
                    if (h2c.text_event) |te| {
                        log.debug("h2c text_event len={d} extra_len={d} flag={d}", .{ te.text.len, te.extra.len, te.flag });
                        try pushSlice(arena, &single, &out_buf, te.text);
                    }
                    if (out_buf.items.len != 0) return .{ .output = out_buf.items };
                    if (single.len != 0) return .{ .output = single };
                },
                else => {},
            }
        }
    }
};
