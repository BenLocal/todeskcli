// SPDX-License-Identifier: Apache-2.0
//! Shared CLI context, exit codes, config loading, and option helpers (spec §3, §9).
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const config = @import("config.zig");
const ipc = @import("ipc.zig");
const local = @import("proto/local.zig");
const proto_portmap = @import("proto/portmap.zig");

pub var log_level: std.log.Level = .warn;

pub const Exit = enum(u8) {
    ok = 0,
    other = 1,
    usage = 2,
    not_signed_in = 3,
    no_device = 4,
    connect = 5,
    remote = 6,
    interrupted = 130,
    _,
};

pub const App = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    env: *const std.process.Environ.Map,
    out: *Io.Writer,
    err: *Io.Writer,
    /// Optional explicit IPC override (used by E2E tests and flags).
    ipc_override: ?[]const u8 = null,

    pub fn fail(app: *App, code: Exit, comptime fmt: []const u8, args: anytype) Exit {
        app.err.print(fmt ++ "\n", args) catch {};
        return code;
    }

    pub fn configPath(app: *App) ![]const u8 {
        return config.resolvePath(app.arena, app.env);
    }

    /// Resolves control-plane address: override -> TODESKCLI_IPC_ADDR -> config.ipc_addr -> default.
    pub fn ipcAddr(app: *App, cfg: config.Config) []const u8 {
        if (app.ipc_override) |o| if (o.len != 0) return o;
        if (app.env.get("TODESKCLI_IPC_ADDR")) |e| if (e.len != 0) return e;
        if (cfg.ipc_addr.len != 0) return cfg.ipc_addr;
        return ipc.default_addr;
    }

    /// Resolves numeric user ID: TODESKCLI_USER_ID -> config.user_id -> "".
    pub fn userId(app: *App, cfg: config.Config) []const u8 {
        if (app.env.get("TODESKCLI_USER_ID")) |u| if (u.len != 0) return u;
        return cfg.user_id;
    }

    /// Resolves numeric user ID, falling back to non-sensitive local ToDesk data files
    /// (`devicealias.json` / `apps_<userid>.json`) when neither env nor config sets one.
    pub fn resolveUserId(app: *App, cfg: config.Config, local_device_id: []const u8) []const u8 {
        const explicit = app.userId(cfg);
        if (explicit.len != 0) return explicit;
        return config.discoverToDeskUserId(app.arena, app.io, app.env, local_device_id) orelse "";
    }

    pub fn loadConfigBestEffort(app: *App) !config.Config {
        const path = app.configPath() catch |err| switch (err) {
            error.NoConfigPath => return .{},
            else => |e| return e,
        };
        return config.load(app.arena, app.io, path) catch |err| {
            switch (err) {
                error.InsecurePermissions => _ = app.fail(.other, "{s} is accessible by group/other; fix with: chmod 600 {s}", .{ path, path }),
                error.InvalidConfig => _ = app.fail(.other, "{s} is not a valid todeskcli config", .{path}),
                else => _ = app.fail(.other, "cannot read {s}: {t}", .{ path, err }),
            }
            return error.Reported;
        };
    }

    pub fn errorExit(app: *App, err: anyerror) Exit {
        return switch (err) {
            error.Reported => .other,
            error.NotSignedIn => app.fail(.not_signed_in, "ToDesk_Service is not signed in (code 10027)", .{}),
            error.ConnectionRefused, error.NetworkUnreachable, error.EndOfStream => app.fail(.connect, "cannot reach ToDesk_Service IPC: {t}", .{err}),
            else => app.fail(.other, "error: {t}", .{err}),
        };
    }

    pub fn failCenterError(app: *App, resp: []const u8, check_portmap_inner: bool) ?Exit {
        if (local.parseErrorResp(resp)) |e| {
            if (e.code == local.center_code.not_signed_in) {
                return app.fail(.not_signed_in, "ToDesk_Service is not signed in (code {d})", .{e.code});
            }
            return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
        }
        if (check_portmap_inner) {
            if (local.parseCenterNotify(resp)) |notify| {
                if (proto_portmap.parseInnerError(notify.payload)) |e| {
                    if (e.code == local.center_code.not_signed_in) {
                        return app.fail(.not_signed_in, "ToDesk_Service is not signed in (code {d})", .{e.code});
                    }
                    if (e.code == local.center_code.same_account_required) {
                        return app.fail(
                            .remote,
                            "remote error code {d}: {s} (remote device must sign in with the same ToDesk account; check `todeskcli device list` same_account)",
                            .{ e.code, e.message },
                        );
                    }
                    return app.fail(.remote, "remote error code {d}: {s}", .{ e.code, e.message });
                }
            }
        }
        return null;
    }
};

pub fn runHeartbeat(io: Io, session: anytype, interval_s: i64, stop: ?*const std.atomic.Value(bool)) void {
    while (stop == null or !stop.?.load(.acquire)) {
        io.sleep(Io.Duration.fromSeconds(interval_s), .awake) catch break;
        if (stop) |s| if (s.load(.acquire)) break;
        session.sendHeartbeat() catch break;
    }
}

pub fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub fn isFlag(a: []const u8, long: []const u8, short: []const u8) bool {
    return eql(a, long) or (short.len != 0 and eql(a, short));
}
