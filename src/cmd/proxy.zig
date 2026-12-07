// SPDX-License-Identifier: Apache-2.0
//! `todeskcli proxy DEVICE HOST PORT` (spec §3.4, §7.4).
const std = @import("std");
const build_options = @import("build_options");
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 3) {
        return app.fail(.usage, "usage: todeskcli proxy DEVICE HOST PORT", .{});
    }
    const host = args[1];
    if (host.len == 0 or std.mem.indexOfAny(u8, host, " \t\r\n") != null) {
        return app.fail(.usage, "invalid target host: {s}", .{host});
    }
    const port = std.fmt.parseInt(u16, args[2], 10) catch {
        return app.fail(.usage, "invalid target port: {s}", .{args[2]});
    };
    if (port == 0) return app.fail(.usage, "target port must be 1..65535", .{});

    return app.fail(
        .other,
        "proxy data-plane tunnel is pending M2.5 Gate P2 (webrtc={s})",
        .{if (build_options.webrtc) "enabled" else "disabled"},
    );
}
