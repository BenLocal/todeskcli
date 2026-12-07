// SPDX-License-Identifier: Apache-2.0
//! Signal helpers (spec §3.2): ignore SIGPIPE on POSIX so broken pipes return WriteFailed.
const builtin = @import("builtin");
const std = @import("std");

pub fn ignoreBrokenPipe() void {
    if (builtin.os.tag == .windows) return;
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.PIPE, &act, null);
}
