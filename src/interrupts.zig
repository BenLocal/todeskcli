// SPDX-License-Identifier: Apache-2.0
//! Signal helpers (spec §3.2, §7.5): ignore SIGPIPE and catch SIGINT/SIGTERM cleanly.
const builtin = @import("builtin");
const std = @import("std");

var sigint_flag = std.atomic.Value(bool).init(false);
var sigterm_flag = std.atomic.Value(bool).init(false);

pub fn ignoreBrokenPipe() void {
    if (builtin.os.tag == .windows) return;
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = std.posix.SIG.IGN },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.PIPE, &act, null);
}

fn onSigInt(_: std.posix.SIG) callconv(.c) void {
    sigint_flag.store(true, .release);
}

fn onSigTerm(_: std.posix.SIG) callconv(.c) void {
    sigterm_flag.store(true, .release);
}

pub fn resetShutdownFlags() void {
    sigint_flag.store(false, .release);
    sigterm_flag.store(false, .release);
}

pub fn installShutdownHandlers() void {
    resetShutdownFlags();
    if (builtin.os.tag == .windows) return;
    const int_act: std.posix.Sigaction = .{
        .handler = .{ .handler = onSigInt },
        .mask = std.posix.sigemptyset(),
        .flags = std.posix.SA.RESTART,
    };
    std.posix.sigaction(.INT, &int_act, null);

    const term_act: std.posix.Sigaction = .{
        .handler = .{ .handler = onSigTerm },
        .mask = std.posix.sigemptyset(),
        .flags = std.posix.SA.RESTART,
    };
    std.posix.sigaction(.TERM, &term_act, null);
}

pub fn sigintReceived() bool {
    return sigint_flag.load(.acquire);
}

pub fn sigtermReceived() bool {
    return sigterm_flag.load(.acquire);
}

pub fn shutdownRequested() bool {
    return sigintReceived() or sigtermReceived();
}
