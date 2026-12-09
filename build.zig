// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

const version = "0.1.0";

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const webrtc = b.option(
        bool,
        "webrtc",
        "Enable libdatachannel WebRTC data plane (M2+; requires C/C++ deps)",
    ) orelse false;

    const options = b.addOptions();
    options.addOption([]const u8, "version", version);
    options.addOption(bool, "webrtc", webrtc);

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    exe_mod.addOptions("build_options", options);

    const exe = b.addExecutable(.{
        .name = "todeskcli",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run todeskcli").dependOn(&run_cmd.step);

    const filters = b.option([]const []const u8, "test-filter", "Only run tests whose name contains this") orelse &.{};
    const tests = b.addTest(.{
        .root_module = exe_mod,
        .filters = filters,
    });
    b.step("test", "Run unit and E2E tests").dependOn(&b.addRunArtifact(tests).step);
    b.step("test-build", "Compile unit and E2E tests without running").dependOn(&tests.step);

    const bench_mod = b.createModule(.{
        .root_source_file = b.path("src/bench.zig"),
        .target = target,
        .optimize = optimize,
    });
    bench_mod.addOptions("build_options", options);
    const bench_exe = b.addExecutable(.{
        .name = "todeskcli-bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    b.step("bench", "Run hot-path benchmarks").dependOn(&run_bench.step);
}
