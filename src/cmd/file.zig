// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const Io = std.Io;
const app_mod = @import("../app.zig");
const App = app_mod.App;
const Exit = app_mod.Exit;
const eql = app_mod.eql;
const isFlag = app_mod.isFlag;
const cmd_session = @import("../cmd_session.zig");

const usage_text =
    \\Usage: todeskcli file upload DEVICE LOCAL_PATH REMOTE_PATH [OPTIONS]
    \\       todeskcli file download DEVICE REMOTE_PATH LOCAL_PATH [OPTIONS]
    \\
    \\Transfer a single file over ToDesk's authenticated Windows terminal.
    \\Specify the full destination filename. Existing files are protected.
    \\
    \\Options:
    \\  -p, --password PASS  Device password (or TODESKCLI_PASSWORD)
    \\  --password-stdin     Read password line from stdin
    \\  -t, --timeout SECS   Transfer deadline after login (default 300)
    \\  --user USER_ID       Override numeric account user ID
    \\  --team TEAM_ID       Override team ID (default 0)
    \\  -h, --help           Print this help
    \\
;

const Direction = enum { upload, download };

// Keep each upload command within the cmd.exe line limit, including the path and wrapper.
pub const chunk_size = 3072;
pub const encoded_chunk_size = std.base64.standard.Encoder.calcSize(chunk_size);
pub const max_remote_path_bytes = 2048;

pub const upload_chunk_body =
    "$tmp=[IO.Path]::Combine([IO.Path]::GetDirectoryName($p),'.todeskcli-{s}.part'); " ++
    "$data=[Convert]::FromBase64String('{s}'); $f=[IO.File]::Open($tmp,'Open','Write','None'); " ++
    "try {{ if ($f.Length -ne {d}) {{ throw 'Size mismatch' }}; $f.Position=$f.Length; " ++
    "$f.Write($data,0,$data.Length) }} finally {{ $f.Dispose() }}; reply 'OK'";

pub fn formatCommand(
    buf: []u8,
    nonce: [24]u8,
    encoded_path: []const u8,
    comptime body: []const u8,
    args: anytype,
) ![]const u8 {
    return std.fmt.bufPrint(buf, "powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; " ++
        "$tag='__TDF_'+'{s}:'; function reply($s) {{ [Console]::WriteLine(); [Console]::WriteLine($tag+$s) }}; " ++
        "try {{ $p=[IO.Path]::GetFullPath([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{s}'))); " ++
        body ++ " }} catch {{ reply 'ERROR' }}\"\r\n", .{ nonce, encoded_path } ++ args);
}

pub fn run(app: *App, args: []const [:0]const u8) !Exit {
    if (args.len != 0 and isFlag(args[0], "--help", "-h")) {
        try app.out.writeAll(usage_text);
        return .ok;
    }
    if (args.len == 0) return app.fail(.usage, "{s}", .{usage_text});
    const direction = std.meta.stringToEnum(Direction, args[0]) orelse
        return app.fail(.usage, "expected file upload or file download\n{s}", .{usage_text});

    var target: cmd_session.ResolveOpts = .{ .raw_query = "" };
    var timeout_s: u32 = 300;
    var pos: [3][]const u8 = undefined;
    var count: usize = 0;
    var positional_only = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (positional_only or !std.mem.startsWith(u8, arg, "-")) {
            if (count == pos.len) return app.fail(.usage, "too many arguments for file", .{});
            pos[count] = arg;
            count += 1;
        } else if (eql(arg, "--")) {
            positional_only = true;
        } else if (isFlag(arg, "--help", "-h")) {
            try app.out.writeAll(usage_text);
            return .ok;
        } else if (cmd_session.parseTargetFlag(app, &target, args, &i) catch return .usage) {
            // handled by parseTargetFlag
        } else if (isFlag(arg, "--timeout", "-t")) {
            i += 1;
            if (i == args.len) return app.fail(.usage, "missing argument after {s}", .{arg});
            timeout_s = std.fmt.parseInt(u32, args[i], 10) catch 0;
            if (timeout_s == 0) return app.fail(.usage, "--timeout must be a positive number of seconds", .{});
        } else {
            return app.fail(.usage, "unknown option for file: {s}", .{arg});
        }
    }
    if (count != pos.len or pos[0].len == 0 or pos[1].len == 0 or pos[2].len == 0) {
        return app.fail(.usage, "{s}", .{usage_text});
    }
    if (target.cli_pass != null and target.pass_stdin) {
        return app.fail(.usage, "use only one of --password or --password-stdin", .{});
    }

    target.raw_query = pos[0];
    const local_path = if (direction == .upload) pos[1] else pos[2];
    const remote_path = if (direction == .upload) pos[2] else pos[1];
    if (!std.unicode.utf8ValidateSlice(remote_path) or remote_path.len > max_remote_path_bytes) {
        return app.fail(.usage, "remote path must be UTF-8 and at most {d} bytes", .{max_remote_path_bytes});
    }
    const encoder = std.base64.standard.Encoder;
    const encoded_path = encoder.encode(
        try app.arena.alloc(u8, encoder.calcSize(remote_path.len)),
        remote_path,
    );

    const cwd: Io.Dir = .cwd();
    const source: ?Io.File = if (direction == .upload) blk: {
        const stat = cwd.statFile(app.io, local_path, .{}) catch |err|
            return app.fail(.other, "cannot stat local source: {t}", .{err});
        if (stat.kind != .file) return app.fail(.usage, "local source must be a regular file", .{});
        break :blk cwd.openFile(app.io, local_path, .{ .allow_directory = false }) catch |err|
            return app.fail(.other, "cannot open local source: {t}", .{err});
    } else null;
    defer if (source) |f| f.close(app.io);

    const resolved = switch (try cmd_session.resolveTarget(app, target)) {
        .ok => |info| info,
        .exit => |code| return code,
    };
    var session = switch (try cmd_session.Session.open(app, resolved, null)) {
        .ok => |s| s,
        .exit => |code| return code,
    };
    defer session.close();
    if (session.host_os != 1) return app.fail(.remote, "file transfer requires a Windows remote device", .{});

    var random: [12]u8 = undefined;
    app.io.random(&random);
    const nonce = std.fmt.bytesToHex(random, .lower);
    var tag: [31]u8 = undefined;
    _ = std.fmt.bufPrint(&tag, "__TDF_{s}:", .{nonce}) catch unreachable;
    var transfer: Transfer = .{
        .session = &session,
        .encoded_path = encoded_path,
        .nonce = nonce,
        .tag = tag,
        .event_arena = .init(app.gpa),
    };
    defer transfer.event_arena.deinit();

    var heartbeat = try app.io.concurrent(keepAlive, .{&session});
    defer heartbeat.cancel(app.io);
    var done: Io.Event = .unset;
    var result: anyerror!u64 = error.Canceled;
    var worker = try app.io.concurrent(Transfer.run, .{ &transfer, source, local_path, &done, &result });
    defer worker.cancel(app.io);
    done.waitTimeout(app.io, .{ .duration = .{
        .raw = Io.Duration.fromSeconds(timeout_s),
        .clock = .awake,
    } }) catch |err| {
        session.shutdown();
        return switch (err) {
            error.Timeout => app.fail(.remote, "file transfer timed out after {d}s", .{timeout_s}),
            error.Canceled => .interrupted,
        };
    };
    worker.await(app.io);

    const bytes = result catch |err| switch (err) {
        error.Canceled => return .interrupted,
        error.SourceChanged => return app.fail(.other, "local source changed during upload", .{}),
        error.PathAlreadyExists => return app.fail(.other, "local destination already exists", .{}),
        error.RemoteDestinationExists => return app.fail(.remote, "remote destination already exists", .{}),
        error.RemoteFileError => return app.fail(.remote, "Windows could not read or write the remote file", .{}),
        error.RemoteClosed => return app.fail(.remote, "remote terminal closed before the transfer completed", .{}),
        error.InvalidReply => return app.fail(.remote, "invalid response from remote file transfer", .{}),
        else => return app.fail(.other, "file transfer failed: {t}", .{err}),
    };
    try app.out.print("{s} {d} bytes\n", .{ if (direction == .upload) "Uploaded" else "Downloaded", bytes });
    return .ok;
}

fn keepAlive(session: *cmd_session.Session) void {
    app_mod.runHeartbeat(session.io, session, 15, null);
}

const Transfer = struct {
    session: *cmd_session.Session,
    encoded_path: []const u8,
    nonce: [24]u8,
    tag: [31]u8,
    event_arena: std.heap.ArenaAllocator,
    pending: []const u8 = "",
    line: [8192]u8 = undefined,

    fn run(self: *Transfer, source: ?Io.File, local_path: []const u8, done: *Io.Event, result: *anyerror!u64) void {
        defer done.set(self.session.io);
        result.* = if (source) |file| self.upload(file) else self.download(local_path);
    }

    // Embed only ASCII Base64 and generated tokens in the cmd.exe line. Split the
    // response tag in the script so an echoed command cannot look like a reply.
    fn send(self: *Transfer, comptime body: []const u8, args: anytype) !void {
        var buf: [8193]u8 = undefined;
        const cmd = try formatCommand(&buf, self.nonce, self.encoded_path, body, args);
        try self.session.sendCmdText(cmd, false);
    }

    fn reply(self: *Transfer) ![]const u8 {
        var used: usize = 0;
        while (true) {
            if (self.pending.len == 0) {
                _ = self.event_arena.reset(.retain_capacity);
                self.pending = switch (try self.session.recvEvent(self.event_arena.allocator())) {
                    .closed => return error.RemoteClosed,
                    .output => |bytes| bytes,
                };
            }
            const newline = std.mem.indexOfScalar(u8, self.pending, '\n');
            const part = self.pending[0 .. newline orelse self.pending.len];
            const copied = @min(part.len, self.line.len - used);
            @memcpy(self.line[used..][0..copied], part[0..copied]);
            used += copied;
            self.pending = self.pending[part.len + @as(usize, @intFromBool(newline != null)) ..];
            if (newline == null) continue;
            defer used = 0;
            const line = self.line[0..used];
            if (!std.mem.startsWith(u8, line, &self.tag)) continue;
            if (used == self.line.len) return error.InvalidReply;

            const payload = std.mem.trimEnd(u8, line[self.tag.len..], "\r");
            if (eql(payload, "ERROR")) return error.RemoteFileError;
            if (eql(payload, "EXISTS")) return error.RemoteDestinationExists;
            return payload;
        }
    }

    fn expectOk(self: *Transfer) !void {
        if (!eql(try self.reply(), "OK")) return error.InvalidReply;
    }

    const temp_path =
        "$tmp=[IO.Path]::Combine([IO.Path]::GetDirectoryName($p),'.todeskcli-{s}.part'); ";
    const guard_exists =
        "if ([IO.File]::Exists($p) -or [IO.Directory]::Exists($p)) {{ reply 'EXISTS' }} else {{ ";
    fn upload(self: *Transfer, source: Io.File) !u64 {
        const io = self.session.io;
        const initial = try source.stat(io);
        if (initial.kind != .file) return error.SourceChanged;
        try self.send(temp_path ++ guard_exists ++
            "[IO.File]::Open($tmp,'CreateNew','Write','None').Dispose(); reply 'OK' }}", .{self.nonce});
        try self.expectOk();
        errdefer self.send(temp_path ++ "[IO.File]::Delete($tmp)", .{self.nonce}) catch {};

        var bytes: [chunk_size]u8 = undefined;
        var encoded: [encoded_chunk_size]u8 = undefined;
        var offset: u64 = 0;
        while (offset < initial.size) {
            const expected: usize = @intCast(@min(bytes.len, initial.size - offset));
            const n = try source.readPositionalAll(io, bytes[0..expected], offset);
            if (n != expected) return error.SourceChanged;
            const data = std.base64.standard.Encoder.encode(&encoded, bytes[0..n]);
            try self.send(temp_path ++
                "$data=[Convert]::FromBase64String('{s}'); $f=[IO.File]::Open($tmp,'Open','Write','None'); " ++
                "try {{ if ($f.Length -ne {d}) {{ throw 'Size mismatch' }}; $f.Position=$f.Length; " ++
                "$f.Write($data,0,$data.Length) }} finally {{ $f.Dispose() }}; reply 'OK'", .{ self.nonce, data, offset });
            try self.expectOk();
            offset += n;
        }
        const final = try source.stat(io);
        if (final.size != initial.size or final.mtime.nanoseconds != initial.mtime.nanoseconds) {
            return error.SourceChanged;
        }

        try self.send(temp_path ++ guard_exists ++
            "if (([IO.FileInfo]::new($tmp)).Length -ne {d}) {{ throw 'Size mismatch' }}; " ++
            "[IO.File]::Move($tmp,$p); reply 'OK' }}", .{ self.nonce, offset });
        try self.expectOk();
        return offset;
    }

    fn download(self: *Transfer, local_path: []const u8) !u64 {
        const io = self.session.io;
        var dest = try Io.Dir.cwd().createFileAtomic(io, local_path, .{});
        defer dest.deinit(io);

        try self.send(
            "$f=[IO.File]::OpenRead($p); try {{ $b=New-Object byte[] {d}; " ++
                "while (($n=$f.Read($b,0,$b.Length)) -gt 0) {{ reply ('DATA:'+[Convert]::ToBase64String($b,0,$n)) }}; " ++
                "$size=$f.Position }} finally {{ $f.Dispose() }}; reply ('DONE:'+$size)",
            .{chunk_size},
        );

        const decoder = std.base64.standard.Decoder;
        var bytes: [chunk_size]u8 = undefined;
        var offset: u64 = 0;
        while (true) {
            const record = try self.reply();
            if (std.mem.startsWith(u8, record, "DONE:")) {
                const size = std.fmt.parseInt(u64, record["DONE:".len..], 10) catch return error.InvalidReply;
                if (size != offset) return error.InvalidReply;
                try dest.link(io);
                return offset;
            }

            if (!std.mem.startsWith(u8, record, "DATA:")) return error.InvalidReply;
            const encoded = record["DATA:".len..];
            const n = decoder.calcSizeForSlice(encoded) catch return error.InvalidReply;
            if (n == 0 or n > bytes.len) return error.InvalidReply;
            decoder.decode(bytes[0..n], encoded) catch return error.InvalidReply;
            try dest.file.writeStreamingAll(io, bytes[0..n]);
            offset += n;
        }
    }
};
