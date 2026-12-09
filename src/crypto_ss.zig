// SPDX-License-Identifier: Apache-2.0
//! Pure-Zig Shadowsocks SIP004 per-packet AEAD cipher (`xchacha20-ietf-poly1305`).
//! Used for ToDesk peer authentication and remote CMD/PTY payloads (`mtype=101`, `102`).
//! Zero C dependencies; master keys and plaintexts are zeroed before freeing and never logged.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Md5 = std.crypto.hash.Md5;
const HmacSha1 = std.crypto.auth.hmac.HmacSha1;
const HkdfSha1 = std.crypto.kdf.hkdf.Hkdf(HmacSha1);
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const key_len = 32;
pub const salt_len = 32;
pub const nonce_len = 24;
pub const tag_len = 16;
pub const subkey_info = "ss-subkey";

pub const Error = Allocator.Error || error{
    InvalidCiphertext,
    AuthenticationFailed,
};

/// OpenSSL/Shadowsocks EVP_BytesToKey with MD5 (key length 32, no salt) over `a ++ b`.
pub fn evpBytesToKeyParts(a: []const u8, b: []const u8) [key_len]u8 {
    var out: [key_len]u8 = undefined;

    var d1: [Md5.digest_length]u8 = undefined;
    var h1 = Md5.init(.{});
    h1.update(a);
    h1.update(b);
    h1.final(&d1);
    @memcpy(out[0..16], &d1);

    var d2: [Md5.digest_length]u8 = undefined;
    var h2 = Md5.init(.{});
    h2.update(&d1);
    h2.update(a);
    h2.update(b);
    h2.final(&d2);
    @memcpy(out[16..32], &d2);

    std.crypto.secureZero(u8, &d1);
    std.crypto.secureZero(u8, &d2);
    return out;
}

/// OpenSSL/Shadowsocks EVP_BytesToKey with MD5 (key length 32, no salt).
pub fn evpBytesToKey(password: []const u8) [key_len]u8 {
    return evpBytesToKeyParts(password, &.{});
}

/// Derives a per-packet 32-byte XChaCha20-Poly1305 subkey via HKDF-SHA1(ikm=master_key, salt, info="ss-subkey").
pub fn deriveSubkey(master_key: [key_len]u8, salt: [salt_len]u8) [key_len]u8 {
    var prk = HkdfSha1.extract(&salt, &master_key);
    var subkey: [key_len]u8 = undefined;
    HkdfSha1.expand(&subkey, subkey_info, prk);
    std.crypto.secureZero(u8, &prk);
    return subkey;
}

/// Computes the initial auth master key from `password ++ host_device_id` with zero heap allocations.
pub fn masterKeyForAuth(password: []const u8, host_device_id: []const u8) [key_len]u8 {
    return evpBytesToKeyParts(password, host_device_id);
}

/// Encrypts `plaintext` into preallocated `out` (`out.len == salt_len + plaintext.len + tag_len`).
pub fn encryptPacketInto(out: []u8, random: std.Random, master_key: [key_len]u8, plaintext: []const u8) void {
    std.debug.assert(out.len == salt_len + plaintext.len + tag_len);
    var salt: [salt_len]u8 = undefined;
    random.bytes(&salt);
    @memcpy(out[0..salt_len], &salt);

    var subkey = deriveSubkey(master_key, salt);
    defer std.crypto.secureZero(u8, &subkey);

    const nonce: [nonce_len]u8 = @splat(0);
    const ct = out[salt_len .. salt_len + plaintext.len];
    const tag: *[tag_len]u8 = out[salt_len + plaintext.len ..][0..tag_len];
    XChaCha20Poly1305.encrypt(ct, tag, plaintext, &.{}, nonce, subkey);
}

pub fn encryptPacketWithRandom(gpa: Allocator, random: std.Random, master_key: [key_len]u8, plaintext: []const u8) Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, salt_len + plaintext.len + tag_len);
    encryptPacketInto(out, random, master_key, plaintext);
    return out;
}

/// Encrypts `plaintext` as `salt(32) || ct || tag(16)` with zero 24-byte nonce.
pub fn encryptPacket(gpa: Allocator, io: Io, master_key: [key_len]u8, plaintext: []const u8) Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, salt_len + plaintext.len + tag_len);
    var salt: [salt_len]u8 = undefined;
    io.random(&salt);
    @memcpy(out[0..salt_len], &salt);

    var subkey = deriveSubkey(master_key, salt);
    defer std.crypto.secureZero(u8, &subkey);

    const nonce: [nonce_len]u8 = @splat(0);
    const ct = out[salt_len .. salt_len + plaintext.len];
    const tag: *[tag_len]u8 = out[salt_len + plaintext.len ..][0..tag_len];
    XChaCha20Poly1305.encrypt(ct, tag, plaintext, &.{}, nonce, subkey);
    return out;
}

/// Decrypts a SIP004 per-packet `salt(32) || ct || tag(16)` payload into `out_buf` (reused `ArrayList`),
/// returning the decrypted slice inside `out_buf`.
pub fn decryptPacketInto(out_buf: *std.ArrayList(u8), gpa: Allocator, master_key: [key_len]u8, ciphertext: []const u8) Error![]const u8 {
    if (ciphertext.len < salt_len + tag_len) return error.InvalidCiphertext;
    const ct_len = ciphertext.len - salt_len - tag_len;
    const salt: [salt_len]u8 = ciphertext[0..salt_len].*;
    const ct = ciphertext[salt_len .. salt_len + ct_len];
    const tag: [tag_len]u8 = ciphertext[salt_len + ct_len ..][0..tag_len].*;

    var subkey = deriveSubkey(master_key, salt);
    defer std.crypto.secureZero(u8, &subkey);

    try out_buf.resize(gpa, ct_len);
    const nonce: [nonce_len]u8 = @splat(0);
    XChaCha20Poly1305.decrypt(out_buf.items, ct, tag, &.{}, nonce, subkey) catch {
        return error.AuthenticationFailed;
    };
    return out_buf.items;
}

/// Decrypts a SIP004 per-packet `salt(32) || ct || tag(16)` payload.
pub fn decryptPacket(gpa: Allocator, master_key: [key_len]u8, ciphertext: []const u8) Error![]u8 {
    if (ciphertext.len < salt_len + tag_len) return error.InvalidCiphertext;
    const ct_len = ciphertext.len - salt_len - tag_len;
    const salt: [salt_len]u8 = ciphertext[0..salt_len].*;
    const ct = ciphertext[salt_len .. salt_len + ct_len];
    const tag: [tag_len]u8 = ciphertext[salt_len + ct_len ..][0..tag_len].*;

    var subkey = deriveSubkey(master_key, salt);
    defer std.crypto.secureZero(u8, &subkey);

    const out = try gpa.alloc(u8, ct_len);
    errdefer gpa.free(out);

    const nonce: [nonce_len]u8 = @splat(0);
    XChaCha20Poly1305.decrypt(out, ct, tag, &.{}, nonce, subkey) catch {
        return error.AuthenticationFailed;
    };
    return out;
}

// --- Tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "evpBytesToKey matches OpenSSL MD5 key derivation" {
    const k = evpBytesToKey("pass1234987654321");
    // Expected: d1 = MD5("pass1234987654321"), d2 = MD5(d1 ++ "pass1234987654321")
    var d1: [16]u8 = undefined;
    Md5.hash("pass1234987654321", &d1, .{});
    var d2: [16]u8 = undefined;
    var h = Md5.init(.{});
    h.update(&d1);
    h.update("pass1234987654321");
    h.final(&d2);
    try testing.expectEqualSlices(u8, &d1, k[0..16]);
    try testing.expectEqualSlices(u8, &d2, k[16..32]);
}

test "encryptPacket and decryptPacket round-trip empty, short, and 32 KiB payloads" {
    const io = testing.io;
    const key = masterKeyForAuth("secret-pw", "123456789");

    // Empty payload
    {
        const ct = try encryptPacket(testing.allocator, io, key, "");
        defer testing.allocator.free(ct);
        try testing.expectEqual(@as(usize, salt_len + tag_len), ct.len);
        const pt = try decryptPacket(testing.allocator, key, ct);
        defer testing.allocator.free(pt);
        try testing.expectEqualStrings("", pt);
    }

    // Short payload
    {
        const ct = try encryptPacket(testing.allocator, io, key, "hello-cmd-peer");
        defer testing.allocator.free(ct);
        const pt = try decryptPacket(testing.allocator, key, ct);
        defer testing.allocator.free(pt);
        try testing.expectEqualStrings("hello-cmd-peer", pt);
    }

    // 32 KiB payload (> 16 KiB stream limit, single SIP004 per-packet)
    {
        const big = try testing.allocator.alloc(u8, 32 * 1024);
        defer testing.allocator.free(big);
        for (big, 0..) |*b, idx| b.* = @truncate(idx *% 31 +% 7);

        const ct = try encryptPacket(testing.allocator, io, key, big);
        defer testing.allocator.free(ct);
        const pt = try decryptPacket(testing.allocator, key, ct);
        defer testing.allocator.free(pt);
        try testing.expectEqualSlices(u8, big, pt);
    }
}

test "decryptPacket rejects tampered tags, wrong keys, and truncated ciphertext" {
    const io = testing.io;
    const key = evpBytesToKey("correct-key");
    const wrong_key = evpBytesToKey("wrong-key");

    const ct = try encryptPacket(testing.allocator, io, key, "sensitive");
    defer testing.allocator.free(ct);

    try testing.expectError(error.InvalidCiphertext, decryptPacket(testing.allocator, key, ct[0 .. salt_len + tag_len - 1]));
    try testing.expectError(error.AuthenticationFailed, decryptPacket(testing.allocator, wrong_key, ct));

    ct[ct.len - 1] ^= 0xff;
    try testing.expectError(error.AuthenticationFailed, decryptPacket(testing.allocator, key, ct));
}
