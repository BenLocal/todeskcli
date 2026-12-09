# Implicit Invariants, Formal Proofs, and Counterexamples

This document records all implicit invariants audited across `todeskcli`, along with machine-checked proofs in [`src/invariants_test.zig`](../src/invariants_test.zig) and property-based checks in [`src/prop_test.zig`](../src/prop_test.zig).

---

## Part 1: Holding Invariants (Verified / Machine-Checked)

| # | Module | Invariant | Verification / Proof Method |
|---|---|---|---|
| 1 | `src/wire.zig` | `Iterator.readVarint` preserves `pos <= data.len`, terminates in `<= 10` bytes, never triggers shift UB, and rejects all values `>= 2^64` (`shift == 63` with `byte > 1`). | Exhaustive 2,560-state transition verification (`10 × 256`) + truncated prefix check in `src/invariants_test.zig` |
| 2 | `src/wire.zig` | `encodeVarint` ↔ `Iterator.readVarint` is an exact bijection across all valid `u64` values. | Exhaustive over all `2^16` `u16` values + all bit-width boundaries `2^k ± 1` (`k ∈ 1..63`) + `maxInt(u64)` |
| 3 | `src/proto/device.zig`, `src/proto/terminal.zig` | Sign-extended `i32` ↔ `i64` ↔ `u64` varint encoding (`@bitCast(@as(i64, x))` / `@truncate(@as(i64, @bitCast(v)))`) is an exact bijection for all `i32`. | Boundary + signed bit-width bijection proof in `src/invariants_test.zig` |
| 4 | `src/crypto_ss.zig` | SIP004 AEAD never reuses a `(subkey, nonce)` pair: every packet draws a fresh 256-bit `salt` (`HKDF-SHA1` subkey with 0 nonce); `decryptPacket` validates `len >= salt_len + tag_len` (48B) before subtraction; temp keys/digests are `secureZero`'d. | Cryptographic reduction + 100% single-bit tamper rejection property test (`src/prop_test.zig`) |
| 5 | `src/ipc.zig`, `src/relay.zig` | Header framing arithmetic is overflow-free: `max_frame_len == 16 MiB` satisfies `1 + max_frame_len <= maxInt(u32)`, and `relay` rejects `total == 0` before `total - 1`. | `comptime` static assertions + boundary framing tests in `src/invariants_test.zig` |
| 6 | `src/cmd/file.zig` | Every generated PowerShell command fits strictly under `cmd.exe`'s 8,191-char limit (`<= 7,526 < 8,191 < 8,193`). | `comptime` worst-case bound check + max-size runtime formatting test (`src/invariants_test.zig`) |
| 7 | `src/cmd/file.zig` | Command-injection immunity: all interpolated values use only `[0-9a-f]`, `[A-Za-z0-9+/=]`, and `[0-9]`, disjoint from all `cmd.exe`/PowerShell metacharacters. | Exhaustive 256-byte alphabet disjointness check (`src/invariants_test.zig`) |
| 8 | `src/cmd/file.zig` | Atomic no-overwrite download: `createFileAtomic` + exact `DONE:<size>` verification + `dest.link` never overwrites existing files or publishes partial downloads. | E2E & property tests (`src/e2e_test.zig`) |
| 9 | `src/cmd/server.zig` | `isSafeServiceName` and `isSafePlistPath` reject empty strings, leading `'-'` flag injection, whitespace/controls, and `/` (for service names). | Exhaustive 256-byte predicate verification (`src/invariants_test.zig`) |
| 10 | `src/target.zig` | `normalizeDeviceQuery` returns a 9-digit slice iff the input consists exclusively of 9 ASCII digits plus optional `' '` / `'-'`, otherwise returns `raw` untouched. | Algebraic PRNG property test (`src/prop_test.zig`) |
| 11 | `src/ipc.zig`, `src/relay.zig` | Move-safe index-based `rx_buf` preserves frame boundaries across arbitrary coalesced or 1..7-byte fragmented TCP reads. | Coalesced/fragmented stream property test (`src/prop_test.zig`) |
| 12 | `src/tty.zig` | `EscapeFilter` chunk-split invariance: feeding any byte stream in arbitrary chunks yields identical output bytes and events as 1-byte-at-a-time feeding. | Chunk-split equivalence property test (`src/prop_test.zig`) |

---

## Part 2: Originally Violated Invariants & Resolutions (24 Findings)

### Critical (Memory Safety & FD Corruption)

1. **Double-close / stale FD reuse in `tools/portmap.zig` (`runTunnel`)**
   - *Original counterexample:* After `sess.destroy()` closed `tr`'s OS socket FD `k`, a failed reconnect (`acquirePortmapTicket` or `RelayTransport.connect`) hit `continue`, re-entering the loop with the closed `tr` and double-closing FD `k` (potentially closing a recycled listener socket). Also leaked `tr` if listener allocation/bind failed.
   - *Resolution:* Replaced `tr` with owned optional `current_tr: ?RelayTransport` + `errdefer`, moved ownership into `RelaySession` (`current_tr = null`), and looped reconnect attempts inside an inner loop (`counterexample(#1)`).
2. **Use-after-free & data race on `*StreamState` (`tools/portmap.zig`)**
   - *Original counterexample:* `recvLoop` called `lookupStream(id)` (which unlocked `self.mu` and returned an unretained `*StreamState`), racing with `runStream` calling `takeStream(id)` + `destroy()` (`gpa.destroy(st)`). `open_ok` was also an unsynchronized `bool`.
   - *Resolution:* Added atomic reference counting (`refs: std.atomic.Value(u32)`, `retain`/`release`) acquired under `self.mu` in `lookupStream`, and made `open_ok` atomic (`counterexample(#2+#6)`).
3. **Stack use-after-free on cancellation in `cmd/exec.zig` (`run`)**
   - *Original counterexample:* `errdefer reader_task.cancel(app.io)` did not run when `finished_ev.waitTimeout` returned `error.Canceled => return .interrupted` (normal non-error `Exit` return), popping stack locals `&captured`, `&cap_mu`, `&finished_ev` while `reader_task` still ran.
   - *Resolution:* Replaced `errdefer` with a guaranteed `var reader_done = false; defer if (!reader_done) { ... reader_task.cancel(app.io); };`.

### High (Security, Data Loss, Runtime Panics)

4. **MITM authentication bypass / key injection via unencrypted `AuthResult.ok` (`cmd_session.zig`)**
   - *Original counterexample:* An attacker sending plaintext `mtype=102` `AuthResult { status = .ok, session_key = "attacker-key" }` bypassed SIP004 decryption via the error fallback path and injected an attacker-chosen master key.
   - *Resolution:* `ar.status == .ok` now requires `decrypted_buf != null` (`counterexample(#4+#5)`).
5. **Leading-NUL `session_key` zero-entropy collapse & unzeroed plaintext (`cmd_session.zig`)**
   - *Original counterexample:* `session_key = "\x00<31B>"` passed `ar.session_key.len != 0`, sliced `key_cstr = ""`, and rekeyed to constant `evpBytesToKey("")`. `recvEvent` also freed `pt` without `secureZero`.
   - *Resolution:* Check `key_cstr.len != 0` before rekeying, and `std.crypto.secureZero(u8, pt)` before freeing (`counterexample(#4+#5)`).
6. **Silent data loss on graceful `.data` + `.close` (`tools/portmap.zig`)**
   - *Original counterexample:* Receiving `.data` followed immediately by `.close` called `shutdownAndCloseQueue()`, setting `closed = true` and killing `sock` before `Writer.loop` drained `st.queue`.
   - *Resolution:* Added `closeQueueOnly()` for graceful `.close`; `Writer.loop` drains all queued `OwnedMuxFrame`s until `error.Closed`, flushes, and half-closes `.send` (`counterexample(#2+#6)`).
7. **Windows `exec` stale `%ERRORLEVEL%`, `nonce.len > 25` panic, NTSTATUS hang, trailing-space loss (`cmd/exec.zig`)**
   - *Original counterexample:* Single `%ERRORLEVEL%` expanded at `cmd.exe` parse time (always `0`); `nonce.len > 25` hit `catch unreachable` panic; `3221225786` (`0xC000013A`) failed `i32` parse; malformed earlier `__TDE_<nonce>:bad\n` shadowed valid later sentinel; `trimEnd(" \t\n")` ate trailing spaces.
   - *Resolution:* Deferred `%%ERRORLEVEL%%`, bounded `nonce.len <= 25`, `i64`/`u32` NTSTATUS bitcast, iterative `indexOfPos`, preserved spaces/tabs (`counterexample(#7)`).
8. **Integer cast panic/UB on `sdpMLineIndex > maxInt(u32)` (`src/erizo.zig`)**
   - *Resolution:* Eliminated by deleting unreachable `src/erizo.zig` (-428 LOC).

### Medium (Protocol Misclassification, Leaks, Deadlocks, Spec Drift)

9. **`proto/portmap.unwrapEnvelope` misclassified bare `ErrorResp` & `PortMappingRuleListRes` (`src/proto/portmap.zig`)**
   - *Original counterexample:* Bare `{ 1: 30043, 2: "" }` or `{ 1: 0, 2: "", 5: <rule> }` was treated as an outer `{ 1: sub_op, 2: inner }` envelope, dropping errors/rules.
   - *Resolution:* Unwrap only when `!has_other_fields`, `sub_op == 20 or (20000 <= sub_op <= 20999)`, and `field 2` is empty or valid protobuf (`counterexample(#9)`).
10. **Swapped `LicodeConfig` fields `2` and `3` (`src/proto/terminal.zig` vs `src/proto/portmap.zig`)**
    - *Resolution:* Eliminated by removing dead/unread `LicodeConfig` scaffolding.
11. **Empty device list failed round-trip (`src/proto/device.zig`)**
    - *Original counterexample:* `parseDeviceListResp` rejected `notify.payload.len == 0` with `error.UnexpectedResponse`.
    - *Resolution:* Empty `payload` for `msg_id ∈ {174, 175}` cleanly returns `&.{}` (`counterexample(#11+#12)`).
12. **`scanErrorFields` false positive on omitted `code=0` & mid-UTF-8 truncation (`src/proto/local.zig`)**
    - *Original counterexample:* `{ 2: "ok", 3: 249 }` returned `code = 249`; `formatWireSummary(..., show_values=true)` sliced 100B `"a" ++ ("请" * 33)` mid-codepoint at byte 96.
    - *Resolution:* Extract error `code` strictly from field `1` and `message` from field `2`; walk `preview_len` back past UTF-8 continuation bytes `0b10xxxxxx` (`counterexample(#11+#12)`).
13. **`tty.readPassword` swallowed piped stdin after password; `EscapeFilter.feed` dropped bytes after `~?` (`src/tty.zig`)**
    - *Original counterexample:* 256B reader buffer discarded bytes past `\n` (`printf 'pw\nwhoami\n'`); `EscapeFilter.feed("~?whoami\r")` returned `.help` early and dropped `"whoami\r"`.
    - *Resolution:* Use 1-byte buffer in `readPasswordFromFile` (draining overlong lines up to `\n`); return `Step{ .event, .consumed }` from `EscapeFilter.feed` (`prop(7f366a9)`, `counterexample(#13+...)`).
14. **Allocator `ptr`-only aliasing & unsynchronized `close()` (`src/transport.zig`, `src/cmd_session.zig`)**
    - *Original counterexample:* Comparing `gpa.ptr == t.gpa.ptr` without `vtable` aliased stateless allocators (`page_allocator` vs `testing.allocator` / `smp_allocator`); `close()` called `disconnectPeer()` without `write_lock`.
    - *Resolution:* Compare both `ptr` and `vtable`; lock `write_lock` around `disconnectPeer()` (`counterexample(#13+...)`).
15. **`erizo.Client.connect` handshake deadlock (`src/erizo.zig`)**
    - *Resolution:* Eliminated by deleting unreachable `src/erizo.zig`.
16. **`tools/portmap.zig` `StreamState` leak on OOM & `u32` stream ID collision (`openAndRegisterStream`)**
    - *Resolution:* Added `errdefer st.destroyFinal()` and collision/zero skip loop on `next_stream_id`.
17. **`cmd/portmap.zig` IPC socket FD leak in `runUp` on early return**
    - *Resolution:* Fixed via scoped `defer client.close()` in `runUp`.
18. **`cmd/status.zig` false `logged_in = true` on `msg_id=224` inner `code=10027`**
    - *Resolution:* Check `portmap.parseInnerError(notify.payload)` for `10027` on `msg_id=224` (`counterexample(#13+...)`).
19. **`tools/portmap.resolveBackend` returned exit code `1` instead of `2` on invalid transport**
    - *Resolution:* Return `BackendOutcome{ .ok | .exit }` so `.usage` (`2`) propagates directly (`counterexample(#13+...)`).
20. **Spec §3.3 violation: local alias overrode remote alias & skipped offline check in `portmap` / `proxy`**
    - *Resolution:* Unified `target.resolveAccountDeviceId` across `portmap` and `proxy`, enforcing `exact ID > remote alias > normalized local alias` (`counterexample(#13+...)`).

### Low (Wire Consistency, Edge Validation, Dead Code)

21. **`wire.uint`/`blob` first-wins vs `Iterator` last-wins & `debug --send` field > `0x1fff_ffff`**
    - *Resolution:* Single-pass last-wins `wire.uint`/`blob`, asserted field bounds in `wire.Builder`, and rejected `field > 0x1fff_ffff` in `cmd/debug.zig` (`counterexample(#13+...)`).
22. **`relay.sendPrefixedPeerFrame` silent `u64 -> u32` truncation**
    - *Resolution:* Reject `fd > maxInt(u32)` with `error.ProtocolError` (`counterexample(#13+...)`).
23. **Input validation gaps (`parseForwardSpec`, `ipc.parseHostPort`, `transport.parseOpenPayload`, `selectRelayBackend`, `ws.zig`)**
    - *Resolution:* Fixed bracket/colon validation in `parseForwardSpec`, rejected unbracketed IPv6 in `parseHostPort`, enforced `host.len <= 512` in `parseOpenPayload` and `relay_port <= 65535` in `selectRelayBackend`, deleted `ws.zig` (`counterexample(#13+...)`).
24. **`config.save` `.tmp` race & `cmd/file.zig` omitted from `main.zig` `test {}`**
    - *Resolution:* Deleted dead `config.save()` and registered `cmd/file.zig` in `src/main.zig` `test {}`.
