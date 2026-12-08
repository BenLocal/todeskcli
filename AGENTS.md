# Repository Guidelines

<!-- agents-dot-md:lang=en -->

## Project structure

`src/main.zig` dispatches commands in `src/cmd/`. Keep message codecs in `src/proto/`, protobuf primitives in `src/wire.zig`, and local service framing in `src/ipc.zig`. Shared relay and tunnel code lives in `src/relay.zig`, `src/transport.zig`, and `src/tools/portmap.zig`. Consult [the specification](docs/spec.md) before changing protocol fields or CLI behavior.

## Build and run

Use Zig 0.17.1, the minimum version declared in `build.zig.zon`.

- `zig build` builds `zig-out/bin/todeskcli`.
- `zig build run -- --help` runs the local build and displays command syntax.
- `zig build test --summary all` runs the offline unit and end-to-end suite.
- `zig build -Dtest-filter=portmap test` runs tests whose names contain `portmap`.

## Coding conventions

Use four spaces and run `zig fmt --check` on changed Zig files. Follow existing names such as `cmd_session.zig`, `encodeForwardAuth`, and `ForwardMsg`. Start new Zig files with `// SPDX-License-Identifier: Apache-2.0`. Keep command results and proxy bytes on stdout and diagnostics on stderr. Keep credentials, relay tickets, and forwarded data out of logs.

## Testing

Use Zig's built-in `test` blocks beside the implementation. Put command-level regressions in `src/e2e_test.zig` with descriptive names beginning with `E2E:`. Use loopback fixtures for IPC and relay tests. When reporting live behavior, name the ToDesk versions and describe what worked on the real devices. [Known issues](docs/known-issues.md)

## Commits and pull requests

Follow the history's `type(scope): summary` format, for example `fix(terminal): restore command output over the ToDesk relay`. Explain the reason in the body and sign off with `git commit -s`. In pull requests, state what changed, list the commands you verified, and link any related issue.

## Guide maintenance

`CLAUDE.md` links to this guide. Record external quirks that tests cannot capture in `docs/memory/`. Use `agents-dot-md reindex` to refresh the generated indexes.

## Project skills
<!-- SKILLS:START -->
- **todeskcli** — Use the local todeskcli command to check ToDesk, list account devices, run a remote command, open an… (`skills/todeskcli`)
<!-- SKILLS:END -->

## Contributor documentation
<!-- MODULES:START -->
- (no modules yet; add one when needed)
<!-- MODULES:END -->

## Project memory
<!-- MEMORY:START -->
- (no memory entries yet; add them as described under Memory in AGENTS.md)
<!-- MEMORY:END -->
