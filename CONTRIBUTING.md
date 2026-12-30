# Contributing to ThingsLink Edge

Thank you for your interest in contributing to **ThingsLink Edge**!

## License & Dependency Policy

- All contributions are licensed under the [Apache License, Version 2.0](LICENSE).
- New Go dependencies **must** use permissive licenses compatible with Apache-2.0 (such as Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, or EPL-2.0/EDL-1.0). Copyleft or source-available licenses (GPL, AGPL, LGPL, BUSL, SSPL) are strictly prohibited and enforced by `make check-licenses`.
- Keep the binary **pure Go (`CGO_ENABLED=0`)** so single static cross-compiled binaries (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) stay self-contained and under the **25 MiB** size budget.

## Development Workflow

```bash
# Format code
make fmt

# Run static analysis, race detector tests, and zero-CGO tests
make vet
make test
make test-nocgo

# Verify dependency licenses and multi-arch release artifacts
make check-licenses
make release-artifacts VERSION=0.1.0-dev
```

## Engineering Standards

1. **Cross-Language Canonical Parity**: Any change to `internal/protocol/canonical/` or `internal/protocol/envelope/` must preserve byte-for-byte canonical JSON and `sha256:` digest compatibility with ThingsLink Cloud golden test vectors.
2. **Offline-First & Crash Safety**: Never block `BootLocal` or southbound Modbus/rule execution on cloud reachability. All persistent queue and config transitions must execute atomically inside SQLite WAL transactions.
3. **Zero Secret Leaks**: Never log raw device tokens, project secrets, TLS private keys, or full HTTP error bodies. Add redaction regression tests for any new credential-handling path.
4. **Hardware-Free CI Tests**: All serial/bus tests must use deterministic in-memory pipes, loopback TCP, or virtual POSIX PTYs (`/dev/ptmx`) — never require physical USB adapters in automated test suites.
