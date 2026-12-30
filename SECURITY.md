# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, send an encrypted or detailed report to **security@thingslink.io** with:

- Affected `thingslink-edge` version (`thingslink-edge version`) and target OS/architecture.
- Reproduction steps, proof-of-concept payload, or configuration snippet (with all real credentials redacted).
- Potential impact assessment.

We acknowledge security reports within 72 hours and coordinate disclosure once a fix is verified.

## Security Design Guarantees

1. **Mandatory Transport Encryption**: Northbound MQTT accepts only `tls://` or `wss://`, and sync-manifest accepts only `https://`, with TLS 1.2+ and server certificate/hostname verification strictly enforced. Plaintext MQTT (`tcp://`) and certificate verification bypasses are deliberately unsupported.
2. **Credential File Protection**: `access_token_file`, `project_secret_file`, and `client_key_file` are checked on load to ensure mode bits do not grant group/other access (`mode & 0077 == 0`), and secrets are redacted from all structured logs and error messages.
3. **Closed-Set Local Execution**: `thingslink-edge` ships with zero embedded scripting engines (no JS/Lua/Python/shell hooks). Every Modbus task and local rule snapshot must match its platform-computed canonical `sha256:` digest before persistence or execution.
4. **Loopback-Only Local Diagnostics**: The observability HTTP listener (`/healthz`, `/readyz`, `/metrics`) binds exclusively to loopback (`127.0.0.1` / `[::1]`), serves read-only `GET`/`HEAD` requests with `Cache-Control: no-store`, and exposes zero device secrets.
5. **Least-Privilege Runtime**: Official Docker images run as an unprivileged non-root user (`thingslink`) compatible with `--read-only` and `no-new-privileges:true`; the official `systemd` unit enables `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, and `NoNewPrivileges=true`.
