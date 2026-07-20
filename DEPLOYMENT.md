# MCP Audit Proxy — deployment contract

This service is a fail-closed MCP policy gateway. A production deployment must
provide the controls below; unit tests alone do not establish production readiness,
EU AI Act conformity, or ISO/IEC 42001 certification.

## Required configuration

- Set `IDENTITY_JWT_SECRET` from a secret manager. It must contain at least 32
  UTF-8 bytes and must not be committed to the repository.
- Use an HTTPS `MCP_SERVER_URL` for every non-loopback upstream.
- If `MCP_UPSTREAM_BEARER_TOKEN` is set, MCP authentication cannot be disabled.
- Set `ALLOWED_ORIGINS` to a JSON array of trusted browser origins. An absent
  `Origin` header is accepted for non-browser agents; every present, unlisted origin
  is rejected.
- Keep `FORWARDED_REQUEST_HEADERS` minimal. Client cookies, authorization, host,
  forwarding, and proxy credentials are not forwarded by default.
- Put `AUDIT_LOG_PATH`, `POLICY_FILE_PATH`, and `RATE_LIMIT_DB_PATH` on distinct
  local paths with operating-system ACLs limited to the service identity.
- Set `AUDIT_TRUSTED_CHECKPOINT_COUNT` and `AUDIT_TRUSTED_CHECKPOINT_HEAD`
  together after an externally trusted checkpoint has been established.

Example environment values use JSON for tuple settings:

```text
MCP_SERVER_URL=https://mcp.internal.example/mcp/rpc
ALLOWED_ORIGINS=["https://agents.example.com"]
COMPLIANCE_EXPORT_ROLES=["auditor","compliance_admin"]
```

## Cryptographic evidence

The local log is tamper-evident, not tamper-proof. Anyone who can replace the log
and all local configuration can recalculate an unkeyed SHA-256 chain. Persist the
exported record count and chain head outside the proxy after each evidence window,
preferably in immutable/WORM storage or a separately administered ledger. Configure
that value as the trusted prefix checkpoint on restart.

Replacement detection uses file identity `(device, inode)` plus size, gated so that
legitimate concurrent multi-process appends (the file legitimately growing between
this process's own observations) are not misreported as tampering. This has a known
gap: on filesystems that reuse a freed inode immediately (common on Linux tmpfs and
several other filesystems), a replacement file that is not smaller than the original
can pass both the identity check and the size check. This is exactly why the
external checkpoint above is not optional — it is what actually anchors the log
against a same-inode, same-or-larger-size replacement. Do not rely on in-process
replacement detection alone as your only tamper-evidence guarantee.

Do not rotate or truncate the active file in place. The running process detects file
replacement and truncation and then remains fail-closed. Archive only during a
controlled maintenance operation that records and externally anchors the final head.

Advisory file locks are tested on local Windows filesystems. Do not assume identical
semantics on NFS, SMB, or object-storage mounts without a platform-specific test.

## Capacity and availability

Each accepted or blocked tool attempt is durable before the request is forwarded.
This requires an `fsync` and serial chain ordering. On the audited Windows test host,
500 concurrent appends sustained approximately 36 records/second. Measure the target
storage before rollout.

For materially higher volume, replace the local file boundary with a dedicated
ordered audit writer that supports group commit and external immutable anchoring.
Do not remove `fsync` merely to improve benchmark numbers.

Compliance export verifies the complete chain and can temporarily contend with the
writer. Export concurrency is bounded, but large files still require a maintenance
capacity budget. The default 1 GiB file ceiling deliberately stops tool execution
rather than silently discarding evidence.

Use ingress connection/concurrency limits, request timeouts, and rate limits for
unauthenticated traffic. The in-process policy rate limit applies to authenticated
agent identities and is shared across workers through SQLite.

## Authorization scope

All MCP POST traffic is authenticated by default. `tools/call` additionally passes
through the local role/tool policy. Other MCP primitives are authenticated but are
not resource-authorized by `policies.json`; the upstream server must enforce
resource, prompt, tenant, and session ownership or the policy model must be extended
before a multi-tenant rollout.

The current identity verifier uses HS256. Enterprises that require asymmetric key
rotation, JWKS discovery, revocation, or multiple issuers should place a managed IdP
gateway in front of this service or replace the verifier before deployment.

SQLite rate capacity is shared by processes on one host, not by independent hosts.
Use a centralized atomic rate-limit store before horizontal multi-host deployment.
This MVP implements the requested POST endpoint and request-scoped SSE responses; it
does not implement the optional long-lived MCP GET channel.

## Runtime

Install from the project metadata and run behind a TLS-terminating reverse proxy:

```text
python -m pip install .
uvicorn main:app --host 127.0.0.1 --port 8080 --workers 1 --limit-concurrency 512
```

API documentation is disabled by default. Send application logs to centralized
monitoring and alert on audit, policy backend, upstream, HTTP 409, HTTP 429, and HTTP
503 events. Back up the policy file, SQLite rate state as operational data, audit
segments, and external checkpoints under separate retention policies.
