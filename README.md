# MCP Audit Proxy

### Don't trust AI vendors to audit themselves.

Vendors are now embedding their own agents directly inside customer
infrastructure, often with employee-level access. The problem is that the
audit trail for what that agent actually *did* usually lives in a dashboard
controlled by the same vendor you're trying to verify. You're grading their
homework using their own answer key.

MCP Audit Proxy is a vendor-neutral gateway that sits in front of any
MCP-speaking agent — yours or a third party's — and keeps an independent,
tamper-evident record of every tool call it makes. You don't have to take
the vendor's dashboard on faith. You have your own log, on your own
infrastructure.

---

## What it actually does

It runs as a reverse proxy in front of your MCP server, so every
`tools/call` request from an agent passes through it first. From there:

- Policy is role-based. You define, per role, which tools are allowed,
  which are explicitly denied, and a rate limit — all in `policies.json`.
- Every agent identity is authenticated through an HS256-signed JWT issued
  by your own auth gateway. The proxy doesn't take an agent's word for who
  it is.
- Every call, allowed or blocked, gets written to an audit log along with
  identity, tool name, input parameters, a timestamp, and a SHA-256 hash
  chained to the previous entry. Modify or delete a record afterward and
  the chain breaks — that's detectable, not just theoretically possible.
- If something goes wrong on the storage or policy side — a broken chain,
  a backend error — the proxy fails closed. It stops the call rather than
  letting it through and hoping nobody notices.
- You can export compliance reports summarizing allowed/blocked activity
  over a period, generated straight from the verified chain. It's a
  starting point for the kind of logging and traceability evidence EU AI
  Act Annex III and ISO/IEC 42001 programs expect, not the whole package.

## What it doesn't do yet

This is an MVP, and it's worth spelling out where the edges are rather than
letting people find out the hard way.

Passing the test suite doesn't mean production-ready, EU AI Act conformity,
or ISO/IEC 42001 certification — `DEPLOYMENT.md` has the actual deployment
contract.

The audit log is tamper-evident, which is a narrower claim than
tamper-proof: someone with access to both the log file and the local config
could recompute the hash chain from scratch. Treat the chain as evidence
that tampering happened, not as a cryptographic guarantee against it — if
you need the latter, anchor checkpoints externally, in WORM storage or a
ledger someone else administers.

It's single-host by default. Rate limiting is shared across workers through
SQLite on one machine, not across a fleet — running this horizontally means
adding a centralized rate-limit store yourself.

Policy enforcement currently covers `tools/call` only. Other MCP primitives
pass through authenticated, but not resource-authorized; the upstream
server still owns that layer.

Auth is HS256 with a single issuer. If you need asymmetric keys, JWKS
rotation, or multiple issuers, put a managed IdP gateway in front of this,
or swap out the verifier.

And on throughput: roughly 36 durable writes per second on the machine I
tested on, with `fsync` and serial chain ordering being the bottleneck.
Measure it on your own storage before you plan around that number.

Where this stops short, it's on purpose — refusing is the default when the
audit guarantee would otherwise have to be quietly weakened. `DEPLOYMENT.md`
has the full list of what a real rollout needs on top of this.

## Why this exists

Platform vendors are shipping "AI engineers" that run inside customer
environments with real credentials and real access. Governance and audit
tooling for that specific relationship — a third-party agent operating
inside your infrastructure, not something you built in-house — is still
catching up across the industry. This is one narrow piece of that gap: an
audit layer you control, that doesn't lean on the vendor's own telemetry,
and that speaks the open MCP protocol instead of tying you to one vendor's
ecosystem.

## Quickstart

```bash
python -m pip install .
```

Set the required environment variables — `DEPLOYMENT.md` has the full list,
but at minimum you need a JWT secret, your upstream MCP server URL, and
allowed origins — then run it behind a TLS-terminating reverse proxy:

```bash
uvicorn main:app --host 127.0.0.1 --port 8080 --workers 1 --limit-concurrency 512
```

Role policies go in `policies.json`:

```json
{
  "policies": [
    {
      "agent_role": "support",
      "allowed_tools": ["read_db", "fetch_weather", "search"],
      "denied_tools": ["delete_user", "execute_shell"],
      "max_rate_per_minute": 60
    }
  ]
}
```

To check the audit chain independently at any point:

```bash
python verify_chain.py --log-path audit_secure.log
```

And to export a compliance report:

```bash
python -c "from compliance_export import generate_compliance_report; ..."
```

## Architecture

```
Agent (yours or a vendor's)
        │  MCP tools/call
        ▼
┌───────────────────────┐
│   MCP Audit Proxy      │
│  ┌──────────────────┐  │
│  │ Identity (JWT)    │  │
│  ├──────────────────┤  │
│  │ Policy Engine     │──┼─▶ policies.json
│  ├──────────────────┤  │
│  │ Hash-chained log  │──┼─▶ audit_secure.log
│  └──────────────────┘  │
└───────────┬────────────┘
            │ forwarded if allowed
            ▼
     Your real MCP server
```

## Running the tests

```bash
pip install ".[test]"
pytest
```

## Project status

Early days, actively worked on. The interfaces, the audit record format,
and the policy schema will probably shift before 1.0. If you're running
vendor agents against real infrastructure and this log format doesn't cover
what your compliance team actually needs, that's exactly the kind of
feedback worth opening an issue for.
```

## Contact & Feedback

[![Telegram](https://img.shields.io/badge/Telegram-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/johnsilly1)

Got questions, ideas, or enterprise security use-cases? Feel free to reach out via Telegram or open an Issue!
