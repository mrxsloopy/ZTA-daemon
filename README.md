# ZTA-Lab: Microservices Zero Trust Architecture (NIST SP 800-207)

A Zero Trust access-control system lab: every request is
authenticated, authorized and audited — no implicit trust, short-lived
sessions, and attackers are silently lured into a honeypot.

Access Model: A hybrid of RBAC (Role-Based Access Control) and ABAC (Attribute-Based Access Control) with centralized management (resembling MAC — Mandatory Access Control). Access for each role is evaluated against resource sensitivity, certificate revocation (CRL), and contextual risk signals.

Core components built in Rust. mTLS everywhere. Policy is an allowlist.

## Architecture

```
                      +-------------------------------+
                      |  Client (mTLS certificate)    |
                      +---------------+---------------+
                                      |
                                      | HTTPS + client cert
                                      v
+-------------+      +----------------+--------------+      +----------------+
|  Honeypot   | <--- |         zta-pep (PEP)         | ---> |  Portal (HTTP) |
|  (trap)     | 302  |  gateway: proxy / 403 / 302   |      |  wiki, secrets |
+------+------+      +--------------+--+-------------+      +----------------+
       |                            |  ^
       |                            |  | VerifyResponse
       |                            v  |
       |             +--------------+--+-------------+
       |             |    zta-daemon (PDP = PE+PA)   |
       |             | mTLS  X.509/CRL  evaluate()   |
       |             +---------------+---------------+
       |                             |
       | JSONL                       | JSONL
       +--------------+--------------+
                      |
                      v
             +-----------------+
             |  zta-siem (UI)  |
             |  event console  |
             +-----------------+
```

## Components

| Crate | NIST role | What it does |
|-------|-----------|--------------|
| `zta-daemon` | PDP + PA | Parses X.509/CRL, evaluates policy (`evaluate()`), issues TTL sessions |
| `zta-pep` | PEP | mTLS gateway: proxies `Allow`, 403 on `Deny`, 302 to honeypot on `Redirect` |
| `zta-honeypot` | deception | Fake admin panel + canary files + JSONL attack log |
| `zta-siem` | SOC view | Merges PDP + honeypot events into one live HTML table |
| `zta-policy` | policy core | Pure decision engine (no I/O): `AccessRequest -> Decision` |
| `zta-common` | shared | Wire DTOs + shared mTLS door (`server_config`) |

## Project layout

```text
crates/
├── zta-policy/    pure decision engine (PE: evaluate())
├── zta-common/    wire DTOs + shared mTLS door
├── zta-daemon/    PDP + PA (X.509, CRL, sessions)
├── zta-pep/       PEP gateway (enforcement)
├── zta-honeypot/  decoy admin panel + canaries
└── zta-siem/      SOC dashboard
lab/
├── certs/         mini-CA + generated identities
├── honeypot/      canary bait files + attack log
├── www/           protected static resources
└── siem/          PDP event log
daemon.toml        policy (allowlist) + honeypot config
start-all.sh       one-command demo stand (tmux)
stop-all.sh        teardown
```

## Request lifecycle

1. Client connects over **mTLS** — peer cert verified against the lab CA.
2. PEP maps URL/method to `(Resource, Action)` — the client cannot claim sensitivity.
3. PEP asks PDP: `POST /v1/verify` (or `/v1/session/check` with `X-Session-Id`).
4. PDP binds claims to the channel (`CertMismatch` unless TLS peer == body cert,
   or peer == trusted PEP), then `evaluate()`: certificate -> risk -> allowlist.
5. On `Allow`, a short-lived session (128-bit CSPRNG id, TTL) is minted.
6. PEP **executes** the verdict: proxy to portal / 403 / silent 302 to the trap.

## Quick start

1. Certificates (mini-CA) and config
```bash
bash lab/certs/generate.sh
```

2. Build
```bash
cargo build --release
```

3. Launch everything (tmux, 5 services)
```bash
./start-all.sh
```

- *41 unit tests*
```bash
cargo test --workspace
```

> [!NOTE]
> The PEP redirects attackers to `http://zta.admin-panel:8444`. To follow `302` redirects locally (e.g., with `curl -L` or a browser), add a host mapping to `/etc/hosts`:
> ```bash
> echo "127.0.0.1 zta.admin-panel" | doas tee -a /etc/hosts
> ```

## Demo scenario

| Actor | Action | Result |
|-------|--------|--------|
| `alice` (employee) | GET `/portal/wiki` | 200 + internal wiki + session |
| `alice` | GET `/portal/secrets` | 403 Action-role mismatch |
| `admin` | GET `/portal/secrets` | 200 + critical vault |
| `dan` (revoked cert) | any request | 302 -> honeypot, attack logged |
| Anyone with stolen session id | scope check on every request | policy re-evaluated |

## Security properties

| Property | Mechanism |
|----------|-----------|
| Identity | mTLS + X.509 (CN=subject, OU=role), CRL revocation list |
| No self-claims | Claims bound to channel: TLS peer fingerprint == body cert |
| Least privilege | Allowlist policy `(Role, Sensitivity, Action)` |
| Short sessions | TTL + 128-bit CSPRNG ids, live scope re-check |
| Live revocation | CRL reloads on mtime change; sessions re-checked against it on every request |
| Bounded staleness | Broken CRL reloads keep the last good set for `--crl-max-stale` secs, then fail closed |
| Fail-closed | Config/CRL/TLS errors abort startup or request |
| Deception | Redirected attackers land in a honeypot, every step is logged |
| XSS-safe SOC | All untrusted strings escaped before rendering |

## Known limitations

- Session id is a bearer token (TODO: bind to peer fingerprint).
- `RiskSignal` is `Normal` in live traffic; the sensor logic is stubbed.

## License

Licensed under the [GNU General Public License v3.0 or later](LICENSE).
