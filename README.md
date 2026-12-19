# FBB — Fuck Big Brother

A privacy-focused VPN built for the "real privacy" niche: maximum anonymity,
no-logs **by architecture** (not by policy), and transparency instead of audits.

> [!IMPORTANT]
> **Status: design phase + prototypes.** This repository is the **concept and
> design hub** for FBB (architecture, positioning, decisions). The code lives
> in two companion repos:
>
> - **[fbb-server](https://github.com/mniokok/fbb-server)** — server-side
>   onion-routing protocol and node binaries (Go).
> - **[fbb-client](https://github.com/mniokok/fbb-client)** — CLI client (Go).
>
> Prototypes are tested locally; SEV/hardware integration comes later.

## What it is

FBB is a VPN service whose core promise is that there is *nothing to hand over*:

- **No logs by architecture** — ephemeral VMs, rotated keys, in-memory-only state.
  A court order finds nothing because there is nothing stored.
- **Tor-like onion routing on a single physical machine** — traffic passes through
  several VMs (entry → middle → exit); no single VM sees both ends of the
  connection (client IP + destination).
- **SEV memory encryption** — the hypervisor/host cannot read guest RAM
  (cold-boot resistant; keys live in the CPU).
- **Fixed-size cells + constant-rate cover traffic** — internal traffic looks
  uniform regardless of real usage; observers cannot infer timing or volume.
- **VLESS + REALITY on port 443** — client-facing traffic that blends with
  ordinary HTTPS and resists DPI.
- **Crypto payments** — Monero / BTC / Lightning. No accounts, no email required.

## Positioning (honest)

| | Mullvad | Tor | FBB |
|---|---|---|---|
| Hops | 1 (server sees both ends) | 3, separate machines | 3 VMs, one machine |
| Memory encryption | no (RAM-only) | no | **SEV** |
| Logs | no-logs policy | no logs | **no logs by architecture** |
| Correlation resistance | limited | cells + padding | cells + cover traffic + mixnet |
| Decentralization | centralized | distributed | centralized (trust-the-operator, mitigated by open source + verifiability) |
| Speed | fast | slow | between the two |

FBB is not "strictly better than Tor": it trades distribution for a single
controlled machine with stronger memory guarantees and no volunteer-node
infiltration problem. Details and trade-offs in [ARCHITECTURE.md](ARCHITECTURE.md).

## Transparency without audits

Instead of a paid audit, the project offers:

- Open source (AGPL-3.0) — everyone can verify.
- Published infrastructure-as-code — the whole setup is reproducible.
- SSH access for the paranoid: root on the host can verify that guest memory
  dumps are ciphertext, that there are no logs, and that only metadata
  (which the mixnet breaks) is visible.

## License

[AGPL-3.0](LICENSE) — copyleft including the network/SaaS use case: anyone who
runs a modified FBB as a service must publish their changes.

## AI assistance

This project is developed **with AI assistance** (model: Qwen4-35B-A3B),
designed, reviewed and maintained by the repository owner. Design decisions,
trade-off analysis and code review are human-directed; the AI assists with
drafting, documentation and implementation. This notice exists because
transparency is a core value of the project: we state how the work is done
instead of hiding it.