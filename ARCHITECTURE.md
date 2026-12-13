# FBB Architecture (design phase)

Status: **conceptual design only** — no source code yet. This document records
the architecture decisions, the reasoning behind them, and the honest limits.

---

## 1. Threat model

Goal: **no-logs by architecture** and strong anonymity against:

- External network observers (ISP sees only "user ↔ FBB server").
- DPI / protocol detection (traffic on 443 must look like ordinary HTTPS).
- The host itself (root on the host machine must see *nothing readable*).
- Cold boot / physical access (SEV keeps guest memory encrypted).
- Legal requests: there is no stored data to hand over.

Explicit trade-off accepted by design: **slower connection** in exchange for
privacy. Speed matters less than not being correlatable.

## 2. Host

- **OpenBSD with `vmd`** (chosen direction), SEV support from 7.6+ (guest and
  hypervisor), `wg(4)` WireGuard in kernel since 6.8 for internal links if needed.
- Alternative considered: **Proxmox** (KVM, mature SEV). Proxmox is the
  pragmatic fallback if vmd/SEV proves rough in practice.
- The host runs **all** VMs on **one physical machine** (single-node goal).
  Multiple independent servers may be added later: compromising one ≠ all,
  and multi-hop across servers becomes an opt-in for paranoid users.

Why one machine is not a weakness: the adversarial model of Tor ("plant nodes
everywhere and catch traffic in the net") does not apply — there is no
distributed network to infiltrate. The attacker would have to compromise the
machine itself, and SEV + no-logs + mixnet limit what a compromised host reveals.

## 3. VM pool and topology

**12 node VMs** on the host, minimal OS (single purpose, no desktop, small
attack surface), each with SEV:

| Role | Count | Function |
|---|---|---|
| Entry | 4 | Client connection (VLESS + REALITY on 443), peels first onion layer |
| Middle | 4 | Peels one layer, forwards. Sees neither client nor destination |
| Exit | 4 | Peels last layer, forwards to the internet. Sees destination, not client |

- Each connection randomly picks **3 distinct VMs** (one per role):
  4 × 4 × 4 = **64 route combinations**. Never the same triple twice in a row.
- Roles are per-connection assignments, not fixed VM identities: any VM can
  serve as any role in a different connection (more Tor-like, more varied).
- On a smaller machine (16 GB RAM): reduce to 8 VMs. On 64 GB: 20+.

```mermaid
flowchart LR
    C[Client] -->|VLESS+REALITY :443| E[Entry VM]
    E -->|onion layer peeled| M[Middle VM]
    M -->|onion layer peeled| X[Exit VM]
    X --> I((Internet))
    I -.-> X -.-> M -.-> E -.-> C

    subgraph HOST[Single physical machine — OpenBSD host, SEV]
        E
        M
        X
    end

    style HOST stroke-dasharray: 5 5
```

## 4. Onion routing (Tor-like, internal)

- The client builds a 3-hop path (like Tor: the path is negotiated **before**
  data flows; each hop's symmetric key is established during circuit setup).
- Each VM **peels one layer** and forwards — active hops, not passive
  broadcast recipients. This is deliberately closer to Tor than a
  broadcast-with-single-key scheme (which leaves middle nodes passive but
  leaks timing/volume to all of them).
- 3 hops is the target; 3–5 is the reasonable range. More hops add isolation
  (one compromised VM ≠ the whole path) but diminishing returns on a single
  machine, because the host executes all hops anyway.

## 5. Traffic shaping: fixed-size cells + constant rate

The host sees packets flowing between VMs. To make that meaningless:

- **Fixed cell size** (like Tor's 512-byte cells): every internal packet is the
  same size regardless of real traffic. Size reveals nothing.
- **Constant rate (cover traffic)**: VMs emit cells at a steady rate even when
  no real traffic exists. No bursts → no timing inference.
- **Mixnet behavior** (shuffle / pad / delay) at each hop breaks
  input↔output correlation for anyone watching the NIC or the host bridge.

Result for a host observer: *"VMs passing uniform-size cells at a constant
rate, saying things in ciphertext."* Nothing correlatable, nothing readable.

Cost: bandwidth is wasted when real traffic is low. On an internal bridge this
is cheap — accepted trade-off.

## 6. Keys: rotation instead of VM destruction

Instead of destroying/recreating VMs after every session (expensive):

- **Periodic key rotation**: all session state is re-keyed; old keys are
  discarded, so previously written state becomes unreadable **even to the VM
  itself** (forward secrecy).
- **Periodic VM recycling** (every N hours) on top: full cleanup, cheap
  because it is rare.

Balance: long-running VMs (low latency) + rotated keys (old state dead) +
occasional recycling (no long-lived accumulation).

With SEV, the SEV key lives in the CPU (PSP), so cold-boot extraction of guest
keys is impractical.

## 7. Anonymous mesh / relay mode (planned feature)

FBB is also intended to connect devices **without the server knowing which two
devices are talking** (Tailscale-like, but pair-anonymous):

- **Relay by default**: both devices connect to the FBB server; the server
  retransmits end-to-end encrypted bytes. Each device's ISP sees only
  "device ↔ FBB server" — the ISP does **not** learn the pair.
- **Hole punching: opt-in, not default.** A direct P2P connection gives lower
  latency but the ISPs see the direct connection, revealing the pair. Default
  relay is therefore the privacy-correct choice.
- **End-to-end encryption** between the two devices: the server cannot read
  content, only retransmits.
- **Many connected devices** dilutes the pair: with N devices connected, the
  server (and observers) cannot infer who talks to whom; with only two devices,
  the pair is deducible by exclusion.
- **Decoy/cover connections** can make the server side look busier than reality
  (note: this helps observers of the *server's* traffic, not the user's ISP).

Use case that motivated this: a compromised machine on network A talking to its
C2 on network B via FBB — observers see two connections to FBB, not a C2 link.

Limits (honest): the server knows *who is connected* (but not *who talks to
whom*); timing/volume metadata remains, partially broken by mixnet + cover.

## 8. Payments

Crypto only: **Monero / BTC / Lightning**. No account, no email, no name.
Jurisdiction choice matters for users with legally gray activity: prefer a
jurisdiction outside the 5/9/14 Eyes alliances.

## 9. Verification for the paranoid (SSH transparency)

Root SSH access on the host is offered so users can verify the claims:

- `vmd` memory dump of a guest → **ciphertext** (SEV). Root cannot read contents.
- No log files exist to inspect (no logs by architecture).
- Root **does** see host metadata: process list, network config, VM configs,
  traffic timing/volume at the NIC. The honest claim is therefore:

  > "With root you cannot read traffic contents (guest memory is SEV-encrypted)
  > and there are no logs. You see network metadata, whose correlation is broken
  > by the mixnet."

## 10. Honest limits

1. **Trust in the operator** — centralized operation. Mitigated by open source,
   reproducible builds, published IaC, and the SSH verification scheme. Not
   eliminated.
2. **Single point of physical compromise** — one machine hosts everything.
   Mitigated by SEV (memory), no-logs (nothing stored), mixnet (no
   correlation), and optionally by multiple independent servers + inter-server
   multi-hop.
3. **The host sees metadata** (timing/volume) — fixed-size cells + constant
   rate + mixnet make it uninformative, but "sees metadata" ≠ "sees nothing".
4. **Not audited** — transparency replaces audits. Mullvad is audited and
   mature; FBB is verifiable and newer. Different trust model, stated plainly.

## 11. Open decisions

- Final host: OpenBSD vmd vs Proxmox (prototype on a cheap VPS first, then
  bare-metal AMD with SEV).
- Exact cell size and cover-traffic rate parameters (to be benchmarked).
- Circuit establishment protocol details (key exchange per hop).
- Whether a separate network VM is needed or the host handles routing/NAT
  directly (current direction: host handles it, no extra VM).