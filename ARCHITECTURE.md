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

- **Proxmox (KVM)** — chosen. Mature SEV / SEV-ES / SEV-SNP support with
  attestation; AMD EPYC bare-metal target; easy VM lifecycle (`qm`) for the
  pool, recycling, and reproducibility tooling.
- Alternative considered: **OpenBSD with `vmd`** — smaller host attack
  surface, but SEV only since 7.6 and no SNP; kept as a possible future
  experiment, not the default.
- The host runs **all** VMs on **one physical machine** (single-node goal).
  Multiple independent servers may be added later: compromising one ≠ all,
  and multi-hop across servers becomes an opt-in for paranoid users.

Why one machine is not a weakness: the adversarial model of Tor ("plant nodes
everywhere and catch traffic in the net") does not apply — there is no
distributed network to infiltrate. The attacker would have to compromise the
machine itself, and SEV + no-logs + mixnet limit what a compromised host reveals.

## 3. VM pool and topology

### 3.1 Model: uniform, interchangeable pool

All node VMs are **identical**: same minimal OS (single purpose, no desktop,
small attack surface), same SEV, same forwarding daemon. The roles —
**entry / middle / exit** — are **assigned per connection**, not baked into
VM identities:

| Role | Function |
|---|---|
| Entry | Accepts the client connection (VLESS + REALITY on 443), peels the first onion layer |
| Middle | Peels one layer and forwards. Sees neither client nor destination |
| Exit | Peels the last layer and forwards to the internet. Sees the destination, not the client |

Each connection uses **3 distinct VMs** drawn from the pool, one per role.
The same VM can be entry in connection A and exit in connection B — there is
no per-connection state carried between connections (no logs, rotated keys).

A uniform pool is strictly better than fixed role groups: with N interchangeable
VMs the number of distinct ordered paths is **N × (N−1) × (N−2)**, versus
4/4/4 fixed groups = 64. More variety for the same hardware.

```mermaid
flowchart LR
    C[Client] -->|VLESS+REALITY :443| E[Entry VM]
    E -->|onion layer peeled| M[Middle VM]
    M -->|onion layer peeled| X[Exit VM]
    X --> I((Internet))
    I -.-> X -.-> M -.-> E -.-> C

    subgraph HOST[Single physical machine — Proxmox host, SEV]
        E
        M
        X
    end

    style HOST stroke-dasharray: 5 5
```

Port note: 443 is the production default (DPI resistance with VLESS+REALITY),
but the listening port is **configurable per deployment** — e.g. for testing
alongside other services that already occupy 443.

### 3.2 Minimum size — scalable by design

The pool size **N is not fixed**: it scales with load and hardware. The
minimum is set by two hard constraints:

1. **Topological floor:** a 3-hop path requires 3 distinct VMs → N ≥ 3.
2. **Redundancy floor:** if one VM is down or mid-recycle, the service must
   keep serving → N − 1 ≥ 3 → **N ≥ 4**.

N = 3 works topologically but is fragile: a single VM failure takes the whole
service down, and there is only one route triple (6 ordered permutations) —
every connection runs on the same three VMs. **The minimum supported size is
N = 4.**

| Tier | N | Ordered paths N×(N−1)×(N−2) | Survives 1 VM down | Use |
|---|---|---|---|---|
| Floor (unsupported) | 3 | 6 | no | Explains why 4 is the minimum |
| **Minimum** | **4** | 24 | yes | MVP / smallest deployable |
| Recommended | 8 | 336 | yes | First real deployment |
| Standard | 12 | 1 320 | yes | Target for a single 32 GB machine |
| Large | 16–32 | 3 270–29 720 | yes | Bigger machine, or split across servers |

Honest note: Tor's anonymity set is thousands of relays; our pool is smaller
by design. The mixnet and cover traffic compensate at the traffic level, not
at the pool level — the pool's job is variety and redundancy, not mass.

### 3.3 Redundancy and recycling

- With N ≥ 4, any single VM can be drained, recycled, or fail without an
  outage: the remaining N−1 ≥ 3 VMs still form complete paths.
- Periodic recycling (§6.2) rotates VMs out **one at a time** — each
  replacement boots from the golden image with a fresh identity — never
  dropping the pool below the minimum tier.

### 3.4 Resources and scaling path

Per-VM budget (design target, **to be benchmarked**):

- Minimal OS + one daemon: ~256–512 MB RAM, 1 vCPU.
- Capacity: an onion forwarder is crypto + packet forwarding; expect hundreds
  to ~1k concurrent connections per VM before saturation. The real number
  comes from benchmarking, not from this document.

Scaling order:

1. **Vertical (same machine):** raise N within RAM/CPU. Indicative mapping:
   4 GB → N = 4 (minimum), 16 GB → N ≈ 8, 32 GB → N ≈ 12–16, 64 GB → N ≈ 24+.
2. **Horizontal (more servers):** add independent machines, each running its
   own pool. This restores distribution — compromising one machine ≠ all
   (§11) — and enables opt-in multi-hop across servers.

The host is **not** a VM: Proxmox handles routing/NAT and VM lifecycle
(`qm`) directly. There is no separate network/control VM in the minimum
design.

### 3.5 Guest OS

The guest OS choice is free with respect to SEV — SEV/SEV-SNP encrypt guest
memory transparently at the hypervisor level; any guest kernel works (SEV-ES/SNP
guest support needs a recent Linux kernel). The decision is about attack
surface and tooling:

- **Decision: minimal Linux (Alpine) running only the `fbbnode` daemon.**
  Tiny base image, musl, small CVE surface, easy to make reproducible; the
  whole guest image is published and rebuildable (measurement = image hash,
  §10). Kernel + daemon + init only: no desktop, no extra services.
- **Future option: unikernel** (daemon compiled with a library OS: boot in
  milliseconds, single address space, minimal surface). Promising for the
  ephemeral model, but needs validation against SEV-SNP attestation — an
  experiment, not the default.
- OpenBSD guests remain possible (SEV is transparent to them too), but Linux
  guests keep SEV-SNP guest support and tooling simpler.

## 4. Onion routing (Tor-like, internal)

### 4.1 Client-chosen paths

As in Tor, **the client chooses the path**, not the host:

1. The client fetches the **pool list**: the operator's published descriptor of
   the running VMs (fingerprints, capabilities), signed with the operator's
   permanent key — analogous to the Tor consensus.
2. The client picks 3 distinct VMs (entry / middle / exit) and negotiates
   circuit keys hop by hop. Each VM learns only its own neighbours; the
   negotiation material is encrypted so the host cannot read the mapping.
3. The host **assigns nothing**: it routes packets between VMs, but is never
   told which three VMs form a given circuit.

### 4.2 Onion layers and active hops

- The client wraps each packet in 3 layers; each VM **peels one layer** and
  forwards. Active hops, not passive broadcast recipients — deliberately
  closer to Tor than a broadcast-with-single-key scheme (which leaves middle
  nodes passive but leaks timing/volume to all of them).
- 3 hops is the target; 3–5 is the reasonable range. More hops add isolation
  (one compromised VM ≠ the whole path) but diminishing returns on a single
  machine, because the host executes all hops anyway.

### 4.3 Correlation analysis by observer

| Observer | Sees | Can it correlate origin ↔ destination? |
|---|---|---|
| User's ISP | user ↔ FBB IP:443 | Never sees the destination at all (same as Mullvad) |
| Destination-side observer | FBB IP ↔ destination | Never sees the user |
| State (observes both ends) | timing/volume on both ends | Attempts matching; fixed cells + constant rate + mixnet make it **probabilistic, not deterministic** |
| Host (root) | per-VM activity, which entry VM received the client, which exit VM sent traffic | **Does not know the circuit mapping** → cannot pair entry↔exit; residual activity signal diluted by cover traffic |

Honest limit: "impossible" applies to the *readable* correlation. The host
still sees which VMs are busy and when; constant-rate cover traffic makes
that uninformative. Multi-hop across separate physical servers is what removes
the last single-operator view entirely.

### 4.4 Existing onion-routing tools (considered, not adopted)

- **Tor** (C): battle-tested, but its protocol assumes a public distributed
  network (consensus, directory authorities, guard/middle/exit selection).
  Running Tor inside each VM would be heavy (GBs of RAM per relay) and would
  not give constant-rate cover traffic or SEV attestation integration for
  free.
- **Nym / sphinx** (Rust): fixed-size packets, cover traffic, latency-based
  mixing — closest to FBB's goals. Worth borrowing its packet-format ideas;
  adopting it wholesale adds a Rust dependency and its own node model.
- **Loopix** (C): low-latency mixnet, similar story.

Decision: a custom minimal daemon (Go, prototyped in the
[fbb-server](https://github.com/mniokok/fbb-server) repo) — less
effort than adapting Tor/Nym in a controlled internal environment, and
exactly the properties wanted (fixed cells, constant rate, no logs). Ideas
borrowed from the sphinx packet format and Tor's cell protocol.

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

## 6. VM identity and keys

### 6.1 Two-layer keys (Tor model)

- **Identity key — permanent for the VM's lifetime.** Each VM holds one
  keypair used only to sign its public descriptor (fingerprint,
  capabilities). It never changes while the VM lives. It identifies the
  *node*, not the *user*: the fingerprint is public information, like a Tor
  relay's identity. It lets paranoid users pin and verify that "the same VM
  keeps behaving the same" over time — a verifiability feature, not a
  privacy leak.
- **Circuit keys — rotating.** Per-circuit keys are negotiated during circuit
  setup (Diffie-Hellman per hop) and rotated periodically; discarded old keys
  make previously written state unreadable **even to the VM itself**
  (forward secrecy).

The **operator** has its own permanent signing key for the pool list /
consensus (like the Tor consensus signer), so clients can verify which VMs
exist and what they claim to be.

### 6.2 Recycling: cattle, not pets

Instead of destroying/recreating VMs after every session (expensive):

- **Periodic key rotation** keeps live state short-lived (old state dead).
- **Periodic VM recycling** (every N hours): a recycled VM is replaced by a
  new VM booted from the **same golden image** (reproducible build, identical
  configuration), so the replacement behaves identically and is
  behaviourally indistinguishable. The new VM gets a **fresh identity
  keypair** and publishes a new descriptor; the old identity is discarded.
  Clients treat pool churn as normal — Tor relays come and go too.
- Recycling happens **one VM at a time**, never dropping the pool below the
  minimum tier (§3.3).

What a VM "tells the host": only its public descriptor (fingerprint,
capabilities). Memory stays SEV-encrypted; the host reads no contents.

Balance: long-running VMs (low latency) + rotated circuit keys (old state
dead) + occasional recycling with fresh identities (no long-lived
accumulation).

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

- Guest memory dump (Proxmox `qm` save / QEMU dump) → **ciphertext** (SEV).
  Root cannot read contents.
- No log files exist to inspect (no logs by architecture).
- Root **does** see host metadata: process list, network config, VM configs,
  traffic timing/volume at the NIC. The honest claim is therefore:

  > "With root you cannot read traffic contents (guest memory is SEV-encrypted)
  > and there are no logs. You see network metadata, whose correlation is broken
  > by the mixnet."

## 10. Compromised host: detectable substitution, not prevention

A compromised host (root) will try to swap genuine VMs for fake/tampered ones
that leak to the host or to a third party, breaking correlation. The guarantee
is not that substitution is *impossible* — it is that it is **detectable and
largely useless**:

1. **SEV / SEV-SNP attestation.** The CPU (PSP) measures the guest's initial
   memory at launch (measurement = hash of image + config) and signs an
   attestation report with the AMD key chain. The client verifies the
   measurement against the **published golden-image hash**. A substituted VM
   running a different image produces a different measurement → rejected.
2. **SEV-SNP runtime integrity.** The host cannot read or write guest memory
   at runtime (encrypted private pages, encrypted page tables, reverse-map
   table preventing remaps). A genuine VM cannot be read by the host, and the
   host cannot inject into it. Secrets stay inside the CPU.
3. **Reproducible builds.** Anyone can rebuild the golden image from source and
   check that its hash matches the attested measurement. A genuine VM only does
   what its public, verifiable code says.
4. **Pinned operator signing key.** A compromised host could forge the pool
   list. The client pins the operator's signing key out-of-band (like Tor's
   root key) → the pool list cannot be forged.

What a compromised host **still** does (honest residual):

- Sees **timing/volume at the NIC** (metadata) — diluted by constant-rate
  cover traffic; correlation broken by the mixnet.
- Can **drop, delay, reorder** packets — not read them.
- Residual trust in the **AMD PSP firmware**: if the CPU lies about SEV, the
  guarantees above fall. This is the minimum trust in the vendor.
- If the client does **not** pin the operator key, it can be fooled by a fake
  pool list.

Scenario "a VM that reports everything to the host or a third party": a genuine
VM (correct measurement) leaks only what its code dictates — and that code is
public. A fake VM is caught by the measurement. The host cannot force the guest
to leak (with SEV-SNP it cannot read or write guest memory). What the host
always sees is NIC flow — metadata, whose correlation the mixnet breaks.

Note: **SEV-SNP** is what closes runtime tampering. OpenBSD vmd has SEV guest
support from 7.6, but SNP support is more mature on KVM/Proxmox — this may tip
the host decision toward Proxmox (§12).

## 11. Honest limits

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

## 12. Open decisions

- ~~Final host~~ — **decided: Proxmox** (KVM, mature SEV-SNP, §2). OpenBSD
  vmd kept as a future experiment. Prototype path: cheap VPS without SEV
  first, then bare-metal AMD EPYC.
- Exact cell size and cover-traffic rate parameters (to be benchmarked).
- Circuit establishment protocol details (key exchange per hop).
- Whether a separate network VM is needed or the host handles routing/NAT
  directly (current direction: host handles it, no extra VM).
- Descriptor / pool-list format: exact fields (fingerprint, capabilities,
  capacity), signing scheme, and how clients fetch and verify it.
- Whether a recycled VM may reuse its predecessor's identity key for a grace
  period (smooth client transition) or must always be brand-new (§6.2).
- Qubes OS as an alternative host: conceptually aligned (many VMs on one
  machine), but it runs on Xen, whose SEV support is partial and recent
  (qubes-issues #6105 open since 2020; Xen SEV ~2024, no SNP). Not a primary
  candidate — Proxmox/KVM remains the default for SEV-SNP maturity.