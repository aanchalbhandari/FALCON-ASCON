# PQ-AKE for UAV ↔ GCS (ML-KEM + Falcon + Ascon): Phase 2 — end-to-end evaluation, configuration search and selection

Phase 1 (novelty check, protocol implementation, ns-3 study, first Tamarin models) is in `REPORT.md`.
This report covers Phase 2: a reproducible emulation testbed plus Gazebo/PX4 flight, five experiments
(E1–E5) and a narrowband ablation (E3-X), the strongest baselines reproduced in the same environment,
and a measured-evidence selection of the best configuration. Every number below comes from a file under
`results/` produced by the scripts named next to it. Estimates are labelled as estimates.

---------------------------------------------------------------------------------------------------------

## 0. Answer first

**The selected configuration.** Constraints: mutual authentication, NIST level ≥ 1, replay and
downgrade protection, and forward secrecy for *every* session key, including resumed sessions. A
captured UAV must not expose past mission traffic. Under these constraints the best configuration is:

> **KEM-authenticated handshake with cached certificates and an ephemeral ML-KEM share
> (`kem-eph-cached`, flags KEMAUTH|EPHEMERAL|CACHED_CERT), plus PSK+ML-KEM ticket resumption
> (`+tkeph`) for in-flight re-keying. Suite ML-KEM-512 / Falcon-512 / Ascon-AEAD128 (`K512-F512-ASCON`).
> Transport: the link-rate hint `--link-kbps` on links ≤ 57 kbit/s, and a 4 s freshness window on 19 kbit/s links.**

Why, in measured numbers. The comparison is against `sig-full`, the architecture as drawn: Falcon-signed
M1/M2 with full certificates.

| metric (primary suite) | sig-full | **kem-eph-cached** | + PSK+ML-KEM resumption | source |
|---|---:|---:|---:|---|
| UAV computation per handshake, x86 AVX2 (median, n = 1000) | 216.0 µs | **37.6 µs** | 22.4 µs | E1 |
| UAV computation, portable C build (no AVX2) | 2,322 µs | **75.4 µs** | 41.4 µs | E1 |
| UAV computation, Cortex-M4 @168 MHz (**estimate**, pqm4 cycles) | 152 ms | **11.9 ms** | 6.5 ms | EST |
| bytes on the wire per handshake (L2, both directions) | 8,060 B | **3,544 B** | 2,145 B | E2 |
| handshake completion, 25 ms one-way delay, 1 Mbit/s, 0 % loss (median) | 170 ms | **130 ms** | — | E3 |
| success at 19 kbit/s, MTU 256 + fragmentation, 0 % loss: default timers → with rate hint | 0 % → 0 % (needs a 4 s window: 100 %) | **0 % → 100 %** | 100 % → 100 % | E3-X |
| p95 completion, 200 UAVs on one shared 2 Mbit/s channel | 9,967 ms, 36 % success | **1,874 ms, 100 %** | 782 ms, 100 % | E4 |
| GCS processing per handshake (shared, N = 200) | 0.44–1.11 ms | **0.17 ms** | 0.07 ms | E4 |
| Tamarin: secrecy, injective agreement, KCI, PFS | PFS falsified | **all verified** | all verified (incl. FS vs ticket-store compromise) | formal |
| first handshake / in-flight re-key, Gazebo + PX4 (median of 12 UAV-flights) | 151 / 160 ms | **78 ms** (first) | **63 ms** (re-key) | E5 |
| command round-trip p99 in flight (plain 17.4, MAVLink signing 18.0 ms) | 27.5 ms | **19.9 ms** | | E5 |
| attack flights: eavesdropped frames / injected commands obeyed | 0 / 0 | **0 / 0** | | E5 |

Robustness of the choice:
- **Weight sensitivity.** Ranked first under policy P1 for 84.7 % of 20,000 random weightings
  (Dirichlet(1) over the six criteria). sig-eph-cached with the same resumption won the remaining 15.3 %.
- **Lifecycle sensitivity.** First for every lifecycle R ≥ 1 resumptions per full handshake under the
  balanced, embedded-CPU and swarm-GCS weightings.
- **Narrowband exception.** Under the narrowband-radio weighting with R ≥ 9, sig-eph-cached with
  PSK+ML-KEM resumption ranks first instead. Its failure-rate advantage is small (2.9 % vs 3.1 %).
- **Without the forward-secrecy requirement (policy P0).** The fastest and smallest option is
  `kem-cached` + PSK resumption: the full handshake costs 1,908 B and 21 µs on the UAV, each
  resumption 577 B and 4.8 µs.
  It ranks first in 90.2 % of weightings. Its cost is no forward secrecy for static-key or resumed
  sessions, which Tamarin falsifies (§8).

**What did not work, or only partly** (details in §10):
1. **sig-full collapses with 200 simultaneous UAVs on one shared channel.**
   - It reaches 36 % success; TLS 1.3 reaches 100 %.
   - Cause: synchronised, non-randomised retransmission.
2. **Ascon is slower than AES/SHA on x86 for full handshakes** (1.13–1.48×), because of SHA-NI/AES-NI.
   - It is faster for PSK resumption (0.55×) and per-record AEAD (0.44×).
3. **PQ ticket resumption is less loss-robust than TLS stateful resumption.**
   - At 20 % loss: 89–96 % success vs 100 %.
   - Cause: a lost R2 consumes the single-use ticket and forces a full handshake.
4. **PQ-WireGuard's handshake is smaller** (2,594 B vs 3,544 B for kem-eph-cached). Classic McEliece
   ciphertexts are tiny, although its public keys are huge.
5. **With default timers, every mode with ≥ 3 kB messages fails at 19 kbit/s with fragmentation.**
   The rate hint fixes this for all modes except sig-full, which also needs a 4 s window.
6. **The first E4 shared-channel run and the first E5 flight campaign were invalid** and were rerun; one E5 analysis bug was fixed:
   - E4: a socket bug.
   - E5: host contention from concurrent experiments.
   - E5 analysis: latency packet matching (spurious long latencies; PDR unaffected).

---------------------------------------------------------------------------------------------------------

## 1. System under test

### 1.1 Protocol and configuration space

One engine (`pqake/src/pqake.c`, `suites.c`) implements every mode over one message flow:
M1 (UAV→GCS), M2 (GCS→UAV), M3 (key confirmation), and an ACK at the link layer.

The mode flags:

| flag | meaning | security effect |
|---|---|---|
| — (`sig-full`) | M1/M2 carry full certificates and Falcon signatures over the transcript; ML-KEM encapsulates to the peer's static key | the architecture as drawn; no PFS (static ML-KEM) |
| CACHED_CERT 0x01 (`*-cached`) | certificates replaced by an 8-byte fingerprint of a pre-provisioned certificate | same security; trust anchor checked at provisioning |
| EPHEMERAL 0x02 (`*-eph`) | an additional ephemeral ML-KEM key per handshake | **forward secrecy** |
| KEMAUTH 0x04 (`kem-*`) | authentication by decapsulation with long-term ML-KEM keys (KEMTLS-style, mutual), not signatures; certificates still Falcon-signed by the TA | no online signing; Falcon used only to verify certificates |
| TICKET 0x08 (`+tk`, `+tkeph`) | GCS issues a single-use, AEAD-sealed resumption ticket; resumption R1/R2/M3 is PSK-only (`res-psk`) or PSK plus ephemeral ML-KEM (`res-pskkem`) | PSK-only: no FS against ticket-store compromise; PSK+KEM: FS |
| NOTH 0x10 | **ablation only**: transcript hash removed from key derivation and MACs | rejected by default policy; Tamarin finds the attack |

That gives 8 full-handshake modes plus 2 resumption modes. Each runs with 50 suites:
- ML-KEM-{512, 768, 1024}
- signature: Falcon-{512, 1024}, Falcon-padded-{512, 1024} or ML-DSA-{44, 65, 87}
- symmetric: Ascon (Ascon-XOF128 KDF, Ascon-AEAD128) or AES (HKDF-SHA256, AES-128-GCM)

Two classical suites (X25519/Ed25519 and P-256/ECDSA) serve as reference points.

Additional mechanisms in every mode:
- 2 s timestamp freshness window and a nonce replay cache
- explicit flag and suite binding in the transcript (downgrade protection)
- secret erasure on success and on failure
- a 25-byte record header (sequence number + Ascon tag) on every MAVLink datagram

### 1.2 Link bridge (`pqake/tools/pqlink.c`)

Two `pqlink` processes (one per UAV, one GCS daemon) carry MAVLink over UDP across the emulated radio.
They handle:
- RFC 6298 retransmission timers (1 s initial, 200 ms floor, Karn's rule, 6 tries)
- refresh of M1/R1 older than half the freshness window
- discard of invalid handshake messages
- application fragmentation with NACK repair
- GCS duplicate detection by message hash
- ACK (0x12) and hints (0x13; 0xF1 ticket rejected, 0xF2 repeated authentication failure)
- rekey on a timer or on hint

Two Phase-2 changes:
- `--link-kbps R` (opt-in, §5): adds twice the serialisation time of the in-flight message to the
  initial RTO and the NACK timer. It changes timers only, never the protocol.
- `SO_REUSEADDR` only for fixed ports (§6.1, bug fix).

### 1.3 Testbed

- **Network emulation** (`testbed/netemu.py`): one Linux network namespace per UAV and one for the GCS,
  connected by veth pairs. Delay, jitter, loss, Gilbert–Elliott burst loss, rate and MTU are set with
  `tc netem` + `tbf` in both directions. Two topologies:
  - `indep`: one link per UAV
  - `shared`: all UAVs behind one bottleneck link
- **Flight** (`gz_sim/`, `testbed/fleet.py`, `experiments/run_e5.py`):
  - Gazebo Harmonic 8.15 with up to 3 PX4 v1.16 SITL x500 quadcopters per flight
  - closed-loop AUTO mission: take-off to 40 m, 4 waypoints up to about 570 m from the GCS mast, RTL, land
  - GCS application: pymavlink (`gcs_app/gcs_app.py`), handling mission upload, arm, start, timesync and
    RTT probes
  - every MAVLink datagram crosses that vehicle's emulated link through pqlink
  - the link's packet error rate follows the vehicle's Gazebo distance from the mast (§7.1)
- **Baselines reproduced in the same environment**:
  - TLS 1.3 with mutual authentication: OpenSSL 3.6.4 + oqs-provider 976b509 + liboqs 95d8709, over the
    same netns links. Suites ML-KEM-512 + Falcon-512 / ML-DSA-44, ML-KEM-768 + ML-DSA-65,
    ML-KEM-1024 + Falcon-1024 / ML-DSA-87, X25519MLKEM768 + Falcon-512, X25519 + Ed25519; plus
    stateful and stateless resumption.
  - plain MAVLink v2
  - MAVLink v2 message signing
- **Host**: Intel Core i9-14900K (32 threads), Linux 7.0.0-44, single pinned P-core for crypto timing.
  - "portable" build: generic C without AVX2/AES-NI/SHA-NI. Falcon uses emulated floating point. This
    is the closest host proxy to an MCU-class core.
  - "avx2" build: the optimised build.

---------------------------------------------------------------------------------------------------------

## 2. Literature benchmarks used

| benchmark | what we compare | comparability |
|---|---|---|
| Sikeridis, Kampanakis, Devetsikiotis, *Post-Quantum Authentication in TLS 1.3*, NDSS 2020 | Falcon/Dilithium primitive timings, certificate-chain sizes | different CPU generation and implementations |
| Schwabe, Stebila, Wiggers, *Post-Quantum TLS Without Handshake Signatures* (KEMTLS), ACM CCS 2020 | handshake bytes and latency, KEM-authentication design | server-only auth with intermediate CA vs our mutual auth without intermediate; different end points |
| Schwabe, Stebila, Wiggers, *More Efficient KEMTLS with Pre-Distributed Keys*, ESORICS 2021 | cached / pre-distributed key sizes | public-key objects only vs our whole messages |
| Hülsing, Ning, Schwabe, Weber, Zimmermann, *Post-Quantum WireGuard*, IEEE S&P 2021 | handshake bytes and compute | McEliece static keys, 1-RTT, no key-confirmation message |
| Allouch et al., *MAVSec*, IWCMC 2019 | MAVLink encryption baselines | reports only figures, no authentication; replaced by our measured plain / MAVLink-signing flights |
| TLS 1.3 + oqs-provider (open-source, current) | **reproduced here**, same links, same host | directly comparable |

Full table with conditions and notes: `results/v2/tables/LIT_comparison.md` (`analysis/lit_compare.py`).

Several relevant papers could not be read in full, because the full text could not be obtained by permitted means. They are cited only for what their abstracts state:
- Tasopoulos et al., CF'23
- an AsiaCCS'20 paper
- an S&P'26 paper
- an OJ-COMS'25 paper


---------------------------------------------------------------------------------------------------------

## 3. Experimental design (all experiments)

| | research question | independent variables | controls | baselines | metrics | n |
|---|---|---|---|---|---|---|
| **E1** crypto & handshake compute | Which mode and suite minimise per-party computation and memory? Does Ascon pay off? | 8 modes + 2 resumption × 50 suites × 2 builds; 16 primitives | single pinned core (taskset), warm-up discarded, in-process (no network) | classical X25519/Ed25519 and P-256 suites; AES suites | keygen / encaps / decaps / sign / verify / AEAD / KDF latency (µs, cycles); per-party handshake compute; max RSS | 1,000 handshakes per suite × mode × build; repeated timing per primitive (`results/e1/b2_primitives_*.csv`) |
| **E2** communication overhead | Bytes and packets per handshake, on a clean link and a telemetry radio | mode, suite, link (clean 5 ms; 57 kbit/s, MTU 256, fragmentation) | same netns path, tc counters on the GCS veth | TLS 1.3 PQ / hybrid / classical, with resumption | application bytes, L2 bytes and packets per handshake, completion time | 10 per cell (first discarded) |
| **E3** network robustness | How do latency and success degrade with delay, loss, bandwidth, jitter and burst loss? | A: delay {5, 25, 100, 250} ms × loss {0, 1, 5, 10, 20} %; B: rate {19, 57, 250, 1000, 10000} kbit/s × loss {0, 5} % × framing {MTU 1500, MTU 256 + 200 B fragments}; C: jitter {5, 15, 30} ms at 50 ms; D: Gilbert–Elliott bursts | per-cell fresh processes, deadline 15 s, warm-up discarded | TLS 1.3 Falcon-512 and ML-DSA-44, TLS stateful resumption | success within 15 s (Wilson CI), completion median (bootstrap CI), p95, retransmissions | 55 cells × 11 configurations, 16–29 per cell, **12,617 handshakes** |
| **E3-X** narrowband ablation | Do RTO pacing (rate hint) and a wider freshness window remove the narrowband failures without weakening security? | {no hint, hint} × {2 s, 4 s} × 8 PQ configurations × {19, 57} kbit/s × {raw, fragmented} × {0, 5} % loss | as E3; baseline corner = E3-B | E3-B (no hint, 2 s) | as E3; Fisher and MWU vs baseline, Holm | **3,825 handshakes** + E3-B |
| **E4** scalability | How do GCS load and completion scale with simultaneous UAV handshakes? | N ∈ {1, 5, 10, 25, 50, 100} (indep) and {…, 200} (shared); 9 configurations | common start instant, pinned CPUs, deadline 15 s | TLS 1.3 Falcon-512 | success, median / p95, makespan, GCS processing per handshake, GCS CPU and RSS | 5 repetitions per cell, **26,190 handshakes** |
| **E5** security, reliability, real time in flight | Does the PQ link keep the C2 loop real-time, survive attacks and recover from key loss? | link security {plain, mavsign, sig-full, kem-cached+tk, kem-eph-cached+tkeph} × N {1, 3} × repetition; attack flights; key-mismatch flights | same mission, same link model, rekey every 60 s (PQ), idle host | plain MAVLink, MAVLink v2 signing | PDR, one-way latency p50/p95/p99, deadline misses (20 / 50 / 100 / 200 ms), command RTT, heartbeat gaps, mission completion, rekey time, per-packet overhead, CPU; attack counters | 30 main flights (50 UAV-flights), 10 attack, 6 key-mismatch |

Statistics:
- medians with 2,000-sample bootstrap 95 % CI
- mean and SD; Wilson 95 % CI for proportions
- Mann–Whitney U with Cliff's δ for latency; Fisher's exact test for success
- Kruskal–Wallis across configurations (E5)
- Holm–Bonferroni correction within each test family

Units of analysis: one handshake (E1–E4) or one UAV-flight (E5).

---------------------------------------------------------------------------------------------------------

## 4. Results — computation and bytes (E1, E2)

### 4.1 Primitives (E1, `results/v2/tables/E1_primitives.md`)

Median µs, avx2 / portable:

| primitive | keygen | encaps / sign | decaps / verify |
|---|---:|---:|---:|
| ML-KEM-512 | 4.17 / 12.2 | 4.59 / 13.3 | 5.92 / 15.9 |
| ML-KEM-768 | 6.93 / 19.9 | 7.38 / 20.1 | 9.36 / 23.5 |
| ML-KEM-1024 | 9.54 / 30.4 | 10.1 / 29.9 | 12.7 / 34.2 |
| Falcon-512 | 3,135 / 6,674 | 114 / 2,203 | 22.2 / 21.4 |
| Falcon-1024 | 9,456 / 20,680 | 226 / 4,794 | 42.0 / 41.0 |
| ML-DSA-44 | 14.4 / 38.8 | 35.8 / 114 | 16.1 / 41.8 |
| ML-DSA-65 | 24.3 / 73.9 | 57.1 / 172 | 25.5 / 66.3 |
| ML-DSA-87 | 38.1 / 107 | 72.5 / 232 | 39.9 / 109 |
| X25519-DHKEM (classical ref.) | 23.1 | 68.5 | 45.4 |
| Ed25519 (classical ref.) | 23.5 | 47.2 | 61.3 |

| symmetric | Ascon (XOF128 / AEAD128) | HKDF-SHA256 / AES-128-GCM (SHA-NI, AES-NI) |
|---|---:|---:|
| AEAD, 64 B record | **0.200 µs** | 0.458 µs |
| KDF, 160 B input | **0.880 µs** | 1.747 µs |
| hash, 1,500 B (transcript) | 6.05 µs | **0.746 µs** |

Two points stand out:
- **Falcon signing is the single most expensive online operation.** It costs 3.2× ML-DSA-44 signing
  with AVX2 and 19× in the portable build, where it uses emulated floating point.
- **ML-KEM is cheap at every level.** With AVX2, a complete ML-KEM-512 keygen + encaps + decaps
  (14.7 µs) costs less than one Falcon-512 verification (22.2 µs).

### 4.2 Handshake computation and bytes (E1, `E1_handshake_L1_with_CI.md`, `E1_tests.md`)

K512-F512-ASCON, UAV computation per handshake, median with 95 % CI width < 1 %. Bytes are the sum
of messages.

| mode | avx2 UAV µs | portable UAV µs | GCS µs (avx2) | message bytes | Holm-adjusted p vs sig-full (Cliff's δ) |
|---|---:|---:|---:|---:|---|
| sig-full | 216.0 | 2,322 | 214.4 | 7,717 | — |
| sig-cached | 166.3 | 2,273 | 164.7 | 3,002 | < 1e-6 (−1.00) |
| sig-eph-cached | 176.3 | 2,291 | 170.6 | 3,802 | < 1e-6 (−1.00) |
| kem-full | 54.6 | 73.1 | 54.6 | 4,633 | < 1e-6 (−1.00) |
| kem-cached | **21.1** | **40.4** | 21.1 | **1,704** | < 1e-6 (−1.00) |
| kem-eph-cached | 37.6 | 75.4 | 32.1 | 3,272 | < 1e-6 (−1.00) |
| res-psk (resumption) | 4.8 | 5.5 | 5.3 | 184 | < 1e-6 (−1.00) |
| res-pskkem (resumption, FS) | 22.4 | 41.4 | 17.3 | 1,752 | < 1e-6 (−1.00) |

Findings:
- **KEM authentication removes Falcon signing from both parties.** UAV compute drops 4.0–10× (avx2: kem-full
  to kem-cached) and 31–57× (portable) against sig-full.
- **The signature algorithm then has no online cost.** For kem-eph-cached, every L1 signature choice
  (Falcon-512, Falcon-padded-512, ML-DSA-44) gives identical bytes (3,272 B) and compute within
  0.3 µs (`SEL_stage2_suites.md`).
- **Security level** (`E1_levels` figure):
  - L3 (ML-KEM-768) costs kem-cached +39 % on avx2.
  - L5 (ML-KEM-1024) costs +89 %.
  - For sig-* modes, L5 Falcon-1024 roughly doubles the cost.
  - The symmetric side is capped at 128-bit classical security by Ascon-AEAD128 / AES-128 in every
    suite. L3/L5 therefore raise only the asymmetric margin.
- **Ascon vs AES (negative result on x86).** Ascon makes full handshakes slower on this host:
  - 1.13× slower (sig-full, L1)
  - 1.19× (kem-cached)
  - 1.30× (kem-cached, L5)
  - up to 1.48× (sig-full, K768-D65)

  The cause is transcript hashing: Ascon-Hash vs SHA-NI. Ascon is faster where per-message symmetric
  work dominates:
  - res-psk: 4.8 vs 8.7 µs (0.55×)
  - per-record AEAD: 0.200 vs 0.458 µs (0.44×)

  On MCU-class cores without AES/SHA hardware the literature expects Ascon to win throughout; we did
  not measure an MCU.
- **Memory** (`results/e1/b2_memory_*.csv`). The protocol state is a few kB per session. The largest
  resident structures are Falcon signing keys, which KEM-auth modes do not use online.

### 4.3 Embedded-class estimate (`results/v2/tables/EST_m4_energy.md`, **estimate, not measured**)

Method: measured per-handshake operation counts × pqm4 Cortex-M4 cycle counts at 168 MHz. Ascon is
charged a Cortex-A7 cycles-per-byte proxy. Results for the UAV side:

| mode | sig-full | sig-cached | kem-full | kem-cached | kem-eph-cached | res-psk | res-pskkem |
|---|---:|---:|---:|---:|---:|---:|---:|
| M4 time per handshake (ms) | 152 | 144 | 10.9 | **6.2** | 11.9 | 0.53 | 6.5 |
| energy at an *assumed* 50–150 mW (mJ) | 7.6–22.9 | 7.2–21.6 | 0.54–1.63 | 0.31–0.93 | 0.60–1.79 | 0.03–0.08 | 0.32–0.97 |

RAPL energy counters are not readable on this host. No energy was measured; host energy columns in the
same table are CPU time × assumed power.

### 4.4 Communication overhead (E2, `E2_overhead.md`, figure `E2_bytes`)

Clean link, 5 ms; L2 bytes per handshake in both directions, including Ethernet/IP/UDP or TCP headers
and TCP control packets; n = 9:

| configuration | L2 bytes | packets | vs TLS 1.3 Falcon-512 mutual |
|---|---:|---:|---:|
| PQ-AKE res-psk (kem-cached+tk resumption) | **577** | 4.8 | 4.7 % |
| PQ-AKE kem-cached | **1,908** | 4.4 | 15.5 % |
| PQ-AKE res-pskkem (FS resumption) | 2,145 | 4.8 | 17.4 % |
| PQ-AKE sig-cached | 3,258 | 6.0 | 26.5 % |
| **PQ-AKE kem-eph-cached (selected)** | **3,544** | 6.4 | 28.8 % |
| PQ-AKE sig-eph-cached | 4,073 | 6.4 | 33.1 % |
| PQ-AKE kem-full | 4,889 | 6.3 | 39.8 % |
| PQ-AKE sig-full (architecture as drawn) | 8,060 | 8.4 | 65.5 % |
| TLS 1.3 classical X25519 + Ed25519 (reference) | 3,209 | 15.4 | 26.1 % |
| TLS 1.3 stateful resumption (Falcon-512 session) | 4,704 | 19.9 | 38.3 % |
| TLS 1.3 ML-KEM-512 + Falcon-512, mutual | 12,297 | 23.4 | 100 % |
| TLS 1.3 ML-KEM-512 + ML-DSA-44, mutual | 25,053 | 30.4 | 204 % |
| TLS 1.3 ML-KEM-1024 + ML-DSA-87, mutual | 45,884 | 44.0 | 373 % |

On the 57 kbit/s, MTU 256 telemetry radio with default timers (n = 4):
- kem-cached needed 2,275 B and completed in 361 ms.
- sig-full needed **19,481 B** (2.4× its clean-link bytes, because of premature retransmissions) and
  took 2,061 ms.
- TLS-Falcon needed 15,220 B and took 2,134 ms.

The retransmission inflation is the motivation for E3-X.

---------------------------------------------------------------------------------------------------------

## 5. Results — network robustness (E3, E3-X)

### 5.1 Delay and loss (E3-A, figures `E3_latency_delay_loss`, `E3_success_delay_loss`)

Median completion in ms, 1 Mbit/s. Completion means the UAV holds key confirmation (M3 acknowledged),
which is 2 RTT.

| one-way delay, loss | kem-cached | kem-cached+tk resume | kem-eph-cached | sig-full | TLS 1.3 Falcon-512 | TLS stateful resumption |
|---|---:|---:|---:|---:|---:|---:|
| 5 ms, 0 % | 36 | 24 | 50 | 89 | 129 | 55 |
| 25 ms, 0 % | 117 | 104 | 130 | 170 | 249 | 175 |
| 100 ms, 0 % | 417 | 404 | 430 | 470 | 699 | 626 |
| 250 ms, 0 % | 1,017 | 1,004 | 1,030 | 1,070 | 1,599 | 1,525 |
| 100 ms, 20 % | 658 | 610 | 868 | 1,868 | 3,542 | 2,124 |
| 250 ms, 20 % | 1,554 | 1,509 | 2,197 | 3,093 | 3,566 | 3,198 |

Success at 20 % loss, across the four delays:

| | kem-cached | kem-cached+tk resume | kem-eph-cached | sig-full | TLS Falcon-512 | TLS resumption |
|---|---|---|---|---|---|---|
| success | 97–100 % | 89–100 % | 79–97 % | 76–93 % | 93–100 % | 100 % |

Significance across 45 link cells (`E3_tests.md`, MWU on completion of successes, Holm over 180 tests):
- kem-cached is faster than sig-full in **42/45** cells and slower in none.
- kem-cached is faster than TLS 1.3 Falcon-512 in **45/45**.
- PSK resumption is faster than TLS stateful resumption in **44/45**.
- sig-full is faster than TLS in 25/45 and **slower in 3**:
  - 57 kbit/s raw, 0 % loss
  - 19 kbit/s raw, 5 % loss
  - 57 kbit/s fragmented, 5 % loss

  In those cells sig-full's 7.7 kB burst loses to TCP's congestion control.

Jitter (E3-C) and Gilbert–Elliott burst loss (E3-D) leave the ranking unchanged (`E3_summary.md`).

### 5.2 Bandwidth and fragmentation (E3-B, figure `E3_bandwidth`)

With default timers:
- At 19 kbit/s the transmission time of a 3–8 kB handshake exceeds the 1 s initial RTO, so every
  message is retransmitted before it can arrive.
- With 200 B fragments, the per-fragment overhead and NACK timers push sig-full, sig-cached,
  sig-eph-cached, kem-full and kem-eph-cached to **0 % success at 19 kbit/s**.
- Only kem-cached (1.7 kB) and the resumption modes survive (95–100 %).

### 5.3 Narrowband ablation (E3-X, figure `E3X_narrowband_ablation`, tables `E3X_*`)

Remedies, neither of which changes the security of the protocol:
- **Rate hint:** the RTO and NACK timers account for the message's serialisation time at the configured
  link rate.
- **Wider freshness window:** 4 s instead of 2 s. The replay cache still rejects exact replays; the
  window only bounds acceptance of delayed fresh messages.

Mean success over the 8 narrowband cells (worst cell in brackets):

| configuration | baseline (no hint, 2 s) | hint, 2 s | no hint, 4 s | hint, 4 s |
|---|---|---|---|---|
| sig-full | 52 % (0 %) | 72 % (0 %) | 71 % (0 %) | **96 % (79 %)** |
| sig-cached | 76 % (0 %) | **97 % (89 %)** | 97 % (84 %) | 97 % (89 %) |
| sig-eph-cached | 75 % (0 %) | **96 % (84 %)** | 74 % (0 %) | 97 % (89 %) |
| kem-full | 74 % (0 %) | **97 % (84 %)** | 75 % (0 %) | 99 % (95 %) |
| kem-cached | 99 % (95 %) | 99 % (89 %) | 99 % (95 %) | 99 % (95 %) |
| **kem-eph-cached** | 74 % (0 %) | **97 % (89 %)** | 90 % (37 %) | **100 % (100 %)** |
| kem-cached+tk resumption | 96 % (76 %) | 95 % (75 %) | 98 % (89 %) | 96 % (82 %) |
| kem-cached+tkeph resumption | 96 % (81 %) | 98 % (89 %) | 99 % (94 %) | 98 % (90 %) |

What the ablation shows:
- **The rate hint is the effective remedy.** It turns 0 % into 100 % at 19 kbit/s with fragmentation
  for sig-cached, sig-eph-cached, kem-full and kem-eph-cached. It also halves completion time where both
  variants succeed: kem-cached at 19 kbit/s fragmented goes from 2.0 s to 1.0 s.
- **sig-full needs both remedies.** Its 19 kbit/s fragmented handshake takes about 4.2 s, longer than
  the 2 s freshness window allows.
- **Statistics.** 10 of 64 hint-2 s cells (8 configurations × 8 link cells) improve significantly (Fisher, Holm-adjusted p < 0.05). None
  becomes significantly worse; 10 cells are numerically lower at 5 % loss, e.g. sig-full at 57 kbit/s
  fragmented 5 %: 95 % → 84 %, not significant.
- **Default recommendation.** Rate hint on links ≤ 57 kbit/s; 4 s window only where 19 kbit/s links
  must carry full-certificate handshakes.
- **Resumption gains nothing** from either remedy at 19 kbit/s fragmented with 5 % loss (75–95 %).
  Its failures come from the lost-R2 / consumed-ticket path (§10), not from timers.

---------------------------------------------------------------------------------------------------------

## 6. Results — scalability (E4, figure `E4_scaling`, table `E4_scalability.md`)

### 6.1 Validity note

The first E4 run used a pqlink binary that set `SO_REUSEADDR` on every UDP socket. In the shared
topology all UAV processes share one namespace and IP. Two UAVs could therefore be given the same
ephemeral port. The GCS then saw their M3s under the wrong identity (−11 IDENTITY), and from N ≥ 50 a
few handshakes timed out (0.4–0.8 % failures).

Fix: set `SO_REUSEADDR` only on fixed ports (`pqlink.c`, `udp_bind`). The whole shared-topology
campaign was rerun with the fixed binary. The first run is archived with an explanation in
`results/e4_v1_reuseaddr_bug/`. E2, E3, E3-X, E5 and E4-indep use one UAV per namespace and were not
affected.

### 6.2 Results

200 UAVs starting at the same instant behind one 2 Mbit/s, 20 ms channel; 5 repetitions = 1,000
handshakes per configuration:

| configuration | success | median ms | p95 ms | makespan ms | GCS processing ms / handshake |
|---|---:|---:|---:|---:|---:|
| kem-cached+tk resumption | 100 % | 144 | **151** | 202 | 0.017 |
| **kem-eph-cached+tkeph resumption** | 100 % | 559 | 782 | 903 | 0.072 |
| kem-cached | 100 % | 761 | 797 | 821 | 0.095 |
| sig-cached | 100 % | 1,316 | 1,638 | 1,684 | 0.712 |
| **kem-eph-cached** | 100 % | 1,431 | 1,874 | 1,914 | 0.171 |
| sig-eph-cached | 100 % | 1,958 | 2,922 | 2,944 | 0.786 |
| kem-full | 100 % | 2,930 | 2,953 | 2,981 | 0.319 |
| TLS 1.3 Falcon-512 + ML-KEM-512 | 100 % | 5,621 | 6,770 | 6,837 | (process CPU 1.84) |
| sig-full | **36 %** | 9,950 | 9,967 | 9,983 | 0.442 |

Independent links, N = 100: every configuration reached 100 %. p95 values:
- kem-cached 123 ms
- kem-eph-cached 129 ms
- sig-full 267 ms
- TLS 224 ms

- **On a shared channel, bytes decide.** Completion time ranks almost exactly by handshake size.
- **GCS processing is not the bottleneck.** It stays flat with N. At 0.17 ms per kem-eph-cached
  handshake, one GCS core sustains about 5,800 handshakes/s, against about 1,400/s for sig-* modes.
- **sig-full collapse (negative result).** All 360 successful sig-full handshakes at N = 200:
  - needed exactly 4 retransmissions
  - completed within a 32 ms window around 9.95 s (SD 8.5 ms)
  - reached 36.0 ± 0.4 % success in each repetition

  Synchronised retransmission causes this. All UAVs start together and the RFC 6298 backoff is
  deterministic, so each retry round re-floods the bottleneck in lock-step with 200 × 7.7 kB. TLS over
  TCP does not collapse.

  Recommended remedy, not implemented, because it is a protocol-engine change that needs re-validation:
  a randomised initial RTO, e.g. CoAP's ACK_RANDOM_FACTOR = 1.5, or jittered start for swarm-wide
  re-keying. The selected configuration does not need it at N = 200.

---------------------------------------------------------------------------------------------------------

## 7. Results — flight: security, reliability, real time (E5)

### 7.1 Setup and validity

**Setup**
- **Simulation:** Gazebo Harmonic 8.15 with PX4 v1.16 SITL x500 quadcopters, flying a closed-loop AUTO
  mission:
  - take-off to 40 m
  - 4 waypoints up to about 570 m from the GCS mast
  - RTL, then land
  - about 240 s of flight
- **GCS application:** pymavlink, handling mission upload, arm/start commands, TIMESYNC/RTT probes and
  heartbeat monitoring.
- **Radio link:** each UAV's link is emulated at 500 kbit/s with 5 ± 1 ms delay. Its loss rate follows
  the vehicle's Gazebo distance from the mast through a **synthetic** logistic model
  (`testbed/linkmodel.py`):
  - parameters: D50 = 1,500 m, slope 272 m, floor 0.1 %
  - about 1.2 % loss at 300 m and 2.9 % at 545 m
  - mean loss over a flight is about 1.3 %
- **Rekeying:** PQ configurations re-key every 60 s, which is 4 re-keys per flight.
- **Design:** 5 link configurations × N ∈ {1, 3} vehicles × 3 repetitions = 30 flights, i.e. 60 UAV-flights.
- **Additional flights:**
  - 10 attack flights: 5 configurations × 2 repetitions
  - 6 key-mismatch flights: 3 PQ configurations × 2 repetitions

**Validity**
- **First campaign discarded.** The first main campaign ran concurrently with E4/E3-X and lost 6 of 50
  UAV-flights to Gazebo stalls. It was discarded and re-run on an idle host (§10.8).
- **Repeated flight.** In the re-run, one baseline flight (`mavsign_n3_r2`) had a SITL start-up fault: one
  vehicle had no simulated barometer or compass and could not arm. It was repeated once under a stated
  rule; see `results/e5_invalid_simfault/README.md`.
- **Matcher fix.** The packet matcher was corrected before the final analysis. A FIFO hash match had paired
  lost datagrams with later byte-identical ones, giving about 0.03 % spurious 4–180 s latencies in every
  configuration. Matching is now by hash within a 1 s window (`analysis/e5_metrics.py`).
  - PDR and p50 are unchanged; p99 changed by ≤ 0.22 ms.
  - The maximum latency (108.7 ms) now equals the value from exact record-sequence matching.

**Result: all 60 UAV-flights of the final campaign completed their mission.**

### 7.2 Reliability and real time

Table `E5_flight_summary.md`, figure `E5_latency_ccdf`. Values are mean ± SD over UAV-flights:
3 for N = 1 and 9 for N = 3.

| N = 3 (9 UAV-flights each) | plain MAVLink | MAVLink signing | sig-full | kem-cached+tk | **kem-eph-cached+tkeph (selected)** |
|---|---:|---:|---:|---:|---:|
| mission completed | 9/9 | 9/9 | 9/9 | 9/9 | 9/9 |
| uplink PDR (telemetry) | 98.72 ± 0.06 % | 98.70 ± 0.07 % | 98.67 ± 0.08 % | 98.64 ± 0.09 % | 98.63 ± 0.13 % |
| downlink PDR (commands) | 98.40 ± 0.44 % | 98.52 ± 0.55 % | 98.63 ± 0.41 % | 98.43 ± 0.40 % | 98.75 ± 0.42 % |
| uplink latency p50 / p99 (ms) | 7.76 / 34.5 | 8.34 / 39.7 | 8.54 / 43.3 | 8.72 / 44.2 | 8.77 / 44.5 |
| downlink latency p50 / p99 (ms) | 6.55 / 9.28 | 6.80 / 9.50 | 7.07 / **19.5 ± 14** | 7.05 / 9.95 | 7.02 / 9.93 |
| uplink deadline misses > 100 ms, incl. losses | 1.28 % | 1.30 % | 1.33 % | 1.36 % | 1.37 % |
| command RTT mean / p99 (ms) | 15.4 / 17.6 | 16.5 / 18.1 | 16.0 / **28.4 ± 7.0** | 15.6 / 18.8 | 15.8 / 20.0 |
| first handshake (ms) | — | — | 150 ± 2 | 51 ± 2 | 78 ± 2 |
| in-flight re-key, mean / max (ms) | — | — | 179 / 257 | 50 / 105 | 62 / 71 |
| per-packet overhead (B) | 1 | 14 | 25 | 25 | 25 |

N = 1 gives the same picture (`E5_flight_summary.md`). For example, the selected configuration's
re-key averages 78 ms with a maximum of 131 ms, against 197 / 302 ms for sig-full.

**Tests.** `E5_tests.md` (each configuration vs plain) and `E5_tests_vs_sigfull.md`. Mann–Whitney on
UAV-flights with Holm correction; pooled over N, n = 12 per configuration.
- **No configuration changes reliability.**
  - PDR: Kruskal–Wallis p = 0.24 (N = 3) and 0.99 (N = 1).
  - Deadline misses at 100 ms: p = 0.24 and 0.90.
- **The uplink latency tail rises with per-packet overhead.**
  - p99: plain 34.5 ms < MAVLink signing 39.7 ms < every PQ mode 43–45 ms.
  - Every secured mode is above plain (Holm-adjusted p = 0.017, δ = 1).
  - The selected configuration is above MAVLink signing: 43.6 vs 39.1 ms median, Holm-adjusted p < 0.001.
  - Cause: queueing of PX4's telemetry bursts at the 500 kbit/s link. The 25 B record header costs
    serialisation time on every packet, against 14 B for signing and 1 B for plain.
  - The PQ modes do not differ from one another on this metric: selected vs sig-full p = 0.62.
- **sig-full re-keying hurts the command path.**
  - Each sig-full re-key puts 7.7 kB on the 500 kbit/s link, and about 0.8 % of commands queue behind it
    for 12–60 ms (CCDF).
  - Against sig-full, the selected configuration has:
    - lower command-RTT p99: 19.9 vs 27.5 ms (Holm p = 0.010, δ = −0.75)
    - lower downlink p99: 9.88 vs 10.43 ms (p = 0.010)
    - lower maximum downlink latency: 11.3 vs 62.9 ms (p = 0.002)
    - faster re-key: 62.6 vs 159.8 ms median (p < 0.001, δ = −1)
- **Cost of the selected configuration vs MAVLink signing:**
  - +1.9 ms command-RTT p99: 19.9 vs 18.0 ms, p = 0.003
  - +0.4 ms downlink p99

  In return it adds confidentiality, PQ mutual authentication and forward secrecy.
- **Bridge CPU** over a 240 s flight was 0.22–0.61 s on the UAV side, at most 0.25 % of a core. The
  range is the same for plain MAVLink, so the crypto cost is lost in the bridging cost.

### 7.3 Attacks in flight

Table `E5_security_attacks.md`. 1 UAV, 2 repetitions per configuration.

**The attacker** sits on the GCS side of the radio hop with Dolev–Yao capabilities: capture, and
injection with spoofed source. It:
- eavesdrops for the whole flight
- replays every captured GCS→UAV datagram (about 217)
- injects 300 bit-flipped copies
- forges 50 MAV_CMD_NAV_LAND commands "from the GCS" and 50 GLOBAL_POSITION_INT "from the UAV"
- replays captured handshake requests: stale, and inside the freshness window 300 ms after capture

Injected datagrams cross the same lossy link, so about 1–2 % never arrive.

| outcome | plain | MAVLink signing | sig-full | kem-cached+tk | kem-eph-cached+tkeph |
|---|---|---|---|---|---|
| MAVLink frames recovered by eavesdropping | 9,254 / 9,257 (61–63 message types) | **16,052 / 16,087 (53–54 types)** | 0 | 0 | 0 |
| replayed, tampered, forged datagrams rejected at the UAV bridge | 0 (all delivered to PX4) | 555–558 | 555–563 | 551–559 | 551–558 |
| forged telemetry rejected at the GCS bridge | 0 / 50 | 50 / 50 | 50 / 50 | 50 / 50 | 50 / 50 |
| forged LAND commands acknowledged by PX4 | **53** | 0 | 0 | 0 | 0 |
| unexpected flight-mode change | **yes (AUTO.LAND)** | no | no | no | no |
| mission completed | **no: hijacked to land at about 130 s** | yes | yes | yes | yes |
| handshake replays rejected (stale / in-window) | — | — | not exercised¹ | 1 / 4 of 1 / 4 (STALE / REPLAY) | 1 / 4 of 1 / 4 |

¹ The attacker's simple sniffer skips IP-fragmented datagrams. It therefore never captured sig-full's
3.9 kB M1, and replays of full-handshake M1 messages were not exercised in flight in any
configuration. The replays exercised were the resumption R1s. M1 replay and staleness are covered by
the implementation tests (§8.2).

- **Plain MAVLink:** the forged LAND commands hijack the flight.
- **MAVLink signing:** stops injection, tampering and replay, but leaks the entire telemetry stream.
- **Every PQ configuration:**
  - rejects all attack traffic that reaches it
  - leaks nothing
  - flies the mission unchanged

### 7.4 Key-mismatch recovery

Table `E5_keymismatch_recovery.md`. At t = 100 s the UAV's session key is corrupted. Measured:
- detection: time until the GCS's authentication-failure hint (0xF2) reaches the UAV
- recovery: time until a new session is established

| configuration | detection (ms) | recovery (ms) | uplink packets lost | mission |
|---|---:|---:|---:|---|
| kem-cached+tk (rep 0 / 1) | 493 / 494 | 522 / 519 | 24 / 25 | completed |
| **kem-eph-cached+tkeph** (rep 0 / 1) | 509 / 493 | 563 / 540 | 25 / 25 | completed |
| sig-full (rep 0 / 1) | 434 / 79 | 1,468 / 234 | 79 / 29 | completed |

- **Detection** takes about 0.5 s. It is bounded by the GCS's hint policy: a burst of authentication
  failures, rate-limited.
- **Re-keying** after detection takes 26–54 ms for the ticket configurations.
- **sig-full** must run a full handshake. In one repetition it needed 1.47 s and lost 79 packets.
- No mission was affected.


---------------------------------------------------------------------------------------------------------

## 8. Security validation

### 8.1 Formal (Tamarin 1.12, Dolev–Yao)

Models: `formal/*.spthy`, generated by `formal/gen_models.py`. Proof logs: `formal/proof_*.log`;
summary: `formal/proofs_v2_summary.txt`. Phase-1 models for the signed modes are `pqake.spthy`,
proved in `proof_STATIC.log` and `proof_EPH.log`.

| model | secrecy (both) | injective agreement GCS→UAV | agreement UAV→GCS incl. params | KCI (both) | PFS | ticket single-use | FS vs ticket store |
|---|---|---|---|---|---|---|---|
| kemauth_static (kem-cached / kem-full) | ✔ | ✔ | ✔ | ✔ | ✘ attack (17 steps) | | |
| **kemauth_eph (kem-eph-cached)** | ✔ | ✔ | ✔ | ✔ | **✔** | | |
| kemauth_static_noth (ablation) | ✔ | ✔ | **✘ (7 steps)** | ✔ | ✘ | | |
| kemauth_eph_noth (ablation) | ✔ | ✔ | **✘ (8 steps)** | ✔ | ✘ | | |
| resume_psk | ✔ | ✔ | ✔ | | | ✔ | **✘ (13 steps)** |
| **resume_pskkem (+tkeph)** | ✔ | ✔ | ✔ | | | ✔ | **✔** |
| signed modes, static / ephemeral (phase 1) | ✔ | ✔ | ✔ | | ✘ / ✔ | | |

- **The transcript hash is necessary.** Removing it (NOTH) lets the adversary make the parties
  disagree on the negotiated parameters. This is why NOTH is an ablation that the default policy refuses.
- **Forward secrecy needs the ephemeral share**, both in the full handshake and in resumption. This is
  why the hard filter of policy P1 selects `kem-eph-cached + tkeph`.

### 8.2 Implementation tests (`pqake/tools/test.c`, `pqake/results/test_output_v2.txt`)

**3,994 checks passed, 0 failed**, run across all 50 PQ suites and both classical suites.

| category | checks |
|---|---|
| Known-answer tests | Ascon-AEAD128 and Ascon-XOF128 KATs (> 1,000 vectors each) |
| Correctness | every mode × suite: both parties derive identical directional keys; secrets erased on success and failure; record seal/open both ways |
| **Replay** | replayed M1 rejected (REPLAY); stale M1 outside the window rejected (STALE); replayed telemetry record rejected; replayed or stale resumption ticket rejected (TICKET) |
| **Modification** | tampered M1/M2 rejected (SIG); tampered M3 (AEAD); tampered R2; tampered telemetry record; tampered ts2 rejected (CONF) with transcript hash; flag-downgrade rejected; policy-downgrade (non-FS / NOTH) rejected (POLICY) |
| **Invalid signatures / MITM** | MITM substitution of ct1 rejected (signed mode: SIG; KEM-auth: CONF); misbound M2 rejected; GCS impersonation in KEM-auth rejected |
| **Certificate rejection** | certificate from a rogue trust anchor; unknown cached fingerprint; expired certificate; KEM-only certificate in a signed mode (all CERT) |
| **Key mismatch** | forged resumption with a wrong PSK rejected (AEAD) without consuming the real ticket; ticket bound to another identity rejected; expired ticket rejected |
| Ablation (documented) | without the transcript hash, a tampered ts2 is **accepted** (48 checks): binding is lost, as Tamarin predicts |

### 8.3 In flight

Attack flights and key-mismatch flights are reported in §7.

---------------------------------------------------------------------------------------------------------

## 9. Configuration selection (`analysis/select_best.py`, `results/v2/tables/SEL_*`, figure `SEL_tradeoffs`)

### 9.1 Method

**Stage 1 — mode.** Candidates are the six full-handshake modes (sig-full, sig-cached, sig-eph-cached,
kem-full, kem-cached, kem-eph-cached) × resumption {none, PSK, PSK+ML-KEM}. All use the primary L1 suite.

**Hard policies** are filters, never weights:

| policy | rule |
|---|---|
| P0 | every candidate |
| P1 | forward secrecy for every session key: ephemeral share in the full handshake and PSK+ML-KEM resumption |
| P2 | signature-authenticated handshakes only, no resumption (for deployments mandating PKI signatures) |
| P3 | P2 ∧ forward secrecy |

Weakened variants are never candidates under any policy: NOTH, a classical suite, or a disabled check.

**Criteria**, all measured. Each mixes full handshakes and resumptions as 1 : R, with R = 9 by default
(a full handshake at boot and re-keying every 60 s over a 10-minute flight):

| criterion | definition | source |
|---|---|---|
| clean-link latency | geometric mean of medians over delays 5, 25, 100, 250 ms at 0 % loss | E3-A |
| tail latency | geometric mean of p95 over the 16 lossy E3-A cells | E3-A |
| failure rate | share of handshakes failing in loss ≥ 10 % cells and the 8 narrowband cells | E3-A + E3-X with rate hint |
| bytes on the wire | L2 bytes per handshake | E2 |
| UAV CPU | portable build | E1 |
| GCS CPU | portable build | E1 |

**Scoring:**
- min–max normalisation within each policy
- weighted sum under 5 profiles: balanced, real-time C2, narrowband radio, embedded UAV CPU, large-swarm GCS
- Pareto front
- Dirichlet(1) sampling of 20,000 weight vectors, reporting P(rank 1) and P(top 5)
- sweep of R ∈ {0, 1, 9, 59}

**Stage 2 — suite** for the chosen mode. **Stage 3 — transport timers** (E3-X). **Validation** of the
chosen configuration against E4 and E5, which were not used for scoring.

### 9.2 Top 5 (policy P0, performance only) and the best per policy

Balanced weights, R = 9 (`SEL_top5.md`):

| rank | configuration (P0) | score | P(rank 1) | P(top 5) | clean ms | tail ms | fail | L2 B | UAV µs | GCS µs |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | **kem-cached + PSK resumption** | 0.028 | **0.902** | 1.00 | 178 | 575 | 3.5 % | 710 | 9.0 | 9.7 |
| 2 | kem-eph-cached + PSK resumption | 0.041 | 0 | 0.99 | 178 | 624 | 3.8 % | 874 | 12.5 | 11.8 |
| 3 | kem-full + PSK resumption | 0.044 | 0 | 1.00 | 178 | 638 | 3.6 % | 1,010 | 12.3 | 13.0 |
| 4 | sig-cached + PSK resumption | 0.073 | 0 | 0.69 | 178 | 637 | 3.7 % | 845 | 232 | 233 |
| 5 | sig-eph-cached + PSK resumption | 0.074 | 0 | 0.68 | 178 | 630 | 3.7 % | 927 | 234 | 233 |

Columns are 1 : 9 lifecycle mixtures. The residual 10 % of P(rank 1) goes to kem-cached without
resumption under latency-heavy weights.

| policy | best | P(rank 1) | runner-up |
|---|---|---:|---|
| P0 performance only | kem-cached + PSK resumption | 0.90 | kem-eph-cached + PSK |
| **P1 forward secrecy everywhere (selected)** | **kem-eph-cached + PSK+ML-KEM resumption** | **0.85** | sig-eph-cached + PSK+ML-KEM (0.15) |
| P2 signatures, no resumption | sig-cached | 1.00 | sig-eph-cached |
| P3 signatures + FS | sig-eph-cached | 1.00 | — |

**Price of the properties** (`SEL_price_of_properties.md`), ratios against the P0 best:

| choice | clean latency | tail latency | failure rate | bytes | UAV CPU (portable) | UAV CPU (avx2) |
|---|---:|---:|---:|---:|---:|---:|
| P1 best (forward secrecy) | 1.16× | 1.33× | 0.88× | 3.2× | 5.0× | 3.7× |
| P2 best (signatures) | 1.31× | 1.96× | 0.97× | 4.6× | 253× | 25.8× |
| P3 best (signatures + FS) | 1.37× | 1.93× | 0.82× | 5.7× | 255× | 27.4× |

Forward secrecy costs about 16–33 % latency and 3–5× small absolute amounts: 45 µs and 2.3 kB per
mixture. Insisting on online signatures costs 250× UAV CPU in the portable build.

**Lifecycle sensitivity** (`SEL_sensitivity.md`):
- With no re-keying (R = 0), resumption is irrelevant. The P1 best is then kem-eph-cached alone, and
  sig-eph-cached only under the real-time weighting.
- For R ≥ 1, the P1 choice holds under 4 of 5 weightings.
- Narrowband with R ≥ 9 prefers sig-eph-cached + PSK+ML-KEM, by a failure-rate margin within noise.

### 9.3 Stage 2: suite

With cached certificates and KEM authentication, the signature algorithm is used only:
- offline, by the trust anchor, to sign certificates
- on first contact, if certificates are not cached

Bytes and online compute are identical across Falcon-512, Falcon-padded-512 and ML-DSA-44
(`SEL_stage2_suites.md`). We keep **Falcon-512**, because it gives the smallest full-certificate
handshake when caching is impossible: kem-full 4,633 B vs 8,158 B with ML-DSA-44. A bonus: the UAV
never runs Falcon signing, the operation with floating-point and side-channel hazards.

ML-KEM-512 is kept at L1. For kem-eph-cached, ML-KEM-768 adds +45 % UAV compute (54.7 vs 37.6 µs,
avx2) and +1,344 B (4,616 vs 3,272 B), and is the upgrade path if policy requires L3. **Ascon** is kept as specified by the architecture (NIST SP 800-232). It is cheaper
per telemetry record and per resumption on the host, but 1.19× slower for kem-cached full handshakes on
x86 (§4.2).

### 9.4 Stage 3: transport

Use `--link-kbps` set to the radio's air rate on links ≤ 57 kbit/s. Use a 4 s freshness window on
19 kbit/s links (§5.3). Use fragmentation at MTU 256 on SiK-class radios.

### 9.5 Validation outside the scoring data

E4: 100 % success and the second-lowest GCS load among full handshakes, at N = 200 on one channel.
E5: all 24 UAV-flights of the two KEM configurations completed their mission. The selected configuration's command-RTT p99 is 19.9 ms, against 27.5 ms for sig-full (Holm p = 0.010). Its in-flight re-key takes 62.6 ms median, against 159.8 ms. It resisted every in-flight attack (§7).

---------------------------------------------------------------------------------------------------------

## 10. Negative results and unsuccessful configurations (all kept in the data)

1. **sig-full, the architecture as drawn, is the worst PQ configuration on every axis.**
   - 10× UAV compute of kem-cached on avx2, 57× in the portable build
   - 4.2× the bytes
   - 0 % success at 19 kbit/s fragmented without both remedies
   - congestion collapse at N = 200 on a shared channel (36 %)
   - slower than TLS 1.3 in 3 narrowband cells
2. **Ascon is slower than AES/SHA on x86 for full handshakes** (1.13–1.48×); see §4.2. The host
   advantage of SHA-NI/AES-NI is real. Ascon's advantage appears only per record and per resumption.
3. **Resumption weakness.**
   - **Mechanism:** a lost R2 makes the UAV refresh R1 with the same single-use ticket. The GCS has
     already consumed it, so it answers HINT 0xF1 and the UAV falls back to a full handshake. This
     explains 26 of the 40 E3 resumption failures and the 75–95 % narrowband ceiling.
   - **Consequence:** TLS stateful resumption stays at 100 % in the same cells.
   - **Fix, not implemented:** let the GCS retain the R2 for the duplicate-R1 hash, as it already does
     for M1/M2. This needs a state-machine change and re-verification in Tamarin.
4. **PQ-WireGuard has a smaller handshake** than kem-eph-cached: 2,594 B vs 3,544 B L2. Its static
   McEliece keys (about 261 kB public keys) are pre-distributed and its ciphertexts are tiny. kem-cached
   (1,908 B) and PSK resumption (577 B) are smaller, but they do not provide the same forward secrecy.
5. **Default timers fail on narrowband links** for every mode with messages ≥ 3 kB (§5.2). The
   rate-hint remedy does not rescue sig-full at a 2 s window.
6. **The rate hint is not uniformly better.** In 10 of 64 cells success is numerically lower,
   mostly at 5 % loss, though none significantly (§5.3).
7. **Per-packet overhead.** The PQ record adds 25 B per MAVLink datagram, against 14 B for MAVLink
   signing and 1 B for plain. On the 500 kbit/s flight link this shows in the latency tail (§7).
   - **Possible optimisation, not implemented:** a truncated 16-bit sequence number in the record
     header would save 4 B.
8. **Measurement problems found and corrected (two invalid campaigns rerun, one analysis fix).**
   - E4 shared: socket bug, §6.1.
   - E5 main: host contention.
     - 6 of 50 UAV-flights in the first E5 campaign failed: Gazebo pose frozen at the origin while PX4
       reported take-off.
     - All failures were in the 35 minutes during which E4's 200-process runs shared the host. Baseline
       flights failed as well.
     - The campaign was rerun on an idle host; the originals are in `results/e5_v1_contended/`.
   - E5 latency matcher: a FIFO hash match produced about 0.03 % spurious 4–180 s latencies. It was
     fixed before the final analysis (§7.1); PDR and p50 were unaffected.

---------------------------------------------------------------------------------------------------------

## 11. Comparison with the literature (`LIT_comparison.md`)

| reference value | ours | note |
|---|---|---|
| Falcon-512 sign 5.22 ms, verify 0.05 ms (NDSS'20) | 0.114 ms (avx2) / 2.20 ms (portable); verify 0.022 ms | different CPU and implementation |
| Dilithium-II sign 0.82 ms (NDSS'20) | ML-DSA-44 0.036 / 0.114 ms | FIPS 204 vs round-2 |
| TLS 1.3 Kyber512 + Dilithium2, server auth: 12,639 B (KEMTLS, CCS'20) | reproduced TLS 1.3 ML-KEM-512 + ML-DSA-44 **mutual**: 22,998 B | mutual auth doubles the certificate cost |
| KEMTLS Kyber512 auth: 10,471 B (CCS'20) | kem-full (mutual): 4,627 B; kem-cached: 1,705 B | no TLS framing; no intermediate CA |
| TLS 1.3 KDDD, about 1 RTT, 32.7 ms at 50 ms RTT (CCS'20) | kem-cached 116.5 ms / reproduced TLS 248.8 ms, both 2 RTT to key confirmation | different end points |
| KEMTLS-PDK mutual, cached, NTRU/Falcon: 4,365 B (public-key objects only) | kem-eph-cached 3,273 B / kem-cached 1,705 B (whole messages) | ours counts everything |
| PQ-WireGuard: 2,594 B, 0.975 ms (S&P'21) | kem-eph-cached 3,544 B, 37.6 µs UAV | **theirs is smaller**; different CPU |

The only directly comparable baseline is TLS 1.3 reproduced on the same host and links. Against it:
- **Bytes:** PQ-AKE kem-cached uses 15.5 % of the bytes.
- **Latency:** faster in all 45 E3 cells.
- **Scalability:** 8.5× lower p95 at N = 200 on a shared channel.

We make no claim against the other references beyond the table, because their conditions differ.

---------------------------------------------------------------------------------------------------------

## 12. Limitations

- **The link model is synthetic**: netem plus a logistic distance-to-PER map in flight. There is no
  radio PHY, no fading and no interference. Absolute flight latencies reflect the 500 kbit/s, 5 ms link
  we configured.
- **No hardware UAV.**
  - Embedded numbers come from a portable-C host build and pqm4-based estimates.
  - No RAPL access, so no energy was measured; all energy figures are estimates under assumed power.
- **Not reproduced:**
  - no DTLS 1.3 PQ baseline: no maintained DTLS 1.3 + oqs stack was available
  - ArduPilot not used: PX4 only
  - Other UAV-specific PQ schemes publish no code, so they are compared only from published numbers.
- **Single host.** Emulated nodes share one CPU. Flights ran 3 in parallel on an otherwise idle host,
  after the contended campaign was discarded.
- **Synchronised start in E4** is a worst case. Real swarms would start less synchronised.
- **The palette validator in the plotting guidelines was unavailable.** Figures use the published
  colour-blind-safe Okabe–Ito palette with fixed per-configuration colours. Line style and markers also
  encode resumption and baselines.
- **Formal models abstract the KEM and AEAD as ideal primitives.** Timing side channels are out of scope.

---------------------------------------------------------------------------------------------------------

## 13. Reproduction

```bash
./run_phase2.sh                 # everything (build, tests, e1, e2, e3, e3x, e4, e5, formal, analysis)
./run_phase2.sh e3x analysis    # selected steps
```

Prerequisites and versions are listed at the top of `run_phase2.sh`. Each step logs to `results/logs/`.

| step | script | raw data | binary that produced it |
|---|---|---|---|
| E1 | `pqake/build/pqake_bench2` and `pqake/build_ref/pqake_bench2` (via run_phase2.sh) | `results/e1/` | pqake/build (avx2) and pqake/build_ref (portable) |
| E2, E3 | `experiments/run_net.py e2|e3` | `results/e2/`, `results/e3/` | pqake/build before the Phase-2 timer change, archived as `pqake/build_e2e3e5/` |
| E3-X | `experiments/run_net.py e3x` | `results/e3x/` | `pqake/build_rto/` (rate hint) |
| E4 | `experiments/run_e4.py` with `PQLINK_BIN=pqake/build_fix/pqake_pqlink` | `results/e4/` | `pqake/build_fix/` (rate hint + REUSEADDR fix) |
| E5 | `experiments/run_e5.py`, `experiments/run_e5_followups.sh` | `results/e5/` | same binary as E2/E3 |
| analysis | `analysis/e5_metrics.py`, `v2_analyze.py`, `energy_m4.py`, `select_best.py`, `lit_compare.py` | `results/v2/tables`, `results/v2/figures` | — |
| formal | `formal/run_proofs.sh` | `formal/proof_*.log` | Tamarin 1.12 |

`pqake/build/` is rebuilt from the final source, which contains both Phase-2 changes. Its pqlink is
byte-identical to `pqake/build_fix/pqake_pqlink`, the E4 binary. The test suite was rerun on both
builds (3,994/3,994 each). Neither change alters a default code path that E2/E3/E5 exercised:
- the rate hint is off unless `--link-kbps` is given
- REUSEADDR mattered only with several UAV processes in one namespace
