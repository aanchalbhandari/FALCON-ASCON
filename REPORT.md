# PQ-AKE for UAV ↔ GCS (ML-KEM + Falcon + Ascon): novelty check, implementation and evaluation

All numbers below come from files in this repository and can be regenerated with `./run_all.sh`.
Host: Intel Core i9-14900K (P-core pinned), Ubuntu 24.04, GCC 13.3, OpenSSL 3.0.13.
Measurements report mean ± 95 % CI (N = 2000) unless marked otherwise; simulation latencies report median (IQR) over 20–30 seeds.

---

## 1. Novelty check

### 1.1 Closest prior work (found Dec 2026)

| Work | Primitives | Setting | What overlaps | What differs from this architecture |
|---|---|---|---|---|
| Abdullah & Hussien, *Frontiers in Computer Science* 2026, [doi:10.3389/fcomp.2026.1947684](https://doi.org/10.3389/fcomp.2026.1947684) | Kyber-512 + WPA2-style mutual auth + Ascon-AEAD | UAV–GCS MAVLink | **KEM + Ascon for UAV–GCS**: the closest match | No PQ signatures or certificates; authentication is symmetric (WPA2-like); no formal proof |
| "PQC for Military UAV Communication Systems", Authorea preprint 2025, [doi:10.22541/au.176281850.08964861/v1](https://doi.org/10.22541/au.176281850.08964861/v1) | Kyber-768 + Falcon-512 (reported as best) | MAVLink UAV | **Kyber + Falcon for UAV** | Not peer-reviewed; no Ascon KDF/AEAD key confirmation (as far as the abstract shows) |
| SBSeg 2026 PQ-AKE for UAVs, [sol.sbc.org.br](https://sol.sbc.org.br/index.php/sbseg/article/download/44307/44070/) | PQ extension of EDHOC | UAV–GCS / swarm | PQ AKE, Cortex-M4 + x86 latency estimates | EDHOC-based; different message flow |
| Xia et al., *Drones* 2024 (LIGKYX), [doi:10.3390/drones8080359](https://doi.org/10.3390/drones8080359) | Kyber + ECDH + HMAC | UAV–GS | PQ UAV AKE with formal check | No PQ signatures, no Ascon |
| He et al., *Electronics* 2025, [doi:10.3390/electronics14173364](https://doi.org/10.3390/electronics14173364) | Kyber group key + SMT + two PQ signatures | Drone swarms | PQ signatures + Kyber | Group keying; no Ascon |
| Essex 2026, *Comput. Electr. Eng.*, [doi:10.1016/j.compeleceng.2026.111429](https://doi.org/10.1016/j.compeleceng.2026.111429) | ML-KEM-768 + ML-DSA-65 | Drone–GCS + IDS | ML-KEM + signature AKE | ML-DSA instead of Falcon; no Ascon |
| Olushola & Meenakshi, *Front. Phys.* 2026, [doi:10.3389/fphy.2025.1723966](https://doi.org/10.3389/fphy.2025.1723966) | ML-KEM-1024 + ML-DSA-65 + AES-256-GCM | Generic | Same AKE shape; reports 0.50–0.70 ms | Not UAV; AES instead of Ascon |
| Kim et al., *IEEE Access* 2026, [doi:10.1109/access.2026.3684316](https://doi.org/10.1109/access.2026.3684316) | ML-KEM + PSK | Smart home | Reports 7424 bits, 0.3205 ms | PSK-based, not UAV |
| Yadav et al., arXiv 2611.30107 | Kyber + PUF | IoD | PQ UAV AKE, ProVerif | PUF-based, no signatures/Ascon |
| *Physical Communication* 2026, [doi:10.1016/j.phycom.2026.103271](https://doi.org/10.1016/j.phycom.2026.103271) | ML-KEM on Cortex-M4 | UAV C2 | UAV PQ cost on M4 | KEM only, simulation-based |
| Sarkar et al., *Drones* 2025 survey, [doi:10.3390/drones9080583](https://doi.org/10.3390/drones9080583) | — | UAV survey | **Recommends** Kyber + Ascon for UAVs | Survey, no protocol |
| "Energy-aware PQ Ascon–ML-KEM framework for UAV remote sensing", *Cryptography* 2026, doi:10.3390/cryptography10030039 | Ascon + ML-KEM | UAV | **Ascon + ML-KEM for UAV** | Surfaced in a web search but **not verified** (no abstract retrieved): read it before claiming novelty |

The gap-saturation probe (OpenAlex) returned only 4 papers on the strict concept, but about 1300 broad matches. The topic is active and growing fast: most hits are from 2025–2026.

### 1.2 Verdict

* **The exact composition** is not found in any single published paper: two-way ML-KEM encapsulation, Falcon-signed messages over TA-issued certificates, an Ascon-XOF128 session-key derivation, and Ascon-AEAD128 key confirmation in a 3-message UAV↔GCS flow.
* **Every pairwise combination already exists**: Kyber+Ascon for UAV–GCS, Kyber+Falcon for UAV, and ML-KEM+signature AKEs with AES. Reviewers will therefore read the architecture, as drawn, as an *integration* contribution. On its own that is **incremental novelty**.
* **The architecture as drawn has no forward secrecy.** Both encapsulations target long-term keys (ek_GCS, ek_U). Tamarin finds the attack: revealing both long-term dk's after a session recovers SK from the recorded transcript. This is exactly the harvest-now-decrypt-later threat PQC is meant to stop, so a reviewer will flag it.

### 1.3 What makes it publishable (all implemented and evaluated here)

1. **Forward-secret variant (`ephemeral` flag).** The UAV ships an ephemeral ML-KEM ek in M1, and the GCS encapsulates ss2 to it. This costs +797 B and about 10 µs on the host, or about 3.2 ms on a Cortex-M4. **Tamarin proves PFS** for this variant, plus all other properties.
2. **Cached-certificate mode.** The certificates are already loaded at registration (step 1 of the figure), so only a 16-byte fingerprint is sent. Handshake size drops from 7.7 KB to 3.0 KB (−61 %), and this is the only PQ variant that survives lossy narrowband links (§4.4).
3. **Quantified Falcon-vs-ML-DSA trade-off on UAV-class hardware.** On a Cortex-M4, Falcon signing (22.5 M cycles) makes the handshake 2.5× slower than with ML-DSA-44. Over a shared channel, Falcon's 2× smaller messages win once swarms grow (≈40+ UAVs). This "where is the crossover" result is new, measurable, and useful to practitioners.
4. **A PQ fragmentation vulnerability on telemetry radios.** One lost 256-byte fragment kills a 3.8 KB message. At 5 % packet loss on a 57.6 kb/s link, full-certificate P-512 succeeds in only 60 % of handshakes (classical: 100 %). This motivates fragment-level ARQ as a protocol component.
5. **A formal proof plus an open, end-to-end implementation, real-socket runs, and an ns-3 study.** No surveyed paper provides all four for this combination.

---

## 2. Code reused (research/reference implementations)

| Component | Source | Version | Role |
|---|---|---|---|
| ML-KEM-512/768/1024 (FIPS 203), Falcon-512/1024, ML-DSA-44 (FIPS 204) | [open-quantum-safe/liboqs](https://github.com/open-quantum-safe/liboqs) | 0.18.0-dev (commit 95d8709) | KEM + signatures; AVX2 build and portable-C build |
| Ascon-AEAD128, Ascon-XOF128 (NIST SP 800-232) | [ascon/ascon-c](https://github.com/ascon/ascon-c) (official) | 1.3.0, `asconaeadxof128/opt64` | KDF, transcript hash, key confirmation, telemetry |
| Ascon Python reference | [meichlseder/pyascon](https://github.com/meichlseder/pyascon) | HEAD | Cross-reference only |
| Cortex-M4 cycle counts | [mupq/pqm4 benchmarks.md](https://github.com/mupq/pqm4/blob/master/benchmarks.md) | master | UAV flight-controller CPU model |
| Classical / AES baselines | OpenSSL | 3.0.13 | X25519, Ed25519, ECDSA-P256, AES-128-GCM, HKDF |
| Network simulator | [ns-3](https://gitlab.com/nsnam/ns-3-dev) | 3.49 | 802.11n, AODV/OLSR, Gauss-Markov 3-D, flow-monitor |
| Formal verification | [Tamarin](https://github.com/tamarin-prover/tamarin-prover) + Maude | 1.12.0 + 3.5.1 | Symbolic proofs |

None of the papers in §1.1 published code for this architecture. The protocol engine (`pqake/`) is therefore new and built on these reference primitive implementations. The ascon-c build passes **all 1089 Ascon-AEAD128 and 1025 Ascon-XOF128 official KAT vectors**.

---

## 3. What was built

```
pqake/            C11 protocol library + tools (test, bench, real UDP node)
  include/pqake.h   API, wire formats
  src/pqake.c       protocol engine (steps 1–5 of the figure)
  src/suites.c      suite bindings (liboqs, ascon-c, OpenSSL)
  tools/test.c      Ascon KATs + 8 suites × 3 modes + 11 attack cases (220 checks)
  tools/bench.c     primitives, per-step, per-party, stack, storage, telemetry
  tools/node.c      real UAV/GCS processes over UDP (retransmission, multi-UAV GCS)
sim/pqake-sim.cc  ns-3 scenario: real crypto inside the simulator + platform CPU-cost model
formal/pqake.spthy Tamarin model (STATIC = as drawn, EPH = forward-secret variant)
analysis/         cost model, campaign runner, tables + figures
results/          tables (CSV + Markdown), figures (PNG + PDF), raw simulation CSVs
```

### 3.1 Protocol as implemented (faithful to the figure; additions marked ⊕)

* **Registration:** Cert_X = Sign_TA(role ‖ ID ‖ not_after ‖ ek_X ‖ vk_X). The certificate carries ek, because the peer needs it to encapsulate.
* **M1** = {ID_U, ct1, N_U, ts1, σ1, Cert_U}. σ1 is computed over all M1 fields ⊕ plus the intended ID_G, which binds the recipient.
* **M2** = {ID_G, ct2, N_G, ts2, σ2, Cert_G}. σ2 additionally ⊕ binds ID_U and H(M1), giving transcript binding.
* **SK** = Ascon-XOF128("PQAKE-v1-SK" ‖ ss1 ‖ ss2 ‖ N_U ‖ N_G ‖ ID_U ‖ ID_G ‖ ⊕TH), with TH = H(H(M1)‖M2). The 512-bit output is split into K_conf ‖ K_U→G ‖ K_G→U ‖ SID (⊕ directional telemetry keys).
* **M3** = Ascon-AEAD128_{K_conf}(conf ‖ ts3), where conf = H("M3"‖TH). The wire form is header(2) ‖ ID_U(8) ‖ ct(24) ‖ tag(16) = 50 B.
* **Erasure and data:** ss1/ss2 are erased on both sides (verified in the tests). Telemetry records are type ‖ seq ‖ Ascon-AEAD128 ‖ tag: 25 B overhead, with a 64-record anti-replay window.
* **Freshness:** |now − ts| ≤ window (2 s default; 10–120 s in the simulations, depending on link speed), plus a (ID, N) replay cache.

### 3.2 Suites evaluated (same engine, same message flow)

| ID | KEM | Signature | Symmetric | Purpose |
|---|---|---|---|---|
| **P-512** | ML-KEM-512 | Falcon-512 | Ascon | **Proposed (NIST L1)** |
| P-768 | ML-KEM-768 | Falcon-512 | Ascon | L3 KEM |
| P-1024 | ML-KEM-1024 | Falcon-1024 | Ascon | L5 |
| P-512-AES | ML-KEM-512 | Falcon-512 | HKDF-SHA256/AES-128-GCM | Ablation: Ascon vs AES |
| D-44 | ML-KEM-512 | ML-DSA-44 | Ascon | Ablation: Falcon vs ML-DSA |
| D-44-AES | ML-KEM-512 | ML-DSA-44 | AES/HKDF | Common literature baseline |
| C-X25519 | X25519-DHKEM | Ed25519 | AES/HKDF | Classical (quantum-vulnerable) |
| C-P256 | P-256-DHKEM | ECDSA-P256 | AES/HKDF | Classical |

Each suite runs in three modes: `full` (as drawn), `cached` (certificate fingerprint), and `ephemeral` (forward-secret).

### 3.3 Simulator choice

**ns-3.49** was chosen because it is the standard in FANET/UAV-network papers. It has validated 802.11 PHY/MAC models, AODV/OLSR, 3-D Gauss-Markov mobility, IP fragmentation and FlowMonitor. Unlike OMNeT++/INET it is scriptable from C++, so it links the real protocol library directly.

Every M1/M2/M3 in the simulation is produced and verified by the actual implementation, so on-air sizes are exact. CPU time is charged per executed operation from a platform profile, and the GCS is a single-CPU FIFO queue:

* `host-avx2` and `host-portable`: measured on this machine.
* `m4`: Cortex-M4 @ 168 MHz (Pixhawk-FMU class). It uses pqm4 cycle counts: ML-KEM m4fspeed, **FN-DSA-512 m4f as the Falcon proxy**, ML-DSA m4f.

---

## 4. Results

### 4.1 Communication cost (bytes; `results/tables/T2_communication_cost.md`, Fig. F2)

| Suite / mode | M1 | M2 | M3 | Total | IP frags @1500 | frags @256 |
|---|---|---|---|---|---|---|
| **P-512 full (as drawn)** | 3839 | 3836 | 50 | **7725** | 7 | 35 |
| **P-512 cached** | 1473 | 1475 | 50 | **2998** | 5 | 15 |
| P-512 ephemeral (FS) | 4636 | 3836 | 50 | 8522 | 8 | 39 |
| P-1024 full | 7529 | 7525 | 50 | 15104 | 13 | 67 |
| D-44 full (ML-DSA) | 7780 | 7780 | 50 | 15610 | 13 | 69 |
| C-X25519 full | 284 | 284 | 50 | 618 | 3 | 5 |

Falcon signatures vary in length, so totals differ by ±10 B between runs. Artifact sizes for P-512: ek 800, ct 768, Falcon pk 897, mean signature **655 B** (max 752), certificate **2376 B**. Falcon halves the handshake compared with ML-DSA-44 (7.7 KB vs 15.6 KB). The certificate dominates M1/M2, and cached mode removes it.

### 4.2 Computation cost (`T1`, `T3`, `T5`, Fig. F1)

| | x86 AVX2 | x86 portable C | Cortex-M4 @168 MHz (model) |
|---|---|---|---|
| ML-KEM-512 encaps / decaps | 4.63 / 5.90 µs | 12.9 / 15.7 µs | 2.33 / 2.55 ms |
| Falcon-512 sign / verify | 115.0 / 22.1 µs | 2205 / 21.5 µs | 133.7 / 2.36 ms |
| ML-DSA-44 sign / verify | 43.9 / 16.2 µs | 142 / 41.9 µs | 23.5 / 8.46 ms |
| **P-512 handshake, per party (UAV = GCS)** | **0.217 ms** | **2.32 ms** | **152 ms** |
| P-512 cached, per party | 0.167 ms | 2.27 ms | 144 ms |
| P-512 ephemeral, UAV | 0.227 ms | 2.34 ms | 156 ms |
| D-44 (ML-DSA) per party | 0.165 ms | 0.335 ms | 61.9 ms |
| C-X25519 per party | 0.289 ms | 0.289 ms | n/a |

The protocol is symmetric: each side does 1 encapsulation, 1 decapsulation, 1 signature and 2 verifications (cached mode: 1 verification). Per-step on the host (P-512 full): build M1 140 µs, GCS process M1 + build M2 216 µs, UAV process M2 + build M3 77 µs, GCS confirm 0.65 µs.

**Falcon signing dominates** (53 % of UAV CPU on AVX2, 88 % on M4). Without a fast double-precision FPU it is 19× slower (the portable build uses emulated floating point). Ascon costs are negligible: KDF 0.88 µs and M3 AEAD 0.14 µs.

### 4.3 Memory (`T4`, `T2b`)

* **Peak stack per party:** P-512 **49.6 KB**, P-1024 90.7 KB, ML-DSA-44 55.0 KB, classical 8–10 KB. Falcon signing dominates, consistent with pqm4's 42 KB for FN-DSA-512 signing. TLS working buffers (88 KB in this host build) are excluded and should be sized to the maximum message on an MCU.
* **Provisioned storage per UAV (P-512):** 10.3 KB in total (own keys + Cert_U + Cert_G), of which 2.9 KB is secret.
* **Session state:** 16.9 KB, mostly fixed-size buffers that can be trimmed.

### 4.4 Network evaluation (ns-3, 7,660 runs; `S1`–`S5`, Figs F3–F7)

**E1 Distance (802.11n 2.4 GHz, 20 dBm, PLE 2.2 + Nakagami m = 2).** Median ΔtHS at 100 m:

| Suite | x86 UAV | Cortex-M4 UAV |
|---|---|---|
| P-512 full | 18.0 ms | 170 ms |
| P-512 cached | 14.0 ms | 157 ms |
| P-512 ephemeral | 18.1 ms | 173 ms |
| D-44 | 20.0 ms | **81.7 ms** |
| C-X25519 | 12.2 ms | n/a |

All suites reach 100 % success up to 500 m and degrade identically beyond that, since the range limit is set by the PHY.

**E2 Swarm (N UAVs handshaking at once with one GCS, 5 s of 10 Hz telemetry afterwards).**

| N | P-512 full (x86 UAV) | P-512 full (M4) | D-44 (M4) | Telemetry PDR |
|---|---|---|---|---|
| 1 | 18 ms | 170 ms | 82 ms | 1.00 |
| 50 | 331 ms (success 0.98) | **502 ms** | 1215 ms | 1.00 (delay 0.3–1.8 ms) |

Per-UAV network bytes at N = 50: P-512 15.9 KB vs D-44 29.6 KB. **ML-DSA is faster up to about 10 UAVs, Falcon from about 40 UAVs on**; in between, medians are bimodal because of 1 s retransmission timeouts.

**E3 Narrowband telemetry radio (SiK-class, MTU 256).**

| Link | P-512 full | P-512 cached | D-44 | C-X25519 |
|---|---|---|---|---|
| 57.6 kb/s, 0 % loss, median | 1.20 s | 0.48 s | 2.40 s | 0.12 s |
| 5 % packet loss, success ratio | **0.60** | **1.00** | 0.15 | 1.00 |
| 10 % packet loss, success ratio | 0.25 | 0.85 | 0.05 | 1.00 |
| 20 % packet loss, success ratio | 0.00 | 0.40 | 0.00 | 1.00 |

At 250 kb/s and 1 Mb/s the pattern is similar (5 % loss: P-512 full 0.75, cached 1.00, D-44 0.25, classical 1.00), because the loss is per fragment. **Large PQ messages are the dominant risk on telemetry radios.**

**E4 Multi-hop relay (150 m spacing).** The handshake works across 3 hops with ≥ 0.9 success under both AODV and OLSR. At 5 hops success falls to 0.40–0.75 for P-512 full, with cached mode the most robust under AODV (0.65). The degradation tracks the classical suite, so it is a property of the chain, not of the crypto.

**E5 Mobility (Gauss-Markov 3-D, 0–30 m/s, 400 m box).** Speed has no measurable effect, because a handshake completes in tens of milliseconds. Results: success 1.00, median 25–26 ms (P-512 full) vs 13.7 ms (classical), telemetry PDR ≥ 0.999, telemetry delay ≈ 0.4 ms.

### 4.5 Real end-to-end (separate processes, real UDP sockets, loopback)

* **Sequential:** 600/600 handshakes. Median wall-clock: full 0.79 ms, cached 0.66 ms, ephemeral 0.82 ms. Sealed telemetry round trip: 0.14 ms.
* **10 concurrent UAV processes:** 1000/1000 succeeded, median 2.41 ms, p99 2.75 ms. The single-threaded GCS is the bottleneck; a worker pool is the obvious extension.

### 4.6 Telemetry AEAD (`T6`, Fig. F9)

Ascon-AEAD128 seal + open:

| Payload | Ascon-AEAD128 | AES-128-GCM (OpenSSL EVP, AES-NI) |
|---|---|---|
| 36 B (MAVLink GPS-like) | 0.33 µs | 0.99 µs |
| 255 B | 0.86 µs | — |
| 1024 B | — | 1.16 µs |

Ascon wins for typical MAVLink sizes (up to 255 B). On AES-NI hardware AES-GCM wins from about 512 B. On MCUs without AES hardware, Ascon's advantage grows. Overhead is 25 B per record.

### 4.7 Energy / airtime (`T7`, assumptions stated)

* **UAV transmit airtime per handshake at 57.6 kb/s:** P-512 full 0.60 s, cached 0.24 s, classical 0.05 s. This figure needs no assumptions.
* **UAV CPU energy on the M4:** P-512 ≈ 19.8 mJ per handshake. This assumes P_CPU = 0.13 W, an order-of-magnitude figure for an STM32F4 at 168 MHz; replace it with your board's datasheet value.

---

## 5. Security evaluation

### 5.1 Formal verification (Tamarin 1.12, Dolev-Yao, `formal/proof_*.log`)

| Lemma | As drawn (STATIC) | Ephemeral variant (EPH) |
|---|---|---|
| executable (honest run) | ✔ | ✔ |
| SK secrecy (UAV view / GCS view) | ✔ / ✔ | ✔ / ✔ |
| Injective agreement: GCS authenticates UAV | ✔ | ✔ |
| Agreement: UAV authenticates GCS | ✔ | ✔ |
| KCI resistance (UAV key compromised / GCS key compromised) | ✔ / ✔ | ✔ / ✔ |
| **Perfect forward secrecy** | **✘ attack trace (30 steps)** | **✔** |

All wellformedness checks pass. Modelling abstractions: the KEM is modelled as public-key encryption of a fresh secret, timestamps are abstracted (replay is covered by fresh nonces plus injective agreement), and the TA key is never compromised.

### 5.2 Implementation-level attack tests (`pqake/results/test_output.txt`, 220/220 pass, every suite)

Each of these is detected and rejected with the correct error code:

* tampered M1 / M2 / M3
* replayed M1
* stale timestamp (5 s > window)
* a certificate from a rogue TA
* an expired certificate
* an unknown cached fingerprint
* a MITM substituting ct1
* M2 misbound to another UAV
* downgrade of the forward-secrecy flag
* telemetry tampering and telemetry replay

---

## 6. Threats to validity and limitations (state these in the paper)

1. **The M4 numbers are a model, not a measurement.**
   * FN-DSA-512 (provisional) stands in for Falcon-512.
   * No published Cortex-M4 cycles exist for Ascon, so ARMv7 Cortex-A7 cycles/byte are used (41.2 AEAD, 88.8 XOF), including for Falcon's message hashing.
   * To publish M4 figures as measurements, run `pqake` on real hardware (e.g. a Pixhawk/STM32F4 via pqm4's harness), or on a Raspberry Pi as a companion computer.
2. **Retransmission and clocks.** The application-level ARQ retransmits whole messages (RTO 1 s doubling, or link-scaled on narrowband). Freshness checks assume loosely synchronized clocks (GNSS time on UAVs).
3. **ns-3 setting changed.** ns-3's ARP pending queue defaults to 3 packets, which silently drops the tail of any datagram with more than 3 fragments on first contact. It is set to 100 to match Linux; the first campaign without this fix is kept in `results/sim/old_arp3/` for transparency.
4. **Classical baselines** use OpenSSL with per-call key-object construction. This is realistic for an application, but slower than hand-optimised X25519.
5. **Energy** uses a stated CPU-power assumption; the radio energy model is airtime only.
6. **Formal model:** symbolic only, with no computational (game-based) reduction. A paper should add an informal reduction sketch to IND-CCA (ML-KEM), EUF-CMA (Falcon) and AEAD/PRF security (Ascon).

---

## 7. Recommendations before submission

1. Present the **ephemeral (FS) mode as the main protocol**, because the as-drawn flow is formally shown to lack PFS. Alternatively, keep both and present the static flow as a lower-cost option.
2. Make **cached-certificate mode the default** after first contact, and add **fragment-level ARQ** (or MAVLink-sized chunking with selective repeat) for telemetry radios.
3. Consider a **hybrid signature policy**: ML-DSA-44 on FPU-less flight controllers and Falcon-512 when bandwidth dominates. The crossover data in §4.4 supports this design choice.
4. Validate the M4 numbers on real hardware (pqm4 harness), and add a Raspberry Pi 4 measurement for the companion-computer class.

---

## 8. Reproduce

```bash
./run_all.sh            # build, tests, benchmarks, UDP e2e, ns-3 campaign (~7.7k runs), Tamarin, tables/figures
```

Outputs:

* `results/tables/*.md|csv` — T1–T7 (crypto) and S1–S5 (network)
* `results/figures/*.png|pdf` — F1–F9
* `results/sim/*.csv` — raw per-run rows
* `pqake/results/bench/*.csv` — raw benchmarks
* `formal/proof_*.log` — Tamarin proofs
