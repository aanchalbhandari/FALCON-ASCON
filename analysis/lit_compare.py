#!/usr/bin/env python3
"""lit_compare.py - place our measurements next to published numbers (benchmarks/literature_benchmarks.csv).

    python3 analysis/lit_compare.py      (after analysis/v2_analyze.py)

Literature values are copied verbatim from the cited tables (see the csv for table / section). Our values
come from results/v2/tables. Hardware, library versions (Round-2/3 schemes vs FIPS 203/204) and metric
definitions differ, so these rows give context only: claims of advantage in the report rest on the
baselines reproduced in our own environment (TLS 1.3 + oqs-provider, MAVLink signing, plain MAVLink).
"""
import os

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(ROOT, "results", "v2", "tables")
LIT = pd.read_csv(os.path.join(ROOT, "benchmarks", "literature_benchmarks.csv"))
PRIMARY = "K512-F512-ASCON"


def lit(paper_sub, config, metric):
    q = LIT[LIT.paper.str.contains(paper_sub, regex=False) & (LIT.config == config) & (LIT.metric == metric)]
    if not len(q):
        raise KeyError((paper_sub, config, metric))
    return q.iloc[0]


def main():
    prim = pd.read_csv(os.path.join(T, "E1_primitives.csv"))
    e1 = pd.read_csv(os.path.join(T, "E1_handshake_L1_with_CI.csv"))
    e2 = pd.read_csv(os.path.join(T, "E2_overhead.csv"))
    e2c = e2[e2.link == "clean 5 ms"]
    e3 = pd.read_csv(os.path.join(T, "E3_summary.csv"))
    e3a = e3[(e3.factor == "A_delay_loss") & (e3.loss_pct == 0)]

    def p(alg, op, plat):
        return prim[(prim.alg == alg) & (prim.op == op)][f"median_us_host-{plat}"].iloc[0] / 1000  # ms

    def b(cfg, col="l2_bytes_per_hs", suite=PRIMARY):
        q = e2c[(e2c.config == cfg) & ((e2c.suite == suite) | (e2c.system == "tls13"))]
        return float(q[col].iloc[0])

    def lat(cfg, d):
        return float(e3a[(e3a.config == cfg) & (e3a.delay_ms == d)].median_ms.iloc[0])

    def cpu(mode, plat="host-avx2", who="uav"):
        return float(e1[(e1.platform == plat) & (e1.suite == PRIMARY) & (e1["mode"] == mode)][f"{who}_us_median"].iloc[0]) / 1000

    rows = []

    def add(ref, our_cfg, our_val, unit, note):
        rows.append(dict(reference=f"{ref.paper} ({ref.venue} {ref.year}), {ref.source_location}", their_config=ref.config,
                         their_value=f"{ref.value} {ref.unit if isinstance(ref.unit, str) else ''}".strip(),
                         their_conditions=ref.conditions, our_config=our_cfg, our_value=f"{our_val} {unit}".strip(),
                         comparability=note))

    sik = "Sikeridis"
    ours_hw = "i9-14900K P-core, liboqs (FIPS 203/204, Falcon round-3); avx2 / portable C build"
    for cfg, alg, op in [("Falcon-512 sign", "Falcon-512", "sign_1KiB"), ("Falcon-512 verify", "Falcon-512", "verify_1KiB"),
                         ("Falcon-1024 sign", "Falcon-1024", "sign_1KiB"), ("Falcon-1024 verify", "Falcon-1024", "verify_1KiB"),
                         ("Dilithium-II sign", "ML-DSA-44", "sign_1KiB"), ("Dilithium-II verify", "ML-DSA-44", "verify_1KiB")]:
        r = lit(sik, cfg, "primitive_time_mean")
        add(r, f"{alg} {op.split('_')[0]} (median)", f"{p(alg, op, 'avx2'):.3f} / {p(alg, op, 'portable'):.3f}", "ms",
            f"different CPU and implementation generation ({ours_hw}); the portable build is closest to their "
            "no-FP-optimisation Falcon" + ("; ML-DSA-44 is the standardised successor of Dilithium-II" if "Dil" in cfg else ""))
    r = lit(sik, "Falcon-512 cert chain (1 ICA)", "bytes")
    add(r, "X.509 Falcon-512 leaf (TLS baseline), DER", 1760, "B",
        "one leaf of ours vs their leaf + intermediate; our PQ-AKE certificate (ML-KEM ek + Falcon pk + TA signature) "
        f"adds about {(b('sig-full', 'app_bytes_per_hs') - b('sig-cached', 'app_bytes_per_hs')) / 2:.0f} B per direction "
        "(sig-full minus sig-cached, E2)")

    kt = "Schwabe-Stebila-Wiggers (KEMTLS)"
    r = lit(kt, "KDDD TLS1.3 Kyber512+Dilithium", "handshake_tcp_payload_bytes")
    add(r, "TLS 1.3 ML-KEM-512 + ML-DSA-44, mutual auth (reproduced)", int(b("tls13-ML-DSA-44-MLKEM512", "app_bytes_per_hs")),
        "B TLS records", "ours: mutual authentication (2 leaf certificates + 2 CertificateVerify, no intermediate CA); "
        "theirs: server-only with intermediate CA")
    r = lit(kt, "NFFF TLS1.3 NTRU+Falcon", "handshake_tcp_payload_bytes")
    add(r, "TLS 1.3 ML-KEM-512 + Falcon-512, mutual auth (reproduced)", int(b("tls13-falcon512-MLKEM512", "app_bytes_per_hs")),
        "B TLS records", "as above; NTRU-HPS vs ML-KEM key exchange")
    r = lit(kt, "KKDD KEMTLS Kyber512 auth", "handshake_tcp_payload_bytes")
    add(r, "PQ-AKE kem-full (KEM-authenticated, full certificates, mutual)", int(b("kem-full", "app_bytes_per_hs")), "B messages",
        "both authenticate with ML-KEM/Kyber long-term keys; ours is mutual and its certificates are signed with "
        "Falcon-512 (theirs Dilithium, with an intermediate CA); ours has no TLS record/extension framing")
    r = LIT[(LIT.paper.str.contains("KEMTLS)", regex=False)) & (LIT.metric == "server_hs_done")].iloc[0]
    add(r, "PQ-AKE kem-cached / TLS 1.3 Falcon-512 (reproduced), 50 ms RTT, 1 Mbit/s",
        f"{lat('kem-cached', 25):.1f} / {lat('tls13-falcon512-MLKEM512', 25):.1f}", "ms",
        "different end points: theirs = server ready to send (about 1 RTT), ours = initiator has key confirmation "
        "(PQ-AKE: 2 RTT incl. M3 ack) and TLS over a new TCP connection incl. SYN and a server byte (about 3 RTT); "
        "ours is mutual and rate-limited to 1 Mbit/s")
    r = LIT[(LIT.paper.str.contains("KEMTLS)", regex=False)) & (LIT.metric == "server_hs_done") &
            (LIT.conditions.str.contains("195.5"))].iloc[0]
    add(r, "PQ-AKE kem-cached / TLS 1.3 Falcon-512 (reproduced), 200 ms RTT, 1 Mbit/s",
        f"{lat('kem-cached', 100):.1f} / {lat('tls13-falcon512-MLKEM512', 100):.1f}", "ms", "as above (RTT 200 vs 195.5 ms)")
    r = LIT[(LIT.paper.str.contains("KEMTLS)", regex=False)) & (LIT.metric == "client_crypto") &
            (LIT.config == "KDDD TLS1.3")].iloc[0]
    add(r, "PQ-AKE kem-cached, UAV (initiator) asymmetric+symmetric crypto", f"{cpu('kem-cached'):.4f}", "ms",
        "ours includes all handshake computation of one side (KEM, Ascon KDF/AEAD, certificate fingerprint checks); "
        "AVX2 build")
    pdk = "KEMTLS-PDK"
    for cfg in ("MLWE/MSIS mutual auth TLS (cached certs)", "NTRU/Falcon mutual auth TLS (cached certs)"):
        r = lit(pdk, cfg, "pk_bytes")
        add(r, "PQ-AKE kem-eph-cached / kem-cached, total message bytes", f"{int(b('kem-eph-cached', 'app_bytes_per_hs'))} / "
            f"{int(b('kem-cached', 'app_bytes_per_hs'))}", "B",
            "theirs counts public-key objects only (TLS / KEMTLS / KEMTLS-PDK values in the csv note) and the client "
            "certificate is still sent; ours counts whole messages (ids, nonces, timestamps, MACs) with both "
            "certificates pre-installed; kem-eph-cached adds an ephemeral ML-KEM exchange for forward secrecy, as KEMTLS-PDK")
    wg = "PQ-WireGuard"
    r = lit(wg, "PQ-WireGuard (McEliece+Dagger)", "traffic")
    add(r, "PQ-AKE kem-eph-cached / kem-cached / PSK resumption, Ethernet bytes",
        f"{b('kem-eph-cached'):.0f} / {b('kem-cached'):.0f} / {b('kem-cached+tk/resume'):.0f}", "B",
        "both include Ethernet+IP+UDP headers; PQ-WireGuard uses Classic McEliece static keys (not sent) and is a "
        "1-RTT handshake; ours adds a key-confirmation message and its ack")
    r = lit(wg, "PQ-WireGuard", "client_time")
    add(r, "PQ-AKE kem-eph-cached, UAV handshake computation", f"{cpu('kem-eph-cached'):.4f}", "ms",
        "different CPUs (Xeon Gold 6130 vs i9-14900K) and their figure includes WireGuard processing; indicative only")
    r = lit("MAVSec", "AES-CTR/CBC/RC4/ChaCha20 on MAVLink payload", "numeric_results")
    add(r, "plain MAVLink / MAVLink v2 signing / PQ-AKE in Gazebo+PX4 flights (E5)", "see E5 tables", "",
        "MAVSec reports results only in figures and no authentication; our MAVLink baselines are reproduced in E5")
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(T, "LIT_comparison.csv"), index=False)
    with open(os.path.join(T, "LIT_comparison.md"), "w") as f:
        f.write(out.to_markdown(index=False))
    print(out[["their_config", "their_value", "our_config", "our_value"]].to_string())


if __name__ == "__main__":
    main()
