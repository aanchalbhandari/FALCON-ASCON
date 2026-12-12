#!/usr/bin/env python3
"""energy_m4.py - ESTIMATED per-handshake compute time and energy (no power was measured).

    python3 analysis/energy_m4.py      -> results/v2/tables/EST_m4_energy.csv|md

RAPL counters are root-only on the test host (and perf_event_paranoid = 4), so no energy was measured.
Two estimates are given, both clearly labelled:
 1. Host: measured CPU time per handshake (E1, single core) x an assumed active-core power. The CPU time
    is measured; the power is a parameter (energy scales linearly with it).
 2. Cortex-M4 @ 168 MHz (Pixhawk-class flight controller): the operation counts and byte volumes that
    each party performs per handshake are measured (E1, b2_ops), each operation is charged the pqm4
    cycle count (pqm4 benchmarks.md, fastest M4 implementation; the same figures as analysis/make_costs.py)
    and Ascon is charged the ARMv7 Cortex-A7 cycles/byte proxy (no M4 figure is published in ascon-c).
    The result is an estimate of compute time, not a measurement on hardware.
"""
import os

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(ROOT, "results", "v2", "tables")
E1 = os.path.join(ROOT, "results", "e1")

F_M4 = 168e6
KEM = {"K512": (392224, 390881, 428167), "K768": (642096, 658754, 707827), "K1024": (1018976, 1031565, 1094008)}
SIG = {"F512": (22469685, 396949), "F1024": (48321135, 793856), "D44": (3943121, 1421623)}
XOF_CPB, AEAD_CPB = 88.8, 41.2
SUITES = ["K512-F512-ASCON", "K512-D44-ASCON", "K768-F512-ASCON", "K1024-F1024-ASCON"]
MODES = ["sig-full", "sig-cached", "sig-eph-cached", "kem-full", "kem-cached", "kem-eph-cached", "res-psk", "res-pskkem"]
P_HOST_W = (5.0, 15.0)   # assumed active power of one P-core (parameter, not measured)
P_M4_W = (0.05, 0.15)    # assumed MCU core power range (parameter, not measured)


def m4_cycles(suite, op, count, nbytes):
    k, s = suite.split("-")[0], suite.split("-")[1]
    kg, en, de = KEM[k]
    sg, vf = SIG[s]
    return count * {"kem_keygen": kg, "kem_encaps": en, "kem_decaps": de, "sig_sign": sg, "sig_verify": vf,
                    "kdf": 64 * XOF_CPB, "hash": 64 * XOF_CPB, "aead_enc": 64 * AEAD_CPB, "aead_dec": 64 * AEAD_CPB,
                    "rng": 168}.get(op, 0) + nbytes * {"sig_sign": XOF_CPB, "sig_verify": XOF_CPB, "kdf": XOF_CPB,
                                                       "hash": XOF_CPB, "aead_enc": AEAD_CPB,
                                                       "aead_dec": AEAD_CPB}.get(op, 0)


def main():
    ops = pd.read_csv(os.path.join(E1, "b2_ops_host-portable.csv"))
    hs = pd.read_csv(os.path.join(T, "E1_handshake_all_suites.csv"))  # medians, all suites
    rows = []
    for suite in SUITES:
        for mode in MODES:
            for party in ("uav", "gcs"):
                q = ops[(ops.suite == suite) & (ops["mode"] == mode) & (ops.party == party)]
                if not len(q):
                    continue
                unknown = sorted(set(q.op) - {"kem_keygen", "kem_encaps", "kem_decaps", "sig_sign", "sig_verify", "kdf",
                                              "hash", "aead_enc", "aead_dec", "rng"})
                cyc = sum(m4_cycles(suite, r.op, r["count"], r.bytes) for _, r in q.iterrows())
                r = dict(suite=suite, mode=mode, party=party, m4_cycles_est=cyc, m4_ms_est=cyc / F_M4 * 1e3,
                         unmodelled_ops=";".join(unknown))
                for lo_hi, p in zip(("lo", "hi"), P_M4_W):
                    r[f"m4_energy_mJ_est_P{p}W"] = cyc / F_M4 * p * 1e3
                h = hs[(hs.suite == suite) & (hs["mode"] == mode)]
                for plat in ("host-avx2", "host-portable"):
                    v = h[h.platform == plat][f"{party}_compute"]
                    if len(v):
                        r[f"{plat}_us_measured"] = float(v.iloc[0])
                        for p in P_HOST_W:
                            r[f"{plat}_energy_uJ_est_P{p:g}W"] = float(v.iloc[0]) * p
                rows.append(r)
    d = pd.DataFrame(rows)
    d.to_csv(os.path.join(T, "EST_m4_energy.csv"), index=False)
    with open(os.path.join(T, "EST_m4_energy.md"), "w") as f:
        f.write("ESTIMATES. Cortex-M4 columns: measured operation counts x pqm4 cycle counts (Ascon: Cortex-A7 c/B "
                "proxy). Energy columns: time x an ASSUMED power (W in the column name); nothing here is a power "
                "measurement.\n\n")
        cols = ["suite", "mode", "party", "m4_ms_est"] + [c for c in d.columns if c.startswith("m4_energy")] + \
               ["host-avx2_us_measured", "host-portable_us_measured"] + [c for c in d.columns if "_energy_uJ" in c]
        f.write(d[cols].to_markdown(index=False, floatfmt=".3g"))
    print(d[d.party == "uav"][["suite", "mode", "m4_ms_est", "host-portable_us_measured"]].to_string())


if __name__ == "__main__":
    main()
