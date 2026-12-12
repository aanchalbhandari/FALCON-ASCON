#!/usr/bin/env python3
"""run_net.py - automated sweeps for E2 (communication overhead) and E3 (network robustness).

    python3 experiments/run_net.py e2 [--workers 8]
    python3 experiments/run_net.py e3 [--workers 12] [--n 30]
    python3 experiments/run_net.py e3x [--workers 8] [--n 20]   (narrowband timer/freshness ablation)

Every sweep is generated programmatically from the factor lists below (no hand-picked runs) and is
resumable: finished cells are skipped when the command is re-run.
"""
import argparse
import itertools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PQLINK, ROOT, run_cells  # noqa: E402

RES = os.path.join(ROOT, "results")

PQ_MODES_ALL = ["sig-full", "sig-cached", "sig-eph", "sig-eph-cached", "kem-full", "kem-cached", "kem-eph",
                "kem-eph-cached"]
# (mode, hs-kind) ; kind 1 = resumption after one bootstrap full handshake
PQ_RESUME = [("kem-cached+tk", 1), ("kem-cached+tkeph", 1)]

# Suites for the on-wire measurements (all 50 suites' message sizes come from E1); these cover each
# NIST level with Falcon and ML-DSA and both symmetric suites at level 1.
E2_SUITES = ["K512-F512-ASCON", "K512-F512-AES", "K512-F512P-ASCON", "K512-D44-ASCON", "K768-D65-ASCON",
             "K768-F1024-ASCON", "K1024-F1024-ASCON", "K1024-D87-ASCON"]
# TLS 1.3 mutual-auth baselines: (cert alg, key-exchange group)
TLS_FULL = [("falcon512", "MLKEM512"), ("falconpadded512", "MLKEM512"), ("ML-DSA-44", "MLKEM512"),
            ("ML-DSA-65", "MLKEM768"), ("falcon1024", "MLKEM1024"), ("ML-DSA-87", "MLKEM1024"),
            ("falcon512", "X25519MLKEM768"), ("ed25519", "X25519")]

PRIMARY = "K512-F512-ASCON"  # the architecture's suite (ML-KEM-512, Falcon-512, Ascon-AEAD128)


def pq_cells(exp, link, n, suites=(PRIMARY,), modes=PQ_MODES_ALL, resume=PQ_RESUME, extra=None):
    out = []
    for s in suites:
        for m in modes:
            out.append(dict(exp=exp, system="pqake", mode=m, suite=s, n=n, kind=0, **link, **(extra or {})))
        for m, k in resume:
            out.append(dict(exp=exp, system="pqake", mode=m, suite=s, n=n, kind=k, **link, **(extra or {})))
    return out


def tls_cells(exp, link, n, full=TLS_FULL, resume=(("falcon512", "MLKEM512", 2), ("falcon512", "MLKEM512", 1))):
    out = [dict(exp=exp, system="tls13", alg=a, groups=g, n=n, resume=0, **link) for a, g in full]
    out += [dict(exp=exp, system="tls13", alg=a, groups=g, n=n, resume=r, **link) for a, g, r in resume]
    return out


def tag(c):
    sysid = c["mode"] + ("-R" if c.get("kind") else "") + "@" + c["suite"] if c["system"] == "pqake" else \
        f"tls-{c['alg']}-{c['groups']}-r{c.get('resume', 0)}"
    lk = "_".join(f"{k}{c[k]}" for k in ("delay_ms", "jitter_ms", "loss_pct", "rate_kbit", "mtu", "frag") if c.get(k))
    if c.get("burst"):
        lk += f"_ge{c['burst'][0]}-{c['burst'][1]}"
    if c.get("variant"):
        lk += "_" + c["variant"]
    return f"{c['exp']}_{sysid}_{lk}"


def e2_cells(n):
    cells = []
    clean = dict(delay_ms=5)
    cells += pq_cells("e2", clean, n, suites=E2_SUITES)
    cells += tls_cells("e2", clean, n)
    # telemetry-radio framing: app-level fragmentation to 200 B payloads on a 256 B MTU, loss-free
    radio = dict(delay_ms=10, rate_kbit=57, mtu=256, frag=200)
    cells += pq_cells("e2", radio, max(5, n // 2), suites=[PRIMARY])
    cells += tls_cells("e2", dict(delay_ms=10, rate_kbit=57, mtu=256), max(5, n // 2),
                       full=[("falcon512", "MLKEM512"), ("ML-DSA-44", "MLKEM512"), ("ed25519", "X25519")],
                       resume=(("falcon512", "MLKEM512", 2),))
    return cells


E3_PQ = ["sig-full", "sig-cached", "sig-eph-cached", "kem-full", "kem-cached", "kem-eph-cached"]
E3_TLS_FULL = [("falcon512", "MLKEM512"), ("ML-DSA-44", "MLKEM512")]
E3_TLS_RES = (("falcon512", "MLKEM512", 2),)


def e3_cells(n):
    cells = []

    def add(link, nn=n):
        cells.extend(pq_cells("e3", link, nn, modes=E3_PQ))
        cells.extend(tls_cells("e3", {k: v for k, v in link.items() if k != "frag"}, nn, full=E3_TLS_FULL,
                               resume=E3_TLS_RES))

    # A: one-way delay x Bernoulli loss (rate 1 Mbit/s, MTU 1500, raw transport)
    for d, l in itertools.product([5, 25, 100, 250], [0, 1, 5, 10, 20]):
        add(dict(delay_ms=d, loss_pct=l, rate_kbit=1000))
    # B: bandwidth x framing (delay 20 ms, loss 0 / 5 %)
    for r, fr, l in itertools.product([19, 57, 250, 1000, 10000], ["raw", "frag"], [0, 5]):
        lk = dict(delay_ms=20, loss_pct=l, rate_kbit=r)
        if fr == "frag":
            lk.update(mtu=256, frag=200)
        add(lk, max(10, n * 2 // 3))
    # C: jitter (delay 50 ms, loss 0) - netem jitter also reorders packets
    for j in [5, 15, 30]:
        add(dict(delay_ms=50, jitter_ms=j, rate_kbit=1000))
    # D: bursty loss (Gilbert-Elliott, mean loss 5 %: short and long bursts) vs Bernoulli 5 % in A
    for p, r in [(2.6316, 50.0), (0.5263, 10.0)]:
        add(dict(delay_ms=25, burst=(p, r), rate_kbit=1000))
    return cells


# E3-X: ablation for the narrowband failures seen in E3-B. Factorial over the two remedies at 19 and
# 57 kbit/s (the rates where E3-B showed failures / spurious retransmissions); the (no hint, 2 s) corner
# is the E3-B data itself. Both remedies are opt-in; they do not change any cryptographic check:
#   link_kbps - rate hint for the initial RTO and the fragment NACK timer (pqlink --link-kbps)
#   skew_ms   - the GCS freshness window; replays inside the window are still rejected by the replay cache
# The published E3-X data were produced with pqake/build_rto (rate hint, before the SO_REUSEADDR fix, which
# only matters with several UAV processes in one namespace); the final pqake/build contains both changes.
RTO_BIN = PQLINK


def e3x_cells(n):
    cells = []
    for r, fr, l in itertools.product([19, 57], ["raw", "frag"], [0, 5]):
        lk = dict(delay_ms=20, loss_pct=l, rate_kbit=r)
        if fr == "frag":
            lk.update(mtu=256, frag=200)
        for hint, skew in [(1, 2000), (0, 4000), (1, 4000)]:
            ex = dict(pqlink_bin=RTO_BIN, skew_ms=skew, variant=("hint" if hint else "nohint") + f"-skew{skew}")
            if hint:
                ex["link_kbps"] = r
            cells.extend(pq_cells("e3x", lk, n, modes=E3_PQ, extra=ex))
    return cells


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exp", choices=["e2", "e3", "e3x"])
    ap.add_argument("--n", type=int, default=None)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--limit", type=int, default=0, help="run only the first N cells (smoke)")
    a = ap.parse_args()
    cells = {"e2": lambda: e2_cells(a.n or 10), "e3": lambda: e3_cells(a.n or 30),
             "e3x": lambda: e3x_cells(a.n or 20)}[a.exp]()
    for c in cells:
        c.setdefault("deadline_s", 15)
        c["tag"] = tag(c)
    if a.limit:
        cells = cells[: a.limit]
    od = os.path.join(RES, a.exp)
    os.makedirs(od, exist_ok=True)
    run_cells(cells, os.path.join(od, f"{a.exp}_handshakes.csv"), os.path.join(od, f"{a.exp}_cells.csv"),
              workers=a.workers, log_dir=os.path.join(od, "logs"))


if __name__ == "__main__":
    main()
