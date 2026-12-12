#!/usr/bin/env python3
"""run_e4.py - E4 scalability: N UAVs establishing sessions with one GCS at the same time.

Scenario "burst": all N UAV endpoints start one handshake at the same instant (fleet power-up, GCS
restart, simultaneous rekey). Repeated `reps` times per cell with fresh processes.

Topologies:
  indep   every UAV has its own emulated link (delay 20 ms, 1 Mbit/s): isolates GCS-side scaling
  shared  all UAVs share one emulated channel (delay 20 ms, 2 Mbit/s total): adds medium contention

Metrics per handshake: success within the 15 s deadline, ms_confirmed; per burst: makespan (time until
the last UAV is confirmed), GCS CPU seconds (pqlink: getrusage; TLS: /proc/<pid>/stat), GCS peak RSS.

    python3 experiments/run_e4.py [--n 1,5,10,25,50,100,200] [--reps 5]
"""
import argparse
import csv
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import common  # noqa: E402
from common import PQLINK, ROOT, TLS_BIN, TLS_ENV, provision, tls_certs  # noqa: E402

# separate credential store: E4 provisions up to 200 UAVs and must not rewrite the files that
# concurrently running E5 flights read
common.PROV_ROOT = os.path.join(ROOT, "results/provision_e4")

sys.path.insert(0, os.path.join(ROOT, "testbed"))
from netemu import NetEmu  # noqa: E402

SUITE = "K512-F512-ASCON"
CPUS = os.environ.get("EXP_CPUS", "16-31")
PQ_CFG = [("sig-full", 0), ("sig-cached", 0), ("kem-full", 0), ("kem-cached", 0), ("kem-eph-cached", 0),
          ("kem-cached+tk", 1),
          # forward-secret variants needed by the configuration selection (added in a second, resumed pass)
          ("sig-eph-cached", 0), ("kem-eph-cached+tkeph", 1)]
TLS_CFG = [("falcon512", "MLKEM512")]
LINKS = {"indep": dict(delay_ms=20, rate_kbit=1000), "shared": dict(delay_ms=20, rate_kbit=2000)}
TCK = os.sysconf("SC_CLK_TCK")


def proc_cpu_rss(pid):
    try:
        st = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        cpu = (int(st[11]) + int(st[12])) / TCK
        rss = 0
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmHWM:"):
                rss = int(line.split()[1])
        return cpu, rss
    except FileNotFoundError:
        return None, None


def burst_pq(E, n, cfg, kind, topo, rep, od):
    prov = provision(SUITE, cfg.startswith("kem"), n)
    tag = f"{cfg}{'-R' if kind else ''}_{topo}_n{n}_r{rep}"
    ts = ["taskset", "-c", CPUS]
    g = subprocess.Popen(ts + [PQLINK, "gcs", "--dir", prov, "--suite", SUITE, "--mode", cfg, "--n-uav", str(n),
                               "--userns", E.userns, "--netns", E.gcs_netns, "--link-bind", "0.0.0.0:5000", "--log",
                               os.path.join(od, tag + "_g")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3 + n * 0.004)  # GCS loads n peer records
    t_go = time.time() + 1.0 + n * 0.01  # common start instant for every UAV
    us = []
    for i in range(n):
        delay = max(0.0, t_go - time.time())
        us.append(subprocess.Popen(ts + [PQLINK, "uav", "--dir", prov, "--idx", str(i), "--suite", SUITE, "--mode", cfg,
                                         "--userns", E.userns, "--netns", E.uav_netns(i), "--link-peer",
                                         f"{E.gcs_ip(i)}:5000", "--handshakes", "1", "--hs-kind", str(kind),
                                         "--start-delay-s", f"{delay:.4f}", "--hs-deadline-s", "15", "--hs-gap-s",
                                         "0.5", "--log", os.path.join(od, f"{tag}_u{i}")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for u in us:
        u.wait(timeout=120)
    g.terminate()
    g.wait()
    gst = list(csv.DictReader(open(os.path.join(od, tag + "_g_stats.csv"))))[0]
    rows = []
    for i in range(n):
        for r in csv.DictReader(open(os.path.join(od, f"{tag}_u{i}_hs.csv"))):
            if kind == 1 and r["kind"] == "full":
                continue
            rows.append(dict(system="pqake", config=cfg + ("/resume" if kind else ""), topo=topo, n=n, rep=rep, uav=i,
                             result=r["result"], ms_confirmed=float(r["ms_confirmed"]), start_ns=int(r["start_ns"]),
                             end_ns=int(r["ack_ns"]), retrans=int(r["tries_m1"]) + int(r["tries_m3"]) - 2,
                             gcs_cpu_s=float(gst["utime_s"]) + float(gst["stime_s"]),
                             gcs_maxrss_kb=int(gst["maxrss_kb"])))
        for suffix in ("_hs.csv", "_ev.csv", "_stats.csv"):  # keep disk usage small: per-UAV logs are folded in
            try:
                os.remove(os.path.join(od, f"{tag}_u{i}{suffix}"))
            except FileNotFoundError:
                pass
    return rows


def burst_tls(E, n, alg, groups, topo, rep, od):
    c = tls_certs(alg)
    tag = f"tls-{alg}-{groups}_{topo}_n{n}_r{rep}"
    ts = ["taskset", "-c", CPUS]
    g = E.run_in("gcs", ts + [TLS_BIN, "server", "4433", f"{c}/ca.crt", f"{c}/gcs.crt", f"{c}/gcs.key", groups, "0"],
                 env=TLS_ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    cpu0, _ = proc_cpu_rss(g.pid)
    t_go = time.time() + 1.0 + n * 0.01
    # tls_hs has no start-delay option: a tiny shell wrapper sleeps until the common start instant
    cs = []
    for i in range(n):
        out = os.path.join(od, f"{tag}_c{i}.csv")
        delay = max(0.0, t_go - time.time())
        cs.append((E.run_in(i, ["sh", "-c", f'sleep {delay:.4f}; exec "$@"', "sh"] + ts +
                            [TLS_BIN, "client", E.gcs_ip(i), "4433", f"{c}/ca.crt", f"{c}/uav.crt", f"{c}/uav.key",
                             groups, "1", out, "0", "0", "15"], env=TLS_ENV, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL), out))
    for p, _ in cs:
        p.wait(timeout=120)
    time.sleep(0.2)
    cpu1, rss = proc_cpu_rss(g.pid)
    g.kill()
    g.wait()
    rows = []
    for i, (_, out) in enumerate(cs):
        for r in csv.DictReader(open(out)):
            ms = float(r["ms_confirmed"])
            rows.append(dict(system="tls13", config=f"tls13-{alg}-{groups}", topo=topo, n=n, rep=rep, uav=i,
                             result=r["result"], ms_confirmed=ms, start_ns=-1, end_ns=-1, retrans=-1,
                             gcs_cpu_s=(cpu1 - cpu0) if cpu1 is not None else -1, gcs_maxrss_kb=rss or -1))
        os.remove(out)
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", default="1,5,10,25,50,100,200")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--topos", default="indep,shared")
    ap.add_argument("--out", default=os.path.join(ROOT, "results/e4"))
    a = ap.parse_args()
    od = os.path.join(a.out, "logs")
    os.makedirs(od, exist_ok=True)
    out_csv = os.path.join(a.out, "e4_handshakes.csv")
    done = set()
    if os.path.exists(out_csv):
        done = {(r["config"], r["topo"], r["n"], r["rep"]) for r in csv.DictReader(open(out_csv))}
    f = open(out_csv, "a", newline="")
    fields = ["system", "config", "topo", "n", "rep", "uav", "result", "ms_confirmed", "start_ns", "end_ns", "retrans",
              "gcs_cpu_s", "gcs_maxrss_kb"]
    w = csv.DictWriter(f, fieldnames=fields)
    if not done:
        w.writeheader()
    for topo in a.topos.split(","):
        for n in [int(x) for x in a.n.split(",")]:
            if topo == "indep" and n > 100:
                continue  # 100 veth pairs is the per-link limit used here
            with NetEmu(n, shared=(topo == "shared")) as E:
                for i in range(1 if topo == "shared" else n):
                    E.set_link(i, **LINKS[topo])
                for rep in range(a.reps):
                    jobs = [("pq", c, k) for c, k in PQ_CFG] + [("tls", a_, g_) for a_, g_ in TLS_CFG]
                    for kind, x, y in jobs:
                        cfgname = (x + ("/resume" if y == 1 else "")) if kind == "pq" else f"tls13-{x}-{y}"
                        if (cfgname, topo, str(n), str(rep)) in done:
                            continue
                        t0 = time.time()
                        rows = burst_pq(E, n, x, y, topo, rep, od) if kind == "pq" else burst_tls(E, n, x, y, topo, rep, od)
                        w.writerows(rows)
                        f.flush()
                        ok = sum(r["result"] == "ok" for r in rows)
                        print(f"{topo} n={n} rep={rep} {cfgname}: ok {ok}/{len(rows)} ({time.time() - t0:.1f}s)",
                              flush=True)
    f.close()


if __name__ == "__main__":
    main()
