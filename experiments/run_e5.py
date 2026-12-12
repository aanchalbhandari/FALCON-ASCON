#!/usr/bin/env python3
"""run_e5.py - E5: security, reliability and real-time behaviour in realistic flight (Gazebo + PX4).

One *flight* = N PX4/gz_x500 vehicles flying a closed-loop AUTO mission (take-off 40 m, 4 waypoints up
to ~0.7 km from the GCS, RTL, land) while all MAVLink traffic between each PX4 and the GCS
application crosses that vehicle's emulated radio link through pqlink:

  PX4_i <-> pqlink uav i ==[netns/netem, PER from Gazebo distance]==> pqlink gcs <-> gcs_app (pymavlink)

Factors: link security mode (plain | mavsign | PQ-AKE modes), fleet size N, in-flight rekey period,
attack scenario. Each flight is repeated `--reps` times. Raw logs per flight are kept under
results/e5/<flight>/; analysis/e5_metrics.py turns them into metrics.

    python3 experiments/run_e5.py --configs plain,mavsign,sig-full,kem-cached+tk --n-uav 1,3 --reps 2
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "testbed"))
sys.path.insert(0, os.path.join(ROOT, "gz_sim/scripts"))
from common import PQLINK, provision  # noqa: E402
from fleet import Fleet  # noqa: E402
from linkmodel import GzLinkModel  # noqa: E402
from netemu import LinkCtl, NetEmu  # noqa: E402

SUITE = "K512-F512-ASCON"
GCS_APP = os.path.join(ROOT, "gcs_app/gcs_app.py")
ATTACKER = os.path.join(ROOT, "testbed/attacker.py")
MAV_BASE = 19000  # PX4 instance k: PX4 udp MAV_BASE+k <-> pqlink uav MAV_BASE+100+k


def flight(cfg, n, rep, attack, rekey_s, out_root, cpus, radius, keymismatch_s=0.0, slot=0):
    inst0 = 3 * slot  # PX4 instance offset of this slot (fleets of up to 3 vehicles)
    APP_BASE = 20000 + 200 * slot
    tag = f"{cfg}_n{n}_r{rep}" + ("_atk" if attack else "") + (f"_rk{int(rekey_s)}" if rekey_s else "") + \
          (f"_km{int(keymismatch_s)}" if keymismatch_s else "")
    od = os.path.join(out_root, tag)
    if os.path.exists(os.path.join(od, "done.json")):
        print("skip", tag, flush=True)
        return
    shutil.rmtree(od, ignore_errors=True)
    os.makedirs(od)
    pq = cfg not in ("plain", "mavsign")
    prov = provision(SUITE, cfg.startswith("kem"), max(n, 3))
    meta = dict(cfg=cfg, n=n, rep=rep, attack=attack, rekey_s=rekey_s, suite=SUITE if pq else None, slot=slot,
                keymismatch_s=keymismatch_s, t_start=time.time())
    procs = []
    E = NetEmu(n)
    ctl = lm = fleet = None
    try:
        for i in range(n):
            E.set_link(i, delay_ms=5.0, jitter_ms=1.0, rate_kbit=500, loss_pct=0.1)
        ctl = LinkCtl(E)
        ts = ["taskset", "-c", cpus]
        common = ["--dir", prov, "--suite", SUITE, "--mode", cfg, "--userns", E.userns, "--pktlog", "1"]
        g = subprocess.Popen(ts + [PQLINK, "gcs"] + common + ["--n-uav", str(n), "--netns", E.gcs_netns,
                                                               "--link-bind", "0.0.0.0:5000", "--local-base",
                                                               str(APP_BASE), "--idx-from-ip", "1", "--log",
                                                               os.path.join(od, "gcs")],
                             stdout=open(os.path.join(od, "gcs.out"), "w"), stderr=subprocess.STDOUT)
        procs.append(g)
        fleet = Fleet(n, os.path.join(od, "sim"), partition=f"e5_{os.getpid()}_{slot}", mav_base=MAV_BASE, cpus=cpus,
                      inst0=inst0)
        fleet.start()
        meta["t_fleet_ready"] = time.time()
        for i in range(n):
            argv = ts + [PQLINK, "uav"] + common + ["--idx", str(i), "--netns", E.uav_netns(i), "--link-peer",
                                                    f"{E.gcs_ip(i)}:5000", "--local-bind",
                                                    f"127.0.0.1:{MAV_BASE + 100 + inst0 + i}", "--local-peer",
                                                    f"127.0.0.1:{MAV_BASE + inst0 + i}", "--log", os.path.join(od, f"uav{i}")]
            if rekey_s:
                argv += ["--rekey-s", str(rekey_s)]
            if keymismatch_s and i == 0:
                argv += ["--keymismatch-s", str(keymismatch_s)]
            procs.append(subprocess.Popen(argv, stdout=open(os.path.join(od, f"uav{i}.out"), "w"),
                                          stderr=subprocess.STDOUT))
        lm = GzLinkModel(ctl, n, "uavgcs", fleet.partition, os.path.join(od, "link.csv"), inst0=inst0)
        lm.start()
        att = None
        if attack:
            amode = cfg if cfg in ("plain", "mavsign") else "pq"
            att = E.run_in("gcs", ts + [sys.executable, ATTACKER, "--iface", "g0", "--gcs-ip", E.gcs_ip(0), "--uav-ip",
                                        E.uav_ip(0), "--mode", amode, "--target-sys", str(inst0 + 1), "--t-replay", "70",
                                        "--t-tamper", "80", "--t-inject", "95", "--t-hsreplay", "110",
                                        "--duration", "900", "--out", os.path.join(od, "atk")],
                           stdout=open(os.path.join(od, "atk.out"), "w"), stderr=subprocess.STDOUT)
        app = subprocess.run(ts + [sys.executable, GCS_APP, "--n-uav", str(n), "--base", str(APP_BASE), "--out",
                                   os.path.join(od, "app"), "--radius", str(radius), "--sysid-base", str(inst0 + 1)],
                             stdout=open(os.path.join(od, "app.out"), "w"), stderr=subprocess.STDOUT, timeout=1200)
        meta["app_rc"] = app.returncode
        if att:
            att.terminate()
            att.wait(timeout=10)
    finally:
        meta["t_end"] = time.time()
        if lm:
            lm.stop()
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        if fleet:
            fleet.stop()
        if ctl:
            ctl.close()
        E.close()
    json.dump(meta, open(os.path.join(od, "done.json"), "w"), indent=1)
    print("done", tag, f"{meta['t_end'] - meta['t_start']:.0f}s", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", default="plain,mavsign,sig-full,kem-cached+tk")
    ap.add_argument("--n-uav", default="1,3")
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--rekey-s", type=float, default=60)
    ap.add_argument("--attack", type=int, default=0)
    ap.add_argument("--keymismatch-s", type=float, default=0)
    ap.add_argument("--radius", type=float, default=500)
    ap.add_argument("--cpus", default="0-15")
    ap.add_argument("--out", default=os.path.join(ROOT, "results/e5"))
    ap.add_argument("--slot", type=int, default=0, help="this process' slot (runs flights k with k %% slots == slot)")
    ap.add_argument("--slots", type=int, default=1)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    plan = []
    for rep in range(a.reps):
        for n in [int(x) for x in a.n_uav.split(",")]:
            for cfg in a.configs.split(","):
                rk = a.rekey_s if cfg not in ("plain", "mavsign") else 0
                plan.append((cfg, n, rep, rk))
    for k, (cfg, n, rep, rk) in enumerate(plan):
        if k % a.slots == a.slot:
            try:
                flight(cfg, n, rep, a.attack, rk, a.out, a.cpus, a.radius, a.keymismatch_s, slot=a.slot)
            except Exception as e:  # keep going; re-running the command retries unfinished flights
                print("flight failed", cfg, n, rep, repr(e), flush=True)


if __name__ == "__main__":
    main()
