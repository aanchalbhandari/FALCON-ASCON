"""common.py - shared harness for the network experiments (E2, E3, E4).

One *cell* = one link configuration x one system configuration, run in a fresh set of network
namespaces (testbed/netemu.py) so cells never share qdisc state. Each cell yields per-handshake rows
in one schema for both the PQ-AKE (pqlink, UDP) and the TLS 1.3 baseline (tls_hs, TCP):

    system, config, suite, rep, kind, result, ms_keys, ms_confirmed, app_tx, app_rx, retrans, cpu_uav_ms

plus cell-level counters (L2 bytes/packets on the emulated link, TCP retransmitted segments).
"""
import csv
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "testbed"))
from netemu import NetEmu  # noqa: E402

PQLINK = os.environ.get("PQLINK_BIN", os.path.join(ROOT, "pqake/build/pqake_pqlink"))
TLS_DIR = os.path.join(ROOT, "baselines/tls")
TLS_BIN = os.path.join(TLS_DIR, "tls_hs")
PROV_ROOT = os.path.join(ROOT, "results/provision")
M = os.path.expanduser(os.environ.get("MINIFORGE", "~/environment/miniforge3"))
TLS_ENV = dict(os.environ,
               OPENSSL_MODULES=os.path.join(ROOT, "third_party/oqs-provider/build/lib"),
               LD_LIBRARY_PATH=os.path.join(ROOT, "third_party/install/lib") + ":" + os.path.join(M, "lib"))
ECORES = os.environ.get("EXP_CPUS", "16-31")  # keep network runs off the P-cores used by E1

# Link presets used across experiments (one-way values; applied symmetrically)
PRESETS = {
    # SiK/RFD900-class telemetry radio: 64 kbit/s air rate, ~10 ms, small frames
    "sik57k": dict(delay_ms=10, rate_kbit=57, mtu=256, frag=200),
    # long-range LTE/cellular C2 link
    "lte": dict(delay_ms=40, jitter_ms=8, rate_kbit=5000),
    # Wi-Fi / short-range
    "wifi": dict(delay_ms=2, rate_kbit=20000),
}


def provision(suite, kem_only, n_uav=1):
    """Provision credentials once per (suite, cert type) and reuse; n grows as needed.
    Serialised with an exclusive file lock: concurrent cells must never see a half-written set
    (a GCS file from one trust anchor and a UAV file from another)."""
    import fcntl
    d = os.path.join(PROV_ROOT, f"{suite}_{'v2' if kem_only else 'v1'}")
    os.makedirs(PROV_ROOT, exist_ok=True)
    with open(os.path.join(PROV_ROOT, ".lock"), "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        marker = os.path.join(d, "n_uav")
        have = int(open(marker).read()) if os.path.exists(marker) else 0
        if have < n_uav:
            os.makedirs(d, exist_ok=True)
            subprocess.run([PQLINK, "provision", d, suite, str(n_uav), "1" if kem_only else "0"], check=True,
                           stdout=subprocess.DEVNULL)
            with open(marker + ".tmp", "w") as f:
                f.write(str(n_uav))
            os.replace(marker + ".tmp", marker)
        fcntl.flock(lk, fcntl.LOCK_UN)
    return d


def tls_certs(alg):
    return os.path.join(TLS_DIR, "certs", alg)


def link_kw(cell):
    return {k: cell[k] for k in ("delay_ms", "jitter_ms", "loss_pct", "rate_kbit", "burst") if cell.get(k) is not None}


def _l2(E, i):
    out = json.loads(E.sh(E.H, f"ip -j -s link show g{E.link_index(i)}"))[0]["stats64"]
    return out["tx"]["bytes"], out["tx"]["packets"], out["rx"]["bytes"], out["rx"]["packets"]


def _tcp_snmp(E, pid):
    txt = E.sh(pid, "cat /proc/net/snmp")
    lines = [l.split() for l in txt.splitlines() if l.startswith("Tcp:")]
    d = dict(zip(lines[0][1:], map(int, lines[1][1:])))
    return d.get("OutSegs", 0), d.get("RetransSegs", 0)


def _taskset(argv):
    return ["taskset", "-c", ECORES] + argv


def run_pq_cell(cell, out_dir):
    """cell keys: mode, suite, n, kind (0 full / 1 resume), frag, mtu, link params, deadline_s."""
    mode, suite = cell["mode"], cell["suite"]
    kem_only = mode.startswith("kem")
    prov = provision(suite, kem_only)
    tag = cell["tag"]
    logu, logg = os.path.join(out_dir, f"{tag}_u"), os.path.join(out_dir, f"{tag}_g")
    frag = str(cell.get("frag", 0))
    with NetEmu(1) as E:
        E.set_link(0, mtu=cell.get("mtu"), **link_kw(cell))
        l2a = _l2(E, 0)
        binary = cell.get("pqlink_bin", PQLINK)
        # optional timer/freshness settings shared by both ends (ablations); absent = binary defaults
        both = []
        for k in ("link_kbps", "skew_ms"):
            if k in cell:
                both += ["--" + k.replace("_", "-"), str(cell[k])]
        g = subprocess.Popen(_taskset([binary, "gcs", "--dir", prov, "--suite", suite, "--mode", mode, "--n-uav", "1",
                                       "--userns", E.userns, "--netns", E.gcs_netns, "--link-bind", "0.0.0.0:5000",
                                       "--log", logg, "--frag", frag] + both))
        time.sleep(0.15)
        argv = [binary, "uav", "--dir", prov, "--idx", "0", "--suite", suite, "--mode", mode, "--userns", E.userns,
                "--netns", E.uav_netns(0), "--link-peer", f"{E.gcs_ip(0)}:5000", "--handshakes", str(cell["n"]),
                "--hs-kind", str(cell.get("kind", 0)), "--log", logu, "--frag", frag,
                "--hs-deadline-s", str(cell.get("deadline_s", 15)), "--hs-gap-s", str(cell.get("gap_s", 0.05))] + both
        for k in ("rto_ms", "rto_fixed", "max_tries"):
            if k in cell:
                argv += ["--" + k.replace("_", "-"), str(cell[k])]
        u = subprocess.run(_taskset(argv), timeout=cell.get("cell_timeout", 3600))
        l2b = _l2(E, 0)
        g.terminate()
        g.wait()
    rows = []
    for r in csv.DictReader(open(logu + "_hs.csv")):
        if cell.get("kind", 0) == 1 and r["kind"] == "full":
            continue  # bootstrap handshake that obtains the first ticket
        rows.append(dict(system="pqake", config=mode + ("/resume" if cell.get("kind") else ""), suite=suite,
                         rep=int(r["attempt"]), kind=r["kind"], result=r["result"], ms_keys=float(r["ms_keys"]),
                         ms_confirmed=float(r["ms_confirmed"]), app_tx=int(r["link_tx"]), app_rx=int(r["link_rx"]),
                         pkts_tx=int(r["pkts_tx"]), pkts_rx=int(r["pkts_rx"]),
                         retrans=int(r["tries_m1"]) + int(r["tries_m3"]) - 2 + int(r["nacks"]),
                         cpu_uav_ms=int(r["cpu_ns"]) / 1e6, refreshes=int(r["refreshes"])))
    gst = list(csv.DictReader(open(logg + "_stats.csv")))[0]
    cellinfo = dict(l2_gcs_tx_bytes=l2b[0] - l2a[0], l2_gcs_tx_pkts=l2b[1] - l2a[1], l2_gcs_rx_bytes=l2b[2] - l2a[2],
                    l2_gcs_rx_pkts=l2b[3] - l2a[3], gcs_cpu_s=float(gst["utime_s"]) + float(gst["stime_s"]),
                    uav_rc=u.returncode)
    return rows, cellinfo


def run_tls_cell(cell, out_dir):
    """cell keys: alg (cert dir), groups, n, resume (0 none, 1 stateless, 2 stateful), link params."""
    alg, groups, res = cell["alg"], cell["groups"], int(cell.get("resume", 0))
    c = tls_certs(alg)
    out = os.path.join(out_dir, f"{cell['tag']}_tls.csv")
    with NetEmu(1) as E:
        E.set_link(0, mtu=cell.get("mtu"), **link_kw(cell))
        l2a = _l2(E, 0)
        g = E.run_in("gcs", _taskset([TLS_BIN, "server", "4433", f"{c}/ca.crt", f"{c}/gcs.crt", f"{c}/gcs.key", groups,
                                      str(res)]), env=TLS_ENV)
        time.sleep(0.15)
        s0 = _tcp_snmp(E, E.H)
        u0 = _tcp_snmp(E, E.children[0].pid)
        E.run_in(0, _taskset([TLS_BIN, "client", E.gcs_ip(0), "4433", f"{c}/ca.crt", f"{c}/uav.crt", f"{c}/uav.key",
                              groups, str(cell["n"]), out, "1" if res else "0", str(int(cell.get("gap_s", 0.05) * 1000)),
                              str(int(cell.get("deadline_s", 15)))]), env=TLS_ENV).wait(timeout=cell.get("cell_timeout", 3600))
        s1 = _tcp_snmp(E, E.H)
        u1 = _tcp_snmp(E, E.children[0].pid)
        l2b = _l2(E, 0)
        g.kill()
        g.wait()
    rows = []
    cfg = f"tls13-{alg}-{groups}" + (["", "/resume-stateless", "/resume-stateful"][res])
    for r in csv.DictReader(open(out)):
        rows.append(dict(system="tls13", config=cfg, suite=f"{groups}+{alg}", rep=int(r["i"]),
                         kind="resume" if res else "full", result=r["result"] if (not res or r["resumed"] == "1" or r["result"] != "ok") else "not_resumed",
                         ms_keys=float(r["ms_keys"]), ms_confirmed=float(r["ms_confirmed"]),
                         app_tx=int(r["tls_bytes_tx"]), app_rx=int(r["tls_bytes_rx"]), pkts_tx=-1, pkts_rx=-1,
                         retrans=-1, cpu_uav_ms=-1, refreshes=-1))
    cellinfo = dict(l2_gcs_tx_bytes=l2b[0] - l2a[0], l2_gcs_tx_pkts=l2b[1] - l2a[1], l2_gcs_rx_bytes=l2b[2] - l2a[2],
                    l2_gcs_rx_pkts=l2b[3] - l2a[3], tcp_retrans_gcs=s1[1] - s0[1], tcp_retrans_uav=u1[1] - u0[1],
                    tcp_outsegs_gcs=s1[0] - s0[0], tcp_outsegs_uav=u1[0] - u0[0])
    return rows, cellinfo


CELL_FIELDS = ["exp", "cell", "delay_ms", "jitter_ms", "loss_pct", "burst", "rate_kbit", "mtu", "frag"]
ROW_FIELDS = ["system", "config", "suite", "rep", "kind", "result", "ms_keys", "ms_confirmed", "app_tx", "app_rx",
              "pkts_tx", "pkts_rx", "retrans", "cpu_uav_ms", "refreshes"]


def run_cells(cells, out_csv, cell_csv, workers=8, log_dir=None):
    """Run cells in parallel (each in its own namespaces); append rows as cells finish (resumable)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    log_dir = log_dir or tempfile.mkdtemp(prefix="cells_", dir=os.path.dirname(out_csv))
    os.makedirs(log_dir, exist_ok=True)
    done = set()
    if os.path.exists(cell_csv):
        done = {r["cell"] for r in csv.DictReader(open(cell_csv))}
    todo = [c for c in cells if c["tag"] not in done]
    print(f"{len(cells)} cells, {len(done)} done, {len(todo)} to run", flush=True)
    new_rows = not os.path.exists(out_csv)
    new_cells = not os.path.exists(cell_csv)
    fo = open(out_csv, "a", newline="")
    fc = open(cell_csv, "a", newline="")
    wo = csv.DictWriter(fo, fieldnames=CELL_FIELDS + ROW_FIELDS + ["config_label"])
    cell_extra = ["system", "config", "suite", "l2_gcs_tx_bytes", "l2_gcs_tx_pkts", "l2_gcs_rx_bytes", "l2_gcs_rx_pkts",
                  "gcs_cpu_s", "uav_rc", "tcp_retrans_gcs", "tcp_retrans_uav", "tcp_outsegs_gcs", "tcp_outsegs_uav",
                  "n", "wall_s"]
    wc = csv.DictWriter(fc, fieldnames=CELL_FIELDS + cell_extra)
    if new_rows:
        wo.writeheader()
    if new_cells:
        wc.writeheader()

    def one(c):
        t0 = time.time()
        rows, info = (run_tls_cell if c.get("system") == "tls13" else run_pq_cell)(c, log_dir)
        return c, rows, info, time.time() - t0

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(one, c) for c in todo]
        for k, f in enumerate(as_completed(futs)):
            try:
                c, rows, info, wall = f.result()
            except Exception as e:  # keep going; the cell is retried on the next invocation
                print(f"[{k + 1}/{len(todo)}] cell failed (re-run the command to retry it):", repr(e), flush=True)
                continue
            base = {k2: c.get(k2) for k2 in CELL_FIELDS if k2 not in ("cell",)}
            base["cell"] = c["tag"]
            for r in rows:
                wo.writerow({**base, **r, "config_label": c.get("label", r["config"])})
            sysname = rows[0]["system"] if rows else c.get("system", "pqake")
            cfg = rows[0]["config"] if rows else c.get("mode", c.get("alg"))
            wc.writerow({**base, **info, "system": sysname, "config": cfg, "suite": c.get("suite", c.get("alg")),
                         "n": len(rows), "wall_s": round(wall, 2)})
            fo.flush()
            fc.flush()
            ok = sum(r["result"] == "ok" for r in rows)
            print(f"[{k + 1}/{len(todo)}] {c['tag']}: ok {ok}/{len(rows)} ({wall:.1f}s)", flush=True)
    fo.close()
    fc.close()
