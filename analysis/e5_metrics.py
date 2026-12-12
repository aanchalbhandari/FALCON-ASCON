#!/usr/bin/env python3
"""e5_metrics.py - per-flight metrics from the raw E5 logs.

For every flight directory (results/e5/<flight>/) and UAV i:
  * packet matching: each MAVLink datagram is logged at the sending bridge (t_in = arrival from PX4 /
    GCS app) and at the receiving bridge (t_out = hand-off to GCS app / PX4) with a 64-bit hash of the
    plaintext, so delivery and bridge-to-bridge latency are measured identically for every mode
  * PDR, one-way latency (mean, p50, p95, p99, max), deadline-miss ratio at 20/50/100/200 ms
    (a lost packet counts as a miss), per-packet overhead, goodput
  * handshakes/rekeys in flight (count, success, time), auth failures and replay rejections at both
    bridges, bridge CPU time, GCS-app view (MAVLink sequence loss, heartbeat gaps, TIMESYNC RTT,
    mission completion, unexpected mode changes) and attacker counters

Writes results/e5/e5_flights.csv (one row per flight x UAV) and e5_latency_samples.csv.gz (downsampled
latency samples for plots).
"""
import collections
import csv
import glob
import gzip
import json
import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEADLINES = (20, 50, 100, 200)


def read_csv(p):
    if not os.path.exists(p):
        return []
    with open(p, newline="") as f:
        return list(csv.DictReader(f))


MATCH_WINDOW_NS = 1_000_000_000  # a delivery more than 1 s after the send cannot belong to that send


def match(tx_rows, rx_rows):
    """Match sender rows to receiver rows by plaintext hash, in time order; returns latencies (ms) per
    tx row, in tx_rows order (None if never delivered), and the number of receiver rows without a
    sender row. The same rule is applied to every link mode.

    MAVLink datagrams repeat byte-for-byte (the 8-bit MAVLink sequence wraps every 256 messages, about
    every 4 s at the flight's message rate, and many messages are constant), so a lost datagram must
    not be paired with a later identical one: a receiver row is accepted only within [t_in, t_in + 1 s].
    1 s is ~10x the largest true one-way latency measured (109 ms, from exact record-sequence matching
    of the PQ modes) and well below the ~4 s repeat period. The first version matched FIFO by hash only
    and produced ~3e-4 spurious 4-180 s "latencies" in every configuration (PDR unaffected); the link
    sequence fields cannot be used for all modes because the plain and mavsign receivers log their own
    counters."""
    q = collections.defaultdict(collections.deque)
    for r in sorted(rx_rows, key=lambda r: int(r["t_out_ns"])):
        q[r["h64"]].append(int(r["t_out_ns"]))
    lat = [None] * len(tx_rows)  # returned in the order of tx_rows (callers zip them)
    extra = 0
    for k in sorted(range(len(tx_rows)), key=lambda k: int(tx_rows[k]["t_in_ns"])):
        r = tx_rows[k]
        t_in = int(r["t_in_ns"])
        d = q.get(r["h64"])
        while d and d[0] < t_in:  # delivered before this send: belongs to no later send
            d.popleft()
            extra += 1
        if d and d[0] - t_in <= MATCH_WINDOW_NS:
            lat[k] = (d.popleft() - t_in) / 1e6
    extra += sum(len(d) for d in q.values())
    return lat, extra


def lat_stats(lat, prefix):
    out = {}
    got = np.array([x for x in lat if x is not None])
    n = len(lat)
    out[prefix + "sent"] = n
    out[prefix + "delivered"] = len(got)
    out[prefix + "pdr"] = len(got) / n if n else None
    if len(got):
        out[prefix + "lat_mean_ms"] = float(got.mean())
        for q in (50, 95, 99):
            out[prefix + f"lat_p{q}_ms"] = float(np.percentile(got, q))
        out[prefix + "lat_max_ms"] = float(got.max())
    for d in DEADLINES:
        miss = sum(1 for x in lat if x is None or x > d)
        out[prefix + f"miss_{d}ms"] = miss / n if n else None
    return out


def flight_metrics(fd):
    meta = json.load(open(os.path.join(fd, "done.json")))
    app = json.load(open(os.path.join(fd, "app_summary.json"))) if os.path.exists(
        os.path.join(fd, "app_summary.json")) else {}
    gpk = read_csv(os.path.join(fd, "gcs_pkt.csv"))
    gst = (read_csv(os.path.join(fd, "gcs_stats.csv")) or [{}])[0]
    atk = json.load(open(os.path.join(fd, "atk_attack.json"))) if os.path.exists(
        os.path.join(fd, "atk_attack.json")) else {}
    rows, samples = [], []
    for i in range(meta["n"]):
        upk = read_csv(os.path.join(fd, f"uav{i}_pkt.csv"))
        ust = (read_csv(os.path.join(fd, f"uav{i}_stats.csv")) or [{}])[0]
        uhs = read_csv(os.path.join(fd, f"uav{i}_hs.csv"))
        up_tx = [r for r in upk if r["dir"] == "up"]
        up_rx = [r for r in gpk if r["dir"] == "up" and r["uav"] == str(i)]
        dn_tx = [r for r in gpk if r["dir"] == "down" and r["uav"] == str(i)]
        dn_rx = [r for r in upk if r["dir"] == "down"]
        lat_up, extra_up = match(up_tx, up_rx)
        lat_dn, extra_dn = match(dn_tx, dn_rx)
        r = dict(flight=os.path.basename(fd), cfg=meta["cfg"], n=meta["n"], rep=meta["rep"], attack=meta["attack"],
                 rekey_s=meta["rekey_s"], keymismatch_s=meta.get("keymismatch_s", 0), uav=i)
        r.update(lat_stats(lat_up, "up_"))
        r.update(lat_stats(lat_dn, "dn_"))
        r["up_unmatched_rx"], r["dn_unmatched_rx"] = extra_up, extra_dn
        pin = sum(int(x["len_in"]) for x in up_tx)
        pout = sum(int(x["len_out"]) for x in up_tx)
        r["up_payload_bytes"], r["up_wire_bytes"] = pin, pout
        r["up_overhead_per_pkt_B"] = (pout - pin) / len(up_tx) if up_tx else None
        r["up_overhead_ratio"] = (pout - pin) / pin if pin else None
        if up_tx:
            dur = (int(up_tx[-1]["t_in_ns"]) - int(up_tx[0]["t_in_ns"])) / 1e9
            r["up_goodput_kbps"] = sum(int(x["len_in"]) for x, l in zip(up_tx, lat_up) if l is not None) * 8 / 1e3 / dur
            r["duration_s"] = dur
        ok = [h for h in uhs if h["result"] == "ok"]
        r["hs_total"], r["hs_ok"] = len(uhs), len(ok)
        r["hs_first_ms"] = float(ok[0]["ms_confirmed"]) if ok else None
        r["hs_rekey_mean_ms"] = float(np.mean([float(h["ms_confirmed"]) for h in ok[1:]])) if len(ok) > 1 else None
        r["hs_rekey_max_ms"] = float(np.max([float(h["ms_confirmed"]) for h in ok[1:]])) if len(ok) > 1 else None
        for k in ("auth_fail", "replay_rejected", "drop_nosession", "hs_discarded"):
            r["uav_" + k] = int(ust.get(k, 0) or 0)
        # key-mismatch recovery (fault injection): injection -> GCS auth-failure hint -> new session
        ev = read_csv(os.path.join(fd, f"uav{i}_ev.csv"))
        inj = [int(e["t_ns"]) for e in ev if e["event"] == "inject_keymismatch"]
        if inj:
            t0 = inj[0]
            hint = [int(e["t_ns"]) for e in ev if e["event"] == "hint_authfail" and int(e["t_ns"]) >= t0]
            est = [int(e["t_ns"]) for e in ev if e["event"] == "established" and int(e["t_ns"]) >= t0]
            r["km_detect_ms"] = (hint[0] - t0) / 1e6 if hint else None
            r["km_recover_ms"] = (est[0] - t0) / 1e6 if est else None
            r["km_recovered_by"] = ("hint" if hint and est and hint[0] <= est[0] else "scheduled_rekey") if est else "no"
            # uplink datagrams sent between injection and recovery that the GCS could not deliver
            t1 = est[0] if est else 1 << 62
            r["km_up_lost_pkts"] = sum(1 for x, l in zip(up_tx, lat_up) if t0 <= int(x["t_in_ns"]) < t1 and l is None)
        r["uav_cpu_s"] = float(ust.get("utime_s", 0) or 0) + float(ust.get("stime_s", 0) or 0)
        r["uav_maxrss_kb"] = int(ust.get("maxrss_kb", 0) or 0)
        a = app.get(str(i), {})
        for k in ("app_loss_rate", "seq_gaps", "max_hb_gap_ms", "hb_gaps_over_1s", "hb_gaps_over_3s",
                  "mission_complete", "flight_s", "unexpected_mode", "timesync_sent", "timesync_rx", "arm_ack_ms",
                  "start_ack_ms", "mission_upload_s", "first_hb_s", "foreign_cmd_acks"):
            r["app_" + k] = a.get(k)
        r["app_modes"] = "|".join(m for _, m in a.get("mode_changes", []))
        rtt = [float(x["rtt_ms"]) for x in read_csv(os.path.join(fd, f"app_uav{i}_rtt.csv"))]
        if rtt:
            r["cmd_rtt_mean_ms"] = float(np.mean(rtt))
            r["cmd_rtt_p95_ms"] = float(np.percentile(rtt, 95))
            r["cmd_rtt_p99_ms"] = float(np.percentile(rtt, 99))
            r["cmd_rtt_max_ms"] = float(np.max(rtt))
            r["cmd_rtt_n"] = len(rtt)
        link = [x for x in read_csv(os.path.join(fd, "link.csv")) if x["uav"] == str(i)]
        if link:
            r["max_dist_m"] = max(float(x["dist_m"]) for x in link)
            r["mean_per"] = float(np.mean([float(x["per"]) for x in link]))
        if i == 0 and atk:
            for k, v in atk.items():
                if not isinstance(v, dict):
                    r["atk_" + k] = v
            r["atk_eavesdropped_types"] = len(atk.get("eavesdropped_by_type", {}))
        rows.append(r)
        step = max(1, len(lat_up) // 2000)
        samples += [(r["flight"], meta["cfg"], i, "up", x) for x in lat_up[::step] if x is not None]
        samples += [(r["flight"], meta["cfg"], i, "down", x) for x in lat_dn[::max(1, len(lat_dn) // 2000)]
                    if x is not None]
    for r in rows:
        r["gcs_cpu_s"] = float(gst.get("utime_s", 0) or 0) + float(gst.get("stime_s", 0) or 0)
        r["gcs_auth_fail"] = int(gst.get("auth_fail", 0) or 0)
        r["gcs_replay_rejected"] = int(gst.get("replay_rejected", 0) or 0)
        r["gcs_hs_discarded"] = int(gst.get("hs_discarded", 0) or 0)
    return rows, samples


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "results/e5")
    allr, alls = [], []
    for fd in sorted(glob.glob(os.path.join(root, "*/done.json"))):
        r, s = flight_metrics(os.path.dirname(fd))
        allr += r
        alls += s
    if not allr:
        print("no flights")
        return
    keys = []
    for r in allr:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(os.path.join(root, "e5_flights.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(allr)
    with gzip.open(os.path.join(root, "e5_latency_samples.csv.gz"), "wt") as f:
        w = csv.writer(f)
        w.writerow(["flight", "cfg", "uav", "dir", "lat_ms"])
        w.writerows(alls)
    print(f"{len(allr)} flight-UAV rows -> {root}/e5_flights.csv")


if __name__ == "__main__":
    main()
