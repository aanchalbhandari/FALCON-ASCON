#!/usr/bin/env python3
"""gcs_app.py - ground-control application for the Gazebo/PX4 flight experiments (E5).

One thread per UAV talks MAVLink 2 to that vehicle through the GCS-side pqlink bridge:
    app  udpin 127.0.0.1:(BASE+100+i)   <->   pqlink gcs app port 127.0.0.1:(BASE+i)

Per UAV it: sends a 1 Hz GCS HEARTBEAT, uploads a mission (MISSION_ITEM_INT protocol), arms, starts the
mission, probes command round-trip time with TIMESYNC at 2 Hz, timestamps every received message
(CLOCK_MONOTONIC), detects MAVLink sequence gaps (application-level loss), records flight-mode changes
(hijack detection) and STATUSTEXT, and ends when the vehicle has landed and disarmed after the mission.

Outputs <out>_uav<i>_rtt.csv, <out>_uav<i>_events.csv and <out>_summary.json.
"""
import argparse
import csv
import json
import math
import os
import threading
import time

os.environ.setdefault("MAVLINK20", "1")
from pymavlink import mavutil  # noqa: E402

mav = mavutil.mavlink
PX4_MAIN = {1: "MANUAL", 2: "ALTCTL", 3: "POSCTL", 4: "AUTO", 5: "ACRO", 6: "OFFBOARD", 7: "STAB", 8: "RATTITUDE"}
PX4_AUTO_SUB = {1: "READY", 2: "TAKEOFF", 3: "LOITER", 4: "MISSION", 5: "RTL", 6: "LAND", 8: "FOLLOW", 9: "PRECLAND"}
LAT0, LON0 = 47.397971057728974, 8.546163739800146  # world origin (spherical_coordinates of the world)


def mono():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def mode_name(custom_mode):
    main = (custom_mode >> 16) & 0xFF
    sub = (custom_mode >> 24) & 0xFF
    n = PX4_MAIN.get(main, str(main))
    return n + ("." + PX4_AUTO_SUB.get(sub, str(sub)) if main == 4 else "")


def enu_to_ll(e, n):
    lat = LAT0 + (n / 6378137.0) * 180 / math.pi
    lon = LON0 + (e / (6378137.0 * math.cos(math.radians(LAT0)))) * 180 / math.pi
    return int(lat * 1e7), int(lon * 1e7)


def mission_for(i, n, radius, alt):
    """Closed loop rotated per vehicle: out to `radius`, around, back; RTL as the last item."""
    rot = 2 * math.pi * i / max(n, 1)
    pts = [(0.5, 0.0), (1.0, 0.5), (0.5, 1.0), (0.0, 0.5)]
    wps = []
    for (a, b) in pts:
        x, y = a * radius, b * radius
        e = x * math.cos(rot) - y * math.sin(rot) + i * 6.0
        nn = x * math.sin(rot) + y * math.cos(rot)
        wps.append((e, nn))
    return wps, alt


class UavLink(threading.Thread):
    def __init__(self, i, n, a):
        super().__init__(daemon=True)
        self.i, self.n, self.a = i, n, a
        self.sysid = a.sysid_base + i  # PX4 SITL: MAV_SYS_ID = instance + 1
        self.conn = mavutil.mavlink_connection(f"udpin:127.0.0.1:{a.base + 100 + i}", source_system=255,
                                               source_component=190, dialect="common")
        self.stop = threading.Event()
        self.rtt_f = open(f"{a.out}_uav{i}_rtt.csv", "w", newline="")
        self.rtt_w = csv.writer(self.rtt_f)
        self.rtt_w.writerow(["t_ns", "rtt_ms"])
        self.ev_f = open(f"{a.out}_uav{i}_events.csv", "w", newline="")
        self.ev_w = csv.writer(self.ev_f)
        self.ev_w.writerow(["t_ns", "event", "detail"])
        self.lock = threading.Lock()
        self.s = dict(rx_msgs=0, rx_by_type={}, seq_gaps=0, seq_expected=0, hb_rx=0, max_hb_gap_ms=0.0,
                      hb_gaps_over_1s=0, hb_gaps_over_3s=0, mode_changes=[], statustext=[], armed=False,
                      ever_armed=False, mission_uploaded=False, mission_upload_s=None, arm_ack_ms=None,
                      start_ack_ms=None, reached=[], landed_disarmed=False, t_takeoff=None, t_end=None,
                      timesync_sent=0, timesync_rx=0, unexpected_mode=0, cmd_acks=[], first_hb_s=None)
        self.last_hb = None
        self.last_seq = None
        self.mode = None
        self.pending_ack = {}
        self.ts_pending = {}

    def ev(self, e, d=""):
        with self.lock:
            self.ev_w.writerow([mono(), e, d])
            self.ev_f.flush()

    # ------------------------------------------------------------ receive path
    def on_msg(self, m, t):
        s = self.s
        if m.get_srcSystem() != self.sysid:
            return
        s["rx_msgs"] += 1
        tp = m.get_type()
        s["rx_by_type"][tp] = s["rx_by_type"].get(tp, 0) + 1
        seq = m.get_seq()
        if m.get_srcComponent() == 1:
            if self.last_seq is not None:
                gap = (seq - self.last_seq - 1) & 0xFF
                if gap < 128:  # ignore reordering/duplicates
                    s["seq_gaps"] += gap
                    s["seq_expected"] += gap + 1
            else:
                s["seq_expected"] += 1
            self.last_seq = seq
        if tp == "HEARTBEAT" and m.get_srcComponent() == 1:
            s["hb_rx"] += 1
            if self.last_hb is not None:
                g = (t - self.last_hb) / 1e6
                s["max_hb_gap_ms"] = max(s["max_hb_gap_ms"], g)
                s["hb_gaps_over_1s"] += g > 1500  # nominal 1 Hz: a missed heartbeat
                s["hb_gaps_over_3s"] += g > 3000
            self.last_hb = t
            armed = bool(m.base_mode & mav.MAV_MODE_FLAG_SAFETY_ARMED)
            if armed and not s["armed"]:
                self.ev("armed")
                s["ever_armed"] = True
            if not armed and s["armed"]:
                self.ev("disarmed")
                if s["ever_armed"] and s["reached"]:
                    s["landed_disarmed"] = True
                    s["t_end"] = t
            s["armed"] = armed
            md = mode_name(m.custom_mode)
            if md != self.mode:
                self.ev("mode", md)
                s["mode_changes"].append((t, md))
                # hijack detection: once the mission runs, only mission/take-off/loiter modes are expected
                # until the last waypoint (item 4) is reached; RTL/LAND before that = not commanded by us
                if self.expected_modes is not None and s["armed"] and md not in self.expected_modes and \
                        len([k for k in s["reached"] if k >= 4]) == 0:
                    s["unexpected_mode"] += 1
                    self.ev("unexpected_mode", md)
                self.mode = md
        elif tp == "TIMESYNC":
            if m.tc1 != 0 and m.ts1 in self.ts_pending:
                t0 = self.ts_pending.pop(m.ts1)
                with self.lock:
                    self.rtt_w.writerow([t, (t - t0) / 1e6])
                s["timesync_rx"] += 1
        elif tp == "COMMAND_ACK":
            t0 = self.pending_ack.pop(m.command, None)
            rtt = (t - t0) / 1e6 if t0 else None
            if t0 is None:  # ACK for a command this GCS never sent: someone else commanded the vehicle
                s["foreign_cmd_acks"] = s.get("foreign_cmd_acks", 0) + 1
            s["cmd_acks"].append((m.command, m.result, rtt))
            self.ev("cmd_ack", f"{m.command}:{m.result}:{rtt}")
        elif tp == "MISSION_ITEM_REACHED":
            if m.seq not in s["reached"]:
                s["reached"].append(m.seq)
                self.ev("reached", m.seq)
        elif tp == "STATUSTEXT":
            txt = m.text if isinstance(m.text, str) else m.text.decode(errors="ignore")
            s["statustext"].append((t, m.severity, txt))
            self.ev("statustext", txt.replace(",", ";"))

    def recv(self, types=None, timeout=1.0):
        """Receive until a message of `types` arrives (all messages are processed)."""
        end = time.time() + timeout
        while time.time() < end and not self.stop.is_set():
            m = self.conn.recv_match(blocking=True, timeout=min(0.2, max(0.01, end - time.time())))
            if m is None:
                continue
            t = mono()
            if m.get_type() == "BAD_DATA":
                continue
            self.on_msg(m, t)
            if types is None or m.get_type() in types:
                return m
        return None

    # ------------------------------------------------------------ periodic send
    def sender(self):
        nxt_hb = nxt_ts = time.time()
        while not self.stop.is_set():
            now = time.time()
            if now >= nxt_hb:
                self.conn.mav.heartbeat_send(mav.MAV_TYPE_GCS, mav.MAV_AUTOPILOT_INVALID, 0, 0, mav.MAV_STATE_ACTIVE)
                nxt_hb += 1.0
            if now >= nxt_ts and self.started_ts:
                ts = mono()
                self.ts_pending[ts] = ts
                self.conn.mav.timesync_send(0, ts)
                self.s["timesync_sent"] += 1
                nxt_ts += 1.0 / self.a.ts_hz
                if len(self.ts_pending) > 200:  # forget probes lost long ago
                    for k in sorted(self.ts_pending)[:100]:
                        self.ts_pending.pop(k, None)
            time.sleep(0.01)

    def command(self, cmd, p=(0, 0, 0, 0, 0, 0, 0), tries=30, wait=1.0):
        for k in range(tries):
            self.pending_ack[cmd] = mono()
            self.conn.mav.command_long_send(self.sysid, 1, cmd, k, *p)
            m = self.recv(("COMMAND_ACK",), timeout=wait)
            while m is not None and m.command != cmd:
                m = self.recv(("COMMAND_ACK",), timeout=wait)
            if m is not None and m.result == mav.MAV_RESULT_ACCEPTED:
                return True
            time.sleep(wait if m is not None else 0)
        return False

    def upload_mission(self, wps, alt):
        pad_e = self.i * 6.0  # take-off straight up from the vehicle's own pad
        items = [(mav.MAV_CMD_NAV_TAKEOFF, pad_e, 0.0, alt)]
        items += [(mav.MAV_CMD_NAV_WAYPOINT, e, n, alt) for e, n in wps]
        items += [(mav.MAV_CMD_NAV_RETURN_TO_LAUNCH, 0, 0, 0)]
        t0 = time.time()
        for attempt in range(10):
            self.conn.mav.mission_count_send(self.sysid, 1, len(items), mav.MAV_MISSION_TYPE_MISSION)
            done = False
            while not done:
                m = self.recv(("MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK"), timeout=3.0)
                if m is None:
                    break
                if m.get_type() == "MISSION_ACK":
                    if m.type == mav.MAV_MISSION_ACCEPTED:
                        self.s["mission_uploaded"] = True
                        self.s["mission_upload_s"] = time.time() - t0
                        self.ev("mission_uploaded", f"{len(items)} items, attempt {attempt}")
                        return True
                    break
                k = m.seq
                cmd, e, n, z = items[k]
                if cmd == mav.MAV_CMD_NAV_RETURN_TO_LAUNCH:  # no position: PX4 requires MAV_FRAME_MISSION
                    frame, lat, lon = mav.MAV_FRAME_MISSION, 0, 0
                else:
                    frame = mav.MAV_FRAME_GLOBAL_RELATIVE_ALT_INT
                    lat, lon = enu_to_ll(e + self.home_e, n + self.home_n)
                self.conn.mav.mission_item_int_send(self.sysid, 1, k, frame, cmd, 0, 1, 0, 0, 0, float("nan"),
                                                    lat, lon, z, mav.MAV_MISSION_TYPE_MISSION)
        return False

    def run(self):
        a = self.a
        self.started_ts = False
        self.expected_modes = None
        threading.Thread(target=self.sender, daemon=True).start()
        t0 = time.time()
        # wait for the vehicle (first heartbeat through the secure link)
        while self.recv(("HEARTBEAT",), timeout=1.0) is None or self.last_hb is None:
            if time.time() - t0 > a.connect_timeout or self.stop.is_set():
                self.ev("no_vehicle")
                return
        self.s["first_hb_s"] = time.time() - t0
        self.ev("vehicle_seen")
        self.started_ts = True
        self.home_e, self.home_n = 0.0, 0.0  # waypoints are given in the world ENU frame
        wps, alt = mission_for(self.i, self.n, a.radius, a.alt)
        if not self.upload_mission(wps, alt):
            self.ev("mission_upload_failed")
        # wait for preflight checks (EKF) then arm and start the mission
        t_arm = time.time()
        ok = False
        while time.time() - t_arm < a.arm_timeout and not self.stop.is_set():
            ts = mono()
            if self.command(mav.MAV_CMD_COMPONENT_ARM_DISARM, (1, 0, 0, 0, 0, 0, 0), tries=1, wait=1.0):
                self.s["arm_ack_ms"] = (mono() - ts) / 1e6
                ok = True
                break
            self.recv(None, timeout=1.0)
        if not ok:
            self.ev("arm_failed")
        else:
            ts = mono()
            if self.command(mav.MAV_CMD_MISSION_START, (0, 0, 0, 0, 0, 0, 0), tries=10, wait=1.0):
                self.s["start_ack_ms"] = (mono() - ts) / 1e6
                self.s["t_takeoff"] = mono()
                self.expected_modes = {"AUTO.MISSION", "AUTO.TAKEOFF", "AUTO.LOITER", "AUTO.READY"}
                self.ev("mission_started")
        end = time.time() + a.max_flight_s
        while time.time() < end and not self.stop.is_set() and not self.s["landed_disarmed"]:
            self.recv(None, timeout=0.5)
        # keep logging briefly after landing
        tail = time.time() + 2
        while time.time() < tail:
            self.recv(None, timeout=0.2)
        self.stop.set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-uav", type=int, default=1)
    ap.add_argument("--base", type=int, default=20000, help="pqlink gcs --local-base")
    ap.add_argument("--out", required=True)
    ap.add_argument("--radius", type=float, default=500)
    ap.add_argument("--alt", type=float, default=40)
    ap.add_argument("--ts-hz", type=float, default=2.0)
    ap.add_argument("--connect-timeout", type=float, default=90)
    ap.add_argument("--arm-timeout", type=float, default=120)
    ap.add_argument("--max-flight-s", type=float, default=600)
    ap.add_argument("--sysid-base", type=int, default=1, help="MAV_SYS_ID of vehicle 0 (PX4 instance + 1)")
    ap.add_argument("--pad-offset", type=float, default=0.0, help="unused; pads are i*6 m in the world")
    a = ap.parse_args()
    links = [UavLink(i, a.n_uav, a) for i in range(a.n_uav)]
    for l in links:
        l.start()
    for l in links:
        l.join()
    out = {}
    for l in links:
        s = l.s
        s["rx_by_type"] = dict(sorted(s["rx_by_type"].items(), key=lambda kv: -kv[1])[:25])
        s["app_loss_rate"] = s["seq_gaps"] / s["seq_expected"] if s["seq_expected"] else None
        s["mission_complete"] = bool(s["landed_disarmed"] and len(s["reached"]) >= 4)
        s["flight_s"] = (s["t_end"] - s["t_takeoff"]) / 1e9 if s["t_end"] and s["t_takeoff"] else None
        out[l.i] = s
        l.rtt_f.close()
        l.ev_f.close()
    json.dump(out, open(f"{a.out}_summary.json", "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
