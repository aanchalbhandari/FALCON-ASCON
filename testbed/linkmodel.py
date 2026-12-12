"""linkmodel.py - drive each UAV's emulated radio link from Gazebo ground-truth positions.

Subscribes to /world/<world>/pose/info (gz-transport, Pose_V), computes the 3-D distance between each
vehicle (model `x500_<i>`) and the GCS antenna, maps it to a packet error rate and applies it with
`tc qdisc change` (testbed.netemu.LinkCtl) on both directions of that UAV's link.

The distance -> PER mapping is a *synthetic stress model*, not a validated radio channel:
    PER(d) = max(PER_FLOOR, 1 / (1 + exp(-(d - D50) / S)))
with D50 = 1500 m (50 % PER) and S = 272 m, giving ~1.2 % at 300 m, ~5 % at 700 m. It is chosen so
that a ~0.5-0.7 km mission sweeps a loss range typical of long-range telemetry links; the exact
numbers are parameters of the experiment and reported with the results.
"""
import csv
import math
import os
import threading
import time

PER_FLOOR = 0.001
D50, S = 1500.0, 272.0
GCS_ANTENNA = (-5.0, -8.0, 10.4)  # mast top in the uavgcs world (gcs_station pose + mast)


def per_of(d):
    return max(PER_FLOOR, 1.0 / (1.0 + math.exp(-(d - D50) / S)))


class GzLinkModel(threading.Thread):
    def __init__(self, linkctl, n_uav, world, partition, log_path, base=None, period=0.5, inst0=0):
        super().__init__(daemon=True)
        self.ctl, self.n, self.world, self.period = linkctl, n_uav, world, period
        self.base = base or dict(delay_ms=5.0, jitter_ms=1.0, rate_kbit=500)
        self.pos = {}
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.log = open(log_path, "w", newline="")
        self.w = csv.writer(self.log)
        self.w.writerow(["t_ns", "uav", "x", "y", "z", "dist_m", "per"])
        os.environ["GZ_PARTITION"] = partition
        os.environ.setdefault("GZ_IP", "127.0.0.1")
        from gz.msgs10.pose_v_pb2 import Pose_V
        from gz.transport13 import Node
        self.node = Node()
        self.names = {f"x500_{inst0 + i}": i for i in range(n_uav)}
        ok = self.node.subscribe(Pose_V, f"/world/{world}/pose/info", self._cb)
        if not ok:
            raise RuntimeError("gz pose subscription failed")
        self.last_per = [None] * n_uav

    def _cb(self, msg):
        with self.lock:
            for p in msg.pose:
                i = self.names.get(p.name)
                if i is not None:
                    self.pos[i] = (p.position.x, p.position.y, p.position.z)

    def run(self):
        while not self.stop_ev.is_set():
            t = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            with self.lock:
                pos = dict(self.pos)
            for i in range(self.n):
                if i not in pos:
                    continue
                x, y, z = pos[i]
                d = math.dist((x, y, z), GCS_ANTENNA)
                per = per_of(d)
                if self.last_per[i] is None or abs(per - self.last_per[i]) > 0.0005:
                    self.ctl.change(i, loss_pct=per * 100, **self.base)
                    self.last_per[i] = per
                self.w.writerow([t, i, round(x, 2), round(y, 2), round(z, 2), round(d, 2), round(per, 5)])
            self.log.flush()
            self.stop_ev.wait(self.period)

    def stop(self):
        self.stop_ev.set()
        self.join(timeout=2)
        self.log.close()
