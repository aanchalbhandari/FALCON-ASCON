"""fleet.py - headless Gazebo Harmonic world + N PX4 SITL (gz_x500) vehicles, standalone mode.

Each vehicle i gets an extra MAVLink instance (normal mode, rate-limited like a telemetry radio) that
talks to its pqlink UAV bridge on localhost:

    PX4_i  udp:127.0.0.1:(MAV_BASE+i)  <-->  pqlink uav i  bound 127.0.0.1:(MAV_BASE+100+i)

PX4's own default GCS/offboard instances stay on their usual localhost ports and are unused.
Logging is disabled (SDLOG_MODE=-1) so no ulog files are written.
"""
import os
import shutil
import signal
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
PX4_ROOT = os.environ.get("PX4_ROOT", os.path.expanduser("~/environment/src/PX4-Autopilot"))
PX4_BUILD = os.path.join(PX4_ROOT, "build/px4_sitl_default")


def px4_env(extra=None):
    e = dict(os.environ)
    e.update({
        "PX4_GZ_MODELS": os.path.join(PX4_ROOT, "Tools/simulation/gz/models"),
        "PX4_GZ_WORLDS": os.path.join(PROJ, "worlds"),
        "PX4_GZ_PLUGINS": os.path.join(PX4_BUILD, "src/modules/simulation/gz_plugins"),
        "PX4_GZ_SERVER_CONFIG": os.path.join(PX4_ROOT, "src/modules/simulation/gz_bridge/server.config"),
        "GZ_IP": "127.0.0.1",
    })
    e["GZ_SIM_RESOURCE_PATH"] = ":".join([os.path.join(PROJ, "models"), e["PX4_GZ_MODELS"], e["PX4_GZ_WORLDS"]])
    e["GZ_SIM_SYSTEM_PLUGIN_PATH"] = e["PX4_GZ_PLUGINS"]
    e["GZ_SIM_SERVER_CONFIG_PATH"] = e["PX4_GZ_SERVER_CONFIG"]
    if extra:
        e.update(extra)
    return e


# Parameters applied to every vehicle through PX4_PARAM_* environment overrides
DEFAULT_PARAMS = {
    "SDLOG_MODE": -1,        # no flight logs on disk
    "COM_RC_IN_MODE": 4,     # no RC: GCS/mission only
    "NAV_RCL_ACT": 0,        # no RC-loss failsafe (no RC in this setup)
    "NAV_DLL_ACT": 2,        # data-link loss -> Return (operational consequence of link outages)
    "COM_DL_LOSS_T": 5,      # s without GCS heartbeat before the data-link failsafe
    "MPC_XY_CRUISE": 10,     # m/s mission cruise speed
    "MIS_TAKEOFF_ALT": 40,
    "RTL_RETURN_ALT": 40,
    "COM_DISARM_LAND": 2,
}


class Fleet:
    def __init__(self, n, run_dir, world="uavgcs", partition=None, mav_base=19000, mav_rate=12000, params=None,
                 spacing=6.0, cpus=None, inst0=0):
        self.n, self.run_dir, self.world = n, os.path.abspath(run_dir), world
        self.partition = partition or f"pqake{os.getpid()}"
        self.mav_base, self.mav_rate = mav_base, mav_rate
        self.params = dict(DEFAULT_PARAMS, **(params or {}))
        self.spacing = spacing
        self.cpus = cpus
        self.inst0 = inst0  # PX4 instance offset: lets several fleets run side by side (ports, sysids)
        self.procs = []
        os.makedirs(self.run_dir, exist_ok=True)

    def _env(self, extra=None):
        e = px4_env(extra)
        e["GZ_PARTITION"] = self.partition
        return e

    def _ts(self, argv):
        return (["taskset", "-c", self.cpus] if self.cpus else []) + argv

    def start(self, timeout=120):
        world_file = os.path.join(PROJ, "worlds", f"{self.world}.sdf")
        self.gz_log = open(os.path.join(self.run_dir, "gz.log"), "w")
        self.gz = subprocess.Popen(self._ts(["gz", "sim", "-s", "-r", "--headless-rendering", world_file]),
                                   env=self._env(), stdout=self.gz_log, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs.append(self.gz)
        self.px = []
        for i in range(self.n):
            wd = os.path.join(self.run_dir, f"px4_{i}")
            if os.path.exists(wd):
                shutil.rmtree(wd)
            os.makedirs(wd)
            extra = {"PX4_GZ_STANDALONE": "1", "PX4_GZ_WORLD": self.world, "PX4_SIM_MODEL": "gz_x500",
                     "PX4_GZ_MODEL_POSE": f"{i * self.spacing},0,0.2,0,0,0"}
            extra.update({f"PX4_PARAM_{k}": str(v) for k, v in self.params.items()})
            log = open(os.path.join(self.run_dir, f"px4_{i}.log"), "w")
            p = subprocess.Popen(self._ts([os.path.join(PX4_BUILD, "bin/px4"), "-d", "-i", str(self.inst0 + i), "-w", wd,
                                           os.path.join(PX4_BUILD, "etc")]),
                                 env=self._env(extra), cwd=wd, stdout=log, stderr=subprocess.STDOUT,
                                 start_new_session=True)
            self.px.append((p, log))
            self.procs.append(p)
            time.sleep(1.0)  # stagger spawns (gz create service)
        t0 = time.time()
        for i in range(self.n):
            logf = os.path.join(self.run_dir, f"px4_{i}.log")
            while "Startup script returned successfully" not in open(logf).read():
                if time.time() - t0 > timeout:
                    raise RuntimeError(f"PX4 instance {i} did not start; see {logf}")
                if self.px[i][0].poll() is not None:
                    raise RuntimeError(f"PX4 instance {i} exited; see {logf}")
                time.sleep(0.5)
        for i in range(self.n):
            k = self.inst0 + i
            self.px4_cmd(i, ["mavlink", "start", "-u", str(self.mav_base + k), "-o", str(self.mav_base + 100 + k),
                             "-t", "127.0.0.1", "-r", str(self.mav_rate)])  # default mode = Normal
        return self

    def px4_cmd(self, i, argv):
        exe = os.path.join(PX4_BUILD, "bin", "px4-" + argv[0])
        r = subprocess.run([exe, "--instance", str(self.inst0 + i)] + argv[1:], env=self._env(), capture_output=True, text=True,
                           timeout=20)
        return r.returncode, r.stdout + r.stderr

    def stop(self):
        for p in reversed(self.procs):
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        t = time.time() + 10
        for p in self.procs:
            try:
                p.wait(timeout=max(0.1, t - time.time()))
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
        # drop per-run PX4 working state (dataman, params) - keeps disk usage flat
        for i in range(self.n):
            shutil.rmtree(os.path.join(self.run_dir, f"px4_{i}"), ignore_errors=True)

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()
