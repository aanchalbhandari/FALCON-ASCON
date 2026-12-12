"""netemu.py - unprivileged link emulation with Linux network namespaces + netem.

Topology (no root needed; uses an unprivileged user namespace):

    [root ns]  PX4 / Gazebo / GCS app  <-- local UDP sockets -->  pqlink processes
    [GCS ns]   gcs side of every veth: g<i> 10.0.<i>.1/24        (pqlink gcs joins this ns)
    [UAV ns i] u<i> 10.0.<i>.2/24                                (pqlink uav i joins this ns)

Each UAV i has its own veth pair, so every UAV has an independent radio link whose delay, jitter,
loss (Bernoulli or Gilbert-Elliott), rate and MTU are set with netem on BOTH ends (symmetric
link; one-way delay = `delay_ms`). With shared=True all UAVs live in one UAV namespace behind a
single veth, which models one shared radio channel (a common bottleneck) for scalability runs.
"""
import os
import subprocess
import time


def _wait_ns_change(pid, kind, ref, also=None):
    """Wait until the process' namespace differs from `ref` (and from `also`, e.g. the namespace the
    launcher itself starts in, so a not-yet-switched nsenter/unshare is not mistaken for done)."""
    for _ in range(500):
        try:
            cur = os.readlink(f"/proc/{pid}/ns/{kind}")
            if cur != ref and cur != also:
                return
        except FileNotFoundError:
            pass
        time.sleep(0.01)
    raise RuntimeError(f"namespace {kind} of {pid} not created")


class NetEmu:
    def __init__(self, n_uav, shared=False):
        self.n = n_uav
        self.shared = shared
        my_user = os.readlink("/proc/self/ns/user")
        my_net = os.readlink("/proc/self/ns/net")
        q = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.holder = subprocess.Popen(["unshare", "-Urn", "--", "sleep", "infinity"], **q)
        self.children = []
        try:
            self._setup(q, my_user, my_net)
        except BaseException:
            self.close()
            raise

    def _setup(self, q, my_user, my_net):
        self.H = self.holder.pid
        _wait_ns_change(self.H, "user", my_user)
        _wait_ns_change(self.H, "net", my_net)
        self.userns = f"/proc/{self.H}/ns/user"
        self.gcs_netns = f"/proc/{self.H}/ns/net"
        self.sh(self.H, "ip link set lo up")
        n_links = 1 if self.shared else self.n
        h_net = os.readlink(self.gcs_netns)
        for i in range(n_links):
            c = subprocess.Popen(["nsenter", "-t", str(self.H), "-U", "-n", "--preserve-credentials",
                                  "unshare", "-n", "--", "sleep", "infinity"], **q)
            _wait_ns_change(c.pid, "net", h_net, also=my_net)
            self.children.append(c)
            self.sh(self.H, f"ip link add g{i} type veth peer name u{i} netns {c.pid}")
            self.sh(self.H, f"ip addr add 10.0.{i}.1/24 dev g{i}")
            self.sh(self.H, f"ip link set g{i} up")
            self.sh(c.pid, "ip link set lo up")
            self.sh(c.pid, f"ip addr add 10.0.{i}.2/24 dev u{i}")
            self.sh(c.pid, f"ip link set u{i} up")
            # permanent neighbour entries: no ARP exchange (and no ARP loss) inside measurements
            mac_g = self.sh(self.H, f"ip -br link show g{i}").split()[2]
            mac_u = self.sh(c.pid, f"ip -br link show u{i}").split()[2]
            self.sh(self.H, f"ip neigh replace 10.0.{i}.2 lladdr {mac_u} dev g{i} nud permanent")
            self.sh(c.pid, f"ip neigh replace 10.0.{i}.1 lladdr {mac_g} dev u{i} nud permanent")

    # ---------------------------------------------------------------- helpers
    def sh(self, pid, cmd, check=True):
        r = subprocess.run(["nsenter", "-t", str(pid), "-U", "-n", "--preserve-credentials", "sh", "-c", cmd],
                           capture_output=True, text=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"[{pid}] {cmd}: {r.stderr.strip()}")
        return r.stdout

    def link_index(self, uav):
        return 0 if self.shared else uav

    def uav_netns(self, uav):
        return f"/proc/{self.children[self.link_index(uav)].pid}/ns/net"

    def uav_ip(self, uav):
        return f"10.0.{self.link_index(uav)}.2"

    def gcs_ip(self, uav):
        return f"10.0.{self.link_index(uav)}.1"

    @staticmethod
    def netem_args(delay_ms=0.0, jitter_ms=0.0, loss_pct=0.0, rate_kbit=0, limit=1000, burst=None):
        a = f"netem limit {limit}"
        if delay_ms > 0 or jitter_ms > 0:
            a += f" delay {delay_ms:.3f}ms"
            if jitter_ms > 0:
                a += f" {jitter_ms:.3f}ms distribution normal"
        if burst:  # Gilbert-Elliott: (p, r) = (P(good->bad), P(bad->good)) in percent, loss only in bad state
            p, r = burst
            a += f" loss gemodel {p:.4f}% {r:.4f}%"
        elif loss_pct > 0:
            a += f" loss random {loss_pct:.4f}%"
        if rate_kbit and rate_kbit > 0:
            a += f" rate {rate_kbit}kbit"
        return a

    def set_link(self, uav, mtu=None, **kw):
        """Apply identical netem parameters to both directions of the UAV's link."""
        i = self.link_index(uav)
        args = self.netem_args(**kw)
        self.sh(self.H, f"tc qdisc replace dev g{i} root {args}")
        self.sh(self.children[i].pid, f"tc qdisc replace dev u{i} root {args}")
        if mtu:
            self.sh(self.H, f"ip link set dev g{i} mtu {mtu}")
            self.sh(self.children[i].pid, f"ip link set dev u{i} mtu {mtu}")

    def run_in(self, uav_or_gcs, argv, **popen_kw):
        """Run a command inside the GCS namespace (uav_or_gcs='gcs') or a UAV namespace."""
        pid = self.H if uav_or_gcs == "gcs" else self.children[self.link_index(uav_or_gcs)].pid
        return subprocess.Popen(["nsenter", "-t", str(pid), "-U", "-n", "--preserve-credentials"] + argv,
                                **popen_kw)

    def close(self):
        for c in self.children:
            c.kill()
        self.holder.kill()
        for p in self.children + [self.holder]:
            try:
                p.wait(timeout=2)
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class LinkCtl:
    """Persistent shells inside the namespaces for fast, repeated `tc qdisc change` (in-flight link
    adaptation driven by Gazebo positions)."""

    def __init__(self, emu):
        self.emu = emu
        self.shells = {}
        for i in range(len(emu.children)):
            for side, pid in (("g", emu.H), ("u", emu.children[i].pid)):
                if (side, pid) in self.shells:
                    continue
                self.shells[(side, i)] = subprocess.Popen(
                    ["nsenter", "-t", str(pid), "-U", "-n", "--preserve-credentials", "sh"],
                    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)

    def change(self, uav, **kw):
        i = self.emu.link_index(uav)
        args = NetEmu.netem_args(**kw)
        for side in ("g", "u"):
            sh = self.shells[(side, i)]
            sh.stdin.write(f"tc qdisc change dev {side}{i} root {args}\n")
            sh.stdin.flush()

    def close(self):
        for sh in self.shells.values():
            try:
                sh.stdin.close()
                sh.kill()
            except Exception:
                pass
