"""Run the ns-3 experiment campaign in parallel. Each job appends rows to results/sim/<exp>.csv.

E1 distance   : single UAV, 802.11n, distance sweep 50-800 m
E2 swarm      : N UAVs (1-50) handshaking concurrently with one GCS, then 5 s telemetry @10 Hz
E3 narrowband : SiK-class point-to-point telemetry radio, MTU 256, rate x packet-error-rate sweep
E4 multihop   : chain of relay UAVs (1-5 hops), AODV and OLSR
E5 mobility   : Gauss-Markov 3-D mobility, mean speed 0-30 m/s, then 10 s telemetry @10 Hz
"""
import itertools, os, subprocess, sys, tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed

ROOT = "/home/yatin/Desktop/CODE2NN"
SIM = f"{ROOT}/third_party/ns-3/build/scratch/pqake/ns3.49-pqake-sim-optimized"
COSTS = f"{ROOT}/sim/costs.csv"
OUT = f"{ROOT}/results/sim"
ENV = dict(os.environ, LD_LIBRARY_PATH=f"{ROOT}/third_party/ns-3/build/lib:{ROOT}/third_party/install/lib")

HOST_SUITES = [("P-512", "full"), ("P-512", "cached"), ("P-512", "ephemeral"), ("P-1024", "full"),
               ("D-44", "full"), ("D-44-AES", "full"), ("C-X25519", "full")]
M4_SUITES = [("P-512", "full"), ("P-512", "cached"), ("P-512", "ephemeral"), ("P-1024", "full"), ("D-44", "full")]
MSG_BYTES = {"P-512": 7725, "P-1024": 15104, "D-44": 15610, "D-44-AES": 15610, "C-X25519": 618}


def jobs():
    R = 30
    for d, (s, m), r in itertools.product([50, 100, 200, 300, 400, 500, 600, 700, 800], HOST_SUITES, range(1, R + 1)):
        yield "E1_distance", dict(suite=s, mode=m, distance=d, run=r, simTime=40, uavProfile="host-avx2")
    for d, (s, m), r in itertools.product([50, 100, 200, 300, 400, 500, 600, 700, 800], M4_SUITES, range(1, R + 1)):
        yield "E1_distance", dict(suite=s, mode=m, distance=d, run=r, simTime=40, uavProfile="m4")
    R = 20
    for n, r in itertools.product([1, 5, 10, 20, 30, 40, 50], range(1, R + 1)):
        for prof, suites in (("host-avx2", [("P-512", "full"), ("P-512", "cached"), ("D-44", "full"), ("C-X25519", "full")]),
                             ("m4", [("P-512", "full"), ("P-512", "cached"), ("D-44", "full")])):
            for s, m in suites:
                yield "E2_swarm", dict(suite=s, mode=m, nUav=n, run=r, radius=300, jitter=0.1, tlmDur=5,
                                       simTime=60, uavProfile=prof)
    for rate, per, (s, m), r in itertools.product(["57600bps", "250kbps", "1Mbps"], [0, 0.01, 0.02, 0.05, 0.1, 0.2],
                                                  [("P-512", "full"), ("P-512", "cached"), ("P-1024", "full"),
                                                   ("D-44", "full"), ("C-X25519", "full")], range(1, R + 1)):
        bps = {"57600bps": 57600, "250kbps": 250e3, "1Mbps": 1e6}[rate]
        b = MSG_BYTES[s] * (0.4 if m == "cached" else 1)
        rto = max(1.0, 2.5 * b * 8 * 1.15 / bps)  # > 1 RTT incl. per-fragment header overhead
        yield "E3_narrowband", dict(suite=s, mode=m, topo="narrowband", rate=rate, per=per, mtu=256, run=r,
                                    rto=round(rto, 2), maxTries=8, skew=120, simTime=900, uavProfile="host-avx2")
    for h, rt, (s, m), r in itertools.product([1, 2, 3, 4, 5], ["aodv", "olsr"],
                                              [("P-512", "full"), ("P-512", "cached"), ("D-44", "full"), ("C-X25519", "full")],
                                              range(1, R + 1)):
        yield "E4_multihop", dict(suite=s, mode=m, topo="multihop", hops=h, routing=rt, spacing=150, run=r,
                                  simTime=60, uavProfile="host-avx2")
    R = 30
    for v, (s, m), r in itertools.product([0, 5, 10, 15, 20, 25, 30],
                                          [("P-512", "full"), ("P-512", "cached"), ("D-44", "full"), ("C-X25519", "full")],
                                          range(1, R + 1)):
        yield "E5_mobility", dict(suite=s, mode=m, speed=v if v else 0.001, radius=400, run=r, tlmDur=10,
                                  simTime=60, uavProfile="host-avx2")


def run(exp, args):
    tmp = tempfile.NamedTemporaryFile(prefix=exp, suffix=".csv", dir=f"{OUT}/parts", delete=False).name
    os.unlink(tmp)
    tag = exp + (f":{args['rate']}" if "rate" in args else "") + (f":{args['routing']}" if "routing" in args else "")
    cmd = [SIM, f"--costs={COSTS}", f"--out={tmp}", f"--tag={tag}"] + [f"--{k}={v}" for k, v in args.items()]
    p = subprocess.run(cmd, env=ENV, capture_output=True, text=True)
    if p.returncode:
        return exp, None, p.stderr[-500:] + " CMD " + " ".join(cmd)
    return exp, tmp, None


if __name__ == "__main__":
    only = sys.argv[1:] or None
    os.makedirs(f"{OUT}/parts", exist_ok=True)
    js = [j for j in jobs() if not only or j[0] in only]
    print(f"{len(js)} simulations", flush=True)
    parts, errs = {}, 0
    with ProcessPoolExecutor(max_workers=24) as ex:
        futs = [ex.submit(run, e, a) for e, a in js]
        for i, f in enumerate(as_completed(futs)):
            exp, path, err = f.result()
            if err:
                errs += 1
                if errs < 5: print("ERR", err, flush=True)
            else:
                parts.setdefault(exp, []).append(path)
            if i % 500 == 0: print(f"{i}/{len(js)} done", flush=True)
    for exp, paths in parts.items():
        with open(f"{OUT}/{exp}.csv", "w") as o:
            for k, p in enumerate(sorted(paths)):
                with open(p) as f:
                    lines = f.readlines()
                o.writelines(lines if k == 0 else lines[1:])
                os.unlink(p)
    print(f"finished, {errs} errors", flush=True)
