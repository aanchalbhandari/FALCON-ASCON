"""Build the per-operation CPU cost table used by the ns-3 simulation.

Profiles
  host-avx2, host-portable : measured on this machine by pqake_bench (oplog_*.csv)
  m4                      : ARM Cortex-M4 @ 168 MHz (STM32F4, Pixhawk-class flight controller)
                            cycle counts from pqm4 benchmarks.md (AVG, fastest impl.):
                              ML-KEM m4fspeed/m4fstack, FN-DSA(provisional, = Falcon) m4f, ML-DSA m4f
                            Ascon: no Cortex-M4 figure published in ascon-c; ARMv7 Cortex-A7 long-message
                            c/B used as proxy (AEAD128 41.2 c/B, XOF128 88.8 c/B, ascon.isec.tugraz.at),
                            with a 64-byte minimum per call. The same 88.8 c/B proxy is charged for the
                            message hashing inside sign/verify (pqm4 numbers are for short messages).
Output: costs.csv  (profile,suite,op,fixed_us,per_byte_us)
"""
import sys, pandas as pd

bench_dir, out = sys.argv[1], sys.argv[2]
rows = []
HASHLIKE = {"kdf", "hash", "aead_enc", "aead_dec", "rng"}
for prof in ["host-avx2", "host-portable"]:
    d = pd.read_csv(f"{bench_dir}/oplog_{prof}.csv")
    d["ns_total"] = d["mean_ns_per_handshake"]
    g = d.groupby(["suite", "op"]).agg(count=("count", "sum"), ns=("ns_total", "sum"), b=("bytes", "sum")).reset_index()
    for _, r in g.iterrows():
        if r.op in HASHLIKE and r.b > 0:
            rows.append((prof, r.suite, r.op, 0.0, r.ns / r.b / 1e3))
        else:
            rows.append((prof, r.suite, r.op, r.ns / r["count"] / 1e3, 0.0))

F = 168e6
def us(c): return c / F * 1e6
KEM = {"ML-KEM-512": (392224, 390881, 428167), "ML-KEM-768": (642096, 658754, 707827),
       "ML-KEM-1024": (1018976, 1031565, 1094008)}
SIG = {"Falcon-512": (22469685, 396949), "Falcon-1024": (48321135, 793856), "ML-DSA-44": (3943121, 1421623)}
XOF_CPB, AEAD_CPB = 88.8, 41.2
M4_SUITES = {"P-512": ("ML-KEM-512", "Falcon-512"), "P-768": ("ML-KEM-768", "Falcon-512"),
             "P-1024": ("ML-KEM-1024", "Falcon-1024"), "D-44": ("ML-KEM-512", "ML-DSA-44")}
for s, (k, g) in M4_SUITES.items():
    kg, en, de = KEM[k]
    sg, vf = SIG[g]
    rows += [("m4", s, "kem_keygen", us(kg), 0), ("m4", s, "kem_encaps", us(en), 0), ("m4", s, "kem_decaps", us(de), 0),
             ("m4", s, "sig_sign", us(sg), us(XOF_CPB)), ("m4", s, "sig_verify", us(vf), us(XOF_CPB)),
             ("m4", s, "kdf", us(64 * XOF_CPB), us(XOF_CPB)), ("m4", s, "hash", us(64 * XOF_CPB), us(XOF_CPB)),
             ("m4", s, "aead_enc", us(64 * AEAD_CPB), us(AEAD_CPB)), ("m4", s, "aead_dec", us(64 * AEAD_CPB), us(AEAD_CPB)),
             ("m4", s, "rng", 1.0, 0)]
pd.DataFrame(rows, columns=["profile", "suite", "op", "fixed_us", "per_byte_us"]).to_csv(out, index=False)
print(f"wrote {len(rows)} rows to {out}")
