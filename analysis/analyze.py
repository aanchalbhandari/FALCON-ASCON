"""Turn benchmark + ns-3 results into publication tables (CSV + Markdown) and figures (PNG + PDF)."""
import math, os
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = "/home/yatin/Desktop/CODE2NN"
B = f"{ROOT}/pqake/results/bench"
S = f"{ROOT}/results/sim"
FIG = f"{ROOT}/results/figures"
TAB = f"{ROOT}/results/tables"
os.makedirs(FIG, exist_ok=True); os.makedirs(TAB, exist_ok=True)

# ---------------------------------------------------------------- style
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
# fixed entity -> colour (reference categorical palette, slots 1..7 in order) + marker (secondary encoding)
SERIES = {
    "P-512/full":      ("#257de0", "o", "Proposed P-512 (full cert)"),
    "P-1024/full":     ("#f47230", "s", "Proposed P-1024 (full cert)"),
    "P-512/cached":    ("#00b894", "D", "Proposed P-512 (cached cert)"),
    "D-44-AES/full":   ("#f2a600", "v", "ML-KEM-512+ML-DSA-44+AES"),
    "D-44/full":       ("#ee7fac", "^", "ML-KEM-512+ML-DSA-44+Ascon"),
    "C-X25519/full":   ("#008a17", "P", "Classical X25519+Ed25519+AES"),
    "P-512/ephemeral": ("#6a4ce2", "X", "Proposed P-512 + ephemeral KEM (FS)"),
}
plt.rcParams.update({"font.size": 10, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
                     "ytick.color": INK2, "text.color": INK, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.8, "axes.spines.top": False, "axes.spines.right": False,
                     "legend.frameon": False, "lines.linewidth": 2, "lines.markersize": 6, "savefig.dpi": 200})


def save(fig, name):
    fig.tight_layout()
    fig.savefig(f"{FIG}/{name}.png"); fig.savefig(f"{FIG}/{name}.pdf")
    plt.close(fig)


def md(df, name, floatfmt=".3f"):
    df.to_csv(f"{TAB}/{name}.csv", index=False)
    with open(f"{TAB}/{name}.md", "w") as f:
        f.write(df.to_markdown(index=False, floatfmt=floatfmt))


def ci(x):
    x = np.asarray(x, float)
    return 1.96 * x.std(ddof=1) / math.sqrt(len(x)) if len(x) > 1 else 0.0


def wilson(k, n, z=1.96):
    if n == 0: return (np.nan, np.nan, np.nan)
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0, c - h), min(1, c + h)


def line_panel(ax, d, x, y, keys, ylabel, xlabel, logy=False):
    """Latency-like y: median with inter-quartile range. y == 'ok' (or 0/1 ratios): proportion with Wilson 95% CI.
    Other ratios (e.g. PDR): mean with 95% CI clipped to [0, 1]."""
    for k in keys:
        s, m = k.split("/")
        g = d[(d.suite == s) & (d["mode"] == m)].dropna(subset=[y])
        if g.empty: continue
        c, mk, lab = SERIES[k]
        xs, mid, lo, hi = [], [], [], []
        for xv, gg in g.groupby(x):
            v = gg[y].values
            if y == "ok":
                p, l, h = wilson(v.sum(), len(v))
            elif y == "pdr":
                p = v.mean(); e = ci(v); l, h = max(0, p - e), min(1, p + e)
            else:
                p, l, h = np.median(v), np.percentile(v, 25), np.percentile(v, 75)
            xs.append(xv); mid.append(p); lo.append(max(0.0, p - l)); hi.append(max(0.0, h - p))
        ax.errorbar(xs, mid, yerr=[lo, hi], color=c, marker=mk, label=lab, capsize=2, markersize=6,
                    markeredgecolor="white", markeredgewidth=0.8)
    if y not in ("ok", "pdr"): ylabel = ylabel + " — median, IQR"
    ax.set_xlabel(xlabel); ax.set_ylabel(ylabel)
    if logy: ax.set_yscale("log")


# ================================================================ TABLES from benchmarks
prim = {p: pd.read_csv(f"{B}/primitives_{p}.csv") for p in ["host-avx2", "host-portable"]}
hs = {p: pd.read_csv(f"{B}/handshake_{p}.csv") for p in ["host-avx2", "host-portable"]}
mem = pd.read_csv(f"{B}/memory_host-avx2.csv")
oplog = pd.read_csv(f"{B}/oplog_host-avx2.csv")
costs = pd.read_csv(f"{ROOT}/sim/costs.csv")

# T1 primitive costs
rows = []
for s in ["P-512", "P-1024", "D-44", "C-X25519", "C-P256"]:
    for op in ["kem_keygen", "kem_encaps", "kem_decaps", "sig_sign", "sig_verify", "cert_verify", "kdf_160B", "aead_enc_24B"]:
        r = {"suite": s, "op": op}
        for p in prim:
            q = prim[p][(prim[p].suite == s) & (prim[p].op == op)]
            if len(q):
                r[f"{p} mean us"] = q.mean_us.iloc[0]; r[f"{p} ci95 us"] = q.ci95_us.iloc[0]
                r[f"{p} median cycles"] = q.median_cycles.iloc[0]
        m4op = {"kem_keygen": "kem_keygen", "kem_encaps": "kem_encaps", "kem_decaps": "kem_decaps", "sig_sign": "sig_sign",
                "sig_verify": "sig_verify", "cert_verify": "sig_verify"}.get(op)
        q = costs[(costs.profile == "m4") & (costs.suite == s) & (costs.op == m4op)] if m4op else []
        if len(q): r["Cortex-M4@168MHz us (pqm4)"] = q.fixed_us.iloc[0]
        rows.append(r)
T1 = pd.DataFrame(rows); md(T1, "T1_primitive_costs", ".2f")

# T2 communication cost
rows = []
for s in ["P-512", "P-768", "P-1024", "P-512-AES", "D-44", "D-44-AES", "C-X25519", "C-P256"]:
    for m in ["full", "cached", "ephemeral"]:
        q = hs["host-avx2"]; q = q[(q.suite == s) & (q["mode"] == m)]
        g = lambda k: int(q[q.metric == k].mean_us.iloc[0])
        m1, m2, m3 = g("bytes_m1"), g("bytes_m2"), g("bytes_m3")
        rows.append({"suite": s, "mode": m, "|M1| B": m1, "|M2| B": m2, "|M3| B": m3, "total B": m1 + m2 + m3,
                     "total bits": 8 * (m1 + m2 + m3),
                     "IP frags @MTU1500": sum(math.ceil((b + 8) / 1480) for b in (m1, m2, m3)),
                     "IP frags @MTU256": sum(math.ceil((b + 8) / 232) for b in (m1, m2, m3)),
                     "airtime @57.6kb/s (s)": sum((b + 8 + 20 * math.ceil((b + 8) / 232)) * 8 for b in (m1, m2, m3)) / 57600})
T2 = pd.DataFrame(rows); md(T2, "T2_communication_cost", ".2f")

art = mem[mem["mode"] == "-"].pivot(index="suite", columns="metric", values="bytes").reset_index()
md(art, "T2b_artifact_sizes", ".0f")

# T3 computation per party: host measured + Cortex-M4 modelled from executed op mix
rows = []
for s in ["P-512", "P-768", "P-1024", "P-512-AES", "D-44", "D-44-AES", "C-X25519", "C-P256"]:
    for m in ["full", "cached", "ephemeral"]:
        r = {"suite": s, "mode": m}
        for p in hs:
            q = hs[p]; q = q[(q.suite == s) & (q["mode"] == m)]
            for k, lab in [("uav_compute_total", "UAV"), ("gcs_compute_total", "GCS"), ("handshake_compute_total", "total")]:
                z = q[q.metric == k]
                r[f"{p} {lab} ms"] = z.mean_us.iloc[0] / 1e3
                if lab == "total": r[f"{p} total ci95 ms"] = z.ci95_us.iloc[0] / 1e3
        c = costs[(costs.profile == "m4") & (costs.suite == s)].set_index("op")
        if len(c):
            for party in ["uav", "gcs"]:
                o = oplog[(oplog.suite == s) & (oplog["mode"] == m) & (oplog.party == party)]
                t = sum(row["count"] * c.loc[row.op, "fixed_us"] + row.bytes * c.loc[row.op, "per_byte_us"]
                        for _, row in o.iterrows() if row.op in c.index)
                r[f"M4 {party.upper()} ms (model)"] = t / 1e3
        rows.append(r)
T3 = pd.DataFrame(rows); md(T3, "T3_computation_cost", ".3f")

# T4 memory
st = mem[mem["mode"] != "-"].pivot_table(index=["suite", "mode"], columns="metric", values="bytes").reset_index()
md(st, "T4_memory", ".0f")

# T5 per-step breakdown (P-512 full)
q = hs["host-avx2"]
T5 = q[(q.suite == "P-512") & q.metric.isin(["uav_build_m1", "gcs_process_m1_build_m2", "uav_process_m2_build_m3",
                                             "gcs_process_m3"])][["mode", "metric", "mean_us", "ci95_us", "median_us",
                                                                   "p95_us", "median_cycles"]]
md(T5, "T5_step_breakdown_P512", ".2f")

# T6 telemetry AEAD
tl = {p: pd.read_csv(f"{B}/telemetry_{p}.csv") for p in ["host-avx2", "host-portable"]}
T6 = tl["host-avx2"][tl["host-avx2"].suite.isin(["P-512", "P-512-AES"])][["suite", "payload_bytes", "record_bytes", "mean_us", "ci95_us", "median_cycles"]]
T6 = T6.assign(sym=T6.suite.map({"P-512": "Ascon-AEAD128", "P-512-AES": "AES-128-GCM"}), overhead_B=T6.record_bytes - T6.payload_bytes)
md(T6, "T6_telemetry_aead", ".3f")

# ================================================================ FIGURES from benchmarks
# F1 computation per party (horizontal bars, full mode)
fig, axes = plt.subplots(1, 3, figsize=(13, 3.8), sharey=True)
order = ["P-512", "P-768", "P-1024", "P-512-AES", "D-44", "D-44-AES", "C-X25519", "C-P256"]
for ax, (col, title) in zip(axes, [("host-avx2", "x86-64 (AVX2) measured"), ("host-portable", "portable C measured"),
                                   ("M4", "Cortex-M4 @168 MHz (pqm4 model)")]):
    t = T3[T3["mode"] == "full"].set_index("suite").reindex(order)
    if col == "M4":
        u, g = t["M4 UAV ms (model)"], t["M4 GCS ms (model)"]
    else:
        u, g = t[f"{col} UAV ms"], t[f"{col} GCS ms"]
    y = np.arange(len(order))
    ax.barh(y + 0.2, u, height=0.38, color="#257de0", label="UAV")
    ax.barh(y - 0.2, g, height=0.38, color="#f47230", label="GCS")
    for yi, (a, b) in enumerate(zip(u, g)):
        if not np.isnan(a): ax.text(a, yi + 0.2, f" {a:.3g}", va="center", fontsize=8, color=INK2)
        if not np.isnan(b): ax.text(b, yi - 0.2, f" {b:.3g}", va="center", fontsize=8, color=INK2)
        if np.isnan(a): ax.text(0, yi, " n/a (no M4 data)", va="center", fontsize=8, color=INK2)
    ax.set_yticks(y, order); ax.set_title(title, fontsize=10); ax.set_xlabel("computation per handshake (ms)")
    ax.margins(x=0.25); ax.grid(axis="y", visible=False)
axes[0].invert_yaxis(); axes[0].legend(loc="lower right")
save(fig, "F1_computation_per_party")

# F2 communication cost stacked by message
fig, ax = plt.subplots(figsize=(8, 4.2))
t = T2[T2["mode"].isin(["full", "cached"])].copy()
t = t[t.suite.isin(["P-512", "P-768", "P-1024", "D-44", "C-X25519", "C-P256"])]
t["label"] = t.suite + " / " + t["mode"]
y = np.arange(len(t))
left = np.zeros(len(t))
for col, c in [("|M1| B", "#257de0"), ("|M2| B", "#f47230"), ("|M3| B", "#00b894")]:
    ax.barh(y, t[col], left=left, color=c, label=col.replace(" B", ""), edgecolor="white", linewidth=2, height=0.7)
    left += t[col].values
for yi, v in enumerate(left): ax.text(v, yi, f" {int(v):,} B", va="center", fontsize=8, color=INK2)
ax.set_yticks(y, t.label); ax.invert_yaxis(); ax.set_xlabel("handshake bytes (application layer)")
ax.legend(loc="lower right"); ax.margins(x=0.15); ax.grid(axis="y", visible=False)
save(fig, "F2_communication_cost")

# F9 telemetry AEAD latency vs payload
fig, ax = plt.subplots(figsize=(6, 3.6))
for p, ls in [("host-avx2", "-"), ("host-portable", "--")]:
    for s, c, mk in [("P-512", "#257de0", "o"), ("P-512-AES", "#f2a600", "v")]:
        q = tl[p][tl[p].suite == s]
        ax.plot(q.payload_bytes, q.median_us, ls, color=c, marker=mk,
                label=f"{'Ascon-AEAD128' if s == 'P-512' else 'AES-128-GCM'} ({p})")
ax.set_xscale("log", base=2); ax.set_xlabel("telemetry payload (bytes)"); ax.set_ylabel("seal + open, median (µs)")
ax.legend(fontsize=8)
save(fig, "F9_telemetry_aead")

# ================================================================ SIMULATION
def load(n):
    p = f"{S}/{n}.csv"
    return pd.read_csv(p) if os.path.exists(p) else None

summary = []
E1 = load("E1_distance")
if E1 is not None:
    keys = list(SERIES)
    for prof in ["host-avx2", "m4"]:
        d = E1[E1.uav_profile == prof]
        fig, axes = plt.subplots(1, 2, figsize=(12, 4))
        ok = d[d.ok == 1]
        line_panel(axes[0], ok, "coord", "hs_latency_ms", keys, "handshake latency ΔtHS (ms)", "GCS–UAV distance (m)", logy=True)
        line_panel(axes[1], d, "coord", "ok", keys, "handshake success ratio", "GCS–UAV distance (m)")
        axes[1].set_ylim(-0.02, 1.05)
        axes[0].legend(fontsize=7, loc="upper left")
        axes[0].set_title(f"UAV CPU: {prof}", fontsize=10)
        save(fig, f"F3_distance_{prof}")
    a = E1.groupby(["uav_profile", "suite", "mode", "coord"]).agg(n=("ok", "size"), success=("ok", "mean"),
         lat_ms=("hs_latency_ms", lambda x: x[x > 0].mean()), lat_median_ms=("hs_latency_ms", lambda x: x[x > 0].median()), lat_ci=("hs_latency_ms", lambda x: ci(x[x > 0]) if (x > 0).sum() > 1 else np.nan),
         tries_m1=("tries_m1", "mean"), net_bytes=("fm_tx_bytes", "mean")).reset_index()
    md(a, "S1_distance", ".3f")

E2 = load("E2_swarm")
if E2 is not None:
    keys = ["P-512/full", "P-512/cached", "D-44/full", "C-X25519/full"]
    fig, axes = plt.subplots(2, 2, figsize=(12, 7.5))
    for j, prof in enumerate(["host-avx2", "m4"]):
        d = E2[E2.uav_profile == prof]
        line_panel(axes[0, j], d[d.ok == 1], "n_uav", "hs_latency_ms", keys, "mean handshake latency (ms)", "number of UAVs", logy=True)
        line_panel(axes[1, j], d, "n_uav", "ok", keys, "handshake success ratio", "number of UAVs")
        axes[1, j].set_ylim(-0.02, 1.05)
        axes[0, j].set_title(f"UAV CPU: {prof}", fontsize=10)
    axes[0, 0].legend(fontsize=7)
    save(fig, "F4_swarm_scaling")
    d = E2.copy(); d["pdr"] = np.where(d.tlm_sent > 0, d.tlm_recv / d.tlm_sent.replace(0, np.nan), np.nan)
    a = d.groupby(["uav_profile", "suite", "mode", "n_uav"]).agg(runs=("run", "nunique"), success=("ok", "mean"),
         lat_ms=("hs_latency_ms", lambda x: x[x > 0].mean()), lat_median_ms=("hs_latency_ms", lambda x: x[x > 0].median()), p95_ms=("hs_latency_ms", lambda x: x[x > 0].quantile(.95)),
         gcs_queue_ms=("gcs_queue_ms", "mean"), tries_m1=("tries_m1", "mean"), tlm_pdr=("pdr", "mean"),
         tlm_delay_ms=("tlm_delay_ms", lambda x: x[x > 0].mean()),
         net_bytes_per_uav=("fm_tx_bytes", lambda x: x.mean())).reset_index()
    a["net_bytes_per_uav"] = a.net_bytes_per_uav / a.n_uav
    md(a, "S2_swarm", ".3f")


E3 = load("E3_narrowband")
if E3 is not None:
    E3["rate"] = E3.tag.str.split(":").str[1]
    E3["per"] = E3.coord
    keys = ["P-512/full", "P-512/cached", "P-1024/full", "D-44/full", "C-X25519/full"]
    rates = ["57600bps", "250kbps", "1Mbps"]
    fig, axes = plt.subplots(2, 3, figsize=(14, 7.5))
    for j, rt in enumerate(rates):
        d = E3[E3.rate == rt]
        line_panel(axes[0, j], d[d.ok == 1], "per", "hs_latency_ms", keys, "handshake latency (ms)", "packet error rate", logy=True)
        line_panel(axes[1, j], d, "per", "ok", keys, "handshake success ratio", "packet error rate")
        axes[1, j].set_ylim(-0.02, 1.05)
        axes[0, j].set_title(f"narrowband link {rt}, MTU 256", fontsize=10)
    h, l = axes[0, 0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=5, fontsize=8)
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    fig.savefig(f"{FIG}/F5_narrowband_per.png"); fig.savefig(f"{FIG}/F5_narrowband_per.pdf"); plt.close(fig)
    a = E3.groupby(["rate", "suite", "mode", "per"]).agg(n=("ok", "size"), success=("ok", "mean"),
         lat_ms=("hs_latency_ms", lambda x: x[x > 0].mean()), lat_median_ms=("hs_latency_ms", lambda x: x[x > 0].median()), lat_ci=("hs_latency_ms", lambda x: ci(x[x > 0]) if (x > 0).sum() > 1 else np.nan),
         p95_ms=("hs_latency_ms", lambda x: x[x > 0].quantile(.95) if (x > 0).any() else np.nan),
         tries_m1=("tries_m1", "mean"), app_bytes=("app_bytes_uav", lambda x: x.mean()), net_bytes=("fm_tx_bytes", "mean")).reset_index()
    md(a, "S3_narrowband", ".3f")

E4 = load("E4_multihop")
if E4 is not None:
    E4["routing"] = E4.tag.str.split(":").str[1]
    keys = ["P-512/full", "P-512/cached", "D-44/full", "C-X25519/full"]
    fig, axes = plt.subplots(2, 2, figsize=(12, 7.5))
    for j, rt in enumerate(["aodv", "olsr"]):
        d = E4[E4.routing == rt]
        line_panel(axes[0, j], d[d.ok == 1], "coord", "hs_latency_ms", keys, "handshake latency (ms)", "hops GCS→UAV", logy=True)
        line_panel(axes[1, j], d, "coord", "ok", keys, "handshake success ratio", "hops GCS→UAV")
        axes[1, j].set_ylim(-0.02, 1.05)
        axes[0, j].set_title(f"multi-hop relay chain, {rt.upper()}", fontsize=10)
    axes[0, 0].legend(fontsize=7)
    save(fig, "F6_multihop")
    a = E4.groupby(["routing", "suite", "mode", "coord"]).agg(n=("ok", "size"), success=("ok", "mean"),
         lat_ms=("hs_latency_ms", lambda x: x[x > 0].mean()), lat_median_ms=("hs_latency_ms", lambda x: x[x > 0].median()), lat_ci=("hs_latency_ms", lambda x: ci(x[x > 0]) if (x > 0).sum() > 1 else np.nan),
         tries_m1=("tries_m1", "mean"), net_bytes=("fm_tx_bytes", "mean")).reset_index().rename(columns={"coord": "hops"})
    md(a, "S4_multihop", ".3f")

E5 = load("E5_mobility")
if E5 is not None:
    E5["speed"] = E5.coord.round(0)
    E5["pdr"] = np.where(E5.tlm_sent > 0, E5.tlm_recv / E5.tlm_sent.replace(0, np.nan), np.nan)
    keys = ["P-512/full", "P-512/cached", "D-44/full", "C-X25519/full"]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4))
    line_panel(axes[0], E5[E5.ok == 1], "speed", "hs_latency_ms", keys, "handshake latency (ms)", "mean UAV speed (m/s)", logy=True)
    line_panel(axes[1], E5, "speed", "ok", keys, "handshake success ratio", "mean UAV speed (m/s)")
    line_panel(axes[2], E5[E5.ok == 1], "speed", "pdr", keys, "telemetry PDR (Ascon-AEAD128, 10 Hz)", "mean UAV speed (m/s)")
    axes[1].set_ylim(-0.02, 1.05); axes[2].set_ylim(-0.02, 1.05)
    axes[0].legend(fontsize=7)
    save(fig, "F7_mobility")
    a = E5.groupby(["suite", "mode", "speed"]).agg(n=("ok", "size"), success=("ok", "mean"),
         lat_ms=("hs_latency_ms", lambda x: x[x > 0].mean()), lat_median_ms=("hs_latency_ms", lambda x: x[x > 0].median()), lat_ci=("hs_latency_ms", lambda x: ci(x[x > 0]) if (x > 0).sum() > 1 else np.nan),
         tries_m1=("tries_m1", "mean"), tlm_pdr=("pdr", "mean"), tlm_delay_ms=("tlm_delay_ms", lambda x: x[x > 0].mean())).reset_index()
    md(a, "S5_mobility", ".3f")

# T7 energy / airtime estimate (UAV side). Airtime is assumption-free; CPU energy uses P_CPU below.
P_CPU_M4 = 0.13  # W — ASSUMPTION: order of magnitude for an STM32F4 core at 168 MHz; replace with board datasheet value
rows = []
for _, r in T3[T3["mode"].isin(["full", "cached", "ephemeral"])].iterrows():
    t2 = T2[(T2.suite == r.suite) & (T2["mode"] == r["mode"])].iloc[0]
    up = t2["|M1| B"] + t2["|M3| B"]; down = t2["|M2| B"]
    row = {"suite": r.suite, "mode": r["mode"], "UAV tx bytes": up, "UAV rx bytes": down,
           "UAV tx airtime @57.6kb/s (s)": (up + 28 * math.ceil(up / 232)) * 8 / 57600,
           "UAV tx airtime @1Mb/s (ms)": (up + 28 * math.ceil(up / 232)) * 8 / 1e6 * 1e3}
    if not np.isnan(r.get("M4 UAV ms (model)", np.nan)):
        row["M4 UAV CPU ms"] = r["M4 UAV ms (model)"]
        row[f"M4 UAV CPU energy mJ (P={P_CPU_M4} W, assumed)"] = r["M4 UAV ms (model)"] * P_CPU_M4
    rows.append(row)
md(pd.DataFrame(rows), "T7_energy_airtime", ".3f")


with open(f"{TAB}/README.md", "w") as f:
    f.write("Tables generated by analysis/analyze.py. CI = 95% confidence interval of the mean (1.96·s/√n).\n")
print("tables:", sorted(os.listdir(TAB)))
print("figures:", sorted(os.listdir(FIG)))
