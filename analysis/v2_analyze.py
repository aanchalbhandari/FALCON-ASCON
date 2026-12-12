#!/usr/bin/env python3
"""v2_analyze.py - statistics, tables and figures for E1-E4 (and E5 when present).

    python3 analysis/v2_analyze.py            -> results/v2/tables/*.csv|md, results/v2/figures/*.png|pdf

Statistics: medians with 95 % bootstrap CIs (2 000 resamples, seed 1), means +- SD, Wilson CIs for
proportions, Mann-Whitney U (two-sided) with Cliff's delta, Fisher's exact test for success rates,
Kruskal-Wallis across groups, Holm-Bonferroni correction within each family of tests.
"""
import glob
import gzip
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
OUT = os.path.join(RES, "v2")
T = os.path.join(OUT, "tables")
F = os.path.join(OUT, "figures")
os.makedirs(T, exist_ok=True)
os.makedirs(F, exist_ok=True)
RNG = np.random.default_rng(1)
PRIMARY = "K512-F512-ASCON"

# Okabe-Ito (colour-blind-safe palette, Okabe & Ito 2008)
OI = ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#000000", "#F0E442"]
INK = "#333333"
MUTED = "#8c8c8c"
# One fixed style per configuration, identical in every figure (colour follows the configuration, never its rank).
# Six PQ handshake configurations get six Okabe-Ito hues; a resumption handshake keeps its parent configuration's
# hue with a dashed line and open marker (hatched bars); every non-PQ baseline (TLS 1.3, plain MAVLink,
# MAVLink signing) is grey. Yellow and black are not used (low contrast on white / reserved for ink).
CFG_STYLE = {
    "sig-full": dict(color="#0072B2", ls="-", marker="o"),
    "sig-cached": dict(color="#E69F00", ls="-", marker="s"),
    "sig-eph-cached": dict(color="#009E73", ls="-", marker="^"),
    "kem-full": dict(color="#D55E00", ls="-", marker="D"),
    "kem-cached": dict(color="#CC79A7", ls="-", marker="v"),
    "kem-eph-cached": dict(color="#56B4E9", ls="-", marker="P"),
    "kem-cached+tk/resume": dict(color="#CC79A7", ls="--", marker="v", mfc="white"),
    "kem-cached+tkeph/resume": dict(color="#CC79A7", ls="-.", marker="v", mfc="white"),
    "kem-eph-cached+tkeph/resume": dict(color="#56B4E9", ls="--", marker="P", mfc="white"),
    "tls13-falcon512-MLKEM512": dict(color="#555555", ls="--", marker="x"),
    "tls13-ML-DSA-44-MLKEM512": dict(color="#a0a0a0", ls="--", marker="+"),
    "tls13-falcon512-MLKEM512/resume-stateful": dict(color="#555555", ls=":", marker="x"),
    # E5 flight configurations (full handshake at start, re-keying every 60 s)
    "plain": dict(color="#a0a0a0", ls=":"),
    "mavsign": dict(color="#555555", ls="--"),
    "kem-cached+tk": dict(color="#CC79A7", ls="-"),
    "kem-eph-cached+tkeph": dict(color="#56B4E9", ls="-"),
}


def sty(cfg):
    """matplotlib line kwargs for a configuration (fixed across figures)."""
    return dict(CFG_STYLE.get(cfg, dict(color=INK, ls="-", marker="o")))
plt.rcParams.update({"font.size": 9, "axes.edgecolor": "#888888", "axes.labelcolor": INK, "xtick.color": INK,
                     "ytick.color": INK, "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
                     "lines.linewidth": 1.6, "lines.markersize": 4, "savefig.dpi": 200})


# ------------------------------------------------------------------ statistics helpers
def boot_ci(x, f=np.median, n=2000):
    x = np.asarray(x, float)
    x = x[~np.isnan(x)]
    if len(x) < 2:
        return (np.nan, np.nan)
    idx = RNG.integers(0, len(x), (n, len(x)))
    b = f(x[idx], axis=1)
    return float(np.percentile(b, 2.5)), float(np.percentile(b, 97.5))


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def mwu(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    if len(a) < 2 or len(b) < 2:
        return np.nan, np.nan
    u, p = stats.mannwhitneyu(a, b, alternative="two-sided")
    return float(p), float(2 * u / (len(a) * len(b)) - 1)  # Cliff's delta (P(a>b) - P(a<b))


def holm(p):
    p = np.asarray(p, float)
    out = np.full(len(p), np.nan)
    ok = ~np.isnan(p)
    idx = np.argsort(p[ok])
    m = ok.sum()
    adj = np.empty(m)
    run = 0
    for r, i in enumerate(idx):
        run = max(run, (m - r) * p[ok][i])
        adj[r] = min(1.0, run)
    tmp = np.empty(m)
    tmp[idx] = adj
    out[ok] = tmp
    return out


def save(df, name, md=True, floatfmt=3):
    df.to_csv(os.path.join(T, name + ".csv"), index=False)
    if md:
        with open(os.path.join(T, name + ".md"), "w") as f:
            f.write(df.to_markdown(index=False, floatfmt=f".{floatfmt}f"))
    return df


def savefig(fig, name, tight=True):
    if tight:
        fig.tight_layout()
    # bbox_inches="tight" keeps legends placed outside the axes inside the saved image
    fig.savefig(os.path.join(F, name + ".png"), bbox_inches="tight")
    fig.savefig(os.path.join(F, name + ".pdf"), bbox_inches="tight")
    plt.close(fig)


def level_of(suite):
    k = suite.split("-")[0]
    s = suite.split("-")[1] if "-" in suite else ""
    kl = {"K512": 1, "K768": 3, "K1024": 5}.get(k)
    sl = {"F512": 1, "F512P": 1, "D44": 2, "D65": 3, "F1024": 5, "F1024P": 5, "D87": 5}.get(s)
    return kl, sl


# ================================================================== E1
def e1():
    out = {}
    prim = []
    for plat in ("host-avx2", "host-portable"):
        p = pd.read_csv(os.path.join(RES, "e1", f"b2_primitives_{plat}.csv"))
        p["platform"] = plat
        prim.append(p)
    prim = pd.concat(prim)
    piv = prim.pivot_table(index=["kind", "alg", "op"], columns="platform",
                           values=["median_us", "mean_us", "sd_us", "p95_us", "median_cycles"]).reset_index()
    piv.columns = ["_".join([c for c in col if c]) for col in piv.columns]
    save(piv, "E1_primitives")
    out["prim"] = prim

    hs = []
    for plat in ("host-avx2", "host-portable"):
        h = pd.read_csv(os.path.join(RES, "e1", f"b2_handshake_{plat}.csv"))
        h["platform"] = plat
        hs.append(h)
    hs = pd.concat(hs)
    wide = hs.pivot_table(index=["platform", "suite", "kem", "sig", "sym", "mode"], columns="metric",
                          values="median_us").reset_index()
    wide.columns.name = None
    lv = wide["suite"].map(level_of)
    wide["kem_level"] = [x[0] for x in lv]
    wide["sig_level"] = [x[1] for x in lv]
    wide["failures"] = hs.groupby(["platform", "suite", "mode"])["failures"].max().reindex(
        pd.MultiIndex.from_frame(wide[["platform", "suite", "mode"]])).values
    keep = ["platform", "suite", "kem", "sig", "sym", "kem_level", "sig_level", "mode", "uav_compute", "gcs_compute",
            "total_compute", "bytes_m1", "bytes_m2", "bytes_m3", "bytes_total", "failures"]
    wide = wide[keep].sort_values(["platform", "kem_level", "suite", "mode"])
    save(wide, "E1_handshake_all_suites")
    out["wide"] = wide

    # raw samples for CIs and tests (primary suite + L1 alternatives)
    raws = {}
    for plat in ("host-avx2", "host-portable"):
        r = pd.read_csv(os.path.join(RES, "e1", f"b2_raw_{plat}.csv"))
        r["uav_us"] = r["uav_ns"] / 1e3
        r["gcs_us"] = r["gcs_ns"] / 1e3
        r["tot_us"] = r["uav_us"] + r["gcs_us"]
        raws[plat] = r
    rows = []
    for plat, r in raws.items():
        for (s, m), g in r.groupby(["suite", "mode"]):
            if not s.startswith("K512"):
                continue
            row = dict(platform=plat, suite=s, mode=m, n=len(g))
            for col in ("uav_us", "gcs_us", "tot_us"):
                x = g[col].values
                lo, hi = boot_ci(x)
                row.update({f"{col}_median": np.median(x), f"{col}_ci_lo": lo, f"{col}_ci_hi": hi,
                            f"{col}_mean": x.mean(), f"{col}_sd": x.std(ddof=1), f"{col}_p95": np.percentile(x, 95)})
            rows.append(row)
    l1 = pd.DataFrame(rows)
    b = wide[["platform", "suite", "mode", "bytes_total"]]
    l1 = l1.merge(b, on=["platform", "suite", "mode"], how="left")
    save(l1.sort_values(["platform", "suite", "mode"]), "E1_handshake_L1_with_CI")
    out["l1"] = l1

    # tests: every mode vs the proposed architecture (sig-full) on the primary suite; ASCON vs AES; sig choice
    tests = []
    for plat, r in raws.items():
        base = r[(r.suite == PRIMARY) & (r["mode"] == "sig-full")]
        for m, g in r[r.suite == PRIMARY].groupby("mode"):
            if m == "sig-full":
                continue
            for col in ("uav_us", "tot_us"):
                p, d = mwu(g[col], base[col])
                tests.append(dict(family="mode_vs_sig-full", platform=plat, a=f"{PRIMARY}/{m}", b=f"{PRIMARY}/sig-full",
                                  metric=col, median_a=g[col].median(), median_b=base[col].median(),
                                  ratio=g[col].median() / base[col].median(), p=p, cliffs_delta=d))
        for m in ("sig-full", "kem-cached", "res-psk"):
            for kem_sig in ("K512-F512", "K768-D65", "K1024-F1024"):
                a = r[(r.suite == f"{kem_sig}-ASCON") & (r["mode"] == m)]["uav_us"]
                bb = r[(r.suite == f"{kem_sig}-AES") & (r["mode"] == m)]["uav_us"]
                p, d = mwu(a, bb)
                tests.append(dict(family="ascon_vs_aes", platform=plat, a=f"{kem_sig}-ASCON/{m}", b=f"{kem_sig}-AES/{m}",
                                  metric="uav_us", median_a=a.median(), median_b=bb.median(), ratio=a.median() / bb.median(),
                                  p=p, cliffs_delta=d))
        for m in ("sig-full", "sig-cached", "kem-full"):
            for alt in ("K512-F512P-ASCON", "K512-D44-ASCON"):
                a = r[(r.suite == alt) & (r["mode"] == m)]["uav_us"]
                bb = r[(r.suite == PRIMARY) & (r["mode"] == m)]["uav_us"]
                p, d = mwu(a, bb)
                tests.append(dict(family="signature_choice", platform=plat, a=f"{alt}/{m}", b=f"{PRIMARY}/{m}",
                                  metric="uav_us", median_a=a.median(), median_b=bb.median(), ratio=a.median() / bb.median(),
                                  p=p, cliffs_delta=d))
    tests = pd.DataFrame(tests)
    tests["p_holm"] = np.nan
    for fam, g in tests.groupby("family"):
        tests.loc[g.index, "p_holm"] = holm(g["p"].values)
    save(tests, "E1_tests")

    # figure: compute vs bytes for the primary suite, both platforms (one point per mode, direct labels)
    fig, axs = plt.subplots(1, 2, figsize=(9.5, 3.8), sharey=False)
    for ax, plat in zip(axs, ("host-avx2", "host-portable")):
        d = l1[(l1.platform == plat) & (l1.suite == PRIMARY)]
        fam = d["mode"].map(lambda m: 0 if m.startswith("sig") else (1 if m.startswith("kem") else 2))
        # family colours borrow the representative configuration's hue (sig-full / kem-cached); resumption = open
        for k, (lab, col, mfc) in enumerate([("Falcon-signed", "#0072B2", "#0072B2"),
                                             ("KEM-authenticated", "#CC79A7", "#CC79A7"),
                                             ("ticket resumption", INK, "white")]):
            dd = d[fam == k]
            ax.errorbar(dd["bytes_total"], dd["uav_us_median"],
                        yerr=[dd["uav_us_median"] - dd["uav_us_ci_lo"], dd["uav_us_ci_hi"] - dd["uav_us_median"]],
                        fmt="o", color=col, mfc=mfc, label=lab, ms=5, capsize=2, lw=1)
            for _, row in dd.iterrows():
                ax.annotate(row["mode"], (row["bytes_total"], row["uav_us_median"]), fontsize=7, color=INK,
                            xytext=(4, 3), textcoords="offset points")
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xlabel("handshake bytes (M1+M2+M3 or R1+R2+M3)")
        ax.set_ylabel("UAV computation per handshake (µs, median, 95% CI)")
        ax.set_title(f"{PRIMARY}  [{plat}]", fontsize=9)
    axs[0].legend(loc="lower right")
    savefig(fig, "E1_compute_vs_bytes")

    # figure: matched NIST levels, sig-full vs kem-cached vs res-psk (portable build)
    d = wide[(wide.platform == "host-portable") & (wide["mode"].isin(["sig-full", "kem-cached", "res-pskkem"]))]
    pairs = [("L1", "K512-F512-ASCON"), ("L1 (ML-DSA-44)", "K512-D44-ASCON"), ("L3", "K768-D65-ASCON"),
             ("L5", "K1024-F1024-ASCON"), ("L5 (ML-DSA-87)", "K1024-D87-ASCON")]
    fig, ax = plt.subplots(figsize=(7.5, 3.4))
    w = 0.26
    bar_sty = {"sig-full": dict(color="#0072B2"), "kem-cached": dict(color="#CC79A7"),
               # PSK+ML-KEM resumption: kem-eph-cached's hue, hatched (resumption)
               "res-pskkem": dict(color="#56B4E9", hatch="///", edgecolor="white", linewidth=0)}
    for k, m in enumerate(["sig-full", "kem-cached", "res-pskkem"]):
        ys = [d[(d.suite == s) & (d["mode"] == m)]["uav_compute"].values[0] for _, s in pairs]
        ax.bar(np.arange(len(pairs)) + (k - 1) * w, ys, w * 0.92, label=m, **bar_sty[m])
    ax.set_xticks(np.arange(len(pairs)), [f"{a}\n{s}" for a, s in pairs], fontsize=7)
    ax.set_yscale("log")
    ax.set_ylabel("UAV computation (µs, median)")
    ax.set_title("Security level vs UAV cost (portable build; symmetric part capped at L1 by Ascon-AEAD128)",
                 fontsize=8)
    ax.legend()
    savefig(fig, "E1_levels")
    return out


# ================================================================== E2
def e2():
    h = pd.read_csv(os.path.join(RES, "e2", "e2_handshakes.csv"))
    c = pd.read_csv(os.path.join(RES, "e2", "e2_cells.csv"))
    ok = h[h.result == "ok"].copy()
    # drop the first handshake of each cell (process warm-up), keep the rest
    ok = ok[ok.groupby("cell")["rep"].transform("min") != ok["rep"]]
    g = ok.groupby(["cell", "system", "config", "suite"]).agg(n=("rep", "size"), app_tx=("app_tx", "median"),
                                                             app_rx=("app_rx", "median"),
                                                             pkts_tx=("pkts_tx", "median"),
                                                             pkts_rx=("pkts_rx", "median"),
                                                             ms_confirmed=("ms_confirmed", "median")).reset_index()
    nall = h.groupby("cell").size().rename("n_cell")
    c = c.set_index("cell").join(nall)
    g = g.join(c[["l2_gcs_tx_bytes", "l2_gcs_rx_bytes", "l2_gcs_tx_pkts", "l2_gcs_rx_pkts", "n_cell", "rate_kbit",
                  "mtu", "frag"]], on="cell")
    g["l2_bytes_per_hs"] = (g["l2_gcs_tx_bytes"] + g["l2_gcs_rx_bytes"]) / g["n_cell"]
    g["l2_pkts_per_hs"] = (g["l2_gcs_tx_pkts"] + g["l2_gcs_rx_pkts"]) / g["n_cell"]
    g["app_bytes_per_hs"] = g["app_tx"] + g["app_rx"]
    g["link"] = np.where(g["rate_kbit"].fillna(0) == 57, "telemetry radio 57 kbit/s, MTU 256", "clean 5 ms")
    cols = ["link", "system", "config", "suite", "n", "app_bytes_per_hs", "l2_bytes_per_hs", "l2_pkts_per_hs",
            "ms_confirmed"]
    g = g[cols].sort_values(["link", "system", "suite", "l2_bytes_per_hs"])
    save(g, "E2_overhead", floatfmt=1)

    d = g[(g.link == "clean 5 ms") & ((g.suite == PRIMARY) | (g.system == "tls13"))]
    d = d[~d.config.str.contains("ed25519")]
    fig, ax = plt.subplots(figsize=(7.5, 0.28 * len(d) + 1))
    d = d.sort_values("l2_bytes_per_hs")
    col = [OI[0] if s == "pqake" else "#a0a0a0" for s in d.system]  # TLS baselines grey, as in every figure
    ax.barh(np.arange(len(d)), d["l2_bytes_per_hs"], color=col, height=0.7)
    ax.set_yticks(np.arange(len(d)), [f"{r.config}  ({r.suite})" if r.system == "tls13" else r.config
                                      for r in d.itertuples()], fontsize=7)
    for k, v in enumerate(d["l2_bytes_per_hs"]):
        ax.text(v, k, f" {v:,.0f}", va="center", fontsize=7, color=INK)
    ax.set_xlabel("bytes on the wire per handshake, both directions (L2, incl. headers and TCP control)")
    ax.set_title(f"Communication overhead: PQ-AKE ({PRIMARY}, blue) vs TLS 1.3 mutual auth (grey)", fontsize=8)
    savefig(fig, "E2_bytes")
    return g


# ================================================================== E3
E3_PLOT = ["sig-full", "sig-cached", "kem-cached", "kem-eph-cached", "kem-cached+tk/resume",
           "tls13-falcon512-MLKEM512", "tls13-ML-DSA-44-MLKEM512", "tls13-falcon512-MLKEM512/resume-stateful"]


def e3():
    h = pd.read_csv(os.path.join(RES, "e3", "e3_handshakes.csv"))
    h = h[h.groupby("cell")["rep"].transform("min") != h["rep"]]  # drop warm-up handshake per cell
    for k in ("delay_ms", "jitter_ms", "loss_pct", "rate_kbit", "mtu", "frag"):
        h[k] = h[k].fillna(0)
    h["burst"] = h["burst"].fillna("")
    h["deadline_ok"] = (h.result == "ok") & (h.ms_confirmed <= 15000)
    key = ["cell", "delay_ms", "jitter_ms", "loss_pct", "burst", "rate_kbit", "mtu", "frag", "system", "config"]
    rows = []
    for kk, g in h.groupby(key):
        r = dict(zip(key, kk))
        n, k = len(g), int(g.deadline_ok.sum())
        lo, hi = wilson(k, n)
        x = g[g.deadline_ok].ms_confirmed.values
        r.update(n=n, success=k / n, success_lo=lo, success_hi=hi)
        if len(x):
            clo, chi = boot_ci(x)
            r.update(median_ms=np.median(x), median_lo=clo, median_hi=chi, mean_ms=x.mean(), sd_ms=x.std(ddof=1) if len(x) > 1 else 0,
                     p95_ms=np.percentile(x, 95))
        rr = g[g.retrans >= 0].retrans
        r["retrans_mean"] = rr.mean() if len(rr) else np.nan
        r["app_bytes_mean"] = (g.app_tx + g.app_rx).mean()
        rows.append(r)
    s = pd.DataFrame(rows)
    # B is the only factor run at 20 ms (its 1 Mbit/s cells would otherwise look like A cells)
    s["factor"] = np.select([s.burst != "", s.jitter_ms > 0, s.delay_ms == 20],
                            ["D_burst_loss", "C_jitter", "B_bandwidth"], "A_delay_loss")
    save(s.drop(columns=["cell"]).sort_values(["factor", "delay_ms", "loss_pct", "rate_kbit", "frag", "config"]),
         "E3_summary", floatfmt=2)

    # tests per link cell: kem-cached and kem-cached+tk/resume vs sig-full and vs TLS (falcon512)
    tests = []
    h["link"] = h[["delay_ms", "jitter_ms", "loss_pct", "burst", "rate_kbit", "mtu"]].astype(str).agg("|".join, axis=1)
    h["link"] = h["link"] + "|frag" + h["frag"].astype(str)
    pairs = [("kem-cached", "sig-full"), ("kem-cached", "tls13-falcon512-MLKEM512"),
             ("kem-cached+tk/resume", "tls13-falcon512-MLKEM512/resume-stateful"), ("sig-full", "tls13-falcon512-MLKEM512")]
    for link, g in h.groupby("link"):
        # TLS cells have frag=0 even in the fragmented-link rows; match on everything but frag
        base_link = link.rsplit("|frag", 1)[0]
        gg = h[h.link.str.rsplit("|frag", n=1).str[0] == base_link]
        frag = link.rsplit("|frag", 1)[1]
        for a, b in pairs:
            A = g[g.config == a]
            B = gg[(gg.config == b) & ((gg.system == "tls13") | (gg.frag.astype(str) == frag))]
            if not len(A) or not len(B):
                continue
            pa, pb = A.deadline_ok.mean(), B.deadline_ok.mean()
            fp = stats.fisher_exact([[A.deadline_ok.sum(), (~A.deadline_ok).sum()],
                                     [B.deadline_ok.sum(), (~B.deadline_ok).sum()]])[1]
            p, d = mwu(A[A.deadline_ok].ms_confirmed, B[B.deadline_ok].ms_confirmed)
            tests.append(dict(link=link, a=a, b=b, success_a=pa, success_b=pb, p_success=fp,
                              median_a=A[A.deadline_ok].ms_confirmed.median(), median_b=B[B.deadline_ok].ms_confirmed.median(),
                              p_latency=p, cliffs_delta=d))
    tests = pd.DataFrame(tests)
    tests["p_latency_holm"] = holm(tests.p_latency.values)
    tests["p_success_holm"] = holm(tests.p_success.values)
    tests["a_faster_sig"] = (tests.p_latency_holm < 0.05) & (tests.median_a < tests.median_b)
    tests["a_slower_sig"] = (tests.p_latency_holm < 0.05) & (tests.median_a > tests.median_b)
    save(tests, "E3_tests", floatfmt=4)

    # figure A: latency vs loss per delay
    A = s[s.factor == "A_delay_loss"]
    fig, axs = plt.subplots(1, 4, figsize=(12, 3.4), sharey=True)
    for ax, d in zip(axs, sorted(A.delay_ms.unique())):
        for cfg in E3_PLOT:
            dd = A[(A.delay_ms == d) & (A.config == cfg)].sort_values("loss_pct")
            ax.plot(dd.loss_pct, dd.median_ms, label=cfg, **sty(cfg))
        ax.set_yscale("log")
        ax.set_title(f"one-way delay {d:g} ms, 1 Mbit/s", fontsize=8)
        ax.set_xlabel("packet loss (%)")
    axs[0].set_ylabel("handshake completion (ms, median of successes)")
    axs[-1].legend(fontsize=6, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    savefig(fig, "E3_latency_delay_loss")

    fig, axs = plt.subplots(1, 4, figsize=(12, 3.2), sharey=True)
    for ax, d in zip(axs, sorted(A.delay_ms.unique())):
        for cfg in E3_PLOT:
            dd = A[(A.delay_ms == d) & (A.config == cfg)].sort_values("loss_pct")
            ax.plot(dd.loss_pct, dd.success * 100, label=cfg, **sty(cfg))
        ax.set_title(f"one-way delay {d:g} ms", fontsize=8)
        ax.set_xlabel("packet loss (%)")
        ax.set_ylim(0, 102)
    axs[0].set_ylabel("handshakes completed within 15 s (%)")
    axs[-1].legend(fontsize=6, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    savefig(fig, "E3_success_delay_loss")

    B = s[s.factor == "B_bandwidth"]
    # framing in separate panels (line style is reserved for resumption / baselines)
    fig, axs = plt.subplots(2, 2, figsize=(10, 6.4), sharex=True, sharey=True)
    for i, fr in enumerate((0, 200)):
        for j, loss in enumerate((0, 5)):
            ax = axs[i, j]
            for cfg in E3_PLOT:
                dd = B[(B.loss_pct == loss) & (B.config == cfg) & ((B.frag == fr) | (B.system == "tls13")) &
                       ((B.mtu == (256 if fr else 0)))].sort_values("rate_kbit")
                if len(dd):
                    ax.plot(dd.rate_kbit, dd.median_ms, label=cfg, **sty(cfg))
            ax.set_xscale("log")
            ax.set_yscale("log")
            ax.set_title(f"{'MTU 1500, no app fragmentation' if fr == 0 else 'MTU 256 + 200 B app fragments (TLS: TCP)'}"
                         f"  |  loss {loss} %", fontsize=8)
            if i == 1:
                ax.set_xlabel("link rate (kbit/s), delay 20 ms")
            if j == 0:
                ax.set_ylabel("handshake completion (ms, median)")
    axs[0, -1].legend(fontsize=6, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    savefig(fig, "E3_bandwidth")
    return s, tests


# ================================================================== E4
def e3x():
    """Narrowband ablation: (rate hint) x (freshness window) at 19 / 57 kbit/s; the no-hint / 2 s corner is E3-B."""
    pth = os.path.join(RES, "e3x", "e3x_handshakes.csv")
    if not os.path.exists(pth):
        print("e3x: no data")
        return
    x = pd.read_csv(pth)
    x["variant"] = x.cell.str.rsplit("_", n=1).str[1]
    b = pd.read_csv(os.path.join(RES, "e3", "e3_handshakes.csv"))
    b = b[(b.system == "pqake") & (b.delay_ms == 20) & (b.rate_kbit.isin([19, 57]))].copy()
    b["variant"] = "nohint-skew2000"
    h = pd.concat([b, x], ignore_index=True)
    h = h[h.groupby("cell")["rep"].transform("min") != h["rep"]]  # drop warm-up handshake per cell
    for k in ("loss_pct", "mtu", "frag"):
        h[k] = h[k].fillna(0)
    h["framing"] = np.where(h.frag > 0, "frag200/MTU256", "raw/MTU1500")
    h["deadline_ok"] = (h.result == "ok") & (h.ms_confirmed <= 15000)
    key = ["rate_kbit", "framing", "loss_pct", "config", "variant"]
    rows = []
    for kk, g in h.groupby(key):
        r = dict(zip(key, kk))
        n, k = len(g), int(g.deadline_ok.sum())
        lo, hi = wilson(k, n)
        ok = g[g.deadline_ok].ms_confirmed.values
        r.update(n=n, success=k / n, success_lo=lo, success_hi=hi,
                 median_ms=np.median(ok) if len(ok) else np.nan,
                 p95_ms=np.percentile(ok, 95) if len(ok) else np.nan,
                 retrans_mean=g.retrans.mean(), refreshes_mean=g.refreshes.mean())
        rows.append(r)
    s = pd.DataFrame(rows).sort_values(key)
    save(s, "E3X_ablation_summary", floatfmt=2)
    # tests: each remedy vs the E3-B baseline in the same cell (success: Fisher; latency of successes: MWU)
    tests = []
    for kk, g in h.groupby(["rate_kbit", "framing", "loss_pct", "config"]):
        base = g[g.variant == "nohint-skew2000"]
        for v in ("hint-skew2000", "nohint-skew4000", "hint-skew4000"):
            A = g[g.variant == v]
            if not len(A) or not len(base):
                continue
            fp = stats.fisher_exact([[A.deadline_ok.sum(), (~A.deadline_ok).sum()],
                                     [base.deadline_ok.sum(), (~base.deadline_ok).sum()]])[1]
            p, d = mwu(A[A.deadline_ok].ms_confirmed, base[base.deadline_ok].ms_confirmed)
            tests.append(dict(zip(["rate_kbit", "framing", "loss_pct", "config"], kk), variant=v,
                              success=A.deadline_ok.mean(), success_base=base.deadline_ok.mean(), p_fisher=fp,
                              median_ms=A[A.deadline_ok].ms_confirmed.median(),
                              median_base=base[base.deadline_ok].ms_confirmed.median(), p_mwu=p, cliffs_delta=d))
    t = pd.DataFrame(tests)
    t["p_fisher_holm"] = holm(t.p_fisher.values)
    t["p_mwu_holm"] = holm(t.p_mwu.values)
    save(t, "E3X_ablation_tests", floatfmt=4)
    # aggregate view: success over all 16 narrowband cells per config and variant
    agg = s.groupby(["config", "variant"]).agg(cells=("n", "size"), handshakes=("n", "sum"),
                                                success_mean=("success", "mean"),
                                                worst_cell_success=("success", "min"),
                                                median_ms_19k_raw0=("median_ms", "first")).reset_index()
    agg = agg.drop(columns=["median_ms_19k_raw0"])
    save(agg, "E3X_ablation_by_config", floatfmt=3)
    # figure: annotated single-hue heatmaps (success % and median of successes), one panel per timer variant
    cfgs = ["sig-full", "sig-cached", "sig-eph-cached", "kem-full", "kem-cached", "kem-eph-cached", "kem-cached+tk/resume",
            "kem-cached+tkeph/resume"]
    cells = s[["rate_kbit", "framing", "loss_pct"]].drop_duplicates().sort_values(["rate_kbit", "framing", "loss_pct"])
    collab = [f"{int(r.rate_kbit)} kbit/s\n{'frag 200 B' if r.framing.startswith('frag') else 'raw'}\nloss {int(r.loss_pct)}%"
              for r in cells.itertuples()]
    variants = [("nohint-skew2000", "E3-B baseline: default timers, 2 s freshness window"),
                ("hint-skew2000", "rate hint (--link-kbps), 2 s window"),
                ("nohint-skew4000", "default timers, 4 s window"),
                ("hint-skew4000", "rate hint, 4 s window")]
    fig, axes = plt.subplots(2, 2, figsize=(12.5, 8.4), sharex=True, sharey=True)
    for ax, (v, title) in zip(axes.flat, variants):
        M = np.full((len(cfgs), len(cells)), np.nan)
        MED = M.copy()
        for i, c in enumerate(cfgs):
            for j, r in enumerate(cells.itertuples()):
                q = s[(s.variant == v) & (s.config == c) & (s.rate_kbit == r.rate_kbit) & (s.framing == r.framing) &
                      (s.loss_pct == r.loss_pct)]
                if len(q):
                    M[i, j], MED[i, j] = q.success.iloc[0], q.median_ms.iloc[0]
        im = ax.imshow(M * 100, cmap="Blues", vmin=0, vmax=100, aspect="auto")
        for i in range(M.shape[0]):
            for j in range(M.shape[1]):
                if np.isnan(M[i, j]):
                    ax.text(j, i, "not run", ha="center", va="center", fontsize=6, color=MUTED)
                    continue
                txt = f"{M[i, j] * 100:.0f}%" + (f"\n{MED[i, j] / 1000:.1f} s" if not np.isnan(MED[i, j]) else "")
                ax.text(j, i, txt, ha="center", va="center", fontsize=6.5,
                        color="white" if M[i, j] >= 0.6 else INK)
        ax.set_title(title, fontsize=9)
        ax.set_xticks(range(len(cells)), collab, fontsize=6.5)
        ax.set_yticks(range(len(cfgs)), cfgs, fontsize=7.5)
        ax.set_xticks(np.arange(-.5, len(cells)), minor=True)
        ax.set_yticks(np.arange(-.5, len(cfgs)), minor=True)
        ax.grid(which="major", visible=False)
        ax.grid(which="minor", color="white", lw=2)
        ax.tick_params(which="both", length=0)
        for sp in ax.spines.values():
            sp.set_visible(False)
    fig.suptitle("Narrowband ablation, 20 ms delay: handshakes completed within 15 s (%) and median completion "
                 "time of the successes", fontsize=10)
    fig.tight_layout(rect=(0, 0, 0.92, 0.97))
    cax = fig.add_axes((0.935, 0.25, 0.012, 0.5))
    cax.grid(False)
    fig.colorbar(im, cax=cax, label="success (%)")
    savefig(fig, "E3X_narrowband_ablation", tight=False)


def e4():
    p = os.path.join(RES, "e4", "e4_handshakes.csv")
    if not os.path.exists(p):
        return None
    h = pd.read_csv(p)
    h["ok"] = (h.result == "ok") & (h.ms_confirmed <= 15000)
    # GCS processing time per handshake from the GCS logs (pure protocol processing, no idle loop)
    proc = []
    for f in glob.glob(os.path.join(RES, "e4", "logs", "*_g_hs.csv")):
        b = os.path.basename(f)[:-len("_g_hs.csv")]
        try:
            g = pd.read_csv(f)
        except Exception:
            continue
        cfg, topo, n, rep = b.rsplit("_", 3)
        # resumption runs also contain each UAV's bootstrap full handshake: count only the measured kind
        g = g[g.kind.astype(str).str.startswith("resume")] if cfg.endswith("-R") else g[g.kind == "full"]
        fin = (g.stage == "m3").sum()  # one completed handshake per M3 the GCS accepted
        proc.append(dict(config=cfg.replace("-R", "/resume"), topo=topo, n=int(n[1:]), rep=int(rep[1:]),
                         gcs_proc_ms_per_hs=g[g.result == "ok"].proc_ns.sum() / 1e6 / max(1, fin)))
    proc = pd.DataFrame(proc)
    rows = []
    for (cfg, topo, n), g in h.groupby(["config", "topo", "n"]):
        x = g[g.ok].ms_confirmed.values
        mk = []
        for rep, gg in g.groupby("rep"):
            if (gg.start_ns > 0).all():
                mk.append((gg[gg.ok].end_ns.max() - gg.start_ns.min()) / 1e6 if gg.ok.any() else np.nan)
            else:
                mk.append(gg[gg.ok].ms_confirmed.max() if gg.ok.any() else np.nan)
        r = dict(config=cfg, topo=topo, n=n, handshakes=len(g), success=g.ok.mean())
        r["success_lo"], r["success_hi"] = wilson(int(g.ok.sum()), len(g))
        if len(x):
            r.update(median_ms=np.median(x), p95_ms=np.percentile(x, 95), max_ms=x.max())
            r["median_lo"], r["median_hi"] = boot_ci(x)
        r["makespan_ms_mean"] = np.nanmean(mk)
        r["makespan_ms_sd"] = np.nanstd(mk, ddof=1) if len(mk) > 1 else 0
        r["gcs_cpu_ms_per_hs"] = (g.groupby("rep").gcs_cpu_s.first() * 1e3 / n).mean()
        r["gcs_maxrss_kb"] = g.gcs_maxrss_kb.max()
        if len(proc):
            pp = proc[(proc.config == cfg) & (proc.topo == topo) & (proc.n == n)]
            r["gcs_proc_ms_per_hs"] = pp.gcs_proc_ms_per_hs.mean() if len(pp) else np.nan
        rows.append(r)
    s = pd.DataFrame(rows).sort_values(["topo", "config", "n"])
    save(s, "E4_scalability", floatfmt=2)
    cfgs = list(dict.fromkeys(s.config))
    fig, axs = plt.subplots(1, 2, figsize=(10, 3.5), sharey=True)
    for ax, topo in zip(axs, ("indep", "shared")):
        for cfg in cfgs:  # all configurations (fixed per-config style; TLS grey)
            d = s[(s.topo == topo) & (s.config == cfg)]
            ax.plot(d.n, d.p95_ms, label=cfg, **sty(cfg))
        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_xlabel("UAVs handshaking simultaneously (N)")
        ax.set_title({"indep": "independent links (20 ms, 1 Mbit/s each)",
                      "shared": "one shared channel (20 ms, 2 Mbit/s total)"}[topo], fontsize=8)
    axs[0].set_ylabel("p95 handshake completion (ms)")
    axs[-1].legend(fontsize=6, loc="upper left", bbox_to_anchor=(1.0, 1.0))
    savefig(fig, "E4_scaling")
    return s


# ================================================================== E5
E5_ORDER = ["plain", "mavsign", "sig-full", "kem-cached+tk", "kem-eph-cached+tkeph"]


def e5():
    p = os.path.join(RES, "e5", "e5_flights.csv")
    if not os.path.exists(p):
        return None
    d = pd.read_csv(p)
    main = d[(d.attack == 0) & (d.keymismatch_s.fillna(0) == 0)]
    metrics = ["up_pdr", "dn_pdr", "up_lat_p50_ms", "up_lat_p95_ms", "up_lat_p99_ms", "dn_lat_p50_ms", "dn_lat_p99_ms",
               "up_miss_50ms", "up_miss_100ms", "dn_miss_100ms", "up_overhead_per_pkt_B", "up_overhead_ratio",
               "up_goodput_kbps", "cmd_rtt_mean_ms", "cmd_rtt_p99_ms", "hs_ok", "hs_total", "hs_first_ms",
               "hs_rekey_mean_ms", "hs_rekey_max_ms", "uav_cpu_s", "gcs_cpu_s", "app_mission_complete",
               "app_max_hb_gap_ms", "app_hb_gaps_over_1s", "app_unexpected_mode", "max_dist_m", "mean_per"]
    metrics = [m for m in metrics if m in d.columns]
    rows = []
    for (cfg, n), g in main.groupby(["cfg", "n"]):
        r = dict(cfg=cfg, n=n, flights=g.flight.nunique(), uav_samples=len(g))
        for m in metrics:
            x = pd.to_numeric(g[m], errors="coerce").astype(float)
            r[m + "_mean"] = x.mean()
            r[m + "_sd"] = x.std(ddof=1) if len(x) > 1 else 0
        rows.append(r)
    s = pd.DataFrame(rows)
    s["ord"] = s.cfg.map({c: i for i, c in enumerate(E5_ORDER)})
    s = s.sort_values(["n", "ord"]).drop(columns="ord")
    save(s, "E5_flight_summary", floatfmt=4)
    # tests: Kruskal-Wallis across configs per N, then each config vs plain (unit = flight x UAV)
    tests = []
    for n, g in main.groupby("n"):
        for m in ("up_lat_p50_ms", "up_lat_p99_ms", "up_pdr", "up_miss_100ms", "cmd_rtt_mean_ms"):
            if m not in g:
                continue
            groups = [g[g.cfg == c][m].astype(float).values for c in E5_ORDER if (g.cfg == c).any()]
            kw = stats.kruskal(*groups).pvalue if len(groups) > 1 and all(len(x) > 1 for x in groups) else np.nan
            for c in E5_ORDER[1:]:
                a = g[g.cfg == c][m].astype(float)
                b = g[g.cfg == "plain"][m].astype(float)
                pp, dd = mwu(a, b)
                tests.append(dict(n=n, metric=m, kruskal_p=kw, a=c, b="plain", mean_a=a.mean(), mean_b=b.mean(),
                                  p=pp, cliffs_delta=dd))
    tests = pd.DataFrame(tests)
    if len(tests):
        tests["p_holm"] = holm(tests.p.values)
        save(tests, "E5_tests", floatfmt=4)
    # security outcomes (attack flights)
    atk = d[d.attack == 1]
    if len(atk):
        cols = ["cfg", "flight", "atk_eavesdropped_mavlink_frames", "atk_eavesdropped_types", "atk_replay_sent",
                "atk_tamper_sent", "atk_inject_cmd_sent", "atk_inject_tlm_sent", "atk_hsreplay_sent",
                "atk_hsreplay_fast_sent", "uav_auth_fail", "uav_replay_rejected", "gcs_auth_fail",
                "app_unexpected_mode", "app_foreign_cmd_acks", "app_mission_complete", "app_modes"]
        cols = [c for c in cols if c in atk.columns]
        save(atk[atk.uav == 0][cols].sort_values("cfg"), "E5_security_attacks", floatfmt=0)
    # key-mismatch recovery (session key corrupted on the UAV at keymismatch_s)
    km = d[d.keymismatch_s.fillna(0) > 0]
    if len(km):
        cols = ["cfg", "flight", "keymismatch_s", "km_detect_ms", "km_recover_ms", "km_recovered_by", "km_up_lost_pkts",
                "gcs_auth_fail", "hs_ok", "hs_total", "app_mission_complete", "app_max_hb_gap_ms"]
        cols = [c for c in cols if c in km.columns]
        save(km[km.uav == 0][cols].sort_values(["cfg", "flight"]), "E5_keymismatch_recovery", floatfmt=1)
    # latency distribution figure
    sp = os.path.join(RES, "e5", "e5_latency_samples.csv.gz")
    if os.path.exists(sp):
        ls = pd.read_csv(sp)
        fl = d[(d.attack == 0) & (d.keymismatch_s.fillna(0) == 0)].flight.unique()
        ls = ls[ls.flight.isin(fl)]
        fig, axs = plt.subplots(1, 2, figsize=(10, 3.4), sharey=True)
        for ax, dr in zip(axs, ("up", "down")):
            for c in E5_ORDER:
                x = np.sort(ls[(ls.cfg == c) & (ls.dir == dr)].lat_ms.values)
                if len(x):
                    st = sty(c)
                    st.pop("marker", None)
                    ax.plot(x, 1 - np.arange(len(x)) / len(x), label=c, **st)
            ax.set_xscale("log")
            ax.set_yscale("log")
            ax.set_xlabel("bridge-to-bridge one-way latency (ms)")
            ax.set_title({"up": "telemetry PX4 -> GCS", "down": "commands GCS -> PX4"}[dr], fontsize=8)
        axs[0].set_ylabel("P(latency > x)  (delivered packets)")
        axs[-1].legend(fontsize=7)
        savefig(fig, "E5_latency_ccdf")
    return s


if __name__ == "__main__":
    import sys
    which = sys.argv[1:] or ["e1", "e2", "e3", "e3x", "e4", "e5"]
    for w in which:
        print("==", w)
        globals()[w]()
    print("tables ->", T, "\nfigures ->", F)
