#!/usr/bin/env python3
"""select_best.py - choose PQ-AKE configurations from the measured data (E1-E5) and the formal results.

    python3 analysis/select_best.py        (run analysis/v2_analyze.py first)

Stage 1: protocol configuration = full-handshake mode x resumption policy, primary suite K512-F512-ASCON
         (the only suite measured in every experiment).
Stage 2: parameter suite for the selected mode (E1 compute and message sizes for all suites, E2 on-wire bytes).
Stage 3: transport settings (fragmentation, link-rate hint) from E2/E3/E3-X.
Validation: E4 (burst scalability) and E5 (Gazebo/PX4 flights) for the configurations that were run there.

Security constraints are hard filters, never weights:
  every candidate  - mutual authentication, key secrecy, KCI resistance (Tamarin, see formal/), transcript
                     binding (the no-transcript ablation is excluded: agreement on parameters is falsified),
                     replay / freshness checks (unit tests, E5 attack flights)
  policy P1 (FS)   - forward secrecy for every session key: ephemeral ML-KEM in full handshakes and either no
                     resumption or PSK+ML-KEM resumption (PSK-only FS against ticket-store compromise is falsified)
  policy P2 (NR)   - every handshake authenticated by signatures, as in the specified architecture (sig-* modes,
                     no resumption: resumed handshakes are PSK-authenticated)
  policy P3        - P1 and P2: keeps every property of the specified architecture and adds forward secrecy
Performance criteria (all measured; lower is better):
  lat_clean   median handshake time on loss-free links: geometric mean over the four E3-A delays
              (5/25/100/250 ms one-way, 1 Mbit/s)
  lat_tail    95th-percentile handshake time on lossy links: geometric mean over the 16 lossy E3-A cells
              (4 delays x 1/5/10/20 % loss); pooling cells keeps a 30-sample p95 from driving the ranking
  fail_rate   1 - success within 15 s over the stress cells: E3-A with 10/20 % loss (all delays) and the
              19/57 kbit/s cells (E3-X with the rate hint when available, else E3-B)
  l2_bytes    Ethernet bytes per handshake on a clean link (E2)
  uav_cpu     UAV compute per handshake, portable C build (no AVX2: proxy for an embedded CPU) (E1)
  gcs_cpu     GCS compute per handshake, portable C build (E1)
A configuration with resumption is costed over a rekey lifecycle: 1 full handshake + R resumptions
(R = 9: a 10-minute sortie with the 60 s rekey interval used in E5); latency quantiles are taken from the
weighted mixture of the measured samples. R is varied in the sensitivity analysis.
"""
import itertools
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "results")
T = os.path.join(RES, "v2", "tables")
F = os.path.join(RES, "v2", "figures")
PRIMARY = "K512-F512-ASCON"
R_DEFAULT = 9
OI = ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#000000", "#F0E442"]

FULL = ["sig-full", "sig-cached", "sig-eph-cached", "kem-full", "kem-cached", "kem-eph-cached"]
RESUME = {None: None, "psk": "kem-cached+tk/resume", "pskkem": "kem-cached+tkeph/resume"}
E1_RES = {"psk": "res-psk", "pskkem": "res-pskkem"}
CRIT = ["lat_clean", "lat_tail", "fail_rate", "l2_bytes", "uav_cpu", "gcs_cpu"]
WEIGHTS = {  # named weight profiles (sum to 1); the Dirichlet sweep covers everything in between
    "balanced": dict(lat_clean=1 / 6, lat_tail=1 / 6, fail_rate=1 / 6, l2_bytes=1 / 6, uav_cpu=1 / 6, gcs_cpu=1 / 6),
    "real-time C2": dict(lat_clean=.30, lat_tail=.30, fail_rate=.20, l2_bytes=.10, uav_cpu=.05, gcs_cpu=.05),
    "narrowband radio": dict(lat_clean=.15, lat_tail=.10, fail_rate=.30, l2_bytes=.35, uav_cpu=.05, gcs_cpu=.05),
    "embedded UAV CPU": dict(lat_clean=.15, lat_tail=.05, fail_rate=.15, l2_bytes=.20, uav_cpu=.40, gcs_cpu=.05),
    "large swarm GCS": dict(lat_clean=.15, lat_tail=.05, fail_rate=.20, l2_bytes=.20, uav_cpu=.05, gcs_cpu=.35),
}


def name(full, res):
    return full + {None: "", "psk": " + PSK resumption", "pskkem": " + PSK+ML-KEM resumption"}[res]


def security(full, res):
    return dict(auth="signature (Falcon-512)" if full.startswith("sig") else "implicit KEM + key confirmation",
                fs_full="eph" in full, fs_resume=(res != "psk"), fs_all=("eph" in full) and res != "psk",
                non_repudiation=full.startswith("sig"), needs_preinstalled_certs="cached" in full,
                resumption=res or "none")


# ------------------------------------------------------------------ data
def load():
    e1 = pd.read_csv(os.path.join(T, "E1_handshake_L1_with_CI.csv"))
    e1 = e1[e1.suite == PRIMARY]
    e2 = pd.read_csv(os.path.join(T, "E2_overhead.csv"))
    e2 = e2[(e2.link == "clean 5 ms") & (e2.suite.fillna(PRIMARY) == PRIMARY)]
    h = pd.read_csv(os.path.join(RES, "e3", "e3_handshakes.csv"))
    h = h[h.groupby("cell")["rep"].transform("min") != h["rep"]]
    for k in ("delay_ms", "jitter_ms", "loss_pct", "rate_kbit", "mtu", "frag"):
        h[k] = h[k].fillna(0)
    h["ok"] = (h.result == "ok") & (h.ms_confirmed <= 15000)
    A = h[(h.rate_kbit == 1000) & (h.jitter_ms == 0) & (h.burst.isna()) & (h.frag == 0) &
          (h.delay_ms.isin([5, 25, 100, 250]))]  # E3-A only (E3-B also has 1 Mbit/s cells, at 20 ms)
    nb_src = "E3-B (default timers)"
    xp = os.path.join(RES, "e3x", "e3x_handshakes.csv")
    if os.path.exists(xp):
        x = pd.read_csv(xp)
        x["variant"] = x.cell.str.rsplit("_", n=1).str[1]
        x = x[x.variant == "hint-skew2000"]
        x = x[x.groupby("cell")["rep"].transform("min") != x["rep"]]
        x["ok"] = (x.result == "ok") & (x.ms_confirmed <= 15000)
        cover = x.groupby("config").cell.nunique()
        if len(cover) and cover.min() >= 8:
            NB, nb_src = x, "E3-X (link-rate hint, 2 s freshness window)"
        else:
            NB = None
    else:
        NB = None
    if NB is None:
        NB = h[(h.delay_ms == 20) & (h.rate_kbit.isin([19, 57])) & (h.system == "pqake")]
    return e1, e2, A, NB, nb_src


def wquant(samples, weights, q):
    """quantile of a weighted mixture of sample sets"""
    xs = np.concatenate([np.asarray(s, float) for s in samples])
    ws = np.concatenate([np.full(len(s), w / max(1, len(s))) for s, w in zip(samples, weights)])
    o = np.argsort(xs)
    c = np.cumsum(ws[o]) / ws.sum()
    return float(xs[o][np.searchsorted(c, q)])


def metrics(full, res, R, e1, e2, A, NB):
    rc = RESUME[res]
    wf, wr = (1.0, 0.0) if res is None else (1 / (1 + R), R / (1 + R))
    cfgs = [full] + ([rc] if res else [])
    ws = [wf] + ([wr] if res else [])

    def e1v(plat, col):
        v = e1[(e1.platform == plat) & (e1["mode"] == full)][col].iloc[0] * wf
        if res:
            v += e1[(e1.platform == plat) & (e1["mode"] == E1_RES[res])][col].iloc[0] * wr
        return v

    def l2():
        v = e2[e2.config == full].l2_bytes_per_hs.iloc[0] * wf
        if res:
            v += e2[e2.config == rc].l2_bytes_per_hs.iloc[0] * wr
        return v

    def gm_cells(sub, q):
        v = [wquant([g[(g.config == c) & g.ok].ms_confirmed for c in cfgs], ws, q)
             for _, g in sub.groupby(["delay_ms", "loss_pct"])]
        return float(np.exp(np.mean(np.log(v))))

    lat_clean = gm_cells(A[A.loss_pct == 0], 0.5)
    lat_tail = gm_cells(A[A.loss_pct > 0], 0.95)
    st = A[A.loss_pct >= 10]
    succ = sum(w * pd.concat([st[st.config == c].ok, NB[NB.config == c].ok]).mean() for c, w in zip(cfgs, ws))
    nbm = []  # median at 57 kbit/s fragmented (telemetry-radio framing), informational
    for c in cfgs:
        q = NB[(NB.config == c) & (NB.rate_kbit == 57) & (NB.frag.fillna(0) > 0) & (NB.loss_pct.fillna(0) == 0) & NB.ok]
        nbm.append(q.ms_confirmed)
    return dict(lat_clean=lat_clean, lat_tail=lat_tail, fail_rate=1 - succ, l2_bytes=l2(),
                uav_cpu=e1v("host-portable", "uav_us_median"), gcs_cpu=e1v("host-portable", "gcs_us_median"),
                uav_cpu_avx2=e1v("host-avx2", "uav_us_median"), gcs_cpu_avx2=e1v("host-avx2", "gcs_us_median"),
                lat_57k_frag=wquant(nbm, ws, 0.5) if all(len(s) for s in nbm) else np.nan)


def candidates(R, data):
    rows = []
    for full, res in itertools.product(FULL, [None, "psk", "pskkem"]):
        if R == 0 and res:
            continue  # no rekeys: resumption never runs
        r = dict(config=name(full, res), full=full, res=res or "none")
        r.update(security(full, res))
        r.update(metrics(full, res, R, *data))
        rows.append(r)
    return pd.DataFrame(rows)


def policy_mask(c, pol):
    p2 = c.non_repudiation & (c.res == "none")
    return {"P0": np.ones(len(c), bool), "P1": c.fs_all.values, "P2": p2.values, "P3": (p2 & c.fs_all).values}[pol]


def score(c, w):
    X = c[CRIT].astype(float).values
    lo, hi = X.min(0), X.max(0)
    N = (X - lo) / np.where(hi > lo, hi - lo, 1)
    return N @ np.array([w[k] for k in CRIT])


def pareto(c):
    X = c[CRIT].astype(float).values
    keep = []
    for i in range(len(X)):
        dom = ((X <= X[i]).all(1) & (X < X[i]).any(1)).any()
        keep.append(not dom)
    return np.array(keep)


def dirichlet_sweep(c, n=20000, seed=7):
    rng = np.random.default_rng(seed)
    X = c[CRIT].astype(float).values
    lo, hi = X.min(0), X.max(0)
    N = (X - lo) / np.where(hi > lo, hi - lo, 1)
    W = rng.dirichlet(np.ones(len(CRIT)), n)
    S = W @ N.T  # (n, configs)
    ranks = S.argsort(1).argsort(1) + 1
    return pd.DataFrame(dict(config=c.config.values, p_rank1=(ranks == 1).mean(0), p_top5=(ranks <= 5).mean(0),
                             mean_rank=ranks.mean(0)))


def md(df, path, fmt=".3g"):
    with open(path, "w") as f:
        f.write(df.to_markdown(index=False, floatfmt=fmt))


def main():
    data = load()
    nb_src = data[4]
    data = data[:4]
    c = candidates(R_DEFAULT, data)
    c["pareto_P0"] = pareto(c)
    c.to_csv(os.path.join(T, "SEL_candidates.csv"), index=False)
    md(c[["config", "auth", "fs_all", "non_repudiation", "needs_preinstalled_certs"] + CRIT +
         ["uav_cpu_avx2", "lat_57k_frag", "pareto_P0"]], os.path.join(T, "SEL_candidates.md"))

    out, top, sens = [], [], []
    for pol in ("P0", "P1", "P2", "P3"):
        cc = c[policy_mask(c, pol)].reset_index(drop=True)
        cc["pareto"] = pareto(cc)
        for wn, w in WEIGHTS.items():
            cc["score_" + wn] = score(cc, w)
        cc["rank_balanced"] = cc["score_balanced"].rank(method="min").astype(int)
        cc["borda"] = sum(cc["score_" + wn].rank() for wn in WEIGHTS) / len(WEIGHTS)
        d = dirichlet_sweep(cc)
        cc = cc.merge(d, on="config")
        cc = cc.sort_values(["score_balanced"])
        cc.insert(0, "policy", pol)
        out.append(cc)
        top.append(cc.head(5))
        for wn in WEIGHTS:
            b = cc.sort_values("score_" + wn).iloc[0]
            sens.append(dict(policy=pol, weights=wn, R=R_DEFAULT, best=b.config))
        for R in (0, 1, 9, 59):
            cR = candidates(R, data)
            cR = cR[policy_mask(cR, pol)].reset_index(drop=True)
            for wn, w in WEIGHTS.items():
                cR["s"] = score(cR, w)
                sens.append(dict(policy=pol, weights=wn, R=R, best=cR.sort_values("s").iloc[0].config))
    allp = pd.concat(out, ignore_index=True)
    allp.to_csv(os.path.join(T, "SEL_scores_by_policy.csv"), index=False)
    t5 = pd.concat(top, ignore_index=True)
    cols = ["policy", "config", "score_balanced", "rank_balanced", "pareto", "p_rank1", "p_top5", "mean_rank"] + CRIT
    t5[cols].to_csv(os.path.join(T, "SEL_top5.csv"), index=False)
    md(t5[cols], os.path.join(T, "SEL_top5.md"))
    s = pd.DataFrame(sens).drop_duplicates()
    s.to_csv(os.path.join(T, "SEL_sensitivity.csv"), index=False)
    piv = s.pivot_table(index=["policy", "R"], columns="weights", values="best", aggfunc="first").reset_index()
    md(piv, os.path.join(T, "SEL_sensitivity.md"))

    # price of forward secrecy / non-repudiation: best of each policy (balanced) vs best of P0
    best = {p: allp[allp.policy == p].iloc[0] for p in ("P0", "P1", "P2", "P3")}
    price = []
    for p in ("P1", "P2", "P3"):
        r = dict(policy=p, best=best[p].config, vs=best["P0"].config)
        for k in CRIT + ["uav_cpu_avx2"]:
            r[k + "_ratio"] = best[p][k] / best["P0"][k] if best["P0"][k] else np.nan
        price.append(r)
    md(pd.DataFrame(price), os.path.join(T, "SEL_price_of_properties.md"))
    pd.DataFrame(price).to_csv(os.path.join(T, "SEL_price_of_properties.csv"), index=False)

    stage2(best["P1"].full)
    validation(t5)
    figure(c, picks={"P0": (best["P0"].config, (8, -16)), "P1 (selected)": (best["P1"].config, (-70, -26))})
    with open(os.path.join(T, "SEL_notes.txt"), "w") as f:
        f.write(f"narrowband criterion source: {nb_src}\nR (resumptions per full handshake) = {R_DEFAULT}\n")
        for p in ("P0", "P1", "P2", "P3"):
            f.write(f"best[{p}] (balanced weights) = {best[p].config}\n")
    print(open(os.path.join(T, "SEL_notes.txt")).read())
    print(open(os.path.join(T, "SEL_top5.md")).read())
    print(open(os.path.join(T, "SEL_sensitivity.md")).read())


def stage2(mode):
    """suite choice for the selected mode: compute (both builds) and message size for every suite"""
    a = pd.read_csv(os.path.join(T, "E1_handshake_all_suites.csv"))
    a = a[a["mode"] == mode]
    p = a.pivot_table(index=["suite", "kem", "sig", "sym", "kem_level", "sig_level", "bytes_total"], columns="platform",
                      values=["uav_compute", "gcs_compute"]).reset_index()
    p.columns = ["_".join([x for x in col if x]).replace("host-", "") for col in p.columns]
    p["min_level"] = p[["kem_level", "sig_level"]].min(axis=1)
    e2 = pd.read_csv(os.path.join(T, "E2_overhead.csv"))
    e2 = e2[(e2.link == "clean 5 ms") & (e2.config == mode)][["suite", "l2_bytes_per_hs"]]
    p = p.merge(e2, on="suite", how="left").sort_values(["min_level", "bytes_total", "uav_compute_portable"])
    p.to_csv(os.path.join(T, "SEL_stage2_suites.csv"), index=False)
    md(p, os.path.join(T, "SEL_stage2_suites.md"))


def validation(t5):
    """E4 / E5 evidence for the top configurations (only where those runs exist)"""
    rows = []
    e4p = os.path.join(T, "E4_scalability.csv")
    e5p = os.path.join(T, "E5_flight_summary.csv")
    e4 = pd.read_csv(e4p) if os.path.exists(e4p) else None
    e5 = pd.read_csv(e5p) if os.path.exists(e5p) else None
    for cfg in dict.fromkeys(t5.config):
        full = cfg.split(" + ")[0]
        res = "pskkem" if "ML-KEM resumption" in cfg else ("psk" if "PSK resumption" in cfg else None)
        r = dict(config=cfg)
        if e4 is not None:
            for topo in ("indep", "shared"):
                for key, lab in ((full, "full"), ((full + "+tk/resume") if res == "psk" else
                                                  (full + "+tkeph/resume") if res == "pskkem" else None, "res")):
                    if key is None:
                        continue
                    q = e4[(e4.config == key) & (e4.topo == topo)]
                    if len(q):
                        q = q.sort_values("n").iloc[-1]
                        r[f"E4_{topo}_{lab}_N"] = int(q.n)
                        r[f"E4_{topo}_{lab}_success"] = q.success
                        r[f"E4_{topo}_{lab}_p95_ms"] = q.p95_ms
                        r[f"E4_{topo}_{lab}_makespan_ms"] = q.makespan_ms_mean
                        r[f"E4_{topo}_{lab}_gcs_proc_ms"] = q.get("gcs_proc_ms_per_hs", np.nan)
        if e5 is not None:
            key = full + ("+tk" if res == "psk" else "+tkeph" if res == "pskkem" else "")
            q = e5[e5.cfg == key]
            for _, qq in q.iterrows():
                for m in ("up_pdr_mean", "up_lat_p99_ms_mean", "up_miss_100ms_mean", "hs_rekey_mean_ms_mean",
                          "app_mission_complete_mean"):
                    if m in qq:
                        r[f"E5_n{int(qq.n)}_{m}"] = qq[m]
        rows.append(r)
    v = pd.DataFrame(rows)
    v.to_csv(os.path.join(T, "SEL_validation.csv"), index=False)
    md(v, os.path.join(T, "SEL_validation.md"))


def figure(c, picks=None):
    """Trade-off scatter. Colour = full-handshake mode (same fixed colours as v2_analyze.CFG_STYLE);
    marker shape = resumption kind, resumption drawn open (parent hue as edge), as in the other figures."""
    fig, axs = plt.subplots(1, 2, figsize=(11, 4.2))
    mk = {"none": "o", "psk": "s", "pskkem": "D"}
    for k, full in enumerate(FULL):
        for res in ("none", "psk", "pskkem"):
            q = c[(c.full == full) & (c.res == res)]
            for ax, (xk, yk) in zip(axs, [("l2_bytes", "lat_clean"), ("uav_cpu", "fail_rate")]):
                ax.scatter(q[xk], q[yk], marker=mk[res], s=48, linewidth=1.6, zorder=3,
                           facecolor=OI[k] if res == "none" else "white", edgecolor=OI[k],
                           label=(full if res == "none" else None) if ax is axs[0] else None)
    # mark the policy winners (balanced weights)
    for pol, (lab, off) in (picks or {}).items():
        q = c[c.config == lab]
        for ax, (xk, yk) in zip(axs, [("l2_bytes", "lat_clean"), ("uav_cpu", "fail_rate")]):
            if len(q):
                ax.annotate(f"{pol} best", (q[xk].iloc[0], q[yk].iloc[0]), xytext=off, textcoords="offset points",
                            fontsize=7, color="#333333", arrowprops=dict(arrowstyle="-", color="#888888", lw=0.6))
    axs[0].set_xlabel("bytes on the wire per handshake, L2 (E2; 1 full : 9 resumptions)")
    axs[0].set_ylabel("loss-free handshake time (ms)\ngeo-mean of E3-A medians, 1 : 9 mix")
    axs[1].set_xlabel("UAV computation per handshake, portable build (µs; 1 : 9 mix)")
    axs[1].set_ylabel("failure rate, stress cells\n(E3-A loss ≥ 10 % + E3-X narrowband)")
    for ax in axs:
        ax.set_xscale("log")
        ax.margins(x=0.08, y=0.08)  # keep markers at the extremes un-clipped
        ax.grid(True, color="#e6e6e6", lw=0.6)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    h, lab = axs[0].get_legend_handles_labels()
    h += [plt.Line2D([], [], marker=mk[r], color="#666666", mfc="#666666" if r == "none" else "white", linestyle="")
          for r in ("none", "psk", "pskkem")]
    lab += ["no resumption", "+ PSK resumption", "+ PSK+ML-KEM resumption"]
    fig.tight_layout()
    fig.legend(h, lab, loc="upper left", bbox_to_anchor=(1.0, 0.95), fontsize=7, frameon=False)
    fig.savefig(os.path.join(F, "SEL_tradeoffs.png"), dpi=200, bbox_inches="tight")
    fig.savefig(os.path.join(F, "SEL_tradeoffs.pdf"), bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    main()
