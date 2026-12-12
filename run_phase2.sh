#!/usr/bin/env bash
# Phase 2 (REPORT_PHASE2.md): reproduce E1-E5, the TLS 1.3 baseline, the Tamarin proofs and every table/figure.
#
#   ./run_phase2.sh            all steps (about 6-7 h on a 32-thread desktop; E5 dominates)
#   ./run_phase2.sh e3 e4      only the named steps (build tests e1 e2 e3 e3x e4 e5 formal analysis)
#
# Prerequisites (versions used; see REPORT_PHASE2.md sections 1.3 and 13):
#   third_party/install, third_party/install_ref : liboqs 95d8709 (AVX2 dispatch / portable C), from run_all.sh step 1
#   miniforge OpenSSL 3.6.4 + third_party/oqs-provider 976b509 built against it (TLS 1.3 baseline)
#   Gazebo Harmonic (gz sim 8.x) and a PX4 v1.16 SITL build in $PX4_ROOT (default ~/environment/src/PX4-Autopilot);
#     PX4 is used read-only, ulog writing is disabled (gz_sim/scripts/px4env.sh)
#   Tamarin 1.12 + Maude 3.5.1 ($HOME/tools/maude/maude); Python 3 with numpy, pandas, scipy, matplotlib, pymavlink
# Everything is resumable: finished cells / flights are skipped when a step is re-run.
# Network experiments use unprivileged user+network namespaces with netem (no root needed).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
TP="$ROOT/third_party"
L=results/logs
mkdir -p "$L"
want() { [ $# -eq 0 ] || [ -z "${STEPS:-}" ] || [[ " $STEPS " == *" $1 "* ]]; }
STEPS="$*"
[ -z "$STEPS" ] && STEPS="build tests e1 e2 e3 e3x e4 e5 formal analysis"

if want build; then
  echo "== build: protocol library + tools (AVX2 and portable), TLS baseline, certificates"
  cmake -S pqake -B pqake/build -GNinja -DCMAKE_BUILD_TYPE=Release >/dev/null && ninja -C pqake/build
  cmake -S pqake -B pqake/build_ref -GNinja -DCMAKE_BUILD_TYPE=Release -DOQS_PREFIX="$TP/install_ref" >/dev/null \
    && ninja -C pqake/build_ref
  ( source baselines/tls/env.sh
    gcc -O2 -Wall -Wextra -pthread -I"$M/include" baselines/tls/tls_hs.c -o baselines/tls/tls_hs -L"$M/lib" \
        -Wl,-rpath,"$M/lib" -lssl -lcrypto
    [ -f baselines/tls/certs/falcon512/uav.crt ] || baselines/tls/mkcerts.sh )
fi

if want tests; then
  echo "== tests: Ascon KATs, every suite and mode, negative/attack cases (both builds)"
  pqake/build/pqake_test > pqake/results/test_output_v2.txt; tail -1 pqake/results/test_output_v2.txt
  pqake/build_ref/pqake_test > pqake/results/test_output_v2_ref.txt; tail -1 pqake/results/test_output_v2_ref.txt
fi

if want e1; then
  echo "== E1: primitives + handshakes, 50 suites x 11 modes, 1000 iterations, pinned P-cores"
  mkdir -p results/e1
  taskset -c 4 pqake/build/pqake_bench2 results/e1 host-avx2 1000 > "$L/e1_avx2.log" 2>&1 &
  taskset -c 6 pqake/build_ref/pqake_bench2 results/e1 host-portable 1000 > "$L/e1_portable.log" 2>&1 &
  wait
fi

if want e2; then
  echo "== E2: on-wire overhead (8 suites x 10 PQ-AKE configs, 10 TLS 1.3 configs, telemetry-radio framing)"
  python3 experiments/run_net.py e2 --workers 8 > "$L/e2_run.log" 2>&1
fi
if want e3; then
  echo "== E3: delay x loss, bandwidth x framing, jitter, bursty loss (495 cells)"
  python3 experiments/run_net.py e3 --workers 12 > "$L/e3_run.log" 2>&1
fi
if want e3x; then
  echo "== E3-X: narrowband ablation (link-rate hint x freshness window, 192 cells)"
  EXP_CPUS=24-31 python3 experiments/run_net.py e3x --workers 8 --n 20 > "$L/e3x_run.log" 2>&1
fi
if want e4; then
  echo "== E4: synchronised handshake bursts, N = 1..200, independent links and one shared channel"
  python3 experiments/run_e4.py --n 1,5,10,25,50,100,200 --reps 5 > "$L/e4_run.log" 2>&1
fi

if want e5; then
  echo "== E5: Gazebo Harmonic + PX4 SITL flights through the bridges (3 flights in parallel)"
  for s in 0 1 2; do
    python3 experiments/run_e5.py --configs plain,mavsign,sig-full,kem-cached+tk,kem-eph-cached+tkeph --n-uav 1,3 \
      --reps 3 --rekey-s 60 --radius 500 --slot "$s" --slots 3 --out results/e5 > "$L/e5_main_s$s.log" 2>&1 &
  done
  wait
  experiments/run_e5_followups.sh   # attack flights, key-mismatch recovery flights, per-flight metrics
fi

if want formal; then
  echo "== formal: Tamarin (KEM-authenticated static/ephemeral, no-transcript ablations, resumption)"
  formal/run_proofs.sh | tee formal/proofs_v2_summary.txt
fi

if want analysis; then
  echo "== analysis: statistics, tables, figures, configuration selection, literature comparison, estimates"
  python3 analysis/e5_metrics.py
  python3 analysis/v2_analyze.py
  python3 analysis/energy_m4.py
  python3 analysis/select_best.py
  python3 analysis/lit_compare.py
  echo "tables: results/v2/tables   figures: results/v2/figures"
fi
