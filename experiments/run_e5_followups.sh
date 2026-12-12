#!/usr/bin/env bash
# E5 follow-up campaigns (run after the main flight campaign; three flight slots in parallel):
#   1. attack flights: Dolev-Yao attacker on the GCS link (eavesdrop, replay, tamper, forged command,
#      forged telemetry, stale and fast handshake replay) - every configuration, 1 UAV, 2 repetitions
#   2. key-mismatch recovery flights: the UAV's session key is corrupted at t = 100 s; measures detection
#      (authentication-failure hint) and re-keying - PQ configurations, 1 UAV, 2 repetitions
#   3. per-flight metrics (analysis/e5_metrics.py)
# Each flight directory gets done.json; re-running skips finished flights.
set -u
cd "$(dirname "$0")/.."
L=results/logs
mkdir -p "$L"
ALL=plain,mavsign,sig-full,kem-cached+tk,kem-eph-cached+tkeph
PQ=sig-full,kem-cached+tk,kem-eph-cached+tkeph
for s in 0 1 2; do
  python3 experiments/run_e5.py --configs "$ALL" --n-uav 1 --reps 2 --attack 1 --slot "$s" --slots 3 \
    --out results/e5 > "$L/e5_attack_s$s.log" 2>&1 &
done
wait
for s in 0 1 2; do
  python3 experiments/run_e5.py --configs "$PQ" --n-uav 1 --reps 2 --keymismatch-s 100 --slot "$s" --slots 3 \
    --out results/e5 > "$L/e5_km_s$s.log" 2>&1 &
done
wait
python3 analysis/e5_metrics.py > "$L/e5_metrics.log" 2>&1
echo "e5 follow-ups done"
