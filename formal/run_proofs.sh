#!/usr/bin/env bash
# Prove every generated v2 model; logs go to proof_<model>.log (summary at the end of each log).
set -u
cd "$(dirname "$0")"
MAUDE=${MAUDE:-$HOME/tools/maude/maude}
python3 gen_models.py
for m in kemauth_static kemauth_eph kemauth_static_noth kemauth_eph_noth resume_psk resume_pskkem; do
  ( timeout ${PROOF_TIMEOUT:-3600} taskset -c ${PROOF_CPUS:-24-31} tamarin-prover --with-maude=$MAUDE --prove \
      $m.spthy +RTS -N2 -RTS > proof_$m.log 2>&1; echo "exit $?" >> proof_$m.log ) &
done
wait
for m in kemauth_static kemauth_eph kemauth_static_noth kemauth_eph_noth resume_psk resume_pskkem; do
  echo "== $m"; sed -n '/summary of summaries/,$p' proof_$m.log | grep -E "verified|falsified|incomplete|processing"
done
