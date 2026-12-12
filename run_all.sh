#!/usr/bin/env bash
# Reproduce every result: build -> tests -> benchmarks -> real UDP end-to-end -> ns-3 campaign -> Tamarin -> analysis.
# Prerequisites already fetched into third_party/ (liboqs, ascon-c, ns-3.49, Tamarin 1.12 + Maude 3.5.1).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
TP="$ROOT/third_party"

echo "== 1. liboqs (AVX2 + portable builds)"
if [ ! -f "$TP/install/lib/liboqs.so" ]; then
  ALGS="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_falcon_512;SIG_falcon_1024;SIG_falcon_padded_512;SIG_ml_dsa_44;SIG_ml_dsa_65"
  cmake -S "$TP/liboqs" -B "$TP/liboqs/build" -GNinja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$TP/install" \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON -DOQS_MINIMAL_BUILD="$ALGS"
  ninja -C "$TP/liboqs/build" install
  cmake -S "$TP/liboqs" -B "$TP/liboqs/build_ref" -GNinja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$TP/install_ref" \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic -DOQS_MINIMAL_BUILD="$ALGS"
  ninja -C "$TP/liboqs/build_ref" install
fi

echo "== 2. protocol library + tools"
cmake -S pqake -B pqake/build -GNinja >/dev/null && ninja -C pqake/build
cmake -S pqake -B pqake/build_ref -GNinja -DOQS_PREFIX="$TP/install_ref" >/dev/null && ninja -C pqake/build_ref

echo "== 3. correctness + security tests (Ascon KATs, all suites, attack cases)"
pqake/build/pqake_test | tee pqake/results/test_output.txt | tail -1

echo "== 4. micro/handshake benchmarks (N=2000, pinned cores)"
mkdir -p pqake/results/bench
taskset -c 2 pqake/build/pqake_bench pqake/results/bench host-avx2 2000 &
taskset -c 6 pqake/build_ref/pqake_bench pqake/results/bench host-portable 2000 &
wait

echo "== 5. real UDP end-to-end (separate processes)"
mkdir -p pqake/results/e2e prov/P-512
pqake/build/pqake_node provision prov/P-512 P-512 10
taskset -c 8 pqake/build/pqake_node gcs prov/P-512 47000 2>pqake/results/e2e/gcs.log & GCS=$!
sleep 0.5
F=pqake/results/e2e/udp_loopback.csv
echo "suite,mode,uav,run,ok,m1,m2,m3,t_m2_us,t_uav_est_us,t_hs_us,tries_m1,tries_m3,tlm_rtt_us,tlm_n" > $F
for m in full cached ephemeral; do taskset -c 10 pqake/build/pqake_node uav prov/P-512 0 127.0.0.1 47000 200 $m 3 $F; done
F=pqake/results/e2e/udp_loopback_concurrent10.csv
echo "suite,mode,uav,run,ok,m1,m2,m3,t_m2_us,t_uav_est_us,t_hs_us,tries_m1,tries_m3,tlm_rtt_us,tlm_n" > $F
for i in $(seq 0 9); do taskset -c $((10+i)) pqake/build/pqake_node uav prov/P-512 $i 127.0.0.1 47000 100 full 0 $F & done
wait $(jobs -p | grep -v "^$GCS$") 2>/dev/null || true
kill $GCS

echo "== 6. ns-3 simulation campaign"
python3 analysis/make_costs.py pqake/results/bench sim/costs.csv
ln -sfn "$ROOT/sim" "$TP/ns-3/scratch/pqake"
(cd "$TP/ns-3" && ./ns3 build pqake-sim)
python3 analysis/run_sims.py

echo "== 7. Tamarin formal verification"
export PATH="$TP/tools/bin:$PATH" MAUDE_LIB="$TP/tools/maude"
for v in STATIC EPH; do
  tamarin-prover --prove --derivcheck-timeout=0 --auto-sources -D=$v formal/pqake.spthy > formal/proof_$v.log 2>&1
  grep -E "verified|falsified" formal/proof_$v.log
done

echo "== 8. tables + figures"
python3 analysis/analyze.py

echo "Phase 1 done. Phase 2 (Gazebo/PX4 + netns testbed, E1-E5, configuration selection): ./run_phase2.sh (REPORT_PHASE2.md)"
