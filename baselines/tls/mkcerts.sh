#!/usr/bin/env bash
# Generate a root CA + GCS (server) + UAV (client) leaf per signature algorithm.
# Root signs leaves directly (no intermediate CA), mirroring PQ-AKE where the TA signs device certs.
set -euo pipefail
source "$(dirname "$0")/env.sh"
OUT=${1:-$TLSB_DIR/certs}
P="-provider default -provider oqsprovider"
for alg in falcon512 falcon1024 falconpadded512 ML-DSA-44 ML-DSA-65 ML-DSA-87 ed25519; do
  d=$OUT/$alg; mkdir -p $d
  $OSSL req $P -x509 -new -newkey $alg -keyout $d/ca.key -out $d/ca.crt -nodes -subj "/CN=TA" -days 3650 2>/dev/null
  for who in gcs uav; do
    $OSSL req $P -new -newkey $alg -keyout $d/$who.key -out $d/$who.csr -nodes -subj "/CN=$who" 2>/dev/null
    $OSSL x509 $P -req -in $d/$who.csr -CA $d/ca.crt -CAkey $d/ca.key -CAcreateserial -out $d/$who.crt -days 3650 2>/dev/null
    rm -f $d/$who.csr
  done
  printf "%-16s leaf_der=%s B\n" $alg $($OSSL x509 $P -in $d/uav.crt -outform DER | wc -c)
done
