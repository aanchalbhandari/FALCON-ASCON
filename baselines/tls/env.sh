# source me: TLS baseline environment (OpenSSL 3.6 + oqs-provider)
export TLSB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export M=${MINIFORGE:-$HOME/environment/miniforge3}
export OPENSSL_MODULES=$TLSB_DIR/../../third_party/oqs-provider/build/lib
export LD_LIBRARY_PATH=$TLSB_DIR/../../third_party/install/lib:$M/lib:${LD_LIBRARY_PATH:-}
export OSSL=$M/bin/openssl
