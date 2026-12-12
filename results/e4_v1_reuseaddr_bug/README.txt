First E4 run (pqlink built before the ephemeral-port fix).
The shared-channel topology runs all UAV processes in one network namespace behind one IP address.
pqlink set SO_REUSEADDR before bind(port 0); Linux can then give two sockets the same ephemeral port,
so two UAVs shared one (IP, port) at the GCS: their M1s overwrote each other's pending session and
M3s were rejected with PQAKE_ERR_IDENTITY (-11) until the 15 s deadline. Expected collision pairs
~ N^2 / (2 * 28232): failures appeared at N >= 50 only in the shared topology.
The independent-link rows (one namespace and address per UAV) are unaffected and were copied to
results/e4; the shared topology was re-run with the fixed binary (pqake/build_fix).
