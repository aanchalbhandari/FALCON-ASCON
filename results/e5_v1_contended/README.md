# E5 main campaign, first run (archived, superseded)

These 30 flights (19:12-20:15 on 2026-12-09) ran while E3-X and the E4 scalability re-run
(up to 200 UAV processes) were loading the same host. 6 of 50 flight-UAV rows did not
complete their mission: PX4 reported "Takeoff detected" but the Gazebo pose stayed at the
origin (x=y=0, z=-0.01; link.csv) until the per-flight timeout (600 s / 720 s). All six
failures fell in 19:34-20:09, the window of E4's N=100/200 runs; there were none
outside it, and they hit baseline configurations (plain, mavsign) as well as PQ ones.
This is a host-contention artefact of our scheduling, not a protocol effect, so the whole
main campaign was re-run on an otherwise idle host (results/e5/). The attack and
key-mismatch flights (20:15-20:38) ran after the other experiments had finished and were kept.
Kept here for transparency; not used in any reported number.
