# E5 flights invalidated by a simulator start-up fault (repeated)

mavsign_n3_r2 (re-run campaign, 2026-12-10 11:52-12:04): PX4 SITL instance 0 started without its
simulated barometer and magnetometer ("Preflight Fail: barometer 0 missing", "Found 0 compass
(required: 1)", sim/px4_0.log, app_uav0_events.csv). Arming was denied for the whole 720 s flight
window; the other two vehicles of the same flight completed the mission. The fault happens before
the vehicle can arm and is independent of the link configuration (this was a MAVLink-signing
baseline flight), so the flight was repeated once with identical parameters. Rule applied: a
flight is invalid if any vehicle reports missing simulated sensors before arming; this was the
only such flight among the 30 re-run main flights.
