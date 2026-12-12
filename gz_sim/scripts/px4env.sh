# Environment for running PX4 SITL v1.16 + Gazebo Harmonic from this project.
# PX4 is used read-only from its existing build; all PX4 working dirs live under gz_sim/run.
export PX4_ROOT=${PX4_ROOT:-$HOME/environment/src/PX4-Autopilot}
export PX4_BUILD=$PX4_ROOT/build/px4_sitl_default
export GZ_SIM_PROJECT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
export PX4_GZ_MODELS=$PX4_ROOT/Tools/simulation/gz/models
export PX4_GZ_WORLDS=$GZ_SIM_PROJECT/worlds
export PX4_GZ_PLUGINS=$PX4_BUILD/src/modules/simulation/gz_plugins
export PX4_GZ_SERVER_CONFIG=$PX4_ROOT/src/modules/simulation/gz_bridge/server.config
export GZ_SIM_RESOURCE_PATH=$GZ_SIM_PROJECT/models:$PX4_GZ_MODELS:$PX4_GZ_WORLDS
export GZ_SIM_SYSTEM_PLUGIN_PATH=$PX4_GZ_PLUGINS
export GZ_SIM_SERVER_CONFIG_PATH=$PX4_GZ_SERVER_CONFIG
export GZ_IP=127.0.0.1
export PX4_PARAM_SDLOG_MODE=-1      # never write ulogs (PX4 tree already holds 274 GB of logs)
