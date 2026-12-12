pqake_pqlink binary that produced E2, E3 and all E5 flights (archived before pqake/build was rebuilt
from the final source). It predates two Phase-2 changes in pqake/tools/pqlink.c, neither of which
affects the code paths those experiments used:
  * the opt-in --link-kbps rate hint (off unless the option is given), and
  * SO_REUSEADDR restricted to fixed ports (only matters with several UAV processes in one network
    namespace, i.e. the E4 shared topology).
