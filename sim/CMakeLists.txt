# ns-3 scratch target linking the real PQ-AKE implementation (libpqake + ascon-c + liboqs + OpenSSL)
set(PQAKE_ROOT /home/yatin/Desktop/CODE2NN/pqake)
set(OQS_PREFIX /home/yatin/Desktop/CODE2NN/third_party/install)
include_directories(${PQAKE_ROOT}/include ${OQS_PREFIX}/include)
find_package(OpenSSL REQUIRED)
build_exec(
  EXECNAME pqake-sim
  SOURCE_FILES pqake-sim.cc
  LIBRARIES_TO_LINK ${libcore} ${libnetwork} ${libinternet} ${libwifi} ${libmobility}
                    ${libapplications} ${libaodv} ${libolsr} ${libflow-monitor}
                    ${libpoint-to-point} ${libpropagation}
                    ${PQAKE_ROOT}/build/libpqake.a ${PQAKE_ROOT}/build/libascon.a
                    ${OQS_PREFIX}/lib/liboqs.so OpenSSL::Crypto
  EXECUTABLE_DIRECTORY_PATH ${CMAKE_OUTPUT_DIRECTORY}/scratch/pqake
)
