cmake_minimum_required(VERSION 3.16)
project(pqake C)

set(CMAKE_C_STANDARD 11)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_FLAGS_RELEASE "-O3")

# liboqs install prefix: ../third_party/install (AVX2, runtime dispatch) or install_ref (portable C)
set(OQS_PREFIX "${CMAKE_SOURCE_DIR}/../third_party/install" CACHE PATH "liboqs install prefix")
set(ASCON_DIR "${CMAKE_SOURCE_DIR}/../third_party/ascon-c/crypto_aead_hash/asconaeadxof128/opt64")

find_package(OpenSSL REQUIRED)

add_library(ascon STATIC ${ASCON_DIR}/aead.c ${ASCON_DIR}/hash.c ${ASCON_DIR}/permutations.c
                         ${ASCON_DIR}/printstate.c)
target_include_directories(ascon PRIVATE ${ASCON_DIR} ${ASCON_DIR}/../../../tests)

add_library(pqake STATIC src/pqake.c src/suites.c)
target_include_directories(pqake PUBLIC include ${OQS_PREFIX}/include)
target_link_libraries(pqake PUBLIC ascon ${OQS_PREFIX}/lib/liboqs.so OpenSSL::Crypto)
set_target_properties(pqake PROPERTIES BUILD_RPATH "${OQS_PREFIX}/lib")
target_compile_options(pqake PRIVATE -Wall -Wextra -Wno-deprecated-declarations)

foreach(t test bench bench2 node pqlink)
  add_executable(pqake_${t} tools/${t}.c)
  target_link_libraries(pqake_${t} pqake m)
  target_compile_definitions(pqake_${t} PRIVATE ASCON_KAT_DIR="${ASCON_DIR}/..")
  set_target_properties(pqake_${t} PROPERTIES BUILD_RPATH "${OQS_PREFIX}/lib")
endforeach()
