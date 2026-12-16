cmake_minimum_required(VERSION 3.18)
project(sm2_psi VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)
include(CTest)
option(SM2_PSI_ENABLE_TIMING "Collect per-stage PSI timings and I/O counters" OFF)
option(SM2_PSI_ENABLE_OPENMP "Enable OpenMP for batch cryptography" OFF)
set(GMSSL_ROOT "" CACHE PATH "GmSSL installation prefix")
set(GMSSL_ABI_DEFINITIONS
    "ENABLE_AES;ENABLE_SM9;ENABLE_SECP256R1;ENABLE_SECP384R1;ENABLE_LMS;ENABLE_XMSS;ENABLE_SPHINCS;ENABLE_KYBER;ENABLE_SHA1;ENABLE_SHA2"
    CACHE STRING "GmSSL ABI-affecting feature defines")
if(GMSSL_ROOT)
    find_path(GMSSL_INCLUDE_DIR gmssl/tls.h PATHS "${GMSSL_ROOT}/include" NO_DEFAULT_PATH REQUIRED)
    find_library(GMSSL_LIBRARY NAMES gmssl PATHS "${GMSSL_ROOT}/lib" "${GMSSL_ROOT}/lib64" NO_DEFAULT_PATH REQUIRED)
else()
    find_path(GMSSL_INCLUDE_DIR gmssl/tls.h REQUIRED)
    find_library(GMSSL_LIBRARY NAMES gmssl REQUIRED)
endif()

# GmSSL exposes TLS structs whose layouts depend on its feature options.
# Check both sizes before ever running with the selected library.
if(NOT CMAKE_CROSSCOMPILING)
    include(CheckCSourceRuns)
    set(CMAKE_REQUIRED_INCLUDES "${GMSSL_INCLUDE_DIR}")
    set(CMAKE_REQUIRED_LIBRARIES "${GMSSL_LIBRARY}")
    foreach(define IN LISTS GMSSL_ABI_DEFINITIONS)
        list(APPEND CMAKE_REQUIRED_DEFINITIONS "-D${define}")
    endforeach()
    unset(SM2_PSI_GMSSL_ABI_OK CACHE)
    check_c_source_runs([=[
        #include <stdlib.h>
        #include <string.h>
        #include <gmssl/tls.h>
        int main(void) {
            unsigned char *a = malloc(sizeof(TLS_CTX) + (1 << 20));
            unsigned char *b = malloc(sizeof(TLS_CONNECT) + (1 << 20));
            TLS_CTX *ctx = (TLS_CTX *)a;
            TLS_CONNECT *conn = (TLS_CONNECT *)b;
            const int suite = TLS_cipher_sm4_gcm_sm3;
            const int group = TLS_curve_sm2p256v1;
            const int sig = TLS_sig_sm2sig_sm3;
            if (!a || !b) {
                return 1;
            }
            memset(a, 0xA5, sizeof(*ctx) + (1 << 20));
            memset(b, 0xA5, sizeof(*conn) + (1 << 20));
            if (tls_ctx_init(ctx, TLS_protocol_tls13, 1) != 1 ||
                a[sizeof(*ctx) - 1] != 0 || a[sizeof(*ctx)] != 0xA5 ||
                tls_ctx_set_cipher_suites(ctx, &suite, 1) != 1 ||
                tls_ctx_set_supported_groups(ctx, &group, 1) != 1 ||
                tls_ctx_set_signature_algorithms(ctx, &sig, 1) != 1 ||
                tls_init(conn, ctx) != 1 ||
                b[sizeof(*conn) - 1] != 0 || b[sizeof(*conn)] != 0xA5) {
                free(b);
                free(a);
                return 1;
            }
            tls_cleanup(conn);
            tls_ctx_cleanup(ctx);
            free(b);
            free(a);
            return 0;
        }
    ]=] SM2_PSI_GMSSL_ABI_OK)
    unset(CMAKE_REQUIRED_DEFINITIONS)
    unset(CMAKE_REQUIRED_INCLUDES)
    unset(CMAKE_REQUIRED_LIBRARIES)
    if(NOT SM2_PSI_GMSSL_ABI_OK)
        message(FATAL_ERROR "GmSSL TLS headers and library are incompatible. Set GMSSL_ROOT to a matching GmSSL 3.3 installation and GMSSL_ABI_DEFINITIONS to its feature defines.")
    endif()
endif()

add_library(sm2_psi src/sm2_psi.c src/sm2_psi_timeout.c src/sm2_psi_protocol.c src/sm2_psi_csv.c src/sm2_psi_normalize.c src/sm2_psi_hash_table.c src/sm2_psi_timing.c)
target_compile_features(sm2_psi PUBLIC c_std_99)
target_include_directories(sm2_psi PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_include_directories(sm2_psi SYSTEM PRIVATE "${GMSSL_INCLUDE_DIR}")
target_compile_definitions(sm2_psi PRIVATE ${GMSSL_ABI_DEFINITIONS})
if(SM2_PSI_ENABLE_TIMING)
    target_compile_definitions(sm2_psi PUBLIC SM2_PSI_ENABLE_TIMING=1)
endif()
if(SM2_PSI_ENABLE_OPENMP)
    find_package(OpenMP REQUIRED COMPONENTS C)
    target_compile_definitions(sm2_psi PUBLIC SM2_PSI_ENABLE_OPENMP=1)
    target_link_libraries(sm2_psi PRIVATE OpenMP::OpenMP_C)
endif()
target_link_libraries(sm2_psi PRIVATE "${GMSSL_LIBRARY}")
get_filename_component(GMSSL_LIBRARY_DIR "${GMSSL_LIBRARY}" DIRECTORY)
set_target_properties(sm2_psi PROPERTIES INSTALL_RPATH "${GMSSL_LIBRARY_DIR}")
if(WIN32)
    target_link_libraries(sm2_psi PRIVATE ws2_32)
    set_target_properties(sm2_psi PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
endif()
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(sm2_psi PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(sm2_psi_bin tools/sm2_psi.c)
if(APPLE)
    set(SM2_PSI_INSTALL_LIB_RPATH "@loader_path/../${CMAKE_INSTALL_LIBDIR}")
elseif(UNIX)
    set(SM2_PSI_INSTALL_LIB_RPATH "$ORIGIN/../${CMAKE_INSTALL_LIBDIR}")
endif()
set_target_properties(sm2_psi_bin PROPERTIES OUTPUT_NAME sm2_psi
    INSTALL_RPATH "${SM2_PSI_INSTALL_LIB_RPATH};${GMSSL_LIBRARY_DIR}")
target_include_directories(sm2_psi_bin SYSTEM PRIVATE "${GMSSL_INCLUDE_DIR}")
target_link_libraries(sm2_psi_bin PRIVATE sm2_psi)
install(TARGETS sm2_psi sm2_psi_bin)
install(DIRECTORY include/ DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")

if(BUILD_TESTING)
    add_executable(sm2_psi_test tests/sm2_psi_test.c)
    target_include_directories(sm2_psi_test PRIVATE src)
    target_include_directories(sm2_psi_test SYSTEM PRIVATE "${GMSSL_INCLUDE_DIR}")
    target_compile_definitions(sm2_psi_test PRIVATE ${GMSSL_ABI_DEFINITIONS})
    target_link_libraries(sm2_psi_test PRIVATE sm2_psi "${GMSSL_LIBRARY}")
    add_test(NAME sm2_psi_unit COMMAND sm2_psi_test)
    if(SM2_PSI_ENABLE_OPENMP AND SM2_PSI_ENABLE_TIMING)
        add_executable(sm2_psi_compute_bench tests/sm2_psi_compute_bench.c)
        target_include_directories(sm2_psi_compute_bench PRIVATE src)
        target_include_directories(sm2_psi_compute_bench SYSTEM PRIVATE "${GMSSL_INCLUDE_DIR}")
        target_compile_definitions(sm2_psi_compute_bench PRIVATE ${GMSSL_ABI_DEFINITIONS})
        target_link_libraries(sm2_psi_compute_bench PRIVATE sm2_psi OpenMP::OpenMP_C "${GMSSL_LIBRARY}")
    endif()
    find_program(GMSSL_COMMAND gmssl HINTS "${GMSSL_ROOT}/bin")
    find_program(BASH_COMMAND bash)
    if(UNIX AND GMSSL_COMMAND AND BASH_COMMAND)
        foreach(transport IN ITEMS tcp socketpair)
            if(transport STREQUAL "tcp")
                set(test_name sm2_psi_tcp)
            else()
                set(test_name sm2_psi_tls)
            endif()
            add_test(NAME ${test_name} COMMAND "${BASH_COMMAND}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_test.sh"
                "$<TARGET_FILE:sm2_psi_bin>" "${GMSSL_COMMAND}" "$<TARGET_FILE:sm2_psi_test>"
                ${transport} $<BOOL:${SM2_PSI_ENABLE_OPENMP}>)
            set_tests_properties(${test_name} PROPERTIES TIMEOUT 60)
        endforeach()
    endif()
endif()
