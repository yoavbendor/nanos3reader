cmake_minimum_required(VERSION 3.16)
project(nanos3reader VERSION 0.7.0 LANGUAGES CXX)

# ---------------------------------------------------------------------------------------------------
# nanos3reader — a minimal, read-only S3 range reader (seekable std::istream over HTTP(S) range GETs +
# AWS SigV4), built on libcurl + a small SHA-256. No AWS SDK. See README.md.
# ---------------------------------------------------------------------------------------------------

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# True only when nanos3reader is the top-level project (not pulled into another build via add_subdirectory
# / FetchContent). Used to default tests/examples off and to skip install/export rules for embedders.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(NANOS3READER_TOP_LEVEL ON)
else()
    set(NANOS3READER_TOP_LEVEL OFF)
endif()

# Export a compile DB for clangd / IDE indexing on a standalone build (compile_commands.json is already
# gitignored). Skipped when embedded so we don't override an embedder's choice. (All real deps come from
# find_package(CURL/OpenSSL), so there's no FetchContent base dir to relocate here.)
if(NANOS3READER_TOP_LEVEL)
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()

option(NANOS3READER_BUILD_TESTS    "Build tests (SigV4 known-answer test)" ${NANOS3READER_TOP_LEVEL})
option(NANOS3READER_BUILD_EXAMPLES "Build the s3cat example"               ${NANOS3READER_TOP_LEVEL})
option(NANOS3READER_BUILD_TOOLS    "Build the s3put upload tool"           ${NANOS3READER_TOP_LEVEL})
# The MinIO integration test needs a live S3-compatible endpoint (CI spins one up), so it is off by
# default. When built it still self-skips at run time unless NANOS3READER_IT_URI / _EXPECT are set.
option(NANOS3READER_BUILD_INTEGRATION_TESTS
    "Build the MinIO integration test (requires a live S3-compatible endpoint at run time)" OFF)
option(NANOS3READER_BUILD_PYTHON_BINDINGS
    "Build Python bindings (pybind11 extension module)" OFF)
set(NANOS3READER_CRYPTO "openssl" CACHE STRING
    "SigV4 SHA-256 backend: openssl (default, links libcrypto) | bundled (in-tree, no crypto link)")

set(NANOS3READER_CA_BUNDLE "" CACHE FILEPATH
    "PEM CA bundle compiled into the library as the last-resort trust anchors (e.g. curl.se/ca/cacert.pem); empty: none")

# --- the library --------------------------------------------------------------------------------
# The CA bundle, compiled in when NANOS3READER_CA_BUNDLE names one (used only when no CA variable is set and no
# system bundle is found: see tls_ca_source()), else a stub with none.
if(NANOS3READER_CA_BUNDLE)
    if(NOT EXISTS "${NANOS3READER_CA_BUNDLE}")
        message(FATAL_ERROR "NANOS3READER_CA_BUNDLE: ${NANOS3READER_CA_BUNDLE} does not exist")
    endif()
    set(_nanos3reader_ca_cpp "${CMAKE_CURRENT_BINARY_DIR}/nanos3reader_ca_bundle.cpp")
    add_custom_command(
        OUTPUT "${_nanos3reader_ca_cpp}"
        COMMAND ${CMAKE_COMMAND} -DIN=${NANOS3READER_CA_BUNDLE} -DOUT=${_nanos3reader_ca_cpp}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_ca_bundle.cmake
        DEPENDS "${NANOS3READER_CA_BUNDLE}" ${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_ca_bundle.cmake
        COMMENT "Embedding the CA bundle ${NANOS3READER_CA_BUNDLE}")
    message(STATUS "nanos3reader: CA bundle compiled in from ${NANOS3READER_CA_BUNDLE}")
else()
    set(_nanos3reader_ca_cpp "${CMAKE_CURRENT_SOURCE_DIR}/src/ca_bundle_none.cpp")
endif()
add_library(nanos3reader src/s3_reader.cpp src/range.cpp src/s3_range.cpp src/http_range.cpp ${_nanos3reader_ca_cpp})
add_library(nanos3reader::nanos3reader ALIAS nanos3reader)

target_compile_features(nanos3reader PUBLIC cxx_std_17)
target_include_directories(nanos3reader PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

find_package(CURL REQUIRED)
target_link_libraries(nanos3reader PRIVATE CURL::libcurl)

# SigV4 crypto backend. "openssl" links libcrypto for SHA-256; "bundled" uses the in-tree SHA-256 so the
# library links no crypto library of its own (handy for small static builds where libcurl supplies TLS via
# mbedTLS/BearSSL/etc — see README "Small static builds").
if(NANOS3READER_CRYPTO STREQUAL "bundled")
    target_compile_definitions(nanos3reader PRIVATE NANOS3READER_CRYPTO_BUNDLED=1)
    message(STATUS "nanos3reader: bundled SHA-256 (no OpenSSL link)")
else()
    find_package(OpenSSL REQUIRED)
    target_link_libraries(nanos3reader PRIVATE OpenSSL::Crypto)
    message(STATUS "nanos3reader: OpenSSL libcrypto SHA-256")
endif()

# --- example ------------------------------------------------------------------------------------
if(NANOS3READER_BUILD_EXAMPLES)
    add_executable(s3cat examples/s3cat.cpp)
    target_link_libraries(s3cat PRIVATE nanos3reader::nanos3reader)
endif()

# --- tools --------------------------------------------------------------------------------------
if(NANOS3READER_BUILD_TOOLS)
    add_executable(s3put tools/s3put.cpp)
    target_link_libraries(s3put PRIVATE nanos3reader::nanos3reader)
    target_compile_features(s3put PRIVATE cxx_std_17)
endif()

# --- tests --------------------------------------------------------------------------------------
if(NANOS3READER_BUILD_TESTS)
    enable_testing()
    add_executable(nanos3reader_sigv4_test tests/sigv4_test.cpp)
    target_link_libraries(nanos3reader_sigv4_test PRIVATE nanos3reader::nanos3reader)
    add_test(NAME sigv4 COMMAND nanos3reader_sigv4_test)

    # Offline tests of the generic range adapters (block cache, spilling writer with fake sinks).
    add_executable(nanos3reader_range_test tests/range_test.cpp)
    target_link_libraries(nanos3reader_range_test PRIVATE nanos3reader::nanos3reader)
    add_test(NAME range_offline COMMAND nanos3reader_range_test)

    # HttpRangeSource against a server the test runs on a local port (POSIX sockets, so not on Windows).
    if(NOT WIN32)
        find_package(Threads REQUIRED)
        add_executable(nanos3reader_http_range_test tests/http_range_test.cpp)
        target_link_libraries(nanos3reader_http_range_test PRIVATE nanos3reader::nanos3reader Threads::Threads)
        add_test(NAME http_range COMMAND nanos3reader_http_range_test)
    endif()

    # MinIO integration test: a full end-to-end read against a live S3-compatible store. It exits 77 (and
    # CMake marks it skipped) unless NANOS3READER_IT_URI / NANOS3READER_IT_EXPECT are set in the environment.
    if(NANOS3READER_BUILD_INTEGRATION_TESTS)
        add_executable(nanos3reader_minio_test tests/minio_integration_test.cpp)
        find_package(Threads REQUIRED)
        target_link_libraries(nanos3reader_minio_test PRIVATE nanos3reader::nanos3reader Threads::Threads)
        add_test(NAME minio_integration COMMAND nanos3reader_minio_test)
        set_tests_properties(minio_integration PROPERTIES SKIP_RETURN_CODE 77)

        add_executable(nanos3reader_range_integration_test tests/range_integration_test.cpp)
        target_link_libraries(nanos3reader_range_integration_test PRIVATE nanos3reader::nanos3reader)
        add_test(NAME range_integration COMMAND nanos3reader_range_integration_test)
        set_tests_properties(range_integration PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endif()

# --- Python bindings ----------------------------------------------------------------------------
if(NANOS3READER_BUILD_PYTHON_BINDINGS)
    # Required when linking the static lib into a shared Python extension module.
    set_target_properties(nanos3reader PROPERTIES POSITION_INDEPENDENT_CODE ON)

    include(FetchContent)
    FetchContent_Declare(
        pybind11
        GIT_REPOSITORY https://github.com/pybind/pybind11.git
        GIT_TAG v2.13.6)
    FetchContent_MakeAvailable(pybind11)

    pybind11_add_module(_nanos3reader MODULE bindings/src/bindings.cpp)
    target_link_libraries(_nanos3reader PRIVATE nanos3reader::nanos3reader)
    target_include_directories(_nanos3reader PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

    # Place the extension next to the pure-Python package for local/editable installs.
    set_target_properties(_nanos3reader PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/bindings/nanos3reader)
    # A wheel (scikit-build-core, `pip install .`) installs it into the package; without this rule only the
    # pure-Python files were packaged and `import nanos3reader` failed outside an editable install.
    if(SKBUILD)
        install(TARGETS _nanos3reader LIBRARY DESTINATION nanos3reader)
    endif()
endif()

# --- install / find_package(nanos3reader) -------------------------------------------------------
# Only when standalone — an embedder (FetchContent/add_subdirectory) shouldn't have nanos3reader's install
# and export rules folded into its own install.
if(NANOS3READER_TOP_LEVEL)
    install(TARGETS nanos3reader EXPORT nanos3readerTargets
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    if(NANOS3READER_BUILD_TOOLS)
        install(TARGETS s3put RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
    install(EXPORT nanos3readerTargets
            FILE nanos3readerTargets.cmake
            NAMESPACE nanos3reader::
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nanos3reader)

    configure_package_config_file(
        cmake/nanos3readerConfig.cmake.in
        "${CMAKE_CURRENT_BINARY_DIR}/nanos3readerConfig.cmake"
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nanos3reader)
    write_basic_package_version_file(
        "${CMAKE_CURRENT_BINARY_DIR}/nanos3readerConfigVersion.cmake"
        VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
    install(FILES
        "${CMAKE_CURRENT_BINARY_DIR}/nanos3readerConfig.cmake"
        "${CMAKE_CURRENT_BINARY_DIR}/nanos3readerConfigVersion.cmake"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/nanos3reader)
endif()
