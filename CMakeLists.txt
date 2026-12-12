cmake_minimum_required(VERSION 3.20)

project(ronfire VERSION 2.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# POSIX interfaces used by the hand-written runtime (poll, sockets, realpath).
add_compile_definitions(_POSIX_C_SOURCE=200809L _DEFAULT_SOURCE)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
  add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)

# External plugin source directories. Each entry must contain a CMakeLists.txt
# that declares one library with ronfire_plugin(). Paths are relative to this
# source tree unless absolute. Registration is generated and called explicitly
# during startup; no static initializers are involved.
set(RONFIRE_PLUGIN_DIRS "" CACHE STRING
  "Semicolon-separated external plugin directories to build into ronfire")
include(cmake/RonfirePlugins.cmake)

add_library(ronfire_runtime STATIC
  src/runtime/loop.cpp
  src/runtime/io.cpp
)
target_include_directories(ronfire_runtime PUBLIC src)
target_link_libraries(ronfire_runtime PUBLIC Threads::Threads)

add_library(ronfire_tls STATIC
  src/tls.cpp
  src/tls_io.cpp
)
target_include_directories(ronfire_tls PUBLIC src)
target_link_libraries(ronfire_tls PUBLIC ronfire_runtime OpenSSL::SSL)

add_library(ronfire_http STATIC
  src/hpack.cpp
  src/http.cpp
  src/http_reader.cpp
  src/transport.cpp
)
target_include_directories(ronfire_http PUBLIC src)
target_link_libraries(ronfire_http PUBLIC ronfire_runtime PRIVATE ronfire_tls)

add_library(ronfire_routes STATIC src/plugins.cpp)
target_include_directories(ronfire_routes PUBLIC src)
target_link_libraries(ronfire_routes PUBLIC ronfire_http)

add_library(ronfire_http_client STATIC src/plugins/upstream.cpp)
target_include_directories(ronfire_http_client PUBLIC src)
target_link_libraries(ronfire_http_client PUBLIC ronfire_http PRIVATE OpenSSL::SSL)

add_library(ronfire_reverse_proxy STATIC
  src/auth.cpp
  src/plugins/builtins.cpp
  src/plugins/proxy.cpp
  src/plugins/reverse_proxy.cpp
  src/websocket.cpp
)
target_include_directories(ronfire_reverse_proxy PUBLIC src)
target_link_libraries(ronfire_reverse_proxy
  PUBLIC ronfire_routes
  PRIVATE ronfire_http_client OpenSSL::SSL OpenSSL::Crypto
)

# Build out-of-tree plugins and generate their explicit registrar. The helper
# adds the generated source to ronfire_reverse_proxy and links each external
# plugin library into it, so the registrar can call their registration
# functions from PluginRegistry::with_builtins().
set(ronfire_plugin_sources "")
foreach(plugin_dir IN LISTS RONFIRE_PLUGIN_DIRS)
  cmake_path(ABSOLUTE_PATH plugin_dir BASE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
             NORMALIZE OUTPUT_VARIABLE plugin_source)
  if(plugin_source IN_LIST ronfire_plugin_sources)
    message(FATAL_ERROR "RONFIRE_PLUGIN_DIRS contains a duplicate: ${plugin_dir}")
  endif()
  list(APPEND ronfire_plugin_sources "${plugin_source}")
  if(NOT EXISTS "${plugin_source}/CMakeLists.txt")
    message(FATAL_ERROR
      "RONFIRE_PLUGIN_DIRS entry has no CMakeLists.txt: ${plugin_dir}")
  endif()
  string(MAKE_C_IDENTIFIER "${plugin_source}" plugin_binary_name)
  add_subdirectory("${plugin_source}"
                   "${CMAKE_BINARY_DIR}/plugins/${plugin_binary_name}")
endforeach()
ronfire_generate_plugin_registry()

add_library(ronfire_website STATIC src/static_files.cpp)
target_include_directories(ronfire_website PUBLIC src)
target_link_libraries(ronfire_website PUBLIC ronfire_http)

add_library(ronfire_lib STATIC
  src/acme/challenges.cpp
  src/acme/client.cpp
  src/acme/crypto.cpp
  src/acme/http01.cpp
  src/acme/json.cpp
  src/acme/upstream_transport.cpp
  src/acme/state.cpp
  src/cli.cpp
  src/handler.cpp
  src/http2.cpp
  src/redirect.cpp
  src/server.cpp
  src/tunnel.cpp
)
target_include_directories(ronfire_lib PUBLIC src)
target_link_libraries(ronfire_lib
  PUBLIC ronfire_routes ronfire_tls ronfire_website
  PRIVATE ronfire_reverse_proxy ronfire_http_client OpenSSL::Crypto
)

add_executable(ronfire src/main.cpp)
target_link_libraries(ronfire PRIVATE ronfire_lib)

include(CTest)
if(BUILD_TESTING)
  find_package(GTest QUIET)
  if(GTest_FOUND)
    add_executable(ronfire_tests
      tests/test_acme_challenges.cpp
      tests/test_acme_crypto.cpp
      tests/test_acme_protocol.cpp
      tests/test_acme_state.cpp
      tests/test_acme_upstream_transport.cpp
      tests/test_runtime.cpp
      tests/test_cli.cpp
      tests/test_auth.cpp
      tests/test_hpack.cpp
      tests/test_http.cpp
      tests/test_http2.cpp
      tests/test_redirect.cpp
      tests/test_static.cpp
      tests/test_tls.cpp
      tests/test_transport.cpp
      tests/test_tunnel.cpp
      tests/test_upstream_pool.cpp
      tests/test_websocket.cpp
      tests/test_websocket_proxy.cpp
      tests/test_plugins.cpp
      tests/test_proxy.cpp
      tests/test_reverse_proxy.cpp
      tests/test_util.h)
    target_link_libraries(ronfire_tests PRIVATE ronfire_lib GTest::gtest_main)
    include(GoogleTest)
    gtest_discover_tests(ronfire_tests)
    add_test(NAME ronfire_smoke
             COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke.sh
                     $<TARGET_FILE:ronfire>)
    set_tests_properties(ronfire_smoke PROPERTIES TIMEOUT 30)
  else()
    message(STATUS "GTest not found; tests disabled.")
  endif()
endif()
