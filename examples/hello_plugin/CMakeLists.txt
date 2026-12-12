# Example out-of-tree ronfire plugin.
#
# Build it into ronfire from the ronfire source tree:
#   cmake -S . -B build-plugins -DRONFIRE_PLUGIN_DIRS=examples/hello_plugin
#   cmake --build build-plugins --parallel

if(NOT COMMAND ronfire_plugin)
  message(FATAL_ERROR
    "hello_plugin must be added through ronfire's RONFIRE_PLUGIN_DIRS; "
    "configure the ronfire source tree, not this directory")
endif()

ronfire_plugin(ronfire_hello_plugin
  SOURCES hello_plugin.cpp
  REGISTER ronfire_plugin_register_hello)
