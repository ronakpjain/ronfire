include_guard(GLOBAL)

# ronfire_plugin(<target> SOURCES <file>... REGISTER <function>
#   [LIBRARIES <target>...])
# <function> must use C linkage:
#   extern "C" void <function>(ronfire::PluginRegistry& registry);
function(ronfire_plugin name)
  cmake_parse_arguments(PARSE_ARGV 1 ARG "" "REGISTER" "SOURCES;LIBRARIES")
  if(ARG_UNPARSED_ARGUMENTS)
    message(FATAL_ERROR
      "ronfire_plugin(${name}): unknown arguments: ${ARG_UNPARSED_ARGUMENTS}")
  endif()
  if(NOT ARG_SOURCES)
    message(FATAL_ERROR "ronfire_plugin(${name}): SOURCES is required")
  endif()
  if(NOT ARG_REGISTER)
    message(FATAL_ERROR "ronfire_plugin(${name}): REGISTER is required")
  endif()
  if(NOT ARG_REGISTER MATCHES "^[A-Za-z_][A-Za-z0-9_]*$")
    message(FATAL_ERROR
      "ronfire_plugin(${name}): REGISTER must be a C identifier: ${ARG_REGISTER}")
  endif()
  if(TARGET ${name})
    message(FATAL_ERROR "ronfire_plugin(${name}): target already exists")
  endif()
  get_property(registrations GLOBAL PROPERTY RONFIRE_PLUGIN_REGISTRATIONS)
  if(ARG_REGISTER IN_LIST registrations)
    message(FATAL_ERROR
      "ronfire_plugin(${name}): duplicate registration function ${ARG_REGISTER}")
  endif()

  add_library(${name} STATIC ${ARG_SOURCES})
  target_link_libraries(${name} PUBLIC ronfire_routes ${ARG_LIBRARIES})
  set_property(GLOBAL APPEND PROPERTY RONFIRE_PLUGIN_TARGETS ${name})
  set_property(GLOBAL APPEND PROPERTY RONFIRE_PLUGIN_REGISTRATIONS ${ARG_REGISTER})
endfunction()

function(ronfire_generate_plugin_registry)
  get_property(targets GLOBAL PROPERTY RONFIRE_PLUGIN_TARGETS)
  get_property(registrations GLOBAL PROPERTY RONFIRE_PLUGIN_REGISTRATIONS)

  set(generated_dir "${CMAKE_BINARY_DIR}/generated")
  file(MAKE_DIRECTORY "${generated_dir}")

  set(declarations "")
  set(calls "")
  foreach(registration IN LISTS registrations)
    string(APPEND declarations
      "extern \"C\" void ${registration}(ronfire::PluginRegistry& registry);\n")
    string(APPEND calls "  ${registration}(registry);\n")
  endforeach()

  file(CONFIGURE OUTPUT "${generated_dir}/ronfire_external_plugins.h" CONTENT [=[
#pragma once
#include "plugins.h"

@declarations@
namespace ronfire {
inline void RegisterExternalPlugins([[maybe_unused]] PluginRegistry& registry) {
@calls@}
}
]=] @ONLY)
  target_include_directories(ronfire_reverse_proxy PRIVATE "${generated_dir}")
  if(targets)
    target_link_libraries(ronfire_reverse_proxy PRIVATE ${targets})
  endif()
endfunction()
