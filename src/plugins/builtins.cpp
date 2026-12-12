/** @file builtins.cpp @brief Registration of the built-in upstream plugins. */

#include "plugins.h"

#include "plugins/proxy.h"
#include "plugins/reverse_proxy.h"
#include "ronfire_external_plugins.h"

namespace ronfire {

PluginRegistry PluginRegistry::with_builtins() {
  PluginRegistry registry;
  registry.register_plugin("proxy", std::make_shared<proxy::ProxyFactory>());
  registry.register_plugin(
      "reverse_proxy", std::make_shared<reverse_proxy::ReverseProxyFactory>());
  RegisterExternalPlugins(registry);
  return registry;
}

RouteConfig RouteConfig::parse(const std::string& contents) {
  return parse_with_registry(contents, PluginRegistry::with_builtins());
}

}  // namespace ronfire
