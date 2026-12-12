/** @file hello_plugin.cpp @brief Minimal out-of-tree ronfire plugin example. */

#include <map>
#include <memory>
#include <string>
#include <utility>

#include "plugins.h"

namespace {

constexpr const char* kDefaultRoute = "/hello";
constexpr const char* kDefaultMessage = "hello from an external plugin\n";
constexpr const char* kContentType = "text/plain; charset=utf-8";

/** @brief Returns a fixed plain-text body on one exact route. */
class HelloHandler final : public ronfire::PluginHandler {
 public:
  /**
   * @param route Exact request path owned by this handler.
   * @param message Body text returned for GET and HEAD requests.
   */
  HelloHandler(std::string route, std::string message)
      : route_(std::move(route)), message_(std::move(message)) {}

  std::string route() const override { return route_; }

  ronfire::runtime::Task<ronfire::HttpResponse> dispatch(
      const ronfire::PluginRequest&, ronfire::TtlCache&) override {
    ronfire::HttpResponse response;
    response.status = "HTTP/1.1 200 OK\r\n";
    response.headers = std::string("Content-Type: ") + kContentType +
                       "\r\nContent-Length: " +
                       std::to_string(message_.size()) + "\r\n\r\n";
    response.body.assign(message_.begin(), message_.end());
    co_return response;
  }

 private:
  std::string route_;
  std::string message_;
};

/** @brief Validates one `[plugin.hello.INSTANCE]` section. */
class HelloFactory final : public ronfire::PluginFactory {
 public:
  std::shared_ptr<ronfire::PluginHandler> build(
      const std::string&,
      const std::map<std::string, std::string>& fields) override {
    for (const auto& [field, value] : fields) {
      (void)value;
      if (field != "route" && field != "message") {
        throw ronfire::ConfigError("unknown hello field: " + field);
      }
    }
    std::string route = kDefaultRoute;
    if (const auto it = fields.find("route"); it != fields.end()) {
      if (it->second.empty()) {
        throw ronfire::ConfigError("hello route must not be empty");
      }
      route = it->second;
    }
    ronfire::validate_route_path(route);
    std::string message = kDefaultMessage;
    if (const auto it = fields.find("message"); it != fields.end()) {
      message = it->second;
    }
    return std::make_shared<HelloHandler>(std::move(route), std::move(message));
  }
};

}  // namespace

// Called by the generated registrar from PluginRegistry::with_builtins().
extern "C" void ronfire_plugin_register_hello(
    ronfire::PluginRegistry& registry) {
  registry.register_plugin("hello", std::make_shared<HelloFactory>());
}
