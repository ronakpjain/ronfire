/**
 * @file main.cpp
 * @brief Process entry point for the ronfire web server.
 *
 * Ignores SIGPIPE so writes to a closed socket report an error instead of
 * terminating the process. The main coroutine accepts connections and
 * dispatches them to a pool of worker event loops.
 */

#include <csignal>
#include <cstdio>
#include <string>
#include <vector>

#include "runtime/loop.h"
#include "server.h"

/**
 * @brief Starts the server and reports uncaught standard exceptions to stderr.
 * @param argc Argument count, including the program name.
 * @param argv Argument strings supplied by the process environment.
 * @return Zero if the server task completes normally, or one on a reported exception.
 */
int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  std::vector<std::string> args;
  for (int i = 0; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }
  try {
    ronfire::runtime::block_on(ronfire::run(args));
    return 0;
  } catch (const std::exception& error) {
    std::fprintf(stderr, "Error: %s\n", error.what());
    return 1;
  }
}
