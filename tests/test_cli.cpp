/** @file test_cli.cpp @brief CLI tests. */

#include "test_util.h"

using namespace testutil;

/** @brief Checks defaults, a positional socket, and both flag syntaxes. */
TEST(Cli, DefaultsAndFlags) {
  const auto defaults = parse_args({"ronfire"});
  ASSERT_TRUE(defaults.has_value());
  EXPECT_EQ(defaults.value().socket_path, "/tmp/ronfire.sock");
  EXPECT_EQ(defaults.value().config_path, "ronfire.conf");
  EXPECT_FALSE(defaults.value().config_explicit);
  EXPECT_EQ(defaults.value().root_path, ".");
  EXPECT_FALSE(defaults.value().port.has_value());
  const auto full = parse_args(
      {"ronfire", "/tmp/a.sock", "--config=/x.conf", "--root", "/srv"});
  ASSERT_TRUE(full.has_value());
  EXPECT_EQ(full.value().socket_path, "/tmp/a.sock");
  EXPECT_EQ(full.value().config_path, "/x.conf");
  EXPECT_TRUE(full.value().config_explicit);
  EXPECT_EQ(full.value().root_path, "/srv");
  const auto tcp = parse_args({"ronfire", "--port", "8080", "--root=/srv"});
  ASSERT_TRUE(tcp.has_value());
  ASSERT_TRUE(tcp.value().port.has_value());
  EXPECT_EQ(*tcp.value().port, 8080);
  EXPECT_EQ(tcp.value().root_path, "/srv");
  const auto equals = parse_args({"ronfire", "--port=0"});
  ASSERT_TRUE(equals.has_value());
  EXPECT_EQ(*equals.value().port, 0);
  const auto tls = parse_args({"ronfire", "--port=8443",
                               "--tls-cert=/tmp/cert.pem",
                               "--tls-key", "/tmp/key.pem"});
  ASSERT_TRUE(tls.has_value());
  ASSERT_TRUE(tls.value().tls_cert_path.has_value());
  ASSERT_TRUE(tls.value().tls_key_path.has_value());
  EXPECT_EQ(*tls.value().tls_cert_path, "/tmp/cert.pem");
  EXPECT_EQ(*tls.value().tls_key_path, "/tmp/key.pem");
}

/** @brief Checks rejection of unknown options, missing values, and extra paths. */
TEST(Cli, Errors) {
  const auto unknown = parse_args({"ronfire", "--bogus"});
  ASSERT_FALSE(unknown.has_value());
  EXPECT_EQ(unknown.error(), "unknown option: --bogus");
  EXPECT_FALSE(parse_args({"ronfire", "--config"}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "--config="}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "/a", "/b"}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "--port"}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "--port="}).has_value());
  const auto bad_port = parse_args({"ronfire", "--port=not-a-port"});
  ASSERT_FALSE(bad_port.has_value());
  EXPECT_EQ(bad_port.error(), "invalid port: not-a-port");
  EXPECT_FALSE(parse_args({"ronfire", "--port=65536"}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "/a", "--port=80"}).has_value());
}

