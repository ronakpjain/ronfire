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
  EXPECT_EQ(defaults.value().threads, 2);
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
  EXPECT_FALSE(parse_args({"ronfire", "--threads"}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "--threads="}).has_value());
  EXPECT_FALSE(parse_args({"ronfire", "--threads=65"}).has_value());
  const auto bad_threads = parse_args({"ronfire", "--threads=many"});
  ASSERT_FALSE(bad_threads.has_value());
  EXPECT_EQ(bad_threads.error(), "invalid worker count: many");
}

/** @brief Checks the worker count option and its bounds. */
TEST(Cli, Threads) {
  const auto auto_threads = parse_args({"ronfire", "--threads=0"});
  ASSERT_TRUE(auto_threads.has_value());
  EXPECT_EQ(auto_threads.value().threads, 0);
  const auto single = parse_args({"ronfire", "--threads", "1"});
  ASSERT_TRUE(single.has_value());
  EXPECT_EQ(single.value().threads, 1);
  const auto many = parse_args({"ronfire", "--threads=64"});
  ASSERT_TRUE(many.has_value());
  EXPECT_EQ(many.value().threads, 64);
}


/** @brief Parses a default identity followed by repeatable named identities. */
TEST(Cli, TlsHostIdentities) {
  const auto parsed = parse_args(
      {"ronfire", "--port=8443", "--tls-cert", "default.pem",
       "--tls-key=default.key", "--tls-host", "Example.TEST.",
       "--tls-cert=example.pem", "--tls-key", "example.key",
       "--tls-host=api.example.test", "--tls-cert", "api.pem",
       "--tls-key=api.key"});
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  ASSERT_TRUE(parsed.value().tls_cert_path.has_value());
  ASSERT_TRUE(parsed.value().tls_key_path.has_value());
  EXPECT_EQ(*parsed.value().tls_cert_path, "default.pem");
  EXPECT_EQ(*parsed.value().tls_key_path, "default.key");
  ASSERT_EQ(parsed.value().tls_identities.size(), 2u);
  EXPECT_EQ(parsed.value().tls_identities[0].hostname, "example.test");
  EXPECT_EQ(parsed.value().tls_identities[0].cert_path, "example.pem");
  EXPECT_EQ(parsed.value().tls_identities[0].key_path, "example.key");
  EXPECT_EQ(parsed.value().tls_identities[1].hostname, "api.example.test");
  EXPECT_EQ(parsed.value().tls_identities[1].cert_path, "api.pem");
  EXPECT_EQ(parsed.value().tls_identities[1].key_path, "api.key");
}

/** @brief Rejects malformed, duplicate, and incomplete named identities. */
TEST(Cli, TlsHostErrors) {
  const auto duplicate = parse_args(
      {"ronfire", "--port=8443", "--tls-host", "alpha.example.test",
       "--tls-cert=a.pem", "--tls-key=a.key", "--tls-host",
       "ALPHA.EXAMPLE.TEST.", "--tls-cert=a.pem", "--tls-key=a.key"});
  ASSERT_FALSE(duplicate.has_value());
  EXPECT_EQ(duplicate.error(), "duplicate TLS hostname: alpha.example.test");

  const auto wildcard = parse_args(
      {"ronfire", "--port=8443", "--tls-host", "*.example.test",
       "--tls-cert=a.pem", "--tls-key=a.key"});
  ASSERT_FALSE(wildcard.has_value());
  EXPECT_NE(wildcard.error().find("wildcard"), std::string::npos);

  const auto missing_cert = parse_args(
      {"ronfire", "--port=8443", "--tls-host", "alpha.example.test",
       "--tls-key=a.key"});
  ASSERT_FALSE(missing_cert.has_value());
  EXPECT_EQ(missing_cert.error(),
            "TLS hostname alpha.example.test requires --tls-cert");

  const auto missing_key = parse_args(
      {"ronfire", "--port=8443", "--tls-host", "alpha.example.test",
       "--tls-cert=a.pem"});
  ASSERT_FALSE(missing_key.has_value());
  EXPECT_EQ(missing_key.error(),
            "TLS hostname alpha.example.test requires --tls-key");

  const auto duplicate_cert = parse_args(
      {"ronfire", "--port=8443", "--tls-host", "alpha.example.test",
       "--tls-cert=a.pem", "--tls-cert=b.pem", "--tls-key=a.key"});
  ASSERT_FALSE(duplicate_cert.has_value());
  EXPECT_EQ(duplicate_cert.error(),
            "duplicate --tls-cert for TLS hostname: alpha.example.test");

  const auto missing_name = parse_args({"ronfire", "--tls-host"});
  ASSERT_FALSE(missing_name.has_value());
  EXPECT_EQ(missing_name.error(), "--tls-host requires a hostname");
}

/** @brief Parses an additional plaintext port and rejects conflicting uses. */
TEST(Cli, HttpPort) {
  const auto parsed = parse_args(
      {"ronfire", "--port=8443", "--http-port", "8080", "--tls-cert=cert.pem",
       "--tls-key=key.pem"});
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  ASSERT_TRUE(parsed.value().port.has_value());
  ASSERT_TRUE(parsed.value().http_port.has_value());
  EXPECT_EQ(*parsed.value().port, 8443);
  EXPECT_EQ(*parsed.value().http_port, 8080);

  const auto without_port = parse_args({"ronfire", "--http-port=8080"});
  ASSERT_FALSE(without_port.has_value());
  EXPECT_EQ(without_port.error(),
            "cannot combine --http-port without --port");

  const auto same_port =
      parse_args({"ronfire", "--port=8443", "--http-port=8443"});
  ASSERT_FALSE(same_port.has_value());
  EXPECT_EQ(same_port.error(), "--http-port must differ from --port");

  const auto missing = parse_args({"ronfire", "--port=8443", "--http-port"});
  ASSERT_FALSE(missing.has_value());
  EXPECT_EQ(missing.error(), "--http-port requires a port");

  const auto invalid =
      parse_args({"ronfire", "--port=8443", "--http-port=web"});
  ASSERT_FALSE(invalid.has_value());
  EXPECT_EQ(invalid.error(), "invalid port: web");
}

/** @brief Parses the redirect flag and repeatable normalized host allow-list. */
TEST(Cli, RedirectOptions) {
  const auto parsed = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080", "--tls-cert=cert.pem",
       "--tls-key=key.pem", "--redirect-to-https", "--redirect-host",
       "Example.TEST.", "--redirect-host=www.example.test"});
  ASSERT_TRUE(parsed.has_value()) << parsed.error();
  EXPECT_TRUE(parsed.value().redirect_to_https);
  ASSERT_EQ(parsed.value().redirect_hosts.size(), 2u);
  EXPECT_EQ(parsed.value().redirect_hosts[0], "example.test");
  EXPECT_EQ(parsed.value().redirect_hosts[1], "www.example.test");
}

/** @brief Rejects redirect options that cannot form a safe authority. */
TEST(Cli, RedirectErrors) {
  const auto without_host = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080", "--redirect-to-https"});
  ASSERT_FALSE(without_host.has_value());
  EXPECT_EQ(without_host.error(),
            "--redirect-to-https requires --redirect-host");

  const auto without_flag = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080",
       "--redirect-host=example.test"});
  ASSERT_FALSE(without_flag.has_value());
  EXPECT_EQ(without_flag.error(),
            "--redirect-host requires --redirect-to-https");

  const auto without_http = parse_args(
      {"ronfire", "--port=8443", "--redirect-to-https",
       "--redirect-host=example.test"});
  ASSERT_FALSE(without_http.has_value());
  EXPECT_EQ(without_http.error(),
            "--redirect-to-https requires --http-port");

  const auto duplicate = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080", "--redirect-to-https",
       "--redirect-host=Example.TEST.", "--redirect-host=example.test"});
  ASSERT_FALSE(duplicate.has_value());
  EXPECT_EQ(duplicate.error(), "duplicate redirect hostname: example.test");

  const auto wildcard = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080", "--redirect-to-https",
       "--redirect-host=*.example.test"});
  ASSERT_FALSE(wildcard.has_value());
  EXPECT_NE(wildcard.error().find("wildcard"), std::string::npos);

  const auto value = parse_args({"ronfire", "--redirect-to-https=yes"});
  ASSERT_FALSE(value.has_value());
  EXPECT_EQ(value.error(), "--redirect-to-https does not take a value");

  const auto missing = parse_args(
      {"ronfire", "--port=8443", "--http-port=8080", "--redirect-host"});
  ASSERT_FALSE(missing.has_value());
  EXPECT_EQ(missing.error(), "--redirect-host requires a hostname");
}
