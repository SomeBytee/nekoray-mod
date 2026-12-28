// mod37 harness: VPN sidecar DNS hijack template checks.
//   g++ -std=c++17 test/mod37_harness.cpp -o /tmp/mod37_harness && /tmp/mod37_harness res/vpn/sing-box-vpn.json
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures = 0, checks = 0;
#define CHECK(c, m) do { checks++; if (!(c)) { failures++; std::printf("FAIL %d %s\n", __LINE__, m); } } while (0)
int main(int argc, char **argv) {
    std::ifstream in(argc > 1 ? argv[1] : "res/vpn/sing-box-vpn.json");
    std::stringstream ss; ss << in.rdbuf();
    std::string s = ss.str();
    CHECK(!s.empty(), "template readable");
    auto dnsRule = s.find("\"protocol\": \"dns\"");
    CHECK(dnsRule != std::string::npos, "protocol dns rule present");
    CHECK(s.find("\"protocol\": \"dns\"", dnsRule + 1) == std::string::npos, "exactly one protocol dns rule");
    auto dnsIn = s.find("\"inbound\": \"dns-in\"");
    auto blockUdp = s.find("\"port\": [");
    CHECK(dnsIn < dnsRule && dnsRule < blockUdp, "dns rule after dns-in, before block rules");
    auto after = s.substr(dnsRule, 120);
    CHECK(after.find("\"outbound\": \"dns-out\"") != std::string::npos, "dns rule -> dns-out");
    CHECK(s.find("\"tag\": \"dns-direct\"") != std::string::npos, "dns-direct server exists");
    CHECK(s.find("\"address\": \"%DNS_ADDRESS%\"") != std::string::npos, "underlying DNS placeholder");
    CHECK(s.find("\"detour\": \"direct\"") != std::string::npos, "dns-direct detour direct");
    CHECK(s.find("dns-remote") == std::string::npos, "no remote DNS server (mod31 mistake)");
    CHECK(s.find("\"detour\": \"nekoray-socks\"") == std::string::npos, "DNS not detoured via SOCKS");
    CHECK(s.find("\"type\": \"dns\"") != std::string::npos, "dns-out outbound exists");
    std::printf("mod37 harness: %d/%d passed\n", checks - failures, checks);
    return failures ? 1 : 0;
}
