// mod39 harness: core processes excluded (direct) BEFORE protocol=dns
// rule in VPN sidecar template, so main/external cores' own DNS
// never loops through dns-remote detour nekoray-socks (mod38 BUG
// deadlock). App DNS still protocol=dns -> dns-out -> 8.8.8.8 via
// profile. Also IsBugVersion(38) via AppUpdate.hpp text check is
// covered by GUI build; here template only.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
int main(int argc,char**argv){
 std::ifstream in(argc>1?argv[1]:"res/vpn/sing-box-vpn.json"); std::stringstream ss; ss<<in.rdbuf(); std::string s=ss.str();
 CHECK(!s.empty(),"template readable");
 auto dns=s.find("\"protocol\": \"dns\"");
 auto sniff=s.find("\"action\": \"sniff\""); CHECK(sniff!=std::string::npos && sniff<dns,"sniff action before dns"); CHECK(dns!=std::string::npos,"protocol dns rule kept");
 CHECK(s.find("\"protocol\": \"dns\"",dns+1)==std::string::npos,"exactly one dns rule");
 CHECK(s.substr(dns,120).find("\"action\": \"hijack-dns\"")!=std::string::npos,"dns rule -> hijack-dns");
 CHECK(s.find("\"tag\": \"dns-remote\"")!=std::string::npos,"dns-remote server kept");
 CHECK(s.find("\"type\": \"udp\"")!=std::string::npos,"new dns server type udp");
 CHECK(s.find("\"action\": \"hijack-dns\"")!=std::string::npos,"hijack-dns action");
 CHECK(s.find("dns-out")==std::string::npos && s.find("inet4_address")==std::string::npos,"no old-format fields");
 CHECK(s.find("\"address\": [")!=std::string::npos,"tun address array");
 CHECK(s.find("\"server\": \"8.8.8.8\"")!=std::string::npos,"8.8.8.8 kept");
 CHECK(s.find("\"detour\": \"nekoray-socks\"")!=std::string::npos,"detour via profile kept");
 const char* cores[]={"nekoray_core.exe","nekobox_core.exe","hysteria2.exe","xray.exe","xray-legacy.exe","wgcore.exe","sshcore.exe","dnstt-client.exe","slipstream-client.exe","ovpncore.exe","singbox_core.exe","nekoray.exe"};
 for(auto c:cores){ auto p=s.find(std::string("\"")+c+"\""); CHECK(p!=std::string::npos && p<dns,"core excluded before dns rule"); }
 // the exclusion block (last process_name before dns rule) -> direct
 auto pn=s.rfind("\"process_name\"",dns); CHECK(pn!=std::string::npos,"process_name rule before dns");
 CHECK(s.substr(pn,dns-pn).find("\"outbound\": \"direct\"")!=std::string::npos,"core exclusion -> direct");
 std::printf("mod39 harness: %d/%d passed\n",checks-failures,checks); return failures?1:0;
}
