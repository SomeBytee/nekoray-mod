// mod38 harness: sidecar DNS via 8.8.8.8 detour nekoray-socks.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
int main(int argc,char**argv){
 std::ifstream in(argc>1?argv[1]:"res/vpn/sing-box-vpn.json"); std::stringstream ss; ss<<in.rdbuf(); std::string s=ss.str();
 CHECK(!s.empty(),"template readable");
 auto r=s.find("\"protocol\": \"dns\""); CHECK(r!=std::string::npos,"protocol dns rule kept");
 CHECK(s.find("\"protocol\": \"dns\"",r+1)==std::string::npos,"exactly one dns rule");
 CHECK(s.substr(r,120).find("\"outbound\": \"dns-out\"")!=std::string::npos,"dns rule -> dns-out");
 CHECK(s.find("\"tag\": \"dns-remote\"")!=std::string::npos,"dns-remote server");
 CHECK(s.find("\"address\": \"8.8.8.8\"")!=std::string::npos,"8.8.8.8 address");
 CHECK(s.find("\"detour\": \"nekoray-socks\"")!=std::string::npos,"detour via profile SOCKS");
 CHECK(s.find("underlying") == std::string::npos && s.find("%DNS_ADDRESS%")==std::string::npos,"no underlying resolver");
 CHECK(s.find("\"tag\": \"dns-direct\"")==std::string::npos,"no dns-direct server");
 std::printf("mod38 harness: %d/%d passed\n",checks-failures,checks); return failures?1:0;
}
