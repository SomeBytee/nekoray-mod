// mod40: glow Latest-only + VPN DNS via profile, cores excluded first.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const char*p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
int main(int argc,char**argv){
 std::string t=Read(argc>1?argv[1]:"res/vpn/sing-box-vpn.json");
 std::string u=Read(argc>2?argv[2]:"ui/app_update.cpp");
 std::string a=Read(argc>3?argv[3]:"main/AppUpdate.hpp");
 CHECK(t.find("\"tag\": \"dns-remote\"")!=std::string::npos,"dns-remote");
 CHECK(t.find("\"address\": \"8.8.8.8\"")!=std::string::npos,"8.8.8.8");
 CHECK(t.find("\"detour\": \"nekoray-socks\"")!=std::string::npos,"detour socks");
 CHECK(t.find("DNS_ADDRESS")==std::string::npos,"no underlying placeholder");
 CHECK(t.find("dns-direct")==std::string::npos,"no dns-direct");
 auto core=t.find("\"wgcore.exe\""); auto dns=t.find("\"protocol\": \"dns\"");
 CHECK(core!=std::string::npos&&dns!=std::string::npos&&core<dns,"core exclusion before dns rule");
 for(const char*c:{"nekoray_core.exe","nekobox_core.exe","hysteria2.exe","xray.exe","sshcore.exe","ovpncore.exe","nekoray.exe"})
   CHECK(t.find(c)!=std::string::npos&&t.find(c)<dns,c);
 CHECK(t.find("singbox_core")==std::string::npos,"no singbox_core");
 CHECK(u.find("const UpdateChannel channel = UpdateChannel::Stable;")!=std::string::npos,"glow stable only");
 CHECK(a.find("n == 38 || n == 39")!=std::string::npos,"bug 38 39");
 CHECK(a.find("ModNumberOf(tag) == 37")!=std::string::npos,"perfect 37");
 std::printf("mod40 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
