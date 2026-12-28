// mod41: mod37 perfect base + glow Latest-only + update ZIP cache.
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
 std::string v=Read(argc>4?argv[4]:"ui/dialog_vpn_settings.cpp");
 // VPN exactly mod37: underlying direct DNS hijack, no new core/adapter
 CHECK(t.find("dns-direct")!=std::string::npos,"mod37 dns-direct");
 CHECK(t.find("DNS_ADDRESS")!=std::string::npos,"mod37 underlying placeholder");
 CHECK(t.find("dns-remote")==std::string::npos,"no mod38 dns-remote");
 CHECK(t.find("singbox_core")==std::string::npos,"no singbox_core template");
 CHECK(v.find("vpn_adapter_mode")==std::string::npos,"no adapter choice");
 CHECK(u.find("singbox_core")==std::string::npos,"no singbox_core update");
 // glow only Latest stable higher than installed
 CHECK(u.find("const UpdateChannel channel = UpdateChannel::Stable;")!=std::string::npos,"glow stable only");
 CHECK(a.find("IsUpdateAvailableForChannel")!=std::string::npos,"glow gate");
 // cache helpers + flow
 for(const char*c:{"config/update-cache","CachedZipPath","IsZipCached","CachedZipSha256","StoreZipInCache",".sha256"})
   CHECK(a.find(c)!=std::string::npos,c);
 for(const char*c:{"Using cached ZIP","ZIP cached at","Cached locally, no download","IsZipCached(QApplication::applicationDirPath()"})
   CHECK(u.find(c)!=std::string::npos,c);
 CHECK(a.find("cached")!=std::string::npos,"row cached marker");
 CHECK(a.find("n == 38 || n == 39 || n == 40")!=std::string::npos,"bug 38 39 40");
 CHECK(a.find("ModNumberOf(tag) == 37")!=std::string::npos,"perfect 37");
 std::printf("mod41 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
