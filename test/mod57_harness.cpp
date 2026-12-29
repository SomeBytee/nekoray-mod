// mod57: SNI/Host sniff-override + QUIC block.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include "main/AppMode.hpp"
using namespace NekoRay; using namespace NekoRay::appmode;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
int main(int argc,char**argv){QCoreApplication app(argc,argv);const std::string root=argc>1?argv[1]:".";
 auto apps=ParseAppRoutingEntries("C:\\Chrome\\chrome.exe\n#direct: tool.exe\n#tcp-only: discord.exe");
 auto v=splitstats::SplitQuicBlockRulesV2Ray(apps,8);
 CHECK(v.size()==1,"v2ray quic rule");
 auto r=v[0].toObject();
 CHECK(r["network"].toString()=="udp"&&r["port"].toString()=="443"&&r["outboundTag"].toString()=="block","v2ray udp443 block");
 CHECK(r["inboundTag"].toArray().size()==3,"base+full+tcp-only blocked, direct untouched");
 auto sb=splitstats::SplitQuicBlockRulesSingBox(apps,8);
 CHECK(sb.size()==1&&sb[0].toObject()["outbound"].toString()=="block","singbox quic block");
 // private config: sniff override + quic before LAN direct
 QJsonObject cfg{{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"protocol","vmess"}}}}};
 auto out=MakeAppModeCoreConfig(cfg,false,16000,apps,ProxiFyreOptions{},8);
 QString js=QString::fromUtf8(QJsonDocument(out).toJson());
 CHECK(js.contains("destOverride")&&js.contains("tls")&&js.contains("http"),"sniff destOverride tls/http");
 CHECK(js.contains("regexp:.+"),"sniffed domain rule");
 CHECK(js.indexOf("\"443\"")<js.indexOf("10.0.0.0/8"),"quic block before LAN direct");
 CHECK(js.contains("blackhole"),"block outbound ensured");
 QJsonObject cfg2{{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"type","vmess"}}}}};
 auto out2=MakeAppModeCoreConfig(cfg2,true,16000,apps,ProxiFyreOptions{},8);
 QString js2=QString::fromUtf8(QJsonDocument(out2).toJson());
 CHECK(js2.contains("sniff_override_destination"),"singbox sniff override");
 CHECK(js2.contains("\"block\""),"singbox block");
 auto ver=Read(root+"/nekoray_version.txt"); CHECK(Has(ver,"2.28-mod57"),"version mod57");
 auto log=Read(root+"/main/AppLog.hpp"); CHECK(Has(log,"sni-rescue=hostname-dial"),"sni rescue logging");
 std::printf("mod57 harness %d/%d\n",checks-failures,checks); return failures?1:0;}
