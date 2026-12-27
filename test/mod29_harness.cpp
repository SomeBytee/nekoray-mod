// mod29 harness: mod25 Split/DNS restored, mod26-28 BUG, glow kept.
//   g++ -std=c++17 -fPIC -I. test/mod29_harness.cpp $(pkg-config --cflags --libs Qt5Widgets) -o /tmp/mod29_harness
#include <QApplication>
#include <QJsonObject>
#include <cstdio>
#include "main/AppMode.hpp"
#include "main/AppUpdate.hpp"
using namespace NekoRay::appmode;
using namespace NekoRay::appupdate;
static int failures=0, checks=0;
#define CHECK(c,m) do{checks++; if(!(c)){failures++; std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
int main(int argc,char**argv){ QApplication app(argc,argv);
 QList<NekoRay::AppRoutingEntry> apps={{"Discord.exe",true}};
 auto cfg=BuildProxiFyreConfigJson(20801,apps,ProxiFyreOptions{},"C:/Nekoray");
 CHECK(ProxiFyreOptions{}.dnsProxy==true,"mod25 dnsProxy default on");
 CHECK(cfg.contains("dns"),"mod25 dns section present");
 auto dns=cfg.value("dns").toObject();
 CHECK(dns.value("mode").toString()=="Proxy","dns mode Proxy");
 CHECK(dns.value("proxyId").toString()=="nekoray-split","dns proxyId");
 CHECK(dns.value("serverOverride").toString()=="1.1.1.1","serverOverride 1.1.1.1 mod25");
 CHECK(DnsProxyServerOverride()=="1.1.1.1","override helper");
 for(int n:{26,27,28}) CHECK(IsBugVersion(QString("2.28-mod%1").arg(n)),"mod26-28 BUG");
 CHECK(IsBugVersion("2.28-mod23"),"mod23 BUG kept");
 CHECK(!IsBugVersion("2.28-mod25"),"mod25 stable not bug");
 CHECK(!IsBugVersion("2.28-mod29"),"mod29 not bug");
 CHECK(!IsBugVersion("2.28-mod24"),"mod24 not bug");
 CHECK(IsUpdateAvailable("2.28-mod29","2.28-mod28"),"glow availability kept");
 CHECK(UpdateGlowPalette().size()==6,"glow palette kept");
 std::printf("mod29 %d/%d\n",checks-failures,checks);
 return failures?1:0;
}
