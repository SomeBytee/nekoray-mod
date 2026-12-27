// mod30 harness: Update/Downgrade route choice proxy vs direct.
//   g++ -std=c++17 -fPIC -I. test/mod30_harness.cpp $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -o /tmp/mod30_harness
#include <QApplication>
#include <cstdio>
#include "main/AppUpdate.hpp"
using namespace NekoRay::appupdate;
static int failures=0, checks=0;
#define CHECK(c,m) do{checks++; if(!(c)){failures++; std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static UpdateProxyConfig Base(){ UpdateProxyConfig c; c.profileStarted=true; c.port=25000; return c; }
int main(int argc,char**argv){ QApplication app(argc,argv);
 // Direct: explicit NoProxy even with profile + sub setting on
 auto c=Base(); c.route=UpdateRoute::Direct; c.useProxySetting=true;
 auto p=ResolveUpdateProxy(c);
 CHECK(p.type()==QNetworkProxy::NoProxy,"direct NoProxy");
 CHECK(p.hostName().isEmpty()&&p.port()==0,"direct no host/port");
 // Through proxy: connected profile used even if sub setting off
 c=Base(); p=ResolveUpdateProxy(c);
 CHECK(p.type()==QNetworkProxy::Socks5Proxy,"proxy socks5");
 CHECK(p.hostName()=="127.0.0.1"&&p.port()==25000,"proxy inbound");
 CHECK(p.capabilities()&QNetworkProxy::HostNameLookupCapability,"proxy hostname lookup");
 // nekobox http inbound + auth
 c=Base(); c.httpProxy=true; c.user="u"; c.password="pw"; p=ResolveUpdateProxy(c);
 CHECK(p.type()==QNetworkProxy::HttpProxy,"nekobox http proxy");
 CHECK(p.user()=="u"&&p.password()=="pw","proxy auth kept");
 // no profile -> NoProxy (UI disables proxy button)
 c=Base(); c.profileStarted=false; p=ResolveUpdateProxy(c);
 CHECK(p.type()==QNetworkProxy::NoProxy,"no profile no proxy");
 // background glow: old behaviour, needs sub_use_proxy
 c=Base(); c.requireUseProxySetting=true; c.useProxySetting=false;
 CHECK(ResolveUpdateProxy(c).type()==QNetworkProxy::NoProxy,"background respects setting off");
 c.useProxySetting=true;
 CHECK(ResolveUpdateProxy(c).type()==QNetworkProxy::Socks5Proxy,"background setting on proxies");
 c.route=UpdateRoute::Direct;
 CHECK(ResolveUpdateProxy(c).type()==QNetworkProxy::NoProxy,"background direct still direct");
 // remembered choice parse/serialize, default proxy
 CHECK(ParseUpdateRoute("direct")==UpdateRoute::Direct,"parse direct");
 CHECK(ParseUpdateRoute("DIRECT")==UpdateRoute::Direct,"parse DIRECT");
 CHECK(ParseUpdateRoute("proxy")==UpdateRoute::ThroughProxy,"parse proxy");
 CHECK(ParseUpdateRoute("")==UpdateRoute::ThroughProxy,"default proxy");
 CHECK(ParseUpdateRoute("junk")==UpdateRoute::ThroughProxy,"junk defaults proxy");
 CHECK(UpdateRouteName(UpdateRoute::Direct)=="direct","name direct");
 CHECK(UpdateRouteName(UpdateRoute::ThroughProxy)=="proxy","name proxy");
 // glow + bug list unchanged
 for(int n:{26,27,28}) CHECK(IsBugVersion(QString("2.28-mod%1").arg(n)),"mod26-28 BUG");
 CHECK(!IsBugVersion("2.28-mod25")&&!IsBugVersion("2.28-mod30"),"mod25/mod30 not bug");
 CHECK(IsUpdateAvailable("2.28-mod30","2.28-mod29"),"glow availability");
 CHECK(UpdateGlowPalette().size()==6,"glow palette");
 std::printf("mod30 %d/%d\n",checks-failures,checks);
 return failures?1:0;
}
