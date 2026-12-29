// mod54: DNS Proxy whenever any routed entry exists.
// Windows Dnscache (svchost) owns conventional DNS, not
// Chrome: Everything-only dns section let it escape to the
// adapter AdGuard (poisoned, Twitch icons). Dedicated
// DNS-only rule -> private base inbound -> dns-out via the
// pinned Split config; hardened pin (DoH fallback); DNS
// cache flush on start; honest global scope.
// g++ -std=c++17 -fPIC -I. test/mod54_harness.cpp
// $(pkg-config --cflags --libs Qt5Core Qt5Network) -o /tmp/mod54
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include "main/AppMode.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
static QJsonObject J(const QString&s){return QJsonDocument::fromJson(s.toUtf8()).object();}
static QJsonObject Rule(const QJsonObject&cfg,const QString&id){
 for(auto v:cfg.value("proxies").toArray()){auto o=v.toObject();
  if(o.value("id").toString()==id)return o;}return {};}
static bool DnsOn(const QList<AppRoutingEntry>&apps,
                  const appmode::ProxiFyreOptions&o=appmode::ProxiFyreOptions{}){
 return appmode::BuildProxiFyreConfigJson(25000,apps,o,"C:\\N").contains("dns");}
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 const std::string root=argc>1?argv[1]:".";
 const QString chrome="C:\\Chrome\\chrome.exe";
 auto E=[&](bool en,SplitAppMode m){return AppRoutingEntry{chrome,en,m};};
 auto CA=[&](bool en,SplitAppMode m){return AppRoutingEntry{"@catchall",en,m};};

 // SplitDnsProxyNeeded matrix.
 CHECK(SplitDnsProxyNeeded({E(true,SplitAppMode::Full)}),"routed Full needs DNS");
 CHECK(SplitDnsProxyNeeded({E(true,SplitAppMode::TcpOnly)}),"routed TCP-only needs DNS");
 CHECK(SplitDnsProxyNeeded({E(true,SplitAppMode::UdpOnly)}),"routed UDP-only needs DNS");
 CHECK(!SplitDnsProxyNeeded({E(true,SplitAppMode::Direct)}),"Direct only: no DNS (mod50)");
 CHECK(!SplitDnsProxyNeeded({E(false,SplitAppMode::Full)}),"disabled routed: no DNS");
 CHECK(!SplitDnsProxyNeeded({}),"empty: no DNS");
 CHECK(!SplitDnsProxyNeeded({CA(false,SplitAppMode::Full)}),"Everything off alone: no DNS");
 CHECK(SplitDnsProxyNeeded({CA(true,SplitAppMode::UdpOnly)}),"Everything UDP-only routed: DNS");
 CHECK(SplitDnsProxyNeeded({CA(true,SplitAppMode::TcpOnly)}),"Everything TCP-only: DNS");
 CHECK(!SplitDnsProxyNeeded({CA(true,SplitAppMode::Direct)}),"Everything Direct: no DNS");
 CHECK(SplitDnsProxyNeeded({E(true,SplitAppMode::Full),CA(false,SplitAppMode::Full)}),
       "Chrome routed + Everything off: DNS (the Twitch case)");
 CHECK(!SplitDnsProxyNeeded({E(true,SplitAppMode::Direct),CA(false,SplitAppMode::Full)}),
       "Direct + Everything off: no DNS (mod50)");
 // Direct entry + routed domain rule counts; Direct domain does not.
 {
  QList<SplitDomainRule> routed{{chrome,"*.twitch.tv",true,SplitAppMode::Full,false}};
  QList<SplitDomainRule> direct{{chrome,"*.twitch.tv",true,SplitAppMode::Direct,false}};
  QList<SplitDomainRule> disabled{{chrome,"*.twitch.tv",false,SplitAppMode::Full,false}};
  CHECK(SplitDnsProxyNeeded({E(true,SplitAppMode::Direct)},routed),
        "Direct + routed domain: DNS");
  CHECK(!SplitDnsProxyNeeded({E(true,SplitAppMode::Direct)},direct),
        "Direct + Direct domain: no DNS");
  CHECK(!SplitDnsProxyNeeded({E(true,SplitAppMode::Direct)},disabled),
        "Direct + disabled routed domain: no DNS");
  CHECK(!SplitDnsProxyNeeded({E(false,SplitAppMode::Direct)},routed),
        "disabled entry + routed domain: no DNS");
 }

 // Engine config: dedicated DNS rule shape + placement.
 {
  QList<AppRoutingEntry> apps={E(true,SplitAppMode::TcpOnly),
                              CA(false,SplitAppMode::Full)};
  auto cfg=appmode::BuildProxiFyreConfigJson(25000,apps,
                                             appmode::ProxiFyreOptions{},"C:\\N");
  CHECK(cfg.contains("dns"),"engine dns section, Everything off");
  auto dns=cfg.value("dns").toObject();
  CHECK(dns.value("mode").toString()=="Proxy","dns mode Proxy");
  CHECK(dns.value("proxyId").toString()=="nekoray-split-dns",
        "dns proxyId is dedicated rule, not catchall");
  CHECK(dns.value("serverOverride").toString()=="1.1.1.1","dns override 1.1.1.1");
  auto rule=Rule(cfg,"nekoray-split-dns");
  CHECK(!rule.isEmpty(),"dedicated DNS rule present");
  CHECK(rule.value("socks5ProxyEndpoint").toString()=="127.0.0.1:25000",
        "DNS rule endpoint is private base inbound");
  CHECK(rule.value("appNames").toArray()==
        QJsonArray{QStringLiteral("nekoray-split-dns-only.invalid.exe")},
        "DNS rule appNames matches no real program");
  CHECK(rule.value("includeChildren").toBool()==false,
        "DNS rule includeChildren off");
  CHECK(rule.value("supportedProtocols").toArray().size()==2,
        "DNS rule TCP+UDP");
  // No catch-all traffic rule while Everything off, DNS rule last.
  auto proxies=cfg.value("proxies").toArray();
  bool catchAll=false;
  for(auto v:proxies){auto o=v.toObject();
   for(auto n:o.value("appNames").toArray())
    if(n.toString().isEmpty())catchAll=true;}
  CHECK(!catchAll,"Everything off: no empty-appNames catch-all traffic rule");
  CHECK(proxies.last().toObject().value("id").toString()=="nekoray-split-dns",
        "DNS rule appended last");
  CHECK(cfg.value("bypassLan").toBool()==false,"bypassLan still false");
 }
 // Everything on: catchall traffic rule + dedicated DNS rule both.
 {
  QList<AppRoutingEntry> apps={E(true,SplitAppMode::Full),
                              CA(true,SplitAppMode::Full)};
  auto cfg=appmode::BuildProxiFyreConfigJson(25000,apps,
                                             appmode::ProxiFyreOptions{},"C:\\N");
  CHECK(!Rule(cfg,"nekoray-split-catchall").isEmpty(),"Everything traffic rule kept");
  CHECK(cfg.value("dns").toObject().value("proxyId").toString()=="nekoray-split-dns",
        "Everything DNS via dedicated rule too");
 }
 // No routed entry: exactly mod50 (no dns, no dedicated rule).
 {
  QList<AppRoutingEntry> apps={E(true,SplitAppMode::Direct),
                              CA(false,SplitAppMode::Full)};
  auto cfg=appmode::BuildProxiFyreConfigJson(25000,apps,
                                             appmode::ProxiFyreOptions{},"C:\\N");
  CHECK(!cfg.contains("dns"),"all Direct: no dns section (mod50)");
  CHECK(Rule(cfg,"nekoray-split-dns").isEmpty(),"all Direct: no DNS rule");
 }
 // Pin failure: DNS Proxy off even with routed entry (no loop).
 {
  appmode::ProxiFyreOptions o; o.dnsTunnelBootstrapOk=false;
  CHECK(!DnsOn({E(true,SplitAppMode::Full)},o),"pin failed: DNS Proxy off");
  auto cfg=appmode::BuildProxiFyreConfigJson(
      25000,{E(true,SplitAppMode::Full)},o,"C:\\N");
  CHECK(Rule(cfg,"nekoray-split-dns").isEmpty(),"pin failed: no DNS rule");
 }
 // Direct + routed domain via options.domainRules.
 {
  appmode::ProxiFyreOptions o;
  o.domainRules={{chrome,"*.twitch.tv",true,SplitAppMode::TcpOnly,false}};
  CHECK(DnsOn({E(true,SplitAppMode::Direct)},o),
        "engine: Direct + routed domain DNS on");
 }

 // Private core: base + routed slots port-53 both -> dns-out,
 // Direct slot not included; dns-out via pinned proxy.
 {
  const QString host="boostv10.byteboost.ir", ip="203.0.113.7";
  appmode::ProxiFyreOptions opt;
  opt.bootstrapHosts=QStringList{host}; opt.bootstrapPins={{host,ip}};
  QList<AppRoutingEntry> apps={E(true,SplitAppMode::TcpOnly),
                              {"C:\\Tool\\tool.exe",true,SplitAppMode::Direct},
                              CA(false,SplitAppMode::Full)};
  QJsonObject cfg=J("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vmess\","
   "\"settings\":{\"vnext\":[{\"address\":\""+host+"\",\"port\":443}]}}],"
   "\"routing\":{\"rules\":[]},\"inbounds\":[]}");
  auto out=appmode::MakeAppModeCoreConfig(cfg,false,25000,apps,opt);
  auto rules=out.value("routing").toObject().value("rules").toArray();
  bool dnsRule=false;
  for(auto v:rules){auto o=v.toObject();
   if(o.value("port").toString()=="53"&&
      o.value("outboundTag").toString()=="dns-out"){
    auto tags=o.value("inboundTag").toArray();
    dnsRule=tags.contains(QJsonValue("socks-in"))&&
            tags.contains(QJsonValue("split-in-0"))&&
            !tags.contains(QJsonValue("split-in-1"))&&
            !o.contains("network");}}
  CHECK(dnsRule,"v2ray port53 base+routed both proto -> dns-out, Direct excluded");
  // Sing-box same.
  QJsonObject cfg2=J("{\"outbounds\":[{\"tag\":\"proxy\",\"type\":\"vmess\","
   "\"server\":\""+host+"\",\"server_port\":443}],"
   "\"route\":{\"rules\":[]},\"inbounds\":[]}");
  auto out2=appmode::MakeAppModeCoreConfig(cfg2,true,25000,apps,opt);
  bool dnsRule2=false;
  for(auto v:out2.value("route").toObject().value("rules").toArray()){
   auto o=v.toObject();
   if(o.value("outbound").toString()=="dns-out"&&
      o.value("port").toArray().contains(QJsonValue(53))){
    auto tags=o.value("inbound").toArray();
    dnsRule2=tags.contains(QJsonValue("mixed-in"))&&
             tags.contains(QJsonValue("split-in-0"))&&
             !tags.contains(QJsonValue("split-in-1"))&&
             !o.contains("network");}}
  CHECK(dnsRule2,"sing-box port53 base+routed both proto -> dns-out");
 }

 // Pin hardening helpers.
 CHECK(appmode::SplitPinIpLooksPoisoned("127.0.0.1"),"loopback poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned("192.168.1.1"),"private poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned("10.0.0.5"),"10/8 poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned("100.64.0.1"),"CGNAT poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned("::1"),"v6 loopback poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned("fd00::1"),"ULA poisoned");
 CHECK(appmode::SplitPinIpLooksPoisoned(""),"empty poisoned");
 CHECK(!appmode::SplitPinIpLooksPoisoned("203.0.113.7"),"public ok");
 CHECK(!appmode::SplitPinIpLooksPoisoned("185.154.155.160"),"AdGuard IP itself public");
 {
  auto urls=appmode::SplitBootstrapDohUrls("boostv10.byteboost.ir");
  CHECK(urls.size()==3,"three DoH fallback endpoints");
  CHECK(urls.first().startsWith("https://8.8.8.8/dns-query?name=boostv10"),
        "DoH IP-literal first");
  bool anyName=false;
  for(auto&u:urls) if(u.contains("dns.google")||u.contains("cloudflare"))anyName=true;
  CHECK(!anyName,"DoH endpoints need no hostname lookup");
  CHECK(appmode::SplitParseDohJson(
        "{\"Answer\":[{\"type\":5,\"data\":\"cdn.example.\"},"
        "{\"type\":1,\"data\":\"203.0.113.9\"}]}")=="203.0.113.9",
        "DoH parse skips CNAME, takes A");
  CHECK(appmode::SplitParseDohJson("{\"Answer\":[]}").isEmpty(),
        "DoH parse empty");
  CHECK(appmode::SplitParseDohJson("not json").isEmpty(),"DoH parse garbage");
 }

 // Source checks: flush, honest log, DoH fallback, live restart.
 auto ui=Read(root+"/ui/app_mode.cpp");
 CHECK(Has(ui,"ipconfig.exe")&&Has(ui,"/flushdns"),"DNS cache flush on start");
 CHECK(Has(ui,"FlushWindowsDnsCache(ui)"),"flush after engine ready");
 CHECK(Has(ui,"Dnscache/svchost"),"honest Dnscache log");
 CHECK(Has(ui,"Direct/unlisted"),"honest global scope log");
 CHECK(Has(ui,"ResolveBootstrapHostViaDoh"),"DoH pin fallback wired");
 CHECK(Has(ui,"SplitDnsProxyNeeded"),"live/start DNS decision wired");
 CHECK(Has(ui,"bootstrapPinFailed != s->bootstrapPinFailed"),
       "pin flip restarts engine");
 auto dlg=Read(root+"/ui/dialog_app_mode.cpp");
 CHECK(Has(dlg,"Dnscache (svchost)"),"panel honest DNS note");
 CHECK(!Has(dlg,"Everything off: unselected/Direct"),
       "panel no stale Everything-off DNS claim");
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod54"),"version");
 auto readme=Read(root+"/README.md");
 CHECK(Has(readme,"mod54 PRE-RELEASE"),"README mod54 pre-release");
 CHECK(Has(readme,"Latest mod50"),"README Latest mod50");
 CHECK(Has(readme,"mod50 is the stable ground"),"README mod50 stable/perfect");
 CHECK(Has(readme,"185.154.155.160"),"README diagnosis AdGuard");
 std::printf("mod54 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
