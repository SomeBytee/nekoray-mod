// mod53: Split bootstrap pinning + TCP-only DNS tunnel.
// Everything Full/TCP-only DNS capture must not loop through
// the unresolved Split server hostname; routed CDN/avatar
// domains re-resolve through the tunnel even TCP-only.
// g++ -std=c++17 -fPIC -I. test/mod53_harness.cpp
// $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod53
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
static QJsonObject Outbound(const QJsonObject&cfg,const QString&tag){
 for(auto v:cfg.value("outbounds").toArray()){auto o=v.toObject();
  if(o.value("tag").toString()==tag)return o;}return {};}
static QJsonObject J(const QString&s){return QJsonDocument::fromJson(s.toUtf8()).object();}
static QString Json(const QJsonValue&v){
 return QString::fromUtf8(QJsonDocument(v.toObject()).toJson(QJsonDocument::Compact));}
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 const std::string root=argc>1?argv[1]:".";
 const QString host="boostv10.byteboost.ir", ip="203.0.113.7";
 const QString chrome="C:\\Chrome\\chrome.exe";
 // Host collection: dial addresses only, not SNI/Host/IP/localhost/URL.
 {
  QJsonObject cfg=QJsonDocument::fromJson(QString(
   "{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vmess\","
   "\"settings\":{\"vnext\":[{\"address\":\""+host+"\",\"port\":443}]},"
   "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\","
   "\"wsSettings\":{\"headers\":{\"Host\":\"cdn.example.com\"}}}},"
   "{\"tag\":\"bypass\",\"protocol\":\"freedom\"}],"
   "\"inbounds\":[{\"tag\":\"g-1-mapping\",\"settings\":"
   "{\"address\":\"hy.example.net\",\"port\":8443}}],"
   "\"dns\":{\"servers\":[{\"address\":\"https://dns.google/dns-query\"},"
   "{\"address\":\"localhost\"},{\"address\":\"1.1.1.1\"}]}}").toUtf8()).object();
  auto hosts=appmode::SplitBootstrapHostsIn(cfg);
  CHECK(hosts.contains(host),"collect VMess server host");
  CHECK(hosts.contains("hy.example.net"),"collect mapping host");
  CHECK(!hosts.contains("cdn.example.com"),"SNI/Host not collected");
  CHECK(hosts.size()==2,"IP/localhost/URL not collected");
  CHECK(appmode::SplitIsBootstrapHostname(host),"hostname accepted");
  CHECK(!appmode::SplitIsBootstrapHostname("127.0.0.1"),"IP rejected");
  CHECK(!appmode::SplitIsBootstrapHostname("localhost"),"localhost rejected");
 }
 // V2Ray pin: proxy + split-entry copies pinned, implicit
 // SNI + ws Host made explicit with the real hostname.
 QList<AppRoutingEntry> everythingTcp={{chrome,true,SplitAppMode::Full},
                                      {"@catchall",true,SplitAppMode::TcpOnly}};
 appmode::ProxiFyreOptions opt;
 opt.bootstrapHosts=QStringList{host};
 opt.bootstrapPins={{host,ip}};
 {
  QJsonObject cfg=J("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vmess\","
   "\"settings\":{\"vnext\":[{\"address\":\""+host+"\",\"port\":443,"
   "\"users\":[{\"id\":\"u\"}]}]},"
   "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\","
   "\"tlsSettings\":{},\"wsSettings\":{\"path\":\"/ws\"}}}],"
   "\"routing\":{\"rules\":[]},\"inbounds\":[]}");
  auto out=appmode::MakeAppModeCoreConfig(cfg,false,25000,everythingTcp,opt);
  for(auto tag:{"proxy","split-entry-0","split-entry-1"}){
   auto ob=Outbound(out,tag);
   auto addr=ob.value("settings").toObject().value("vnext").toArray()
               .first().toObject().value("address").toString();
   CHECK(addr==ip,"v2ray outbound pinned to IP (proxy+entries)");
   auto stream=ob.value("streamSettings").toObject();
   CHECK(stream.value("tlsSettings").toObject().value("serverName").toString()==host,
         "implicit SNI kept as hostname");
   CHECK(stream.value("wsSettings").toObject().value("headers").toObject()
           .value("Host").toString()==host,"implicit ws Host kept");
  }
  // dns-out still via proxy, now pinned: no bootstrap loop.
  auto dnsOut=Outbound(out,"dns-out");
  CHECK(dnsOut.value("proxySettings").toObject().value("tag").toString()=="proxy",
        "dns-out via pinned proxy");
  CHECK(dnsOut.value("settings").toObject().value("address").toString()=="1.1.1.1",
        "dns-out resolver IP literal");
  // Core DNS: bootstrap name only via localhost first,
  // routed names via IP-literal DoH (no dns.google lookup).
  auto servers=out.value("dns").toObject().value("servers").toArray();
  CHECK(servers.first().toObject().value("address").toString()=="localhost",
        "bootstrap fallback server first");
  CHECK(servers.first().toObject().value("domains").toArray()
          .contains(QJsonValue("full:"+host)),"bootstrap fallback only server host");
  bool dohIp=false,dohName=false;
  for(auto v:servers){auto a=v.toObject().value("address").toString();
   if(a=="https://8.8.8.8/dns-query")dohIp=true;
   if(a.contains("dns.google"))dohName=true;}
  CHECK(dohIp&&!dohName,"remote DoH IP-literal, no dns.google bootstrap");
  // TCP-only Everything: catch-all slot port-53 both
  // protocols -> dns-out (engine DNS tunnel), other UDP
  // still bypass in entry enforcement.
  auto rules=out.value("routing").toObject().value("rules").toArray();
  bool dnsBoth=false,udpBypass=false,sniffTcp=false;
  for(auto v:rules){auto o=v.toObject();QString js=Json(o);
   if(o.value("port").toString()=="53"&&o.value("outboundTag").toString()=="dns-out"&&
      js.contains("split-in-1")&&!o.contains("network"))dnsBoth=true;
   if(js.contains("split-in-1")&&o.value("network").toString()=="udp"&&
      o.value("outboundTag").toString()=="bypass"&&!o.contains("domain"))udpBypass=true;
   if(js.contains("split-in-1")&&js.contains("regexp:.+")&&
      o.value("network").toString()=="tcp"&&
      o.value("outboundTag").toString()=="split-entry-1")sniffTcp=true;}
  CHECK(dnsBoth,"TCP-only Everything DNS (both proto) -> dns-out");
  CHECK(udpBypass,"TCP-only other UDP still direct");
  CHECK(sniffTcp,"TCP-only sniffed hostname -> entry (avatar rescue)");
 }
 // Sing-box pin + bootstrap DNS rule first, final remote.
 {
  QJsonObject cfg=J("{\"outbounds\":[{\"tag\":\"proxy\",\"type\":\"vmess\","
   "\"server\":\""+host+"\",\"server_port\":443,"
   "\"tls\":{\"enabled\":true},"
   "\"transport\":{\"type\":\"ws\",\"path\":\"/ws\"}}],"
   "\"route\":{\"rules\":[]},\"inbounds\":[]}");
  auto out=appmode::MakeAppModeCoreConfig(cfg,true,25000,everythingTcp,opt);
  auto ob=Outbound(out,"split-entry-1");
  CHECK(ob.value("server").toString()==ip,"sing-box outbound pinned");
  CHECK(ob.value("tls").toObject().value("server_name").toString()==host,
        "sing-box SNI kept");
  CHECK(ob.value("transport").toObject().value("headers").toObject()
          .value("Host").toString()==host,"sing-box ws Host kept");
  auto dns=out.value("dns").toObject();
  CHECK(dns.value("final").toString()=="dns-remote","sing-box DNS final remote");
  auto drules=dns.value("rules").toArray();
  CHECK(!drules.isEmpty()&&
        drules.first().toObject().value("server").toString()=="dns-direct"&&
        drules.first().toObject().value("domain").toArray().contains(QJsonValue(host)),
        "sing-box bootstrap rule first, server host only");
  auto rules=out.value("route").toObject().value("rules").toArray();
  bool dnsBoth=false;
  for(auto v:rules){auto o=v.toObject();
   if(o.value("outbound").toString()=="dns-out"&&Json(o).contains("split-in-1")&&
      !o.contains("network"))dnsBoth=true;}
  CHECK(dnsBoth,"sing-box TCP-only Everything DNS -> dns-out");
 }
 // External JSON pin: server endpoint pinned, SNI untouched.
 {
  QString ext="{\"server\":\""+host+":8443\",\"tls\":{\"sni\":\""+host+"\"},"
              "\"server_name\":\""+host+"\"}";
  auto pinned=appmode::PinSplitBootstrapExternalJson(ext,opt.bootstrapPins);
  CHECK(pinned.contains("\"server\":\""+ip+":8443\""),"external server pinned");
  CHECK(pinned.contains("\"sni\":\""+host+"\""),"external SNI untouched");
  CHECK(pinned.contains("\"server_name\":\""+host+"\""),"external server_name untouched");
  QString wg="{\"peers\":[{\"endpoint\":\""+host+":51820\"}]}";
  CHECK(appmode::PinSplitBootstrapExternalJson(wg,opt.bootstrapPins)
          .contains(ip+":51820"),"external endpoint pinned");
  CHECK(appmode::PinSplitBootstrapExternalJson("not json",opt.bootstrapPins).isEmpty(),
        "non-JSON external untouched");
 }
 // Engine DNS tunnel gating: Full + TCP-only on, UDP-only/
 // Direct/off off, pin failure off (no loop).
 {
  auto mk=[&](bool en,SplitAppMode m){
   return QList<AppRoutingEntry>{{chrome,true,SplitAppMode::Full},{"@catchall",en,m}};};
  appmode::ProxiFyreOptions o;
  CHECK(appmode::BuildProxiFyreConfigJson(25000,mk(true,SplitAppMode::Full),o,"C:\\N")
          .contains("dns"),"Everything Full: DNS tunnel");
  auto tcpCfg=appmode::BuildProxiFyreConfigJson(25000,mk(true,SplitAppMode::TcpOnly),o,"C:\\N");
  CHECK(tcpCfg.contains("dns"),"Everything TCP-only: DNS tunnel (icons)");
  CHECK(tcpCfg.value("dns").toObject().value("serverOverride").toString()=="1.1.1.1",
        "DNS tunnel resolver override");
  CHECK(!appmode::BuildProxiFyreConfigJson(25000,mk(true,SplitAppMode::UdpOnly),o,"C:\\N")
          .contains("dns"),"Everything UDP-only: no DNS tunnel");
  CHECK(!appmode::BuildProxiFyreConfigJson(25000,mk(true,SplitAppMode::Direct),o,"C:\\N")
          .contains("dns"),"Everything Direct: no DNS tunnel");
  CHECK(!appmode::BuildProxiFyreConfigJson(25000,mk(false,SplitAppMode::TcpOnly),o,"C:\\N")
          .contains("dns"),"Everything off: no DNS tunnel (routed apps SNI rescue)");
  o.dnsTunnelBootstrapOk=false;
  CHECK(!appmode::BuildProxiFyreConfigJson(25000,mk(true,SplitAppMode::TcpOnly),o,"C:\\N")
          .contains("dns"),"pin failed: DNS tunnel off, no bootstrap loop");
 }
 // Routed app only, TCP-only, poisoned avatar answer:
 // sniffed TCP domain rule before loopback/LAN CIDR-direct,
 // core DNS final remote (adapter answer ignored).
 {
  QList<AppRoutingEntry> routed={{chrome,true,SplitAppMode::TcpOnly},
                                 {"@catchall",false,SplitAppMode::Full}};
  QJsonObject cfg=J("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vmess\","
   "\"settings\":{\"vnext\":[{\"address\":\""+host+"\",\"port\":443}]}}],"
   "\"routing\":{\"rules\":[]},\"inbounds\":[]}");
  auto out=appmode::MakeAppModeCoreConfig(cfg,false,25000,routed,opt);
  auto rules=out.value("routing").toObject().value("rules").toArray();
  int iSniff=-1,iCidr=-1;
  for(int i=0;i<rules.size();i++){auto o=rules[i].toObject();QString js=Json(o);
   if(js.contains("regexp:.+")&&o.value("network").toString()=="tcp"&&
      o.value("outboundTag").toString()=="split-entry-0"&&iSniff<0)iSniff=i;
   if(js.contains("127.0.0.0/8")&&iCidr<0)iCidr=i;}
  CHECK(iSniff>=0&&iCidr>iSniff,"routed TCP-only sniff rescue before CIDR direct");
  CHECK(Outbound(out,"proxy").value("settings").toObject().value("vnext").toArray()
          .first().toObject().value("address").toString()==ip,
        "routed-only server pinned too");
 }
 // Source checks: pre-resolve before capture, refresh on
 // generation build, external Xray remote DNS, version.
 auto ui=Read(root+"/ui/app_mode.cpp");
 CHECK(Has(ui,"QHostInfo::fromName"),"pre-resolve via system DNS");
 CHECK(Has(ui,"could not pre-resolve Split"),"clear unresolvable log");
 CHECK(Has(ui,"bootstrapPinFailed"),"pin failure disables DNS tunnel");
 CHECK(Has(ui,"host-resolver-rules=MAP"),"naive external pin");
 auto ext=Read(root+"/fmt/Bean2External.cpp");
 CHECK(Has(ext,"https://8.8.8.8/dns-query"),"external Xray DoH IP-literal");
 CHECK(Has(ext,"destination hostnames handed to this"),"external Xray DNS rationale");
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod53"),"version");
 CHECK(Has(Read(root+"/README.md"),"mod50 is the stable ground"),"README mod50 stable/perfect");
 std::printf("mod53 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
