// mod60: staged DNS, bound families, public answers, no Rescue.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QJsonDocument>
#include "main/AppMode.hpp"
#include "main/SplitAdapterDns.hpp"
#include "main/SplitRowMeta.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
static QByteArray Resp(const QString&name,quint16 qtype,QList<QByteArray> rdatas){
 QByteArray q=splitdns::BuildDnsQuery(0x1234,name,qtype);
 QByteArray r=q; r[2]=char(0x81); r[3]=char(0x80);
 r[6]=char(rdatas.size()>>8); r[7]=char(rdatas.size()&0xFF);
 for(auto&d:rdatas){r.append(char(0xC0)).append(char(0x0C));
  r.append(char(qtype>>8)).append(char(qtype&0xFF));r.append(char(0)).append(char(1));
  r.append(char(0)).append(char(0)).append(char(0)).append(char(60));
  r.append(char(d.size()>>8)).append(char(d.size()&0xFF));r+=d;}
 return r;}
static QByteArray V4(int a,int b,int c,int d){QByteArray r;r.append(char(a)).append(char(b)).append(char(c)).append(char(d));return r;}
int main(int argc,char**argv){QCoreApplication app(argc,argv);const std::string root=argc>1?argv[1]:".";using namespace splitdns;
 // bound families
 AdapterDns eth;eth.alias="Ethernet";eth.v4Bound=true;eth.v6Bound=true;
 eth.v4Static=true;eth.v4Servers=QStringList{"127.0.0.1"};eth.v6Static=true;eth.v6Servers=QStringList{"::1"};
 AdapterDns virt;virt.alias="Virtual"; // unbound
 CHECK(SnapshotPointsAtLocal({eth,virt},true),"unbound ignored");
 AdapterDns boundEmpty=eth;boundEmpty.v4Servers.clear();boundEmpty.v4Static=false;
 CHECK(!SnapshotPointsAtLocal({boundEmpty},true),"bound empty v4 must switch");
 CHECK(BuildApplyScript({boundEmpty},"log",true).contains("ipv4 set dnsservers"),"apply bound empty v4");
 AdapterDns orig;orig.alias="Ethernet";orig.v4Bound=true;orig.v6Bound=true; // dhcp empty
 auto restore=BuildRestoreScript({orig},"log");
 CHECK(restore.contains("ipv4 set dnsservers")&&restore.contains("source=dhcp"),"restore bound empty dhcp v4");
 CHECK(restore.contains("ipv6 set dnsservers"),"restore bound empty dhcp v6");
 CHECK(!BuildRestoreScript({virt},"log").contains("source=dhcp"),"restore unbound skipped");
 AdapterDns leak6=eth;leak6.v6Servers=QStringList{"2606:4700:4700::1111"};
 CHECK(!SnapshotPointsAtLocal({leak6},false),"v6 leak fails when listener down");
 CHECK(!SnapshotPointsAtLocal({virt},true),"all unbound not local");
 // snapshot json roundtrip bound + legacy
 auto parsed=ParseSnapshotJson(SnapshotToJson({eth}));
 CHECK(parsed.size()==1&&parsed[0].v4Bound&&parsed[0].v6Bound,"bound json roundtrip");
 auto legacy=ParseSnapshotJson("[{\"alias\":\"E\",\"v4Static\":true,\"v4Servers\":[\"1.1.1.1\"],\"v6Static\":false,\"v6Servers\":[]}]");
 CHECK(legacy.size()==1&&legacy[0].v4Bound&&!legacy[0].v6Bound,"legacy bound defaults");
 // public filter
 int removed=0;QStringList kept;
 auto mixed=Resp("www.twitch.tv",1,{V4(10,10,34,35),V4(151,101,1,1),V4(198,18,0,5)});
 auto filtered=FilterPublicDnsAnswers(mixed,&removed,&kept);
 CHECK(!filtered.isEmpty()&&removed==2&&kept==QStringList{QStringLiteral("151.101.1.1")},"strip poisoned+fake keep public");
 auto poisoned=Resp("www.twitch.tv",1,{V4(10,10,34,35)});
 CHECK(FilterPublicDnsAnswers(poisoned).isEmpty(),"all poisoned empty");
 QByteArray v6pub(16,0);v6pub[0]=char(0x26);v6pub[1]=char(0x06);
 QByteArray v6ula(16,0);v6ula[0]=char(0xFD);
 CHECK(!FilterPublicDnsAnswers(Resp("example.com",28,{v6pub})).isEmpty(),"public v6 kept");
 CHECK(FilterPublicDnsAnswers(Resp("example.com",28,{v6ula})).isEmpty(),"ula v6 stripped");
 CHECK(IsPublicDnsRdata(1,V4(8,8,8,8))&&!IsPublicDnsRdata(1,V4(100,64,0,1))&&!IsPublicDnsRdata(1,V4(192,168,1,1)),"public ranges");
 // fake off routed real tunnel, direct original
 FakeIpPolicy policy;policy.allowFake=false;
 policy.apps=ParseAppRoutingEntries("brave.exe\n#direct: tool.exe");
 policy.map=std::make_shared<splitfakeip::FakeIpMap>();
 DnsAttribution brave;brave.kind=DnsAttribution::Kind::App;brave.candidatePaths<<QStringLiteral("C:\\Brave\\brave.exe");
 DnsAttribution tool=brave;tool.candidatePaths=QStringList{QStringLiteral("C:\\Tools\\tool.exe")};
 CHECK(DecideDns(policy,brave,"www.twitch.tv")==DnsDecision::RealTunnel,"brave routed real tunnel");
 CHECK(DecideDns(policy,tool,"www.twitch.tv")==DnsDecision::RealOriginal,"direct original");
 // pin narrowing: fakedns/dns.servers not bootstrap, server host is
 QJsonObject cfg{{"dns",QJsonObject{{"servers",QJsonArray{QJsonObject{{"address","fakedns"}},QJsonObject{{"address","localhost"}}}}}},
                 {"fakedns",QJsonObject{{"address","fakedns.example.com"}}},
                 {"outbounds",QJsonArray{QJsonObject{{"server","proxy.example.com"}}}}};
 auto hosts=appmode::SplitBootstrapHostsIn(cfg);
 CHECK(hosts==QStringList{QStringLiteral("proxy.example.com")},"pin skip narrowed");
 // engine DNS Proxy staging gate
 appmode::ProxiFyreOptions opt;opt.dnsTunnelBootstrapOk=true;opt.engineDnsProxy=false;
 auto apps=ParseAppRoutingEntries("brave.exe");
 auto eng=appmode::BuildProxiFyreConfigJson(2080,apps,opt,".");
 CHECK(!eng.contains("dns"),"dns proxy off when adapter switched");
 opt.engineDnsProxy=true;
 eng=appmode::BuildProxiFyreConfigJson(2080,apps,opt,".");
 CHECK(eng.contains("dns"),"dns proxy fallback on");
 // QUIC always blocked for tcp-routed (no rescue flag)
 auto quic=splitstats::SplitQuicBlockRulesV2Ray(apps,3);
 CHECK(quic[0].toObject().value("inboundTag").toArray().contains(splitstats::SplitEntryInboundTag(0)),"quic blocked always");
 // legacy rescue meta dropped, serialize clean
 auto meta=ParseSplitRowMeta("brave.exe\t1\t0\tName\tC:\\icon.exe\trescue:0");
 CHECK(meta.size()==1&&meta[0].iconPath=="C:\\icon.exe","legacy rescue token dropped");
 CHECK(!SerializeSplitRowMeta(meta).contains("rescue:"),"serialize no rescue");
 // source checks
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod60"),"version mod60");
 auto ui=Read(root+"/ui/app_mode.cpp");
 CHECK(Has(ui,"engineDnsProxy = false")&&Has(ui,"EnsureAdapterDns(s, cycle, params, ui);\n        auto step = LaunchEngine"),"staged ensure before engine");
 CHECK(!Has(Read(root+"/ui/dialog_app_mode.cpp"),"rescueCheck"),"no rescue checkbox");
 auto cpp=Read(root+"/main/SplitAdapterDns.cpp");
 CHECK(Has(cpp,"AcquireSlot")&&Has(cpp,"512")&&Has(cpp,"impl_->socksPort.store"),"listener queue+setSocksPort fix");
 CHECK(Has(cpp,"FilterPublicDnsAnswers")&&Has(cpp,"HTTPS/SVCB hints suppressed"),"public guard+https nodata");
 auto admin=Read(root+"/ci/release_admin.sh");
 CHECK(Has(admin,"delete")&&Has(admin,"Exact tag only"),"delete directive");
 auto admintxt=Read(root+"/release_admin.txt");
 CHECK(Has(admintxt,"delete 2.28-mod59")&&Has(admintxt,"promote 2.28-mod53"),"admin txt delete59 promote53");
 CHECK(!Has(Read(root+"/README.md"),"| mod59 |"),"readme no mod59 row");
 std::printf("mod60 harness %d/%d\n",checks-failures,checks);return failures?1:0;}
