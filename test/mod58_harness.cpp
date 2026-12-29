// mod58: adapter DNS switch robust + fake-IP off.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include "main/AppMode.hpp"
#include "main/SplitAdapterDns.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
static splitdns::DnsAttribution AppWho(const QString&path){splitdns::DnsAttribution w;w.kind=splitdns::DnsAttribution::Kind::App;w.candidatePaths<<path;return w;}
int main(int argc,char**argv){QCoreApplication app(argc,argv);const std::string root=argc>1?argv[1]:".";using namespace splitdns;
 // adapter verification: unbound family must not rollback
 AdapterDns eth;eth.alias="Ethernet";eth.v4Static=true;eth.v4Servers=QStringList{"127.0.0.1"};eth.v6Static=true;eth.v6Servers=QStringList{"::1"};
 AdapterDns virt;virt.alias="Virtual"; // no v4/v6 servers (unbound)
 AdapterDns v6only;v6only.alias="V6Only";v6only.v6Static=true;v6only.v6Servers=QStringList{"::1"};
 CHECK(SnapshotPointsAtLocal({eth,virt},true),"unbound adapter no rollback");
 CHECK(SnapshotPointsAtLocal({eth,v6only},true),"v6-only adapter ok");
 CHECK(SnapshotPointsAtLocal({v6only},true),"v6-only alone local");
 AdapterDns v4only=eth;v4only.v6Servers.clear();CHECK(SnapshotPointsAtLocal({v4only},true),"v6 unbound no rollback");
 CHECK(!BuildApplyScript({v4only},"log",true).contains("ipv6 set"),"apply skips empty v6");
 CHECK(!BuildRestoreScript({virt},"log").contains("source=dhcp"),"restore skips empty families");
 CHECK(!SnapshotPointsAtLocal({virt},true),"all unbound not local");
 CHECK(!SnapshotPointsAtLocal({},true),"empty not local");
 AdapterDns bad=eth;bad.v4Servers=QStringList{"185.154.155.160"};
 CHECK(!SnapshotPointsAtLocal({eth,bad},true),"leaking v4 fails");
 AdapterDns bad6=eth;bad6.v6Servers=QStringList{"2606:4700:4700::1111"};
 CHECK(!SnapshotPointsAtLocal({bad6},true),"leaking v6 fails");
 CHECK(SnapshotPointsAtLocal({bad6},false),"v6 ignored when not checked");
 // fake-IP off: would-be fake -> real tunnel, others unchanged
 FakeIpPolicy policy;policy.allowFake=false;
 policy.apps=ParseAppRoutingEntries("C:\\Chrome\\chrome.exe\n#direct: tool.exe");
 policy.apps<<AppRoutingEntry{SplitCatchAllScope(),true,SplitAppMode::Full};
 policy.bootstrapHosts=QStringList{"server.example.com"};
 policy.map=std::make_shared<splitfakeip::FakeIpMap>();
 CHECK(DecideDns(policy,AppWho("C:\\Chrome\\chrome.exe"),"www.twitch.tv")==DnsDecision::RealTunnel,"routed real tunnel not fake");
 CHECK(DecideDns(policy,AppWho("C:\\Tools\\tool.exe"),"www.twitch.tv")==DnsDecision::RealOriginal,"direct original unchanged");
 DnsAttribution dnscache;dnscache.kind=DnsAttribution::Kind::Dnscache;
 CHECK(DecideDns(policy,dnscache,"www.twitch.tv")==DnsDecision::RealTunnel,"dnscache everything real tunnel");
 CHECK(DecideDns(policy,AppWho("C:\\Chrome\\chrome.exe"),"server.example.com")==DnsDecision::RealOriginal,"bootstrap original");
 policy.allowFake=true;
 CHECK(DecideDns(policy,AppWho("C:\\Chrome\\chrome.exe"),"www.twitch.tv")==DnsDecision::Fake,"allowFake gate reversible");
 auto ver=Read(root+"/nekoray_version.txt");CHECK(Has(ver,"2.28-mod58"),"version mod58");
 auto ui=Read(root+"/ui/app_mode.cpp");CHECK(Has(ui,"policy.allowFake = false"),"fake off wired");
 CHECK(Has(ui,"fake-IP off"),"log fake off");
 std::printf("mod58 harness %d/%d\n",checks-failures,checks);return failures?1:0;}
