// mod59 server-pin + per-rule rescue
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include "main/AppMode.hpp"
#include "main/SplitRowMeta.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
int main(int argc,char**argv){QCoreApplication app(argc,argv);const std::string root=argc>1?argv[1]:".";
 // fakedns not a server host
 QJsonObject cfg{{"dns",QJsonObject{{"servers",QJsonArray{"fakedns"}}}},{"fakedns",QJsonObject{}},{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"settings",QJsonObject{{"vnext",QJsonArray{QJsonObject{{"address","server.example.com"}}}}}}}}}};
 auto hosts=appmode::SplitBootstrapHostsIn(cfg);
 CHECK(hosts.contains("server.example.com"),"real server host found");
 CHECK(!hosts.contains("fakedns"),"fakedns not server host");
 // meta default on, roundtrip off, old format on
 CHECK(SplitMetaFor(ParseSplitRowMeta(""),"brave.exe").hostnameRescue,"default rescue on");
 SplitRowMeta m; m.scope="brave.exe"; m.hostnameRescue=false;
 auto ser=SerializeSplitRowMeta({m});
 CHECK(!SplitMetaFor(ParseSplitRowMeta(ser),"brave.exe").hostnameRescue,"rescue off roundtrip");
 CHECK(SplitMetaFor(ParseSplitRowMeta("brave.exe\t0\t1\tName\tC:\\icon.exe"),"brave.exe").hostnameRescue,"old meta rescue on");
 CHECK(SplitMetaFor(ParseSplitRowMeta("brave.exe\t0\t1\tName\tC:\\icon.exe"),"brave.exe").iconPath=="C:\\icon.exe","old icon preserved");
 // QUIC block respects rescue
 AppRoutingEntry on; on.text="a.exe"; on.mode=SplitAppMode::Full; on.hostnameRescue=true;
 AppRoutingEntry off=on; off.text="b.exe"; off.hostnameRescue=false;
 auto q=splitstats::SplitQuicBlockRulesSingBox({on,off},3);
 auto inb=q[0].toObject().value("inbound").toArray();
 CHECK(inb.contains(splitstats::SplitEntryInboundTag(0)),"quic blocked rescue on");
 CHECK(!inb.contains(splitstats::SplitEntryInboundTag(1)),"quic not blocked rescue off");
 auto qv=splitstats::SplitQuicBlockRulesV2Ray({on,off},3);
 CHECK(!qv[0].toObject().value("inboundTag").toArray().contains(splitstats::SplitEntryInboundTag(1)),"v2ray quic rescue off");
 // inbound sniff per entry both cores
 for(bool sing:{true,false}){
   QJsonObject c{{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"type","direct"},{"protocol","freedom"}}}}};
   auto out=appmode::MakeAppModeCoreConfig(c,sing,2080,{on,off},appmode::ProxiFyreOptions{},3);
   bool s0=false,s1=true;
   for(auto v:out.value("inbounds").toArray()){auto o=v.toObject();auto tag=o.value("tag").toString();
     bool sniff=sing?o.value("sniff").toBool():o.value("sniffing").toObject().value("enabled").toBool();
     if(tag==splitstats::SplitEntryInboundTag(0))s0=sniff;
     if(tag==splitstats::SplitEntryInboundTag(1))s1=sniff;}
   CHECK(s0,"sniff on rescue on"); CHECK(!s1,"sniff off rescue off");
 }
 CHECK(Read(root+"/nekoray_version.txt").find("2.28-mod59")!=std::string::npos,"version mod59");
 std::printf("mod59 harness %d/%d\n",checks-failures,checks);return failures?1:0;}
