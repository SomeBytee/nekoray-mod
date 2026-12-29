// mod52: simplified Split priority. A global domain group
// BELOW an app never touches it (even Direct); a group ABOVE
// touches it only if Dom OFF or row Direct; Dom ON + routed
// = own domains control, group above ignored. Catch-all
// unchanged. g++ -std=c++17 -fPIC -I. test/mod52_harness.cpp
// $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod52
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonObject>
#include "main/AppMode.hpp"
#include "main/SplitRowMeta.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
static bool HasRule(const QList<SplitDomainRule>&rs,const QString&scope,const QString&pat){
 for(auto&r:rs) if(r.scope==scope&&r.pattern==pat) return true; return false;}
static bool HasGlobal(const QList<SplitDomainRule>&rs,const QString&scope,const QString&pat){
 for(auto&r:rs) if(r.scope==scope&&r.pattern==pat&&r.fromGlobalGroup) return true; return false;}
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 const std::string root=argc>1?argv[1]:".";
 const QString chrome="C:\\Chrome\\chrome.exe", brave="C:\\Brave\\brave.exe";
 // group routes *.x.com; Chrome own rule keeps *.own.com direct;
 // catch-all own rule keeps *.local.example direct.
 QString rules="@group:x\tfull\t*.x.com\n"+chrome+"\tdirect\t*.own.com\n@catchall\tdirect\t*.local.example";
 auto apps=[&](SplitAppMode cm,SplitAppMode bm){
   return QList<AppRoutingEntry>{{chrome,true,cm},{brave,true,bm},
                                 {"@catchall",true,SplitAppMode::Full}};};
 // 1. Group BELOW + Direct (Dom on): never touches Chrome.
 //    Brave below group but Dom ON + routed: also untouched.
 //    Catch-all (bottom, unchanged) still gets the group rule.
 QString metaBelow=chrome+"\t1\t0\t\t\n@group:x\t1\t1\t\t\n"+brave+"\t1\t2\t\t";
 auto e1=EffectiveSplitDomainRulesForApps(rules,"x",metaBelow,
                                          apps(SplitAppMode::Direct,SplitAppMode::Full));
 CHECK(!HasRule(e1,chrome,"*.x.com"),"group below + Direct: no touch");
 CHECK(HasRule(e1,chrome,"*.own.com"),"group below: per-app kept");
 CHECK(!HasRule(e1,brave,"*.x.com"),"group above + Dom on routed: no touch");
 CHECK(HasGlobal(e1,"@catchall","*.x.com"),"catch-all unchanged: group applies");
 CHECK(HasRule(e1,"@catchall","*.local.example"),"catch-all own domains kept");
 // 1b. Group below + Dom OFF: still never touches.
 QString metaBelowOff=chrome+"\t0\t0\t\t\n@group:x\t1\t1\t\t\n"+brave+"\t1\t2\t\t";
 auto e1b=EffectiveSplitDomainRulesForApps(rules,"x",metaBelowOff,
                                           apps(SplitAppMode::Direct,SplitAppMode::Full));
 CHECK(!HasRule(e1b,chrome,"*.x.com"),"group below + Dom off: no touch");
 CHECK(!HasRule(e1b,chrome,"*.own.com"),"Dom off: own rules ignored");
 // 2/3/6. Group ABOVE: Dom OFF routed, Direct Dom on, and the
 // Chromium example (Dom OFF + Direct) all get the group rule.
 QString metaAbove="@group:x\t1\t0\t\t\n"+chrome+"\t0\t1\t\t\n"+brave+"\t1\t2\t\t";
 auto e2=EffectiveSplitDomainRulesForApps(rules,"x",metaAbove,
                                          apps(SplitAppMode::Full,SplitAppMode::Direct));
 CHECK(HasGlobal(e2,chrome,"*.x.com"),"group above + Dom off routed: touch");
 CHECK(!HasRule(e2,chrome,"*.own.com"),"Dom off: own ignored, group applies");
 CHECK(HasGlobal(e2,brave,"*.x.com"),"group above + Direct Dom on: touch");
 auto e2b=EffectiveSplitDomainRulesForApps(rules,"x",metaAbove,
                                           apps(SplitAppMode::Direct,SplitAppMode::Full));
 CHECK(HasGlobal(e2b,chrome,"*.x.com"),"Chromium Dom off + Direct, group above: routed");
 CHECK(!HasRule(e2b,brave,"*.x.com"),"group above + Dom on Full: ignored");
 // Effective capture for that Direct app includes routed group rule.
 CHECK(SplitEffectiveCaptureMode(apps(SplitAppMode::Direct,SplitAppMode::Full)[0],e2b)
       ==SplitAppMode::Full,"Direct + group routed rule captured Full");
 // 3b. Group above + Direct + Dom ON: per-app AND group both
 // present, per-app flagged non-global (builders emit it first).
 QString metaAboveOn="@group:x\t1\t0\t\t\n"+chrome+"\t1\t1\t\t\n"+brave+"\t1\t2\t\t";
 auto e3=EffectiveSplitDomainRulesForApps(rules,"x",metaAboveOn,
                                          apps(SplitAppMode::Direct,SplitAppMode::TcpOnly));
 CHECK(HasGlobal(e3,chrome,"*.x.com"),"group above + Direct Dom on: touch");
 CHECK(HasRule(e3,chrome,"*.own.com")&&!HasGlobal(e3,chrome,"*.own.com"),
       "per-app rule kept, not global");
 // 4. Group above + Dom ON + routed (TcpOnly): ignored, own kept.
 CHECK(!HasRule(e3,brave,"*.x.com"),"group above + Dom on TcpOnly: ignored");
 auto e4=EffectiveSplitDomainRulesForApps(rules,"x",metaAboveOn,
                                          apps(SplitAppMode::Full,SplitAppMode::UdpOnly));
 CHECK(!HasRule(e4,chrome,"*.x.com"),"group above + Dom on Full: ignored");
 CHECK(HasRule(e4,chrome,"*.own.com"),"Dom on routed: own domains control");
 CHECK(!HasRule(e4,brave,"*.x.com"),"group above + Dom on UdpOnly: ignored");
 // Group Dom OFF / disabled group: nothing expands anywhere.
 QString metaGroupOff="@group:x\t0\t0\t\t\n"+chrome+"\t0\t1\t\t\n"+brave+"\t1\t2\t\t";
 auto e5=EffectiveSplitDomainRulesForApps(rules,"x",metaGroupOff,
                                          apps(SplitAppMode::Direct,SplitAppMode::Direct));
 CHECK(!HasRule(e5,chrome,"*.x.com")&&!HasRule(e5,"@catchall","*.x.com"),
       "group Dom off: no expansion");
 auto e6=EffectiveSplitDomainRulesForApps(rules,"#disabled: x",metaAbove,
                                          apps(SplitAppMode::Direct,SplitAppMode::Direct));
 CHECK(!HasRule(e6,chrome,"*.x.com"),"disabled group: no expansion");
 // Catch-all unchanged: Dom OFF blocks group + own (mod51);
 // enabled catch-all is last ProxiFyre rule, off = absent.
 QString metaCatchOff="@group:x\t1\t0\t\t\n"+chrome+"\t1\t1\t\t\n@catchall\t0\t2\t\t";
 auto e7=EffectiveSplitDomainRulesForApps(rules,"x",metaCatchOff,
                                          apps(SplitAppMode::Full,SplitAppMode::Full));
 CHECK(!HasRule(e7,"@catchall","*.x.com"),"catch-all Dom off: group blocked (unchanged)");
 CHECK(!HasRule(e7,"@catchall","*.local.example"),"catch-all Dom off: own ignored");
 appmode::ProxiFyreOptions opt;
 auto list=apps(SplitAppMode::Full,SplitAppMode::Full);
 auto cfg=appmode::BuildProxiFyreConfigJson(25000,list,opt,"C:\\Nekoray");
 auto proxies=cfg.value("proxies").toArray();
 CHECK(proxies.last().toObject().value("id").toString()=="nekoray-split-catchall",
       "catch-all last");
 CHECK(proxies.last().toObject().value("appNames").toArray()==QJsonArray{QString()},
       "catch-all empty appNames");
 CHECK(cfg.value("dns").toObject().value("mode").toString()=="Proxy","Everything Full: DNS proxy mode");
 list[2].enabled=false;
 auto cfg2=appmode::BuildProxiFyreConfigJson(25000,list,opt,"C:\\Nekoray");
 bool anyCatch=false;
 for(auto v:cfg2.value("proxies").toArray())
   if(v.toObject().value("id").toString().contains("catchall")) anyCatch=true;
 CHECK(!anyCatch,"catch-all off = not captured (unchanged)");
 // Everything vs disabled listed rule (mod52): ON ignores
 // enabled own rules, disabled = not there (Everything
 // controls); OFF = completely not there (mod50 exactly).
 {
   // Chrome disabled, Brave enabled, Everything ON (TcpOnly).
   QList<AppRoutingEntry> ca={{chrome,false,SplitAppMode::Full},
                              {brave,true,SplitAppMode::Full},
                              {"@catchall",true,SplitAppMode::TcpOnly}};
   auto cfg3=appmode::BuildProxiFyreConfigJson(25000,ca,opt,"C:\\Nekoray");
   QStringList ids; for(auto v:cfg3.value("proxies").toArray())
     ids<<v.toObject().value("id").toString();
   CHECK(!ids.contains("nekoray-split-0"),"Everything on: disabled Chrome no capture rule");
   CHECK(ids.contains("nekoray-split-1"),"Everything on: enabled Brave own rule (ignored by Everything)");
   CHECK(ids.last()=="nekoray-split-catchall","Everything on: catch-all last");
   // Core slot of disabled Chrome enforces Everything mode.
   auto core=SplitCoreEffectiveApps(ca);
   CHECK(core[0].enabled&&core[0].mode==SplitAppMode::TcpOnly,
         "Everything on: disabled slot = Everything mode");
   CHECK(core[1].enabled&&core[1].mode==SplitAppMode::Full,
         "Everything on: enabled slot unchanged");
   // Domain rules: Chrome own dropped, Everything own +
   // group-expanded cloned to Chrome; Brave untouched by group
   // (Dom on routed) and keeps no clone.
   QString metaCa="@group:x\t1\t0\t\t\n"+chrome+"\t1\t1\t\t\n"+brave+"\t1\t2\t\t";
   auto ec=EffectiveSplitDomainRulesForApps(rules,"x",metaCa,ca);
   CHECK(!HasRule(ec,chrome,"*.own.com"),"Everything on: disabled own domains dropped");
   CHECK(HasRule(ec,chrome,"*.local.example"),"Everything on: Everything domains govern disabled");
   CHECK(HasGlobal(ec,chrome,"*.x.com"),"Everything on: group-via-Everything governs disabled");
   CHECK(!HasRule(ec,brave,"*.x.com")&&!HasRule(ec,brave,"*.local.example"),
         "Everything on: enabled app ignored by Everything");
   // Everything OFF: disabled Chrome exactly mod50 -- capture
   // rule present (slot bypass), core apps unchanged, own
   // domain rules kept as before, no catch-all rule.
   ca[2].enabled=false;
   auto cfg4=appmode::BuildProxiFyreConfigJson(25000,ca,opt,"C:\\Nekoray");
   QStringList ids4; for(auto v:cfg4.value("proxies").toArray())
     ids4<<v.toObject().value("id").toString();
   CHECK(ids4.contains("nekoray-split-0"),"Everything off: disabled capture as mod50");
   CHECK(!ids4.contains("nekoray-split-catchall"),"Everything off: no catch-all rule");
   auto core4=SplitCoreEffectiveApps(ca);
   CHECK(!core4[0].enabled&&core4[0].mode==SplitAppMode::Full,
         "Everything off: core apps unchanged (mod50)");
   auto ec4=EffectiveSplitDomainRulesForApps(rules,"x",metaCa,ca);
   CHECK(HasRule(ec4,chrome,"*.own.com"),"Everything off: disabled own domains as before");
   CHECK(!HasRule(ec4,chrome,"*.local.example"),"Everything off: no Everything clone");
   // Guidance for disabled row + Everything off row.
   SplitRowMeta dm; dm.scope=chrome;
   auto dtxt=ExplainSplitRow(chrome,false,false,SplitAppMode::Full,dm,
     ParseSplitDomainRules(rules),"Cfg",true,false,true);
   CHECK(dtxt.contains("Everything else (ON) controls"),"disabled guidance: Everything controls");
   auto otxt=ExplainSplitRow("@catchall",false,false,SplitAppMode::Full,dm,
     ParseSplitDomainRules(rules),"Cfg",true,false,false);
   CHECK(otxt.contains("completely not there"),"Everything off guidance: not there");
 }
 // Everything alongside listed rules + slot stability:
 // list reordered vs slotMap (drag priority) -- capture and
 // chain must use stable slotMap, not list position.
 {
   QList<AppRoutingEntry> ca={{brave,true,SplitAppMode::Full},
                              {chrome,false,SplitAppMode::Full},
                              {"@catchall",true,SplitAppMode::Full}};
   QMap<QString,int> slotMap; // assigned at an earlier start
   slotMap[AppRoutingEntryKey(chrome)]=0;
   slotMap[AppRoutingEntryKey(brave)]=1;
   slotMap[AppRoutingEntryKey("@catchall")]=2;
   auto cfg5=appmode::BuildProxiFyreConfigJson(25000,ca,opt,"C:\\Nekoray",slotMap);
   QMap<QString,QString> ep;
   for(auto v:cfg5.value("proxies").toArray()){
     auto o=v.toObject(); ep[o.value("id").toString()]=
       o.value("socks5ProxyEndpoint").toString();}
   CHECK(ep.value("nekoray-split-1")=="127.0.0.1:25002","enabled Brave capture -> own slot port");
   CHECK(!ep.contains("nekoray-split-0"),"disabled Chrome no capture rule (Everything controls)");
   CHECK(ep.value("nekoray-split-catchall")=="127.0.0.1:25003","Everything capture -> its slot port");
   CHECK(cfg5.value("dns").toObject().value("proxyId").toString()=="nekoray-split-catchall",
         "DNS proxy via Everything rule");
   CHECK(cfg5.value("dns").toObject().value("serverOverride").toString()=="1.1.1.1",
         "DNS override resolver, not adapter");
   // Chain snapshot: Brave -> slot1, disabled Chrome -> Everything slot2.
   auto snap=splitstats::SplitExclusionSnapshotApps(ca,slotMap);
   auto parsed=ParseAppRoutingEntries(SerializeAppRoutingEntries(snap));
   CHECK(parsed.size()==3&&parsed[0].chainSlot==1,"chain enabled -> own slot");
   CHECK(parsed[1].chainSlot==2,"chain disabled -> Everything slot");
   auto chainRules=SplitExclusionRulesV2RayEntries(parsed);
   bool braveChain=false,chromeChain=false;
   for(auto v:chainRules){auto o=v.toObject();
     QString a=o.value("attrs").toString();
     if(a.contains("brave.exe")&&o.value("outboundTag").toString()=="split-socks-1")braveChain=true;
     if(a.contains("chrome.exe")&&o.value("outboundTag").toString()=="split-socks-2")chromeChain=true;}
   CHECK(braveChain&&chromeChain,"chain rules target stable slotMap");
   // Everything OFF / not Full: no dns section (mod50).
   ca[2].enabled=false;
   CHECK(!appmode::BuildProxiFyreConfigJson(25000,ca,opt,"C:\\Nekoray",slotMap).contains("dns"),
         "Everything off: no DNS capture");
   ca[2].enabled=true; ca[2].mode=SplitAppMode::TcpOnly;
   CHECK(!appmode::BuildProxiFyreConfigJson(25000,ca,opt,"C:\\Nekoray",slotMap).contains("dns"),
         "Everything TcpOnly: no global DNS proxy");
   // Routed-only list (Everything off): no global DNS capture.
   QList<AppRoutingEntry> routedOnly={{chrome,true,SplitAppMode::Full},
                                     {"@catchall",false,SplitAppMode::Full}};
   CHECK(!appmode::BuildProxiFyreConfigJson(25000,routedOnly,opt,"C:\\Nekoray").contains("dns"),
         "routed apps only: unselected DNS untouched");
 }
 // DNS decisions: routed suffix wins over direct overlap;
 // sniffed/domain rescue before loopback CIDR-direct.
 {
   QList<SplitDomainRule> dr={
     {chrome,"*.twitch.tv",true,SplitAppMode::Full,false},
     {brave,"cdn.twitch.tv",true,SplitAppMode::Direct,false},
     {brave,"*.example.org",true,SplitAppMode::Direct,false}};
   QStringList routed,direct; SplitDnsSuffixes(dr,routed,direct);
   CHECK(routed.contains("twitch.tv"),"routed DNS suffix kept");
   CHECK(!direct.contains("cdn.twitch.tv"),"direct under routed dropped (no adapter DNS)");
   CHECK(direct.contains("example.org"),"pure direct suffix kept (adapter DNS)");
   // Core config rule order (both cores).
   QList<AppRoutingEntry> ca={{chrome,true,SplitAppMode::Full},
                              {"@catchall",true,SplitAppMode::Full}};
   appmode::ProxiFyreOptions o2; o2.domainRules=dr;
   QJsonObject vcfg{{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"protocol","socks"}}}},
                    {"routing",QJsonObject{{"rules",QJsonArray{}}}},
                    {"inbounds",QJsonArray{}}};
   auto vout=appmode::MakeAppModeCoreConfig(vcfg,false,25000,ca,o2);
   auto vrules=vout.value("routing").toObject().value("rules").toArray();
   int iLocal=-1,iSniff=-1,iCidr=-1,iDnsOut=-1;
   for(int i=0;i<vrules.size();i++){auto o=vrules[i].toObject();
     QString js=QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
     if(js.contains("domain:localhost")&&iLocal<0)iLocal=i;
     if(js.contains("regexp:.+")&&o.value("outboundTag").toString()=="split-entry-0"&&iSniff<0)iSniff=i;
     if(js.contains("127.0.0.0/8")&&iCidr<0)iCidr=i;
     if(o.value("port").toString()=="53"&&o.value("outboundTag").toString()=="dns-out"&&iDnsOut<0)iDnsOut=i;}
   CHECK(iLocal>=0&&iSniff>iLocal,"localhost-name guard before sniff rescue");
   CHECK(iSniff>=0&&iCidr>iSniff,"sniff rescue before loopback CIDR (filtered DNS)");
   CHECK(iDnsOut>=0,"routed port53 -> dns-out via profile");
   auto vdns=vout.value("dns").toObject().value("servers").toArray();
   CHECK(vdns.first().toObject().value("address").toString().contains("dns.google"),
         "V2Ray DNS routed server first, not localhost");
   QJsonObject scfg{{"outbounds",QJsonArray{QJsonObject{{"tag","proxy"},{"type","socks"}}}},
                    {"route",QJsonObject{{"rules",QJsonArray{}}}},
                    {"inbounds",QJsonArray{}}};
   auto sout=appmode::MakeAppModeCoreConfig(scfg,true,25000,ca,o2);
   auto srules=sout.value("route").toObject().value("rules").toArray();
   int sLocal=-1,sSniff=-1,sCidr=-1;
   for(int i=0;i<srules.size();i++){auto o=srules[i].toObject();
     QString js=QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
     if(js.contains("localhost")&&sLocal<0)sLocal=i;
     if(js.contains("domain_regex")&&o.value("outbound").toString()=="split-entry-0"&&sSniff<0)sSniff=i;
     if(js.contains("127.0.0.0/8")&&sCidr<0)sCidr=i;}
   CHECK(sLocal>=0&&sSniff>sLocal&&sCidr>sSniff,"sing-box sniff rescue before CIDR direct");
   CHECK(sout.value("dns").toObject().value("final").toString()=="dns-remote",
         "sing-box DNS final remote via profile");
 }
 // Guidance: new rule stated, old Direct exception gone.
 SplitRowMeta gm; gm.scope="@group:x";
 auto gtxt=ExplainSplitRow("@group:x",true,true,SplitAppMode::Full,gm,
   ParseSplitDomainRules(rules),"Cfg",true,false);
 CHECK(gtxt.contains("below an app never touches it"),"group guidance: below never");
 CHECK(gtxt.contains("Dom toggle is OFF"),"group guidance: Dom off condition");
 SplitRowMeta am; am.scope=chrome; am.domainsOn=false;
 auto atxt=ExplainSplitRow(chrome,false,true,SplitAppMode::Direct,am,
   ParseSplitDomainRules(rules),"Cfg",true,false);
 CHECK(atxt.contains("never touch it (even if Direct)"),"app guidance: below never");
 CHECK(atxt.contains("group ABOVE this row can still control"),"app Dom-off guidance");
 CHECK(!gtxt.contains("unless that app is Direct"),"old exception text gone");
 // Source checks: dialog guidance/pending + version.
 auto ui=Read(root+"/ui/dialog_app_mode.cpp");
 for(auto n:{"never touches it, even if the app is Direct",
              "Dom ON + routed = the app's own domains control",
              "group only touches rows below it (Dom OFF",
              "rule order / priority changed (group touches only rows below it"})
   CHECK(Has(ui,n),n);
 CHECK(!Has(ui,"Direct app can still be controlled by a group below"),
       "old pending/summary exception gone");
 auto core=Read(root+"/main/SplitDomainRules.hpp");
 CHECK(Has(core,"groupRank >= appRank"),"core: below never touches");
 CHECK(!Has(core,"groupRank < appRank || e.mode == SplitAppMode::Direct"),
       "core: Direct exception removed");
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod52"),"version");
 CHECK(Has(Read(root+"/README.md"),"mod50 is the stable ground"),"README mod50 stable/perfect");
 CHECK(Has(Read(root+"/ui/app_mode.cpp"),"oldEnabled != newEnabled"),"live capture restart on enable toggle");
 std::printf("mod52 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
