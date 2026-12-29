// mod51: fixed speed column, copy domains, list-order priority,
// bottom catch-all. g++ -std=c++17 -fPIC -I. test/mod51_harness.cpp
// $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod51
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
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 const std::string root=argc>1?argv[1]:".";
 QList<AppRoutingEntry> apps={
   {"C:\\Chrome\\chrome.exe",true,SplitAppMode::Full},
   {"C:\\Brave\\brave.exe",true,SplitAppMode::Full},
   {"@catchall",true,SplitAppMode::Full}};
 QString rules="@group:x\tdirect\t*.x.com\nC:\\Chrome\\chrome.exe\tfull\t*.youtube.com\n@catchall\tdirect\t*.local.example";
 // Chrome order0, group order1, Brave order2: group below Chrome,
 // above Brave -> x.com direct only for Brave + catchall, not Chrome.
 QString meta="C:\\Chrome\\chrome.exe\t1\t0\t\t\n@group:x\t1\t1\t\t\nC:\\Brave\\brave.exe\t1\t2\t\t";
 auto eff=EffectiveSplitDomainRulesForApps(rules,"x",meta,apps);
 CHECK(!HasRule(eff,"C:\\Chrome\\chrome.exe","*.x.com"),"app above group keeps control");
 CHECK(HasRule(eff,"C:\\Brave\\brave.exe","*.x.com"),"app below group controlled");
 CHECK(HasRule(eff,"@catchall","*.x.com"),"catchall below group");
 CHECK(HasRule(eff,"C:\\Chrome\\chrome.exe","*.youtube.com"),"per-app kept");
 CHECK(HasRule(eff,"@catchall","*.local.example"),"catchall own domains");
 // Direct exception: Chrome Direct, group below still controls.
 apps[0].mode=SplitAppMode::Direct;
 auto eff2=EffectiveSplitDomainRulesForApps(rules,"x",meta,apps);
 CHECK(HasRule(eff2,"C:\\Chrome\\chrome.exe","*.x.com"),"direct app controlled by group below");
 apps[0].mode=SplitAppMode::Full;
 // Dom off on Chrome blocks global even when group above.
 QString meta2="C:\\Chrome\\chrome.exe\t0\t2\t\t\n@group:x\t1\t0\t\t\nC:\\Brave\\brave.exe\t1\t1\t\t";
 auto eff3=EffectiveSplitDomainRulesForApps(rules,"x",meta2,apps);
 CHECK(!HasRule(eff3,"C:\\Chrome\\chrome.exe","*.x.com"),"dom off blocks global");
 CHECK(!HasRule(eff3,"C:\\Chrome\\chrome.exe","*.youtube.com"),"dom off blocks per-app");
 CHECK(HasRule(eff3,"C:\\Brave\\brave.exe","*.x.com"),"group above brave applies");
 // Catch-all capture: enabled -> appNames [""] last; disabled -> absent.
 appmode::ProxiFyreOptions opt;
 auto cfg=appmode::BuildProxiFyreConfigJson(25000,apps,opt,"C:\\Nekoray");
 auto proxies=cfg.value("proxies").toArray();
 CHECK(!proxies.isEmpty(),"proxies exist");
 auto last=proxies.last().toObject();
 CHECK(last.value("id").toString()=="nekoray-split-catchall","catchall last");
 CHECK(last.value("appNames").toArray()==QJsonArray{QString()},"catchall empty appNames");
 CHECK(!cfg.contains("dns"),"no dns section");
 apps[2].enabled=false;
 auto cfg2=appmode::BuildProxiFyreConfigJson(25000,apps,opt,"C:\\Nekoray");
 bool anyCatch=false;
 for(auto v:cfg2.value("proxies").toArray())
   if(v.toObject().value("id").toString().contains("catchall")) anyCatch=true;
 CHECK(!anyCatch,"catchall off = not captured");
 // guidance
 SplitRowMeta m; m.scope="@catchall";
 auto txt=ExplainSplitRow("@catchall",false,true,SplitAppMode::Full,m,
   ParseSplitDomainRules(rules),"Cfg",true,false);
 CHECK(txt.contains("Everything else")&&txt.contains("lowest priority"),"catchall guidance");
 // source checks
 auto ui=Read(root+"/ui/dialog_app_mode.cpp");
 for(auto n:{"setFixedWidth(240)","Copy selected","Copy all","QKeySequence::Copy",
              "Everything else (catch-all","appmode_catchall_enabled",
              "list order is priority"})
   CHECK(Has(ui,n),n);
 CHECK(Has(Read(root+"/main/NekoRay_DataStore.hpp"),"appmode_catchall_mode"),"datastore catchall");
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod51"),"version");
 std::printf("mod51 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
