// mod50: row meta (domains on/off, order, rename, icon), guidance.
// g++ -std=c++17 -fPIC -I. test/mod50_harness.cpp $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod50
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <QCoreApplication>
#include "main/SplitRowMeta.hpp"
using namespace NekoRay;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
int main(int argc,char**argv){
 QCoreApplication app(argc,argv);
 const std::string root=argc>1?argv[1]:".";
 // meta roundtrip incl icon + name + order + off
 QList<SplitRowMeta> list;
 SplitRowMeta m; m.scope="C:\\Chrome\\chrome.exe"; m.domainsOn=false; m.order=2; m.customName="My Chrome"; m.iconPath="C:\\Discord\\Discord.exe";
 UpsertSplitRowMeta(list,m);
 SplitRowMeta g; g.scope="@group:speedtest"; g.domainsOn=false; g.order=0; g.customName="Speed";
 UpsertSplitRowMeta(list,g);
 auto stored=SerializeSplitRowMeta(list);
 auto parsed=ParseSplitRowMeta(stored);
 CHECK(parsed.size()==2,"meta count");
 auto pm=SplitMetaFor(parsed,"c:/chrome/CHROME.EXE");
 CHECK(!pm.domainsOn && pm.order==2 && pm.customName=="My Chrome" && pm.iconPath.contains("Discord"),"meta fields");
 CHECK(SplitMetaFor(parsed,"@group:SpeedTest").customName=="Speed","group meta");
 CHECK(SplitMetaFor(parsed,"unknown.exe").domainsOn,"default on");
 // effective rules filtered when domains off (app + group)
 QString rules="C:\\Chrome\\chrome.exe\tfull\t*.youtube.com\n@group:speedtest\tfull\t*.speedtest.net\nC:\\Brave\\brave.exe\tfull\t*.x.com";
 auto eff=EffectiveSplitDomainRules(rules,"speedtest",stored);
 CHECK(eff.size()==1 && eff[0].pattern=="*.x.com","domains off filters app+group");
 auto eff2=EffectiveSplitDomainRules(rules,"speedtest","");
 CHECK(eff2.size()==3,"no meta all rules");
 // guidance
 auto ruleList=ParseSplitDomainRules(rules);
 auto txt=ExplainSplitRow("C:\\Chrome\\chrome.exe",false,true,SplitAppMode::Direct,pm,ruleList,"[Hysteria2] X",true,true);
 CHECK(txt.contains("My Chrome")&&txt.contains("OFF")&&txt.contains("staged"),"guidance off+pending+name");
 SplitRowMeta on=pm; on.domainsOn=true;
 auto txt2=ExplainSplitRow("C:\\Chrome\\chrome.exe",false,true,SplitAppMode::Direct,on,ruleList,"Cfg",true,false);
 CHECK(txt2.contains("youtube")&&txt2.contains("only those domains"),"guidance direct+routed domain");
 auto txt3=ExplainSplitRow("@group:speedtest",true,false,SplitAppMode::Full,SplitMetaFor(parsed,"@group:speedtest"),ruleList,"Cfg",false,false);
 CHECK(txt3.contains("disabled"),"guidance disabled group");
 // source checks
 auto ui=Read(root+"/ui/dialog_app_mode.cpp");
 for(auto n:{"showGlobalGuidance","showRowGuidance","renameRow","pickRowIcon","InternalMove","domCheck","Routing summary","running processes","appmode_row_meta"})
   CHECK(Has(ui,n),n);
 CHECK(Has(Read(root+"/main/NekoRay_DataStore.hpp"),"appmode_row_meta"),"datastore");
 CHECK(Has(Read(root+"/nekoray_version.txt"),"2.28-mod50"),"version");
 std::printf("mod50 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
