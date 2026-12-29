// mod47: domain preset import + UI source checks both trees.
// g++ -std=c++17 -fPIC -I. test/mod47_harness.cpp $(pkg-config --cflags --libs Qt5Core) -o /tmp/mod47
// Run: /tmp/mod47 . ../repo-stage
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include "main/SplitDomainPresets.hpp"
static int failures=0, checks=0;
#define CHECK(c,m) do{checks++; if(!(c)){failures++; printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const std::string&p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
static bool Has(const std::string&s,const char*n){return s.find(n)!=std::string::npos;}
int main(int argc,char**argv){
 auto presets=NekoRay::SplitDomainPresets();
 CHECK(presets.size()>=8,"presets exist");
 bool yt=false,tw=false;
 for(auto&p:presets){ if(p.name=="YouTube"){yt=p.patterns.contains("*.googlevideo.com")&&p.patterns.contains("*.youtube.com");}
   if(p.name=="Twitch"){tw=p.patterns.contains("*.ttvnw.net")&&p.patterns.contains("*.twitch.tv");} }
 CHECK(yt,"youtube preset"); CHECK(tw,"twitch preset");
 // merge: duplicates skipped, disabled re-enabled, other scope untouched
 QList<NekoRay::SplitDomainRule> rules;
 rules<<NekoRay::SplitDomainRule{"chrome.exe","*.youtube.com",true,NekoRay::SplitAppMode::TcpOnly};
 rules<<NekoRay::SplitDomainRule{"chrome.exe","*.youtu.be",false,NekoRay::SplitAppMode::Direct};
 rules<<NekoRay::SplitDomainRule{"brave.exe","*.ytimg.com",true,NekoRay::SplitAppMode::Full};
 int skipped=0,reenabled=0;
 int added=NekoRay::MergeSplitDomainPreset(rules,"chrome.exe",presets[0].patterns,&skipped,&reenabled);
 CHECK(added==4,"added rest"); CHECK(skipped==1,"dup skipped"); CHECK(reenabled==1,"disabled re-enabled");
 CHECK(rules[0].mode==NekoRay::SplitAppMode::TcpOnly,"existing mode kept");
 int added2=NekoRay::MergeSplitDomainPreset(rules,"chrome.exe",presets[0].patterns,&skipped,&reenabled);
 CHECK(added2==0&&skipped==6,"reimport all skipped");
 // group scope
 QList<NekoRay::SplitDomainRule> gr;
 CHECK(NekoRay::MergeSplitDomainPreset(gr,"@group:Global",presets[1].patterns)==5,"group import");
 CHECK(gr[0].scope=="@group:Global","group scope kept");
 for(int i=1;i<argc;i++){
   std::string root=argv[i], ui=Read(root+"/ui/dialog_app_mode.cpp");
   CHECK(!ui.empty(),"tree readable");
   for(const char*n:{"Import preset","SplitDomainPresets","MergeSplitDomainPreset",
     "Apply here or in the Split panel","app-mode-mod47","app-mode-domain-manager",
     "Apply/Discard + pending summary at the TOP","no scroll area"})
     CHECK(Has(ui,n),n);
   // Apply created before Start/Stop row (top), not in bottom row
   CHECK(ui.find("applyRow")<ui.find("topRow"),"apply row above status row");
   CHECK(!Has(ui,"MakeDialogResizableScrollable(this, \"app-mode-mod44\")"),"no scroll wrapper panel");
   std::string ver=Read(root+"/nekoray_version.txt");
   CHECK(Has(ver,"2.28-mod47"),"version mod47");
 }
 printf("%d/%d\n",checks-failures,checks);
 return failures?1:0;
}
