// mod43: Split domain/IP rules.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const char*p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
int main(){
 std::string d=Read("main/SplitDomainRules.hpp"), st=Read("main/SplitStats.hpp"),
  a=Read("main/AppMode.hpp"), ui=Read("ui/dialog_app_mode.cpp"),
  ds=Read("main/NekoRay_DataStore.hpp"), cb=Read("db/ConfigBuilder.cpp"),
  am=Read("ui/app_mode.cpp");
 for(const char*s:{"ParseSplitDomainRules","SerializeSplitDomainRules","#disabled: ",
   "SplitEffectiveCaptureMode","SplitEntriesWithEffectiveModes","domainSuffix","isIp"})
   CHECK(d.find(s)!=std::string::npos,s);
 for(const char*s:{"SplitDomainRulesV2Ray","SplitDomainRulesSingBox","domain_suffix",
   "ip_cidr","Per-app first","mod43: Direct app captured"})
   CHECK(st.find(s)!=std::string::npos,s);
 // per-app before global in both builders
 CHECK(st.find("Per-app first")<st.find("Global, per inbound"),"priority order");
 for(const char*s:{"options.domainRules","dns-direct","underlying://0.0.0.0",
   "\"localhost\"","domainStrategy","SplitEntriesWithEffectiveModes(apps, options.domainRules)"})
   CHECK(a.find(s)!=std::string::npos,s);
 // domain rules before sniffed rescue
 CHECK(a.find("SplitDomainRulesSingBox")<a.find("SplitSniffedDomainRulesSingBox"),"domain before sniff singbox");
 CHECK(a.find("SplitDomainRulesV2Ray")<a.find("SplitSniffedDomainRulesV2Ray"),"domain before sniff v2ray");
 for(const char*s:{"domainList","domainScopeCombo","domainInput","directCheck",
   "fillDomainRules","Global (all Split apps)","returnPressed"})
   CHECK(ui.find(s)!=std::string::npos,s);
 CHECK(ds.find("appmode_domain_rules")!=std::string::npos,"datastore key");
 CHECK(cb.find("appmode_domain_rules")!=std::string::npos,"chain effective");
 CHECK(am.find("options.domainRules")!=std::string::npos,"private options");
 CHECK(am.find("SplitEntriesWithEffectiveModes(params.apps")!=std::string::npos,"snapshot effective");
 std::printf("mod43 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
