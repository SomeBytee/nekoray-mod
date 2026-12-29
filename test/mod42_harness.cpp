// mod42: checkable IP/Domain routing lists.
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
static std::string Read(const char*p){std::ifstream in(p);std::stringstream ss;ss<<in.rdbuf();return ss.str();}
int main(int argc,char**argv){
 std::string c=Read(argc>1?argv[1]:"ui/dialog_manage_routes.cpp");
 std::string h=Read(argc>2?argv[2]:"ui/dialog_manage_routes.h");
 for(const char*s:{"directDomainList","proxyDomainList","blockDomainList","directIPList","proxyIPList","blockIPList"})
   CHECK(h.find(s)!=std::string::npos,s);
 for(const char*s:{"SerializeRouteList","FillRouteList","SplitRouteInput","#disabled: ","ItemIsUserCheckable","Remove selected","itemDoubleClicked","QInputDialog::getText","Qt::Key_Return","ExtendedSelection"})
   CHECK(c.find(s)!=std::string::npos,s);
 CHECK(c.find("directDomainTxt")==std::string::npos,"no old text editors");
 CHECK(c.find("appProxyList")!=std::string::npos,"app lists kept");
 std::printf("mod42 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;
}
