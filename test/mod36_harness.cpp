// mod36 harness: VPN TUN adapter DNS pure helpers.
//   g++ -std=c++17 -fPIC -ffunction-sections -I. test/mod36_harness.cpp main/VpnTunDns.cpp $(pkg-config --cflags --libs Qt5Widgets Qt5Network) -Wl,--gc-sections -o /tmp/mod36_harness
#include <QApplication>
#include <cstdio>
#include "main/VpnTunDns.hpp"
using namespace NekoRay::vpntundns;
static int failures=0,checks=0;
#define CHECK(c,m) do{checks++;if(!(c)){failures++;std::printf("FAIL %d %s\n",__LINE__,m);}}while(0)
int main(int argc,char**argv){QApplication app(argc,argv);
 CHECK(AdapterName()=="nekoray-tun","adapter");
 CHECK(DnsServers()==QStringList({"8.8.8.8","8.8.4.4"}),"servers");
 bool automatic=false;
 auto s=ParseDnsServers("Configuration for interface \"nekoray-tun\"\r\n    Statically Configured DNS Servers:    8.8.8.8\r\n                                          8.8.4.4\r\n    Register with which suffix:           None\r\n",&automatic);
 CHECK(s==DnsServers(),"parse static"); CHECK(!automatic,"static not automatic");
 s=ParseDnsServers("    DNS servers configured through DHCP:  None\r\n",&automatic);
 CHECK(s.isEmpty()&&automatic,"parse dhcp none");
 s=ParseDnsServers("    DNS servers configured through DHCP:  192.168.1.1\r\n",&automatic);
 CHECK(s==QStringList({"192.168.1.1"})&&automatic,"parse dhcp server");
 auto apply=BuildApplyScript("C:\\x\\vpn-tun-dns.log");
 CHECK(apply.contains("set dnsservers name=\"nekoray-tun\" static 8.8.8.8 primary validate=no"),"apply primary");
 CHECK(apply.contains("add dnsservers name=\"nekoray-tun\" 8.8.4.4 index=2 validate=no"),"apply secondary");
 CHECK(apply.contains("NEKORAY_VPNDNS_DONE"),"apply marker");
 auto r=BuildRestoreScript({},"C:\\x\\l.log");
 CHECK(r.contains("set dnsservers name=\"nekoray-tun\" dhcp"),"restore automatic");
 r=BuildRestoreScript({"192.168.1.1","1.1.1.1"},"C:\\x\\l.log");
 CHECK(r.contains("static 192.168.1.1 primary validate=no"),"restore prev primary");
 CHECK(r.contains("add dnsservers name=\"nekoray-tun\" 1.1.1.1 index=2 validate=no"),"restore prev secondary");
 std::printf("mod36 harness: %d/%d passed\n",checks-failures,checks);
 return failures?1:0;}
