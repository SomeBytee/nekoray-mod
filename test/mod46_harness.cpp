// mod46 harness: per-slot isolation. Changing slot A must not
// move/drop slot B (Chatterino) connections or its target;
// activeForTargetRange gates generation teardown.
// g++ -std=c++17 -O2 -pthread -I. test/mod46_harness.cpp -o /tmp/mod46
#include "main/SplitRelay.hpp"
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>
static int pass=0,fail=0;
#define CHECK(c,n) do{ if(c){printf("PASS %s\n",n);pass++;}else{printf("FAIL %s\n",n);fail++;} }while(0)
static sockaddr_in la(int p){sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(p);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);return a;}
static void echoServer(int port,char id,std::atomic<bool>&run){
 int s=socket(AF_INET,SOCK_STREAM,0);int on=1;setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on);
 auto a=la(port);bind(s,(sockaddr*)&a,sizeof a);listen(s,16);
 timeval tv{0,200000};setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
 std::vector<std::thread> th;
 while(run){int c=accept(s,nullptr,nullptr);if(c<0)continue;
  th.emplace_back([c,id,&run]{char b[64];timeval t{0,200000};setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
   while(run){ssize_t n=recv(c,b,sizeof b,0);if(n>0){std::string r=std::string(1,id)+std::string(b,n);send(c,r.data(),r.size(),0);}else if(n==0)break;}
   close(c);});}
 close(s);for(auto&t:th)if(t.joinable())t.join();
}
static int dial(int port){int s=socket(AF_INET,SOCK_STREAM,0);auto a=la(port);connect(s,(sockaddr*)&a,sizeof a);
 timeval t{2,0};setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);return s;}
static std::string ask(int s,const char*m){send(s,m,strlen(m),0);char b[64]={};ssize_t n=recv(s,b,sizeof b-1,0);return n>0?std::string(b,n):"";}
int main(){
 const int relayBase=23100, genA=23200, genB=23300, span=4;
 std::atomic<bool> run{true};
 std::thread t1(echoServer,genA+1,'A',std::ref(run)),t2(echoServer,genA+2,'B',std::ref(run)),
             t3(echoServer,genB+1,'C',std::ref(run)),t4(echoServer,genB+2,'D',std::ref(run));
 std::this_thread::sleep_for(std::chrono::milliseconds(200));
 NekoRay::splitrelay::SplitRelay relay;std::string err;
 CHECK(relay.Start(relayBase,span,genA,&err),"relay start");
 int chrome=dial(relayBase+1), chatter=dial(relayBase+2);
 CHECK(ask(chrome,"hi")=="Ahi","chrome old gen");
 CHECK(ask(chatter,"hi")=="Bhi","chatterino old gen");
 // mod46 apply: only changed slot 1 switches
 relay.SetTarget(1,genB+1);
 CHECK(relay.targetPort(2)==genA+2,"untouched slot target unchanged");
 CHECK(ask(chatter,"again")=="Bagain","chatterino existing conn survives");
 int chatter2=dial(relayBase+2);
 CHECK(ask(chatter2,"new")=="Bnew","chatterino new conn same gen");
 int chrome2=dial(relayBase+1);
 CHECK(ask(chrome2,"new")=="Cnew","changed slot new conn new gen");
 CHECK(ask(chrome,"old")=="Aold","changed slot existing finishes old");
 std::this_thread::sleep_for(std::chrono::milliseconds(150));
 CHECK(relay.activeForTargetRange(genA,span)>=3,"old gen counted live (no teardown)");
 CHECK(relay.activeForTargetRange(genB,span)==1,"new gen counted");
 close(chrome);close(chatter);close(chatter2);close(chrome2);
 std::this_thread::sleep_for(std::chrono::milliseconds(300));
 CHECK(relay.activeForTargetRange(genA,span)==0,"old gen reapable at zero");
 relay.Stop();run=false;t1.join();t2.join();t3.join();t4.join();
 printf("%d/%d\n",pass,pass+fail);return fail?1:0;
}
