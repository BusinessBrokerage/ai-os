// Standalone pure protocol regression. No native/process/pipe/sensor calls.
#include "windows_service_w3b_normal_sampling_protocol.hpp"
#include <cstdlib>
#include <functional>
using namespace w3b_sampling_protocol;
static void check(bool x){if(!x)std::abort();}
static fixed_scope scope(){
    fixed_scope s{};s.drive=L"C:";s.run=wstring(32,L'a');s.manifest_sha=wstring(64,L'b');
    s.controller_sha=wstring(64,L'c');s.fixture_sha=wstring(64,L'd');s.bootstrap_sha=wstring(64,L'e');return s;
}
static identity parent(){
    auto s=scope();identity p{};p.pid=123;p.birth=456;p.session=1;p.user=L"S-1-5-21-1-2-3-1001";
    p.path=s.bootstrap();p.sha=s.bootstrap_sha;p.limited=true;p.integrity=8192;return p;
}
static identity actor(){
    auto s=scope();auto p=parent();p.pid=124;p.birth=457;p.path=s.controller();p.sha=s.controller_sha;return p;
}
static std::string nonce_value(){return std::string(64,'f');}
static std::string suffix_value(){
    return " "+std::string(32,'a')+" "+std::string(64,'b')+" 123 456 124 457 "+nonce_value();
}
static parent_protocol protocol(){return parent_protocol(scope(),parent(),actor(),nonce_value());}
static std::string ready(){return "SAMPLE-READY"+suffix_value()+"\n";}
static std::string pre(){return "SAMPLE-LIVE"+suffix_value()+" PRE 1 1 50 100 50 10000 500 3000 4000 HOLD 0 0\n";}
static std::string uac(){return "SAMPLE-LIVE"+suffix_value()+" POST-UAC 2 3 2050 2100 50 11000 600 2000 3000 HOLD 0 0\n";}
static std::string shim(){return "SAMPLE-LIVE"+suffix_value()+" POST-SHIM 3 5 4050 4100 50 12000 700 1000 2000 HOLD 0 0\n";}
static std::string final_frame(){return "SAMPLE-FINAL"+suffix_value()+" 4 5 5 4200 150 12000 700 1000 2000 1 1 0 HOLD 0 0\n";}
static std::string replace(const std::string&s,const std::string&a,const std::string&b){
    auto n=s.find(a);check(n!=std::string::npos);auto out=s;out.replace(n,a.size(),b);return out;
}
static void enter_pre(parent_protocol& p){std::string out;check(p.challenge_frame(out)&&out=="SAMPLE-CHALLENGE"+suffix_value()+"\n");
    check(p.accept_ready(ready(),10)&&p.get_pre(out)&&out=="SAMPLE-GET"+suffix_value()+" PRE 1 0\n");}
static void enter_uac(parent_protocol& p){enter_pre(p);std::string out;check(p.accept_pre(pre(),10)&&p.get_post_uac(out)&&out=="SAMPLE-GET"+suffix_value()+" POST-UAC 2 1\n");}
static void enter_shim(parent_protocol& p){enter_uac(p);std::string out;check(p.accept_post_uac(uac(),10)&&p.get_post_shim(out)&&out=="SAMPLE-GET"+suffix_value()+" POST-SHIM 3 3\n");}
static void enter_final(parent_protocol& p){enter_shim(p);std::string out;check(p.accept_post_shim(shim(),10)&&p.stop_frame(out)&&out=="SAMPLE-STOP"+suffix_value()+" 4\n");}
static void held(parent_protocol& p){sample s{};uint64_t n=1;std::string out;check(p.failed()&&!p.matched_shape()&&!p.authorizes_dispatch()&&!p.final_observation(s,n)&&n==0&&!p.challenge_frame(out));}
static void bad_pre(const std::string& frame,uint64_t round=10){auto p=protocol();enter_pre(p);check(!p.accept_pre(frame,round));held(p);}
static void bad_uac(const std::string& frame,uint64_t round=10){auto p=protocol();enter_uac(p);check(!p.accept_post_uac(frame,round));held(p);}
static void bad_final(const std::string& frame,uint64_t round=10){auto p=protocol();enter_final(p);check(!p.accept_final(frame,round));held(p);}
int main(){
    wstring temp;auto good_scope=scope();
    check(normal_temp_path(good_scope,temp)&&temp==L"C:\\Program Files\\AIOSGovernorStartupTemp-"+good_scope.run&&temp!=good_scope.temp());
    auto bad_scope=good_scope;bad_scope.run=L"..";check(!normal_temp_path(bad_scope,temp)&&temp.empty());
    auto p=protocol();sample s{};uint64_t n=0;std::string out;
    enter_final(p);check(p.accept_final(final_frame(),10)&&p.matched_shape()&&!p.failed()&&!p.authorizes_dispatch());
    check(p.final_observation(s,n)&&n==5&&s.sequence==5&&s.started==4050&&s.age==150);
    // Duplicate terminal message destroys shape completion, and cannot restart.
    check(!p.accept_final(final_frame(),10));held(p);
    {auto q=protocol();enter_final(q);auto later=replace(final_frame(),"4 5 5 4200 150 12000 700 1000 2000","4 6 6 5200 150 12200 800 900 1900");
    check(q.accept_final(later,10)&&q.final_observation(s,n)&&n==6&&s.started==5050);}
    // Exact independently pinned medium roles; wrong path/hash/SID/session/birth/nonce.
    {auto a=actor();a.pid=parent().pid;parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {auto a=actor();a.session=2;parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {auto a=actor();a.birth=455;parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {auto a=actor();a.user=L"S-1-5-21-1-2-3-1002";parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {auto a=actor();a.sha=wstring(64,L'x');parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {auto a=actor();a.elevated=true;parent_protocol q(scope(),parent(),a,nonce_value());held(q);}
    {parent_protocol q(scope(),parent(),actor(),std::string(64,'0'));held(q);}
    {auto q=protocol();check(!q.get_pre(out));held(q);}
    {auto q=protocol();check(q.challenge_frame(out)&&!q.accept_ready(ready(),5000));held(q);}
    {auto q=protocol();check(q.challenge_frame(out)&&!q.accept_ready(ready()+"\n",10));held(q);}
    for(const auto& frame:{replace(pre()," PRE 1 "," POST-UAC 2 "),replace(pre()," PRE 1 "," PRE 2 "),
        replace(pre()," 123 456 "," 123 455 "),replace(pre(),std::string(64,'f'),std::string(64,'a')),
        replace(pre()," 1 50 100 50 "," 01 50 100 50 "),replace(pre()," 1 50 100 50 "," 0 50 100 50 "),
        replace(pre()," 1 50 100 50 "," 242 50 100 50 "),replace(pre()," 1 50 100 50 "," 1 101 100 50 "),
        replace(pre()," 1 50 100 50 "," 1 50 100 49 "),replace(pre()," 1 50 100 50 "," 1 50 5050 5000 "),
        replace(pre()," 10000 500 "," 12733 500 "),replace(pre()," 10000 500 "," 10000 4801 "),
        replace(pre()," 3000 4000 "," 767 4000 "),replace(pre()," 3000 4000 "," 3000 767 "),
        replace(pre()," 3000 4000 "," 3000 18446744073709551616 "),replace(pre()," HOLD 0 0"," HOLD 1 0"),
        replace(pre()," HOLD 0 0"," HOLD 0 1"),replace(pre()," HOLD "," ALLOW "),replace(pre()," PRE ","  PRE "),
        replace(pre(),"\n","\r\n"),pre()+"extra\n",std::string(513,'a')+"\n"})bad_pre(frame);
    bad_pre(pre(),4950);bad_pre(pre(),5000);bad_pre(pre(),UINT64_MAX);
    // Sample sequence, sample start, elapsed and every aggregate are monotone.
    for(const auto& frame:{replace(uac()," 3 2050 2100 50 "," 1 2050 2100 50 "),
        replace(uac()," 3 2050 2100 50 "," 3 50 100 50 "),replace(uac()," 3 2050 2100 50 "," 3 51 99 48 "),
        replace(uac()," 11000 600 "," 9999 600 "),replace(uac()," 11000 600 "," 11000 499 "),
        replace(uac()," 2000 3000 "," 3001 3000 "),replace(uac()," 2000 3000 "," 2000 4001 ")})bad_uac(frame);
    for(const auto& frame:{replace(final_frame()," 4 5 5 "," 4 4 4 "),replace(final_frame()," 4 5 5 "," 4 6 5 "),
        replace(final_frame()," 4 5 5 "," 4 5 6 "),replace(final_frame()," 4200 150 "," 4200 149 "),
        replace(final_frame()," 12000 700 "," 12001 700 "),replace(final_frame()," 4200 150 "," 3999 0 "),
        replace(final_frame()," 1 1 0 HOLD "," 0 1 0 HOLD "),replace(final_frame()," 1 1 0 HOLD "," 1 0 0 HOLD "),
        replace(final_frame()," 1 1 0 HOLD "," 1 1 1 HOLD "),replace(final_frame()," HOLD 0 0"," HOLD 0 1"),
        replace(final_frame()," 4 5 5 "," 3 5 5 ")})bad_final(frame);
    bad_final(final_frame(),4850);bad_final(final_frame(),5000);
    {auto q=protocol();enter_pre(q);check(!q.get_pre(out));held(q);}
    {auto q=protocol();enter_uac(q);check(!q.accept_pre(pre(),10));held(q);}
    {auto q=protocol();enter_shim(q);check(!q.stop_frame(out));held(q);}
    // Fresh wire receipt can expire while artifact/identity checks run.
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),10,1000));check(q.consume_action_window(1,5939));check(!q.consume_action_window(1,5939));held(q);}
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),10,1000));check(!q.consume_action_window(1,5940));held(q);}
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),10,1000));check(!q.consume_action_window(1,999));held(q);}
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),4949,1000));check(q.consume_action_window(1,1000));}
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),4949,1000));check(!q.consume_action_window(1,1001));held(q);}
    {auto q=protocol();enter_uac(q);check(q.accept_post_uac(uac(),10,10000));check(q.consume_action_window(2,14939));}
    {auto q=protocol();enter_uac(q);check(q.accept_post_uac(uac(),10,10000));check(!q.consume_action_window(2,14940));held(q);}
    {auto q=protocol();enter_uac(q);check(q.accept_post_uac(uac(),10,10000));check(!q.consume_action_window(1,10000));held(q);}
    {auto q=protocol();enter_pre(q);check(q.accept_pre(pre(),10,UINT64_MAX-1));check(q.consume_action_window(1,UINT64_MAX));}
    return 0;
}
