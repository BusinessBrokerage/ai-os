#include "windows_service_w3b_startup_contract.hpp"
#include "windows_service_w3b_lifecycle_role_contract.hpp"
#include <cstdlib>
using namespace w3b_startup;
static void check(bool yes){if(!yes)std::exit(1);}
static identity make(uint32_t pid,uint64_t birth,uint32_t parent,const wstring &path,const wstring &hash,bool high){identity r;r.pid=pid;r.birth=birth;r.parent_pid=parent;r.session=2;r.user=L"S-1-5-21-1-2-3-1001";r.path=path;r.sha=hash;r.elevated=high;r.limited=!high;r.admin_enabled=high;r.integrity=high?12288u:8192u;return r;}
int main(){
    fixed_scope s{L"C:",wstring(32,L'a'),wstring(64,L'b'),wstring(64,L'c'),wstring(64,L'd'),wstring(64,L'e')};
    std::vector<wchar_t> normal,high;check(environment_block(s,false,normal));check(environment_block(s,true,high));check(normal.size()>2&&normal.back()==0&&normal[normal.size()-2]==0);check(high.size()>2&&high.back()==0&&high[high.size()-2]==0); check(matches_environment(s,false,normal)&&matches_environment(s,true,high));check(!matches_environment(s,true,normal));
    auto modified=high;modified.pop_back();check(!matches_environment(s,true,modified));
    for(const wchar_t *v:{L"COR_ENABLE_PROFILING=1",L"COMPLUS_ApplicationMigrationRuntimeActivationConfigPath=x",L"CORECLR_ENABLE_PROFILING=1",L"DEVPATH=x",L"APPDOMAIN_MANAGER_ASM=x",L"DOTNET_STARTUP_HOOKS=x",L"PSModulePath=x",L"PATH=D:\\evil",L"AIOS_GOVERNOR_ACCOUNT_FIXTURE=bad"}){modified=high;modified.pop_back();while(*v)modified.push_back(*v++);modified.push_back(0);modified.push_back(0);check(!matches_environment(s,true,modified));}
    fixed_scope bad=s;bad.drive=L"C:\\bad";check(!environment_block(bad,true,modified));bad=s;bad.run=wstring(32,L'0');check(!environment_block(bad,true,modified));bad=s;bad.bootstrap_sha=wstring(64,L'E');check(!environment_block(bad,true,modified));
    startup_pins p;p.normal_bootstrap=make(10,100,1,s.bootstrap(),s.bootstrap_sha,false);p.normal_parent=make(11,101,10,s.controller(),s.controller_sha,false);p.elevated_bootstrap=make(12,102,2,s.bootstrap(),s.bootstrap_sha,true);p.observed_child=make(13,103,12,s.controller(),s.controller_sha,true);p.claimed_child=p.observed_child;
    check(!prepared(s,p));p.native_loader_chain=p.protected_manifest=p.protected_temp=p.explicit_environment=p.fixed_command=p.handle_scope=p.normal_handle_live=p.runas_handle_live=p.child_handle_live=p.authenticated_native_handoff=p.peer_reversion_verified=p.launch_staging_reviewed=true;check(prepared(s,p));check(!authorizes_dispatch());
    bool startup_pins::* fields[]={&startup_pins::native_loader_chain,&startup_pins::protected_manifest,&startup_pins::protected_temp,&startup_pins::explicit_environment,&startup_pins::fixed_command,&startup_pins::handle_scope,&startup_pins::normal_handle_live,&startup_pins::runas_handle_live,&startup_pins::child_handle_live,&startup_pins::authenticated_native_handoff,&startup_pins::peer_reversion_verified,&startup_pins::launch_staging_reviewed};
    for(auto field:fields){auto q=p;q.*field=false;check(!prepared(s,q));}
    auto q=p;q.claimed_child.birth++;check(!prepared(s,q));q=p;q.claimed_child.pid++;check(!prepared(s,q));q=p;q.observed_child.parent_pid++;q.claimed_child=q.observed_child;check(!prepared(s,q));q=p;q.observed_child.integrity=8192;q.claimed_child=q.observed_child;check(!prepared(s,q));q=p;q.normal_parent.admin_enabled=true;check(!prepared(s,q));q=p;q.elevated_bootstrap.user=L"S-1-5-21-1-2-3-1002";check(!prepared(s,q));q=p;q.elevated_bootstrap.sha=s.controller_sha;check(!prepared(s,q));q=p;q.observed_child.session++;q.claimed_child=q.observed_child;check(!prepared(s,q));q=p;q.normal_parent.pid=q.normal_bootstrap.pid;check(!prepared(s,q));q=p;q.observed_child.birth=1;q.claimed_child=q.observed_child;check(!prepared(s,q));
    uint64_t number=0;check(canonical_number(L"18446744073709551615",number)&&number==UINT64_MAX);for(const wchar_t *invalid:{L"",L"0",L"01",L"+1",L"-1",L"1 ",L"18446744073709551616"})check(!canonical_number(invalid,number));
    std::string suffix,nonce(64,'a');check(consent_suffix(s,p.elevated_bootstrap,p.normal_parent,nonce,suffix));check(suffix==" "+std::string(32,'a')+" "+std::string(64,'b')+" 12 102 11 101 "+nonce);
    check(!consent_suffix(s,p.elevated_bootstrap,p.normal_parent,std::string(64,'0'),suffix));check(!consent_suffix(s,p.elevated_bootstrap,p.normal_parent,std::string(64,'A'),suffix));check(!consent_suffix(s,p.elevated_bootstrap,p.normal_parent,"short",suffix));
    q=p;q.normal_parent.birth=0;check(!consent_suffix(s,q.elevated_bootstrap,q.normal_parent,nonce,suffix));q=p;q.normal_parent.session++;check(!consent_suffix(s,q.elevated_bootstrap,q.normal_parent,nonce,suffix));q=p;q.normal_parent.pid=q.elevated_bootstrap.pid;check(!consent_suffix(s,q.elevated_bootstrap,q.normal_parent,nonce,suffix));q=p;q.normal_parent.admin_enabled=true;check(!consent_suffix(s,q.elevated_bootstrap,q.normal_parent,nonce,suffix));
    namespace L=w3b_lifecycle_shape;
    L::Scope ls{L"AIOS_GOVERNOR_W3B_LIFECYCLE_V1",L"C:",wstring(32,L'a'),wstring(64,L'b'),wstring(64,L'c'),wstring(64,L'd'),wstring(64,L'e'),wstring(64,L'f')};
    L::Pins lp{make(10,100,1,ls.bootstrap(),ls.bootstrap_sha,false),make(11,101,10,ls.actor(),ls.actor_sha,false),make(12,102,2,ls.bootstrap(),ls.bootstrap_sha,true),make(13,103,12,ls.controller(),ls.controller_sha,true)};
    check(L::valid_prechild(ls,lp.parent,lp.actor,lp.high));auto earlierHigh=lp.high;earlierHigh.birth=lp.parent.birth;check(!L::valid_prechild(ls,lp.parent,lp.actor,earlierHigh));
    earlierHigh.birth=lp.actor.birth;check(L::valid_prechild(ls,lp.parent,lp.actor,earlierHigh));
    check(L::valid_child_entry_window(1000,1100)&&L::valid_child_entry_window(1000,240999));check(!L::valid_child_entry_window(1000,241000)&&!L::valid_child_entry_window(1000,999)&&!L::valid_child_entry_window(0,1));
    const auto signedMax=static_cast<uint64_t>(INT64_MAX);check(L::valid_child_entry_window(signedMax-1,signedMax));check(!L::valid_child_entry_window(signedMax,signedMax+1)&&!L::valid_child_entry_window(1,UINT64_MAX));
    check(L::valid(ls,lp));auto wrongscope=ls;wrongscope.purpose=L"AIOS_GOVERNOR_W3B_OBS8_V1";check(!L::valid(wrongscope,lp));
    auto wrongpin=lp;wrongpin.child.path=ls.actor();check(!L::valid(ls,wrongpin));wrongpin=lp;wrongpin.child.parent_pid=lp.parent.pid;check(!L::valid(ls,wrongpin));wrongpin=lp;wrongpin.child.pid=lp.actor.pid;check(!L::valid(ls,wrongpin));
    auto nonce_at=[](unsigned n){return std::string(64-std::to_string(n).size(),'0')+std::to_string(n);};
    auto handshake=[&](L::Schedule&x){auto n=nonce_at(1);check(x.handoff(L::frame(ls,lp,"READY",0,n),lp,0,n,1));check(x.handoff(L::frame(ls,lp,"GO",0,n),lp,1,n,2));check(x.handoff(L::frame(ls,lp,"ACK",0,n),lp,2,n,3));check(x.bind_post(lp,3,5003,3));};
    L::Schedule complete(ls,lp,0,0);handshake(complete);unsigned nc=2;uint64_t now=10;
    const unsigned counts[]={3,4,4,3,6,3,3,2};
    for(unsigned phase=1;phase<=8;++phase){auto n=nonce_at(nc++);check(complete.begin(L::frame(ls,lp,"BEGIN",phase,n),lp,phase,n,now,now,now+20));
        for(unsigned j=0;j<counts[phase-1];++j){n=nonce_at(nc++);check(complete.check_current(L::frame(ls,lp,"CURRENT",phase,n),lp,phase,n,++now));}++now;}
    auto n=nonce_at(nc++);check(complete.finish(L::frame(ls,lp,"FINISH",8,n),lp,n,now)&&complete.shape_complete()&&!complete.authorizes_dispatch&&!complete.native_evidence&&!complete.authenticated_transport&&!complete.inventory_verified);
    check(!complete.finish(L::frame(ls,lp,"FINISH",8,n),lp,n,now)&&complete.failed());
    L::Schedule stale(ls,lp,0,0);handshake(stale);n=nonce_at(2);check(stale.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10,10,20));
    for(unsigned j=0;j<3;j++){n=nonce_at(j+3);check(stale.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,11+j));}
    n=nonce_at(6);check(!stale.begin(L::frame(ls,lp,"BEGIN",2,n),lp,2,n,20,20,30)&&stale.failed());
    L::Schedule early(ls,lp,0,0);handshake(early);n=nonce_at(2);check(early.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10,10,20));n=nonce_at(3);check(!early.begin(L::frame(ls,lp,"BEGIN",2,n),lp,2,n,11,11,30));
    L::Schedule replay(ls,lp,0,0);handshake(replay);n=nonce_at(1);check(!replay.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10,10,20));
    L::Schedule peer(ls,lp,0,0);handshake(peer);n=nonce_at(2);wrongpin=lp;wrongpin.child.birth++;check(!peer.begin(L::frame(ls,lp,"BEGIN",1,n),wrongpin,1,n,10,10,20));
    L::Schedule bytes(ls,lp,0,0);handshake(bytes);n=nonce_at(2);check(!bytes.begin(L::frame(ls,lp,"BEGIN",1,n)+"\n",lp,1,n,10,10,20));
    // First handshake budget starts before READY, never on a late frame.
    L::Schedule noReady(ls,lp,100,200);n=nonce_at(1);check(!noReady.handoff(L::frame(ls,lp,"READY",0,n),lp,0,n,15200)&&noReady.failed());
    L::Schedule lateAck(ls,lp,0,0);check(lateAck.handoff(L::frame(ls,lp,"READY",0,n),lp,0,n,14998));check(lateAck.handoff(L::frame(ls,lp,"GO",0,n),lp,1,n,14999));check(!lateAck.handoff(L::frame(ls,lp,"ACK",0,n),lp,2,n,15000));
    L::Schedule overall(ls,lp,0,235000);n=nonce_at(1);check(overall.handoff(L::frame(ls,lp,"READY",0,n),lp,0,n,235001));check(overall.handoff(L::frame(ls,lp,"GO",0,n),lp,1,n,235002));check(overall.handoff(L::frame(ls,lp,"ACK",0,n),lp,2,n,235003));check(overall.bind_post(lp,235004,240004,235004));n=nonce_at(2);check(overall.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,239999,239999,240005));n=nonce_at(3);check(!overall.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,240000)&&overall.failed());
    L::Schedule invalidClock(ls,lp,100,99);check(invalidClock.failed());
    L::Schedule lateHandoffStart(ls,lp,0,240000);check(lateHandoffStart.failed());
    L::Schedule noPhase(ls,lp,0,0);handshake(noPhase);n=nonce_at(2);check(!noPhase.check_current("",lp,0,n,4)&&noPhase.failed());
    L::Schedule badExpiry(ls,lp,0,0);handshake(badExpiry);check(!badExpiry.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,4,4,5005));
    L::Schedule extraCurrent(ls,lp,0,0);handshake(extraCurrent);check(extraCurrent.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,4,4,20));
    for(unsigned j=0;j<3;j++){n=nonce_at(j+3);check(extraCurrent.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,5+j));}n=nonce_at(6);check(!extraCurrent.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,8));
    L::Schedule badAck(ls,lp,0,0);n=nonce_at(1);check(badAck.handoff(L::frame(ls,lp,"READY",0,n),lp,0,n,1));n=nonce_at(2);check(!badAck.handoff(L::frame(ls,lp,"GO",0,n),lp,1,n,2));
    L::Request request{};n=nonce_at(2);auto wire=L::frame(ls,lp,"VERIFY",1,n);
    check(L::decode(ls,lp,wire,request)&&request.verb=="VERIFY"&&request.phase==1&&request.nonce==n);
    check(!L::decode(ls,lp,wire+"x",request)&&!L::decode(ls,lp,wire+"\n",request));
    check(L::decode(ls,lp,wire,request));auto response=L::response(ls,lp,request,42);check(response.find("W3B-LIFECYCLE-RESULT-VERIFY ")==0&&response.find(" 42 HOLD 0 0\n")!=std::string::npos);check(L::response(ls,lp,request,0).empty());
    L::Schedule postExpired(ls,lp,0,0);handshake(postExpired);n=nonce_at(2);check(!postExpired.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,5003,5003,5004));
    L::Schedule nested(ls,lp,0,0);handshake(nested);n=nonce_at(2);check(nested.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10,10,20));n=nonce_at(3);check(nested.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,11));
    for(unsigned j=0;j<4;++j){n=nonce_at(j+4);check(nested.verify_nested(L::frame(ls,lp,"VERIFY",1,n),lp,1,n,12));}n=nonce_at(8);check(!nested.verify_nested(L::frame(ls,lp,"VERIFY",1,n),lp,1,n,12)&&nested.failed());
    L::Schedule noOuter(ls,lp,0,0);handshake(noOuter);n=nonce_at(2);check(noOuter.begin(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10,10,20));n=nonce_at(3);check(!noOuter.verify_nested(L::frame(ls,lp,"VERIFY",1,n),lp,1,n,11));
    L::Schedule pending(ls,lp,0,0);handshake(pending);n=nonce_at(2);check(pending.begin_request(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10));check(!pending.remaining(10));n=nonce_at(3);check(!pending.check_current(L::frame(ls,lp,"CURRENT",1,n),lp,1,n,11)&&pending.failed());
    L::Schedule lateLive(ls,lp,0,0);handshake(lateLive);n=nonce_at(2);check(lateLive.begin_request(L::frame(ls,lp,"BEGIN",1,n),lp,1,n,10));check(!lateLive.accept_live(lp,1,5010,5011)&&lateLive.failed());
    L::Schedule replyBound(ls,lp,0,0);handshake(replyBound);n=nonce_at(2);auto beginWire=L::frame(ls,lp,"BEGIN",1,n);check(replyBound.begin(beginWire,lp,1,n,10,10,20)&&L::decode(ls,lp,beginWire,request));
    check(replyBound.remaining_for(ls,lp,request,11)==9);auto alteredRequest=request;alteredRequest.nonce=nonce_at(3);check(!replyBound.remaining_for(ls,lp,alteredRequest,11));
    alteredRequest=request;alteredRequest.verb="CURRENT";check(!replyBound.remaining_for(ls,lp,alteredRequest,11));
    return 0;
}
