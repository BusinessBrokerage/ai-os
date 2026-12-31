// Pure lifecycle-purpose and retained fourth-role message SHAPE. No native calls,
// loader, launch, IPC, mutation, authorization or evidence. The real adapter must
// independently supply native role/peer, original observation window and nonce facts.
#pragma once
#include "windows_service_w3b_startup_contract.hpp"
#include <array>
#include <algorithm>
#include <set>
namespace w3b_lifecycle_shape {
using namespace w3b_startup;
struct Scope {
    wstring purpose,drive,run,manifest_sha,bootstrap_sha,actor_sha,controller_sha,fixture_sha;
    bool valid()const{return purpose==L"AIOS_GOVERNOR_W3B_LIFECYCLE_V1"&&canonical_drive(drive)&&lower_hex(run,32)&&lower_hex(manifest_sha,64)&&lower_hex(bootstrap_sha,64)&&lower_hex(actor_sha,64)&&lower_hex(controller_sha,64)&&lower_hex(fixture_sha,64)&&
        std::set<wstring>{manifest_sha,bootstrap_sha,actor_sha,controller_sha,fixture_sha}.size()==5;}
    wstring root()const{return drive+L"\\Program Files\\AIOSGovernorW3BLifecycle-"+run;}
    wstring bootstrap()const{return root()+L"\\startup-bootstrap.exe";}
    wstring actor()const{return root()+L"\\stage-control.exe";}
    wstring controller()const{return root()+L"\\lifecycle-control.exe";}
};
// Pure shared pre-child shape: same birth and signed-clock bounds as managed argv.
inline bool valid_prechild(const Scope&s,const identity&n,const identity&a,const identity&h){
    return s.valid()&&role(n,s.bootstrap(),s.bootstrap_sha,false)&&role(a,s.actor(),s.actor_sha,false)&&role(h,s.bootstrap(),s.bootstrap_sha,true)&&
        a.parent_pid==n.pid&&n.birth<=a.birth&&a.birth<=h.birth&&n.session==a.session&&n.session==h.session&&n.user==a.user&&n.user==h.user&&
        std::set<uint32_t>{n.pid,a.pid,h.pid}.size()==3;
}
inline bool valid_child_entry_window(uint64_t born,uint64_t handoff){return born>0&&handoff>=born&&handoff-born<240000&&handoff<=static_cast<uint64_t>(INT64_MAX);}
inline bool same_scope(const Scope&a,const Scope&b){return a.purpose==b.purpose&&a.drive==b.drive&&a.run==b.run&&a.manifest_sha==b.manifest_sha&&a.bootstrap_sha==b.bootstrap_sha&&a.actor_sha==b.actor_sha&&a.controller_sha==b.controller_sha&&a.fixture_sha==b.fixture_sha;}
struct Pins {identity parent,actor,high,child;};
inline bool same(const Pins&a,const Pins&b){return exact(a.parent,b.parent)&&exact(a.actor,b.actor)&&exact(a.high,b.high)&&exact(a.child,b.child);}
inline bool valid(const Scope&s,const Pins&p){
    const auto&n=p.parent;const auto&a=p.actor;const auto&h=p.high;const auto&c=p.child;
    if(!s.valid()||!role(n,s.bootstrap(),s.bootstrap_sha,false)||!role(a,s.actor(),s.actor_sha,false)||!role(h,s.bootstrap(),s.bootstrap_sha,true)||!role(c,s.controller(),s.controller_sha,true))return false;
    if(a.parent_pid!=n.pid||c.parent_pid!=h.pid||n.birth>a.birth||n.birth>h.birth||h.birth>c.birth||n.session!=a.session||n.session!=h.session||n.session!=c.session||n.user!=a.user||n.user!=h.user||n.user!=c.user)return false;
    return std::set<uint32_t>{n.pid,a.pid,h.pid,c.pid}.size()==4;
}
inline bool nonce_valid(const std::string&n){if(n.size()!=64)return false;bool nonzero=false;for(char c:n){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;nonzero|=c!='0';}return nonzero;}
inline std::string narrow(const wstring&s){std::string out;for(wchar_t c:s)out.push_back(static_cast<char>(c));return out;}
// All string fields are previously canonical, numeric or fixed. No free command text.
inline std::string frame(const Scope&s,const Pins&p,const char*verb,unsigned phase,const std::string&nonce){
    if(!verb||!valid(s,p)||!nonce_valid(nonce))return {};
    const std::string v=verb;
    if(((v=="READY"||v=="GO"||v=="ACK")&&phase!=0)||((v=="BEGIN"||v=="CURRENT"||v=="VERIFY")&&(phase<1||phase>8))||(v=="FINISH"&&phase!=8)||
       (v!="READY"&&v!="GO"&&v!="ACK"&&v!="BEGIN"&&v!="CURRENT"&&v!="VERIFY"&&v!="FINISH"))return {};
    std::string f="W3B-LIFECYCLE-"+v+" "+narrow(s.run)+" "+narrow(s.manifest_sha);
    for(const identity*i:{&p.parent,&p.actor,&p.high,&p.child})f+=" "+std::to_string(i->pid)+" "+std::to_string(i->birth);
    f+=" "+std::to_string(phase)+" "+nonce+"\n";return f.size()<=512?f:std::string{};
}
// Strict decoder for one complete message. No generic command, payload, path,
// peer identity or deadline is accepted from the wire as authority.
struct Request {std::string verb,nonce;unsigned phase=0;};
inline bool decode(const Scope&s,const Pins&p,const std::string&wire,Request&out){
    out=Request{};if(wire.size()<2||wire.size()>512||wire.back()!='\n')return false;
    for(size_t i=0;i+1<wire.size();++i)if(wire[i]<32||wire[i]>126)return false;
    std::vector<std::string> tokens;size_t start=0;
    for(size_t i=0;i<wire.size();++i)if(wire[i]==' '||wire[i]=='\n'){
        if(i==start||tokens.size()>=13)return false;
        tokens.push_back(wire.substr(start,i-start));start=i+1;
    }
    if(tokens.size()!=13||tokens[0].compare(0,14,"W3B-LIFECYCLE-")!=0||tokens[11].size()!=1||tokens[11][0]<'0'||tokens[11][0]>'8')return false;
    const auto verb=tokens[0].substr(14);const auto phase=static_cast<unsigned>(tokens[11][0]-'0');const auto nonce=tokens[12];
    const auto wanted=frame(s,p,verb.c_str(),phase,nonce);if(wanted.empty()||wanted!=wire)return false;
    out=Request{verb,nonce,phase};return true;
}
// A response acknowledges only a checked observation window. It is not a
// resource reservation, dispatch permit, action result or inventory proof.
inline std::string response(const Scope&s,const Pins&p,const Request&r,uint64_t remaining){
    if(remaining==0||remaining>5000||(r.verb!="BEGIN"&&r.verb!="CURRENT"&&r.verb!="VERIFY"&&r.verb!="FINISH"))return {};
    auto req=frame(s,p,r.verb.c_str(),r.phase,r.nonce);if(req.empty())return {};
    req.pop_back();req.replace(0,14,"W3B-LIFECYCLE-RESULT-");req+=" "+std::to_string(remaining)+" HOLD 0 0\n";return req.size()<=512?req:std::string{};
}
class Schedule {
    Scope scope_;Pins pins_;std::set<std::string> nonces_;std::string handshake_,pending_nonce_;Request last_accepted_{};unsigned step_=0,phase_=0,checks_=0,nested_=0,pending_phase_=0;uint64_t born_=0,handoff_=0,last_=0,expiry_=0,post_expiry_=0,pending_at_=0;bool pending_=false,post_bound_=false,failed_=false,finished_=false;
    static constexpr uint64_t HandoffMs=15000,WholeMs=240000,PhaseMs=5000;
    static constexpr std::array<unsigned,8> counts_{{3,4,4,3,6,3,3,2}};
    // Bounded above current source-derived nested Fresh call counts. No renewal.
    static constexpr std::array<unsigned,8> nested_caps_{{4,4,16,32,16,4,80,48}};
    bool common(const Pins&observed,uint64_t now){if(failed_||finished_||!valid(scope_,observed)||!same(pins_,observed)||now<last_||now<born_||now-born_>=WholeMs){failed_=true;return false;}last_=now;return true;}
    bool fail(){failed_=true;return false;}
    bool matching(const std::string&received,const char*verb,unsigned phase,const std::string&nonce){auto wanted=frame(scope_,pins_,verb,phase,nonce);return !wanted.empty()&&received==wanted;}
    bool current(uint64_t now)const{return phase_>0&&now<expiry_;}
public:
    Schedule(const Scope&s,const Pins&p,uint64_t overall_start,uint64_t handoff_start):scope_(s),pins_(p),born_(overall_start),handoff_(handoff_start),last_(handoff_start){failed_=!valid(s,p)||handoff_start<overall_start||handoff_start-overall_start>=WholeMs;}
    bool handoff(const std::string&wire,const Pins&observed,unsigned step,const std::string&nonce,uint64_t now){
        static constexpr const char* verbs[]={"READY","GO","ACK"};
        if(!common(observed,now)||now<handoff_||now-handoff_>=HandoffMs||step>=3||step!=step_||!matching(wire,verbs[step],0,nonce))return fail();
        if(step==0){if(!nonces_.insert(nonce).second)return fail();handshake_=nonce;}else if(nonce!=handshake_)return fail();
        ++step_;return true;
    }
    // Independently retained POST observation, never supplied by a child frame.
    // Child preparation can precede POST, but a stale POST cannot be renewed.
    bool bind_post(const Pins&observed,uint64_t received,uint64_t expiry,uint64_t now){
        if(!common(observed,now)||step_!=3||post_bound_||phase_!=0||received<born_||received>now||expiry<=now||expiry-received>PhaseMs)return fail();
        post_bound_=true;post_expiry_=expiry;return true;
    }
    // request_at is the trusted receiver tick BEFORE forwarding GET. The
    // old window governs actual request acceptance; later LIVE has its own
    // independently observed expiry. It cannot retroactively admit stale GET.
    bool begin_request(const std::string&wire,const Pins&observed,unsigned phase,const std::string&nonce,uint64_t request_at){
        if(!common(observed,request_at)||pending_||!post_bound_||step_!=3||phase!=phase_+1||phase>8||!matching(wire,"BEGIN",phase,nonce)||!nonces_.insert(nonce).second)return fail();
        if((phase_==0&&request_at>=post_expiry_)||(phase_>0&&(!current(request_at)||checks_!=counts_[phase_-1])))return fail();
        pending_=true;pending_phase_=phase;pending_at_=request_at;pending_nonce_=nonce;return true;
    }
    bool accept_live(const Pins&observed,unsigned phase,uint64_t now,uint64_t expiry){
        if(!common(observed,now)||!pending_||phase!=pending_phase_||now-pending_at_>=PhaseMs||expiry<=now||expiry-now>PhaseMs)return fail();
        pending_=false;phase_=phase;checks_=0;nested_=0;expiry_=expiry;last_accepted_=Request{"BEGIN",pending_nonce_,phase};return true;
    }
    // Pure test convenience; real transport must validate begin_request before
    // forwarding GET and accept_live only after canonical observed LIVE.
    bool begin(const std::string&wire,const Pins&observed,unsigned phase,const std::string&nonce,uint64_t request_at,uint64_t now,uint64_t expiry){
        return begin_request(wire,observed,phase,nonce,request_at)&&accept_live(observed,phase,now,expiry);
    }
    bool check_current(const std::string&wire,const Pins&observed,unsigned phase,const std::string&nonce,uint64_t now){
        if(!common(observed,now)||pending_||step_!=3||phase!=phase_||!current(now)||checks_>=counts_[phase_-1]||!matching(wire,"CURRENT",phase,nonce)||!nonces_.insert(nonce).second)return fail();
        ++checks_;last_accepted_=Request{"CURRENT",nonce,phase};return true;
    }
    // A nested mutation-boundary check is expressly separate from the
    // mandatory outer schedule. It must lie between outer CURRENT checks.
    bool verify_nested(const std::string&wire,const Pins&observed,unsigned phase,const std::string&nonce,uint64_t now){
        if(!common(observed,now)||pending_||step_!=3||phase!=phase_||!current(now)||checks_==0||checks_>=counts_[phase_-1]||nested_>=nested_caps_[phase_-1]||!matching(wire,"VERIFY",phase,nonce)||!nonces_.insert(nonce).second)return fail();
        ++nested_;last_accepted_=Request{"VERIFY",nonce,phase};return true;
    }
    uint64_t remaining(uint64_t now)const{return !failed_&&!pending_&&now>=last_&&now>=born_&&now-born_<WholeMs&&current(now)?std::min(expiry_-now,WholeMs-(now-born_)):0;}
    uint64_t remaining_for(const Scope&scope,const Pins&observed,const Request&r,uint64_t now)const{
        return same_scope(scope_,scope)&&same(pins_,observed)&&last_accepted_.verb==r.verb&&last_accepted_.phase==r.phase&&last_accepted_.nonce==r.nonce?remaining(now):0;
    }
    bool finish(const std::string&wire,const Pins&observed,const std::string&nonce,uint64_t now){
        if(!common(observed,now)||pending_||step_!=3||phase_!=8||checks_!=counts_[7]||!current(now)||!matching(wire,"FINISH",8,nonce)||!nonces_.insert(nonce).second)return fail();
        finished_=true;last_accepted_=Request{"FINISH",nonce,8};return true;
    }
    bool shape_complete()const{return finished_&&!failed_;}
    bool failed()const{return failed_;}
    void reject(){failed_=true;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,authenticated_transport=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_shape
