// Source-only dedicated lifecycle parent stage relay. Consumes the actual
// verified one-use POST handoff; no reconnect, re-sample, stage action, launch,
// service/account mutation, reservation or dispatch. Terminal STOP/FINAL are
// deliberately unavailable until an independently verified archive protocol.
#pragma once
#include "windows_service_w3b_lifecycle_parent_setup.hpp"
namespace w3b_lifecycle_native {
// Pure original-window/sequence/nonce gate. Native caller independently
// authenticates exact retained roles and actual actor/parent/high channels.
class LifecycleRelayShape {
    enum class State { challenge,ready,get,live,holding,failed };
    const Tokens bound_;const U born_;std::set<Text> nonces_;State state_=State::challenge;
    U last_,start_=0,accepted_,remaining_,prior_wire_=0,baseline_seq_,baseline_start_,baseline_elapsed_;
    stage_frame_v2::Metrics baseline_;unsigned phase_=0;Text nonce_;
    static constexpr std::array<const char*,8> names_{{"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"}};
    void check(bool yes){if(!yes){state_=State::failed;throw stage_frame_v2::Rejected();}}
    void clock(U now){check(state_!=State::failed&&now>=last_&&now>=born_&&now-born_<240000);last_=now;}
    void transfer(U now){check(now>=start_&&now-start_<5000);}
    Tokens fields(const Text&raw,const Text&verb,size_t count){auto t=stage_frame_v2::tokenize(raw);check(raw.size()<=512&&t.size()==9+count&&t[0]==verb&&stage_frame_v2::binding(Tokens(t.begin()+1,t.begin()+9))==bound_&&stage_frame_v2::canonical(t)==raw);return Tokens(t.begin()+9,t.end());}
    void unique(const Text&n){check(shape::nonce_valid(n)&&nonces_.insert(n).second);nonce_=n;}
public:
    LifecycleRelayShape(Tokens bound,U born,const PostReceipt&post,std::set<Text> nonces,U now):bound_(stage_frame_v2::binding(bound)),born_(born),nonces_(std::move(nonces)),last_(now),accepted_(post.accepted),remaining_(post.remaining),baseline_seq_(post.sequence),baseline_start_(post.started),baseline_elapsed_(post.elapsed),baseline_(post.metrics){
        check(now>=born_&&now-born_<240000&&post.fresh(now)&&post.metrics.ram<=12732&&post.metrics.vram<=4800&&post.metrics.available>=768&&post.metrics.commit>=768&&nonces_.size()==5);
        for(const auto&n:nonces_)check(shape::nonce_valid(n));
    }
    void reject(){state_=State::failed;}
    bool failed()const{return state_==State::failed;}
    bool holding()const{return state_==State::holding;}
    unsigned observed_phases()const{return phase_;} // parsed/observed only; not terminal proof
    void require_window(U now){clock(now);check(now>=accepted_&&now-accepted_<remaining_);}
    void challenge(const Text&raw,U start,U now){try{require_window(now);check(state_==State::challenge&&start>=born_);start_=start;transfer(now);auto a=fields(raw,"STAGE-SAMPLE-CHALLENGE",1);unique(a[0]);state_=State::ready;}catch(...){reject();throw;}}
    void ready(const Text&raw,U now){try{require_window(now);check(state_==State::ready);transfer(now);auto a=fields(raw,"STAGE-SAMPLE-READY",1);check(a[0]==nonce_);state_=State::get;}catch(...){reject();throw;}}
    // Actual GET arrival and forwarding use OLD window. Only genuine later
    // LIVE may advance it. The pre-request floor covers full transit.
    void get(const Text&raw,U start,U now){try{require_window(now);check(state_==State::get&&phase_<8&&start>=born_);start_=start;transfer(now);auto a=fields(raw,"STAGE-SAMPLE-GET",4);
        check(a[0]==names_[phase_]&&a[1]==std::to_string(phase_+1)&&stage_frame_v2::number(a[3],241)==prior_wire_);unique(a[2]);state_=State::live;
    }catch(...){reject();throw;}}
    void live(const Text&raw,U now){try{clock(now);check(state_==State::live&&phase_<8);transfer(now);auto a=fields(raw,"STAGE-SAMPLE-LIVE",15);using stage_frame_v2::number;
        check(a[0]==names_[phase_]&&a[1]==std::to_string(phase_+1)&&a[2]==nonce_&&a[12]=="HOLD"&&a[13]=="0"&&a[14]=="0");
        U seq=number(a[3],241),cut=number(a[4]),began=number(a[5]),elapsed=number(a[6]),age=number(a[7]);stage_frame_v2::Metrics m{number(a[8]),number(a[9]),number(a[10]),number(a[11])};
        check(obs8_native::live_continuity(seq,cut,began,elapsed,age,baseline_seq_,baseline_start_,baseline_elapsed_)&&obs8_native::monotone_metrics(m,baseline_)&&age<5000-(now-start_));
        prior_wire_=seq;baseline_seq_=seq;baseline_start_=began;baseline_elapsed_=elapsed;baseline_=m;accepted_=now;remaining_=5000-age-(now-start_);phase_++;state_=phase_==8?State::holding:State::get;
    }catch(...){reject();throw;}}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
class LifecycleParentStageRelay {
    const ArtifactLease&bundle_;const shape::Pins pins_;const std::array<HANDLE,4> handles_;const U born_;handle actor_pipe_,high_pipe_;
    LifecycleRelayShape gate_;bool attempted_=false,failed_=false,close_uncertain_=false;unsigned forwarded_=0;
    static const ArtifactLease& consume(LifecycleParentSetup::Handoff&h){req(!h.consumed_&&h.bundle_&&good(h.actor_.h)&&good(h.high_.h)&&h.actor_.h!=h.high_.h);h.consumed_=true;return *h.bundle_;}
    static Tokens wire(const ArtifactLease&bundle,const shape::Pins&p){return {shape::narrow(bundle.pins().run),shape::narrow(bundle.pins().manifest_sha),std::to_string(p.parent.pid),std::to_string(p.parent.birth),std::to_string(p.actor.pid),std::to_string(p.actor.birth),std::to_string(p.high.pid),std::to_string(p.high.birth)};}
    U now()const{auto n=sampling_now().ceil_ms;req(!failed_&&n>=born_&&n-born_<240000);return n;}
    void deadline(U start)const{auto n=now();req(n>=start&&n-start<5000);}
    void roles()const{req(shape::valid(bundle_.pins(),pins_)&&GetCurrentProcessId()==pins_.parent.pid&&std::set<HANDLE>(handles_.begin(),handles_.end()).size()==4);const identity* p[]={&pins_.parent,&pins_.actor,&pins_.high,&pins_.child};for(size_t i=0;i<4;i++)exact_role_process(handles_[i],*p[i]);bundle_.verify();startup_native::memory_margin();bundle_.verify();now();}
    void high_acl()const{
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;req(GetSecurityInfo(high_pipe_.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_DESCRIPTOR_CONTROL c=0;DWORD revision=0;req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==3&&GetSecurityDescriptorControl(sd,&c,&revision)&&(c&SE_DACL_PROTECTED));
        auto literal=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00120183;;;"+pins_.parent.user+L")";PSECURITY_DESCRIPTOR desired=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&desired,nullptr));local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
        BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==3);
        for(DWORD i=0;i<3;i++){void*a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b));auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa&&bb&&aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
    }
    void peer(bool actor){roles();if(actor){obs8_native::endpoint(actor_pipe_.h,pins_.actor.pid,true);startup_native::sampling_acl(actor_pipe_.h,pins_.parent);roles();obs8_native::endpoint(actor_pipe_.h,pins_.actor.pid,true);}
        else{obs8_native::endpoint(high_pipe_.h,pins_.high.pid,false);high_acl();roles();obs8_native::endpoint(high_pipe_.h,pins_.high.pid,false);}}
    void budget(U start,bool window){deadline(start);if(window)gate_.require_window(now());}
    Text read(bool actor,U start,bool window){HANDLE h=actor?actor_pipe_.h:high_pipe_.h;std::array<char,512> b{};DWORD n=0;
        for(;;){peer(actor);budget(start,window);if(ReadFile(h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=b.size());peer(actor);if(actor){effective_role(h,pins_.actor);no_thread_token();peer(actor);}obs8_native::proof_empty(h);peer(actor);budget(start,window);return Text(b.data(),n);}
    void send(bool actor,const Text&raw,U start,bool window){HANDLE h=actor?actor_pipe_.h:high_pipe_.h;peer(actor);obs8_native::proof_empty(h);peer(actor);budget(start,window);DWORD n=0;req(raw.size()>=2&&raw.size()<=512&&WriteFile(h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());peer(actor);budget(start,window);}
    void reject(){failed_=true;gate_.reject();if(good(actor_pipe_.h)&&!exact_close(actor_pipe_))close_uncertain_=true;if(good(high_pipe_.h)&&!exact_close(high_pipe_))close_uncertain_=true;}
    // Until actual archive terminal protocol exists, never interpret EOF or
    // STOP as success. Keep original eighth observation deadline; close only
    // the two owned handles on failure, never stop/kill another process.
    void wait_without_terminal_authority(){const U start=sampling_now().floor_ms;std::array<char,512>b{};DWORD n=0;for(;;){peer(false);budget(start,true);BOOL ok=ReadFile(high_pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr);DWORD error=ok?0:GetLastError();req(!ok&&n==0&&error==ERROR_NO_DATA);Sleep(10);}}
public:
    explicit LifecycleParentStageRelay(LifecycleParentSetup::Handoff&&h):bundle_(consume(h)),pins_(h.pins_),handles_(h.handles_),born_(h.born_),actor_pipe_(std::move(h.actor_)),high_pipe_(std::move(h.high_)),gate_(wire(bundle_,pins_),born_,h.post_,h.nonces_,sampling_now().ceil_ms){roles();peer(true);peer(false);gate_.require_window(now());}
    LifecycleParentStageRelay(const LifecycleParentStageRelay&)=delete;LifecycleParentStageRelay&operator=(const LifecycleParentStageRelay&)=delete;
    void run_observation_only_draft(){try{
        req(!attempted_&&!failed_);attempted_=true;
        U start=sampling_now().floor_ms;auto high=read(false,start,true);gate_.challenge(high,start,now());send(true,high,start,true);auto actor=read(true,start,true);gate_.ready(actor,now());send(false,actor,start,true);
        for(unsigned i=0;i<8;i++){start=sampling_now().floor_ms;high=read(false,start,true);gate_.get(high,start,now());send(true,high,start,true);actor=read(true,start,false);gate_.live(actor,now());send(false,actor,start,true);++forwarded_;}
        req(gate_.holding()&&forwarded_==8);wait_without_terminal_authority();req(false);
    }catch(...){reject();throw;}}
    unsigned forwarded_observations()const{return forwarded_;} // never a lifecycle success
    bool failed()const{return failed_;}bool close_uncertain()const{return close_uncertain_;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_native
