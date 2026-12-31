// OBS8 medium relay; compile-ready source only, not a launcher. Included after
// the existing startup_native protected-pin/identity/sampling primitives.
// A separately reviewed OBS8 bundle owner must retain and reverify its own
// manifest/artifact leases throughout. No phase performs a stage, account or SCM
// operation; these names are observation-only protocol labels.
#pragma once
#include <algorithm>
#include "windows_service_w3b_stage_frame_codec.cpp"
#include "windows_service_w3b_obs8_native_bundle.hpp"
namespace obs8_native {
using startup_native::identity;using startup_native::handle;using startup_native::req;
using startup_native::good;using startup_native::exact_role_process;using startup_native::effective_role;
using startup_native::sampling_now;using startup_native::exact_close;using startup_native::retained_exit_once;
using stage_frame_v2::U;using stage_frame_v2::Tokens;using stage_frame_v2::Text;
inline Text narrow(const std::wstring& s){Text out;for(wchar_t c:s){req(c>=32&&c<=126);out.push_back(static_cast<char>(c));}return out;}
struct Pins {
    const std::wstring run,manifest_sha;
    const identity parent,actor,high;
    const HANDLE parent_handle,actor_handle,high_handle;
    Pins(std::wstring r,std::wstring m,identity p,identity a,identity h,HANDLE ph,HANDLE ah,HANDLE hh)
      :run(std::move(r)),manifest_sha(std::move(m)),parent(std::move(p)),actor(std::move(a)),high(std::move(h)),
       parent_handle(ph),actor_handle(ah),high_handle(hh){shape();}
    std::wstring root() const{return parent.path.substr(0,2)+L"\\Program Files\\AIOSGovernorW3BOBS8-"+run;}
    void shape() const {
        using namespace w3b_startup;
        req(lower_hex(run,32)&&lower_hex(manifest_sha,64)&&parent.path.size()>2&&canonical_drive(parent.path.substr(0,2)));
        req(lower_hex(parent.sha,64)&&lower_hex(actor.sha,64)&&lower_hex(high.sha,64)&&parent.sha==high.sha&&parent.sha!=actor.sha);
        const auto directory=root();
        req(role(parent,directory+L"\\startup-bootstrap.exe",parent.sha,false)&&role(actor,directory+L"\\stage-control.exe",actor.sha,false)&&role(high,directory+L"\\startup-bootstrap.exe",high.sha,true));
        req(parent.pid!=actor.pid&&parent.pid!=high.pid&&actor.pid!=high.pid&&parent.birth<=actor.birth&&parent.birth<=high.birth&&parent.session==actor.session&&parent.session==high.session&&parent.user==actor.user&&parent.user==high.user);
        req(good(parent_handle)&&good(actor_handle)&&good(high_handle)&&parent_handle!=actor_handle&&parent_handle!=high_handle&&actor_handle!=high_handle);
    }
    void verify() const {shape();exact_role_process(parent_handle,parent);exact_role_process(actor_handle,actor);exact_role_process(high_handle,high);}
    Tokens wire() const {shape();return stage_frame_v2::binding({narrow(run),narrow(manifest_sha),std::to_string(parent.pid),std::to_string(parent.birth),std::to_string(actor.pid),std::to_string(actor.birth),std::to_string(high.pid),std::to_string(high.birth)});}
    std::wstring actor_pipe_name() const{return L"\\\\.\\pipe\\aios-w3b-obs8-actor-"+run;}
    std::wstring high_pipe_name() const{return L"\\\\.\\pipe\\aios-w3b-obs8-high-"+run;}
};
// High client gets READ_CONTROL only in addition to the proven narrow message
// access. Never put READ_CONTROL into CreateNamedPipe's dwOpenMode.
inline constexpr DWORD high_client_access=0x00120183u;
inline std::wstring high_sddl_for_user(const std::wstring& user){req(w3b_startup::sid(user));return L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00120183;;;"+user+L")";}
inline std::wstring high_sddl(const Pins& p){return high_sddl_for_user(p.parent.user);}
inline void high_pipe_acl_for_user(HANDLE pipe,const std::wstring& user){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    req(GetSecurityInfo(pipe,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
    startup_native::local_ptr release{reinterpret_cast<HLOCAL>(sd)};
    req(owner&&dacl&&IsValidAcl(dacl)&&startup_native::sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==3);
    SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;req(GetSecurityDescriptorControl(sd,&control,&revision)&&(control&SE_DACL_PROTECTED));
    PSECURITY_DESCRIPTOR desired=nullptr;auto literal=high_sddl_for_user(user);
    req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&desired,nullptr));
    startup_native::local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
    BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;
    req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==dacl->AceCount);
    for(DWORD i=0;i<exact->AceCount;++i){void *a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b)&&a&&b);
        const auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
}
inline void high_pipe_acl(HANDLE pipe,const Pins& p){high_pipe_acl_for_user(pipe,p.parent.user);}
inline void endpoint(HANDLE pipe,DWORD peer,bool server){
    ULONG actual=0;DWORD flags=0,instances=0,mode=0;
    req(good(pipe)&&(server?GetNamedPipeClientProcessId(pipe,&actual):GetNamedPipeServerProcessId(pipe,&actual))&&actual==peer&&
        GetNamedPipeInfo(pipe,&flags,nullptr,nullptr,&instances)&&(flags&PIPE_TYPE_MESSAGE)&&((flags&PIPE_SERVER_END)!=0)==server&&instances==1&&
        GetNamedPipeHandleStateW(pipe,&mode,nullptr,nullptr,nullptr,nullptr,0)&&(mode&(PIPE_READMODE_MESSAGE|PIPE_NOWAIT))==(PIPE_READMODE_MESSAGE|PIPE_NOWAIT));
}
inline void high_peer(const Pins& p,HANDLE pipe,bool server){
    auto own=server?p.high.pid:p.parent.pid;req(GetCurrentProcessId()==own);p.verify();endpoint(pipe,server?p.parent.pid:p.high.pid,server);high_pipe_acl(pipe,p);p.verify();endpoint(pipe,server?p.parent.pid:p.high.pid,server);
}
inline handle new_high_server(const Pins& p){
    req(GetCurrentProcessId()==p.high.pid);p.verify();PSECURITY_DESCRIPTOR sd=nullptr;auto sddl=high_sddl(p);
    req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));startup_native::local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};
    SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};handle pipe(CreateNamedPipeW(p.high_pipe_name().c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));
    req(good(pipe.h));high_pipe_acl(pipe.h,p);return pipe;
}
// Created once by the normal parent before the actor connects. Exact pipe name
// and medium owner are retained rather than accepting a caller's arbitrary IPC.
class MediumActorServer {
    const std::wstring run_;const identity parent_;const HANDLE parent_handle_;
    handle pipe_;bool claimed_=false;friend class SetupSession;
public:
    MediumActorServer(const std::wstring& run,const identity& parent,HANDLE parent_handle):run_(run),parent_(parent),parent_handle_(parent_handle){
        req(w3b_startup::lower_hex(run,32)&&!parent.elevated&&GetCurrentProcessId()==parent.pid);exact_role_process(parent_handle_,parent_);
        PSECURITY_DESCRIPTOR sd=nullptr;auto sddl=startup_native::sampling_sddl(parent_);
        req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));startup_native::local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        auto name=L"\\\\.\\pipe\\aios-w3b-obs8-actor-"+run_;pipe_=handle(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));
        req(good(pipe_.h));startup_native::sampling_acl(pipe_.h,parent_);
    }
    MediumActorServer(const MediumActorServer&)=delete;MediumActorServer& operator=(const MediumActorServer&)=delete;
    bool close_owned(){claimed_=true;return !good(pipe_.h)||exact_close(pipe_);}
private:
    handle claim(const Pins& p){req(!claimed_&&run_==p.run&&w3b_startup::exact(parent_,p.parent)&&parent_handle_==p.parent_handle&&good(pipe_.h));p.verify();claimed_=true;return std::move(pipe_);}
};
// Parent-only observation check; high controller must independently capture
// RAM via its actual code. No made-up high verification in the relay.
inline void parent_ram(){startup_native::memory_margin();}
inline U ceil_now(){return sampling_now().ceil_ms;}
inline void within(U start,U end,U budget){req(end>=start&&end-start<budget);}
inline void proof_empty(HANDLE h){DWORD n=0,a=0,l=0;req(PeekNamedPipe(h,nullptr,0,&n,&a,&l)&&n==0&&a==0&&l==0);}
// Exact two-peer setup uses the SAME retained actor pipe as stage transport.
// PRE and POST are separate observation-only setup sequences; first stage GET
// still names previous=0. The actor independently enforces the setup baseline.
class SetupSession {
    enum class State { initial,pre,launch_checked,post,handed,failed };
    MediumActorServer& server_;const startup_native::obs8_bundle& bundle_;
    const identity parent_,actor_;const HANDLE parent_handle_,actor_handle_;
    const Pins* full_=nullptr;State state_=State::initial;const U born_;U accepted_=0,remaining_=0,seq_=0,started_=0,elapsed_=0;
    stage_frame_v2::Metrics prior_{};std::set<Text> nonces_;const Tokens prefix_;
    U now()const{auto tick=ceil_now();within(born_,tick,240000);return tick;}
    void check(){const auto& b=bundle_.pins();req(state_!=State::failed&&good(server_.pipe_.h)&&b.run==server_.run_&&parent_.path==b.bootstrap()&&parent_.sha==b.bootstrap_sha&&actor_.path==b.controller()&&actor_.sha==b.controller_sha);
        bundle_.verify();exact_role_process(parent_handle_,parent_);exact_role_process(actor_handle_,actor_);if(full_)full_->verify();parent_ram();bundle_.verify();now();}
    void peer(){check();endpoint(server_.pipe_.h,actor_.pid,true);startup_native::sampling_acl(server_.pipe_.h,parent_);check();endpoint(server_.pipe_.h,actor_.pid,true);}
    void deadline(U start)const{within(start,now(),5000);}
    void window()const{within(accepted_,now(),remaining_);}
    Text next_nonce(){Text n=startup_native::nonce();stage_frame_v2::hexpin(n,64);req(nonces_.insert(n).second);return n;}
    Text frame(const Text& verb,const Tokens& fields)const{Tokens t{verb};t.insert(t.end(),prefix_.begin(),prefix_.end());t.insert(t.end(),fields.begin(),fields.end());Text raw=stage_frame_v2::canonical(t);req(raw.size()<=512);return raw;}
    Tokens fields(const Text& raw,const Text& verb,std::size_t n)const{auto t=stage_frame_v2::tokenize(raw);req(t.size()==1+prefix_.size()+n&&t[0]==verb&&std::equal(prefix_.begin(),prefix_.end(),t.begin()+1)&&stage_frame_v2::canonical(t)==raw);return Tokens(t.begin()+1+prefix_.size(),t.end());}
    void send(const Text& raw,U start){peer();proof_empty(server_.pipe_.h);peer();deadline(start);DWORD n=0;req(WriteFile(server_.pipe_.h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());peer();deadline(start);}
    Text receive(U start){std::array<char,512> b{};DWORD n=0;for(;;){peer();deadline(start);if(ReadFile(server_.pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=512);peer();effective_role(server_.pipe_.h,actor_);peer();proof_empty(server_.pipe_.h);peer();deadline(start);return Text(b.data(),n);}
    void sample(const Text& phase,U preceding){U start=sampling_now().floor_ms;Text nonce=next_nonce();deadline(preceding);send(frame("OBS8-SETUP-GET",{phase,nonce,std::to_string(seq_)}),start);deadline(preceding);auto a=fields(receive(start),"OBS8-SETUP-LIVE",14);req(a[0]==phase&&a[1]==nonce&&a[11]=="HOLD"&&a[12]=="0"&&a[13]=="0");
        using stage_frame_v2::number;U seq=number(a[2],241),cut=number(a[3]),began=number(a[4]),elapsed=number(a[5]),age=number(a[6]);
        req(seq>=1&&seq>seq_&&cut<=began&&began<=elapsed&&elapsed<240000&&age==elapsed-began&&(!seq_||(cut>=elapsed_&&began>started_&&elapsed>=elapsed_)));
        stage_frame_v2::Metrics m{number(a[7]),number(a[8]),number(a[9]),number(a[10])};req(m.ram<=12732&&m.vram<=4800&&m.available>=768&&m.commit>=768&&(!seq_||(m.ram>=prior_.ram&&m.vram>=prior_.vram&&m.available<=prior_.available&&m.commit<=prior_.commit)));
        U verified=now();within(start,verified,5000);req(age<5000-(verified-start));seq_=seq;started_=began;elapsed_=elapsed;prior_=m;accepted_=verified;remaining_=5000-age-(verified-start);
    }
    void poison(){state_=State::failed;server_.close_owned();}
public:
    SetupSession(MediumActorServer& server,const startup_native::obs8_bundle& bundle,const identity& parent,const identity& actor,HANDLE ph,HANDLE ah,U born):server_(server),bundle_(bundle),parent_(parent),actor_(actor),parent_handle_(ph),actor_handle_(ah),born_(born),prefix_({narrow(bundle.pins().run),narrow(bundle.pins().manifest_sha),std::to_string(parent.pid),std::to_string(parent.birth),std::to_string(actor.pid),std::to_string(actor.birth)}){
        req(w3b_startup::exact(parent,server.parent_)&&ph==server.parent_handle_&&good(ph)&&good(ah)&&ph!=ah&&parent.pid!=actor.pid&&parent.birth<=actor.birth&&parent.session==actor.session&&parent.user==actor.user&&!parent.elevated&&!actor.elevated&&w3b_startup::role(actor,bundle.pins().controller(),bundle.pins().controller_sha,false));check();}
    SetupSession(const SetupSession&)=delete;SetupSession& operator=(const SetupSession&)=delete;
    void pre(){try{req(state_==State::initial);U start=sampling_now().floor_ms;for(;;){check();deadline(start);if(ConnectNamedPipe(server_.pipe_.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}peer();deadline(start);
            start=sampling_now().floor_ms;Text nonce=next_nonce();send(frame("OBS8-SETUP-CHALLENGE",{nonce}),start);req(fields(receive(start),"OBS8-SETUP-READY",1)[0]==nonce);sample("PRE",start);state_=State::pre;
        }catch(...){poison();throw;}}
    void require_pre_for_launch(){try{req(state_==State::pre);peer();window();state_=State::launch_checked;}catch(...){poison();throw;}}
    void bind_and_post(const Pins& p){try{req(state_==State::launch_checked&&w3b_startup::exact(parent_,p.parent)&&w3b_startup::exact(actor_,p.actor)&&parent_handle_==p.parent_handle&&actor_handle_==p.actor_handle&&p.run==bundle_.pins().run&&p.manifest_sha==bundle_.pins().manifest_sha);full_=&p;p.verify();
            // PRE was consumed before UAC, never restamped. Only actual POST
            // on this same authenticated pipe creates a new observation.
            U start=sampling_now().floor_ms;Text nonce=next_nonce();Tokens offer{std::to_string(p.high.pid),std::to_string(p.high.birth),nonce};send(frame("OBS8-SETUP-HIGH",offer),start);req(fields(receive(start),"OBS8-SETUP-HIGH-READY",3)==offer);sample("POST",start);state_=State::post;
        }catch(...){poison();throw;}}
    handle handoff(const Pins& p){try{req(state_==State::post&&full_==&p&&nonces_.size()==4);peer();window();handle pipe=server_.claim(p);state_=State::handed;return pipe;}catch(...){poison();throw;}}
    U born()const{return born_;}U setup_accepted()const{return accepted_;}U setup_remaining()const{return remaining_;}
    const std::set<Text>& setup_nonces()const{return nonces_;}
    U setup_sequence()const{return seq_;}U setup_started()const{return started_;}U setup_elapsed()const{return elapsed_;}
    stage_frame_v2::Metrics setup_metrics()const{return prior_;}
};
// Wire previous=0 for the first stage, but independently retain POST's
// authenticated sequence, clock, and extrema for continuity validation.
inline bool live_continuity(U seq,U cut,U began,U elapsed,U age,U previous,U previous_start,U previous_elapsed){
    return seq>=1&&seq>previous&&cut<=began&&began<=elapsed&&elapsed<240000&&age==elapsed-began&&cut>=previous_elapsed&&began>previous_start;
}
inline bool monotone_metrics(const stage_frame_v2::Metrics& m,const stage_frame_v2::Metrics& prior){
    return m.ram<=12732&&m.vram<=4800&&m.available>=768&&m.commit>=768&&m.ram>=prior.ram&&m.vram>=prior.vram&&m.available<=prior.available&&m.commit<=prior.commit;
}
// The concrete dedicated retained bundle is required. No runtime manifest
// callback or caller-supplied certification. No instance is started here.
class MediumRelay {
    const Pins& p_;const startup_native::obs8_bundle& bundle_;handle actor_pipe_,high_pipe_;
    bool attempted_=false,failed_=false,complete_=false;
    U born_=0,last_=0,accepted_=0,remaining_=0,prior_seq_=0,prior_start_=0,prior_elapsed_=0;
    const U setup_accepted_,setup_remaining_,setup_seq_;bool setup_pending_=true;
    stage_frame_v2::Metrics prior_{};bool has_live_=false;std::set<Text> nonces_;
    Tokens bound_;
    static constexpr std::array<const char*,8> phases_{{"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"}};
    U clock(){U now=ceil_now();req(now>=last_);within(born_,now,240000);last_=now;return now;}
    void phase_window(U now){req(has_live_);within(accepted_,now,remaining_);}
    void pins(){const auto& b=bundle_.pins();req(b.run==p_.run&&b.manifest_sha==p_.manifest_sha&&b.bootstrap()==p_.parent.path&&b.bootstrap_sha==p_.parent.sha&&b.controller()==p_.actor.path&&b.controller_sha==p_.actor.sha);bundle_.verify();p_.verify();parent_ram();bundle_.verify();p_.verify();clock();}
    void actor_peer(){pins();endpoint(actor_pipe_.h,p_.actor.pid,true);startup_native::sampling_acl(actor_pipe_.h,p_.parent);pins();endpoint(actor_pipe_.h,p_.actor.pid,true);}
    void high_peer_checked(){pins();high_peer(p_,high_pipe_.h,false);pins();endpoint(high_pipe_.h,p_.high.pid,false);}
    void peer(bool actor){if(actor)actor_peer();else high_peer_checked();}
    void budget(U start,bool terminal){U now=clock();within(start,now,5000);if(setup_pending_)within(setup_accepted_,now,setup_remaining_);if(terminal)phase_window(now);}
    void connect(){
        const U start=sampling_now().floor_ms;
        // Setup already connected and authenticated this same actor handle.
        actor_peer();budget(start,false);
        // Wait only for this exact high server to become available, then one
        // exact open, never a repeated open or fallback.
        for(;;){pins();budget(start,false);if(WaitNamedPipeW(p_.high_pipe_name().c_str(),10))break;DWORD error=GetLastError();req(error==ERROR_FILE_NOT_FOUND||error==ERROR_SEM_TIMEOUT);Sleep(10);}
        high_pipe_=handle(CreateFileW(p_.high_pipe_name().c_str(),high_client_access,0,nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));req(good(high_pipe_.h));DWORD mode=PIPE_READMODE_MESSAGE|PIPE_NOWAIT;req(SetNamedPipeHandleState(high_pipe_.h,&mode,nullptr,nullptr));high_peer_checked();budget(start,false);
    }
    Text read(bool actor,U start,bool terminal){
        HANDLE h=actor?actor_pipe_.h:high_pipe_.h;std::array<char,512> b{};DWORD n=0;
        for(;;){peer(actor);budget(start,terminal);if(ReadFile(h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}
        req(n>0&&n<=512);peer(actor);if(actor){effective_role(h,p_.actor);actor_peer();}proof_empty(h);peer(actor);budget(start,terminal);return Text(b.data(),n);
    }
    void write(bool actor,const Text& frame,U start,bool terminal,bool closing=false){
        req(!closing||(!actor&&terminal));
        HANDLE h=actor?actor_pipe_.h:high_pipe_.h;peer(actor);proof_empty(h);peer(actor);budget(start,terminal);DWORD n=0;
        req(frame.size()>0&&frame.size()<=512&&WriteFile(h,frame.data(),static_cast<DWORD>(frame.size()),&n,nullptr)&&n==frame.size());if(closing)pins();else peer(actor);budget(start,terminal);
    }
    Tokens fields(const Text& raw,const Text& verb,std::size_t count){
        auto t=stage_frame_v2::tokenize(raw);req(t.size()==9+count&&t[0]==verb&&stage_frame_v2::binding(Tokens(t.begin()+1,t.begin()+9))==bound_&&stage_frame_v2::canonical(t)==raw);return Tokens(t.begin()+9,t.end());
    }
    void unique(const Text& n){stage_frame_v2::hexpin(n,64);req(nonces_.insert(n).second);}
    static U num(const Text& n,U max=stage_frame_v2::maxu){return stage_frame_v2::number(n,max);}
    bool held(const Tokens& a,std::size_t i) const{return a[i]=="HOLD"&&a[i+1]=="0"&&a[i+2]=="0";}
    void bounds(const stage_frame_v2::Metrics& m){req(monotone_metrics(m,prior_));}
    U receipt_age(U age,U start){U now=clock();within(start,now,5000);req(age<5000-(now-start));return now;}
    void exchange(){
        U start=sampling_now().floor_ms;auto high=read(false,start,false);auto a=fields(high,"STAGE-SAMPLE-CHALLENGE",1);unique(a[0]);Text nonce=a[0];write(true,high,start,false);
        auto reply=read(true,start,false);a=fields(reply,"STAGE-SAMPLE-READY",1);req(a[0]==nonce);write(false,reply,start,false);setup_pending_=false;
        for(std::size_t i=0;i<phases_.size();++i){
            start=sampling_now().floor_ms;high=read(false,start,has_live_);a=fields(high,"STAGE-SAMPLE-GET",4);
            req(a[0]==phases_[i]&&a[1]==std::to_string(i+1)&&num(a[3],241)==prior_seq_);unique(a[2]);nonce=a[2];
            // Old window governs GET arrival and forwarding, not the next
            // genuine LIVE sampling window once GET has been accepted.
            write(true,high,start,has_live_);reply=read(true,start,false);a=fields(reply,"STAGE-SAMPLE-LIVE",15);
            req(a[0]==phases_[i]&&a[1]==std::to_string(i+1)&&a[2]==nonce&&held(a,12));
            U seq=num(a[3],241),cut=num(a[4]),began=num(a[5]),elapsed=num(a[6]),age=num(a[7]);
            req(live_continuity(seq,cut,began,elapsed,age,has_live_?prior_seq_:setup_seq_,prior_start_,prior_elapsed_));
            stage_frame_v2::Metrics m{num(a[8]),num(a[9]),num(a[10]),num(a[11])};bounds(m);receipt_age(age,start);write(false,reply,start,false);
            U now=receipt_age(age,start);remaining_=5000-age-(now-start);accepted_=now;has_live_=true;prior_seq_=seq;prior_start_=began;prior_elapsed_=elapsed;prior_=m;
        }
        start=sampling_now().floor_ms;high=read(false,start,true);a=fields(high,"STAGE-SAMPLE-STOP",3);req(a[0]=="9"&&num(a[2],241)==prior_seq_);unique(a[1]);nonce=a[1];write(true,high,start,true);
        reply=read(true,start,true);a=fields(reply,"STAGE-SAMPLE-FINAL",16);req(a[0]=="9"&&a[1]==nonce&&a[10]=="1"&&a[11]=="1"&&a[12]=="0"&&held(a,13));
        U samples=num(a[2],241),seq=num(a[3],241),elapsed=num(a[4]),age=num(a[5]);req(samples==seq&&seq>=8&&seq>=prior_seq_&&elapsed>=prior_elapsed_&&elapsed<240000&&age<=elapsed&&elapsed-age>=prior_start_);
        stage_frame_v2::Metrics m{num(a[6]),num(a[7]),num(a[8]),num(a[9])};bounds(m);receipt_age(age,start);write(false,reply,start,true,true);
        U now=receipt_age(age,start);phase_window(now);U prior_remaining=remaining_-(now-accepted_),final_remaining=5000-age-(now-start);accepted_=now;remaining_=prior_remaining<final_remaining?prior_remaining:final_remaining;
    }
    void exact_terminal_close(){
        // High sends no ACK; it closes its channel after its own final check,
        // remains alive until the actor leaves. Parent sees only the exact EOF.
        U start=clock();std::array<char,512> b{};DWORD n=0;
        for(;;){pins();budget(start,true);BOOL ok=ReadFile(high_pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr);DWORD error=ok?0:GetLastError();req(!ok&&n==0);
            if(error==ERROR_BROKEN_PIPE){pins();budget(start,true);break;}
            req(error==ERROR_NO_DATA);pins();Sleep(10);}
        req(exact_close(high_pipe_));actor_peer();budget(start,true);proof_empty(actor_pipe_.h);actor_peer();budget(start,true);req(exact_close(actor_pipe_));
    }
    void close_failure(){failed_=true;if(good(high_pipe_.h))exact_close(high_pipe_);if(good(actor_pipe_.h))exact_close(actor_pipe_);}
public:
    MediumRelay(const Pins& p,const startup_native::obs8_bundle& bundle,SetupSession& setup):p_(p),bundle_(bundle),actor_pipe_(setup.handoff(p)),born_(setup.born()),prior_start_(setup.setup_started()),prior_elapsed_(setup.setup_elapsed()),setup_accepted_(setup.setup_accepted()),setup_remaining_(setup.setup_remaining()),setup_seq_(setup.setup_sequence()),prior_(setup.setup_metrics()),nonces_(setup.setup_nonces()),bound_(p.wire()){}
    MediumRelay(const MediumRelay&)=delete;MediumRelay& operator=(const MediumRelay&)=delete;
    bool failed()const{return failed_;}bool observation_transport_complete()const{return complete_&&!failed_;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
    void run(){
        try{req(!attempted_&&!failed_);attempted_=true;req(GetCurrentProcessId()==p_.parent.pid);last_=ceil_now();pins();connect();exchange();exact_terminal_close();
            // Full completion is left to integration's exact retained exit
            // checks and protected manifest/absence evidence. No dispatch.
            complete_=true;
        }catch(...){close_failure();throw;}
    }
};
} // namespace obs8_native
