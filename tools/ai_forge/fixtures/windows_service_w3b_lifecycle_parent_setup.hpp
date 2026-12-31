// Source-only dedicated lifecycle parent setup + one-time authenticated POST
// transfer. No Main, process creation/resume, account, stage, service or model.
// This is not the OBS8 bundle/pipe. Prior actor observation never renews.
#pragma once
#include "windows_service_w3b_lifecycle_child_pipe.hpp"
namespace w3b_lifecycle_native {
using stage_frame_v2::U;using stage_frame_v2::Text;using stage_frame_v2::Tokens;
struct PostReceipt {
    U sequence=0,cutoff=0,started=0,elapsed=0,age=0,accepted=0,remaining=0;
    stage_frame_v2::Metrics metrics{};
    bool fresh(U now)const{return sequence>=2&&sequence<=241&&cutoff<=started&&started<=elapsed&&elapsed<240000&&age==elapsed-started&&age<5000&&remaining>0&&remaining<=5000-age&&now>=accepted&&now-accepted<remaining;}
    U left(U now)const{req(fresh(now));return remaining-(now-accepted);}
};
// Pure exact transfer bytes shared with the high receiver's existing parser.
inline Tokens post_wire_prefix(const ArtifactLease&b,const shape::Pins&p){return {shape::narrow(b.pins().run),shape::narrow(b.pins().manifest_sha),std::to_string(p.parent.pid),std::to_string(p.parent.birth),std::to_string(p.actor.pid),std::to_string(p.actor.birth),std::to_string(p.high.pid),std::to_string(p.high.birth),std::to_string(p.child.pid),std::to_string(p.child.birth)};}
inline Text encode_post(const Tokens&prefix,const Text&challenge,const PostReceipt&post,U now){
    req(prefix.size()==10&&stage_frame_v2::binding(Tokens(prefix.begin(),prefix.begin()+8))==Tokens(prefix.begin(),prefix.begin()+8)&&stage_frame_v2::number(prefix[8],UINT32_MAX)>0&&stage_frame_v2::number(prefix[9])>0&&shape::nonce_valid(challenge)&&post.fresh(now)&&post.metrics.ram<=12732&&post.metrics.vram<=4800&&post.metrics.available>=768&&post.metrics.commit>=768);
    Tokens t{"W3B-LIFECYCLE-POST-LIVE"};t.insert(t.end(),prefix.begin(),prefix.end());t.insert(t.end(),{challenge,std::to_string(post.sequence),std::to_string(post.cutoff),std::to_string(post.started),std::to_string(post.elapsed),std::to_string(post.age),std::to_string(post.metrics.ram),std::to_string(post.metrics.vram),std::to_string(post.metrics.available),std::to_string(post.metrics.commit),std::to_string(post.left(now)),"HOLD","0","0"});
    auto raw=stage_frame_v2::canonical(t);req(raw.size()<=512);return raw;
}
class LifecycleParentSetup;
class LifecycleParentStageRelay;
// Exact medium actor server is created once before the independently reviewed
// actor launch. Later setup owns the SAME connected handle. No launch here.
class LifecycleActorServer {
    const ArtifactLease&bundle_;const identity parent_;const HANDLE process_;handle pipe_;friend class LifecycleParentSetup;
public:
    LifecycleActorServer(const ArtifactLease&b,identity p,HANDLE process):bundle_(b),parent_(std::move(p)),process_(process){
        const auto&s=b.pins();req(w3b_startup::role(parent_,s.bootstrap(),s.bootstrap_sha,false)&&GetCurrentProcessId()==parent_.pid);exact_role_process(process_,parent_);b.verify();
        auto name=L"\\\\.\\pipe\\aios-w3b-lifecycle-actor-"+s.run;req(!WaitNamedPipeW(name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        PSECURITY_DESCRIPTOR sd=nullptr;auto acl=startup_native::sampling_sddl(parent_);req(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(),SDDL_REVISION_1,&sd,nullptr));local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        pipe_=handle(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe_.h));startup_native::sampling_acl(pipe_.h,parent_);b.verify();
    }
};
class LifecycleParentSetup {
    enum class State { initial,pre,launch_checked,connected,post_forwarded,handed,failed };
    LifecycleActorServer&server_;const ArtifactLease&bundle_;const identity actor_;const HANDLE actor_handle_;const U born_;
    State state_=State::initial;handle high_pipe_;shape::Pins full_{};std::array<HANDLE,4> handles_{};bool full_bound_=false;
    U accepted_=0,remaining_=0,seq_=0,started_=0,elapsed_=0;stage_frame_v2::Metrics prior_{};std::set<Text> nonces_;const Tokens prefix_;PostReceipt post_{};
    U now()const{auto n=sampling_now().ceil_ms;req(state_!=State::failed&&n>=born_&&n-born_<240000);return n;}
    void deadline(U start)const{auto n=now();req(n>=start&&n-start<5000);}
    void window()const{auto n=now();req(remaining_&&n>=accepted_&&n-accepted_<remaining_);}
    void roles()const{const auto&s=bundle_.pins();req(GetCurrentProcessId()==server_.parent_.pid&&w3b_startup::role(server_.parent_,s.bootstrap(),s.bootstrap_sha,false)&&w3b_startup::role(actor_,s.actor(),s.actor_sha,false));exact_role_process(server_.process_,server_.parent_);exact_role_process(actor_handle_,actor_);
        if(full_bound_){req(shape::valid(s,full_)&&w3b_startup::exact(full_.parent,server_.parent_)&&w3b_startup::exact(full_.actor,actor_));const identity* p[]={&full_.parent,&full_.actor,&full_.high,&full_.child};for(size_t i=0;i<4;i++)exact_role_process(handles_[i],*p[i]);}
        bundle_.verify();startup_native::memory_margin();now();}
    void verify_parent_relationships(bool full){
        roles();const U start=sampling_now().floor_ms;handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));req(good(snap.h));PROCESSENTRY32W row{};row.dwSize=sizeof(row);req(Process32FirstW(snap.h,&row));unsigned count=0;bool actor=false,child=false;
        do{req(++count<=65536);deadline(start);if(row.th32ProcessID==actor_.pid){req(!actor&&row.th32ParentProcessID==server_.parent_.pid);actor=true;}if(full&&row.th32ProcessID==full_.child.pid){req(!child&&row.th32ParentProcessID==full_.high.pid);child=true;}}while(Process32NextW(snap.h,&row));
        req(GetLastError()==ERROR_NO_MORE_FILES&&actor&&(!full||child)&&exact_close(snap));roles();deadline(start);
    }
    void actor_peer(){roles();obs8_native::endpoint(server_.pipe_.h,actor_.pid,true);startup_native::sampling_acl(server_.pipe_.h,server_.parent_);roles();obs8_native::endpoint(server_.pipe_.h,actor_.pid,true);}
    std::wstring high_sddl()const{return L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00120183;;;"+server_.parent_.user+L")";}
    void high_acl()const{
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;req(GetSecurityInfo(high_pipe_.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_DESCRIPTOR_CONTROL c=0;DWORD revision=0;req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==3&&GetSecurityDescriptorControl(sd,&c,&revision)&&(c&SE_DACL_PROTECTED));
        PSECURITY_DESCRIPTOR desired=nullptr;auto literal=high_sddl();req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&desired,nullptr));local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
        BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==3);
        for(DWORD i=0;i<3;i++){void*a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b));auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa&&bb&&aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
    }
    void high_peer(){req(full_bound_);roles();obs8_native::endpoint(high_pipe_.h,full_.high.pid,false);high_acl();roles();obs8_native::endpoint(high_pipe_.h,full_.high.pid,false);}
    void barrier(U start,U outer){deadline(start);deadline(outer);}
    Text next_nonce(){Text n=startup_native::nonce();req(shape::nonce_valid(n)&&nonces_.insert(n).second);return n;}
    Text frame(const Text&verb,const Tokens&body)const{Tokens t{verb};t.insert(t.end(),prefix_.begin(),prefix_.end());t.insert(t.end(),body.begin(),body.end());auto s=stage_frame_v2::canonical(t);req(s.size()<=512);return s;}
    Tokens fields(const Text&raw,const Text&verb,size_t n)const{auto t=stage_frame_v2::tokenize(raw);req(t.size()==1+prefix_.size()+n&&t[0]==verb&&std::equal(prefix_.begin(),prefix_.end(),t.begin()+1)&&stage_frame_v2::canonical(t)==raw);return Tokens(t.begin()+1+prefix_.size(),t.end());}
    void send_actor(const Text&raw,U start,U outer){actor_peer();obs8_native::proof_empty(server_.pipe_.h);actor_peer();barrier(start,outer);DWORD n=0;req(WriteFile(server_.pipe_.h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());actor_peer();barrier(start,outer);}
    Text recv_actor(U start,U outer){std::array<char,512> b{};DWORD n=0;for(;;){actor_peer();barrier(start,outer);if(ReadFile(server_.pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=b.size());actor_peer();effective_role(server_.pipe_.h,actor_);actor_peer();obs8_native::proof_empty(server_.pipe_.h);actor_peer();barrier(start,outer);return Text(b.data(),n);}
    void sample(bool post,U outer){
        U start=sampling_now().floor_ms;auto nonce=next_nonce();Text phase=post?"POST":"PRE";send_actor(frame("LIFECYCLE-SETUP-GET",{phase,nonce,std::to_string(seq_)}),start,outer);
        auto a=fields(recv_actor(start,outer),"LIFECYCLE-SETUP-LIVE",14);using stage_frame_v2::number;req(a[0]==phase&&a[1]==nonce&&a[11]=="HOLD"&&a[12]=="0"&&a[13]=="0");
        U seq=number(a[2],241),cut=number(a[3]),began=number(a[4]),elapsed=number(a[5]),age=number(a[6]);stage_frame_v2::Metrics m{number(a[7]),number(a[8]),number(a[9]),number(a[10])};
        req(seq>=1&&seq>seq_&&cut<=began&&began<=elapsed&&elapsed<240000&&age==elapsed-began&&(!seq_||(cut>=elapsed_&&began>started_&&elapsed>=elapsed_))&&m.ram<=12732&&m.vram<=4800&&m.available>=768&&m.commit>=768&&(!seq_||obs8_native::monotone_metrics(m,prior_)));
        U verified=now();req(verified>=start&&verified-start<5000&&age<5000-(verified-start));seq_=seq;started_=began;elapsed_=elapsed;prior_=m;accepted_=verified;remaining_=5000-age-(verified-start);
        if(post){post_=PostReceipt{seq,cut,began,elapsed,age,accepted_,remaining_,m};req(post_.fresh(now()));}
    }
    void poison(){state_=State::failed;if(good(server_.pipe_.h))exact_close(server_.pipe_);if(good(high_pipe_.h))exact_close(high_pipe_);}
public:
    LifecycleParentSetup(LifecycleActorServer&server,identity actor,HANDLE actor_handle,U born):server_(server),bundle_(server.bundle_),actor_(std::move(actor)),actor_handle_(actor_handle),born_(born),prefix_({shape::narrow(bundle_.pins().run),shape::narrow(bundle_.pins().manifest_sha),std::to_string(server_.parent_.pid),std::to_string(server_.parent_.birth),std::to_string(actor_.pid),std::to_string(actor_.birth)}){
        req(good(actor_handle_)&&actor_handle_!=server_.process_&&actor_.parent_pid==server_.parent_.pid&&actor_.birth>=server_.parent_.birth&&actor_.session==server_.parent_.session&&actor_.user==server_.parent_.user);verify_parent_relationships(false);}
    void pre(){try{req(state_==State::initial);U start=sampling_now().floor_ms;for(;;){roles();deadline(start);if(ConnectNamedPipe(server_.pipe_.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}actor_peer();deadline(start);start=sampling_now().floor_ms;auto n=next_nonce();send_actor(frame("LIFECYCLE-SETUP-CHALLENGE",{n}),start,start);req(fields(recv_actor(start,start),"LIFECYCLE-SETUP-READY",1)[0]==n);sample(false,start);state_=State::pre;}catch(...){poison();throw;}}
    void require_pre_for_launch(){try{req(state_==State::pre);actor_peer();window();state_=State::launch_checked;}catch(...){poison();throw;}}
    // Future exact launch owner supplies all retained handles, not frame PIDs.
    // Connect after child handshake; only then consume the actual high POST
    // challenge and take one new normal actor sample inside that transit budget.
    void forward_post(shape::Pins p,std::array<HANDLE,4> retained){try{
        req(state_==State::launch_checked&&shape::valid(bundle_.pins(),p)&&retained[0]==server_.process_&&retained[1]==actor_handle_&&std::set<HANDLE>(retained.begin(),retained.end()).size()==4);full_=std::move(p);handles_=retained;full_bound_=true;verify_parent_relationships(true);
        const U connect=sampling_now().floor_ms;auto name=L"\\\\.\\pipe\\aios-w3b-lifecycle-high-"+bundle_.pins().run;
        for(;;){roles();deadline(connect);if(WaitNamedPipeW(name.c_str(),10))break;DWORD e=GetLastError();req(e==ERROR_FILE_NOT_FOUND||e==ERROR_SEM_TIMEOUT);Sleep(10);}
        high_pipe_=handle(CreateFileW(name.c_str(),obs8_native::high_client_access,0,nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));req(good(high_pipe_.h));DWORD mode=PIPE_READMODE_MESSAGE|PIPE_NOWAIT;req(SetNamedPipeHandleState(high_pipe_.h,&mode,nullptr,nullptr));high_peer();deadline(connect);state_=State::connected;
        const U outer=sampling_now().floor_ms;std::array<char,512>b{};DWORD n=0;for(;;){high_peer();deadline(outer);if(ReadFile(high_pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=b.size());high_peer();obs8_native::proof_empty(high_pipe_.h);deadline(outer);
        auto raw=Text(b.data(),n);auto t=stage_frame_v2::tokenize(raw);auto prefix=post_wire_prefix(bundle_,full_);req(t.size()==2+prefix.size()&&t[0]=="W3B-LIFECYCLE-POST-REQUEST"&&std::equal(prefix.begin(),prefix.end(),t.begin()+1)&&stage_frame_v2::canonical(t)==raw);auto challenge=t.back();req(shape::nonce_valid(challenge)&&nonces_.insert(challenge).second);
        const U offer=sampling_now().floor_ms;auto offerNonce=next_nonce();Tokens body{std::to_string(full_.high.pid),std::to_string(full_.high.birth),offerNonce};send_actor(frame("LIFECYCLE-SETUP-HIGH",body),offer,outer);req(fields(recv_actor(offer,outer),"LIFECYCLE-SETUP-HIGH-READY",3)==body);sample(true,outer);
        // LAST possible observation before the write; high independently
        // subtracts its full original request round trip. No restamp.
        high_peer();obs8_native::proof_empty(high_pipe_.h);high_peer();deadline(outer);auto result=encode_post(prefix,challenge,post_,now());n=0;req(WriteFile(high_pipe_.h,result.data(),static_cast<DWORD>(result.size()),&n,nullptr)&&n==result.size());high_peer();deadline(outer);req(post_.fresh(now()));state_=State::post_forwarded;
    }catch(...){poison();throw;}}
    // This is a fixed observation-only transfer. Future stage relay must
    // consume these exact same handles and original receipt once; no new POST.
    class Handoff {
        friend class LifecycleParentSetup;friend class LifecycleParentStageRelay;
        const ArtifactLease* bundle_;const shape::Pins pins_;const std::array<HANDLE,4> handles_;const U born_;
        handle actor_,high_;const PostReceipt post_;const std::set<Text> nonces_;bool consumed_=false;
        Handoff(const ArtifactLease&bundle,shape::Pins pins,std::array<HANDLE,4> handles,U born,handle actor,handle high,PostReceipt post,std::set<Text> nonces)
            :bundle_(&bundle),pins_(std::move(pins)),handles_(handles),born_(born),actor_(std::move(actor)),high_(std::move(high)),post_(post),nonces_(std::move(nonces)){}
    public:
        Handoff(const Handoff&)=delete;Handoff&operator=(const Handoff&)=delete;
        Handoff(Handoff&&)=delete;Handoff&operator=(Handoff&&)=delete;
    };
    // C++17 guaranteed elision: only the verified setup can construct this
    // exact noncopyable handoff; the relay consumes both owned pipes once.
    Handoff handoff(){try{req(state_==State::post_forwarded);actor_peer();high_peer();req(post_.fresh(now())&&nonces_.size()==5);state_=State::handed;return Handoff(bundle_,full_,handles_,born_,std::move(server_.pipe_),std::move(high_pipe_),post_,nonces_);}catch(...){poison();throw;}}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_native
