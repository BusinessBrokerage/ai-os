// Source-only high observation bridge. Dedicated lifecycle manifest/child
// pipe; never invoke OBS8's role-specific runtime. No Main, launch, account,
// stage, SCM, reservation or dispatch. FINISH deliberately rejected pending
// independently verified actual lifecycle archive/cleanup receipt.
#pragma once
#include "windows_service_w3b_obs8_high_controller.hpp"
#include "windows_service_w3b_lifecycle_child_pipe.hpp"
namespace w3b_lifecycle_native {
using stage_frame_v2::U;using stage_frame_v2::Text;using stage_frame_v2::Tokens;
class LifecycleHighObserver {
    ChildPipe& child_;const ArtifactLease&bundle_;const shape::Pins&pins_;shape::Schedule schedule_;
    handle parent_pipe_;const U born_;stage_frame_v2::Session session_;const Tokens binding_;
    obs8_native::HighObservationWindow window_{};U previous_=0,baseline_seq_=0,baseline_start_=0,baseline_elapsed_=0,last_tick_=0;
    stage_frame_v2::Metrics baseline_{};bool attempted_=false,post_=false;
    static Tokens wire_binding(const ArtifactLease&b,const shape::Pins&p){return stage_frame_v2::binding({shape::narrow(b.pins().run),shape::narrow(b.pins().manifest_sha),std::to_string(p.parent.pid),std::to_string(p.parent.birth),std::to_string(p.actor.pid),std::to_string(p.actor.birth),std::to_string(p.high.pid),std::to_string(p.high.birth)});}
    std::wstring name()const{return L"\\\\.\\pipe\\aios-w3b-lifecycle-high-"+bundle_.pins().run;}
    std::wstring sddl()const{return L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00120183;;;"+pins_.parent.user+L")";}
    U now()const{auto n=sampling_now().ceil_ms;req(n>=born_&&n-born_<240000);return n;}
    void deadline(U start)const{auto n=now();req(n>=start&&n-start<5000);}
    void current()const{req(post_&&window_.fresh(now()));}
    void acl()const{
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;req(GetSecurityInfo(parent_pipe_.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_DESCRIPTOR_CONTROL c=0;DWORD revision=0;req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==3&&GetSecurityDescriptorControl(sd,&c,&revision)&&(c&SE_DACL_PROTECTED));
        PSECURITY_DESCRIPTOR desired=nullptr;auto literal=sddl();req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&desired,nullptr));local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
        BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==3);
        for(DWORD i=0;i<3;i++){void*a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b));auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa&&bb&&aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
    }
    void peer_roles_only()const{
        const identity* roles[]={&pins_.parent,&pins_.actor,&pins_.high,&pins_.child};
        for(size_t i=0;i<4;i++)exact_role_process(child_.handles_[i],*roles[i]);
        BOOL in_job=FALSE;req(IsProcessInJob(child_.handles_[3],child_.child_job_,&in_job)&&in_job);
        obs8_native::endpoint(parent_pipe_.h,pins_.parent.pid,true);acl();obs8_native::endpoint(parent_pipe_.h,pins_.parent.pid,true);
    }
    void peer(){child_.roles();peer_roles_only();bundle_.verify();peer_roles_only();now();}
    void empty(){obs8_native::proof_empty(parent_pipe_.h);}
    void connect_parent(){
        child_.roles();auto n=name();req(!WaitNamedPipeW(n.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        PSECURITY_DESCRIPTOR sd=nullptr;auto literal=sddl();req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&sd,nullptr));local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        parent_pipe_=handle(CreateNamedPipeW(n.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(parent_pipe_.h));acl();const U start=sampling_now().floor_ms;
        for(;;){child_.roles();deadline(start);if(ConnectNamedPipe(parent_pipe_.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}peer();empty();deadline(start);
    }
    void send(const Text&raw,U start,bool prior){peer();empty();deadline(start);if(prior)current();DWORD n=0;req(!raw.empty()&&raw.size()<=512&&WriteFile(parent_pipe_.h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());peer();deadline(start);if(prior)current();}
    Text receive(U start,bool prior){std::array<char,512> b{};DWORD n=0;for(;;){peer();deadline(start);if(prior)current();if(ReadFile(parent_pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=b.size());peer();effective_role(parent_pipe_.h,pins_.parent);no_thread_token();peer();empty();deadline(start);if(prior)current();return Text(b.data(),n);}
    Tokens post_prefix()const{Tokens p=binding_;p.push_back(std::to_string(pins_.child.pid));p.push_back(std::to_string(pins_.child.birth));return p;}
    // Parent must derive this from original accepted normal actor POST, never
    // create a new sample. Authenticated retained parent channel and full RTT
    // subtraction provide a conservative receiver-local expiry, not authority.
    void obtain_post(){
        req(!post_);const U start=sampling_now().floor_ms;const auto challenge=startup_native::nonce();stage_frame_v2::hexpin(challenge,64);
        Tokens prefix=post_prefix(),request{"W3B-LIFECYCLE-POST-REQUEST"};request.insert(request.end(),prefix.begin(),prefix.end());request.push_back(challenge);send(stage_frame_v2::canonical(request),start,false);
        const auto raw=receive(start,false);auto t=stage_frame_v2::tokenize(raw);req(t.size()==1+prefix.size()+14&&t[0]=="W3B-LIFECYCLE-POST-LIVE"&&std::equal(prefix.begin(),prefix.end(),t.begin()+1)&&stage_frame_v2::canonical(t)==raw);
        Tokens a(t.begin()+1+prefix.size(),t.end());using stage_frame_v2::number;
        req(a[0]==challenge&&a[11]=="HOLD"&&a[12]=="0"&&a[13]=="0");
        U seq=number(a[1],241),cut=number(a[2]),began=number(a[3]),elapsed=number(a[4]),age=number(a[5]),remaining=number(a[10],5000);
        stage_frame_v2::Metrics metrics{number(a[6]),number(a[7]),number(a[8]),number(a[9])};
        req(seq>=2&&cut<=began&&began<=elapsed&&elapsed<240000&&age==elapsed-began&&age<5000&&remaining>0&&remaining<=5000-age&&metrics.ram<=12732&&metrics.vram<=4800&&metrics.available>=768&&metrics.commit>=768);
        const U received=now();req(received>=start&&received-start<remaining);remaining-=received-start;req(received<=UINT64_MAX-remaining);
        baseline_seq_=seq;baseline_start_=began;baseline_elapsed_=elapsed;baseline_=metrics;
        window_.received=received;window_.remaining=remaining;window_.active=true;post_=true;
        req(schedule_.bind_post(pins_,received,received+remaining,now()));current();
    }
    U request_tick(){auto m=sampling_now();current();if(obs8_native::high_floor_needs_yield(m.floor_ms,m.ceil_ms,last_tick_)){
        req(window_.left(m.ceil_ms)>1&&240000-(m.ceil_ms-born_)>1);Sleep(1);m=sampling_now();current();req(!obs8_native::high_floor_needs_yield(m.floor_ms,m.ceil_ms,last_tick_));}return m.floor_ms;}
    void stage_exchange(unsigned phase){
        req(post_&&phase<=8);const U start=request_tick();auto outgoing=obs8_native::high_request(binding_,phase,startup_native::nonce(),previous_);
        req(session_.accept(outgoing,start)==outgoing);last_tick_=start;send(outgoing,start,true);
        // CHALLENGE must stay inside POST; accepted GET begins a genuine new LIVE window.
        const auto incoming=receive(start,phase==0);const U received=now();req(session_.accept(incoming,received)==incoming);last_tick_=received;
        if(phase==0){current();return;}
        auto f=stage_frame_v2::tokenize(incoming);req(f.size()==24);using stage_frame_v2::number;
        U seq=number(f[12],241),cut=number(f[13]),began=number(f[14]),elapsed=number(f[15]),age=number(f[16]);
        stage_frame_v2::Metrics metrics{number(f[17]),number(f[18]),number(f[19]),number(f[20])};
        req(obs8_native::live_continuity(seq,cut,began,elapsed,age,baseline_seq_,baseline_start_,baseline_elapsed_)&&obs8_native::monotone_metrics(metrics,baseline_));
        previous_=seq;baseline_seq_=seq;baseline_start_=began;baseline_elapsed_=elapsed;baseline_=metrics;window_.accept(start,received,age,false);
    }
    U direct_ram(){
        peer();current();const U started=obs8_native::aligned_high_sample_tick([](){return sampling_now();},[&](U tick){req(tick>=born_&&tick-born_<240000&&window_.fresh(tick));});
        MEMORYSTATUSEX raw{};raw.dwLength=sizeof(raw);req(now()==started);const bool ok=GlobalMemoryStatusEx(&raw)!=0;const U finished=now();stage_frame_v2::DirectRam sample{};
        req(obs8_native::project_high_ram(started,finished,ok,raw.ullTotalPhys,raw.ullAvailPhys,raw.ullTotalPageFile,raw.ullAvailPageFile,raw.dwMemoryLoad,sample));
        peer_roles_only();const U checked=now();req(window_.fresh(checked));session_.require_current(checked,sample);last_tick_=checked;req(now()==sample.tick);return sample.tick;
    }
public:
    explicit LifecycleHighObserver(ChildPipe&child):child_(child),bundle_(child.bundle_),pins_(child.pins_),schedule_(bundle_.pins(),pins_,child.born_,child.handoff_),born_(child.born_),session_(wire_binding(bundle_,pins_)),binding_(wire_binding(bundle_,pins_)){}
    LifecycleHighObserver(const LifecycleHighObserver&)=delete;LifecycleHighObserver&operator=(const LifecycleHighObserver&)=delete;
    // Only observation replies. Terminal actual archive verification is NOT
    // implemented: FINISH poisons and leaves exact owned objects for review.
    void run_observation_only_draft(){try{
        req(!attempted_);attempted_=true;child_.connect();auto r=child_.receive();req(r.verb=="READY");child_.handshake_reply(schedule_);r=child_.receive();req(r.verb=="ACK");child_.handshake_ack(schedule_);
        connect_parent();obtain_post();stage_exchange(0);
        for(unsigned total=0;total<241;++total){r=child_.receive();const auto raw=shape::frame(bundle_.pins(),pins_,r.verb.c_str(),r.phase,r.nonce);
            if(r.verb=="BEGIN"){
                req(schedule_.begin_request(raw,pins_,r.phase,r.nonce,child_.request_received()));stage_exchange(r.phase);const U checked=direct_ram();req(window_.fresh(checked)&&window_.received<=UINT64_MAX-window_.remaining);req(schedule_.accept_live(pins_,r.phase,checked,window_.received+window_.remaining));
            }else if(r.verb=="CURRENT"||r.verb=="VERIFY"){
                const U checked=direct_ram();req(r.verb=="CURRENT"?schedule_.check_current(raw,pins_,r.phase,r.nonce,checked):schedule_.verify_nested(raw,pins_,r.phase,r.nonce,checked));
            }else req(false); // FINISH intentionally unavailable; no synthetic high assertion/STOP
            child_.result(schedule_);
        }req(false);
    }catch(...){schedule_.reject();child_.reject();if(good(parent_pipe_.h))exact_close(parent_pipe_);throw;}}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_native
