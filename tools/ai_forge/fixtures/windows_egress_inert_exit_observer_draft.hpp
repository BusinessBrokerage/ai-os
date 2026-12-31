// Compile-only, uncalled observer seat. Requires independent authenticated
// launcher/IPC owner; no arbitrary PID opening, launch, credentials, or network.
// Include after startup native identity, sampling and inert artifact primitives.
#pragma once
namespace inert_egress_native {
using namespace startup_native;
class RetainedExitObservationDraft {
    const ArtifactPins& artifact_; // caller must retain prelaunch lease throughout
    inert_egress::ObservationOrder order_;
    const std::array<ArtifactFact,3> facts_;
    handle medium_,high_;
    identity medium_id_,high_id_;
    bool medium_pinned_=false,high_pinned_=false;
    std::array<U,8> ticks_{};
    U now(){auto n=sampling_now().ceil_ms;order_.check(n);return n;}
    void expect(inert_egress::ObservationStep phase){order_.expect(phase,sampling_now().ceil_ms);}
    void mark(inert_egress::ObservationStep phase){
        auto t=sampling_now().ceil_ms;order_.step(phase,t);
        ticks_[static_cast<unsigned>(phase)]=t;
    }
    void artifacts(){
        now();const auto f=artifact_.facts();
        for(size_t i=0;i<f.size();++i)
            req(f[i].volume==facts_[i].volume&&f[i].index_high==facts_[i].index_high&&
                f[i].index_low==facts_[i].index_low&&f[i].links==facts_[i].links);
        now();
    }
    void live(HANDLE h,const identity& p,bool elevated){
        now();req(w3b_startup::role(p,artifact_.image,artifact_.bootstrap_sha,elevated));
        req(GetCurrentProcessId()!=p.pid&&process_birth(h,p.pid)==p.birth);
        no_thread_token();DWORD session=0;req(ProcessIdToSessionId(p.pid,&session)&&session==p.session);
        std::array<wchar_t,4096> path{};DWORD n=static_cast<DWORD>(path.size());
        req(QueryFullProcessImageNameW(h,0,path.data(),&n)&&n>0&&n<path.size()&&
            same_path(wstring(path.data(),n),artifact_.image));
        HANDLE raw=nullptr;req(OpenProcessToken(h,TOKEN_QUERY,&raw));handle token(raw);
        role_token(token.h,p,false);req(exact_close(token));
        req(process_birth(h,p.pid)==p.birth);now();
    }
    void pair_live(){
        req(medium_pinned_&&high_pinned_&&medium_.h!=high_.h&&
            medium_id_.pid!=high_id_.pid&&medium_id_.birth<=high_id_.birth&&
            medium_id_.session==high_id_.session&&medium_id_.user==high_id_.user);
        artifacts();live(medium_.h,medium_id_,false);live(high_.h,high_id_,true);
    }
    // Only retained original handle; never OpenProcess again. One bounded
    // wait, within the original observer deadline. No repeated waits/retry.
    void exited(HANDLE h,const identity& p){
        now();req(good(h)&&GetProcessId(h)==p.pid);
        const auto left=order_.remaining(sampling_now().ceil_ms);
        const DWORD wait=static_cast<DWORD>(left<30000?left:30000);
        req(wait>0&&WaitForSingleObject(h,wait)==WAIT_OBJECT_0);now();
        FILETIME birth{},end{},kernel{},user{};DWORD code=0;
        req(GetProcessTimes(h,&birth,&end,&kernel,&user)&&GetProcessId(h)==p.pid&&
            filetime_value(birth)==p.birth&&filetime_value(end)>=p.birth&&
            GetExitCodeProcess(h,&code)&&code==intentional_hold&&
            WaitForSingleObject(h,0)==WAIT_OBJECT_0);
        FILETIME final_birth{},final_end{};
        req(GetProcessTimes(h,&final_birth,&final_end,&kernel,&user)&&GetProcessId(h)==p.pid&&
            filetime_value(final_birth)==p.birth&&filetime_value(final_end)==filetime_value(end));
        now();
    }
public:
    static constexpr bool authorizes_dispatch=false,native_evidence=false,network_allowed=false;
    // original_born is independently sampled before any artifact or launch
    // work in the future observer, not supplied by an IPC peer.
    RetainedExitObservationDraft(const ArtifactPins& a,U original_born)
        :artifact_(a),order_(original_born),facts_(a.facts()){now();}
    RetainedExitObservationDraft(const RetainedExitObservationDraft&)=delete;
    RetainedExitObservationDraft& operator=(const RetainedExitObservationDraft&)=delete;
    void before_medium_launch(){
        try{expect(inert_egress::ObservationStep::medium_launch_begin);artifacts();mark(inert_egress::ObservationStep::medium_launch_begin);}
        catch(...){order_.poison();throw;}
    }
    // Handles must have been acquired by the FUTURE observer, from its actual
    // original launch / authenticated peer. This seam cannot prove that origin.
    void retain_medium(handle&& h,const identity& expected){
        try{expect(inert_egress::ObservationStep::medium_retained);req(!medium_pinned_&&good(h.h));medium_=std::move(h);medium_id_=expected;
            artifacts();live(medium_.h,medium_id_,false);mark(inert_egress::ObservationStep::medium_retained);
            medium_pinned_=true;}
        catch(...){order_.poison();throw;}
    }
    void before_high_launch(){
        try{expect(inert_egress::ObservationStep::high_launch_begin);req(medium_pinned_&&!high_pinned_);artifacts();live(medium_.h,medium_id_,false);
            mark(inert_egress::ObservationStep::high_launch_begin);}
        catch(...){order_.poison();throw;}
    }
    void retain_high(handle&& h,const identity& expected){
        try{expect(inert_egress::ObservationStep::high_retained);req(medium_pinned_&&!high_pinned_&&good(h.h)&&h.h!=medium_.h);
            high_=std::move(h);high_id_=expected;high_pinned_=true;pair_live();
            mark(inert_egress::ObservationStep::high_retained);}
        catch(...){order_.poison();throw;}
    }
    void before_exchange(){
        try{expect(inert_egress::ObservationStep::before_exchange);pair_live();mark(inert_egress::ObservationStep::before_exchange);}
        catch(...){order_.poison();throw;}
    }
    void observe_high_exit(){
        try{expect(inert_egress::ObservationStep::high_exit);req(medium_pinned_&&high_pinned_);artifacts();live(medium_.h,medium_id_,false);
            exited(high_.h,high_id_);live(medium_.h,medium_id_,false);
            mark(inert_egress::ObservationStep::high_exit);}
        catch(...){order_.poison();throw;}
    }
    void observe_medium_exit(){
        try{expect(inert_egress::ObservationStep::medium_exit);req(medium_pinned_&&high_pinned_);artifacts();exited(medium_.h,medium_id_);
            mark(inert_egress::ObservationStep::medium_exit);}
        catch(...){order_.poison();throw;}
    }
    void close_observation(){
        try{expect(inert_egress::ObservationStep::closed);artifacts();const bool a=exact_close(high_),b=exact_close(medium_);
            req(a&&b);mark(inert_egress::ObservationStep::closed);}
        catch(...){order_.poison();throw;}
    }
    // No receipt emitted: scope/launch authentication, exact start evidence,
    // artifact checked closes, absence and native common clock still missing.
    bool completed_shape_only()const{return order_.complete();}
};
}
