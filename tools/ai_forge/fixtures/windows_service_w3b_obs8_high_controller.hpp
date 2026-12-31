// OBS8 high-controller source only; no Main, launch, service/account/stage
// mutation, model, inventory, or dispatch. Native transport and manifest are
// separately pinned by the dedicated OBS8 outer owner; this is never valid
// for legacy W3-B. A successful observation remains intentional HOLD.
#pragma once
#include "windows_service_w3b_obs8_native_transport.hpp"

namespace obs8_native {
using StageText=stage_frame_v2::Text;
using StageTokens=stage_frame_v2::Tokens;
using StageU=stage_frame_v2::U;
using StageRam=stage_frame_v2::DirectRam;

// Pure conservative projection; no fabricated VRAM value. Capture uses the
// same private receiver QPC clock as the stage-frame Session below.
inline bool project_high_ram(StageU started,StageU finished,bool read_ok,
    StageU total,StageU available,StageU commit_total,StageU commit_available,DWORD load,StageRam& result){
    result=StageRam{};constexpr StageU mib=1048576;
    if(!read_ok||started!=finished||total<8192*mib||available>total||!commit_total||commit_available>commit_total||load>100)return false;
    const StageU used_bytes=total-available;
    const StageU used=used_bytes/mib+(used_bytes%mib?1u:0u),free=available/mib,commit=commit_available/mib;
    if(used>12732||free<768||commit<768)return false;
    result=StageRam{started,used,free,commit};return true;
}

// Same original window as Session's accepted LIVE. The extra guard is needed
// at actual write/close ticks when Session.accept has already consumed GET
// or STOP. It cannot grant a new window; the codec remains authoritative.
struct HighObservationWindow {
    StageU received=0,remaining=0;bool active=false;
    bool fresh(StageU now)const{return active&&now>=received&&now-received<remaining;}
    StageU left(StageU now)const{stage_frame_v2::require(fresh(now));return remaining-(now-received);}
    void accept(StageU request,StageU observed,StageU age,bool terminal){
        stage_frame_v2::require(observed>=request&&observed-request<5000&&age<5000-(observed-request));
        StageU next=5000-(observed-request)-age;
        if(terminal){const StageU prior=left(observed);if(prior<next)next=prior;}
        received=observed;remaining=next;active=true;
    }
};

// Canonical high request bytes only. Session.accept must still validate
// them, and checks nonce uniqueness, exact order, binding and sequence.
inline StageText high_request(const StageTokens& bound,unsigned phase,const StageText& nonce,StageU previous){
    static constexpr std::array<const char*,8> names={"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"};
    stage_frame_v2::hexpin(nonce,64);stage_frame_v2::require(phase<=9&&previous<=241&&((phase<=1)==(previous==0))&&(phase!=9||previous>=8));
    StageTokens tokens{phase==0?"STAGE-SAMPLE-CHALLENGE":phase==9?"STAGE-SAMPLE-STOP":"STAGE-SAMPLE-GET"};
    const auto checked=stage_frame_v2::binding(bound);tokens.insert(tokens.end(),checked.begin(),checked.end());
    if(phase==0)tokens.push_back(nonce);
    else if(phase==9){tokens.push_back("9");tokens.push_back(nonce);tokens.push_back(std::to_string(previous));}
    else{tokens.push_back(names[phase-1]);tokens.push_back(std::to_string(phase));tokens.push_back(nonce);tokens.push_back(std::to_string(previous));}
    const auto result=stage_frame_v2::canonical(tokens);stage_frame_v2::require(result.size()<=512);return result;
}

// The preceding accepted observation uses conservative ceil milliseconds;
// the next request must use an actual floor. One fractional-tick overlap is
// normal, but a true monotonic regression is HOLD, never a clamped timestamp.
inline bool high_floor_needs_yield(StageU floor,StageU ceil,StageU last){
    stage_frame_v2::require(ceil>=floor&&ceil-floor<=1&&ceil>=last);
    if(floor>=last)return false;
    stage_frame_v2::require(last-floor==1&&ceil==last);return true;
}

// Align BEFORE taking the one observation. Await the first fractional
// instant in the next ceil-ms bucket, not an already-sampled receipt.
// A skipped bucket, regression, invalid clock or exhausted budget HOLDs.
// Neither the phase/whole deadline nor the measured sample is ever renewed.
inline bool high_alignment_ready(startup_native::sampling_time initial,startup_native::sampling_time previous,startup_native::sampling_time observed){
    using stage_frame_v2::require;
    auto valid=[](startup_native::sampling_time x){return x.ceil_ms>=x.floor_ms&&x.ceil_ms-x.floor_ms<=1;};
    require(valid(initial)&&valid(previous)&&valid(observed)&&initial.ceil_ms<UINT64_MAX&&
        previous.floor_ms>=initial.floor_ms&&previous.ceil_ms>=initial.ceil_ms&&
        observed.floor_ms>=previous.floor_ms&&observed.ceil_ms>=previous.ceil_ms);
    if(observed.ceil_ms==initial.ceil_ms)return false;
    require(observed.ceil_ms==initial.ceil_ms+1&&observed.floor_ms==initial.ceil_ms);
    return true;
}
template<class ReadClock,class CheckDeadline>
StageU aligned_high_sample_tick(ReadClock read,CheckDeadline check){
    const auto initial=read();check(initial.ceil_ms);auto previous=initial;
    // Bounded busy wait for one clock boundary (normally <1 ms). No Sleep
    // scheduler quantum or priority changes; no sensor call during this wait.
    for(unsigned poll=0;poll<100000;++poll){
        const auto observed=read();check(observed.ceil_ms);
        if(high_alignment_ready(initial,previous,observed))return observed.ceil_ms;
        previous=observed;
    }
    stage_frame_v2::require(false);return 0;
}

class HighControllerObservation {
    const Pins& pins_;const startup_native::obs8_bundle& bundle_;
    startup_native::handle pipe_;
    const StageTokens binding_;stage_frame_v2::Session session_;
    HighObservationWindow window_;StageU born_=0,previous_=0,last_session_tick_=0;unsigned phases_=0;bool attempted_=false;
    // QPC-derived floor for request start, ceil for observations. Neither
    // rounding nor the direct sample restamps the receiver clock. A
    // one-tick overlap may wait for an actual floor; regression still HOLDs.
    static StageU begin_tick(){return startup_native::sampling_now().floor_ms;}
    static StageU now_tick(){return startup_native::sampling_now().ceil_ms;}
    void whole(StageU now)const{startup_native::req(now>=born_&&now-born_<240000);}
    void transfer_deadline(StageU start)const{const auto now=now_tick();whole(now);startup_native::req(now>=start&&now-start<5000);}
    void previous_window()const{if(window_.active)startup_native::req(window_.fresh(now_tick()));}
    void verify_bundle()const{const auto& b=bundle_.pins();startup_native::req(b.run==pins_.run&&b.manifest_sha==pins_.manifest_sha&&
        b.bootstrap()==pins_.parent.path&&b.bootstrap()==pins_.high.path&&b.bootstrap_sha==pins_.parent.sha&&b.bootstrap_sha==pins_.high.sha&&
        b.controller()==pins_.actor.path&&b.controller_sha==pins_.actor.sha);bundle_.verify();}
    void verify_channel(){verify_bundle();high_peer(pins_,pipe_.h,true);verify_bundle();high_peer(pins_,pipe_.h,true);whole(now_tick());}
    void empty(){DWORD read=0,available=0,left=0;startup_native::req(PeekNamedPipe(pipe_.h,nullptr,0,&read,&available,&left)&&!read&&!available&&!left);}
    StageU request_tick(){
        auto measured=startup_native::sampling_now();whole(measured.ceil_ms);
        if(window_.active)startup_native::req(window_.fresh(measured.ceil_ms));
        if(high_floor_needs_yield(measured.floor_ms,measured.ceil_ms,last_session_tick_)){
            // Exactly one requested 1ms yield; a scheduler overrun, unchanged
            // floor, regression or consumed original window remains HOLD.
            startup_native::req(240000-(measured.ceil_ms-born_)>1);
            if(window_.active)startup_native::req(window_.left(measured.ceil_ms)>1);
            Sleep(1);
            measured=startup_native::sampling_now();whole(measured.ceil_ms);
            if(window_.active)startup_native::req(window_.fresh(measured.ceil_ms));
            startup_native::req(!high_floor_needs_yield(measured.floor_ms,measured.ceil_ms,last_session_tick_));
        }
        return measured.floor_ms;
    }
    StageText exchange(unsigned phase){
        const auto start=request_tick();whole(start);verify_channel();empty();
        const auto outgoing=high_request(binding_,phase,startup_native::nonce(),previous_);
        startup_native::req(session_.accept(outgoing,start)==outgoing);last_session_tick_=start;transfer_deadline(start);
        // GET/STOP consume the old phase window at actual write, not just
        // at the earlier conservative protocol request timestamp.
        previous_window();DWORD written=0;
        startup_native::req(WriteFile(pipe_.h,outgoing.data(),static_cast<DWORD>(outgoing.size()),&written,nullptr)&&written==outgoing.size());
        previous_window();transfer_deadline(start);
        std::array<char,512> bytes{};DWORD received=0;
        for(;;){verify_channel();transfer_deadline(start);if(phase==9)previous_window();received=0;
            if(ReadFile(pipe_.h,bytes.data(),static_cast<DWORD>(bytes.size()),&received,nullptr))break;
            const DWORD error=GetLastError();startup_native::req(!received&&error==ERROR_NO_DATA);Sleep(10);
        }
        startup_native::req(received>0&&received<=bytes.size());verify_channel();
        startup_native::effective_role(pipe_.h,pins_.parent);startup_native::no_thread_token();verify_channel();empty();
        const auto finished=now_tick();whole(finished);startup_native::req(finished>=start&&finished-start<5000);
        const StageText incoming(bytes.data(),received);
        startup_native::req(session_.accept(incoming,finished)==incoming);last_session_tick_=finished;
        // Already validated by the exact codec; retain only the sequence and
        // the conservative original-window budget for later edge checks.
        if(phase){const auto fields=stage_frame_v2::tokenize(incoming);
            if(phase==9){startup_native::req(fields.size()==25);window_.accept(start,finished,stage_frame_v2::number(fields[14]),true);}
            else{startup_native::req(fields.size()==24);previous_=stage_frame_v2::number(fields[12],241);window_.accept(start,finished,stage_frame_v2::number(fields[16]),false);}
        }
        return incoming;
    }
    void connect(){verify_bundle();pins_.verify();pipe_=new_high_server(pins_);const auto start=begin_tick();
        for(;;){transfer_deadline(start);pins_.verify();if(ConnectNamedPipe(pipe_.h,nullptr))break;
            const DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;startup_native::req(error==ERROR_PIPE_LISTENING);Sleep(10);}
        verify_channel();transfer_deadline(start);empty();
        // Pre-CHALLENGE timing gate in the same one-shot connected fixture.
        // No frame, nonce, Session state or resource admission is granted by
        // this observation. It uses the original connection/whole deadlines.
        (void)require_direct_ram(false,true,start);transfer_deadline(start);
    }
    // Call once before CHALLENGE, per LIVE and after FINAL; no retry on crossed tick.
    // Full artifact revalidation before sampling, retained full process and
    // pipe identity revalidation afterwards. Do NOT rehash artifacts during
    // the same-tick interval: the protected immutable leases are held by the
    // outer and must already prevent replacement or writes.
    StageU require_direct_ram(bool before_stop,bool preflight=false,StageU connection_start=0){
        startup_native::req(!preflight||(!before_stop&&!window_.active&&phases_==0));
        verify_channel();previous_window();
        const auto started=aligned_high_sample_tick([](){return startup_native::sampling_now();},[&](StageU tick){
            whole(tick);if(preflight)startup_native::req(tick>=connection_start&&tick-connection_start<5000);if(window_.active)startup_native::req(window_.fresh(tick));
        });
        MEMORYSTATUSEX raw{};raw.dwLength=sizeof(raw);
        startup_native::req(now_tick()==started);
        const bool ok=GlobalMemoryStatusEx(&raw)!=0;const auto finished=now_tick();StageRam sample{};
        startup_native::req(project_high_ram(started,finished,ok,raw.ullTotalPhys,raw.ullAvailPhys,raw.ullTotalPageFile,raw.ullAvailPageFile,raw.dwMemoryLoad,sample));
        // Complete retained identity check after capture may cross a tick.
        // This is intentional HOLD, not a basis for restamping or retrying.
        high_peer(pins_,pipe_.h,true);const auto checked=now_tick();whole(checked);
        if(preflight){startup_native::req(checked==sample.tick&&now_tick()==sample.tick);return sample.tick;}
        startup_native::req(window_.fresh(checked));session_.require_current(checked,sample);last_session_tick_=checked;
        if(before_stop){const auto final_tick=now_tick();whole(final_tick);startup_native::req(final_tick==sample.tick&&phases_==8);
            // Names are inert protocol phases. The synthetic assertion is not
            // a real stage/account/SCM or high-controller approval receipt.
            session_.assert_synthetic_high_final_verified(final_tick,true);last_session_tick_=final_tick;}
        startup_native::req(now_tick()==sample.tick);return sample.tick;
    }
public:
    HighControllerObservation(const Pins& pins,const startup_native::obs8_bundle& bundle):pins_(pins),bundle_(bundle),binding_(pins.wire()),session_(binding_){}
    HighControllerObservation(const HighControllerObservation&)=delete;
    HighControllerObservation& operator=(const HighControllerObservation&)=delete;
    int run(){
        startup_native::req(!attempted_);attempted_=true;born_=begin_tick();
        // Only the exact elevated bootstrap may be the high server.
        startup_native::req(GetCurrentProcessId()==pins_.high.pid);connect();(void)exchange(0);
        for(unsigned phase=1;phase<=8;++phase){(void)exchange(phase);phases_=phase;(void)require_direct_ram(phase==8);}
        (void)exchange(9);const auto final_tick=require_direct_ram(false);
        startup_native::req(phases_==8&&session_.shape_complete()&&now_tick()==final_tick&&window_.fresh(final_tick));
        startup_native::req(startup_native::exact_close(pipe_)); // no extra ACK, only owned channel
        // Parent relays close to actor. Observe exact actor exit once; never
        // terminate a process or extend the overall run budget. Remaining
        // parent/high actors must be independently pinned around that wait.
        verify_bundle();startup_native::exact_role_process(pins_.parent_handle,pins_.parent);startup_native::exact_role_process(pins_.high_handle,pins_.high);
        const auto before_wait=now_tick();whole(before_wait);startup_native::req(before_wait-born_<=210000);
        bool waited=false;const int actor_exit=startup_native::retained_exit_once(pins_.actor_handle,&pins_.actor,waited);
        if(actor_exit!=startup_native::intentional_hold)return actor_exit;
        whole(now_tick());verify_bundle();startup_native::exact_role_process(pins_.parent_handle,pins_.parent);startup_native::exact_role_process(pins_.high_handle,pins_.high);whole(now_tick());
        return startup_native::intentional_hold;
    }
};

// Concrete high-role entry helper for the dedicated OBS8 bootstrap only.
// A separately reviewed caller must supply the strict argc11 role and exact
// independently approved bundle. This is not a standalone executable, UAC
// request, launch permission, or a call from the old W3-B native entrypoint.
inline int run_obs8_high(startup_native::obs8_bundle& bundle,const wchar_t* parentPid,const wchar_t* parentBirth,
                         const wchar_t* sessionText,const wchar_t* sidText,const wchar_t* actorPid,const wchar_t* actorBirth){
    using namespace startup_native;
    const auto& scope=bundle.pins();bundle.verify();
    const auto parent_pid=number(parentPid),parent_birth=number(parentBirth),session=number(sessionText),
        actor_pid=number(actorPid),actor_birth=number(actorBirth);
    req(parent_pid<=UINT32_MAX&&actor_pid<=UINT32_MAX&&session<=UINT32_MAX&&parent_pid!=actor_pid&&sidText&&w3b_startup::sid(sidText));
    handle self=open_self_process();identity high{};high.pid=GetCurrentProcessId();high.birth=process_birth(self.h,high.pid);
    DWORD actual_session=0;req(ProcessIdToSessionId(high.pid,&actual_session)&&actual_session==session&&parent_pid!=high.pid&&actor_pid!=high.pid);
    high.session=actual_session;HANDLE raw_token=nullptr;req(OpenProcessToken(self.h,TOKEN_QUERY,&raw_token));
    {handle token(raw_token);auto bytes=token_blob(token.h,TokenUser);req(bytes.size()>=sizeof(TOKEN_USER));
        high.user=sid_text(bound_sid(bytes,reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid));}
    req(high.user==sidText);high.path=scope.bootstrap();high.sha=scope.bootstrap_sha;high.elevated=true;high.admin_enabled=true;high.integrity=12288;
    req(w3b_startup::role(high,scope.bootstrap(),scope.bootstrap_sha,true));exact_role_process(self.h,high);
    identity parent=high;parent.pid=static_cast<DWORD>(parent_pid);parent.birth=parent_birth;parent.elevated=false;parent.limited=true;parent.admin_enabled=false;parent.integrity=8192;
    identity actor=parent;actor.pid=static_cast<DWORD>(actor_pid);actor.birth=actor_birth;actor.path=scope.controller();actor.sha=scope.controller_sha;
    // Open only original query/synchronize handles. Independently reobserve
    // exact PID/birth/session/SID/token/image facts; command-line IDs alone
    // do not establish a retained peer, and no process is ever started here.
    handle parent_process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,parent.pid));req(good(parent_process.h));
    exact_role_process(parent_process.h,parent);
    handle actor_process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,actor.pid));req(good(actor_process.h));
    exact_role_process(actor_process.h,actor);exact_role_process(self.h,high);bundle.verify();
    Pins pins(scope.run,scope.manifest_sha,parent,actor,high,parent_process.h,actor_process.h,self.h);pins.verify();
    HighControllerObservation observation(pins,bundle);return observation.run();
}
} // namespace obs8_native
