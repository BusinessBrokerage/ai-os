// SOURCE-ONLY, NO ENTRY OR FACTORY. Protected fourth-child creation shape.
// This cannot launch even if accidentally invoked: terminal verifier latch is
// deliberately false until actual independent archive/absence integration.
#pragma once
#include <memory>
#include "windows_service_w3b_lifecycle_child_pipe.hpp"
namespace w3b_lifecycle_native {
using namespace startup_native;
struct PreChildPins {identity parent,actor,high;};
inline bool valid_prechild(const shape::Scope&s,const PreChildPins&p){
    const auto&n=p.parent;const auto&a=p.actor;const auto&h=p.high;
    return s.valid()&&role(n,s.bootstrap(),s.bootstrap_sha,false)&&role(a,s.actor(),s.actor_sha,false)&&role(h,s.bootstrap(),s.bootstrap_sha,true)&&
        a.parent_pid==n.pid&&n.birth<=a.birth&&n.birth<=h.birth&&n.session==a.session&&n.session==h.session&&n.user==a.user&&n.user==h.user&&
        std::set<uint32_t>{n.pid,a.pid,h.pid}.size()==3;
}
struct FixedChildSpec {std::wstring image,directory,command;std::vector<wchar_t> environment;};
// Pure fixed launch description, no native call or arbitrary command/path/env.
inline bool child_spec(const shape::Scope&s,const PreChildPins&p,uint64_t born,uint64_t handoff,FixedChildSpec&out){
    out=FixedChildSpec{};if(!valid_prechild(s,p)||born==0||handoff<born||handoff-born>=240000)return false;
    const auto&n=p.parent;const auto&a=p.actor;const auto&h=p.high;
    out.image=s.controller();out.directory=s.root();
    out.command=L"\""+out.image+L"\" --lifecycle-child "+s.run+L" "+s.manifest_sha+L" "+s.actor_sha+L" "+s.controller_sha+L" "+s.fixture_sha+L" "+s.bootstrap_sha+
        L" "+std::to_wstring(n.pid)+L" "+std::to_wstring(n.birth)+L" "+std::to_wstring(a.pid)+L" "+std::to_wstring(a.birth)+L" "+std::to_wstring(h.pid)+L" "+std::to_wstring(h.birth)+
        L" "+std::to_wstring(n.session)+L" "+n.user+L" "+std::to_wstring(born)+L" "+std::to_wstring(handoff);
    const auto win=s.drive+L"\\Windows",temp=s.drive+L"\\Program Files\\AIOSGovernorW3BLifecycleTemp-"+s.run;
    const std::vector<std::wstring> entries={L"AIOS_GOVERNOR_ACCOUNT_FIXTURE="+s.run,L"AIOS_GOVERNOR_W3B_LIFECYCLE="+s.run,L"PATH="+win+L"\\System32",L"ProgramFiles="+s.drive+L"\\Program Files",L"SystemDrive="+s.drive,L"SystemRoot="+win,L"TEMP="+temp,L"TMP="+temp,L"windir="+win};
    for(const auto&e:entries){out.environment.insert(out.environment.end(),e.begin(),e.end());out.environment.push_back(0);}out.environment.push_back(0);return true;
}
class SuspendedChildStartupDraft {
public:
    static constexpr bool terminal_verifier_integrated=false,authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
    static constexpr DWORD exact_job_flags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    static constexpr DWORD exact_job_process_limit=2; // child + one existing fixed sc query/showsid helper
private:
    const ArtifactLease&bundle_;const PreChildPins trio_;const std::array<HANDLE,3> peers_;const uint64_t born_,handoff_;
    handle job_,process_,thread_;shape::Pins pins_{};std::unique_ptr<ChildPipe> pipe_;
    bool attempted_=false,resumed_=false,failed_=false;
    // No public constructor or factory. All new code remains uncalled.
    SuspendedChildStartupDraft(const ArtifactLease&bundle,PreChildPins trio,std::array<HANDLE,3> peers,uint64_t born,uint64_t handoff):bundle_(bundle),trio_(std::move(trio)),peers_(peers),born_(born),handoff_(handoff){}
    void deadlines()const{auto now=sampling_now().ceil_ms;req(now>=handoff_&&handoff_>=born_&&now-born_<240000&&now-handoff_<15000);}
    void require_trio()const{
        req(!failed_&&valid_prechild(bundle_.pins(),trio_)&&GetCurrentProcessId()==trio_.high.pid&&std::set<HANDLE>(peers_.begin(),peers_.end()).size()==3);
        no_thread_token();bundle_.verify_bootstrap_self();const identity* roles[]={&trio_.parent,&trio_.actor,&trio_.high};
        for(size_t i=0;i<3;i++){req(good(peers_[i]));exact_role_process(peers_[i],*roles[i]);}
        memory_margin();deadlines();no_thread_token();
    }
    void verify_job(DWORD expected_active)const{
        req(good(job_.h));DWORD flags=0;req(GetHandleInformation(job_.h,&flags)&&!(flags&HANDLE_FLAG_INHERIT));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
        req(QueryInformationJobObject(job_.h,JobObjectExtendedLimitInformation,&lim,sizeof(lim),nullptr)&&
            lim.BasicLimitInformation.LimitFlags==exact_job_flags&&lim.BasicLimitInformation.ActiveProcessLimit==exact_job_process_limit&&
            QueryInformationJobObject(job_.h,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr)&&accounting.ActiveProcesses==expected_active);
    }
    void make_job(){
        req(!good(job_.h));job_=handle(CreateJobObjectW(nullptr,nullptr));req(good(job_.h)&&SetHandleInformation(job_.h,HANDLE_FLAG_INHERIT,0));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};lim.BasicLimitInformation.LimitFlags=exact_job_flags;lim.BasicLimitInformation.ActiveProcessLimit=exact_job_process_limit;
        req(SetInformationJobObject(job_.h,JobObjectExtendedLimitInformation,&lim,sizeof(lim)));verify_job(0);
    }
    void require_child()const{
        require_trio();req(shape::valid(bundle_.pins(),pins_)&&good(process_.h)&&good(thread_.h));
        exact_role_process(process_.h,pins_.child);req(GetProcessIdOfThread(thread_.h)==pins_.child.pid);
        BOOL inside=FALSE;req(IsProcessInJob(process_.h,job_.h,&inside)&&inside);verify_job(1);bundle_.verify();deadlines();
    }
    void create_suspended_once(){try{
        // Hard activation latch: no job or child process while terminal archive
        // verifier and exact independently authorized lifecycle entry are absent.
        req(terminal_verifier_integrated&&!attempted_&&!failed_);attempted_=true;require_trio();
        FixedChildSpec spec;req(child_spec(bundle_.pins(),trio_,born_,handoff_,spec));make_job();require_trio();
        std::vector<wchar_t> command(spec.command.begin(),spec.command.end());command.push_back(0);
        STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);PROCESS_INFORMATION pi{};SIZE_T bytes=0;
        req(!InitializeProcThreadAttributeList(nullptr,1,0,&bytes)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&bytes>0&&bytes<=65536);
        std::vector<unsigned char> attributes(bytes);si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
        req(InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&bytes));
        try{
            HANDLE exact_job=job_.h;
            req(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&exact_job,sizeof(exact_job),nullptr,nullptr));
            require_trio();verify_job(0);
            BOOL created=CreateProcessW(spec.image.c_str(),command.data(),nullptr,nullptr,FALSE,
                CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,spec.environment.data(),spec.directory.c_str(),&si.StartupInfo,&pi);
            process_=handle(pi.hProcess);thread_=handle(pi.hThread);
            req(created&&good(process_.h)&&good(thread_.h)&&pi.dwProcessId&&pi.dwThreadId&&GetProcessId(process_.h)==pi.dwProcessId&&GetThreadId(thread_.h)==pi.dwThreadId);
        }catch(...){DeleteProcThreadAttributeList(si.lpAttributeList);throw;}
        DeleteProcThreadAttributeList(si.lpAttributeList);
        identity child=trio_.high;child.pid=pi.dwProcessId;child.parent_pid=trio_.high.pid;child.birth=process_birth(process_.h,child.pid);child.path=spec.image;child.sha=bundle_.pins().controller_sha;
        pins_={trio_.parent,trio_.actor,trio_.high,child};require_child();
        // ChildPipe independently checks actual actor and child parent PID,
        // exact owned job membership, first-instance ACL and handoff budget.
        pipe_.reset(new ChildPipe(bundle_,pins_,{peers_[0],peers_[1],peers_[2],process_.h},job_.h,born_,handoff_));require_child();
    }catch(...){failed_=true;throw;}}
    void resume_once(){try{
        req(terminal_verifier_integrated&&attempted_&&!resumed_&&!failed_&&pipe_);require_child();pipe_->require_before_resume();require_child();
        resumed_=true;req(ResumeThread(thread_.h)==1);req(exact_close(thread_));
        // No second resume or retry after uncertainty; an actual runner must
        // retain process/job through exact authenticated exit and terminal proof.
    }catch(...){failed_=true;throw;}}
    // No exit/activation method until separately reviewed archive/absence
    // verifier exists. Future owner closes channel first, waits original
    // process handle once within residual whole bound and checks job empty,
    // exact closure and scoped absence. Job kill-on-close is containment only;
    // uncertain exit/partial mutation stays HOLD, no cleanup/relaunch by name.
};
} // namespace w3b_lifecycle_native
