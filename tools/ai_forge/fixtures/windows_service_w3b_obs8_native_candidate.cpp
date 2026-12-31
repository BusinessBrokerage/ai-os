// OBS8 candidate: COMPILE ONLY until separately reviewed/staged/authorized.
// This fixed role-only fixture launches at most the ordinary actor and one
// elevated observation bootstrap. No account/service/stage operation or
// inference dispatch. Existing legacy entrypoint is not selected by this wmain.
#define AIOS_W3B_NO_LEGACY_ENTRY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_NO_LEGACY_ENTRY
#include "windows_service_w3b_obs8_native_transport.hpp"
#include "windows_service_w3b_obs8_high_controller.hpp"
namespace obs8_native {
using namespace startup_native;
inline identity parent_self(const obs8_scope& scope,HANDLE self){
    identity p{};p.pid=GetCurrentProcessId();req(good(self)&&GetProcessId(self)==p.pid);p.birth=process_birth(self,p.pid);
    DWORD session=0;req(ProcessIdToSessionId(p.pid,&session)&&session>0);p.session=session;
    HANDLE raw=nullptr;req(OpenProcessToken(self,TOKEN_QUERY,&raw));handle token(raw);auto user=token_blob(token.h,TokenUser);req(user.size()>=sizeof(TOKEN_USER));p.user=sid_text(bound_sid(user,reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid));
    p.path=scope.bootstrap();p.sha=scope.bootstrap_sha;p.elevated=false;p.limited=true;p.admin_enabled=false;p.integrity=8192u;
    req(w3b_startup::role(p,scope.bootstrap(),scope.bootstrap_sha,false));exact_role_process(self,p);return p;
}
inline identity returned_role(const obs8_scope& scope,const identity& own,HANDLE process,bool high,DWORD expected_pid){
    identity p=own;p.pid=GetProcessId(process);req(p.pid&&p.pid!=own.pid&&(expected_pid==0||expected_pid==p.pid));p.birth=process_birth(process,p.pid);
    p.path=high?scope.bootstrap():scope.controller();p.sha=high?scope.bootstrap_sha:scope.controller_sha;
    p.elevated=high;p.limited=!high;p.admin_enabled=high;p.integrity=high?12288u:8192u;
    req(p.birth>=own.birth&&w3b_startup::role(p,p.path,p.sha,high));exact_role_process(process,p);return p;
}
inline std::vector<wchar_t> actor_environment(const obs8_scope& s){
    req(s.valid());const auto win=s.drive+L"\\Windows";
    const std::vector<std::wstring> entries={L"PATH="+win+L"\\System32",L"ProgramFiles="+s.drive+L"\\Program Files",L"SystemDrive="+s.drive,L"SystemRoot="+win,L"TEMP="+s.temp(),L"TMP="+s.temp(),L"windir="+win};
    std::vector<wchar_t> out;for(const auto& e:entries){out.insert(out.end(),e.begin(),e.end());out.push_back(0);}out.push_back(0);return out;
}
inline bool role_mode(int argc,const std::wstring& mode){return (argc==5&&mode==L"obs8-parent")||(argc==11&&mode==L"obs8-high");}
inline std::wstring actor_command(const obs8_scope& s,const identity& parent){
    req(s.valid()&&w3b_startup::role(parent,s.bootstrap(),s.bootstrap_sha,false));
    return L"\""+s.controller()+L"\" --obs8-actor "+s.run+L" "+s.manifest_sha+L" "+s.controller_sha+L" "+s.bootstrap_sha+L" "+std::to_wstring(parent.pid)+L" "+std::to_wstring(parent.birth)+L" "+std::to_wstring(parent.session)+L" "+parent.user;
}
inline std::wstring high_params(const obs8_scope& s,const identity& parent,const identity& actor){
    req(s.valid()&&w3b_startup::role(parent,s.bootstrap(),s.bootstrap_sha,false)&&w3b_startup::role(actor,s.controller(),s.controller_sha,false)&&parent.pid!=actor.pid&&parent.birth<=actor.birth&&parent.session==actor.session&&parent.user==actor.user);
    return L"obs8-high "+s.run+L" "+s.manifest_sha+L" "+s.bootstrap_sha+L" "+std::to_wstring(parent.pid)+L" "+std::to_wstring(parent.birth)+L" "+std::to_wstring(parent.session)+L" "+parent.user+L" "+std::to_wstring(actor.pid)+L" "+std::to_wstring(actor.birth);
}
inline int run_obs8_parent(obs8_bundle& bundle){
    const auto& s=bundle.pins();handle self=open_self_process();auto own=parent_self(s,self.h);std::array<wchar_t,64> opt{};
    DWORD n=GetEnvironmentVariableW(L"AIOS_GOVERNOR_W3B_OBS8",opt.data(),static_cast<DWORD>(opt.size()));req(n==32&&std::wstring(opt.data(),n)==s.run);
    const U born=sampling_now().floor_ms;bundle.verify();memory_margin();
    // Exact fresh pipe names must not preexist. No cleanup or takeover of an
    // unrelated endpoint; first-instance creation remains independently strict.
    const auto actor_name=L"\\\\.\\pipe\\aios-w3b-obs8-actor-"+s.run,high_name=L"\\\\.\\pipe\\aios-w3b-obs8-high-"+s.run;
    req(!WaitNamedPipeW(actor_name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);req(!WaitNamedPipeW(high_name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
    MediumActorServer actor_server(s.run,own,self.h);handle actor_handle,actor_thread,high_handle;identity actor{},high{};
    bool actor_pinned=false,high_pinned=false,actor_waited=false,high_waited=false;
    int actor_result=generic_hold,high_result=generic_hold;
    try{
        bundle.verify();exact_role_process(self.h,own);memory_margin();
        auto args=actor_command(s,own);auto env=actor_environment(s);std::vector<wchar_t> cmd(args.begin(),args.end());cmd.push_back(0);
        auto image=s.controller(),directory=s.directory();STARTUPINFOW si{};si.cb=sizeof(si);PROCESS_INFORMATION pi{};
        BOOL created=CreateProcessW(image.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,env.data(),directory.c_str(),&si,&pi);
        actor_handle=handle(pi.hProcess);actor_thread=handle(pi.hThread);
        req(created&&good(actor_handle.h)&&good(actor_thread.h)&&pi.dwProcessId&&pi.dwThreadId);
        actor=returned_role(s,own,actor_handle.h,false,pi.dwProcessId);actor_pinned=true;req(exact_close(actor_thread));
        SetupSession setup(actor_server,bundle,own,actor,self.h,actor_handle.h,born);setup.pre();
        // Construct fixed command before the final PRE freshness check.
        auto params=high_params(s,own,actor),bootstrap=s.bootstrap();SHELLEXECUTEINFOW se{};se.cbSize=sizeof(se);se.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;se.lpVerb=L"runas";se.lpFile=bootstrap.c_str();se.lpParameters=params.c_str();se.lpDirectory=directory.c_str();se.nShow=SW_HIDE;
        setup.require_pre_for_launch();BOOL raised=ShellExecuteExW(&se);high_handle=handle(se.hProcess);
        req(raised&&good(high_handle.h));high=returned_role(s,own,high_handle.h,true,0);high_pinned=true;
        Pins pins(s.run,s.manifest_sha,own,actor,high,self.h,actor_handle.h,high_handle.h);pins.verify();bundle.verify();within(born,ceil_now(),240000);
        // PRE is never revived: one genuine POST sample after actor independently
        // retained the elevated role. An access denial is HOLD, no rights retry.
        setup.bind_and_post(pins);MediumRelay relay(pins,bundle,setup);relay.run();req(relay.observation_transport_complete());
        // Ordered transport closed both channels. Exact retained exit waits are
        // independent and bounded; no kill, PID reopen, or unverified cleanup.
        U before_wait=ceil_now();within(born,before_wait,240000);req(before_wait-born<=180000);
        actor_result=retained_exit_once(actor_handle.h,&actor,actor_waited);req(actor_result==intentional_hold);req(exact_close(actor_handle));
        high_result=retained_exit_once(high_handle.h,&high,high_waited);req(high_result==intentional_hold);req(exact_close(high_handle));
        req(!WaitNamedPipeW(actor_name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);req(!WaitNamedPipeW(high_name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        bundle.verify();memory_margin();exact_role_process(self.h,own);within(born,ceil_now(),240000);return intentional_hold;
    }catch(...){
        bool handle_failure=!actor_server.close_owned();
        if(good(actor_thread.h)&&!exact_close(actor_thread))handle_failure=true;
        if(good(actor_handle.h)&&!actor_waited)actor_result=retained_exit_once(actor_handle.h,actor_pinned?&actor:nullptr,actor_waited);
        if(good(high_handle.h)&&!high_waited)high_result=retained_exit_once(high_handle.h,high_pinned?&high:nullptr,high_waited);
        if(good(actor_handle.h)&&!exact_close(actor_handle))handle_failure=true;
        if(good(high_handle.h)&&!exact_close(high_handle))handle_failure=true;
        if(handle_failure||actor_result==unresolved_process_hold||high_result==unresolved_process_hold)return unresolved_process_hold;
        if(actor_result==exited_identity_unverified_hold||high_result==exited_identity_unverified_hold)return exited_identity_unverified_hold;
        if(actor_result==unexpected_exit_hold||high_result==unexpected_exit_hold)return unexpected_exit_hold;
        return generic_hold;
    }
}
} // namespace obs8_native
#ifndef AIOS_OBS8_PURE_HARNESS
int wmain(int argc,wchar_t**argv){
    if(argc<2||!obs8_native::role_mode(argc,argv[1]))return 2;
    try{startup_native::req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=0);startup_native::obs8_bundle bundle(argv[2],argv[3],argv[4]);bundle.verify();
        if(argc==5)return obs8_native::run_obs8_parent(bundle);
        return obs8_native::run_obs8_high(bundle,argv[5],argv[6],argv[7],argv[8],argv[9],argv[10]);
    }catch(...){return startup_native::generic_hold;}
}
#endif // AIOS_OBS8_PURE_HARNESS
