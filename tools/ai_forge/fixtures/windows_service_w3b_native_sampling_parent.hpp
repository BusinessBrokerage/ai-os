// Native-only prepare parent and shim. No managed launch or child offer.
#pragma once
#include "windows_service_w3b_native_prepare_protocol.hpp"
#include "windows_service_w3b_normal_sampling_protocol.hpp"
#include <functional>
#include <cstring>
namespace startup_native {
static uint64_t number(const wchar_t* text){uint64_t n=0;req(text&&canonical_number(text,n));return n;}
// GetCurrentProcess() is the -1 pseudo-handle, intentionally rejected by
// good(). Retain a genuine exact-self query/synchronize handle instead.
static handle open_self_process(){DWORD pid=GetCurrentProcessId();handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));req(pid&&good(h.h)&&GetProcessId(h.h)==pid);return h;}
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static identity self_pin(const fixed_scope& scope,bool high,HANDLE self_handle){identity p{};p.pid=GetCurrentProcessId();req(good(self_handle)&&GetProcessId(self_handle)==p.pid);p.birth=process_birth(self_handle,p.pid);DWORD session=0;req(ProcessIdToSessionId(p.pid,&session)&&session>0);p.session=session;
    HANDLE raw=nullptr;req(OpenProcessToken(self_handle,TOKEN_QUERY,&raw));handle token(raw);auto user=token_blob(token.h,TokenUser);req(user.size()>=sizeof(TOKEN_USER));p.user=sid_text(bound_sid(user,reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid));
    p.path=scope.bootstrap();p.sha=scope.bootstrap_sha;p.elevated=high;p.limited=!high;p.admin_enabled=high;p.integrity=high?12288u:8192u;req(role(p,scope.bootstrap(),scope.bootstrap_sha,high));exact_role_process(self_handle,p);return p;}
static identity peer_pin(HANDLE process,const fixed_scope& scope,const identity& own,bool high){identity p=own;p.pid=GetProcessId(process);p.birth=process_birth(process,p.pid);p.path=scope.bootstrap();p.sha=scope.bootstrap_sha;p.elevated=high;p.limited=!high;p.admin_enabled=high;p.integrity=high?12288u:8192u;req(p.pid!=own.pid);exact_role_process(process,p);return p;}
#endif
static void memory_margin(){MEMORYSTATUSEX m{};m.dwLength=sizeof(m);constexpr uint64_t MiB=1048576;req(GlobalMemoryStatusEx(&m)&&m.ullTotalPhys>=8192*MiB&&m.ullAvailPhys<=m.ullTotalPhys&&m.ullAvailPageFile<=m.ullTotalPageFile&&m.ullTotalPageFile>0&&m.dwMemoryLoad<=100);
    req(m.ullTotalPhys-m.ullAvailPhys<=12732*MiB&&m.ullAvailPhys>=768*MiB&&m.ullAvailPageFile>=768*MiB);}
static std::string nonce(){std::array<unsigned char,32> bytes{};req(BCryptGenRandom(nullptr,bytes.data(),static_cast<ULONG>(bytes.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0);std::string value;const char *h="0123456789abcdef";for(auto b:bytes){value.push_back(h[b>>4]);value.push_back(h[b&15]);}return value;}
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static std::string fixed_prefix(const fixed_scope& s,const identity& shim,const identity& parent){std::string out;req(native_prepare_protocol::prefix(s,shim,parent,out));return out;}
class prepare_pipe {
    const fixed_scope scope;const identity own,peer;const HANDLE self_handle,peer_handle;const bool server;handle pipe;
    ULONGLONG deadline=0;bool attempted=false;
    void check(){exact_role_process(self_handle,own);exact_role_process(peer_handle,peer);ULONG pid=0;req((server?GetNamedPipeClientProcessId(pipe.h,&pid):GetNamedPipeServerProcessId(pipe.h,&pid))&&pid==peer.pid);}
    std::string read(){std::array<char,512> b{};DWORD n=0;for(;;){check();req(GetTickCount64()<deadline);if(ReadFile(pipe.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>0&&n<=512);check();if(server){effective_role(pipe.h,peer);check();}return std::string(b.data(),n);}
        void write(const std::string &text,bool final,const std::function<void()>& immediately_before={}){
        check();DWORD n=0;req(GetTickCount64()<deadline&&text.size()<=512);
        if(immediately_before)immediately_before(); // after all identity/fixture checks
        req(GetTickCount64()<deadline&&WriteFile(pipe.h,text.data(),static_cast<DWORD>(text.size()),&n,nullptr)&&n==text.size());
        if(!final)check();
    }
public:
    prepare_pipe(const fixed_scope& s,const identity& self,const identity& other,HANDLE retained_self,HANDLE retained,bool high):scope(s),own(self),peer(other),self_handle(retained_self),peer_handle(retained),server(high){}
    void exchange(const std::function<void()>& before_consent={},const std::function<void()>& immediately_before_consent={}){req(!attempted);attempted=true;deadline=GetTickCount64()+15000;wstring name=L"\\\\.\\pipe\\aios-w3b-native-prepare-"+scope.run;
        if(server){req(!before_consent&&!immediately_before_consent);PSECURITY_DESCRIPTOR sd=nullptr;wstring sddl=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+peer.user+L")";req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
            pipe=handle(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe.h));for(;;){req(GetTickCount64()<deadline);if(ConnectNamedPipe(pipe.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}
            auto suffix=fixed_prefix(scope,own,peer)+nonce();write("W3B-NATIVE-PREPARE-CHALLENGE"+suffix+"\n",false);req(read()=="W3B-NATIVE-PREPARE-CONSENT"+suffix+"\n");DWORD n=0,a=0,l=0;req(PeekNamedPipe(pipe.h,nullptr,0,&n,&a,&l)&&n==0&&a==0&&l==0);check();
        }else{for(;;){req(GetTickCount64()<deadline);exact_role_process(peer_handle,peer);pipe=handle(CreateFileW(name.c_str(),0x00100183,0,nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));if(good(pipe.h))break;DWORD error=GetLastError();req(error==ERROR_FILE_NOT_FOUND||error==ERROR_PIPE_BUSY);Sleep(10);}DWORD mode=PIPE_READMODE_MESSAGE|PIPE_NOWAIT;req(SetNamedPipeHandleState(pipe.h,&mode,nullptr,nullptr));
            auto frame=read();std::string challenge;req(native_prepare_protocol::challenge(frame,fixed_prefix(scope,peer,own),challenge));req(static_cast<bool>(before_consent)&&static_cast<bool>(immediately_before_consent));before_consent();memory_margin();check();write("W3B-NATIVE-PREPARE-CONSENT"+fixed_prefix(scope,peer,own)+challenge+"\n",true,immediately_before_consent);
        }}
};
#endif
// Distinct terminal HOLD outcomes. No retry or termination. An original
// returned handle may be safely waited even if independent pinning failed,
// but such an exit must never be reported as identity-verified.
enum prepare_exit_code { intentional_hold=46, generic_hold=47, unresolved_process_hold=48, exited_identity_unverified_hold=49, unexpected_exit_hold=50 };
static uint64_t filetime_value(const FILETIME& time){return (static_cast<uint64_t>(time.dwHighDateTime)<<32)|time.dwLowDateTime;}
static int retained_exit_once(HANDLE process,const identity* expected,bool& attempted){
    if(attempted||!good(process))return unresolved_process_hold;attempted=true;
    FILETIME before{},prior_exit{},k{},u{};DWORD pid=GetProcessId(process);
    bool before_ok=GetProcessTimes(process,&before,&prior_exit,&k,&u)!=0&&expected&&pid==expected->pid&&filetime_value(before)==expected->birth;
    // Exactly one bounded blocking wait. Failure or timeout leaves process
    // unresolved; closing the original handle is not proof of process exit.
    if(WaitForSingleObject(process,30000)!=WAIT_OBJECT_0)return unresolved_process_hold;
    FILETIME after{},exit_time{};DWORD code=0;
    if(!before_ok||!GetProcessTimes(process,&after,&exit_time,&k,&u)||GetProcessId(process)!=expected->pid||filetime_value(after)!=expected->birth||filetime_value(exit_time)<expected->birth||
       (filetime_value(prior_exit)!=0&&filetime_value(prior_exit)!=filetime_value(exit_time)))return exited_identity_unverified_hold;
    if(!GetExitCodeProcess(process,&code)||WaitForSingleObject(process,0)!=WAIT_OBJECT_0)return exited_identity_unverified_hold;
    FILETIME final_birth{},final_exit{};if(!GetProcessTimes(process,&final_birth,&final_exit,&k,&u)||GetProcessId(process)!=expected->pid||filetime_value(final_birth)!=expected->birth||filetime_value(final_exit)!=filetime_value(exit_time))return exited_identity_unverified_hold;
    return code==intentional_hold?intentional_hold:unexpected_exit_hold;
}

// Dedicated sampling server. Existing native prepare shim transport remains
// separate. No generic command, thread/process start other than the fixed
// medium actor, child offer or replay.
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static wstring sampling_pipe_name(const fixed_scope& s){return L"\\\\.\\pipe\\aios-w3b-sampling-"+s.run;}
#endif
static wstring sampling_sddl(const identity& own){
    // Medium filtered token cannot require Administrators ownership. Exact
    // normal user owns this local pipe; access is bound separately to actual
    // retained peer PID/birth and effective identification-only token.
    return L"O:"+own.user+L"D:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+own.user+L")";
}
static void sampling_acl(HANDLE pipe,const identity& own){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    req(GetSecurityInfo(pipe,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
    local_ptr release{reinterpret_cast<HLOCAL>(sd)};
    req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==own.user&&dacl->AceCount==3);
    SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;req(GetSecurityDescriptorControl(sd,&control,&revision)&&(control&SE_DACL_PROTECTED));
    PSECURITY_DESCRIPTOR expected=nullptr;wstring literal=sampling_sddl(own);
    req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&expected,nullptr));
    local_ptr free_expected{reinterpret_cast<HLOCAL>(expected)};
    BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(expected,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==dacl->AceCount);
    for(DWORD i=0;i<exact->AceCount;++i){
        void *a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b)&&a&&b);
        auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);
        req(aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);
    }
}
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static handle new_sampling_server(const fixed_scope& s,const identity& own){
    PSECURITY_DESCRIPTOR sd=nullptr;wstring sddl=sampling_sddl(own);
    req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));
    local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    // Duplex includes READ_CONTROL by definition; READ_CONTROL is not a
    // separately supported dwOpenMode flag for CreateNamedPipeW.
    handle pipe(CreateNamedPipeW(sampling_pipe_name(s).c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));
    req(good(pipe.h));sampling_acl(pipe.h,own);return pipe;
}
// Explicit normal actor environment, never inherited. ProgramFiles is from
// independently pinned system drive; required by the existing fixed W2 query.
static std::vector<wchar_t> sampling_environment(const fixed_scope& s){
    req(s.valid());const wstring win=s.drive+L"\\Windows";
    const std::vector<wstring> entries={L"PATH="+win+L"\\System32",L"ProgramFiles="+s.drive+L"\\Program Files",
        L"SystemDrive="+s.drive,L"SystemRoot="+win,L"TEMP="+sampling_temp(s),L"TMP="+sampling_temp(s),L"windir="+win};
    std::vector<wchar_t> env;for(const auto& item:entries){env.insert(env.end(),item.begin(),item.end());env.push_back(0);}env.push_back(0);return env;
}
// No arbitrary image or caller command. Process is always ordinary same-user
// current token, never elevated, and actor contains sampling code only.
static BOOL create_normal_sampling_actor(const prepared_bundle& p,const identity& own,HANDLE self_handle,PROCESS_INFORMATION& pi){
    const auto& s=p.pins();req(role(own,s.bootstrap(),s.bootstrap_sha,false));exact_role_process(self_handle,own);p.verify();memory_margin();
    const wstring image=s.controller(),directory=s.directory();
    wstring command=L"\""+image+L"\" --normal-sampling "+s.run+L" "+s.manifest_sha+L" "+s.controller_sha+L" "+s.bootstrap_sha+L" "+
        std::to_wstring(own.pid)+L" "+std::to_wstring(own.birth)+L" "+std::to_wstring(own.session)+L" "+own.user;
    auto env=sampling_environment(s);std::vector<wchar_t> cmd(command.begin(),command.end());cmd.push_back(0);
    STARTUPINFOW si{};si.cb=sizeof(si);pi=PROCESS_INFORMATION{};
    return CreateProcessW(image.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,env.data(),directory.c_str(),&si,&pi);
}
static identity actor_pin(HANDLE process,const fixed_scope& s,const identity& own,DWORD expected_pid){
    identity actor=own;actor.pid=GetProcessId(process);req(expected_pid>0&&actor.pid==expected_pid&&actor.pid!=own.pid);
    actor.birth=process_birth(process,actor.pid);actor.path=s.controller();actor.sha=s.controller_sha;
    req(actor.birth>=own.birth&&role(actor,s.controller(),s.controller_sha,false));exact_role_process(process,actor);return actor;
}
#endif
// QPC is the same monotonic clock family used by the actor Stopwatch.
// Floor transfer start/end pin, ceil transfer finish/action observation;
// avoid optimistic GetTickCount64 resolution and arithmetic overflow.
struct sampling_time {uint64_t floor_ms,ceil_ms;};
static sampling_time sampling_now(){
    LARGE_INTEGER q{},frequency{};req(QueryPerformanceFrequency(&frequency)&&frequency.QuadPart>0&&QueryPerformanceCounter(&q)&&q.QuadPart>=0);
    uint64_t f=static_cast<uint64_t>(frequency.QuadPart),t=static_cast<uint64_t>(q.QuadPart);
    req(f<=UINT64_MAX/1000&&t/f<=UINT64_MAX/1000);
    uint64_t whole=(t/f)*1000,fraction=(t%f)*1000;
    req(whole<=UINT64_MAX-fraction/f);uint64_t floor=whole+fraction/f;
    req(fraction%f==0||floor<UINT64_MAX);return sampling_time{floor,floor+(fraction%f?1u:0u)};
}
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static bool sampling_within(uint64_t start){const uint64_t now=sampling_now().ceil_ms;return now>=start&&now-start<5000;}
class sampling_server {
    const prepared_bundle& bundle;const identity own,actor;const HANDLE self_handle,actor_handle;handle& server;
    w3b_sampling_protocol::parent_protocol protocol;
    ULONGLONG born=GetTickCount64(),transfer_end=0;
    void check(){
        req(good(server.h)&&GetTickCount64()-born<240000);
        bundle.verify();exact_role_process(self_handle,own);exact_role_process(actor_handle,actor);
        ULONG pid=0;DWORD flags=0,max_instances=0,mode=0;
        req(GetNamedPipeClientProcessId(server.h,&pid)&&pid==actor.pid&&GetNamedPipeInfo(server.h,&flags,nullptr,nullptr,&max_instances)&&
            (flags&(PIPE_SERVER_END|PIPE_TYPE_MESSAGE))==(PIPE_SERVER_END|PIPE_TYPE_MESSAGE)&&max_instances==1&&
            GetNamedPipeHandleStateW(server.h,&mode,nullptr,nullptr,nullptr,nullptr,0)&&(mode&(PIPE_READMODE_MESSAGE|PIPE_NOWAIT))==(PIPE_READMODE_MESSAGE|PIPE_NOWAIT));
        sampling_acl(server.h,own);bundle.verify();exact_role_process(self_handle,own);exact_role_process(actor_handle,actor);
        req(GetNamedPipeClientProcessId(server.h,&pid)&&pid==actor.pid);
    }
    void empty(){DWORD n=0,a=0,l=0;req(PeekNamedPipe(server.h,nullptr,0,&n,&a,&l)&&n==0&&a==0&&l==0);check();}
    std::string transfer(const std::string& request,uint64_t& elapsed){
        elapsed=0;const uint64_t start=sampling_now().floor_ms;
        check();empty();req(w3b_sampling_protocol::ascii_frame(request)&&sampling_within(start));
        DWORD sent=0;req(WriteFile(server.h,request.data(),static_cast<DWORD>(request.size()),&sent,nullptr)&&sent==request.size());
        check();std::array<char,512> b{};DWORD n=0;
        for(;;){check();req(sampling_within(start));if(ReadFile(server.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;
            req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}
        req(n>0&&n<=512);check();effective_role(server.h,actor);check();empty();
        const auto finish=sampling_now();transfer_end=finish.floor_ms;req(transfer_end>=start);elapsed=finish.ceil_ms-start;req(elapsed<5000);return std::string(b.data(),n);
    }
public:
    sampling_server(const prepared_bundle& p,const identity& normal,const identity& medium_actor,HANDLE retained_self,HANDLE retained,handle& pipe):
        bundle(p),own(normal),actor(medium_actor),self_handle(retained_self),actor_handle(retained),server(pipe),protocol(p.pins(),normal,medium_actor,nonce()){}
    void establish(){
        const ULONGLONG start=GetTickCount64();for(;;){bundle.verify();exact_role_process(actor_handle,actor);req(GetTickCount64()-start<5000);
            if(ConnectNamedPipe(server.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}
        check();std::string frame;uint64_t elapsed=0;req(protocol.challenge_frame(frame));auto reply=transfer(frame,elapsed);req(protocol.accept_ready(reply,elapsed));
    }
    void pre(){std::string frame;uint64_t elapsed=0;req(protocol.get_pre(frame));auto reply=transfer(frame,elapsed);req(protocol.accept_pre(reply,elapsed,transfer_end));}
    void post_uac(){std::string frame;uint64_t elapsed=0;req(protocol.get_post_uac(frame));auto reply=transfer(frame,elapsed);req(protocol.accept_post_uac(reply,elapsed,transfer_end));}
    void require_action_window(unsigned request){req(protocol.consume_action_window(request,sampling_now().ceil_ms));}
    void post_shim(){std::string frame;uint64_t elapsed=0;req(protocol.get_post_shim(frame));auto reply=transfer(frame,elapsed);req(protocol.accept_post_shim(reply,elapsed,transfer_end));}
    void stop(){
        std::string frame;uint64_t elapsed=0;req(protocol.stop_frame(frame));auto reply=transfer(frame,elapsed);req(protocol.accept_final(reply,elapsed)&&protocol.matched_shape());
        w3b_sampling_protocol::sample final{};uint64_t samples=0;req(protocol.final_observation(final,samples)&&samples>=3&&!protocol.authorizes_dispatch());
        // Final actor reply is observation only. Actor stays live until parent
        // closes connection; no extra ACK, no child or dispatch authorization.
        empty();check();
    }
};
#endif
static bool exact_close(handle& h){
    if(!good(h.h))return false;HANDLE original=h.h;h.h=INVALID_HANDLE_VALUE;return CloseHandle(original)!=0;
}
#ifndef AIOS_W3B_NO_LEGACY_ENTRY
static int run_native_parent(prepared_bundle& p){
    auto scope=p.pins();handle self=open_self_process();auto own=self_pin(scope,false,self.h);std::array<wchar_t,64> opt{};DWORD n=GetEnvironmentVariableW(L"AIOS_GOVERNOR_W3B_NATIVE_PREPARE",opt.data(),static_cast<DWORD>(opt.size()));req(n==32&&wstring(opt.data(),n)==scope.run);
    // Source-only prepared canary; no native inference or elevated sensor.
    memory_margin();p.verify();handle sampling_pipe=new_sampling_server(scope,own);
    handle actor_process,actor_thread,shim_process;identity actor{},shim{};
    bool actor_pinned=false,shim_pinned=false,actor_waited=false,shim_waited=false;
    int actor_result=generic_hold,shim_result=generic_hold;
    try{
        PROCESS_INFORMATION pi{};BOOL launched=create_normal_sampling_actor(p,own,self.h,pi);
        actor_process=handle(pi.hProcess);actor_thread=handle(pi.hThread);
        req(launched&&good(actor_process.h)&&good(actor_thread.h)&&pi.dwProcessId>0&&pi.dwThreadId>0);
        actor=actor_pin(actor_process.h,scope,own,pi.dwProcessId);actor_pinned=true;
        req(exact_close(actor_thread));sampling_server samples(p,own,actor,self.h,actor_process.h,sampling_pipe);
        samples.establish();samples.pre();memory_margin();p.verify();
        wstring params=L"native-prepare-only "+scope.run+L" "+scope.manifest_sha+L" "+scope.bootstrap_sha+L" "+std::to_wstring(own.pid)+L" "+std::to_wstring(own.birth)+L" "+std::to_wstring(own.session)+L" "+own.user;
        SHELLEXECUTEINFOW se{};se.cbSize=sizeof(se);se.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;se.lpVerb=L"runas";auto image=scope.bootstrap(),directory=scope.directory();se.lpFile=image.c_str();se.lpParameters=params.c_str();se.lpDirectory=directory.c_str();se.nShow=SW_HIDE;
        samples.require_action_window(1);BOOL elevated=ShellExecuteExW(&se);shim_process=handle(se.hProcess);
        req(elevated&&good(shim_process.h));shim=peer_pin(shim_process.h,scope,own,true);shim_pinned=true;
        // Exact fresh medium sample immediately before sending authenticated
        // consent; high shim never calls a GPU sensor.
        prepare_pipe exchange(scope,own,shim,self.h,shim_process.h,false);
        exchange.exchange([&](){samples.post_uac();memory_margin();p.verify();},[&](){samples.require_action_window(2);});
        shim_result=retained_exit_once(shim_process.h,&shim,shim_waited);req(shim_result==intentional_hold);req(exact_close(shim_process));
        p.verify();memory_margin();samples.post_shim();samples.stop();
        req(exact_close(sampling_pipe));actor_result=retained_exit_once(actor_process.h,&actor,actor_waited);
        req(actor_result==intentional_hold);req(exact_close(actor_process));
        req(!WaitNamedPipeW(sampling_pipe_name(scope).c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        req(!WaitNamedPipeW((L"\\\\.\\pipe\\aios-w3b-native-prepare-"+scope.run).c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        p.verify();memory_margin();return intentional_hold;
    }catch(...){
        // No kill, no retry, no implicit stage/service/account action. Closing
        // pipe allows fixed actor to stop; any unconfirmed owned process is HOLD.
        bool handle_failure=false;
        if(good(sampling_pipe.h)&&!exact_close(sampling_pipe))handle_failure=true;
        if(good(actor_thread.h)&&!exact_close(actor_thread))handle_failure=true;
        if(good(shim_process.h)&&!shim_waited)shim_result=retained_exit_once(shim_process.h,shim_pinned?&shim:nullptr,shim_waited);
        if(good(actor_process.h)&&!actor_waited)actor_result=retained_exit_once(actor_process.h,actor_pinned?&actor:nullptr,actor_waited);
        if(good(shim_process.h)&&!exact_close(shim_process))handle_failure=true;
        if(good(actor_process.h)&&!exact_close(actor_process))handle_failure=true;
        if(handle_failure)return unresolved_process_hold;
        if(shim_result==unresolved_process_hold||actor_result==unresolved_process_hold)return unresolved_process_hold;
        if(shim_result==exited_identity_unverified_hold||actor_result==exited_identity_unverified_hold)return exited_identity_unverified_hold;
        if(shim_result==unexpected_exit_hold||actor_result==unexpected_exit_hold)return unexpected_exit_hold;
        return generic_hold; // exact later exit cannot upgrade failed protocol/cleanup
    }
}
static int run_native_shim(prepared_bundle& p,const wchar_t* pidText,const wchar_t* birthText,const wchar_t* sessionText,const wchar_t* user){
    auto scope=p.pins();handle self=open_self_process();auto own=self_pin(scope,true,self.h);uint64_t pid=number(pidText),birth=number(birthText),session=number(sessionText);
    req(pid<=UINT32_MAX&&session<=UINT32_MAX&&session==own.session&&user&&own.user==user);
    handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,static_cast<DWORD>(pid)));auto parent=peer_pin(process.h,scope,own,false);req(parent.pid==pid&&parent.birth==birth);
    // High shim performs only bounded direct memory readback and consent.
    memory_margin();p.verify();prepare_pipe exchange(scope,own,parent,self.h,process.h,true);exchange.exchange();p.verify();memory_margin();return 46;
}
#endif
}
