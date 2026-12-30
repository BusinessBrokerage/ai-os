// Actual fixed native shim/high managed child control. Included only after
// startup_native read-only pin/manifest primitives; no call site exists.
// This is not a launch authority. Outer shim/controller ownership, Job Object,
// durable cleanup and normal-parent handoff are still required.
#pragma once
namespace startup_native {
static std::vector<unsigned char> token_blob(HANDLE token,TOKEN_INFORMATION_CLASS kind){
    DWORD n=0;req(!GetTokenInformation(token,kind,nullptr,0,&n)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&n>0&&n<=65536);
    std::vector<unsigned char> data(n);DWORD used=0;req(GetTokenInformation(token,kind,data.data(),n,&used)&&used>0&&used<=n);data.resize(used);return data;
}
static DWORD scalar(HANDLE token,TOKEN_INFORMATION_CLASS kind){DWORD value=0,used=0;req(GetTokenInformation(token,kind,&value,sizeof(value),&used)&&used==sizeof(value));return value;}
static PSID bound_sid(const std::vector<unsigned char>& b,PSID sid){
    const uintptr_t base=reinterpret_cast<uintptr_t>(b.data()),pointer=reinterpret_cast<uintptr_t>(sid);
    req(pointer>=base&&pointer-base<=b.size()&&b.size()-(pointer-base)>=8);
    const auto *raw=static_cast<const unsigned char*>(sid);req(raw[1]<=SID_MAX_SUB_AUTHORITIES&&8u+4u*raw[1]<=b.size()-(pointer-base)&&IsValidSid(sid));return sid;
}
static void role_token(HANDLE token,const identity& expected,bool effective){
    const bool high=expected.elevated;req(expected.limited!=high&&expected.admin_enabled==high&&expected.integrity==(high?12288u:8192u));
    req(scalar(token,TokenType)==static_cast<DWORD>(effective?TokenImpersonation:TokenPrimary)&&scalar(token,TokenElevation)==(high?1u:0u)&&scalar(token,TokenElevationType)==static_cast<DWORD>(high?TokenElevationTypeFull:TokenElevationTypeLimited)&&scalar(token,TokenSessionId)==expected.session);
    if(effective)req(scalar(token,TokenImpersonationLevel)==static_cast<DWORD>(SecurityIdentification));
    auto user=token_blob(token,TokenUser);req(user.size()>=sizeof(TOKEN_USER));auto *nu=reinterpret_cast<const TOKEN_USER*>(user.data());req(sid_text(bound_sid(user,nu->User.Sid))==expected.user);
    auto il=token_blob(token,TokenIntegrityLevel);req(il.size()>=sizeof(TOKEN_MANDATORY_LABEL));auto *label=reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(il.data());PSID integrity=bound_sid(il,label->Label.Sid);
    req(sid_text(integrity)==(high?L"S-1-16-12288":L"S-1-16-8192"));
    auto groups=token_blob(token,TokenGroups);req(groups.size()>=offsetof(TOKEN_GROUPS,Groups));auto *g=reinterpret_cast<const TOKEN_GROUPS*>(groups.data());
    req(g->GroupCount<=(groups.size()-offsetof(TOKEN_GROUPS,Groups))/sizeof(SID_AND_ATTRIBUTES));bool admin=false;
    for(DWORD j=0;j<g->GroupCount;j++){PSID sid=bound_sid(groups,g->Groups[j].Sid);if(IsWellKnownSid(sid,WinBuiltinAdministratorsSid)){
        if((g->Groups[j].Attributes&SE_GROUP_ENABLED)&&!(g->Groups[j].Attributes&SE_GROUP_USE_FOR_DENY_ONLY)){req(!admin);admin=true;}}}
    req(admin==high);
}
static void no_thread_token(){HANDLE token=nullptr;if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)){CloseHandle(token);req(false);}req(GetLastError()==ERROR_NO_TOKEN);}
static uint64_t process_birth(HANDLE h,DWORD pid){
    FILETIME creation{},exit_time{},kernel{},user{};req(good(h)&&GetProcessId(h)==pid&&GetProcessTimes(h,&creation,&exit_time,&kernel,&user)&&WaitForSingleObject(h,0)==WAIT_TIMEOUT);
    uint64_t result=(static_cast<uint64_t>(creation.dwHighDateTime)<<32)|creation.dwLowDateTime;req(result!=0);return result;
}
static void exact_role_process(HANDLE h,const identity& p){
    no_thread_token();req(process_birth(h,p.pid)==p.birth);DWORD session=0;req(ProcessIdToSessionId(p.pid,&session)&&session==p.session);
    std::array<wchar_t,4096> path{};DWORD n=static_cast<DWORD>(path.size());req(QueryFullProcessImageNameW(h,0,path.data(),&n)&&n>0&&n<path.size()&&wstring(path.data(),n)==p.path);
    HANDLE raw=nullptr;req(OpenProcessToken(h,TOKEN_QUERY,&raw));handle token(raw);role_token(token.h,p,false);req(process_birth(h,p.pid)==p.birth);
}
[[noreturn]] static void fatal_thread_state(){TerminateProcess(GetCurrentProcess(),47);std::abort();}
static void effective_role(HANDLE pipe,const identity& peer){
    no_thread_token();if(!ImpersonateNamedPipeClient(pipe)){try{no_thread_token();}catch(...){fatal_thread_state();}req(false);}
    try{HANDLE raw=nullptr;req(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&raw));handle token(raw);role_token(token.h,peer,true);}
    catch(...){if(!RevertToSelf())fatal_thread_state();try{no_thread_token();}catch(...){fatal_thread_state();}throw;}
    if(!RevertToSelf())fatal_thread_state();try{no_thread_token();}catch(...){fatal_thread_state();}
}
static void exact_child_parent(HANDLE child_handle,const identity& child,const identity& shim){
    req(process_birth(child_handle,child.pid)==child.birth);handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));req(good(snapshot.h));
    PROCESSENTRY32W row{};row.dwSize=sizeof(row);req(Process32FirstW(snapshot.h,&row));unsigned count=0;bool found=false;
    do{req(++count<=16384);if(row.th32ProcessID==child.pid){req(!found&&row.th32ParentProcessID==shim.pid);found=true;}}while(Process32NextW(snapshot.h,&row));
    req(GetLastError()==ERROR_NO_MORE_FILES&&found&&process_birth(child_handle,child.pid)==child.birth&&process_birth(GetCurrentProcess(),shim.pid)==shim.birth);
}
class high_child_control {
    const fixed_scope scope;const identity shim,child;const HANDLE child_process;handle pipe;bool attempted=false,complete=false;
    static constexpr ULONGLONG millis=15000;
    static std::string ascii(const wstring &s){std::string value;for(wchar_t c:s){req(c>=32&&c<=126);value.push_back(static_cast<char>(c));}return value;}
    std::string frame(const char *verb)const{return std::string(verb)+" "+ascii(scope.run)+" "+ascii(scope.manifest_sha)+" "+std::to_string(shim.pid)+" "+std::to_string(shim.birth)+" "+std::to_string(child.pid)+" "+std::to_string(child.birth)+"\n";}
    void check_peer() const {exact_role_process(GetCurrentProcess(),shim);exact_role_process(child_process,child);exact_child_parent(child_process,child,shim);ULONG kernel_pid=0;req(GetNamedPipeClientProcessId(pipe.h,&kernel_pid)&&kernel_pid==child.pid);}
    void connect(ULONGLONG deadline){for(;;){if(ConnectNamedPipe(pipe.h,nullptr))return;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)return;req(error==ERROR_PIPE_LISTENING&&GetTickCount64()<deadline);Sleep(10);}}
    void read_exact(const std::string& wanted,ULONGLONG deadline){std::array<char,512> data{};DWORD read=0;for(;;){check_peer();if(ReadFile(pipe.h,data.data(),static_cast<DWORD>(data.size()),&read,nullptr))break;req(GetLastError()==ERROR_NO_DATA&&GetTickCount64()<deadline);Sleep(10);}
        req(read==wanted.size()&&std::string(data.data(),read)==wanted);check_peer();effective_role(pipe.h,child);check_peer();}
    void write_exact(const std::string& wanted){check_peer();DWORD sent=0;req(wanted.size()<=512&&WriteFile(pipe.h,wanted.data(),static_cast<DWORD>(wanted.size()),&sent,nullptr)&&sent==wanted.size());check_peer();}
public:
    high_child_control(const fixed_scope& s,const identity& self,const identity& observed,HANDLE retained_child):scope(s),shim(self),child(observed),child_process(retained_child){
        req(scope.valid()&&role(shim,scope.bootstrap(),scope.bootstrap_sha,true)&&role(child,scope.controller(),scope.controller_sha,true)&&shim.pid!=child.pid&&child.parent_pid==shim.pid&&shim.birth<=child.birth&&child.session==shim.session&&child.user==shim.user);
        exact_role_process(GetCurrentProcess(),shim);exact_role_process(child_process,child);exact_child_parent(child_process,child,shim);
        // Independent expected SID only. SY/BA full, exact client pipe
        // data+attrs+sync, no client instance-creation permission.
        wstring sddl=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+child.user+L")";
        PSECURITY_DESCRIPTOR sd=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr)!=0);local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};wstring name=L"\\\\.\\pipe\\aios-w3b-native-"+scope.run;
        pipe=handle(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe.h));
    }
    void exchange_after_owned_resume(){
        req(!attempted&&!complete);attempted=true;ULONGLONG deadline=GetTickCount64()+millis;connect(deadline);check_peer();
        read_exact(frame("W3B-NATIVE-READY"),deadline);req(GetTickCount64()<deadline);write_exact(frame("W3B-NATIVE-GO"));read_exact(frame("W3B-NATIVE-ACK"),deadline);
        DWORD read=0,available=0,left=0;req(PeekNamedPipe(pipe.h,nullptr,0,&read,&available,&left)&&read==0&&available==0&&left==0);check_peer();req(GetTickCount64()<deadline);complete=true;
    }
    bool complete_control_only()const{return complete;} // never decides admission.
};
}
