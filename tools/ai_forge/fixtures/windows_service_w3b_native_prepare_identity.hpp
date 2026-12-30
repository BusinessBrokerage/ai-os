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
    std::array<wchar_t,4096> path{};DWORD n=static_cast<DWORD>(path.size());req(QueryFullProcessImageNameW(h,0,path.data(),&n)&&n>0&&n<path.size()&&same_path(wstring(path.data(),n),p.path));
    HANDLE raw=nullptr;req(OpenProcessToken(h,TOKEN_QUERY,&raw));handle token(raw);role_token(token.h,p,false);req(process_birth(h,p.pid)==p.birth);
}
[[noreturn]] static void fatal_thread_state(){TerminateProcess(GetCurrentProcess(),47);std::abort();}
static void effective_role(HANDLE pipe,const identity& peer){
    no_thread_token();if(!ImpersonateNamedPipeClient(pipe)){try{no_thread_token();}catch(...){fatal_thread_state();}req(false);}
    try{HANDLE raw=nullptr;req(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&raw));handle token(raw);role_token(token.h,peer,true);}
    catch(...){if(!RevertToSelf())fatal_thread_state();try{no_thread_token();}catch(...){fatal_thread_state();}throw;}
    if(!RevertToSelf())fatal_thread_state();try{no_thread_token();}catch(...){fatal_thread_state();}
}
}
