// Actual fixed normal-parent consent and future child-pin handoff. No launch
// authority: preparation calls only consent; launch/resume remains unreachable.
#pragma once
namespace startup_native {
static uint64_t canonical_u64(const wchar_t* text){uint64_t n=0;req(text&&canonical_number(text,n));return n;}
static std::string challenge(){std::array<unsigned char,32> bytes{};req(BCryptGenRandom(nullptr,bytes.data(),static_cast<ULONG>(bytes.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0);std::string out;const char* h="0123456789abcdef";for(auto b:bytes){out.push_back(h[b>>4]);out.push_back(h[b&15]);}return out;}
class parent_consent {
    fixed_scope scope;identity parent,shim;handle parent_handle,pipe;std::string nonce;bool attempted=false,consented=false,child_sent=false;
    ULONGLONG deadline=0;
    void check_peer(){exact_role_process(GetCurrentProcess(),shim);exact_role_process(parent_handle.h,parent);ULONG actual=0;req(GetNamedPipeClientProcessId(pipe.h,&actual)&&actual==parent.pid);}
    std::string suffix()const{std::string out;req(consent_suffix(scope,shim,parent,nonce,out));return out;}
    void write(const std::string &text){check_peer();DWORD sent=0;req(GetTickCount64()<deadline&&text.size()<=512&&WriteFile(pipe.h,text.data(),static_cast<DWORD>(text.size()),&sent,nullptr)&&sent==text.size());check_peer();}
    void read(const std::string &expected){std::array<char,512> b{};DWORD n=0;for(;;){check_peer();req(GetTickCount64()<deadline);if(ReadFile(pipe.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n==expected.size()&&std::string(b.data(),n)==expected);effective_role(pipe.h,parent);check_peer();}
    void empty(){DWORD n=0,a=0,l=0;req(PeekNamedPipe(pipe.h,nullptr,0,&n,&a,&l)&&n==0&&a==0&&l==0);check_peer();}
public:
    parent_consent(const fixed_scope& s,DWORD pid,uint64_t birth,DWORD session,const wstring& user):scope(s),parent_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid)){
        req(scope.valid()&&good(parent_handle.h)&&sid(user)&&pid&&birth&&session);parent.pid=pid;parent.birth=birth;parent.session=session;parent.user=user;parent.path=s.controller();parent.sha=s.controller_sha;parent.limited=true;parent.integrity=8192;
        shim.pid=GetCurrentProcessId();shim.birth=process_birth(GetCurrentProcess(),shim.pid);shim.session=session;shim.user=user;shim.path=s.bootstrap();shim.sha=s.bootstrap_sha;shim.elevated=true;shim.admin_enabled=true;shim.integrity=12288;
        req(parent.pid!=shim.pid);exact_role_process(parent_handle.h,parent);exact_role_process(GetCurrentProcess(),shim);
        PSECURITY_DESCRIPTOR sd=nullptr;wstring sddl=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+user+L")";req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        pipe=handle(CreateNamedPipeW((L"\\\\.\\pipe\\aios-w3b-startup-"+s.run).c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe.h));
    }
    void require_consent(){req(!attempted&&!consented);attempted=true;nonce=challenge();deadline=GetTickCount64()+15000;for(;;){req(GetTickCount64()<deadline);if(ConnectNamedPipe(pipe.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}check_peer();write("W3B-STARTUP-CHALLENGE"+suffix()+"\n");read("W3B-STARTUP-CONSENT"+suffix()+"\n");empty();consented=true;}
    // Future call only after a protected durable ownership record and exact
    // kernel Job membership. Parent must independently retain/verify child.
    void offer_owned_child(HANDLE owned_job,HANDLE child_handle,const identity& child,const startup_ownership& ownership){
        const std::string durable_pin_sha=ownership.verify_child(child,child_handle,owned_job);
        req(consented&&!child_sent&&role(child,scope.controller(),scope.controller_sha,true)&&child.parent_pid==shim.pid&&child.user==shim.user&&child.session==shim.session&&durable_pin_sha.size()==64);for(char c:durable_pin_sha)req((c>='0'&&c<='9')||(c>='a'&&c<='f'));
        exact_role_process(child_handle,child);exact_child_parent(child_handle,child,shim);BOOL in_job=FALSE;req(IsProcessInJob(child_handle,owned_job,&in_job)&&in_job);child_sent=true;deadline=GetTickCount64()+15000;
        const std::string pin=" "+std::to_string(child.pid)+" "+std::to_string(child.birth)+" "+durable_pin_sha;write("W3B-STARTUP-CHILD"+suffix()+pin+"\n");read("W3B-STARTUP-CHILD-ACK"+suffix()+pin+"\n");empty();exact_role_process(child_handle,child);req(IsProcessInJob(child_handle,owned_job,&in_job)&&in_job&&ownership.verify_child(child,child_handle,owned_job)==durable_pin_sha);
    }
};
}
