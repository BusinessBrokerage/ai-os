// Disposable local first-instance pipe regression; no client or fixture launch.
#define wmain aios_uninvoked_observation_candidate_entry
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
int main(){using namespace startup_native;try{
    auto self=open_self_process();HANDLE raw=nullptr;req(OpenProcessToken(self.h,TOKEN_QUERY,&raw));handle token(raw);
    // CI on a default/full token cannot prove the target filtered-medium role.
    if(scalar(token.h,TokenElevationType)!=TokenElevationTypeLimited||scalar(token.h,TokenElevation)!=0)return 77;
    identity own{};own.pid=GetCurrentProcessId();own.birth=process_birth(self.h,own.pid);DWORD session=0;
    req(ProcessIdToSessionId(own.pid,&session)&&session>0);own.session=session;own.limited=true;own.integrity=8192;
    auto user=token_blob(token.h,TokenUser);req(user.size()>=sizeof(TOKEN_USER));own.user=sid_text(bound_sid(user,reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid));role_token(token.h,own,false);no_thread_token();
    const auto fresh_scope=[](){fixed_scope s{};auto random=nonce();s.run=wstring(random.begin(),random.begin()+32);return s;};
    const auto absent=[](const wstring& name){return !WaitNamedPipeW(name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND;};
    auto old_scope=fresh_scope();auto old_name=sampling_pipe_name(old_scope);req(absent(old_name));
    PSECURITY_DESCRIPTOR sd=nullptr;auto literal=sampling_sddl(own);req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&sd,nullptr));
    local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    // Original invalid flag must be rejected; if unexpectedly accepted, RAII closes it.
    handle old(CreateNamedPipeW(old_name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE|READ_CONTROL,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));
    const DWORD old_error=GetLastError();if(good(old.h)||old_error!=ERROR_INVALID_PARAMETER)return 1;
    req(absent(old_name));auto s=fresh_scope();auto name=sampling_pipe_name(s);req(name!=old_name&&absent(name));
    // Actual production helper, including exact DACL/owner readback.
    auto pipe=new_sampling_server(s,own);DWORD flags=0,max_instances=0,mode=0;
    req(GetNamedPipeInfo(pipe.h,&flags,nullptr,nullptr,&max_instances)&&(flags&(PIPE_SERVER_END|PIPE_TYPE_MESSAGE))==(PIPE_SERVER_END|PIPE_TYPE_MESSAGE)&&max_instances==1);
    req(GetNamedPipeHandleStateW(pipe.h,&mode,nullptr,nullptr,nullptr,nullptr,0)&&(mode&(PIPE_READMODE_MESSAGE|PIPE_NOWAIT))==(PIPE_READMODE_MESSAGE|PIPE_NOWAIT));
    sampling_acl(pipe.h,own);req(exact_close(pipe));req(absent(name));return 0;
}catch(...){return 2;}}
