// Source-only inert egress candidate. Separate fixed two-role entry; do not
// compile/stage/run without review. No provider, network, account or service.
#define AIOS_W3B_NO_LEGACY_ENTRY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_NO_LEGACY_ENTRY
#include "windows_service_w3b_obs8_native_transport.hpp"
#include "windows_egress_inert_transport.hpp"
namespace inert_egress_native {
inline bool role_mode(int argc,const std::wstring& mode){return (argc==5&&mode==L"egress-inert-parent")||(argc==9&&mode==L"egress-inert-high");}
inline identity self_role(const Bundle& b,HANDLE self,bool high){
    identity p{};p.pid=GetCurrentProcessId();req(good(self)&&GetProcessId(self)==p.pid);p.birth=process_birth(self,p.pid);
    DWORD actual_session=0;req(ProcessIdToSessionId(p.pid,&actual_session)&&actual_session>0);p.session=actual_session;
    HANDLE raw_token=nullptr;req(OpenProcessToken(self,TOKEN_QUERY,&raw_token));handle token(raw_token);auto bytes=token_blob(token.h,TokenUser);req(bytes.size()>=sizeof(TOKEN_USER));
    p.user=sid_text(bound_sid(bytes,reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid));p.path=b.image;p.sha=b.bootstrap_sha;
    p.elevated=high;p.limited=!high;p.admin_enabled=high;p.integrity=high?12288u:8192u;
    req(w3b_startup::role(p,b.image,b.bootstrap_sha,high));exact_role_process(self,p);return p;
}
inline identity expected_peer(const Bundle& b,const identity& own,DWORD pid,U birth,bool high){
    identity p=own;p.pid=pid;p.birth=birth;p.elevated=high;p.limited=!high;p.admin_enabled=high;p.integrity=high?12288u:8192u;
    req(p.pid!=own.pid&&w3b_startup::role(p,b.image,b.bootstrap_sha,high));return p;
}
inline void require_parent_optin(const Bundle& b){
    std::array<wchar_t,64> opt{};DWORD n=GetEnvironmentVariableW(L"AIOS_GOVERNOR_EGRESS_INERT",opt.data(),static_cast<DWORD>(opt.size()));req(n==32&&wstring(opt.data(),n)==b.run);
}
inline wstring high_params(const Bundle& b,const identity& p){
    req(w3b_startup::role(p,b.image,b.bootstrap_sha,false));
    return L"egress-inert-high "+b.run+L" "+b.manifest_sha+L" "+b.bootstrap_sha+L" "+std::to_wstring(p.pid)+L" "+std::to_wstring(p.birth)+L" "+std::to_wstring(p.session)+L" "+p.user;
}
inline int run_high(Bundle& b,const wchar_t* parentPid,const wchar_t* parentBirth,const wchar_t* parentSession,const wchar_t* parentSid){
    b.verify();const auto pid=number(parentPid),birth=number(parentBirth),session=number(parentSession);req(pid<=UINT32_MAX&&session<=UINT32_MAX&&parentSid&&w3b_startup::sid(parentSid));
    handle self=open_self_process();auto own=self_role(b,self.h,true);req(own.session==session&&own.user==parentSid);
    const auto parent=expected_peer(b,own,static_cast<DWORD>(pid),birth,false);
    handle peer(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,parent.pid));req(good(peer.h));exact_role_process(peer.h,parent);
    Pair pins{b,parent,own,peer.h,self.h};pins.verify();Endpoint endpoint(pins,true);req(endpoint.exchange()==1);
    // Client has already closed but its actual medium process waits for us.
    b.verify();exact_role_process(peer.h,parent);exact_role_process(self.h,own);
    req(!WaitNamedPipeW(b.pipe_name().c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);req(exact_close(peer));req(exact_close(self));
    return intentional_hold;
}
inline void report_inert(const Bundle& b,const identity& own,const identity& high,int high_exit,U born){
    const U completed=obs8_native::ceil_now();obs8_native::within(born,completed,240000);
    req(w3b_startup::role(own,b.image,b.bootstrap_sha,false)&&w3b_startup::role(high,b.image,b.bootstrap_sha,true)&&
        own.session==high.session&&own.user==high.user&&high_exit==intentional_hold);
    const inert_egress::Scope scope{obs8_native::narrow(b.run),obs8_native::narrow(b.manifest_sha),own.pid,own.birth,high.pid,high.birth};
    const auto text=inert_egress::success_receipt(scope,static_cast<U>(high_exit),completed-born);
    HANDLE out=GetStdHandle(STD_OUTPUT_HANDLE);DWORD n=0;req(good(out)&&text.size()<=512&&WriteFile(out,text.data(),static_cast<DWORD>(text.size()),&n,nullptr)&&n==text.size());
    // If stdout blocks past the original bound an emitted line is not a pass:
    // the actual parent exit must also be exactly intentional HOLD 46.
    obs8_native::within(born,obs8_native::ceil_now(),240000);
}
inline int run_parent(Bundle& b){
    require_parent_optin(b);handle self=open_self_process();auto own=self_role(b,self.h,false);
    const U born=sampling_now().floor_ms;
    b.verify();memory_margin();req(!WaitNamedPipeW(b.pipe_name().c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
    auto params=high_params(b,own);SHELLEXECUTEINFOW se{};se.cbSize=sizeof(se);se.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;se.lpVerb=L"runas";se.lpFile=b.image.c_str();se.lpParameters=params.c_str();se.lpDirectory=b.root.c_str();se.nShow=SW_HIDE;
    handle high;identity peer{};bool pinned=false,waited=false;int result=generic_hold;
    try{
        // Sole UAC request. Future run must be separately authorized; exact
        // protected inert manifest/parent opt-in are not a real egress grant.
        b.verify();memory_margin();exact_role_process(self.h,own);BOOL raised=ShellExecuteExW(&se);high=handle(se.hProcess);req(raised&&good(high.h));
        DWORD pid=GetProcessId(high.h);req(pid&&pid!=own.pid);
        peer=expected_peer(b,own,pid,process_birth(high.h,pid),true);exact_role_process(high.h,peer);pinned=true;
        obs8_native::within(born,obs8_native::ceil_now(),240000);
        Pair pins{b,own,peer,self.h,high.h};pins.verify();Endpoint endpoint(pins,false);req(endpoint.exchange()==1);
        U before_wait=obs8_native::ceil_now();obs8_native::within(born,before_wait,240000);req(before_wait-born<=210000);
        result=retained_exit_once(high.h,&peer,waited);req(result==intentional_hold);req(exact_close(high));
        req(!WaitNamedPipeW(b.pipe_name().c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        b.verify();memory_margin();exact_role_process(self.h,own);obs8_native::within(born,obs8_native::ceil_now(),240000);req(exact_close(self));report_inert(b,own,peer,result,born);return intentional_hold;
    }catch(...){
        bool close_failed=false;
        if(good(high.h)&&!waited)result=retained_exit_once(high.h,pinned?&peer:nullptr,waited);
        if(good(high.h)&&!exact_close(high))close_failed=true;
        if(good(self.h)&&!exact_close(self))close_failed=true;
        if(close_failed||result==unresolved_process_hold)return unresolved_process_hold;
        if(result==exited_identity_unverified_hold)return exited_identity_unverified_hold;
        if(result==unexpected_exit_hold)return unexpected_exit_hold;
        return generic_hold;
    }
}
}
#ifndef AIOS_INERT_EGRESS_PURE_HARNESS
int wmain(int argc,wchar_t**argv){
    if(argc<2||!inert_egress_native::role_mode(argc,argv[1]))return 2;
    try{
        startup_native::req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=0);
        inert_egress_native::Bundle b(argv[2],argv[3],argv[4]);b.verify();
        if(argc==5)return inert_egress_native::run_parent(b);
        return inert_egress_native::run_high(b,argv[5],argv[6],argv[7],argv[8]);
    }catch(...){return startup_native::generic_hold;}
}
#endif
