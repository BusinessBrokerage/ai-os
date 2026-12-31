// Uncalled compile-only Windows inert endpoint. Include after OBS8 primitives.
// No entrypoint, no launcher, no network/credential/SCM/account operations.
#pragma once
#include "windows_egress_inert_contract.hpp"
namespace inert_egress_native {
using namespace startup_native;
using inert_egress::Text;using inert_egress::U;
struct Bundle {
    const wstring drive,run,manifest_sha,bootstrap_sha,root,image;
    std::vector<pin> ancestors;
    pin manifest,bootstrap;
    static std::vector<pin> roots(const wstring& d,const wstring& r){std::vector<pin> v;v.emplace_back(d+L"\\",true,false,false);v.emplace_back(d+L"\\Program Files",true,false,true);v.emplace_back(r,true,true,false);return v;}
    Bundle(wstring r,wstring manifest_hash,wstring image_hash):drive(system_drive()),run(std::move(r)),manifest_sha(std::move(manifest_hash)),bootstrap_sha(std::move(image_hash)),root(drive+L"\\Program Files\\AIOSGovernorEgressInert-"+run),image(root+L"\\egress-bootstrap.exe"),ancestors(checked_roots()),manifest(root+L"\\approved-run.txt",false,true,false),bootstrap(image,false,true,false){verify();}
    std::vector<pin> checked_roots()const{req(canonical_drive(drive)&&lower_hex(run,32)&&lower_hex(manifest_sha,64)&&lower_hex(bootstrap_sha,64));return roots(drive,root);}
    void verify()const{
        for(const auto& a:ancestors)a.verify();manifest.verify();bootstrap.verify();
        exact_inventory(root,{L"approved-run.txt",L"egress-bootstrap.exe"});
        std::array<wchar_t,4096> module{};DWORD n=GetModuleFileNameW(nullptr,module.data(),static_cast<DWORD>(module.size()));req(n>0&&n<module.size()&&same_path(wstring(module.data(),n),image));
        wstring ticket_text;for(const char* x=inert_egress::ticket;*x;++x)ticket_text.push_back(static_cast<wchar_t>(*x));
        const wstring expected=L"AIOS_GOVERNOR_EGRESS_INERT_V1\nrun "+run+L"\nbootstrap_sha256 "+bootstrap_sha+L"\nticket_sha256 "+ticket_text+L"\npurpose SYNTHETIC-EGRESS-INERT\n";
        req(digest(manifest.lease.h,512)==manifest_sha&&ascii_manifest(manifest.lease.h)==expected&&digest(bootstrap.lease.h,4u*1024u*1024u)==bootstrap_sha);
        for(const auto& a:ancestors)a.verify();manifest.verify();bootstrap.verify();
    }
    wstring pipe_name()const{return L"\\\\.\\pipe\\aios-egress-inert-"+run;}
};
struct Pair {
    const Bundle& b;const identity medium,high;const HANDLE medium_handle,high_handle;
    void verify()const{
        req(good(medium_handle)&&good(high_handle)&&medium_handle!=high_handle&&medium.pid!=high.pid&&medium.birth<=high.birth&&medium.session==high.session&&medium.user==high.user);
        req(w3b_startup::role(medium,b.image,b.bootstrap_sha,false)&&w3b_startup::role(high,b.image,b.bootstrap_sha,true));
        b.verify();exact_role_process(medium_handle,medium);exact_role_process(high_handle,high);memory_margin();
    }
    inert_egress::Scope wire()const{return{obs8_native::narrow(b.run),obs8_native::narrow(b.manifest_sha),medium.pid,medium.birth,high.pid,high.birth};}
};
class Endpoint {
    const Pair& p_;const bool server_;handle pipe_;const U started_;U ticket_started_=0;bool used_=false,ticket_active_=false;
    void deadline()const{const U now=obs8_native::ceil_now();obs8_native::within(started_,now,5000);if(ticket_active_)obs8_native::within(ticket_started_,now,1000);}
    void check()const{p_.verify();req(GetCurrentProcessId()==(server_?p_.high.pid:p_.medium.pid));deadline();}
    void peer()const{check();obs8_native::endpoint(pipe_.h,server_?p_.medium.pid:p_.high.pid,server_);obs8_native::high_pipe_acl_for_user(pipe_.h,p_.medium.user);check();obs8_native::endpoint(pipe_.h,server_?p_.medium.pid:p_.high.pid,server_);}
    void send(const Text& raw,bool terminal=false){peer();obs8_native::proof_empty(pipe_.h);peer();DWORD n=0;req(raw.size()>0&&raw.size()<=512&&WriteFile(pipe_.h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());if(terminal)check();else peer();}
    Text read(){std::array<char,512> raw{};DWORD n=0;for(;;){peer();if(ReadFile(pipe_.h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=512);peer();if(server_)effective_role(pipe_.h,p_.medium);peer();obs8_native::proof_empty(pipe_.h);peer();return Text(raw.data(),n);}
    void connect(){
        check();const auto name=p_.b.pipe_name();
        if(server_){
            req(!WaitNamedPipeW(name.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);PSECURITY_DESCRIPTOR sd=nullptr;
            const auto sddl=obs8_native::high_sddl_for_user(p_.medium.user);req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));
            local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
            pipe_=handle(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe_.h));obs8_native::high_pipe_acl_for_user(pipe_.h,p_.medium.user);
            for(;;){check();if(ConnectNamedPipe(pipe_.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}
        }else{
            for(;;){check();if(WaitNamedPipeW(name.c_str(),10))break;DWORD error=GetLastError();req(error==ERROR_FILE_NOT_FOUND||error==ERROR_SEM_TIMEOUT);Sleep(10);}
            pipe_=handle(CreateFileW(name.c_str(),obs8_native::high_client_access,0,nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));req(good(pipe_.h));DWORD mode=PIPE_READMODE_MESSAGE|PIPE_NOWAIT;req(SetNamedPipeHandleState(pipe_.h,&mode,nullptr,nullptr));
        }
        peer();
    }
public:
    static constexpr bool authorizes_dispatch=false,network_allowed=false,native_evidence=false;
    Endpoint(const Pair& p,bool server):p_(p),server_(server),started_(sampling_now().floor_ms){}
    // No caller exists. Future independently approved launcher must verify
    // both exact role exits and pipe absence; return alone is not proof.
    unsigned exchange(){
        req(!used_);used_=true;
        try{
            connect();auto scope=p_.wire();unsigned count=0;
            if(server_){
                auto n=nonce();ticket_started_=sampling_now().floor_ms;ticket_active_=true;inert_egress::Consume gate(scope,n,ticket_started_);send(gate.challenge());auto request=read();peer();
                auto reply=gate.consume(request,obs8_native::ceil_now());count=gate.sink_count();send(reply,true);
                // Medium closes only after full result validation and remains alive
                // while waiting for the actual high exit. No terminal ACK race.
                for(;;){check();DWORD available=0;BOOL ok=PeekNamedPipe(pipe_.h,nullptr,0,nullptr,&available,nullptr);DWORD e=GetLastError();if(!ok){req(e==ERROR_BROKEN_PIPE);break;}req(available==0);Sleep(10);}
            }else{
                auto challenge=read();auto n=inert_egress::challenge_nonce(scope,challenge);ticket_started_=sampling_now().floor_ms;ticket_active_=true;send(inert_egress::frame(scope,"EGRESS-INERT-CONSENT",n));
                req(read()==inert_egress::frame(scope,"EGRESS-INERT-RESULT",n));count=1;
                // High remains live until it independently observes client close.
            }
            check();req(exact_close(pipe_));
            // Medium verifies the original window after close without requiring
            // the high process to remain live after it learns of terminal close.
            if(server_)check();else deadline();return count;
        }catch(...){if(good(pipe_.h))exact_close(pipe_);throw;}
    }
};
}
