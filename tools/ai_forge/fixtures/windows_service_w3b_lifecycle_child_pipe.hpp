// Source-only, uncalled fourth-child channel. Include after reviewed native
// pin/role/timing primitives and OBS8's role-agnostic endpoint helper. It
// creates no process, account, service, stage, resource claim or dispatch.
#pragma once
#include "windows_service_w3b_lifecycle_role_contract.hpp"
namespace w3b_lifecycle_native {
using namespace startup_native;
namespace shape=w3b_lifecycle_shape;
// Distinct fixed protected namespace; OBS8 bundles are not accepted here.
class ArtifactLease {
    const shape::Scope scope_;std::vector<pin> ancestors_;pin manifest_,actor_,controller_,fixture_,bootstrap_,temp_;
    static shape::Scope checked(shape::Scope s){req(s.valid()&&s.drive==system_drive());return s;}
    std::wstring temp_path()const{return scope_.drive+L"\\Program Files\\AIOSGovernorW3BLifecycleTemp-"+scope_.run;}
    static std::vector<pin> roots(const shape::Scope&s){std::vector<pin> r;r.emplace_back(s.drive+L"\\",true,false,false);r.emplace_back(s.drive+L"\\Program Files",true,false,true);r.emplace_back(s.root(),true,true,false);return r;}
    std::wstring expected_manifest()const{return scope_.purpose+L"\nrun "+scope_.run+L"\nstage_control_sha256 "+scope_.actor_sha+L"\nlifecycle_control_sha256 "+scope_.controller_sha+L"\nfixture_sha256 "+scope_.fixture_sha+L"\nbootstrap_sha256 "+scope_.bootstrap_sha+L"\n";}
public:
    explicit ArtifactLease(shape::Scope s):scope_(checked(std::move(s))),ancestors_(roots(scope_)),manifest_(scope_.root()+L"\\approved-run.txt",false,true,false),actor_(scope_.actor(),false,true,false),controller_(scope_.controller(),false,true,false),fixture_(scope_.root()+L"\\fixture.exe",false,true,false),bootstrap_(scope_.bootstrap(),false,true,false),temp_(temp_path(),true,true,false){verify();}
    const shape::Scope& pins()const{return scope_;}
    // Runtime bootstrap self-check is separate from the independent artifact
    // observer; a protected directory/hash alone does not identify this image.
    void verify_bootstrap_self()const{
        verify();std::array<wchar_t,4096> image{};DWORD n=GetModuleFileNameW(nullptr,image.data(),static_cast<DWORD>(image.size()));
        req(n>0&&n<image.size()&&std::wstring(image.data(),n)==scope_.bootstrap());verify();
    }
    void verify()const{
        for(const auto&a:ancestors_)a.verify();manifest_.verify();actor_.verify();controller_.verify();fixture_.verify();bootstrap_.verify();temp_.verify();
        exact_inventory(scope_.root(),{L"approved-run.txt",L"stage-control.exe",L"lifecycle-control.exe",L"fixture.exe",L"startup-bootstrap.exe"});exact_inventory(temp_path(),{});
        req(digest(manifest_.lease.h,512)==scope_.manifest_sha&&ascii_manifest(manifest_.lease.h)==expected_manifest()&&digest(actor_.lease.h,64u*1024u*1024u)==scope_.actor_sha&&digest(controller_.lease.h,64u*1024u*1024u)==scope_.controller_sha&&digest(fixture_.lease.h,4u*1024u*1024u)==scope_.fixture_sha&&digest(bootstrap_.lease.h,4u*1024u*1024u)==scope_.bootstrap_sha);
        for(const auto&a:ancestors_)a.verify();manifest_.verify();actor_.verify();controller_.verify();fixture_.verify();bootstrap_.verify();temp_.verify();
    }
};
// Owned server for one exact child. The caller must supply independently
// retained original process handles and a reviewed scoped child launch.
class ChildPipe {
    const ArtifactLease&bundle_;const shape::Pins pins_;const std::array<HANDLE,4> handles_;const HANDLE child_job_;handle pipe_;
    const uint64_t born_,handoff_;uint64_t last_;bool connected_=false,failed_=false,awaiting_=false;
    shape::Request pending_{};uint64_t request_start_=0,request_received_=0;
    const std::wstring sddl_=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)";
    std::wstring name()const{return L"\\\\.\\pipe\\aios-w3b-lifecycle-child-"+bundle_.pins().run;}
    uint64_t clock(){const auto n=sampling_now().ceil_ms;req(!failed_&&n>=last_&&n>=born_&&n-born_<240000);last_=n;return n;}
    void deadline(uint64_t start,uint64_t limit){auto n=clock();req(n>=start&&n-start<limit);}
    void roles()const{
        req(shape::valid(bundle_.pins(),pins_)&&GetCurrentProcessId()==pins_.high.pid);
        std::set<HANDLE> unique(handles_.begin(),handles_.end());req(unique.size()==4);
        const identity* roles[]={&pins_.parent,&pins_.actor,&pins_.high,&pins_.child};
        for(size_t i=0;i<4;i++){req(good(handles_[i]));exact_role_process(handles_[i],*roles[i]);}
        BOOL in_job=FALSE;req(good(child_job_)&&IsProcessInJob(handles_[3],child_job_,&in_job)&&in_job);bundle_.verify();
    }
    // Parent PID is immutable for a retained live process. Independently
    // capture the actor/child relationship once, bracketed by full role pins.
    void verify_parent_relationships(){
        roles();handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));req(good(snapshot.h));
        PROCESSENTRY32W row{};row.dwSize=sizeof(row);req(Process32FirstW(snapshot.h,&row));unsigned count=0;bool actor=false,child=false;
        do{req(++count<=65536);deadline(handoff_,15000);if(row.th32ProcessID==pins_.actor.pid){req(!actor&&row.th32ParentProcessID==pins_.parent.pid);actor=true;}if(row.th32ProcessID==pins_.child.pid){req(!child&&row.th32ParentProcessID==pins_.high.pid);child=true;}}while(Process32NextW(snapshot.h,&row));
        req(GetLastError()==ERROR_NO_MORE_FILES&&actor&&child&&exact_close(snapshot));roles();deadline(handoff_,15000);
    }
    void acl()const{
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
        req(GetSecurityInfo(pipe_.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;
        req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==2&&GetSecurityDescriptorControl(sd,&control,&revision)&&(control&SE_DACL_PROTECTED));
        PSECURITY_DESCRIPTOR desired=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_.c_str(),SDDL_REVISION_1,&desired,nullptr));local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
        BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==2);
        for(DWORD i=0;i<2;i++){void*a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b));const auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa&&bb&&aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
    }
    void peer(){roles();obs8_native::endpoint(pipe_.h,pins_.child.pid,true);acl();roles();obs8_native::endpoint(pipe_.h,pins_.child.pid,true);clock();}
    void empty(){DWORD read=0,available=0,left=0;req(PeekNamedPipe(pipe_.h,nullptr,0,&read,&available,&left)&&!read&&!available&&!left);}
    void reject()noexcept{failed_=true;}
public:
    ChildPipe(const ArtifactLease&bundle,shape::Pins p,std::array<HANDLE,4> handles,HANDLE child_job,uint64_t born,uint64_t handoff):bundle_(bundle),pins_(std::move(p)),handles_(handles),child_job_(child_job),born_(born),handoff_(handoff),last_(handoff){
        req(handoff>=born&&handoff-born<240000);verify_parent_relationships();deadline(handoff_,15000);const auto pipeName=name();req(!WaitNamedPipeW(pipeName.c_str(),1)&&GetLastError()==ERROR_FILE_NOT_FOUND);
        PSECURITY_DESCRIPTOR sd=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_.c_str(),SDDL_REVISION_1,&sd,nullptr));local_ptr free_sd{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        pipe_=handle(CreateNamedPipeW(pipeName.c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));req(good(pipe_.h));acl();deadline(handoff_,15000);
    }
    // Native connection only. No process creation/launch/resume or pipe retry.
    void connect(){try{req(!connected_&&!failed_);for(;;){roles();deadline(handoff_,15000);if(ConnectNamedPipe(pipe_.h,nullptr))break;DWORD error=GetLastError();if(error==ERROR_PIPE_CONNECTED)break;req(error==ERROR_PIPE_LISTENING);Sleep(10);}connected_=true;peer();deadline(handoff_,15000);}catch(...){reject();throw;}}
    // One exact canonical message; caller must advance shape and validated
    // observation state before acknowledging. No arbitrary command handling.
    shape::Request receive(){try{req(connected_&&!failed_&&!awaiting_);request_start_=sampling_now().floor_ms;std::array<char,512> b{};DWORD n=0;
        for(;;){peer();deadline(request_start_,5000);if(ReadFile(pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}
        req(n>0&&n<=b.size());peer();effective_role(pipe_.h,pins_.child);no_thread_token();peer();empty();deadline(request_start_,5000);
        req(shape::decode(bundle_.pins(),pins_,std::string(b.data(),n),pending_));request_received_=clock();deadline(request_start_,5000);awaiting_=true;return pending_;
    }catch(...){reject();throw;}}
    void handshake_reply(shape::Schedule&accepted){try{req(awaiting_&&!failed_&&pending_.verb=="READY");peer();deadline(handoff_,15000);
        const auto ready=shape::frame(bundle_.pins(),pins_,"READY",0,pending_.nonce);req(accepted.handoff(ready,pins_,0,pending_.nonce,clock()));
        auto go=shape::frame(bundle_.pins(),pins_,"GO",0,pending_.nonce);req(accepted.handoff(go,pins_,1,pending_.nonce,clock()));DWORD n=0;req(WriteFile(pipe_.h,go.data(),static_cast<DWORD>(go.size()),&n,nullptr)&&n==go.size());peer();deadline(handoff_,15000);awaiting_=false;
    }catch(...){reject();throw;}}
    void handshake_ack(shape::Schedule&accepted){try{req(awaiting_&&!failed_&&pending_.verb=="ACK");peer();deadline(handoff_,15000);auto ack=shape::frame(bundle_.pins(),pins_,"ACK",0,pending_.nonce);req(accepted.handoff(ack,pins_,2,pending_.nonce,clock()));awaiting_=false;
    }catch(...){reject();throw;}}
    uint64_t request_received()const{return awaiting_?request_received_:0;}
private:
    // No callable response bridge yet. Only the future concrete lifecycle
    // high observer may bind this exact pending request to its authenticated
    // stage session and native RAM-only observation; not a synthetic callback.
    friend class LifecycleHighObserver;
    friend class SuspendedChildStartupDraft;
    // Called only while exact child is still suspended: no peer endpoint can
    // be authenticated yet. Recheck retained server ACL/roles and old window.
    void require_before_resume(){req(good(pipe_.h)&&!connected_&&!failed_&&!awaiting_);roles();acl();deadline(handoff_,15000);}
    // Fixed response bytes only. The caller's actual native OBS session must
    // independently establish original freshness and direct RAM; this channel
    // is not an observer or admission authority. No response is a GO to mutate.
    void result(const shape::Schedule&accepted){try{req(awaiting_&&!failed_&&!accepted.failed());peer();empty();deadline(request_start_,5000);
        const auto now=clock();const auto remaining=accepted.remaining_for(bundle_.pins(),pins_,pending_,now);auto text=shape::response(bundle_.pins(),pins_,pending_,remaining);req(!text.empty());DWORD n=0;
        req(WriteFile(pipe_.h,text.data(),static_cast<DWORD>(text.size()),&n,nullptr)&&n==text.size());peer();deadline(request_start_,5000);req(accepted.remaining_for(bundle_.pins(),pins_,pending_,clock())>0);awaiting_=false;
    }catch(...){reject();throw;}}
public:
    // No implicit approval on close; future owner must independently verify
    // exact child exit, protected archive and all remaining process/pipe facts.
    void close(){req(good(pipe_.h)&&(!awaiting_||failed_));req(exact_close(pipe_));connected_=false;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_native
