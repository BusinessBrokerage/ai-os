#pragma once
// V2 exact ordinary counterpart, REVIEW ONLY, no grant or launch.
// A borrowed ORIGINAL high actor process handle, independently retained
// by the approved deployer, is mandatory. Never open a PID from the pipe.
#define AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#pragma warning(push)
#pragma warning(disable:4505) // intentional unused server-only effective_role helper; ordinary peer never impersonates
#include "windows_service_w3b_native_prepare_identity.hpp"
#pragma warning(pop)
#include "scope_v2_artifact.hpp"

namespace scope_v2_ordinary_peer {
using namespace startup_native;
using scope_v2_artifact::ArtifactPins;
using scope_v2_authority::hex;
// Exact W3 open_self_process primitive; artifact-only include excludes the parent header.
static handle open_self_process(){DWORD pid=GetCurrentProcessId();handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));req(pid&&good(h.h)&&GetProcessId(h.h)==pid);return h;}
constexpr std::wstring_view challenge_tag=L"V2-REVIEW-CHALLENGE";
constexpr std::wstring_view response_tag=L"V2-REVIEW-PEER";
constexpr bool challenge_shape(std::wstring_view frame,std::wstring_view prefix,std::wstring_view tail){
    return !prefix.empty()&&!tail.empty()&&prefix.size()+32+tail.size()<=256
        &&frame.size()==prefix.size()+32+tail.size()
        &&frame.substr(0,prefix.size())==prefix
        &&hex(frame.substr(prefix.size(),32),32)
        &&frame.substr(prefix.size()+32)==tail;
}
constexpr auto test_prefix=L"V2-REVIEW-CHALLENGE run manifest ";
constexpr auto test_tail=L" 1 1234 2 2345\n";
static_assert(challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789abcdef 1 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 00000000000000000000000000000000 1 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789ABCDEf 1 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE other manifest 0123456789abcdef0123456789abcdef 1 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run changed 0123456789abcdef0123456789abcdef 1 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789abcdef 9 1234 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789abcdef 1 9999 2 2345\n",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789abcdef 1 1234 2 2345\nextra",test_prefix,test_tail));
static_assert(!challenge_shape(L"V2-REVIEW-CHALLENGE run manifest 0123456789abcdef0123456789abcdef 1 1234 2 2345",test_prefix,test_tail));
static_assert(!challenge_shape(L"",test_prefix,test_tail));
class OrdinaryPeer final{
    const ArtifactPins& artifacts_;
    const identity high_,ordinary_;
    const uint64_t deadline_;
    handle self_,actor_,pipe_;
    const wstring actor_root_,actor_image_;
    pin volume_,program_files_,root_,image_;
    bool attempted_=false;
    static uint64_t deadline(){
        const auto now=GetTickCount64();req(now<UINT64_MAX-15000);return now+15000;
    }
    static handle retain(HANDLE original){
        req(good(original));HANDLE duplicate=nullptr;
        req(DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&duplicate,
            PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,0)&&good(duplicate));
        return handle(duplicate); // Same kernel process object, never PID lookup.
    }
    void check(){
        req(GetTickCount64()<deadline_);
        req(high_.pid&&high_.pid!=ordinary_.pid&&ordinary_.pid==GetCurrentProcessId()
            &&high_.session&&high_.session==ordinary_.session&&sid(high_.user)
            &&high_.user==ordinary_.user&&high_.elevated&&!ordinary_.elevated
            &&same_path(high_.path,actor_image_)&&same_path(ordinary_.path,artifacts_.controller_image)
            &&hex(high_.sha,64)&&ordinary_.sha==artifacts_.hashes.controller);
        exact_role_process(self_.h,ordinary_);exact_role_process(actor_.h,high_);
        artifacts_.check_current_controller_path_and_no_job();
        volume_.verify();program_files_.verify();root_.verify();image_.verify();
        exact_inventory(actor_root_,{L"actor.exe"});
        req(digest(image_.lease.h,4u*1024u*1024u)==high_.sha);
        volume_.verify();program_files_.verify();root_.verify();image_.verify();
        exact_role_process(self_.h,ordinary_);exact_role_process(actor_.h,high_);
        req(GetTickCount64()<deadline_);
    }
    void peer(){
        check();ULONG actual=0;DWORD mode=0;
        req(GetNamedPipeServerProcessId(pipe_.h,&actual)&&actual==high_.pid
            &&GetNamedPipeHandleStateW(pipe_.h,&mode,nullptr,nullptr,nullptr,nullptr,0)
            &&(mode&(PIPE_READMODE_MESSAGE|PIPE_NOWAIT))==(PIPE_READMODE_MESSAGE|PIPE_NOWAIT));
        req(process_birth(actor_.h,high_.pid)==high_.birth&&GetTickCount64()<deadline_);
    }
public:
    // The deployer must independently authenticate the original process object
    // and both identity records; this class does not manufacture provenance.
    OrdinaryPeer(HANDLE retained_original_actor,const identity& hi,const identity& lo,const ArtifactPins& a)
      :artifacts_(a),high_(hi),ordinary_(lo),deadline_(deadline()),self_(open_self_process()),actor_(retain(retained_original_actor)),
       actor_root_(a.drive+L"\\Program Files\\AIOSScopedInertConsentActor-"+a.run),
       actor_image_(actor_root_+L"\\actor.exe"),volume_(a.drive+L"\\",true,false,false),
       program_files_(a.drive+L"\\Program Files",true,false,true),root_(actor_root_,true,true,false),
       image_(actor_image_,false,true,false){check();}
    OrdinaryPeer(const OrdinaryPeer&)=delete;OrdinaryPeer(OrdinaryPeer&&)=delete;
    // One exchange is ordinary-side review evidence ONLY; no ACK/grant/launch.
    void prove(){
        req(!attempted_);attempted_=true;
        const wstring name=L"\\\\.\\pipe\\aios-scoped-inert-consent-review-"+artifacts_.run;
        for(;;){
            check();pipe_=handle(CreateFileW(name.c_str(),0x00100183,0,nullptr,OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));
            if(good(pipe_.h))break;
            const DWORD err=GetLastError();req(err==ERROR_FILE_NOT_FOUND||err==ERROR_PIPE_BUSY);Sleep(10);
        }
        // Match native W3 client access, identification-only SQOS and mode.
        DWORD mode=PIPE_READMODE_MESSAGE|PIPE_NOWAIT;req(SetNamedPipeHandleState(pipe_.h,&mode,nullptr,nullptr));
        peer();DWORD n=0;std::array<wchar_t,256> data{};
        for(;;){peer();n=0;if(ReadFile(pipe_.h,data.data(),static_cast<DWORD>(sizeof(data)),&n,nullptr))break;
            req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}
        peer();req(n>0&&n<=sizeof(data)&&n%sizeof(wchar_t)==0);
        const std::wstring_view frame(data.data(),n/sizeof(wchar_t));
        const wstring prefix=wstring(challenge_tag)+L" "+artifacts_.run+L" "+artifacts_.hashes.manifest+L" ";
        const wstring tail=L" "+std::to_wstring(high_.pid)+L" "+std::to_wstring(high_.birth)+L" "+
            std::to_wstring(ordinary_.pid)+L" "+std::to_wstring(ordinary_.birth)+L"\n";
        req(challenge_shape(frame,prefix,tail));
        const wstring answer=wstring(response_tag)+L" "+artifacts_.run+L" "+artifacts_.hashes.manifest+L" "+
            wstring(frame.substr(prefix.size(),32))+tail;
        DWORD available=0;peer();req(PeekNamedPipe(pipe_.h,nullptr,0,nullptr,&available,nullptr)&&available==0);
        n=0;req(answer.size()*sizeof(wchar_t)<=512&&WriteFile(pipe_.h,answer.data(),
            static_cast<DWORD>(answer.size()*sizeof(wchar_t)),&n,nullptr)&&n==answer.size()*sizeof(wchar_t));
        peer();req(PeekNamedPipe(pipe_.h,nullptr,0,nullptr,&available,nullptr)&&available==0);peer();
    }
    // Must retain actor object and recheck identity through any subsequent
    // separately qualified owner/terminal handoff; not an authority accessor.
    void verify_retained_actor(){check();}
    static constexpr bool authorizes_launch=false,ack_proven=false,actor_deployment_proven=false;
};
static_assert(!OrdinaryPeer::authorizes_launch&&!OrdinaryPeer::ack_proven);
static_assert(!std::is_constructible_v<scope_v2_authority::ConsumedLaunchGrant>);
}
