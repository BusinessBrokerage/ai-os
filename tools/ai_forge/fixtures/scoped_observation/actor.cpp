// Exact V2 protected actor candidate, review-only. No grant creation,
// staging, elevation invocation, process creation or launch. Exit HOLD always.
#define AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_prepare_identity.hpp"
#include "scope_v2_consent.hpp"
#include "module_check.hpp"
namespace scope_v2_consent {
using startup_native::identity;
// Exact W3 open_self_process primitive; artifact-only include excludes the parent header.
static handle open_self_process(){DWORD pid=GetCurrentProcessId();handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));req(pid&&good(h.h)&&GetProcessId(h.h)==pid);return h;}
inline wstring fresh_id(){
    std::array<unsigned char,16> b{};req(BCryptGenRandom(nullptr,b.data(),static_cast<ULONG>(b.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)>=0);
    static constexpr wchar_t chars[]=L"0123456789abcdef";wstring s;
    for(auto byte:b){s.push_back(chars[byte>>4]);s.push_back(chars[byte&15]);}req(hex(s,32));return s;
}
inline uint64_t parse_nonzero(const wchar_t* t){uint64_t n=0;req(t&&canonical_number(t,n));return n;}
inline DWORD narrow_dword(uint64_t n){req(n>0&&n<=0xffffffffu);return static_cast<DWORD>(n);}
constexpr bool exact_frame(std::wstring_view a,std::wstring_view b){return !b.empty()&&b.size()<=256&&a==b;}
static_assert(exact_frame(L"V2-REVIEW-PEER abc\n",L"V2-REVIEW-PEER abc\n"));
static_assert(!exact_frame(L"V2-REVIEW-PEER abd\n",L"V2-REVIEW-PEER abc\n"));
static_assert(!exact_frame(L"V2-REVIEW-PEER abc\nextra",L"V2-REVIEW-PEER abc\n"));
static_assert(!exact_frame(L"",L""));
class ActorPeer final{
    identity high_,ordinary_;handle peer_,pipe_;
    const scope_v2_artifact::ArtifactPins& artifacts_;
    const pin& self_image_;
    const handle& self_process_;
    const uint64_t deadline_;
    void check(){
        req(GetTickCount64()<deadline_);DWORD self_flags=0;req(good(self_process_.h)&&GetHandleInformation(self_process_.h,&self_flags)&&!(self_flags&HANDLE_FLAG_INHERIT));
        exact_role_process(self_process_.h,high_);exact_role_process(peer_.h,ordinary_);
        BOOL member=TRUE;req(IsProcessInJob(peer_.h,nullptr,&member)&&!member);
        artifacts_.verify();self_image_.verify();req(process_birth(peer_.h,ordinary_.pid)==ordinary_.birth);
    }
    void peer(){
        check();ULONG actual=0;req(GetNamedPipeClientProcessId(pipe_.h,&actual)&&actual==ordinary_.pid);
    }
public:
    ActorPeer(const identity& hi,const identity& lo,const scope_v2_artifact::ArtifactPins& a,const pin& p,const handle& self_process,uint64_t deadline):
        high_(hi),ordinary_(lo),peer_(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,lo.pid)),artifacts_(a),self_image_(p),self_process_(self_process),deadline_(deadline){
        req(high_.pid!=ordinary_.pid&&high_.session==ordinary_.session&&high_.user==ordinary_.user&&high_.elevated&&!ordinary_.elevated);
        check();PSECURITY_DESCRIPTOR sd=nullptr;
        const wstring sddl=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+ordinary_.user+L")";
        req(sid(ordinary_.user)&&ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&sd,nullptr));
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        pipe_=handle(CreateNamedPipeW((L"\\\\.\\pipe\\aios-scoped-inert-consent-review-"+a.run).c_str(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,1,512,512,0,&sa));
        req(good(pipe_.h));
    }
    void prove(const wstring& nonce){
        req(hex(nonce,32));for(;;){check();if(ConnectNamedPipe(pipe_.h,nullptr))break;const DWORD e=GetLastError();if(e==ERROR_PIPE_CONNECTED)break;req(e==ERROR_PIPE_LISTENING);Sleep(10);}peer();
        // Fresh, exact run/manifest/actor/peer identity bound challenge. The
        // real ordinary counterpart must separately pin the server identity.
        const wstring suffix=L" "+artifacts_.run+L" "+artifacts_.hashes.manifest+L" "+nonce+L" "+
            std::to_wstring(high_.pid)+L" "+std::to_wstring(high_.birth)+L" "+std::to_wstring(ordinary_.pid)+L" "+std::to_wstring(ordinary_.birth)+L"\n";
        const wstring question=L"V2-REVIEW-CHALLENGE"+suffix,expected=L"V2-REVIEW-PEER"+suffix;DWORD n=0;
        req(question.size()*sizeof(wchar_t)<=512&&WriteFile(pipe_.h,question.data(),static_cast<DWORD>(question.size()*sizeof(wchar_t)),&n,nullptr)&&n==question.size()*sizeof(wchar_t));peer();
        std::array<wchar_t,256> b{};for(;;){peer();if(ReadFile(pipe_.h,b.data(),static_cast<DWORD>(sizeof(b)),&n,nullptr))break;req(GetLastError()==ERROR_NO_DATA);Sleep(10);}
        req(n==expected.size()*sizeof(wchar_t)&&exact_frame(std::wstring_view(b.data(),n/sizeof(wchar_t)),expected));effective_role(pipe_.h,ordinary_);peer();
        DWORD available=0;req(PeekNamedPipe(pipe_.h,nullptr,0,nullptr,&available,nullptr)&&available==0);peer();
    }
};
inline void review_owner_prompt(const wstring& nonce,const scope_v2_artifact::ArtifactPins& a,const identity& peer,const identity& actor,uint64_t deadline){
    const wstring exact=L"OWNER REVIEW "+nonce;
    const wstring message=L"REVIEW ONLY: no launch, no dispatch\nrun "+a.run+L"\nmanifest "+a.hashes.manifest+
        L"\nclosure "+a.hashes.closure+L"\ncontroller "+a.hashes.controller+L"\nchild "+a.hashes.child+
        L"\nactor "+actor.sha+L"\nordinary controller PID "+std::to_wstring(peer.pid)+L" birth "+std::to_wstring(peer.birth)+
        L" session "+std::to_wstring(peer.session)+L"\nTo acknowledge review only type "+exact+L" then Enter.\n";
    HANDLE in=GetStdHandle(STD_INPUT_HANDLE),out=GetStdHandle(STD_OUTPUT_HANDLE);DWORD mode=0,n=0;
    req(good(in)&&good(out)&&GetConsoleMode(in,&mode)&&GetConsoleMode(out,&mode));
    req(message.size()<=4096&&WriteConsoleW(out,message.data(),static_cast<DWORD>(message.size()),&n,nullptr)&&n==message.size());
    // Unlike ReadConsoleW, use bounded input events to avoid an indefinite
    // blocked line read. No keyboard injection, no credential collection.
    wstring typed;
    for(;;){
        const auto now=GetTickCount64();req(now<deadline&&deadline-now<=30000);
        req(WaitForSingleObject(in,static_cast<DWORD>(deadline-now))==WAIT_OBJECT_0);
        INPUT_RECORD event{};req(ReadConsoleInputW(in,&event,1,&n)&&n==1);
        if(event.EventType!=KEY_EVENT||!event.Event.KeyEvent.bKeyDown)continue;
        const auto& key=event.Event.KeyEvent;
        if(!key.uChar.UnicodeChar)continue;
        req(key.wRepeatCount==1&&GetTickCount64()<deadline);
        const wchar_t c=key.uChar.UnicodeChar;
        if(c==L'\r'){req(typed==exact);break;}
        req(c>=32&&c<=126&&typed.size()<exact.size());typed.push_back(c);
        req(WriteConsoleW(out,&c,1,&n,nullptr)&&n==1);
    }
}
class ProtectedConsentDeployment final{
public:
    // Read-side candidate only. Deliberately never invokes stage_intent or consume:
    // deployment / real stage actor / same-boot receipt producer are not proven.
    static int review(int argc,wchar_t**argv){
        req(argc==11&&wstring(argv[1])==L"review-only");
        const wstring run=argv[2],actor_sha=argv[7],owner=argv[8];req(hex(run,32)&&hex(actor_sha,64)&&sid(owner));
        scope_v2_artifact::Hashes hashes{argv[3],argv[4],argv[5],argv[6]};req(scope_v2_artifact::valid_hashes(hashes));
        const auto drive=system_drive();const auto actor_root=drive+L"\\Program Files\\AIOSScopedInertConsentActor-"+run;
        const auto image=actor_root+L"\\actor.exe";
        pin volume(drive+L"\\",true,false,false),program_files(drive+L"\\Program Files",true,false,true),root(actor_root,true,true,false),own_image(image,false,true,false);
        exact_inventory(actor_root,{L"actor.exe"});req(digest(own_image.lease.h,4u*1024u*1024u)==actor_sha);
        DWORD session=0;req(ProcessIdToSessionId(GetCurrentProcessId(),&session)&&session);
        handle self=open_self_process();identity high{};high.pid=GetCurrentProcessId();high.birth=process_birth(self.h,high.pid);high.session=session;high.user=owner;high.path=image;high.sha=actor_sha;high.elevated=true;high.admin_enabled=true;high.integrity=12288;
        exact_role_process(self.h,high);
        scope_v2_artifact::ArtifactPins artifacts(run,hashes);
        scope_v2_artifact::verify_loaded(artifacts,image);
        identity ordinary{};ordinary.pid=narrow_dword(parse_nonzero(argv[9]));ordinary.birth=parse_nonzero(argv[10]);ordinary.session=session;ordinary.user=owner;ordinary.path=artifacts.controller_image;ordinary.sha=hashes.controller;ordinary.limited=true;ordinary.integrity=8192;
        ProtectedConsentJournal journal(run);journal.privileged_owner(owner);
        // Existing protected journal is pinned/read-only here; no authority
        // until separate genuine stage interaction and same-live-boot issuer.
        volume.verify();program_files.verify();root.verify();own_image.verify();
        const auto nonce=fresh_id();const auto now=GetTickCount64();req(now<UINT64_MAX-15000);
        ActorPeer peer(high,ordinary,artifacts,own_image,self,now+15000);peer.prove(nonce);
        const auto prompt_start=GetTickCount64();req(prompt_start<UINT64_MAX-30000);
        review_owner_prompt(fresh_id(),artifacts,ordinary,high,prompt_start+30000);
        journal.privileged_owner(owner);exact_role_process(self.h,high);artifacts.verify();own_image.verify();
        // Fresh owner interaction, explicitly review-only. This is a local
        // operator proof candidate, not an authenticated secure attention channel.
        // No fabricated boot id, no durable grant, no trusted terminal archive.
        scope_v2_artifact::verify_loaded(artifacts,image);
        return 46; // intentional HOLD even after genuine identity challenge
    }
};
static_assert(!ProtectedConsentJournal::authorizes_launch);
static_assert(!std::is_constructible_v<ConsumedLaunchGrant>);
}
int wmain(int argc,wchar_t**argv){
    try{return scope_v2_consent::ProtectedConsentDeployment::review(argc,argv);}catch(...){return 47;}
}
