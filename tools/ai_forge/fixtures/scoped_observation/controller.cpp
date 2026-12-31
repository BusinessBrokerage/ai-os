#include "observation_host.hpp"
// Exact narrow observation-only adapter; review-only. No authority factory,
// no stage, consent journal, service, inference, child creation or dispatch.
#include "controller_exit_observer.hpp"
#include "module_check.hpp"
#include "observation_order.hpp"
#define AIOS_W3B_NO_LEGACY_ENTRY
#pragma warning(push)
#pragma warning(disable:4505) // legacy W3 read-only helpers not used by this fixed entry
#include "windows_service_w3b_native_sampling_parent.hpp"
#pragma warning(pop)
#undef AIOS_W3B_NO_LEGACY_ENTRY
namespace scope_v2_ordinary_peer {
class ObservationHost final {
    friend class AuthenticatedObservationOnlyDeployer;
    static std::unique_ptr<const ObservationLease> take_once() {
        auto event=consume_owner_observation();
        if(!event) return nullptr;
        req(scope_v2_authority::hex(event->run,32) &&
            scope_v2_authority::hex(event->actor,64) && sid(event->user));
        req(event->pid==GetCurrentProcessId() && event->session && event->birth);
        return event;
    }
};
class AuthenticatedObservationOnlyDeployer final {

    AuthenticatedObservationOnlyDeployer()=delete;
    static constexpr uint64_t entire_ms=240000;
    static identity ordinary_role(const ArtifactPins& a,HANDLE self){
        identity p{};p.pid=GetCurrentProcessId();req(good(self)&&GetProcessId(self)==p.pid);p.birth=process_birth(self,p.pid);
        DWORD session=0;req(ProcessIdToSessionId(p.pid,&session)&&session>0);p.session=session;
        HANDLE raw=nullptr;req(OpenProcessToken(self,TOKEN_QUERY,&raw));handle token(raw);auto user=token_blob(token.h,TokenUser);
        req(user.size()>=sizeof(TOKEN_USER));p.user=sid_text(bound_sid(user,reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid));
        req(sid(p.user));p.path=a.controller_image;p.sha=a.hashes.controller;p.limited=true;p.integrity=8192;
        exact_role_process(self,p);return p;
    }
    static identity returned_actor(const identity& ordinary,HANDLE original,const pin& actor,const wstring& sha){
        DWORD flags=0;req(good(original)&&GetHandleInformation(original,&flags)&&!(flags&HANDLE_FLAG_INHERIT));
        identity p=ordinary;p.pid=GetProcessId(original);req(p.pid&&p.pid!=ordinary.pid);p.birth=process_birth(original,p.pid);req(p.birth>=ordinary.birth);
        p.path=actor.path;p.sha=sha;p.elevated=true;p.limited=false;p.admin_enabled=true;p.integrity=12288;
        exact_role_process(original,p);return p;
    }
    static wstring fixed_params(const ArtifactPins& a,const wstring& actor_sha,const identity& ordinary){
        req(scope_v2_authority::hex(actor_sha,64)&&sid(ordinary.user)&&ordinary.pid&&ordinary.birth);
        return L"review-only "+a.run+L" "+a.hashes.manifest+L" "+a.hashes.controller+L" "+a.hashes.child+L" "+a.hashes.closure+L" "+actor_sha+L" "+ordinary.user+L" "+std::to_wstring(ordinary.pid)+L" "+std::to_wstring(ordinary.birth);
    }
    static int observe(const ObservationLease& event){
        const auto start=GetTickCount64();req(start<UINT64_MAX-entire_ms);
        const auto current=[&](){
            const auto now=GetTickCount64();
            req(in_window(event.issued,event.expires,start,now,entire_ms));
        };
        current();
        const auto& actor_sha=event.actor;
        const ArtifactPins a(event.run,{event.manifest,event.controller,event.child,event.closure});
        a.verify();a.check_current_controller_path_and_no_job();
        handle self=startup_native::open_self_process();const auto own=ordinary_role(a,self.h);
        req(own.pid==event.pid && own.birth==event.birth && own.session==event.session &&
            own.user==event.user && own.sha==event.controller);
        const wstring root_path=a.drive+L"\\Program Files\\AIOSScopedInertConsentActor-"+a.run;
        const wstring image_path=root_path+L"\\actor.exe";
        pin volume(a.drive+L"\\",true,false,false),program_files(a.drive+L"\\Program Files",true,false,true),root(root_path,true,true,false),image(image_path,false,true,false);
        // Same actor demands this fresh protected root; read-only pin, no creation.
        pin program_data(a.drive+L"\\ProgramData",true,false,false),consent(a.drive+L"\\ProgramData\\AIOSScopedInertConsent-"+a.run,true,true,false);
        const auto check=[&](ObservationPhase phase,const identity* expected=nullptr,HANDLE original=nullptr){current();a.verify();a.check_current_controller_path_and_no_job();exact_role_process(self.h,own);
            volume.verify();program_files.verify();root.verify();image.verify();program_data.verify();consent.verify();
            exact_inventory(root_path,{L"actor.exe"});exact_inventory(consent.path,{});req(digest(image.lease.h,4u*1024u*1024u)==actor_sha);
            req(expects_controller_live(phase) && expects_actor_live(phase)==(expected!=nullptr&&good(original)));
            if(expected){req(expects_actor_live(phase));exact_role_process(original,*expected);}else req(!original);
            startup_native::memory_margin();
            scope_v2_artifact::verify_loaded(a,a.controller_image);
            req(event.verify(phase,original,expected ? expected->pid : 0,expected ? expected->birth : 0));
            current();
        };
        const auto pipe=L"\\\\.\\pipe\\aios-scoped-inert-consent-review-"+a.run;
        auto params=fixed_params(a,actor_sha,own);SHELLEXECUTEINFOW se{};se.cbSize=sizeof(se);se.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;
        se.lpVerb=L"runas";se.lpFile=image_path.c_str();se.lpParameters=params.c_str();se.lpDirectory=root_path.c_str();se.nShow=SW_SHOWNORMAL;
        handle high;identity peer{};bool pinned=false,waited=false;int result=generic_hold;
        try{
            std::unique_ptr<OrdinaryPeer> observation;
            const auto absent=[&](){
                req(!WaitNamedPipeW(pipe.c_str(),1) && GetLastError()==ERROR_FILE_NOT_FOUND);
            };
            const auto before=[&](){
                check(ObservationPhase::before_elevation);
                absent();
                check(ObservationPhase::before_elevation);
                return true;
            };
            const auto launch=[&](){
                // Retain only the original object returned by this one request.
                const BOOL raised=ShellExecuteExW(&se);
                high=handle(se.hProcess);
                if(!raised || !good(high.h)) return false;
                current();
                peer=returned_actor(own,high.h,image,actor_sha);
                pinned=true;
                check(ObservationPhase::active_actor,&peer,high.h);
                return true;
            };
            const auto exchange=[&](){
                observation=std::make_unique<OrdinaryPeer>(high.h,peer,own,a);
                observation->prove();
                observation->verify_retained_actor();
                check(ObservationPhase::active_actor,&peer,high.h);
                return true;
            };
            const auto terminal=[&](){
                result=wait_for_observed_exit(high.h,&peer,waited);
                return result==intentional_hold;
            };
            const auto cleanup=[&](){
                observation.reset();
                req(exact_close(high));
                absent();
                check(ObservationPhase::after_actor_exit);
                req(exact_close(self));
                current();
                return true;
            };
            req(observe_once(before,launch,exchange,terminal,cleanup));
            return intentional_hold;
        }catch(...){
            // Existing W3 failure classifications. Never terminate or re-open.
            bool failed=false;if(good(high.h)&&!waited)result=wait_for_observed_exit(high.h,pinned?&peer:nullptr,waited);
            if(good(high.h)&&!exact_close(high))failed=true;if(good(self.h)&&!exact_close(self))failed=true;
            if(failed||result==unresolved_process_hold)return unresolved_process_hold;
            if(result==exited_identity_unverified_hold)return exited_identity_unverified_hold;
            if(result==unexpected_exit_hold)return unexpected_exit_hold;
            return generic_hold;
        }
    }
public:
    static int run(int argc) noexcept {
        try {
            return gated_entry(argc, generic_hold, &ObservationHost::take_once,
                &observe);
        } catch(...) { return generic_hold; }
    }
    static constexpr bool authorizes_dispatch=false;
};
static_assert(std::is_abstract_v<ObservationLease>);
static_assert(!AuthenticatedObservationOnlyDeployer::authorizes_dispatch);
}
int wmain(int argc,wchar_t**){
    return scope_v2_ordinary_peer::AuthenticatedObservationOnlyDeployer::run(argc);
}
