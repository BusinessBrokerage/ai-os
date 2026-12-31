#pragma once
#include "approval_transport.hpp"
#include "issuer.hpp"
#include "module_check.hpp"
namespace scope_v2_ordinary_peer {
// Supplied by the independently built parent, never by its client.
struct Enrollment {
    OwnerCredential credential;
    wstring owner;
};
Enrollment enrolled_owner();

// Called on the visible trusted host's UI thread with its retained original
// controller handle. The server never accepts requests or opens by PID.
inline std::optional<ControllerExitReceipt> approve_and_observe(
        HWND window,HANDLE original,ObservationScope s) noexcept {
    static std::atomic<bool> attempted{false};
    if (attempted.exchange(true)) return std::nullopt;
    try {
        const auto enrollment=enrolled_owner();
        req(sid(enrollment.owner) && s.user==enrollment.owner && !enrollment.credential.id.empty());
        s.issued=GetTickCount64();
        req(s.issued<=UINT64_MAX-240000);
        s.expires=s.issued+240000;
        ControllerExitObserver terminal(original,s);
        ArtifactPins artifacts(s.run,{s.manifest,s.controller,s.child,s.closure});
        ObserverPins pins;
        handle self=open_self_process();
        const auto parent=medium(s,self.h,pins.path,digest(pins.image.lease.h,16u*1024u*1024u));
        pins.verify(parent.sha);
        const auto address=channel(s.run);
        const wstring acl=L"D:P(A;;GA;;;SY)(A;;GA;;;"+s.user+L")";
        PSECURITY_DESCRIPTOR sd=nullptr;
        req(ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(),SDDL_REVISION_1,&sd,nullptr));
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        handle pipe(CreateNamedPipeW(address.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,
            1,8192,0,0,&sa));
        req(good(pipe.h));
        for (;;) {
            fresh(s);
            if (ConnectNamedPipe(pipe.h,nullptr)) break;
            auto e=GetLastError();
            if(e==ERROR_PIPE_CONNECTED) break;
            req(e==ERROR_PIPE_LISTENING); Sleep(10);
        }
        const auto check=[&] {
            fresh(s); pins.verify(parent.sha); exact_role_process(self.h,parent);
            ULONG pid=0;
            req(GetNamedPipeClientProcessId(pipe.h,&pid) && pid==s.pid &&
                process_birth(original,pid)==s.birth);
            artifacts.verify();
            scope_v2_artifact::verify_loaded(artifacts,pins.path);
            verify_scope_census(s,expects_controller_live(ObservationPhase::before_elevation));
            fresh(s);
        };
        check();
        const auto text=frame(s,parent);
        req(authenticate_observation(window,enrollment.credential,
            scope_v2_artifact::ascii_only(text),s.expires));
        check();
        const auto message=reply(s,parent);
        DWORD sent=0;
        req(WriteFile(pipe.h,&message,sizeof(message),&sent,nullptr) && sent==sizeof(message));
        auto receipt=terminal.observe_once();
        pipe.close();
        req(!WaitNamedPipeW(address.c_str(),1) && GetLastError()==ERROR_FILE_NOT_FOUND);
        pins.verify(parent.sha); fresh(s);
        return receipt;
    } catch(...) {return std::nullopt;}
}
}
