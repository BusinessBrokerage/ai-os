#pragma once
#include "approval_transport.hpp"
#include "module_check.hpp"
#include <cstring>
namespace scope_v2_ordinary_peer {
class BoundLease final : public ObservationLease {
    ObserverPins pins;
    handle pipe,server;
    identity parent{};
    mutable unsigned step=0;
    mutable HANDLE retained=nullptr;
    mutable DWORD active_pid=0;
    mutable uint64_t active_birth=0;

    void check_parent() const {
        ULONG pid_seen=0;
        req(GetNamedPipeServerProcessId(pipe.h,&pid_seen) && pid_seen==parent.pid);
        exact_role_process(server.h,parent);
        pins.verify(parent.sha);
        DWORD available=0;
        req(PeekNamedPipe(pipe.h,nullptr,0,nullptr,&available,nullptr) && !available);
    }
public:
    explicit BoundLease(const Deployment& d) {
        req(hex(d.run,32) && sid(d.owner) && hex(d.actor,64) && hex(d.child,64) &&
            hex(d.closure,64) && hex(d.observer,64));
        const auto start=GetTickCount64();
        run=d.run; actor=d.actor; child=d.child; closure=d.closure; user=d.owner;
        const auto root=system_drive()+L"\\Program Files\\AIOSScopedInertCanary-"+run;
        pin exe(root+L"\\aios-scope-inert-controller.exe",false,true,false);
        pin spec(root+L"\\artifact-manifest.txt",false,true,false);
        manifest=digest(spec.lease.h,512); controller=digest(exe.lease.h,4194304);
        ArtifactPins a(run,{manifest,controller,child,closure});
        a.check_current_controller_path_and_no_job();
        handle self=open_self_process();
        pid=GetCurrentProcessId(); birth=process_birth(self.h,pid);
        DWORD current_session=0;
        req(ProcessIdToSessionId(pid,&current_session) && current_session);
        session=current_session;
        medium(*this,self.h,a.controller_image,controller);
        scope_v2_artifact::verify_loaded(a,a.controller_image);
        pins.verify(d.observer);
        const auto address=channel(run);
        for(;;) {
            req(GetTickCount64()-start<15000);
            pipe=handle(CreateFileW(address.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,
                SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr));
            if(good(pipe.h)) break;
            req(GetLastError()==ERROR_FILE_NOT_FOUND); Sleep(10);
        }
        ULONG peer=0;
        req(GetNamedPipeServerProcessId(pipe.h,&peer) && peer && peer!=pid);
        server=handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,peer));
        parent=medium(*this,server.h,pins.path,d.observer);
        req(parent.pid==peer && parent.birth<=birth);
        Reply received{};
        for(;;) {
            req(GetTickCount64()-start<240000);
            DWORD available=0;
            req(PeekNamedPipe(pipe.h,nullptr,0,nullptr,&available,nullptr));
            if(available) {req(available==sizeof(received)); break;}
            Sleep(25);
        }
        DWORD got=0;
        req(ReadFile(pipe.h,&received,sizeof(received),&got,nullptr) && got==sizeof(received));
        issued=received.issued; expires=received.expires;
        fresh(*this);
        const auto expected=reply(*this,parent);
        req(std::memcmp(&received,&expected,sizeof(received))==0);
        check_parent();
    }
    bool verify(ObservationPhase phase,void* original,uint32_t p,uint64_t b) const override {
        const auto index=step;
        step=6;
        fresh(*this); check_parent();
        bool controller_live=false;
        const bool had_actor=(retained!=nullptr && active_pid!=0 && active_birth!=0);
        req(lease_phase_valid(index,phase,original!=nullptr,had_actor,controller_live));
        if(original) {
            req(p && b && process_birth(original,p)==b);
            if(index==2) {retained=original; active_pid=p; active_birth=b;}
            req(original==retained && active_pid==p && active_birth==b);
        } else {
            req(!p && !b);
            if(phase==ObservationPhase::after_actor_exit) {
                req(had_actor);
                retained=nullptr;
                active_pid=0;
                active_birth=0;
            }
        }
        verify_scope_census(*this,controller_live,p,b);
        fresh(*this);
        step=index+1;
        return true;
    }
};
inline std::unique_ptr<const ObservationLease> consume_owner_observation() {
    static std::atomic<bool> used{false};
    if(used.exchange(true)) return nullptr;
    return std::make_unique<BoundLease>(reviewed_deployment());
}
}
