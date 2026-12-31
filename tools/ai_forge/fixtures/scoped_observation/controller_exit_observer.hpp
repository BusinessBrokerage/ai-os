#pragma once
#include "observation_host.hpp"
#include "approval_contract.hpp"
#include "ordinary_peer.hpp"
#include <atomic>
#include <optional>

namespace scope_v2_ordinary_peer {
namespace exit_detail {
struct Facts {
    DWORD pid;
    uint64_t birth, exit;
};

constexpr bool stable(Facts a, Facts b, DWORD pid, uint64_t birth) noexcept {
    return pid && birth && a.pid==pid && a.birth==birth && a.exit>=birth &&
           b.pid==pid && b.birth==birth && b.exit==a.exit;
}

// Timings and role facts have separate owners. Read the exit FILETIME only
// after the retained kernel object signals, never while the process is live.
template<class Source>
constexpr int wait_once(Source& src, DWORD pid, uint64_t birth, bool& attempted,
                        DWORD timeout_ms, uint64_t* observed_exit) noexcept {
    if (attempted) return 48;
    attempted=true;
    if (observed_exit) *observed_exit=0;
    if (!timeout_ms || timeout_ms>240000 || !src.wait(timeout_ms)) return 48;
    Facts first{}, last{};
    DWORD code=0;
    if (!src.read(first) || !src.code(code) || !src.wait(0) ||
        !src.read(last) || !stable(first,last,pid,birth)) return 49;
    if (code!=46) return 50;
    if (observed_exit) *observed_exit=first.exit;
    return 46;
}

struct Retained {
    HANDLE process;
    bool wait(DWORD ms) const noexcept {
        return good(process) && WaitForSingleObject(process,ms)==WAIT_OBJECT_0;
    }
    bool code(DWORD& value) const noexcept {
        return GetExitCodeProcess(process,&value)!=FALSE;
    }
    bool read(Facts& facts) const noexcept {
        FILETIME created{},exited{},kernel{},user{};
        facts.pid=GetProcessId(process);
        if (!facts.pid || !GetProcessTimes(process,&created,&exited,&kernel,&user)) return false;
        facts.birth=(uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime;
        facts.exit=(uint64_t(exited.dwHighDateTime)<<32)|exited.dwLowDateTime;
        return true;
    }
};

inline void absent_pipe(const wstring& run) {
    const auto name=L"\\\\.\\pipe\\aios-scoped-inert-consent-review-"+run;
    req(!WaitNamedPipeW(name.c_str(),1) && GetLastError()==ERROR_FILE_NOT_FOUND);
}

constexpr bool match_once(bool& seen, DWORD pid, uint64_t birth,
                          DWORD expected, uint64_t expected_birth) noexcept {
    if (seen || !expected || !expected_birth || pid!=expected || birth!=expected_birth) return false;
    seen=true;
    return true;
}
} // namespace exit_detail

// The caller must retain the original object and verify its live role before
// starting the exchange. A missing identity still gets one cleanup wait.
inline int wait_for_observed_exit(HANDLE process, const identity* expected, bool& attempted,
                                  DWORD timeout_ms=30000, uint64_t* observed_exit=nullptr) noexcept {
    exit_detail::Retained src{process};
    return exit_detail::wait_once(src,expected ? expected->pid : 0,
        expected ? expected->birth : 0,attempted,timeout_ms,observed_exit);
}

// Census handles are used only for scoped conflict checks. They never
// substitute for either original process handle or establish approval.
inline void verify_scope_census(const ObservationScope& approved, bool controller_live,
                                DWORD actor_pid=0, uint64_t actor_birth=0) {
    req(hex(approved.run,32) && approved.pid && approved.birth &&
        (actor_pid!=0)==(actor_birth!=0) && (!actor_pid || (controller_live && actor_pid!=approved.pid)));
    const auto base=system_drive()+L"\\Program Files\\";
    const auto root=base+L"AIOSScopedInertCanary-"+approved.run;
    const auto controller=root+L"\\aios-scope-inert-controller.exe";
    const auto child=root+L"\\aios-scope-inert-child.exe";
    const auto actor=base+L"AIOSScopedInertConsentActor-"+approved.run+L"\\actor.exe";
    if (!actor_pid) exit_detail::absent_pipe(approved.run);
    handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0));
    PROCESSENTRY32W row{};
    row.dwSize=sizeof(row);
    req(good(snapshot.h) && Process32FirstW(snapshot.h,&row));
    bool seen_controller=false,seen_actor=false;
    do {
        const DWORD pid=row.th32ProcessID;
        const wstring name=row.szExeFile;
        if (!same_path(name,L"aios-scope-inert-controller.exe") &&
            !same_path(name,L"aios-scope-inert-child.exe") && !same_path(name,L"actor.exe")) continue;
        handle probe(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));
        std::array<wchar_t,4096> path{};
        DWORD n=static_cast<DWORD>(path.size());
        req(good(probe.h) && QueryFullProcessImageNameW(probe.h,0,path.data(),&n) && n && n<path.size());
        const wstring image(path.data(),n);
        const auto birth=process_birth(probe.h,pid);
        req(!same_path(image,child));
        if (same_path(image,controller))
            req(controller_live && exit_detail::match_once(seen_controller,pid,birth,approved.pid,approved.birth));
        if (same_path(image,actor))
            req(exit_detail::match_once(seen_actor,pid,birth,actor_pid,actor_birth));
    } while (Process32NextW(snapshot.h,&row));
    req(GetLastError()==ERROR_NO_MORE_FILES && seen_controller==controller_live && seen_actor==(actor_pid!=0));
    if (!actor_pid) exit_detail::absent_pipe(approved.run);
}

struct ControllerExitReceipt final {
    ObservationScope scope;
    uint64_t exit;
    DWORD code;
    static constexpr bool authorizes_dispatch=false;
};

// Construct in the independent parent while the authenticated ordinary
// controller is live. The caller retains the original through construction.
// The observer owns a non-inheritable reference to the same kernel object.
class ControllerExitObserver final {
    const ObservationScope scope_;
    const ArtifactPins pins_;
    handle process_;
    identity expected_{};
    std::atomic<bool> attempted_{false};

    static ObservationScope checked(const ObservationScope& scope) {
        const auto now=GetTickCount64();
        req(hex(scope.run,32) && hex(scope.actor,64) && sid(scope.user) &&
            scope.pid && scope.pid!=GetCurrentProcessId() && scope.birth && scope.session &&
            scope.issued<=now && now<scope.expires && scope.expires-scope.issued<=240000);
        return scope;
    }
public:
    ControllerExitObserver(HANDLE original, const ObservationScope& approved)
        : scope_(checked(approved)),
          pins_(scope_.run,{scope_.manifest,scope_.controller,scope_.child,scope_.closure}) {
        HANDLE duplicate=nullptr;
        DWORD flags=0;
        req(good(original) && GetHandleInformation(original,&flags) && !(flags&HANDLE_FLAG_INHERIT));
        req(DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&duplicate,
                            PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,0));
        process_=handle(duplicate);
        expected_.pid=scope_.pid;
        expected_.birth=scope_.birth;
        expected_.session=scope_.session;
        expected_.user=scope_.user;
        expected_.path=pins_.controller_image;
        expected_.sha=scope_.controller;
        expected_.limited=true;
        expected_.integrity=8192;
        exact_role_process(process_.h,expected_);
        BOOL member=TRUE;
        req(IsProcessInJob(process_.h,nullptr,&member) && !member);
        pins_.verify();
        exact_role_process(process_.h,expected_);
        req(GetTickCount64()<scope_.expires);
    }
    ControllerExitObserver(const ControllerExitObserver&)=delete;
    ControllerExitObserver& operator=(const ControllerExitObserver&)=delete;

    std::optional<ControllerExitReceipt> observe_once() noexcept {
        if (attempted_.exchange(true)) return std::nullopt;
        try {
            const auto now=GetTickCount64();
            req(scope_.issued<=now && now<scope_.expires);
            bool waited=false;
            uint64_t exited=0;
            req(wait_for_observed_exit(process_.h,&expected_,waited,
                static_cast<DWORD>(scope_.expires-now),&exited)==46);
            pins_.verify();
            verify_scope_census(scope_,expects_controller_live(ObservationPhase::after_controller_exit));
            const auto end=GetTickCount64();
            req(now<=end && end<scope_.expires);
            return ControllerExitReceipt{scope_,exited,46};
        } catch (...) { return std::nullopt; }
    }
};
static_assert(!ControllerExitReceipt::authorizes_dispatch);
} // namespace scope_v2_ordinary_peer
