#include "trusted_parent.hpp"
#include "protected_config.hpp"
#include "owner_window.hpp"
#include <array>
#include <string>

namespace scope_v2_ordinary_peer {
namespace {
constexpr int kIntentionalHold = 46;
constexpr int kGenericHold = 47;

bool exact_close_handle(handle& h) noexcept {
    if (!good(h.h)) return false;
    HANDLE original = h.h;
    h.h = INVALID_HANDLE_VALUE;
    return CloseHandle(original) != 0;
}

void require_clean_prelaunch(const ObservationScope& s, const ArtifactPins& artifacts) {
    exit_detail::absent_pipe(s.run);
    const wstring approval_pipe = channel(s.run);
    req(!WaitNamedPipeW(approval_pipe.c_str(), 1) && GetLastError() == ERROR_FILE_NOT_FOUND);
    const wstring actor_image =
        artifacts.drive + L"\\Program Files\\AIOSScopedInertConsentActor-" + s.run + L"\\actor.exe";
    handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W row{};
    row.dwSize = sizeof(row);
    req(good(snapshot.h) && Process32FirstW(snapshot.h, &row));
    do {
        const wstring name = row.szExeFile;
        if (!same_path(name, L"aios-scope-inert-controller.exe") &&
            !same_path(name, L"aios-scope-inert-child.exe") &&
            !same_path(name, L"actor.exe")) {
            continue;
        }
        handle probe(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                                 FALSE, row.th32ProcessID));
        std::array<wchar_t, 4096> path{};
        DWORD n = static_cast<DWORD>(path.size());
        req(good(probe.h) && QueryFullProcessImageNameW(probe.h, 0, path.data(), &n) &&
            n > 0 && n < path.size());
        const wstring image(path.data(), n);
        req(!same_path(image, artifacts.controller_image) &&
            !same_path(image, artifacts.child_image) &&
            !same_path(image, actor_image));
    } while (Process32NextW(snapshot.h, &row));
    req(GetLastError() == ERROR_NO_MORE_FILES);
}

int run_observer_host(int argc) noexcept {
    if (argc != 1) return kGenericHold;
    handle controller_proc;
    identity controller_id{};
    bool controller_pinned = false;
    bool waited = false;
    int exit_result = kGenericHold;
    try {
        req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0);
        const auto cfg = load_protected_deployment_config();
        const wstring live_sid = current_process_owner_sid();
        req(live_sid == widen_ascii(cfg.owner_sid));

        ObservationScope scope{};
        scope.run = widen_ascii(cfg.run);
        scope.manifest = widen_ascii(cfg.manifest_sha256);
        scope.controller = widen_ascii(cfg.controller_sha256);
        scope.child = widen_ascii(cfg.child_sha256);
        scope.closure = widen_ascii(cfg.closure_sha256);
        scope.actor = widen_ascii(cfg.actor_sha256);
        scope.user = live_sid;

        const wstring observer_sha = widen_ascii(cfg.observer_sha256);
        ObserverPins pins;
        pins.verify(observer_sha);
        std::array<wchar_t, 4096> self_path{};
        const DWORD self_path_len = GetModuleFileNameW(
            nullptr, self_path.data(), static_cast<DWORD>(self_path.size()));
        req(self_path_len > 0 && self_path_len < self_path.size() &&
            same_path(wstring(self_path.data(), self_path_len), pins.path));

        handle self = open_self_process();
        const DWORD own_pid = GetCurrentProcessId();
        DWORD own_session = 0;
        req(ProcessIdToSessionId(own_pid, &own_session) && own_session > 0);
        scope.session = own_session;
        const auto parent = medium(scope, self.h, pins.path, observer_sha);
        pins.verify(parent.sha);

        ArtifactPins artifacts(scope.run, {scope.manifest, scope.controller, scope.child, scope.closure});
        scope_v2_artifact::verify_loaded(artifacts, pins.path);
        const auto enrolled = enrolled_owner();
        req(enrolled.owner == live_sid && !enrolled.credential.id.empty());
        require_clean_prelaunch(scope, artifacts);

        const wstring window_body =
            L"AI OS Observation Host (Review-Only)\n"
            L"No VM, model request, or dispatch is authorized.\n\n"
            L"run " + scope.run +
            L"\nowner " + live_sid +
            L"\nmanifest " + scope.manifest +
            L"\ncontroller " + scope.controller +
            L"\nchild " + scope.child +
            L"\nclosure " + scope.closure +
            L"\nactor " + scope.actor +
            L"\nobserver " + observer_sha +
            L"\nenrollment " + widen_ascii(cfg.enrollment_sha256) + L"\n";
        OwnerWindow window(L"AI OS Observation Host", window_body);
        req(window.is_trusted_foreground());

        wstring cmd = L"\"" + artifacts.controller_image + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWMINNOACTIVE;
        PROCESS_INFORMATION pi{};
        req(CreateProcessW(artifacts.controller_image.c_str(), cmd.data(),
                           nullptr, nullptr, FALSE,
                           CREATE_NEW_CONSOLE | CREATE_DEFAULT_ERROR_MODE,
                           nullptr, artifacts.root.c_str(), &si, &pi) != 0);
        controller_proc = handle(pi.hProcess);
        handle controller_thread(pi.hThread);
        req(good(controller_proc.h) && exact_close_handle(controller_thread));
        DWORD handle_flags = 0;
        req(GetHandleInformation(controller_proc.h, &handle_flags) &&
            !(handle_flags & HANDLE_FLAG_INHERIT));

        scope.pid = pi.dwProcessId;
        req(scope.pid && scope.pid != own_pid);
        scope.birth = process_birth(controller_proc.h, scope.pid);
        controller_id = medium(scope, controller_proc.h, artifacts.controller_image, scope.controller);
        req(controller_id.pid == scope.pid && controller_id.birth == scope.birth);
        controller_pinned = true;

        SetForegroundWindow(window.hwnd());
        window.pump();
        req(window.is_trusted_foreground());

        const auto receipt = approve_and_observe(window.hwnd(), controller_proc.h, scope);
        if (receipt.has_value() && receipt->code == kIntentionalHold) {
            if (!exact_close_handle(controller_proc)) return 48;
            return kIntentionalHold;
        }
        exit_result = wait_for_observed_exit(
            controller_proc.h, controller_pinned ? &controller_id : nullptr, waited, 30000);
        const bool closed = exact_close_handle(controller_proc);
        if (!closed || exit_result == 48) return 48;
        if (exit_result == 49) return 49;
        if (exit_result == 50) return 50;
        return kGenericHold;
    } catch (...) {
        bool close_failed = false;
        if (good(controller_proc.h) && !waited) {
            exit_result = wait_for_observed_exit(
                controller_proc.h, controller_pinned ? &controller_id : nullptr, waited, 30000);
        }
        if (good(controller_proc.h) && !exact_close_handle(controller_proc)) {
            close_failed = true;
        }
        if (close_failed || exit_result == 48) return 48;
        if (exit_result == 49) return 49;
        if (exit_result == 50) return 50;
        return kGenericHold;
    }
}
static_assert(!ControllerExitReceipt::authorizes_dispatch);
} // namespace
} // namespace scope_v2_ordinary_peer

int wmain(int argc, wchar_t**) {
    return scope_v2_ordinary_peer::run_observer_host(argc);
}
