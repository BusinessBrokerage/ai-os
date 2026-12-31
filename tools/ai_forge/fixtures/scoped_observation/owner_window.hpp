#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <string>

#pragma comment(lib, "user32.lib")

namespace scope_v2_ordinary_peer {

// Real visible foreground Win32 top-level owner window for WebAuthn dialogs.
// Must be constructed and destroyed on the same UI thread that invokes WebAuthn.
class OwnerWindow final {
    static constexpr wchar_t kClassName[] = L"AIOSObservationOwnerWindowV1";
    HINSTANCE instance_{};
    ATOM atom_{};
    HWND hwnd_{};
    HWND text_{};
    DWORD thread_id_{};

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) noexcept {
        if (msg == WM_SIZE && wp != SIZE_MINIMIZED) {
            HWND child = GetWindow(hwnd, GW_CHILD);
            if (child) {
                MoveWindow(child, 12, 12,
                           LOWORD(lp) > 24 ? LOWORD(lp) - 24 : 1,
                           HIWORD(lp) > 24 ? HIWORD(lp) - 24 : 1, TRUE);
            }
            return 0;
        }
        if (msg == WM_CLOSE) {
            return 0; // Owner window lifetime is scoped to the single ceremony.
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static std::wstring to_crlf(const std::wstring& src) {
        std::wstring out;
        out.reserve(src.size() + 32);
        for (wchar_t c : src) {
            if (c == L'\n') out.push_back(L'\r');
            out.push_back(c);
        }
        return out;
    }

public:
    OwnerWindow(const std::wstring& title, const std::wstring& body)
        : instance_(GetModuleHandleW(nullptr)), thread_id_(GetCurrentThreadId()) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = &wnd_proc;
        wc.hInstance = instance_;
        wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = kClassName;
        atom_ = RegisterClassExW(&wc);
        if (!atom_) return;
        hwnd_ = CreateWindowExW(
            WS_EX_APPWINDOW | WS_EX_TOPMOST,
            kClassName,
            title.c_str(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT, CW_USEDEFAULT, 720, 420,
            nullptr, nullptr, instance_, nullptr);
        if (!hwnd_) return;
        RECT rc{};
        GetClientRect(hwnd_, &rc);
        const std::wstring display = to_crlf(body);
        text_ = CreateWindowExW(
            WS_EX_CLIENTEDGE, L"EDIT", display.c_str(),
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
            12, 12,
            rc.right > 24 ? rc.right - 24 : 1,
            rc.bottom > 24 ? rc.bottom - 24 : 1,
            hwnd_, nullptr, instance_, nullptr);
        ShowWindow(hwnd_, SW_SHOWNORMAL);
        UpdateWindow(hwnd_);
        SetForegroundWindow(hwnd_);
        BringWindowToTop(hwnd_);
        pump();
    }

    ~OwnerWindow() {
        if (hwnd_) DestroyWindow(hwnd_);
        if (atom_) UnregisterClassW(kClassName, instance_);
    }

    OwnerWindow(const OwnerWindow&) = delete;
    OwnerWindow& operator=(const OwnerWindow&) = delete;
    OwnerWindow(OwnerWindow&&) = delete;
    OwnerWindow& operator=(OwnerWindow&&) = delete;

    void pump() const noexcept {
        MSG msg{};
        unsigned count = 0;
        while (count < 64 && PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            ++count;
        }
    }

    HWND hwnd() const noexcept { return hwnd_; }

    bool is_trusted_foreground() const noexcept {
        if (!hwnd_ || !text_ || GetCurrentThreadId() != thread_id_) return false;
        DWORD pid = 0;
        return GetWindowThreadProcessId(hwnd_, &pid) == GetCurrentThreadId() &&
               pid == GetCurrentProcessId() &&
               GetAncestor(hwnd_, GA_ROOT) == hwnd_ &&
               IsWindowVisible(hwnd_) && IsWindowEnabled(hwnd_) &&
               !IsIconic(hwnd_) && GetForegroundWindow() == hwnd_;
    }
};

} // namespace scope_v2_ordinary_peer
