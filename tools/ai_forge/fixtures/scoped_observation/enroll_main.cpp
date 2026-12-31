#include "enrollment.hpp"
#include "owner_window.hpp"
#include <sddl.h>
#include <array>
#include <cstdio>
#include <memory>
#include <string>

#pragma comment(lib, "advapi32.lib")

namespace {
bool get_live_sid(std::wstring& out) noexcept {
    out.clear();
    HANDLE thread_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
        CloseHandle(thread_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN) return false;
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    std::unique_ptr<void, decltype(&CloseHandle)> token(raw_token, CloseHandle);
    std::array<unsigned char, 1024> buf{};
    DWORD needed = 0;
    if (!GetTokenInformation(token.get(), TokenUser, buf.data(),
                             static_cast<DWORD>(buf.size()), &needed) ||
        needed < sizeof(TOKEN_USER) || needed > buf.size()) {
        return false;
    }
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
    const auto* s = static_cast<const unsigned char*>(user->User.Sid);
    if (!s || s < buf.data() || static_cast<std::size_t>(s - buf.data()) > needed - 8) return false;
    const std::size_t remaining = needed - static_cast<std::size_t>(s - buf.data());
    if (s[1] > SID_MAX_SUB_AUTHORITIES || 8u + 4u * static_cast<std::size_t>(s[1]) > remaining) {
        return false;
    }
    if (!IsValidSid(user->User.Sid)) return false;
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &text) || !text) return false;
    std::unique_ptr<wchar_t, decltype(&LocalFree)> held(text, LocalFree);
    out = text;
    return !out.empty();
}

bool write_exclusive(const wchar_t* path, const std::string& bytes) noexcept {
    if (!path || !*path || bytes.empty() || bytes.size() > 8192) return false;
    HANDLE raw = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (raw == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok = WriteFile(raw, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                    written == static_cast<DWORD>(bytes.size()) &&
                    FlushFileBuffers(raw);
    const BOOL closed = CloseHandle(raw);
    if (!ok || !closed) {
        DeleteFileW(path);
        return false;
    }
    return true;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 2 || !argv[1] || !*argv[1]) return 2;
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return 47;
    std::wstring sid_w;
    if (!get_live_sid(sid_w)) return 47;
    const std::wstring body =
        L"AI OS Observation WebAuthn Enrollment\n"
        L"RP: aios-observation.localhost\n"
        L"Owner SID: " + sid_w + L"\n"
        L"Algorithm: ES256 (P-256) platform authenticator with UV required\n"
        L"Attestation: direct (packed or tpm only)\n"
        L"No VM, model request, or dispatch is authorized by enrollment.\n";
    scope_v2_ordinary_peer::OwnerWindow window(L"AI OS Observation Enrollment", body);
    if (!window.is_trusted_foreground()) return 47;

    const auto now = GetTickCount64();
    if (now > UINT64_MAX - 240000) return 47;
    scope_v2_ordinary_peer::enrollment_parse::EnrollmentRecord record{};
    std::string text;
    if (!scope_v2_ordinary_peer::enroll_owner_credential(
            window.hwnd(), sid_w, now + 240000, record, text)) {
        return 47;
    }
    if (!write_exclusive(argv[1], text)) return 47;
    const auto digest = scope_v2_ordinary_peer::enrollment_parse::sha256(text);
    const std::string digest_hex =
        scope_v2_ordinary_peer::enrollment_parse::hex_lower(digest.data(), digest.size());
    std::printf("ENROLLED owner_sid=%s attestation_fmt=%s enrollment_sha256=%s\n",
                record.owner_sid.c_str(), record.attestation_fmt.c_str(), digest_hex.c_str());
    return 0;
}
