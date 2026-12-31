#pragma once
// Must be included AFTER trusted_parent.hpp so startup_native primitives are in scope.
#include "deployment_config.hpp"
#include <string>
#include <string_view>
#include <vector>

namespace scope_v2_ordinary_peer {

inline wstring widen_ascii(std::string_view value) {
    wstring out;
    out.reserve(value.size());
    for (char c : value) {
        req(c >= 32 && c <= 126);
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    }
    return out;
}

inline std::string read_bounded_ascii_lf(HANDLE file, std::size_t max_bytes) {
    LARGE_INTEGER size{}, zero{};
    req(GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
        static_cast<std::uint64_t>(size.QuadPart) <= max_bytes &&
        SetFilePointerEx(file, zero, nullptr, FILE_BEGIN));
    std::string bytes(static_cast<std::size_t>(size.QuadPart), '\0');
    DWORD got = 0;
    req(ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) &&
        got == static_cast<DWORD>(bytes.size()));
    req(SetFilePointerEx(file, zero, nullptr, FILE_BEGIN));
    for (char c : bytes) {
        req(c == '\n' || (c >= 32 && c <= 126));
    }
    return bytes;
}

inline wstring current_process_owner_sid() {
    no_thread_token();
    handle self = open_self_process();
    HANDLE raw = nullptr;
    req(OpenProcessToken(self.h, TOKEN_QUERY, &raw));
    handle token(raw);
    auto user = token_blob(token.h, TokenUser);
    req(user.size() >= sizeof(TOKEN_USER));
    const wstring owner = sid_text(
        bound_sid(user, reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid));
    req(sid(owner));
    return owner;
}

inline deployment_config::DeploymentConfig load_protected_deployment_config() {
    const wstring drive = system_drive();
    const wstring program_data = drive + L"\\ProgramData";
    const wstring dir = program_data + L"\\AIOSObservationDeployment";
    const wstring file_path = dir + L"\\deployment-config.txt";
    pin volume(drive + L"\\", true, false, false);
    pin pd(program_data, true, false, false);
    pin root(dir, true, true, false);
    pin file(file_path, false, true, false);
    exact_inventory(dir, {L"deployment-config.txt"});
    const std::string text = read_bounded_ascii_lf(file.lease.h, 4096);
    deployment_config::DeploymentConfig cfg{};
    req(deployment_config::parse_deployment_config(text, cfg));
    volume.verify();
    pd.verify();
    root.verify();
    file.verify();
    exact_inventory(dir, {L"deployment-config.txt"});
    return cfg;
}

inline Enrollment load_protected_enrollment(const wstring& expected_enrollment_sha256,
                                            const wstring& expected_owner_sid) {
    req(hex(expected_enrollment_sha256, 64) && sid(expected_owner_sid));
    const wstring live_sid = current_process_owner_sid();
    req(live_sid == expected_owner_sid);
    const wstring drive = system_drive();
    const wstring program_data = drive + L"\\ProgramData";
    const wstring dir = program_data + L"\\AIOSObservationEnrollment";
    const wstring file_path = dir + L"\\owner-enrollment.txt";
    pin volume(drive + L"\\", true, false, false);
    pin pd(program_data, true, false, false);
    pin root(dir, true, true, false);
    pin file(file_path, false, true, false);
    exact_inventory(dir, {L"owner-enrollment.txt"});
    req(digest(file.lease.h, 8192) == expected_enrollment_sha256);
    const std::string text = read_bounded_ascii_lf(file.lease.h, 8192);
    enrollment_parse::EnrollmentRecord rec{};
    req(enrollment_parse::parse_enrollment_record(text, rec));
    const wstring rec_sid = widen_ascii(rec.owner_sid);
    req(rec_sid == expected_owner_sid && rec_sid == live_sid);
    volume.verify();
    pd.verify();
    root.verify();
    file.verify();
    exact_inventory(dir, {L"owner-enrollment.txt"});
    Enrollment out{};
    out.credential.id = std::move(rec.credential_id);
    out.credential.public_xy = rec.public_xy;
    out.owner = rec_sid;
    req(!out.credential.id.empty() && sid(out.owner));
    return out;
}

} // namespace scope_v2_ordinary_peer
