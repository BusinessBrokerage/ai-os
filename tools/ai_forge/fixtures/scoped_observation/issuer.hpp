#pragma once
#include <windows.h>
#include <array>
#include <cstdint>
#include <string_view>
#include <vector>

namespace scope_v2_ordinary_peer {
// Offline enrollment must bind this exact platform ES256 credential to the
// approved SID and RP. Never take either field from the requester.
struct OwnerCredential {
    std::vector<unsigned char> id;
    std::array<unsigned char,64> public_xy{};
};

namespace issuer_policy {
constexpr bool displayable(std::string_view text) noexcept {
    if (text.empty() || text.size()>4096) return false;
    bool content=false;
    for (char c : text) {
        if (c!='\n' && (c<' ' || c>'~')) return false;
        if (c>' ') content=true;
    }
    return content;
}
// Fixed WebAuthn assertion layout, no extensions, no backup credentials.
// Exactly user presence and user verification. Reject all unknown flags.
constexpr bool assertion_shape(unsigned long length, unsigned char flags) noexcept {
    return length==37 && flags==0x05;
}
constexpr bool active(std::uint64_t start, std::uint64_t now, std::uint64_t end) noexcept {
    return start<=now && now<end && end-start<=240000;
}
}

// Use only from the trusted owner window thread. The calling host must bind
// the exact immutable scope to one pending operation and consume it once.
// No external assertion input, transferable receipt, or persisted authority.
bool authenticate_observation(HWND owner, const OwnerCredential& pinned,
                              std::string_view canonical_scope,
                              std::uint64_t deadline_tick) noexcept;
}
