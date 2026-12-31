#pragma once
#include "issuer_policy.hpp"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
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
    std::array<unsigned char, 64> public_xy{};
};

// Use only from the trusted owner window thread. The calling host must bind
// the exact immutable scope to one pending operation and consume it once.
// No external assertion input, transferable receipt, or persisted authority.
bool authenticate_observation(HWND owner, const OwnerCredential& pinned,
                              std::string_view canonical_scope,
                              std::uint64_t deadline_tick) noexcept;
}
