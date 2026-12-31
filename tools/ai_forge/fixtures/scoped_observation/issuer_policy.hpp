#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace scope_v2_ordinary_peer::issuer_policy {

constexpr std::string_view rp_id = "aios-observation.localhost";
constexpr std::string_view expected_origin = "https://aios-observation.localhost";
constexpr std::size_t max_client_data_size = 8192;

constexpr bool displayable(std::string_view text) noexcept {
    if (text.empty() || text.size() > 4096) return false;
    bool content = false;
    for (char c : text) {
        if (c != '\n' && (c < ' ' || c > '~')) return false;
        if (c > ' ') content = true;
    }
    return content;
}

// Fixed WebAuthn assertion layout, no extensions, no backup credentials.
// Exactly user presence and user verification. Reject all unknown flags.
constexpr bool assertion_shape(unsigned long length, unsigned char flags) noexcept {
    return length == 37 && flags == 0x05;
}

constexpr bool active(std::uint64_t start, std::uint64_t now, std::uint64_t end) noexcept {
    return start <= now && now < end && end - start <= 240000;
}

constexpr bool is_base64url_challenge(std::string_view s) noexcept {
    if (s.size() != 43) return false;
    for (char c : s) {
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        const bool digit = (c >= '0' && c <= '9');
        if (!alpha && !digit && c != '-' && c != '_') return false;
    }
    return true;
}

inline bool build_client_data(std::string_view type,
                              std::string_view challenge_b64url,
                              std::string& out) {
    out.clear();
    if ((type != "webauthn.get" && type != "webauthn.create") ||
        !is_base64url_challenge(challenge_b64url)) {
        return false;
    }
    out.reserve(type.size() + challenge_b64url.size() + expected_origin.size() + 64);
    out = "{\"type\":\"";
    out.append(type);
    out.append("\",\"challenge\":\"");
    out.append(challenge_b64url);
    out.append("\",\"origin\":\"");
    out.append(expected_origin);
    out.append("\",\"crossOrigin\":false}");
    return out.size() <= max_client_data_size;
}

constexpr bool returned_client_data_valid(unsigned long struct_version,
                                          unsigned long client_data_version,
                                          const unsigned char* returned_data,
                                          unsigned long returned_size,
                                          bool response_json_present,
                                          std::string_view expected_client_data) noexcept {
    if (expected_client_data.empty() || expected_client_data.size() > max_client_data_size) {
        return false;
    }
    if ((returned_data == nullptr) != (returned_size == 0)) {
        return false;
    }
    if (struct_version < client_data_version) {
        return returned_data == nullptr && returned_size == 0 && !response_json_present;
    }
    if (returned_size == 0) {
        return !response_json_present;
    }
    if (returned_size != expected_client_data.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (std::size_t i = 0; i < expected_client_data.size(); ++i) {
        diff = static_cast<unsigned char>(
            diff | (returned_data[i] ^ static_cast<unsigned char>(expected_client_data[i])));
    }
    return diff == 0;
}

// Platform authenticator transport only (0 = unspecified by older Windows builds,
// 0x10 = WEBAUTHN_CTAP_TRANSPORT_INTERNAL).
constexpr bool assertion_transport_allowed(unsigned long dw_used_transport) noexcept {
    return dw_used_transport == 0 || dw_used_transport == 0x10;
}

} // namespace scope_v2_ordinary_peer::issuer_policy
