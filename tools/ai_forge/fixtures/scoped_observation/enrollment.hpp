#pragma once
#include "enrollment_parse.hpp"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>

namespace scope_v2_ordinary_peer {

// Performs interactive platform WebAuthn ES256 registration on the visible
// trusted owner window thread, validates RP, challenge, returned clientDataJSON,
// strict attestation ("packed" or "tpm"), and binds the record to the live SID.
bool enroll_owner_credential(HWND owner,
                             std::wstring_view expected_owner_sid,
                             std::uint64_t deadline_tick,
                             enrollment_parse::EnrollmentRecord& out,
                             std::string& canonical_record_text) noexcept;

} // namespace scope_v2_ordinary_peer
