#include "enrollment.hpp"
#include "crypto_win.hpp"
#include <sddl.h>
#include <webauthn.h>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib, "webauthn.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")

namespace scope_v2_ordinary_peer {
namespace {
constexpr wchar_t rp_w[] = L"aios-observation.localhost";
constexpr wchar_t rp_name_w[] = L"AI OS Observation Approval";
using crypto_win::Digest;
using crypto_win::EcContext;
using crypto_win::Signature;

struct HandleGuard {
    HANDLE h{nullptr};
    ~HandleGuard() {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
    }
    HandleGuard() = default;
    explicit HandleGuard(HANDLE v) : h(v) {}
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
};

struct CertGuard {
    PCCERT_CONTEXT ctx{nullptr};
    ~CertGuard() {
        if (ctx) CertFreeCertificateContext(ctx);
    }
    CertGuard() = default;
    explicit CertGuard(PCCERT_CONTEXT c) : ctx(c) {}
    CertGuard(const CertGuard&) = delete;
    CertGuard& operator=(const CertGuard&) = delete;
};

bool sid_in_buffer(const unsigned char* base, std::size_t size, PSID sid_ptr) noexcept {
    if (!base || !sid_ptr || size < 8) return false;
    const auto* s = static_cast<const unsigned char*>(sid_ptr);
    if (s < base || static_cast<std::size_t>(s - base) > size - 8) return false;
    const std::size_t remaining = size - static_cast<std::size_t>(s - base);
    if (s[1] > SID_MAX_SUB_AUTHORITIES || 8u + 4u * static_cast<std::size_t>(s[1]) > remaining) {
        return false;
    }
    return IsValidSid(sid_ptr) != FALSE;
}

bool current_process_sid_ascii(std::string& out_ascii, std::wstring& out_wide) noexcept {
    out_ascii.clear();
    out_wide.clear();
    HANDLE thread_token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thread_token)) {
        CloseHandle(thread_token);
        return false;
    }
    if (GetLastError() != ERROR_NO_TOKEN) return false;
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    HandleGuard token(raw_token);
    std::array<unsigned char, 1024> buf{};
    DWORD needed = 0;
    if (!GetTokenInformation(token.h, TokenUser, buf.data(),
                             static_cast<DWORD>(buf.size()), &needed) ||
        needed < sizeof(TOKEN_USER) || needed > buf.size()) {
        return false;
    }
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
    if (!sid_in_buffer(buf.data(), needed, user->User.Sid)) return false;
    LPWSTR sid_str = nullptr;
    if (!ConvertSidToStringSidW(user->User.Sid, &sid_str) || !sid_str) return false;
    std::unique_ptr<wchar_t, decltype(&LocalFree)> held(sid_str, LocalFree);
    out_wide = sid_str;
    for (wchar_t c : out_wide) {
        if (c < 32 || c > 126) {
            out_wide.clear();
            return false;
        }
        out_ascii.push_back(static_cast<char>(c));
    }
    return enrollment_parse::valid_windows_sid(out_ascii);
}

bool import_x5c_leaf_key(const enrollment_parse::ByteSpan& leaf,
                         BCRYPT_KEY_HANDLE& out_key) noexcept {
    out_key = nullptr;
    if (!leaf.ptr || leaf.len == 0 || leaf.len > 8192) return false;
    PCCERT_CONTEXT raw_cert = CertCreateCertificateContext(
        X509_ASN_ENCODING, leaf.ptr, static_cast<DWORD>(leaf.len));
    if (!raw_cert) return false;
    CertGuard cert(raw_cert);
    if (!cert.ctx->pCertInfo) return false;
    return CryptImportPublicKeyInfoEx2(
        X509_ASN_ENCODING, &cert.ctx->pCertInfo->SubjectPublicKeyInfo,
        0, nullptr, &out_key) != FALSE && out_key != nullptr;
}

bool verify_packed_attestation(EcContext& crypto,
                               const enrollment_parse::ParsedAttestationObject& obj,
                               const Digest& signed_hash,
                               const Signature& cred_xy) {
    enrollment_parse::PackedAttStmt stmt{};
    if (!enrollment_parse::parse_packed_att_stmt(obj.att_stmt, obj.att_stmt_len, stmt)) {
        return false;
    }
    Signature sig{};
    if (!crypto_win::decode_der_es256_signature(
            stmt.sig.ptr, static_cast<unsigned long>(stmt.sig.len), sig)) {
        return false;
    }
    if (stmt.x5c.empty()) {
        // Packed self-attestation: verify using the credential's own P-256 key.
        (void)cred_xy;
        return crypto.verify_es256_digest(signed_hash, sig);
    }
    BCRYPT_KEY_HANDLE raw_cert_key = nullptr;
    if (!import_x5c_leaf_key(stmt.x5c[0], raw_cert_key)) return false;
    crypto_win::KeyHandle cert_key;
    cert_key.h = raw_cert_key;
    return BCryptVerifySignature(cert_key.h, nullptr,
                                 const_cast<PUCHAR>(signed_hash.data()),
                                 static_cast<ULONG>(signed_hash.size()),
                                 sig.data(), static_cast<ULONG>(sig.size()), 0) == 0;
}

bool verify_tpm_attestation(EcContext& crypto,
                            const enrollment_parse::ParsedAttestationObject& obj,
                            const Digest& att_to_be_signed_hash,
                            const Signature& cred_xy) {
    enrollment_parse::TpmAttStmt stmt{};
    if (!enrollment_parse::parse_tpm_att_stmt(obj.att_stmt, obj.att_stmt_len, stmt)) {
        return false;
    }
    enrollment_parse::Digest expected_extra{};
    std::memcpy(expected_extra.data(), att_to_be_signed_hash.data(), 32);
    if (!enrollment_parse::parse_tpm_cert_info(
            stmt.cert_info.ptr, stmt.cert_info.len, expected_extra,
            stmt.pub_area.ptr, stmt.pub_area.len)) {
        return false;
    }
    if (!enrollment_parse::parse_tpm_pub_area_p256(
            stmt.pub_area.ptr, stmt.pub_area.len, cred_xy.data())) {
        return false;
    }
    Digest cert_info_hash{};
    if (!crypto.hash_bytes(stmt.cert_info.ptr, stmt.cert_info.len, cert_info_hash)) {
        return false;
    }
    BCRYPT_KEY_HANDLE raw_cert_key = nullptr;
    if (!import_x5c_leaf_key(stmt.x5c[0], raw_cert_key)) return false;
    crypto_win::KeyHandle cert_key;
    cert_key.h = raw_cert_key;
    if (stmt.alg == -7) {
        Signature sig{};
        if (!crypto_win::decode_der_es256_signature(
                stmt.sig.ptr, static_cast<unsigned long>(stmt.sig.len), sig)) {
            return false;
        }
        return BCryptVerifySignature(cert_key.h, nullptr,
                                     cert_info_hash.data(), static_cast<ULONG>(cert_info_hash.size()),
                                     sig.data(), static_cast<ULONG>(sig.size()), 0) == 0;
    }
    if (stmt.alg == -257) {
        BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
        return BCryptVerifySignature(cert_key.h, &padding,
                                     cert_info_hash.data(), static_cast<ULONG>(cert_info_hash.size()),
                                     const_cast<PUCHAR>(stmt.sig.ptr),
                                     static_cast<ULONG>(stmt.sig.len),
                                     BCRYPT_PAD_PKCS1) == 0;
    }
    return false;
}

bool verify_attestation(const WEBAUTHN_CREDENTIAL_ATTESTATION& att,
                        std::string_view expected_client_data,
                        const std::string& owner_sid,
                        enrollment_parse::EnrollmentRecord& out,
                        std::string& canonical_record_text) {
    out = {};
    canonical_record_text.clear();
    if (att.dwVersion < WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_1 ||
        !att.pwszFormatType || !att.pbAuthenticatorData || att.cbAuthenticatorData < 56 ||
        !att.pbAttestationObject || att.cbAttestationObject == 0 ||
        !att.pbCredentialId || att.cbCredentialId == 0 || att.cbCredentialId > 1023) {
        return false;
    }
#if defined(WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_2)
    if (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_2) {
        if (att.Extensions.cExtensions != 0 || att.Extensions.pExtensions != nullptr) {
            return false;
        }
    }
#endif
#if defined(WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3)
    if (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_3) {
        if (!issuer_policy::assertion_transport_allowed(att.dwUsedTransport)) return false;
    }
#endif
#if defined(WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_6)
    if (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_6) {
        if (att.cbUnsignedExtensionOutputs != 0 || att.pbUnsignedExtensionOutputs != nullptr) {
            return false;
        }
    }
#endif

    // Compare returned clientDataJSON bytes BEFORE hashing or verifying attestation.
#if defined(WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8)
    const unsigned char* ret_data =
        (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8) ? att.pbClientDataJSON : nullptr;
    const unsigned long ret_size =
        (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8) ? att.cbClientDataJSON : 0;
    const bool resp_json =
        (att.dwVersion >= WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8) &&
        (att.cbRegistrationResponseJSON != 0 || att.pbRegistrationResponseJSON != nullptr);
    if (!issuer_policy::returned_client_data_valid(
            att.dwVersion, WEBAUTHN_CREDENTIAL_ATTESTATION_VERSION_8, ret_data, ret_size,
            resp_json, expected_client_data)) {
        return false;
    }
    const std::string_view verified_client_data =
        ret_size ? std::string_view(reinterpret_cast<const char*>(ret_data), ret_size)
                 : expected_client_data;
#else
    if (att.dwVersion >= 8) return false;
    if (!issuer_policy::returned_client_data_valid(
            att.dwVersion, 8, nullptr, 0, false, expected_client_data)) {
        return false;
    }
    const std::string_view verified_client_data = expected_client_data;
#endif

    enrollment_parse::ParsedAttestationObject obj{};
    if (!enrollment_parse::parse_attestation_object(
            att.pbAttestationObject, att.cbAttestationObject, obj)) {
        return false;
    }
    const bool fmt_matches =
        (obj.fmt == "packed" && wcscmp(att.pwszFormatType, WEBAUTHN_ATTESTATION_TYPE_PACKED) == 0) ||
        (obj.fmt == "tpm" && wcscmp(att.pwszFormatType, WEBAUTHN_ATTESTATION_TYPE_TPM) == 0);
    if (!fmt_matches) return false;
    if (obj.auth_data_len != att.cbAuthenticatorData ||
        std::memcmp(obj.auth_data, att.pbAuthenticatorData, obj.auth_data_len) != 0) {
        return false;
    }
    if ((att.cbAttestation == 0) != (att.pbAttestation == nullptr)) {
        return false;
    }
    if (att.cbAttestation != 0 &&
        (att.cbAttestation != obj.att_stmt_len ||
         std::memcmp(att.pbAttestation, obj.att_stmt, obj.att_stmt_len) != 0)) {
        return false;
    }

    enrollment_parse::ParsedRegistrationAuthData auth{};
    if (!enrollment_parse::parse_registration_auth_data(
            obj.auth_data, obj.auth_data_len, auth)) {
        return false;
    }
    if (auth.credential_id.size() != att.cbCredentialId ||
        std::memcmp(auth.credential_id.data(), att.pbCredentialId, att.cbCredentialId) != 0) {
        return false;
    }

    EcContext crypto;
    if (!crypto.open_p256(auth.public_xy)) return false;
    Digest client_hash{}, signed_hash{};
    if (!crypto.hash(verified_client_data, client_hash)) return false;
    std::vector<unsigned char> signed_bytes;
    signed_bytes.reserve(obj.auth_data_len + 32);
    signed_bytes.insert(signed_bytes.end(), obj.auth_data, obj.auth_data + obj.auth_data_len);
    signed_bytes.insert(signed_bytes.end(), client_hash.begin(), client_hash.end());
    if (!crypto.hash_bytes(signed_bytes.data(), signed_bytes.size(), signed_hash)) {
        return false;
    }

    const bool att_ok = (obj.fmt == "packed")
        ? verify_packed_attestation(crypto, obj, signed_hash, auth.public_xy)
        : verify_tpm_attestation(crypto, obj, signed_hash, auth.public_xy);
    if (!att_ok) return false;

    out.owner_sid = owner_sid;
    out.credential_id = std::move(auth.credential_id);
    out.public_xy = auth.public_xy;
    out.attestation_fmt = std::string(obj.fmt);
    return enrollment_parse::format_enrollment_record(out, canonical_record_text);
}

std::atomic_flag pending = ATOMIC_FLAG_INIT;
struct Reset {
    ~Reset() { pending.clear(); }
};
} // namespace

bool enroll_owner_credential(HWND owner,
                             std::wstring_view expected_owner_sid,
                             std::uint64_t deadline_tick,
                             enrollment_parse::EnrollmentRecord& out,
                             std::string& canonical_record_text) noexcept {
    out = {};
    canonical_record_text.clear();
    if (pending.test_and_set()) return false;
    Reset reset;
    try {
        const auto start = GetTickCount64();
        const auto active = [&] {
            return issuer_policy::active(start, GetTickCount64(), deadline_tick);
        };
        std::string sid_ascii;
        std::wstring sid_wide;
        if (!active() || !crypto_win::trusted_window(owner) ||
            !current_process_sid_ascii(sid_ascii, sid_wide) ||
            sid_wide != expected_owner_sid) {
            return false;
        }
        EcContext crypto;
        if (!crypto.open_algorithms()) return false;
        BOOL available = FALSE;
        if (WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&available) != S_OK ||
            !available || !active() || !crypto_win::trusted_window(owner)) {
            return false;
        }

        Digest nonce{}, challenge{}, user_id{};
        if (BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        std::string binding = "AIOS/observation-enroll/v1\n";
        binding.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
        binding.append(sid_ascii);
        std::string user_binding = "AIOS/observation-user/v1\n" + sid_ascii;
        std::string challenge_b64url;
        std::string json;
        if (!crypto.hash(binding, challenge) ||
            !crypto.hash(user_binding, user_id) ||
            !crypto_win::base64url_32(challenge, challenge_b64url) ||
            !issuer_policy::build_client_data("webauthn.create", challenge_b64url, json)) {
            return false;
        }

        WEBAUTHN_RP_ENTITY_INFORMATION rp_info{
            WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            rp_w,
            rp_name_w,
            nullptr
        };
        WEBAUTHN_USER_ENTITY_INFORMATION user_info{
            WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            static_cast<DWORD>(user_id.size()),
            user_id.data(),
            sid_wide.c_str(),
            nullptr,
            L"AI OS Observation Owner"
        };
        WEBAUTHN_COSE_CREDENTIAL_PARAMETER es256_param{
            WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256
        };
        WEBAUTHN_COSE_CREDENTIAL_PARAMETERS pub_key_params{1, &es256_param};
        WEBAUTHN_CLIENT_DATA client{
            WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            static_cast<DWORD>(json.size()),
            reinterpret_cast<PBYTE>(json.data()),
            WEBAUTHN_HASH_ALGORITHM_SHA_256
        };
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS options{};
        options.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_1;
        options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
        options.bRequireResidentKey = FALSE;
        options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        options.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT;
        const auto now = GetTickCount64();
        if (!issuer_policy::active(start, now, deadline_tick) ||
            !crypto_win::trusted_window(owner)) {
            return false;
        }
        options.dwTimeoutMilliseconds = static_cast<DWORD>(deadline_tick - now);
        PWEBAUTHN_CREDENTIAL_ATTESTATION raw = nullptr;
        const HRESULT hr = WebAuthNAuthenticatorMakeCredential(
            owner, &rp_info, &user_info, &pub_key_params, &client, &options, &raw);
        std::unique_ptr<WEBAUTHN_CREDENTIAL_ATTESTATION, decltype(&WebAuthNFreeCredentialAttestation)> held(
            raw, WebAuthNFreeCredentialAttestation);
        if (hr != S_OK || !raw || !active()) return false;
        if (!verify_attestation(*raw, json, sid_ascii, out, canonical_record_text) || !active()) {
            out = {};
            canonical_record_text.clear();
            return false;
        }
        return true;
    } catch (...) {
        out = {};
        canonical_record_text.clear();
        return false;
    }
}

} // namespace scope_v2_ordinary_peer
