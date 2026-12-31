#include "issuer.hpp"
#include "crypto_win.hpp"
#include <webauthn.h>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>

#pragma comment(lib, "webauthn.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")

namespace scope_v2_ordinary_peer {
namespace {
constexpr wchar_t rp_w[] = L"aios-observation.localhost";
using crypto_win::Digest;
using crypto_win::EcContext;
using crypto_win::Signature;

bool verify(EcContext& crypto, const OwnerCredential& pin, const WEBAUTHN_ASSERTION& a,
            std::string_view expected_client_data) noexcept {
    const auto& id = a.Credential;
    const auto data = a.pbAuthenticatorData;
    if (a.dwVersion < WEBAUTHN_ASSERTION_VERSION_1 ||
        id.dwVersion != WEBAUTHN_CREDENTIAL_CURRENT_VERSION ||
        !id.pwszCredentialType ||
        wcscmp(id.pwszCredentialType, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY) != 0 ||
        id.cbId != pin.id.size() || !id.pbId ||
        std::memcmp(id.pbId, pin.id.data(), id.cbId) != 0 ||
        !data || a.cbAuthenticatorData != 37 ||
        !issuer_policy::assertion_shape(a.cbAuthenticatorData, data[32]) ||
        (a.pbUserId == nullptr) != (a.cbUserId == 0)) {
        return false;
    }

#if defined(WEBAUTHN_ASSERTION_VERSION_2)
    if (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_2) {
        if (a.Extensions.cExtensions != 0 || a.Extensions.pExtensions != nullptr ||
            a.cbCredLargeBlob != 0 || a.pbCredLargeBlob != nullptr ||
            a.dwCredLargeBlobStatus != WEBAUTHN_CRED_LARGE_BLOB_STATUS_NONE) {
            return false;
        }
    }
#endif
#if defined(WEBAUTHN_ASSERTION_VERSION_3)
    if (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3) {
        if (a.pHmacSecret != nullptr) return false;
    }
#endif
#if defined(WEBAUTHN_ASSERTION_VERSION_4)
    if (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_4) {
        if (!issuer_policy::assertion_transport_allowed(a.dwUsedTransport)) return false;
    }
#endif
#if defined(WEBAUTHN_ASSERTION_VERSION_5)
    if (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_5) {
        if (a.cbUnsignedExtensionOutputs != 0 || a.pbUnsignedExtensionOutputs != nullptr) {
            return false;
        }
    }
#endif

    // Compare returned clientDataJSON bytes (when exposed by the API version)
    // against the exact bytes constructed locally BEFORE hashing or verifying.
#if defined(WEBAUTHN_ASSERTION_VERSION_6)
    const unsigned char* ret_data =
        (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_6) ? a.pbClientDataJSON : nullptr;
    const unsigned long ret_size =
        (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_6) ? a.cbClientDataJSON : 0;
    const bool resp_json =
        (a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_6) &&
        (a.cbAuthenticationResponseJSON != 0 || a.pbAuthenticationResponseJSON != nullptr);
    if (!issuer_policy::returned_client_data_valid(
            a.dwVersion, WEBAUTHN_ASSERTION_VERSION_6, ret_data, ret_size,
            resp_json, expected_client_data)) {
        return false;
    }
    const std::string_view verified_client_data =
        ret_size ? std::string_view(reinterpret_cast<const char*>(ret_data), ret_size)
                 : expected_client_data;
#else
    // Fail closed if runtime returned v6+ assertion with clientDataJSON that
    // this older SDK header cannot inspect.
    if (a.dwVersion >= 6) return false;
    if (!issuer_policy::returned_client_data_valid(
            a.dwVersion, 6, nullptr, 0, false, expected_client_data)) {
        return false;
    }
    const std::string_view verified_client_data = expected_client_data;
#endif

    Digest rp_hash{}, client_hash{}, signed_hash{};
    Signature signature{};
    if (!crypto.hash(issuer_policy::rp_id, rp_hash) ||
        std::memcmp(data, rp_hash.data(), 32) != 0 ||
        !crypto.hash(verified_client_data, client_hash) ||
        !crypto_win::decode_der_es256_signature(a.pbSignature, a.cbSignature, signature)) {
        return false;
    }
    std::array<unsigned char, 69> message{};
    std::memcpy(message.data(), data, 37);
    std::memcpy(message.data() + 37, client_hash.data(), 32);
    return crypto.hash_bytes(message.data(), message.size(), signed_hash) &&
           crypto.verify_es256_digest(signed_hash, signature);
}

std::atomic_flag pending = ATOMIC_FLAG_INIT;
struct Reset {
    ~Reset() { pending.clear(); }
};
} // namespace

bool authenticate_observation(HWND owner, const OwnerCredential& pinned,
                              std::string_view canonical_scope,
                              std::uint64_t deadline_tick) noexcept {
    if (pending.test_and_set()) return false;
    Reset reset;
    try {
        const auto start = GetTickCount64();
        const auto active = [&] {
            return issuer_policy::active(start, GetTickCount64(), deadline_tick);
        };
        if (!active() || !crypto_win::trusted_window(owner) ||
            !issuer_policy::displayable(canonical_scope) ||
            pinned.id.empty() || pinned.id.size() > 1023) {
            return false;
        }
        const OwnerCredential pin = pinned;
        const std::string scope(canonical_scope);
        EcContext crypto;
        if (!crypto.open_p256(pin.public_xy)) return false;
        BOOL available = FALSE;
        if (WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&available) != S_OK ||
            !available || !active() || !crypto_win::trusted_window(owner)) {
            return false;
        }
        std::wstring scope_w;
        scope_w.reserve(scope.size());
        for (char c : scope) {
            scope_w.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
        }
        const std::wstring prompt =
            L"Approve one identity check and clean exit?\n"
            L"No VM, model request, or dispatch.\n\n" + scope_w;
        if (MessageBoxW(owner, prompt.c_str(), L"AI OS observation approval",
                        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES ||
            !active() || !crypto_win::trusted_window(owner)) {
            return false;
        }

        Digest nonce{}, challenge{};
        if (BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return false;
        }
        std::string binding = "AIOS/observation-only/v1\n";
        binding.append(reinterpret_cast<const char*>(nonce.data()), nonce.size());
        binding.append(scope);
        std::string url;
        std::string json;
        if (!crypto.hash(binding, challenge) ||
            !crypto_win::base64url_32(challenge, url) ||
            !issuer_policy::build_client_data("webauthn.get", url, json)) {
            return false;
        }
        WEBAUTHN_CLIENT_DATA client{
            WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            static_cast<DWORD>(json.size()),
            reinterpret_cast<PBYTE>(json.data()),
            WEBAUTHN_HASH_ALGORITHM_SHA_256
        };
        auto allowed = pin.id;
        WEBAUTHN_CREDENTIAL credential{
            WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            static_cast<DWORD>(allowed.size()),
            allowed.data(),
            WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY
        };
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
        options.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1;
        options.CredentialList = {1, &credential};
        options.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
        options.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        const auto now = GetTickCount64();
        if (!issuer_policy::active(start, now, deadline_tick) ||
            !crypto_win::trusted_window(owner)) {
            return false;
        }
        options.dwTimeoutMilliseconds = static_cast<DWORD>(deadline_tick - now);
        PWEBAUTHN_ASSERTION raw = nullptr;
        const HRESULT hr = WebAuthNAuthenticatorGetAssertion(owner, rp_w, &client, &options, &raw);
        std::unique_ptr<WEBAUTHN_ASSERTION, decltype(&WebAuthNFreeAssertion)> held(
            raw, WebAuthNFreeAssertion);
        return hr == S_OK && raw && active() && verify(crypto, pin, *raw, json) && active();
    } catch (...) {
        return false;
    }
}
} // namespace scope_v2_ordinary_peer
