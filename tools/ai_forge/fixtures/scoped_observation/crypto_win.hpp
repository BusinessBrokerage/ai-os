#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

namespace scope_v2_ordinary_peer::crypto_win {

using Digest = std::array<BYTE, 32>;
using Signature = std::array<BYTE, 64>;

struct AlgHandle {
    BCRYPT_ALG_HANDLE h{};
    ~AlgHandle() {
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
    AlgHandle() = default;
    AlgHandle(const AlgHandle&) = delete;
    AlgHandle& operator=(const AlgHandle&) = delete;
};

struct KeyHandle {
    BCRYPT_KEY_HANDLE h{};
    ~KeyHandle() {
        if (h) BCryptDestroyKey(h);
    }
    KeyHandle() = default;
    KeyHandle(const KeyHandle&) = delete;
    KeyHandle& operator=(const KeyHandle&) = delete;
};

struct EcContext {
    AlgHandle sha;
    AlgHandle ec;
    KeyHandle key;

    bool open_algorithms() noexcept {
        return BCryptOpenAlgorithmProvider(&sha.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
               BCryptOpenAlgorithmProvider(&ec.h, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0;
    }

    bool open_p256(const Signature& public_xy) noexcept {
        if (!open_algorithms()) return false;
        struct Blob {
            BCRYPT_ECCKEY_BLOB header;
            Signature xy;
        };
        Blob blob{{BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32}, public_xy};
        static_assert(sizeof(blob) == sizeof(blob.header) + 64);
        return BCryptImportKeyPair(ec.h, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key.h,
                                   reinterpret_cast<PUCHAR>(&blob), sizeof(blob), 0) == 0;
    }

    bool hash(std::string_view input, Digest& out) const noexcept {
        if (!sha.h || input.size() > 65536) return false;
        return BCryptHash(sha.h, nullptr, 0,
                          reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                          static_cast<ULONG>(input.size()), out.data(),
                          static_cast<ULONG>(out.size())) == 0;
    }

    bool hash_bytes(const unsigned char* data, std::size_t len, Digest& out) const noexcept {
        if (!sha.h || (data == nullptr && len != 0) || len > 65536) return false;
        return BCryptHash(sha.h, nullptr, 0,
                          reinterpret_cast<PUCHAR>(const_cast<unsigned char*>(data)),
                          static_cast<ULONG>(len), out.data(),
                          static_cast<ULONG>(out.size())) == 0;
    }

    bool verify_es256_digest(const Digest& digest, const Signature& sig) const noexcept {
        if (!key.h) return false;
        return BCryptVerifySignature(key.h, nullptr,
                                     const_cast<PUCHAR>(digest.data()),
                                     static_cast<ULONG>(digest.size()),
                                     const_cast<PUCHAR>(sig.data()),
                                     static_cast<ULONG>(sig.size()), 0) == 0;
    }
};

// WebAuthn ES256 uses DER. CryptoAPI returns little-endian unsigned integers.
// Require an exact DER encoding round-trip and non-zero r, s before CNG verification.
inline bool decode_der_es256_signature(const unsigned char* der,
                                       unsigned long der_len,
                                       Signature& result) noexcept {
    result.fill(0);
    if (!der || der_len < 8 || der_len > 72) return false;
    CERT_ECC_SIGNATURE* decoded = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ECC_SIGNATURE, der, der_len,
                             CRYPT_DECODE_ALLOC_FLAG, nullptr, &decoded, &size)) {
        return false;
    }
    std::unique_ptr<CERT_ECC_SIGNATURE, decltype(&LocalFree)> held(decoded, LocalFree);
    if (!decoded || size < sizeof(*decoded)) return false;
    BYTE encoded[72]{};
    DWORD encoded_size = sizeof(encoded);
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ECC_SIGNATURE, decoded, 0, nullptr,
                             encoded, &encoded_size) ||
        encoded_size != der_len || std::memcmp(encoded, der, encoded_size) != 0) {
        return false;
    }
    const auto copy_component = [](const CRYPT_UINT_BLOB& value, BYTE* end) noexcept {
        if (!value.pbData || value.cbData == 0 || value.cbData > 32) return false;
        bool nonzero = false;
        for (DWORD i = 0; i < value.cbData; ++i) {
            if (value.pbData[i] != 0) nonzero = true;
        }
        if (!nonzero) return false;
        std::reverse_copy(value.pbData, value.pbData + value.cbData, end - value.cbData);
        return true;
    };
    return copy_component(decoded->r, result.data() + 32) &&
           copy_component(decoded->s, result.data() + 64);
}

inline bool base64url_32(const Digest& digest, std::string& out) {
    char encoded[45]{};
    DWORD length = sizeof(encoded);
    if (!CryptBinaryToStringA(digest.data(), static_cast<DWORD>(digest.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              encoded, &length) ||
        length != 44 || encoded[43] != '=') {
        return false;
    }
    out.assign(encoded, 43);
    std::replace(out.begin(), out.end(), '+', '-');
    std::replace(out.begin(), out.end(), '/', '_');
    return out.size() == 43;
}

inline bool trusted_window(HWND window) noexcept {
    DWORD pid = 0;
    return window && GetWindowThreadProcessId(window, &pid) == GetCurrentThreadId() &&
           pid == GetCurrentProcessId() && GetAncestor(window, GA_ROOT) == window &&
           IsWindowVisible(window) && IsWindowEnabled(window) && !IsIconic(window) &&
           GetForegroundWindow() == window;
}

} // namespace scope_v2_ordinary_peer::crypto_win
