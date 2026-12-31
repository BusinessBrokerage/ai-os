#include "issuer.hpp"
#include <bcrypt.h>
#include <wincrypt.h>
#include <webauthn.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <string>

#pragma comment(lib,"webauthn.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"user32.lib")

namespace scope_v2_ordinary_peer {
namespace {
constexpr char rp[]="aios-observation.localhost";
constexpr wchar_t rp_w[]=L"aios-observation.localhost";
using Digest=std::array<BYTE,32>;
using Signature=std::array<BYTE,64>;

struct Crypto {
    BCRYPT_ALG_HANDLE sha{}, ec{};
    BCRYPT_KEY_HANDLE key{};
    ~Crypto() {
        if (key) BCryptDestroyKey(key);
        if (ec) BCryptCloseAlgorithmProvider(ec,0);
        if (sha) BCryptCloseAlgorithmProvider(sha,0);
    }
    bool open(const OwnerCredential& pin) {
        struct Blob { BCRYPT_ECCKEY_BLOB header; Signature xy; };
        Blob blob{{BCRYPT_ECDSA_PUBLIC_P256_MAGIC,32},pin.public_xy};
        static_assert(sizeof(blob)==sizeof(blob.header)+64);
        return BCryptOpenAlgorithmProvider(&sha,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0 &&
               BCryptOpenAlgorithmProvider(&ec,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)>=0 &&
               BCryptImportKeyPair(ec,nullptr,BCRYPT_ECCPUBLIC_BLOB,&key,
                   reinterpret_cast<PUCHAR>(&blob),sizeof(blob),0)>=0;
    }
    bool hash(std::string_view input,Digest& out) const {
        return input.size()<=8192 && BCryptHash(sha,nullptr,0,
            reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
            static_cast<ULONG>(input.size()),out.data(),32)>=0;
    }
};

// WebAuthn ES256 uses DER. CryptoAPI returns little-endian unsigned
// integers. Require an exact encoding round trip before CNG verification.
bool decode_signature(const WEBAUTHN_ASSERTION& a,Signature& result) {
    if (!a.pbSignature || a.cbSignature<8 || a.cbSignature>72) return false;
    CERT_ECC_SIGNATURE* decoded=nullptr;
    DWORD size=0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING,X509_ECC_SIGNATURE,a.pbSignature,
        a.cbSignature,CRYPT_DECODE_ALLOC_FLAG,nullptr,&decoded,&size)) return false;
    std::unique_ptr<CERT_ECC_SIGNATURE,decltype(&LocalFree)> held(decoded,LocalFree);
    if (!decoded || size<sizeof(*decoded)) return false;
    BYTE encoded[72]{};
    DWORD encoded_size=sizeof(encoded);
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING,X509_ECC_SIGNATURE,decoded,0,nullptr,
        encoded,&encoded_size) || encoded_size!=a.cbSignature ||
        std::memcmp(encoded,a.pbSignature,encoded_size)!=0) return false;
    const auto copy=[](const CRYPT_UINT_BLOB& value,BYTE* end) {
        if (!value.pbData || !value.cbData || value.cbData>32) return false;
        std::reverse_copy(value.pbData,value.pbData+value.cbData,end-value.cbData);
        return true;
    };
    return copy(decoded->r,result.data()+32) && copy(decoded->s,result.data()+64);
}

bool trusted_window(HWND window) {
    DWORD pid=0;
    return window && GetWindowThreadProcessId(window,&pid)==GetCurrentThreadId() &&
        pid==GetCurrentProcessId() && GetAncestor(window,GA_ROOT)==window &&
        IsWindowVisible(window) && IsWindowEnabled(window) && !IsIconic(window) &&
        GetForegroundWindow()==window;
}

bool verify(Crypto& crypto,const OwnerCredential& pin,const WEBAUTHN_ASSERTION& a,
            const Digest& client_hash) {
    const auto& id=a.Credential;
    const auto data=a.pbAuthenticatorData;
    if (a.dwVersion<1 || id.dwVersion!=WEBAUTHN_CREDENTIAL_CURRENT_VERSION ||
        !id.pwszCredentialType || wcscmp(id.pwszCredentialType,WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY)!=0 ||
        id.cbId!=pin.id.size() || !id.pbId || std::memcmp(id.pbId,pin.id.data(),id.cbId)!=0 ||
        !data || a.cbAuthenticatorData!=37 ||
        !issuer_policy::assertion_shape(a.cbAuthenticatorData,data[32])) return false;
    Digest rp_hash{}, signed_hash{};
    Signature signature{};
    if (!crypto.hash(rp,rp_hash) || std::memcmp(data,rp_hash.data(),32)!=0 ||
        !decode_signature(a,signature)) return false;
    std::string message(reinterpret_cast<const char*>(data),a.cbAuthenticatorData);
    message.append(reinterpret_cast<const char*>(client_hash.data()),client_hash.size());
    return crypto.hash(message,signed_hash) &&
        BCryptVerifySignature(crypto.key,nullptr,signed_hash.data(),32,signature.data(),64,0)>=0;
}

std::atomic_flag pending=ATOMIC_FLAG_INIT;
struct Reset { ~Reset(){pending.clear();} };
}

bool authenticate_observation(HWND owner,const OwnerCredential& pinned,
                              std::string_view canonical_scope,std::uint64_t deadline_tick) noexcept {
    if (pending.test_and_set()) return false;
    Reset reset;
    try {
        const auto start=GetTickCount64();
        const auto active=[&]{return issuer_policy::active(start,GetTickCount64(),deadline_tick);};
        if (!active() || !trusted_window(owner) || !issuer_policy::displayable(canonical_scope) ||
            pinned.id.empty() || pinned.id.size()>1023) return false;
        const OwnerCredential pin=pinned;
        const std::string scope(canonical_scope);
        Crypto crypto;
        if (!crypto.open(pin)) return false;
        BOOL available=FALSE;
        if (WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(&available)!=S_OK ||
            !available || !active() || !trusted_window(owner)) return false;
        const std::wstring prompt=L"Approve one identity check and clean exit?\n"
            L"No VM, model request, or dispatch.\n\n"+std::wstring(scope.begin(),scope.end());
        if (MessageBoxW(owner,prompt.c_str(),L"AI OS observation approval",
            MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES ||
            !active() || !trusted_window(owner)) return false;

        Digest nonce{},challenge{},client_hash{};
        if (BCryptGenRandom(nullptr,nonce.data(),32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0) return false;
        std::string binding="AIOS/observation-only/v1\n";
        binding.append(reinterpret_cast<const char*>(nonce.data()),nonce.size());
        binding.append(scope);
        if (!crypto.hash(binding,challenge)) return false;
        char encoded[45]{};
        DWORD length=sizeof(encoded);
        if (!CryptBinaryToStringA(challenge.data(),32,CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,
            encoded,&length) || length!=44 || encoded[43]!='=') return false;
        std::string url(encoded,43);
        std::replace(url.begin(),url.end(),'+','-');
        std::replace(url.begin(),url.end(),'/','_');
        std::string json="{\"type\":\"webauthn.get\",\"challenge\":\""+url+
            "\",\"origin\":\"https://"+rp+"\",\"crossOrigin\":false}";
        if (!crypto.hash(json,client_hash)) return false;
        WEBAUTHN_CLIENT_DATA client{WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            static_cast<DWORD>(json.size()),reinterpret_cast<PBYTE>(json.data()),WEBAUTHN_HASH_ALGORITHM_SHA_256};
        auto allowed=pin.id;
        WEBAUTHN_CREDENTIAL credential{WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            static_cast<DWORD>(allowed.size()),allowed.data(),WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY};
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS options{};
        options.dwVersion=WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1;
        options.CredentialList={1,&credential};
        options.dwAuthenticatorAttachment=WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM;
        options.dwUserVerificationRequirement=WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        const auto now=GetTickCount64();
        if (!issuer_policy::active(start,now,deadline_tick) || !trusted_window(owner)) return false;
        options.dwTimeoutMilliseconds=static_cast<DWORD>(deadline_tick-now);
        PWEBAUTHN_ASSERTION raw=nullptr;
        const HRESULT hr=WebAuthNAuthenticatorGetAssertion(owner,rp_w,&client,&options,&raw);
        std::unique_ptr<WEBAUTHN_ASSERTION,decltype(&WebAuthNFreeAssertion)> held(raw,WebAuthNFreeAssertion);
        return hr==S_OK && raw && active() && verify(crypto,pin,*raw,client_hash) && active();
    } catch (...) { return false; }
}
}
