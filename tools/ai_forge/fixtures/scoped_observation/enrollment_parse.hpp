#pragma once
#include "issuer_policy.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace scope_v2_ordinary_peer::enrollment_parse {

using Digest = std::array<unsigned char, 32>;

constexpr std::uint32_t rotr32(std::uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32u - n));
}

// Pure FIPS 180-4 SHA-256 for platform-independent verification and tests.
inline Digest sha256(const unsigned char* data, std::size_t len) noexcept {
    static constexpr std::uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    std::uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    const auto compress = [&](const unsigned char* block) noexcept {
        std::uint32_t w[64]{};
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                   (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<std::uint32_t>(block[i * 4 + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        std::uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            const std::uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    std::size_t offset = 0;
    while (len - offset >= 64) {
        compress(data + offset);
        offset += 64;
    }
    unsigned char tail[128]{};
    const std::size_t rem = len - offset;
    for (std::size_t i = 0; i < rem; ++i) tail[i] = data[offset + i];
    tail[rem] = 0x80u;
    const std::size_t pad_len = (rem < 56) ? 64 : 128;
    const std::uint64_t bit_len = static_cast<std::uint64_t>(len) * 8u;
    for (std::size_t i = 0; i < 8; ++i) {
        tail[pad_len - 1 - i] = static_cast<unsigned char>((bit_len >> (i * 8u)) & 0xffu);
    }
    compress(tail);
    if (pad_len == 128) compress(tail + 64);

    Digest out{};
    for (std::size_t i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<unsigned char>((h[i] >> 24) & 0xffu);
        out[i * 4 + 1] = static_cast<unsigned char>((h[i] >> 16) & 0xffu);
        out[i * 4 + 2] = static_cast<unsigned char>((h[i] >> 8) & 0xffu);
        out[i * 4 + 3] = static_cast<unsigned char>(h[i] & 0xffu);
    }
    return out;
}

inline Digest sha256(std::string_view s) noexcept {
    return sha256(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

inline std::string hex_lower(const unsigned char* data, std::size_t len) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0fu]);
    }
    return out;
}

constexpr bool lower_hex(std::string_view s, std::size_t expected_len) noexcept {
    if (s.size() != expected_len) return false;
    bool nonzero = false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
        if (c != '0') nonzero = true;
    }
    return nonzero;
}

inline bool hex_decode_lower(std::string_view s, std::vector<unsigned char>& out) {
    out.clear();
    if (s.empty() || (s.size() % 2) != 0) return false;
    const auto nibble = [](char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        const int hi = nibble(s[i]);
        const int lo = nibble(s[i + 1]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return true;
}

constexpr bool valid_windows_sid(std::string_view s) noexcept {
    if (s.size() < 14 || s.size() > 80 || s.substr(0, 9) != "S-1-5-21-") return false;
    std::size_t i = 9;
    unsigned fields = 0;
    while (i < s.size()) {
        const std::size_t start = i;
        std::uint64_t value = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            value = value * 10u + static_cast<unsigned>(s[i] - '0');
            if (value > 0xffffffffu) return false;
            ++i;
        }
        if (i == start || value == 0 || (i - start > 1 && s[start] == '0')) return false;
        ++fields;
        if (i == s.size()) break;
        if (s[i++] != '-' || i == s.size()) return false;
    }
    return fields == 4;
}

namespace p256_detail {
using u256 = std::array<std::uint64_t, 4>;

constexpr u256 kP = {
    0xffffffffffffffffULL,
    0x00000000ffffffffULL,
    0x0000000000000000ULL,
    0xffffffff00000001ULL
};
constexpr u256 kB = {
    0x3bce3c3e27d2604bULL,
    0x651d06b0cc53b0f6ULL,
    0xb3ebbd55769886bcULL,
    0x5ac635d8aa3a93e7ULL
};

constexpr int cmp(const u256& a, const u256& b) noexcept {
    for (std::size_t idx = 4; idx > 0; --idx) {
        const std::size_t i = idx - 1;
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

constexpr bool is_zero(const u256& a) noexcept {
    return (a[0] | a[1] | a[2] | a[3]) == 0;
}

constexpr u256 sub_raw(const u256& a, const u256& b, std::uint64_t& borrow) noexcept {
    u256 r{};
    borrow = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        const std::uint64_t diff1 = a[i] - b[i];
        const std::uint64_t borrow1 = (a[i] < b[i]) ? 1ULL : 0ULL;
        const std::uint64_t diff2 = diff1 - borrow;
        const std::uint64_t borrow2 = (diff1 < borrow) ? 1ULL : 0ULL;
        r[i] = diff2;
        borrow = borrow1 | borrow2;
    }
    return r;
}

constexpr u256 add_mod(const u256& a, const u256& b) noexcept {
    u256 r{};
    std::uint64_t carry = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        const std::uint64_t s1 = a[i] + b[i];
        const std::uint64_t c1 = (s1 < a[i]) ? 1ULL : 0ULL;
        const std::uint64_t s2 = s1 + carry;
        const std::uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
        r[i] = s2;
        carry = c1 | c2;
    }
    if (carry != 0 || cmp(r, kP) >= 0) {
        std::uint64_t borrow = 0;
        r = sub_raw(r, kP, borrow);
    }
    return r;
}

constexpr u256 sub_mod(const u256& a, const u256& b) noexcept {
    std::uint64_t borrow = 0;
    u256 r = sub_raw(a, b, borrow);
    if (borrow != 0) {
        std::uint64_t carry = 0;
        for (std::size_t i = 0; i < 4; ++i) {
            const std::uint64_t s1 = r[i] + kP[i];
            const std::uint64_t c1 = (s1 < r[i]) ? 1ULL : 0ULL;
            const std::uint64_t s2 = s1 + carry;
            const std::uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
            r[i] = s2;
            carry = c1 | c2;
        }
    }
    return r;
}

constexpr u256 mul_mod(const u256& a, const u256& b) noexcept {
    u256 acc{};
    u256 cur = a;
    for (std::size_t limb = 0; limb < 4; ++limb) {
        for (unsigned bit = 0; bit < 64; ++bit) {
            if (((b[limb] >> bit) & 1ULL) != 0) {
                acc = add_mod(acc, cur);
            }
            cur = add_mod(cur, cur);
        }
    }
    return acc;
}

constexpr u256 from_be32(const unsigned char* bytes) noexcept {
    u256 r{};
    for (std::size_t limb = 0; limb < 4; ++limb) {
        const std::size_t base = (3u - limb) * 8u;
        std::uint64_t v = 0;
        for (std::size_t j = 0; j < 8; ++j) {
            v = (v << 8) | static_cast<std::uint64_t>(bytes[base + j]);
        }
        r[limb] = v;
    }
    return r;
}
} // namespace p256_detail

constexpr bool p256_point_on_curve(const unsigned char xy[64]) noexcept {
    if (!xy) return false;
    using namespace p256_detail;
    const u256 x = from_be32(xy);
    const u256 y = from_be32(xy + 32);
    if (is_zero(x) || is_zero(y) || cmp(x, kP) >= 0 || cmp(y, kP) >= 0) {
        return false;
    }
    const u256 lhs = mul_mod(y, y);
    const u256 x2 = mul_mod(x, x);
    const u256 x3 = mul_mod(x2, x);
    const u256 three_x = add_mod(add_mod(x, x), x);
    const u256 rhs = add_mod(sub_mod(x3, three_x), kB);
    return cmp(lhs, rhs) == 0;
}

// Strict CBOR reader (rejects indefinite lengths, non-minimal integer
// encodings, reserved info values, tags/simple types, and trailing bytes;
// callers reject duplicate/unknown map keys, though canonical key sort order
// is not enforced).
class CborReader final {
    const unsigned char* data_{};
    std::size_t len_{};
    std::size_t pos_{};

    bool read_byte(unsigned char& out) noexcept {
        if (pos_ >= len_) return false;
        out = data_[pos_++];
        return true;
    }

public:
    CborReader(const unsigned char* data, std::size_t len) noexcept
        : data_(data), len_(len), pos_(0) {}

    bool at_end() const noexcept { return pos_ == len_; }
    std::size_t position() const noexcept { return pos_; }
    const unsigned char* base() const noexcept { return data_; }

    bool read_head(unsigned char& major, std::uint64_t& val) noexcept {
        unsigned char initial = 0;
        if (!read_byte(initial)) return false;
        major = static_cast<unsigned char>(initial >> 5);
        const unsigned char ai = static_cast<unsigned char>(initial & 0x1fu);
        if (ai < 24) {
            val = ai;
            return true;
        }
        if (ai == 24) {
            unsigned char b = 0;
            if (!read_byte(b) || b < 24) return false;
            val = b;
            return true;
        }
        if (ai == 25) {
            if (len_ - pos_ < 2) return false;
            val = (static_cast<std::uint64_t>(data_[pos_]) << 8) |
                  static_cast<std::uint64_t>(data_[pos_ + 1]);
            pos_ += 2;
            return val >= 256u;
        }
        if (ai == 26) {
            if (len_ - pos_ < 4) return false;
            val = (static_cast<std::uint64_t>(data_[pos_]) << 24) |
                  (static_cast<std::uint64_t>(data_[pos_ + 1]) << 16) |
                  (static_cast<std::uint64_t>(data_[pos_ + 2]) << 8) |
                  static_cast<std::uint64_t>(data_[pos_ + 3]);
            pos_ += 4;
            return val >= 65536u;
        }
        if (ai == 27) {
            if (len_ - pos_ < 8) return false;
            val = 0;
            for (std::size_t i = 0; i < 8; ++i) {
                val = (val << 8) | static_cast<std::uint64_t>(data_[pos_ + i]);
            }
            pos_ += 8;
            return val >= 0x100000000ULL;
        }
        return false; // Reject reserved (28..30) and indefinite length (31).
    }

    bool read_uint(std::uint64_t& val) noexcept {
        unsigned char major = 0;
        return read_head(major, val) && major == 0;
    }

    bool read_int(std::int64_t& val) noexcept {
        unsigned char major = 0;
        std::uint64_t raw = 0;
        if (!read_head(major, raw)) return false;
        if (major == 0) {
            if (raw > static_cast<std::uint64_t>(INT64_MAX)) return false;
            val = static_cast<std::int64_t>(raw);
            return true;
        }
        if (major == 1) {
            if (raw > static_cast<std::uint64_t>(INT64_MAX)) return false;
            val = -1 - static_cast<std::int64_t>(raw);
            return true;
        }
        return false;
    }

    bool read_bytes_major(unsigned char expected_major,
                          const unsigned char*& out_ptr,
                          std::size_t& out_len) noexcept {
        unsigned char major = 0;
        std::uint64_t n = 0;
        if (!read_head(major, n) || major != expected_major) return false;
        if (n > len_ - pos_) return false;
        out_ptr = data_ + pos_;
        out_len = static_cast<std::size_t>(n);
        pos_ += out_len;
        return true;
    }

    bool read_bstr(const unsigned char*& out_ptr, std::size_t& out_len) noexcept {
        return read_bytes_major(2, out_ptr, out_len);
    }

    bool read_tstr(std::string_view& out) noexcept {
        const unsigned char* p = nullptr;
        std::size_t n = 0;
        if (!read_bytes_major(3, p, n)) return false;
        out = std::string_view(reinterpret_cast<const char*>(p), n);
        return true;
    }

    bool read_array_len(std::uint64_t& n) noexcept {
        unsigned char major = 0;
        return read_head(major, n) && major == 4;
    }

    bool read_map_len(std::uint64_t& n) noexcept {
        unsigned char major = 0;
        return read_head(major, n) && major == 5;
    }

    bool skip_item(unsigned depth = 0) noexcept {
        if (depth > 8) return false;
        unsigned char major = 0;
        std::uint64_t n = 0;
        if (!read_head(major, n)) return false;
        if (major == 0 || major == 1) return true;
        if (major == 2 || major == 3) {
            if (n > len_ - pos_) return false;
            pos_ += static_cast<std::size_t>(n);
            return true;
        }
        if (major == 4) {
            if (n > 64) return false;
            for (std::uint64_t i = 0; i < n; ++i) {
                if (!skip_item(depth + 1)) return false;
            }
            return true;
        }
        if (major == 5) {
            if (n > 64) return false;
            for (std::uint64_t i = 0; i < n; ++i) {
                if (!skip_item(depth + 1) || !skip_item(depth + 1)) return false;
            }
            return true;
        }
        return false; // Reject tags (6) and floats/simple values (7).
    }

    bool skip_item_slice(const unsigned char*& out_ptr, std::size_t& out_len) noexcept {
        const std::size_t start = pos_;
        if (!skip_item(0)) return false;
        out_ptr = data_ + start;
        out_len = pos_ - start;
        return true;
    }
};

struct ParsedAttestationObject {
    std::string_view fmt;
    const unsigned char* att_stmt{};
    std::size_t att_stmt_len{};
    const unsigned char* auth_data{};
    std::size_t auth_data_len{};
};

inline bool parse_attestation_object(const unsigned char* data,
                                     std::size_t len,
                                     ParsedAttestationObject& out) noexcept {
    out = {};
    if (!data || len == 0 || len > 32768) return false;
    CborReader r(data, len);
    std::uint64_t count = 0;
    if (!r.read_map_len(count) || count != 3) return false;
    bool seen_fmt = false, seen_stmt = false, seen_auth = false;
    for (std::uint64_t i = 0; i < 3; ++i) {
        std::string_view key;
        if (!r.read_tstr(key)) return false;
        if (key == "fmt" && !seen_fmt) {
            if (!r.read_tstr(out.fmt)) return false;
            if (out.fmt != "packed" && out.fmt != "tpm") return false;
            seen_fmt = true;
        } else if (key == "attStmt" && !seen_stmt) {
            if (!r.skip_item_slice(out.att_stmt, out.att_stmt_len) || out.att_stmt_len == 0) {
                return false;
            }
            seen_stmt = true;
        } else if (key == "authData" && !seen_auth) {
            if (!r.read_bstr(out.auth_data, out.auth_data_len) || out.auth_data_len == 0) {
                return false;
            }
            seen_auth = true;
        } else {
            return false;
        }
    }
    return seen_fmt && seen_stmt && seen_auth && r.at_end();
}

inline bool parse_cose_es256_key(const unsigned char* data,
                                std::size_t len,
                                std::array<unsigned char, 64>& public_xy) noexcept {
    public_xy.fill(0);
    if (!data || len == 0 || len > 256) return false;
    CborReader r(data, len);
    std::uint64_t count = 0;
    if (!r.read_map_len(count) || count != 5) return false;
    bool seen_kty = false, seen_alg = false, seen_crv = false, seen_x = false, seen_y = false;
    for (std::uint64_t i = 0; i < 5; ++i) {
        std::int64_t key = 0;
        if (!r.read_int(key)) return false;
        if (key == 1 && !seen_kty) {
            std::int64_t v = 0;
            if (!r.read_int(v) || v != 2) return false; // kty = EC2
            seen_kty = true;
        } else if (key == 3 && !seen_alg) {
            std::int64_t v = 0;
            if (!r.read_int(v) || v != -7) return false; // alg = ES256
            seen_alg = true;
        } else if (key == -1 && !seen_crv) {
            std::int64_t v = 0;
            if (!r.read_int(v) || v != 1) return false; // crv = P-256
            seen_crv = true;
        } else if (key == -2 && !seen_x) {
            const unsigned char* p = nullptr;
            std::size_t n = 0;
            if (!r.read_bstr(p, n) || n != 32) return false;
            std::memcpy(public_xy.data(), p, 32);
            seen_x = true;
        } else if (key == -3 && !seen_y) {
            const unsigned char* p = nullptr;
            std::size_t n = 0;
            if (!r.read_bstr(p, n) || n != 32) return false;
            std::memcpy(public_xy.data() + 32, p, 32);
            seen_y = true;
        } else {
            return false;
        }
    }
    return seen_kty && seen_alg && seen_crv && seen_x && seen_y &&
           r.at_end() && p256_point_on_curve(public_xy.data());
}

struct ParsedRegistrationAuthData {
    std::uint32_t sign_count{};
    std::array<unsigned char, 16> aaguid{};
    std::vector<unsigned char> credential_id;
    std::array<unsigned char, 64> public_xy{};
};

inline bool parse_registration_auth_data(const unsigned char* data,
                                         std::size_t len,
                                         ParsedRegistrationAuthData& out) {
    out = {};
    if (!data || len < 56 || len > 4096) return false;
    const Digest expected_rp = sha256(issuer_policy::rp_id);
    if (std::memcmp(data, expected_rp.data(), 32) != 0) return false;
    // UP (0x01) | UV (0x04) | AT (0x40) == 0x45; reject BE, BS, ED, and RFU bits.
    if (data[32] != 0x45u) return false;
    out.sign_count = (static_cast<std::uint32_t>(data[33]) << 24) |
                     (static_cast<std::uint32_t>(data[34]) << 16) |
                     (static_cast<std::uint32_t>(data[35]) << 8) |
                     static_cast<std::uint32_t>(data[36]);
    std::memcpy(out.aaguid.data(), data + 37, 16);
    const std::size_t cred_len = (static_cast<std::size_t>(data[53]) << 8) |
                                 static_cast<std::size_t>(data[54]);
    if (cred_len == 0 || cred_len > 1023 || len <= 55 + cred_len) return false;
    out.credential_id.assign(data + 55, data + 55 + cred_len);
    const unsigned char* cose = data + 55 + cred_len;
    const std::size_t cose_len = len - (55 + cred_len);
    return parse_cose_es256_key(cose, cose_len, out.public_xy);
}

struct ByteSpan {
    const unsigned char* ptr{};
    std::size_t len{};
};

struct PackedAttStmt {
    std::int64_t alg{};
    ByteSpan sig{};
    std::vector<ByteSpan> x5c;
};

inline bool parse_x5c_array(CborReader& r, std::vector<ByteSpan>& out) {
    out.clear();
    std::uint64_t n = 0;
    if (!r.read_array_len(n) || n == 0 || n > 8) return false;
    out.reserve(static_cast<std::size_t>(n));
    for (std::uint64_t i = 0; i < n; ++i) {
        ByteSpan cert{};
        if (!r.read_bstr(cert.ptr, cert.len) || cert.len == 0 || cert.len > 8192) {
            out.clear();
            return false;
        }
        out.push_back(cert);
    }
    return true;
}

inline bool parse_packed_att_stmt(const unsigned char* data,
                                  std::size_t len,
                                  PackedAttStmt& out) {
    out = {};
    if (!data || len == 0 || len > 32768) return false;
    CborReader r(data, len);
    std::uint64_t count = 0;
    if (!r.read_map_len(count) || (count != 2 && count != 3)) return false;
    bool seen_alg = false, seen_sig = false, seen_x5c = false;
    for (std::uint64_t i = 0; i < count; ++i) {
        std::string_view key;
        if (!r.read_tstr(key)) return false;
        if (key == "alg" && !seen_alg) {
            if (!r.read_int(out.alg) || out.alg != -7) return false;
            seen_alg = true;
        } else if (key == "sig" && !seen_sig) {
            if (!r.read_bstr(out.sig.ptr, out.sig.len) || out.sig.len < 8 || out.sig.len > 72) {
                return false;
            }
            seen_sig = true;
        } else if (key == "x5c" && !seen_x5c) {
            if (!parse_x5c_array(r, out.x5c)) return false;
            seen_x5c = true;
        } else {
            return false;
        }
    }
    return seen_alg && seen_sig && r.at_end();
}

struct TpmAttStmt {
    std::int64_t alg{};
    ByteSpan sig{};
    ByteSpan cert_info{};
    ByteSpan pub_area{};
    std::vector<ByteSpan> x5c;
};

inline bool parse_tpm_att_stmt(const unsigned char* data,
                               std::size_t len,
                               TpmAttStmt& out) {
    out = {};
    if (!data || len == 0 || len > 32768) return false;
    CborReader r(data, len);
    std::uint64_t count = 0;
    if (!r.read_map_len(count) || count != 6) return false;
    bool seen_ver = false, seen_alg = false, seen_sig = false;
    bool seen_cert = false, seen_pub = false, seen_x5c = false;
    for (std::uint64_t i = 0; i < 6; ++i) {
        std::string_view key;
        if (!r.read_tstr(key)) return false;
        if (key == "ver" && !seen_ver) {
            std::string_view ver;
            if (!r.read_tstr(ver) || ver != "2.0") return false;
            seen_ver = true;
        } else if (key == "alg" && !seen_alg) {
            if (!r.read_int(out.alg) || (out.alg != -7 && out.alg != -257)) return false;
            seen_alg = true;
        } else if (key == "sig" && !seen_sig) {
            if (!r.read_bstr(out.sig.ptr, out.sig.len) || out.sig.len == 0 || out.sig.len > 1024) {
                return false;
            }
            seen_sig = true;
        } else if (key == "certInfo" && !seen_cert) {
            if (!r.read_bstr(out.cert_info.ptr, out.cert_info.len) ||
                out.cert_info.len == 0 || out.cert_info.len > 2048) {
                return false;
            }
            seen_cert = true;
        } else if (key == "pubArea" && !seen_pub) {
            if (!r.read_bstr(out.pub_area.ptr, out.pub_area.len) ||
                out.pub_area.len == 0 || out.pub_area.len > 2048) {
                return false;
            }
            seen_pub = true;
        } else if (key == "x5c" && !seen_x5c) {
            if (!parse_x5c_array(r, out.x5c)) return false;
            seen_x5c = true;
        } else {
            return false;
        }
    }
    return seen_ver && seen_alg && seen_sig && seen_cert && seen_pub && seen_x5c && r.at_end();
}

namespace tpm_detail {
inline bool read_u16(const unsigned char* data, std::size_t len, std::size_t& pos, std::uint16_t& out) noexcept {
    if (len - pos < 2) return false;
    out = static_cast<std::uint16_t>((static_cast<unsigned>(data[pos]) << 8) | data[pos + 1]);
    pos += 2;
    return true;
}
inline bool read_u32(const unsigned char* data, std::size_t len, std::size_t& pos, std::uint32_t& out) noexcept {
    if (len - pos < 4) return false;
    out = (static_cast<std::uint32_t>(data[pos]) << 24) |
          (static_cast<std::uint32_t>(data[pos + 1]) << 16) |
          (static_cast<std::uint32_t>(data[pos + 2]) << 8) |
          static_cast<std::uint32_t>(data[pos + 3]);
    pos += 4;
    return true;
}
inline bool read_sized(const unsigned char* data, std::size_t len, std::size_t& pos, ByteSpan& out) noexcept {
    std::uint16_t n = 0;
    if (!read_u16(data, len, pos, n) || len - pos < n) return false;
    out.ptr = data + pos;
    out.len = n;
    pos += n;
    return true;
}
} // namespace tpm_detail

inline bool parse_tpm_cert_info(const unsigned char* cert_info,
                                std::size_t cert_info_len,
                                const Digest& expected_extra_data,
                                const unsigned char* pub_area,
                                std::size_t pub_area_len) noexcept {
    if (!cert_info || cert_info_len == 0 || !pub_area || pub_area_len == 0) return false;
    using namespace tpm_detail;
    std::size_t pos = 0;
    std::uint32_t magic = 0;
    std::uint16_t type = 0;
    ByteSpan qualified_signer{}, extra_data{}, name{}, qualified_name{};
    if (!read_u32(cert_info, cert_info_len, pos, magic) || magic != 0xff544347u) return false;
    if (!read_u16(cert_info, cert_info_len, pos, type) || type != 0x8017u) return false;
    if (!read_sized(cert_info, cert_info_len, pos, qualified_signer)) return false;
    if (!read_sized(cert_info, cert_info_len, pos, extra_data) ||
        extra_data.len != 32 ||
        std::memcmp(extra_data.ptr, expected_extra_data.data(), 32) != 0) {
        return false;
    }
    if (cert_info_len - pos < 17 + 8) return false; // clockInfo (17B) + firmwareVersion (8B)
    pos += 17 + 8;
    if (!read_sized(cert_info, cert_info_len, pos, name) ||
        name.len != 34 || name.ptr[0] != 0x00u || name.ptr[1] != 0x0bu) {
        return false;
    }
    const Digest pub_hash = sha256(pub_area, pub_area_len);
    if (std::memcmp(name.ptr + 2, pub_hash.data(), 32) != 0) return false;
    if (!read_sized(cert_info, cert_info_len, pos, qualified_name)) return false;
    return pos == cert_info_len;
}

inline bool parse_tpm_pub_area_p256(const unsigned char* pub_area,
                                    std::size_t pub_area_len,
                                    const unsigned char expected_xy[64]) noexcept {
    if (!pub_area || pub_area_len == 0 || !expected_xy) return false;
    using namespace tpm_detail;
    std::size_t pos = 0;
    std::uint16_t type = 0, name_alg = 0, sym = 0, scheme = 0, curve_id = 0, kdf = 0;
    std::uint32_t attrs = 0;
    ByteSpan auth_policy{}, x{}, y{};
    if (!read_u16(pub_area, pub_area_len, pos, type) || type != 0x0023u) return false; // TPM_ALG_ECC
    if (!read_u16(pub_area, pub_area_len, pos, name_alg) || name_alg != 0x000bu) return false; // SHA256
    if (!read_u32(pub_area, pub_area_len, pos, attrs)) return false;
    if (!read_sized(pub_area, pub_area_len, pos, auth_policy)) return false;
    if (!read_u16(pub_area, pub_area_len, pos, sym) || sym != 0x0010u) return false; // TPM_ALG_NULL
    if (!read_u16(pub_area, pub_area_len, pos, scheme)) return false;
    if (scheme == 0x0018u) { // TPM_ALG_ECDSA carries a hashAlg parameter
        std::uint16_t hash_alg = 0;
        if (!read_u16(pub_area, pub_area_len, pos, hash_alg) || hash_alg != 0x000bu) return false;
    } else if (scheme != 0x0010u) { // TPM_ALG_NULL
        return false;
    }
    if (!read_u16(pub_area, pub_area_len, pos, curve_id) || curve_id != 0x0003u) return false; // NIST P-256
    if (!read_u16(pub_area, pub_area_len, pos, kdf) || kdf != 0x0010u) return false; // TPM_ALG_NULL
    if (!read_sized(pub_area, pub_area_len, pos, x) || x.len != 32) return false;
    if (!read_sized(pub_area, pub_area_len, pos, y) || y.len != 32) return false;
    if (pos != pub_area_len) return false;
    return std::memcmp(x.ptr, expected_xy, 32) == 0 &&
           std::memcmp(y.ptr, expected_xy + 32, 32) == 0;
}

struct EnrollmentRecord {
    std::string owner_sid;
    std::vector<unsigned char> credential_id;
    std::array<unsigned char, 64> public_xy{};
    std::string attestation_fmt;
};

inline bool valid_enrollment_record(const EnrollmentRecord& rec) noexcept {
    return valid_windows_sid(rec.owner_sid) &&
           !rec.credential_id.empty() && rec.credential_id.size() <= 1023 &&
           p256_point_on_curve(rec.public_xy.data()) &&
           (rec.attestation_fmt == "packed" || rec.attestation_fmt == "tpm");
}

inline bool format_enrollment_record(const EnrollmentRecord& rec, std::string& out) {
    out.clear();
    if (!valid_enrollment_record(rec)) return false;
    std::string body = "AIOS_OBSERVATION_ENROLLMENT_V1\nrp ";
    body.append(issuer_policy::rp_id);
    body += "\nowner_sid " + rec.owner_sid +
            "\ncredential_id_hex " + hex_lower(rec.credential_id.data(), rec.credential_id.size()) +
            "\npublic_xy_hex " + hex_lower(rec.public_xy.data(), rec.public_xy.size()) +
            "\nattestation_fmt " + rec.attestation_fmt + "\n";
    const Digest digest = sha256(body);
    out = body + "record_sha256 " + hex_lower(digest.data(), digest.size()) + "\n";
    return true;
}

inline bool parse_enrollment_record(std::string_view text, EnrollmentRecord& out) {
    out = {};
    if (text.empty() || text.size() > 8192 || text.back() != '\n') return false;
    if (text.find('\r') != std::string_view::npos || text.find('\0') != std::string_view::npos) {
        return false;
    }
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xefu &&
        static_cast<unsigned char>(text[1]) == 0xbbu &&
        static_cast<unsigned char>(text[2]) == 0xbfu) {
        return false;
    }
    const auto take_line = [&](std::size_t& pos, std::string_view& line) noexcept {
        if (pos >= text.size()) return false;
        const std::size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) return false;
        line = text.substr(pos, end - pos);
        pos = end + 1;
        return true;
    };
    const auto take_kv = [](std::string_view line, std::string_view prefix, std::string_view& val) noexcept {
        if (line.size() <= prefix.size() || line.substr(0, prefix.size()) != prefix) return false;
        val = line.substr(prefix.size());
        return val.find(' ') == std::string_view::npos;
    };
    std::size_t pos = 0;
    std::string_view line, rp, sid_v, cred_hex, xy_hex, fmt_v, rec_sha_hex;
    if (!take_line(pos, line) || line != "AIOS_OBSERVATION_ENROLLMENT_V1") return false;
    if (!take_line(pos, line) || !take_kv(line, "rp ", rp) || rp != issuer_policy::rp_id) return false;
    if (!take_line(pos, line) || !take_kv(line, "owner_sid ", sid_v) || !valid_windows_sid(sid_v)) return false;
    if (!take_line(pos, line) || !take_kv(line, "credential_id_hex ", cred_hex)) return false;
    if (cred_hex.size() < 2 || cred_hex.size() > 2046 || (cred_hex.size() % 2) != 0) return false;
    if (!take_line(pos, line) || !take_kv(line, "public_xy_hex ", xy_hex) || !lower_hex(xy_hex, 128)) return false;
    if (!take_line(pos, line) || !take_kv(line, "attestation_fmt ", fmt_v) ||
        (fmt_v != "packed" && fmt_v != "tpm")) {
        return false;
    }
    const std::size_t body_end = pos;
    if (!take_line(pos, line) || !take_kv(line, "record_sha256 ", rec_sha_hex) ||
        !lower_hex(rec_sha_hex, 64) || pos != text.size()) {
        return false;
    }
    const Digest expected = sha256(text.substr(0, body_end));
    if (hex_lower(expected.data(), expected.size()) != rec_sha_hex) return false;
    std::vector<unsigned char> cred, xy;
    if (!hex_decode_lower(cred_hex, cred) || !hex_decode_lower(xy_hex, xy) || xy.size() != 64) {
        return false;
    }
    if (!p256_point_on_curve(xy.data())) return false;
    out.owner_sid = std::string(sid_v);
    out.credential_id = std::move(cred);
    std::memcpy(out.public_xy.data(), xy.data(), 64);
    out.attestation_fmt = std::string(fmt_v);
    return valid_enrollment_record(out);
}

} // namespace scope_v2_ordinary_peer::enrollment_parse
