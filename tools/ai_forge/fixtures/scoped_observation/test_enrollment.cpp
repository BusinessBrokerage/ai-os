#include "enrollment_parse.hpp"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace scope_v2_ordinary_peer;
using namespace scope_v2_ordinary_peer::enrollment_parse;

namespace {
int g_failures = 0;

void check(bool cond, const char* label) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        ++g_failures;
    }
}

void append_cbor_head(std::vector<unsigned char>& out, unsigned char major, std::uint64_t val) {
    const unsigned char m = static_cast<unsigned char>(major << 5);
    if (val < 24) {
        out.push_back(static_cast<unsigned char>(m | val));
    } else if (val <= 0xffu) {
        out.push_back(static_cast<unsigned char>(m | 24u));
        out.push_back(static_cast<unsigned char>(val));
    } else if (val <= 0xffffu) {
        out.push_back(static_cast<unsigned char>(m | 25u));
        out.push_back(static_cast<unsigned char>(val >> 8));
        out.push_back(static_cast<unsigned char>(val & 0xffu));
    } else {
        out.push_back(static_cast<unsigned char>(m | 26u));
        out.push_back(static_cast<unsigned char>((val >> 24) & 0xffu));
        out.push_back(static_cast<unsigned char>((val >> 16) & 0xffu));
        out.push_back(static_cast<unsigned char>((val >> 8) & 0xffu));
        out.push_back(static_cast<unsigned char>(val & 0xffu));
    }
}

void append_int(std::vector<unsigned char>& out, std::int64_t v) {
    if (v >= 0) append_cbor_head(out, 0, static_cast<std::uint64_t>(v));
    else append_cbor_head(out, 1, static_cast<std::uint64_t>(-1 - v));
}

void append_bstr(std::vector<unsigned char>& out, const unsigned char* p, std::size_t n) {
    append_cbor_head(out, 2, n);
    out.insert(out.end(), p, p + n);
}

void append_tstr(std::vector<unsigned char>& out, std::string_view s) {
    append_cbor_head(out, 3, s.size());
    out.insert(out.end(), s.begin(), s.end());
}

void append_u16_be(std::vector<unsigned char>& out, std::uint16_t v) {
    out.push_back(static_cast<unsigned char>(v >> 8));
    out.push_back(static_cast<unsigned char>(v & 0xffu));
}

void append_u32_be(std::vector<unsigned char>& out, std::uint32_t v) {
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xffu));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xffu));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xffu));
    out.push_back(static_cast<unsigned char>(v & 0xffu));
}

void append_sized_be(std::vector<unsigned char>& out, const unsigned char* p, std::size_t n) {
    append_u16_be(out, static_cast<std::uint16_t>(n));
    out.insert(out.end(), p, p + n);
}

// NIST P-256 base point G (valid curve point for deterministic unit tests).
const std::array<unsigned char, 64> kNistP256G = {
    0x6bu, 0x17u, 0xd1u, 0xf2u, 0xe1u, 0x2cu, 0x42u, 0x47u,
    0xf8u, 0xbcu, 0xe6u, 0xe5u, 0x63u, 0xa4u, 0x40u, 0xf2u,
    0x77u, 0x03u, 0x7du, 0x81u, 0x2du, 0xebu, 0x33u, 0xa0u,
    0xf4u, 0xa1u, 0x39u, 0x45u, 0xd8u, 0x98u, 0xc2u, 0x96u,
    0x4fu, 0xe3u, 0x42u, 0xe2u, 0xfeu, 0x1au, 0x7fu, 0x9bu,
    0x8eu, 0xe7u, 0xebu, 0x4au, 0x7cu, 0x0fu, 0x9eu, 0x16u,
    0x2bu, 0xceu, 0x33u, 0x57u, 0x6bu, 0x31u, 0x5eu, 0xceu,
    0xcbu, 0xb6u, 0x40u, 0x68u, 0x37u, 0xbfu, 0x51u, 0xf5u
};

std::vector<unsigned char> make_cose_key(std::int64_t kty, std::int64_t alg, std::int64_t crv,
                                         const std::array<unsigned char, 64>& xy) {
    std::vector<unsigned char> out;
    append_cbor_head(out, 5, 5);
    append_int(out, 1); append_int(out, kty);
    append_int(out, 3); append_int(out, alg);
    append_int(out, -1); append_int(out, crv);
    append_int(out, -2); append_bstr(out, xy.data(), 32);
    append_int(out, -3); append_bstr(out, xy.data() + 32, 32);
    return out;
}

std::vector<unsigned char> make_auth_data(const Digest& rp_hash, unsigned char flags,
                                          const std::vector<unsigned char>& cred_id,
                                          const std::vector<unsigned char>& cose) {
    std::vector<unsigned char> out(rp_hash.begin(), rp_hash.end());
    out.push_back(flags);
    append_u32_be(out, 0); // signCount
    for (int i = 0; i < 16; ++i) out.push_back(static_cast<unsigned char>(i + 1)); // aaguid
    append_u16_be(out, static_cast<std::uint16_t>(cred_id.size()));
    out.insert(out.end(), cred_id.begin(), cred_id.end());
    out.insert(out.end(), cose.begin(), cose.end());
    return out;
}

std::vector<unsigned char> make_tpm_pub_area(std::uint16_t scheme, std::uint16_t scheme_hash,
                                             std::uint16_t curve_id,
                                             const std::array<unsigned char, 64>& xy) {
    std::vector<unsigned char> out;
    append_u16_be(out, 0x0023u); // TPM_ALG_ECC
    append_u16_be(out, 0x000bu); // TPM_ALG_SHA256
    append_u32_be(out, 0x00040072u); // objectAttributes
    append_u16_be(out, 0); // authPolicy length
    append_u16_be(out, 0x0010u); // symmetric = TPM_ALG_NULL
    append_u16_be(out, scheme);
    if (scheme == 0x0018u) append_u16_be(out, scheme_hash);
    append_u16_be(out, curve_id);
    append_u16_be(out, 0x0010u); // kdf = TPM_ALG_NULL
    append_sized_be(out, xy.data(), 32);
    append_sized_be(out, xy.data() + 32, 32);
    return out;
}

std::vector<unsigned char> make_tpm_cert_info(std::uint32_t magic, std::uint16_t type,
                                              const Digest& extra_data,
                                              const std::vector<unsigned char>& pub_area) {
    std::vector<unsigned char> out;
    append_u32_be(out, magic);
    append_u16_be(out, type);
    const unsigned char signer[] = {0x00u, 0x0bu, 0xaa};
    append_sized_be(out, signer, sizeof(signer));
    append_sized_be(out, extra_data.data(), extra_data.size());
    for (int i = 0; i < 17 + 8; ++i) out.push_back(0x01u); // clockInfo + firmwareVersion
    const Digest pub_hash = sha256(pub_area.data(), pub_area.size());
    std::vector<unsigned char> name{0x00u, 0x0bu};
    name.insert(name.end(), pub_hash.begin(), pub_hash.end());
    append_sized_be(out, name.data(), name.size());
    append_sized_be(out, signer, sizeof(signer)); // qualifiedName
    return out;
}

void test_sha256_and_sid_and_curve() {
    const Digest empty = sha256("");
    check(hex_lower(empty.data(), 32) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 empty");
    const Digest abc = sha256("abc");
    check(hex_lower(abc.data(), 32) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 abc");

    check(valid_windows_sid("S-1-5-21-1000-2000-3000-1001"), "valid sid");
    check(!valid_windows_sid("S-1-5-21-01000-2000-3000-1001"), "sid leading zero");
    check(!valid_windows_sid("S-1-5-21-1000-2000-3000"), "sid 3 fields");
    check(!valid_windows_sid("S-1-5-21-1000-2000-3000-0"), "sid zero field");
    check(!valid_windows_sid("S-1-5-21-1000-2000-3000-4294967296"), "sid u32 overflow");
    check(!valid_windows_sid("S-1-5-18"), "sid system rejected");
    check(!valid_windows_sid("S-1-5-21-1000-2000-3000-1001-"), "sid trailing hyphen");

    check(p256_point_on_curve(kNistP256G.data()), "p256 generator on curve");
    std::array<unsigned char, 64> bad{};
    check(!p256_point_on_curve(bad.data()), "p256 origin rejected");
    bad = kNistP256G;
    bad[63] ^= 1u;
    check(!p256_point_on_curve(bad.data()), "p256 off-curve rejected");
    const std::array<unsigned char, 32> field_p = {
        0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x01u,
        0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
        0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu
    };
    bad = kNistP256G;
    std::memcpy(bad.data(), field_p.data(), 32);
    check(!p256_point_on_curve(bad.data()), "p256 x==p rejected");
}

void test_cbor_and_cose_and_auth_data() {
    // Non-minimal integers, indefinite lengths, reserved info, tags, simple values.
    const unsigned char nonmin1[] = {0x18u, 0x17u};
    const unsigned char nonmin2[] = {0x19u, 0x00u, 0xffu};
    const unsigned char indef_map[] = {0xbfu, 0xffu};
    const unsigned char indef_bstr[] = {0x5fu, 0xffu};
    const unsigned char reserved_ai[] = {0x1cu};
    const unsigned char tag_item[] = {0xc0u, 0x00u};
    const unsigned char simple_true[] = {0xf5u};
    std::uint64_t u = 0;
    check(!CborReader(nonmin1, sizeof(nonmin1)).read_uint(u), "cbor reject nonmin1");
    check(!CborReader(nonmin2, sizeof(nonmin2)).read_uint(u), "cbor reject nonmin2");
    check(!CborReader(indef_map, sizeof(indef_map)).skip_item(), "cbor reject indef map");
    check(!CborReader(indef_bstr, sizeof(indef_bstr)).skip_item(), "cbor reject indef bstr");
    check(!CborReader(reserved_ai, sizeof(reserved_ai)).read_uint(u), "cbor reject reserved ai");
    check(!CborReader(tag_item, sizeof(tag_item)).skip_item(), "cbor reject tag");
    check(!CborReader(simple_true, sizeof(simple_true)).skip_item(), "cbor reject simple");

    const auto good_cose = make_cose_key(2, -7, 1, kNistP256G);
    std::array<unsigned char, 64> parsed_xy{};
    check(parse_cose_es256_key(good_cose.data(), good_cose.size(), parsed_xy) && parsed_xy == kNistP256G,
          "cose valid es256");
    const auto bad_alg = make_cose_key(2, -257, 1, kNistP256G);
    check(!parse_cose_es256_key(bad_alg.data(), bad_alg.size(), parsed_xy), "cose reject rs256");
    const auto bad_crv = make_cose_key(2, -7, 2, kNistP256G);
    check(!parse_cose_es256_key(bad_crv.data(), bad_crv.size(), parsed_xy), "cose reject p384");
    auto bad_xy = kNistP256G;
    bad_xy[63] ^= 1u;
    const auto off_curve_cose = make_cose_key(2, -7, 1, bad_xy);
    check(!parse_cose_es256_key(off_curve_cose.data(), off_curve_cose.size(), parsed_xy), "cose reject off-curve");
    auto trailing_cose = good_cose;
    trailing_cose.push_back(0x00u);
    check(!parse_cose_es256_key(trailing_cose.data(), trailing_cose.size(), parsed_xy), "cose reject trailing");

    const Digest rp_hash = sha256(issuer_policy::rp_id);
    const std::vector<unsigned char> cred_id = {0x11u, 0x22u, 0x33u, 0x44u};
    const auto ad = make_auth_data(rp_hash, 0x45u, cred_id, good_cose);
    ParsedRegistrationAuthData auth{};
    check(parse_registration_auth_data(ad.data(), ad.size(), auth) &&
              auth.credential_id == cred_id && auth.public_xy == kNistP256G,
          "authData valid");
    constexpr unsigned char kBadFlags[] = {0x05u, 0x41u, 0x44u, 0x4du, 0x55u, 0xc5u};
    for (unsigned char bad_flag : kBadFlags) {
        const auto bad_ad = make_auth_data(rp_hash, bad_flag, cred_id, good_cose);
        check(!parse_registration_auth_data(bad_ad.data(), bad_ad.size(), auth), "authData reject bad flag");
    }
    auto wrong_rp = rp_hash;
    wrong_rp[0] ^= 1u;
    check(!parse_registration_auth_data(
              make_auth_data(wrong_rp, 0x45u, cred_id, good_cose).data(), ad.size(), auth),
          "authData reject wrong rpHash");
    check(!parse_registration_auth_data(
              make_auth_data(rp_hash, 0x45u, {}, good_cose).data(), ad.size() - 4, auth),
          "authData reject empty credId");
}

void test_attestation_objects_and_statements() {
    const Digest rp_hash = sha256(issuer_policy::rp_id);
    const auto good_cose = make_cose_key(2, -7, 1, kNistP256G);
    const auto ad = make_auth_data(rp_hash, 0x45u, {1, 2, 3, 4}, good_cose);
    const std::vector<unsigned char> fake_sig(16, 0x30u);
    const std::vector<unsigned char> fake_cert(8, 0x55u);

    // Packed self-attestation statement.
    std::vector<unsigned char> packed_self;
    append_cbor_head(packed_self, 5, 2);
    append_tstr(packed_self, "alg"); append_int(packed_self, -7);
    append_tstr(packed_self, "sig"); append_bstr(packed_self, fake_sig.data(), fake_sig.size());
    PackedAttStmt packed_out{};
    check(parse_packed_att_stmt(packed_self.data(), packed_self.size(), packed_out) && packed_out.x5c.empty(),
          "packed self valid");

    // Packed with x5c.
    std::vector<unsigned char> packed_x5c;
    append_cbor_head(packed_x5c, 5, 3);
    append_tstr(packed_x5c, "alg"); append_int(packed_x5c, -7);
    append_tstr(packed_x5c, "sig"); append_bstr(packed_x5c, fake_sig.data(), fake_sig.size());
    append_tstr(packed_x5c, "x5c"); append_cbor_head(packed_x5c, 4, 1);
    append_bstr(packed_x5c, fake_cert.data(), fake_cert.size());
    check(parse_packed_att_stmt(packed_x5c.data(), packed_x5c.size(), packed_out) && packed_out.x5c.size() == 1,
          "packed x5c valid");

    // Packed rejects RS256 and empty x5c.
    std::vector<unsigned char> packed_bad_alg;
    append_cbor_head(packed_bad_alg, 5, 2);
    append_tstr(packed_bad_alg, "alg"); append_int(packed_bad_alg, -257);
    append_tstr(packed_bad_alg, "sig"); append_bstr(packed_bad_alg, fake_sig.data(), fake_sig.size());
    check(!parse_packed_att_stmt(packed_bad_alg.data(), packed_bad_alg.size(), packed_out), "packed reject rs256");

    std::vector<unsigned char> packed_empty_x5c;
    append_cbor_head(packed_empty_x5c, 5, 3);
    append_tstr(packed_empty_x5c, "alg"); append_int(packed_empty_x5c, -7);
    append_tstr(packed_empty_x5c, "sig"); append_bstr(packed_empty_x5c, fake_sig.data(), fake_sig.size());
    append_tstr(packed_empty_x5c, "x5c"); append_cbor_head(packed_empty_x5c, 4, 0);
    check(!parse_packed_att_stmt(packed_empty_x5c.data(), packed_empty_x5c.size(), packed_out), "packed reject empty x5c");

    // Attestation object accepts packed and tpm, rejects none.
    const auto wrap_obj = [&](std::string_view fmt, const std::vector<unsigned char>& stmt) {
        std::vector<unsigned char> obj;
        append_cbor_head(obj, 5, 3);
        append_tstr(obj, "fmt"); append_tstr(obj, fmt);
        append_tstr(obj, "attStmt"); obj.insert(obj.end(), stmt.begin(), stmt.end());
        append_tstr(obj, "authData"); append_bstr(obj, ad.data(), ad.size());
        return obj;
    };
    ParsedAttestationObject obj_out{};
    const auto packed_obj = wrap_obj("packed", packed_self);
    check(parse_attestation_object(packed_obj.data(), packed_obj.size(), obj_out) && obj_out.fmt == "packed",
          "attObj packed valid");
    const std::vector<unsigned char> empty_map = {0xa0u};
    const auto none_obj = wrap_obj("none", empty_map);
    check(!parse_attestation_object(none_obj.data(), none_obj.size(), obj_out), "attObj reject none");
    const auto unknown_obj = wrap_obj("fido-u2f", empty_map);
    check(!parse_attestation_object(unknown_obj.data(), unknown_obj.size(), obj_out), "attObj reject unknown fmt");
    auto trailing_obj = packed_obj;
    trailing_obj.push_back(0x00u);
    check(!parse_attestation_object(trailing_obj.data(), trailing_obj.size(), obj_out), "attObj reject trailing");
    std::vector<unsigned char> dup_obj;
    append_cbor_head(dup_obj, 5, 3);
    append_tstr(dup_obj, "fmt"); append_tstr(dup_obj, "packed");
    append_tstr(dup_obj, "fmt"); append_tstr(dup_obj, "packed");
    append_tstr(dup_obj, "authData"); append_bstr(dup_obj, ad.data(), ad.size());
    check(!parse_attestation_object(dup_obj.data(), dup_obj.size(), obj_out), "attObj reject duplicate key");

    // TPM 2.0 pubArea, certInfo, attStmt.
    const Digest extra = sha256("att-to-be-signed");
    const auto pub_null = make_tpm_pub_area(0x0010u, 0, 0x0003u, kNistP256G);
    const auto pub_ecdsa = make_tpm_pub_area(0x0018u, 0x000bu, 0x0003u, kNistP256G);
    check(parse_tpm_pub_area_p256(pub_null.data(), pub_null.size(), kNistP256G.data()), "tpm pubArea null scheme valid");
    check(parse_tpm_pub_area_p256(pub_ecdsa.data(), pub_ecdsa.size(), kNistP256G.data()), "tpm pubArea ecdsa scheme valid");
    check(!parse_tpm_pub_area_p256(
              make_tpm_pub_area(0x0018u, 0x000cu, 0x0003u, kNistP256G).data(), pub_ecdsa.size(), kNistP256G.data()),
          "tpm pubArea reject sha384");
    check(!parse_tpm_pub_area_p256(
              make_tpm_pub_area(0x0010u, 0, 0x0004u, kNistP256G).data(), pub_null.size(), kNistP256G.data()),
          "tpm pubArea reject p384");
    auto bad_xy = kNistP256G;
    bad_xy[0] ^= 1u;
    check(!parse_tpm_pub_area_p256(pub_null.data(), pub_null.size(), bad_xy.data()), "tpm pubArea reject key mismatch");

    const auto cert_info = make_tpm_cert_info(0xff544347u, 0x8017u, extra, pub_null);
    check(parse_tpm_cert_info(cert_info.data(), cert_info.size(), extra, pub_null.data(), pub_null.size()),
          "tpm certInfo valid");
    Digest bad_extra = extra;
    bad_extra[0] ^= 1u;
    check(!parse_tpm_cert_info(cert_info.data(), cert_info.size(), bad_extra, pub_null.data(), pub_null.size()),
          "tpm certInfo reject bad extraData");
    const auto bad_magic = make_tpm_cert_info(0xdeadbeefu, 0x8017u, extra, pub_null);
    check(!parse_tpm_cert_info(bad_magic.data(), bad_magic.size(), extra, pub_null.data(), pub_null.size()),
          "tpm certInfo reject bad magic");
    const auto bad_type = make_tpm_cert_info(0xff544347u, 0x8018u, extra, pub_null);
    check(!parse_tpm_cert_info(bad_type.data(), bad_type.size(), extra, pub_null.data(), pub_null.size()),
          "tpm certInfo reject bad type");
    check(!parse_tpm_cert_info(cert_info.data(), cert_info.size(), extra, pub_ecdsa.data(), pub_ecdsa.size()),
          "tpm certInfo reject pubArea mismatch");

    std::vector<unsigned char> tpm_stmt;
    append_cbor_head(tpm_stmt, 5, 6);
    append_tstr(tpm_stmt, "ver"); append_tstr(tpm_stmt, "2.0");
    append_tstr(tpm_stmt, "alg"); append_int(tpm_stmt, -257);
    append_tstr(tpm_stmt, "sig"); append_bstr(tpm_stmt, fake_sig.data(), fake_sig.size());
    append_tstr(tpm_stmt, "certInfo"); append_bstr(tpm_stmt, cert_info.data(), cert_info.size());
    append_tstr(tpm_stmt, "pubArea"); append_bstr(tpm_stmt, pub_null.data(), pub_null.size());
    append_tstr(tpm_stmt, "x5c"); append_cbor_head(tpm_stmt, 4, 1);
    append_bstr(tpm_stmt, fake_cert.data(), fake_cert.size());
    TpmAttStmt tpm_out{};
    check(parse_tpm_att_stmt(tpm_stmt.data(), tpm_stmt.size(), tpm_out) && tpm_out.alg == -257,
          "tpm attStmt valid");
    const auto tpm_obj = wrap_obj("tpm", tpm_stmt);
    check(parse_attestation_object(tpm_obj.data(), tpm_obj.size(), obj_out) && obj_out.fmt == "tpm",
          "attObj tpm valid");
}

void test_enrollment_record_codec() {
    EnrollmentRecord rec{};
    rec.owner_sid = "S-1-5-21-1000-2000-3000-1001";
    rec.credential_id = {0xdeu, 0xadu, 0xbeu, 0xefu};
    rec.public_xy = kNistP256G;
    rec.attestation_fmt = "tpm";
    std::string text;
    check(format_enrollment_record(rec, text), "format enrollment record");

    EnrollmentRecord parsed{};
    check(parse_enrollment_record(text, parsed) &&
              parsed.owner_sid == rec.owner_sid &&
              parsed.credential_id == rec.credential_id &&
              parsed.public_xy == rec.public_xy &&
              parsed.attestation_fmt == "tpm",
          "parse enrollment record round-trip");

    std::string bad = text;
    bad.back() = '\r';
    bad.push_back('\n');
    check(!parse_enrollment_record(bad, parsed), "reject CRLF enrollment");
    check(!parse_enrollment_record("\xef\xbb\xbf" + text, parsed), "reject BOM enrollment");
    check(!parse_enrollment_record(text.substr(0, text.size() - 1), parsed), "reject missing LF enrollment");
    check(!parse_enrollment_record(text + "extra 1\n", parsed), "reject extra line enrollment");
    bad = text;
    bad[bad.size() - 2] = (bad[bad.size() - 2] == 'a') ? 'b' : 'a';
    check(!parse_enrollment_record(bad, parsed), "reject tampered record_sha256");

    EnrollmentRecord bad_rec = rec;
    bad_rec.attestation_fmt = "none";
    check(!format_enrollment_record(bad_rec, bad), "reject format none attestation");
    bad_rec = rec;
    bad_rec.public_xy[63] ^= 1u;
    check(!format_enrollment_record(bad_rec, bad), "reject format off-curve key");
}
} // namespace

int main() {
    test_sha256_and_sid_and_curve();
    test_cbor_and_cose_and_auth_data();
    test_attestation_objects_and_statements();
    test_enrollment_record_codec();
    if (g_failures != 0) {
        std::fprintf(stderr, "enrollment pure tests FAILED: %d\n", g_failures);
        return 1;
    }
    std::printf("enrollment pure tests: PASS\n");
    return 0;
}
