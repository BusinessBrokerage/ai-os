#include "approval_contract.hpp"
#include "deployment_config.hpp"
#include "issuer_policy.hpp"
#include <cstdio>
#include <string>

using namespace scope_v2_ordinary_peer;
using namespace scope_v2_ordinary_peer::deployment_config;

namespace {
int g_failures = 0;

void check(bool cond, const char* label) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", label);
        ++g_failures;
    }
}

DeploymentConfig sample_cfg() {
    return DeploymentConfig{
        "0123456789abcdef0123456789abcdef",
        "S-1-5-21-1000-2000-3000-1001",
        std::string(64, '1'),
        std::string(64, '2'),
        std::string(64, '3'),
        std::string(64, '4'),
        std::string(64, '5'),
        std::string(64, '6'),
        std::string(64, '7')
    };
}

void test_deployment_codec() {
    const auto cfg = sample_cfg();
    std::string text;
    check(format_deployment_config(cfg, text), "format valid deployment config");
    DeploymentConfig parsed{};
    check(parse_deployment_config(text, parsed) &&
              parsed.run == cfg.run &&
              parsed.owner_sid == cfg.owner_sid &&
              parsed.manifest_sha256 == cfg.manifest_sha256 &&
              parsed.controller_sha256 == cfg.controller_sha256 &&
              parsed.child_sha256 == cfg.child_sha256 &&
              parsed.closure_sha256 == cfg.closure_sha256 &&
              parsed.actor_sha256 == cfg.actor_sha256 &&
              parsed.observer_sha256 == cfg.observer_sha256 &&
              parsed.enrollment_sha256 == cfg.enrollment_sha256,
          "deployment config round-trip");

    DeploymentConfig bad_cfg = cfg;
    bad_cfg.run = std::string(32, '0');
    std::string unused;
    check(!format_deployment_config(bad_cfg, unused), "reject all-zero run");
    bad_cfg = cfg;
    bad_cfg.observer_sha256 = std::string(64, 'A');
    check(!format_deployment_config(bad_cfg, unused), "reject uppercase hash");
    bad_cfg = cfg;
    bad_cfg.enrollment_sha256.clear();
    check(!format_deployment_config(bad_cfg, unused), "reject empty enrollment hash");
    bad_cfg = cfg;
    bad_cfg.owner_sid = "S-1-5-18";
    check(!format_deployment_config(bad_cfg, unused), "reject non-user sid");

    check(!parse_deployment_config("\xef\xbb\xbf" + text, parsed), "reject BOM deployment");
    std::string crlf = text;
    crlf.replace(crlf.find('\n'), 1, "\r\n");
    check(!parse_deployment_config(crlf, parsed), "reject CRLF deployment");
    check(!parse_deployment_config(text.substr(0, text.size() - 1), parsed), "reject missing LF deployment");
    check(!parse_deployment_config(text + "extra 1\n", parsed), "reject extra line deployment");
    const auto first_nl = text.find('\n');
    std::string bad_header = "WRONG_HEADER" + text.substr(first_nl);
    check(!parse_deployment_config(bad_header, parsed), "reject bad header");
    std::string swapped = text;
    const auto p_manifest = swapped.find("manifest_sha256 ");
    const auto p_ctrl = swapped.find("controller_sha256 ");
    const auto p_child = swapped.find("child_sha256 ");
    swapped = swapped.substr(0, p_manifest) +
              swapped.substr(p_ctrl, p_child - p_ctrl) +
              swapped.substr(p_manifest, p_ctrl - p_manifest) +
              swapped.substr(p_child);
    check(!parse_deployment_config(swapped, parsed), "reject reordered fields");
}

void test_client_data_and_phases() {
    std::string get_json, create_json, unused;
    const std::string chal = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_";
    check(issuer_policy::build_client_data("webauthn.get", chal, get_json), "build webauthn.get");
    check(issuer_policy::build_client_data("webauthn.create", chal, create_json), "build webauthn.create");
    check(!issuer_policy::build_client_data("webauthn.other", chal, unused), "reject bad type");
    check(!issuer_policy::build_client_data("webauthn.get", "short", unused), "reject bad challenge");

    const auto* get_ptr = reinterpret_cast<const unsigned char*>(get_json.data());
    const auto get_len = static_cast<unsigned long>(get_json.size());
    check(issuer_policy::returned_client_data_valid(6, 6, get_ptr, get_len, true, get_json), "v6 match");
    std::string tampered = get_json;
    tampered[20] ^= 1;
    check(!issuer_policy::returned_client_data_valid(
              6, 6, reinterpret_cast<const unsigned char*>(tampered.data()), get_len, false, get_json),
          "v6 tamper rejected");
    check(!issuer_policy::returned_client_data_valid(6, 6, get_ptr, get_len - 1, false, get_json),
          "v6 truncated rejected");
    check(!issuer_policy::returned_client_data_valid(6, 6, nullptr, get_len, false, get_json),
          "v6 null+nonzero rejected");
    check(!issuer_policy::returned_client_data_valid(6, 6, get_ptr, 0, false, get_json),
          "v6 ptr+zero rejected");
    check(!issuer_policy::returned_client_data_valid(6, 6, nullptr, 0, true, get_json),
          "v6 respJson without clientData rejected");
    check(issuer_policy::returned_client_data_valid(5, 6, nullptr, 0, false, get_json),
          "v5 absent ok");
    check(!issuer_policy::returned_client_data_valid(5, 6, get_ptr, get_len, false, get_json),
          "v5 unexpected bytes rejected");

    const auto* cr_ptr = reinterpret_cast<const unsigned char*>(create_json.data());
    const auto cr_len = static_cast<unsigned long>(create_json.size());
    check(issuer_policy::returned_client_data_valid(8, 8, cr_ptr, cr_len, true, create_json), "v8 create match");
    check(!issuer_policy::returned_client_data_valid(8, 8, get_ptr, get_len, true, create_json), "v8 get!=create");
    check(issuer_policy::returned_client_data_valid(7, 8, nullptr, 0, false, create_json), "v7 absent ok");

    bool live = true;
    using P = ObservationPhase;
    check(expects_controller_live(P::before_elevation) && !expects_actor_live(P::before_elevation), "phase before");
    check(expects_controller_live(P::active_actor) && expects_actor_live(P::active_actor), "phase active");
    check(expects_controller_live(P::after_actor_exit) && !expects_actor_live(P::after_actor_exit), "phase after_actor");
    check(!expects_controller_live(P::after_controller_exit) && !expects_actor_live(P::after_controller_exit), "phase after_controller");
    check(lease_phase_valid(0, P::before_elevation, false, false, live) && live, "lease step 0");
    check(lease_phase_valid(2, P::active_actor, true, false, live) && live, "lease step 2");
    check(lease_phase_valid(4, P::after_actor_exit, false, true, live) && live, "lease step 4");
    check(!lease_phase_valid(4, P::after_controller_exit, false, true, live) && !live, "lease rejects after_controller_exit");
}
} // namespace

int main() {
    test_deployment_codec();
    test_client_data_and_phases();
    if (g_failures != 0) {
        std::fprintf(stderr, "deployment pure tests FAILED: %d\n", g_failures);
        return 1;
    }
    std::printf("deployment pure tests: PASS\n");
    return 0;
}
