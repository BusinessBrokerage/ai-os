#pragma once
#include "enrollment_parse.hpp"
#include <string>
#include <string_view>

namespace scope_v2_ordinary_peer::deployment_config {

struct DeploymentConfig {
    std::string run;
    std::string owner_sid;
    std::string manifest_sha256;
    std::string controller_sha256;
    std::string child_sha256;
    std::string closure_sha256;
    std::string actor_sha256;
    std::string observer_sha256;
    std::string enrollment_sha256;
};

inline bool valid_deployment_config(const DeploymentConfig& cfg) noexcept {
    using enrollment_parse::lower_hex;
    using enrollment_parse::valid_windows_sid;
    return lower_hex(cfg.run, 32) &&
           valid_windows_sid(cfg.owner_sid) &&
           lower_hex(cfg.manifest_sha256, 64) &&
           lower_hex(cfg.controller_sha256, 64) &&
           lower_hex(cfg.child_sha256, 64) &&
           lower_hex(cfg.closure_sha256, 64) &&
           lower_hex(cfg.actor_sha256, 64) &&
           lower_hex(cfg.observer_sha256, 64) &&
           lower_hex(cfg.enrollment_sha256, 64);
}

inline bool format_deployment_config(const DeploymentConfig& cfg, std::string& out) {
    out.clear();
    if (!valid_deployment_config(cfg)) return false;
    out = "AIOS_OBSERVATION_DEPLOYMENT_V1\nrun " + cfg.run +
          "\nowner_sid " + cfg.owner_sid +
          "\nmanifest_sha256 " + cfg.manifest_sha256 +
          "\ncontroller_sha256 " + cfg.controller_sha256 +
          "\nchild_sha256 " + cfg.child_sha256 +
          "\nclosure_sha256 " + cfg.closure_sha256 +
          "\nactor_sha256 " + cfg.actor_sha256 +
          "\nobserver_sha256 " + cfg.observer_sha256 +
          "\nenrollment_sha256 " + cfg.enrollment_sha256 + "\n";
    return true;
}

inline bool parse_deployment_config(std::string_view text, DeploymentConfig& out) {
    out = {};
    if (text.empty() || text.size() > 4096 || text.back() != '\n') return false;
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
    const auto take_kv = [](std::string_view line, std::string_view prefix, std::string& dst) {
        if (line.size() <= prefix.size() || line.substr(0, prefix.size()) != prefix) return false;
        const std::string_view val = line.substr(prefix.size());
        if (val.find(' ') != std::string_view::npos) return false;
        dst.assign(val.data(), val.size());
        return true;
    };
    std::size_t pos = 0;
    std::string_view line;
    if (!take_line(pos, line) || line != "AIOS_OBSERVATION_DEPLOYMENT_V1") return false;
    if (!take_line(pos, line) || !take_kv(line, "run ", out.run)) return false;
    if (!take_line(pos, line) || !take_kv(line, "owner_sid ", out.owner_sid)) return false;
    if (!take_line(pos, line) || !take_kv(line, "manifest_sha256 ", out.manifest_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "controller_sha256 ", out.controller_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "child_sha256 ", out.child_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "closure_sha256 ", out.closure_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "actor_sha256 ", out.actor_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "observer_sha256 ", out.observer_sha256)) return false;
    if (!take_line(pos, line) || !take_kv(line, "enrollment_sha256 ", out.enrollment_sha256)) return false;
    if (pos != text.size() || !valid_deployment_config(out)) {
        out = {};
        return false;
    }
    return true;
}

} // namespace scope_v2_ordinary_peer::deployment_config
