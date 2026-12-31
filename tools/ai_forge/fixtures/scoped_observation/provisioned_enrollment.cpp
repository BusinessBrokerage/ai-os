#include "trusted_parent.hpp"
#include "protected_config.hpp"

namespace scope_v2_ordinary_peer {

Enrollment enrolled_owner() {
    const auto cfg = load_protected_deployment_config();
    return load_protected_enrollment(
        widen_ascii(cfg.enrollment_sha256),
        widen_ascii(cfg.owner_sid));
}

} // namespace scope_v2_ordinary_peer
