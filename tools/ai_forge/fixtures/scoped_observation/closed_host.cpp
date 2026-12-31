#include "observation_host.hpp"
namespace scope_v2_ordinary_peer {
// The review build has no independent owner-event issuer. Deny every request.
std::unique_ptr<const ObservationLease> consume_owner_observation() { return nullptr; }
}
