// COMPILE ONLY under Windows x64; this translation unit must never be run.
// Compatibility include exposes existing audited primitives without modifying
// the legacy candidate or creating a native OBS8 entrypoint.
#define wmain aios_legacy_control_compile_only
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
#include "windows_service_w3b_obs8_native_transport.hpp"
static_assert(!obs8_native::MediumRelay::authorizes_dispatch,"no dispatch");
static_assert(!obs8_native::MediumRelay::native_evidence,"source only");
static_assert(!obs8_native::MediumRelay::inventory_verified,"no inventory");
void compile_obs8_medium_transport(const obs8_native::Pins& p,const startup_native::obs8_bundle& bundle,obs8_native::SetupSession& setup){
    obs8_native::MediumRelay relay(p,bundle,setup);relay.run();
}

#include "windows_service_w3b_lifecycle_child_pipe.hpp"
static_assert(!w3b_lifecycle_native::ChildPipe::authorizes_dispatch,"no dispatch");
static_assert(!w3b_lifecycle_native::ChildPipe::native_evidence,"source only");

#include "windows_service_w3b_lifecycle_parent_setup.hpp"
static_assert(!w3b_lifecycle_native::LifecycleParentSetup::authorizes_dispatch,"no dispatch");

#include "windows_service_w3b_lifecycle_parent_stage_relay.hpp"
static_assert(!w3b_lifecycle_native::LifecycleParentStageRelay::authorizes_dispatch,"no dispatch");
