// COMPILE ONLY under Windows x64, never link/execute a native entry.
#define wmain aios_legacy_control_compile_only
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
#include "windows_service_w3b_obs8_native_transport.hpp"
#include "windows_service_w3b_lifecycle_child_startup.hpp"
#include <type_traits>
using S=w3b_lifecycle_native::SuspendedChildStartupDraft;
static_assert(!S::terminal_verifier_integrated,"no activation before independent terminal verifier");
static_assert(!S::authorizes_dispatch&&!S::native_evidence&&!S::inventory_verified,"source only");
static_assert(!std::is_constructible_v<S,const w3b_lifecycle_native::ArtifactLease&,w3b_lifecycle_native::PreChildPins,std::array<HANDLE,3>,uint64_t,uint64_t>,"no public launch constructor");
static_assert(S::exact_job_flags==(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS)&&S::exact_job_process_limit==2,"bounded isolated child job");
// Compile the pure fixed description signature; never invoke any native method.
bool compile_lifecycle_child_spec(const w3b_lifecycle_shape::Scope&s,const w3b_lifecycle_native::PreChildPins&p,uint64_t born,uint64_t handoff,w3b_lifecycle_native::FixedChildSpec&out){return w3b_lifecycle_native::child_spec(s,p,born,handoff,out);}
