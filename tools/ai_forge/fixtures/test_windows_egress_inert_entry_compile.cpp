// COMPILE ONLY. No native endpoint or entry is executed.
#define AIOS_INERT_EGRESS_PURE_HARNESS
#include "windows_egress_inert_candidate.cpp"
#undef AIOS_INERT_EGRESS_PURE_HARNESS
static_assert(!inert_egress_native::Endpoint::authorizes_dispatch,"no dispatch");
static_assert(!inert_egress_native::Endpoint::network_allowed,"no network");
static_assert(!inert_egress_native::Endpoint::native_evidence,"source only");
int compile_egress_parent(inert_egress_native::Bundle& b){return inert_egress_native::run_parent(b);}
int compile_egress_high(inert_egress_native::Bundle& b,const wchar_t* pid,const wchar_t* birth,const wchar_t* session,const wchar_t* sid){return inert_egress_native::run_high(b,pid,birth,session,sid);}

#include "windows_egress_inert_exit_observer_draft.hpp"
static_assert(!inert_egress_native::RetainedExitObservationDraft::native_evidence,"compile only");
void compile_retained_exit_observer(inert_egress_native::RetainedExitObservationDraft& o,startup_native::handle&& a,const startup_native::identity& m,startup_native::handle&& b,const startup_native::identity& h){o.before_medium_launch();o.retain_medium(std::move(a),m);o.before_high_launch();o.retain_high(std::move(b),h);o.before_exchange();o.observe_high_exit();o.observe_medium_exit();o.close_observation();}
