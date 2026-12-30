// Read-only current-process handle regression. Never invoke candidate entrypoint.
#define wmain aios_uninvoked_observation_candidate_entry
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
int main() {
    using namespace startup_native;
    try {
        if (good(GetCurrentProcess())) return 1;
        handle self = open_self_process();
        if (!good(self.h) || self.h == GetCurrentProcess()) return 2;
        const DWORD pid = GetCurrentProcessId();
        auto birth = process_birth(self.h,pid);
        if (!birth || process_birth(self.h,pid) != birth) return 3;
        if (GetProcessId(self.h) != pid || WaitForSingleObject(self.h,0) != WAIT_TIMEOUT) return 4;
        bool rejected=false;
        try { (void) process_birth(GetCurrentProcess(),pid); }
        catch (...) { rejected=true; }
        if (!rejected) return 5;
        return 0;
    } catch (...) { return 6; }
}
