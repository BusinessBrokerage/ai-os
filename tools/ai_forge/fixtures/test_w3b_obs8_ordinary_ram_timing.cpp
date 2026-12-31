// Optional, explicitly opted-in ORDINARY lower-bound timing candidate.
// NOT an automatically executed CI test. No child/process startup, pipe,
// protected artifact, UAC, model, service, account or network. Six same-self
// role checks are only an optimistic lower bound for OBS8's two full trio
// checks; live high-pipe ACL/endpoint and cross-elevation are absent.
#define wmain aios_uninvoked_observation_candidate_entry
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
#include "windows_service_w3b_obs8_high_controller.hpp"
#include <cstdio>

int main(int argc,char** argv){
    // Never measure on ordinary unit-test invocation or an unknown argument.
    if(argc!=2||std::strcmp(argv[1],"--measure-ordinary-obs8-lower-bound")!=0)return 2;
    using namespace startup_native;using obs8_native::project_high_ram;using obs8_native::StageRam;
    try{
        handle self=open_self_process();HANDLE raw=nullptr;req(OpenProcessToken(self.h,TOKEN_QUERY,&raw));handle token(raw);
        if(scalar(token.h,TokenElevation)!=0||scalar(token.h,TokenElevationType)!=TokenElevationTypeLimited)return 77;
        identity own{};own.pid=GetCurrentProcessId();own.birth=process_birth(self.h,own.pid);DWORD session=0;
        req(ProcessIdToSessionId(own.pid,&session)&&session>0);own.session=session;own.limited=true;own.integrity=8192;
        auto bytes=token_blob(token.h,TokenUser);req(bytes.size()>=sizeof(TOKEN_USER));own.user=sid_text(bound_sid(bytes,reinterpret_cast<const TOKEN_USER*>(bytes.data())->User.Sid));
        std::array<wchar_t,4096> path{};DWORD length=static_cast<DWORD>(path.size());
        req(QueryFullProcessImageNameW(self.h,0,path.data(),&length)&&length>0&&length<path.size());own.path=wstring(path.data(),length);
        // Current image is observed, not a protected OBS8 artifact/digest.
        exact_role_process(self.h,own);LARGE_INTEGER frequency{};req(QueryPerformanceFrequency(&frequency)&&frequency.QuadPart>0);
        std::puts("ORDINARY LOWER BOUND only: same-self x6, no ACL/endpoint/high trio; no authority.");
        unsigned crossed=0;
        for(unsigned index=1;index<=9;++index){
            const auto deadline=sampling_now().floor_ms;
            const auto started=obs8_native::aligned_high_sample_tick([](){return sampling_now();},[&](uint64_t tick){req(tick>=deadline&&tick-deadline<5);});
            LARGE_INTEGER begin{},end{};req(QueryPerformanceCounter(&begin)&&begin.QuadPart>=0);
            MEMORYSTATUSEX memory{};memory.dwLength=sizeof(memory);req(sampling_now().ceil_ms==started);const bool ok=GlobalMemoryStatusEx(&memory)!=0;const auto finished=sampling_now().ceil_ms;StageRam sample{};
            // Halt on failed/invalid RAM arithmetic or crossed sensor tick;
            // no measurement can bypass the same strict raw resource gate.
            if(!project_high_ram(started,finished,ok,memory.ullTotalPhys,memory.ullAvailPhys,memory.ullTotalPageFile,memory.ullAvailPageFile,memory.dwMemoryLoad,sample)){
                std::printf("sample=%u RAM_OR_SENSOR_TICK_HOLD\n",index);return 47;
            }
            for(unsigned j=0;j<6;++j)exact_role_process(self.h,own);
            const auto checked=sampling_now().ceil_ms;req(QueryPerformanceCounter(&end)&&end.QuadPart>=begin.QuadPart);
            const double us=static_cast<double>(end.QuadPart-begin.QuadPart)*1000000.0/static_cast<double>(frequency.QuadPart);
            const bool same=checked==sample.tick;if(!same)++crossed;
            std::printf("sample=%u elapsed_us=%.3f same_tick=%s\n",index,us,same?"true":"false");
        }
        // Nine predetermined read-only samples, never retry a failed sample
        // to turn this timing result green. It cannot certify native OBS8.
        std::printf("ordinary_samples=9 crossed=%u actual_obs8=UNMEASURED decision=HOLD\n",crossed);
        return crossed?47:0;
    }catch(...){return 47;}
}
