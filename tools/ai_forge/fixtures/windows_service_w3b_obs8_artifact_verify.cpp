// OBS8 artifact-only verifier candidate. COMPILE ONLY until a separately
// authorized exact protected scope exists. This ordinary observer never
// enters any OBS8/legacy runtime mode, launches a process, stages a file,
// changes permissions or claims execution/admission evidence.
#define AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_obs8_native_bundle.hpp"
#include <iostream>
static std::string hex_ascii(const std::wstring& v){
    startup_native::req(startup_native::lower_hex(v,v.size()));
    std::string result;result.reserve(v.size());for(wchar_t c:v)result.push_back(static_cast<char>(c));return result;
}
int wmain(int argc,wchar_t**argv){
    if(argc!=5||argv[1]==nullptr||std::wstring(argv[1])!=L"obs8-artifacts-only")return 2;
    try{
        using namespace startup_native;
        req(argv[2]&&argv[3]&&argv[4]&&lower_hex(argv[2],32)&&lower_hex(argv[3],64)&&lower_hex(argv[4],64));
        req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=0);
        obs8_artifact_pins pins(argv[2],argv[3],argv[4]);
        const auto facts=pins.facts();const auto& scope=pins.pins();
        const char* const names[]={"root","temp","approved-run.txt","stage-control.exe","fixture.exe","startup-bootstrap.exe"};
        // Every text identifier is a canonical lowercase hex value checked
        // above. Observed file identities and immutable pin checks are only
        // scoped artifact receipts; there is no process or dispatch claim.
        std::cout << "{\"status\":\"ARTIFACTS_READ_ONLY\",\"scope\":\"OBS8\",\"run\":\"" << hex_ascii(scope.run)
                  << "\",\"manifest_sha256\":\"" << hex_ascii(scope.manifest_sha)
                  << "\",\"bootstrap_sha256\":\"" << hex_ascii(scope.bootstrap_sha)
                  << "\",\"temp_empty\":true,\"authorizes_dispatch\":false,\"native_transport_verified\":false,\"inventory_verified\":false,\"pins\":[";
        for(std::size_t i=0;i<facts.size();++i){if(i)std::cout << ',';const auto& f=facts[i];
            std::cout << "{\"name\":\"" << names[i] << "\",\"volume\":" << f.volume << ",\"index_high\":" << f.index_high << ",\"index_low\":" << f.index_low;
            if(i>=2)std::cout << ",\"links\":" << f.links;
            std::cout << '}';}
        std::cout << "]}\n" << std::flush;
        req(std::cout.good());return 0;
    }catch(...){return 47;}
}
