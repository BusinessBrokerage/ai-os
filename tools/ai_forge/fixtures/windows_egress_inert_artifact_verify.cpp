// COMPILE ONLY until separately approved exact protected artifact scope.
// External read-only verifier: no runtime role, provider, pipe, process,
// service/account, network, mutation, or dispatch claim.
#define AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_stage_frame_codec.cpp"
#include "windows_egress_inert_bundle.hpp"
#include <iostream>
int wmain(int argc,wchar_t**argv){
    if(argc!=5||!argv[1]||std::wstring(argv[1])!=L"egress-inert-artifacts-only")return 2;
    try{
        using namespace startup_native;using namespace inert_egress_native;
        req(argv[2]&&argv[3]&&argv[4]&&lower_hex(argv[2],32)&&lower_hex(argv[3],64)&&lower_hex(argv[4],64));
        req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=0);
        ArtifactPins p(argv[2],argv[3],argv[4]);auto facts=p.facts();
        const char* const names[]={"root","approved-run.txt","egress-bootstrap.exe"};
        std::cout<<"{\"status\":\"ARTIFACTS_READ_ONLY\",\"scope\":\"EGRESS_INERT_V1\",\"run\":\""<<ascii_exact(p.run)
            <<"\",\"manifest_sha256\":\""<<ascii_exact(p.manifest_sha)<<"\",\"bootstrap_sha256\":\""<<ascii_exact(p.bootstrap_sha)
            <<"\",\"ticket_sha256\":\""<<inert_egress::ticket<<"\",\"purpose\":\""<<inert_egress::purpose
            <<"\",\"authorizes_dispatch\":false,\"network_allowed\":false,\"native_transport_verified\":false,\"inventory_verified\":false,\"pins\":[";
        for(std::size_t i=0;i<facts.size();++i){if(i)std::cout<<',';const auto& f=facts[i];
            std::cout<<"{\"name\":\""<<names[i]<<"\",\"volume\":"<<f.volume<<",\"index_high\":"<<f.index_high<<",\"index_low\":"<<f.index_low;
            if(i)std::cout<<",\"links\":"<<f.links;std::cout<<'}';}
        std::cout<<"]}\n"<<std::flush;req(std::cout.good());return 0;
    }catch(...){return 47;}
}
