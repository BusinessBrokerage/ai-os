// Include ONLY after exact W3 artifact-primitives-only source. No main,
// no production grant adapter, no launch-capable type or side effects.
#pragma once
#include "scope_v2_authority.hpp"
namespace scope_v2_artifact {
using namespace startup_native;
struct Hashes{wstring manifest,controller,child,closure;};
inline bool valid_hashes(const Hashes& h){
    return scope_v2_authority::hex(h.manifest,64)&&scope_v2_authority::hex(h.controller,64)
        &&scope_v2_authority::hex(h.child,64)&&scope_v2_authority::hex(h.closure,64);
}
inline wstring canonical_manifest(const wstring& run,const Hashes& h){
    req(scope_v2_authority::hex(run,32)&&valid_hashes(h));
    return wstring(scope_v2_authority::purpose)+L"\nrun "+run+L"\ncontroller_sha256 "+h.controller
        +L"\nchild_sha256 "+h.child+L"\ndependency_closure_sha256 "+h.closure+L"\n";
}
struct Fact{DWORD volume,index_high,index_low,links;};
class ArtifactPins final {
public:
    const wstring drive,run,root,controller_image,child_image;
    const Hashes hashes;
private:
    std::vector<pin> ancestors;
    pin manifest,controller,child,closure;
    static std::vector<pin> roots(const wstring& d,const wstring& r){
        std::vector<pin> v;v.emplace_back(d+L"\\",true,false,false);
        v.emplace_back(d+L"\\Program Files",true,false,true);v.emplace_back(r,true,true,false);return v;
    }
    std::vector<pin> checked_roots()const{
        req(canonical_drive(drive)&&scope_v2_authority::hex(run,32)&&valid_hashes(hashes));
        return roots(drive,root);
    }
public:
    ArtifactPins(wstring r,Hashes h):drive(system_drive()),run(std::move(r)),
        root(drive+L"\\Program Files\\AIOSScopedInertCanary-"+run),
        controller_image(root+L"\\aios-scope-inert-controller.exe"),child_image(root+L"\\aios-scope-inert-child.exe"),
        hashes(std::move(h)),ancestors(checked_roots()),manifest(root+L"\\artifact-manifest.txt",false,true,false),
        controller(controller_image,false,true,false),child(child_image,false,true,false),
        closure(root+L"\\dependency-closure.txt",false,true,false){verify();}
    ArtifactPins(const ArtifactPins&)=delete;ArtifactPins(ArtifactPins&&)=delete;
    void verify()const{
        for(const auto& a:ancestors)a.verify();
        manifest.verify();controller.verify();child.verify();closure.verify();
        exact_inventory(root,{L"artifact-manifest.txt",L"aios-scope-inert-controller.exe",L"aios-scope-inert-child.exe",L"dependency-closure.txt"});
        req(digest(manifest.lease.h,512)==hashes.manifest&&ascii_manifest(manifest.lease.h)==canonical_manifest(run,hashes)
            &&digest(controller.lease.h,4u*1024u*1024u)==hashes.controller
            &&digest(child.lease.h,4u*1024u*1024u)==hashes.child&&digest(closure.lease.h,256u*1024u)==hashes.closure);
        const pin* const saved[]={&ancestors.back(),&manifest,&controller,&child,&closure};
        for(std::size_t i=0;i<5;++i){
            req(saved[i]->identity.dwVolumeSerialNumber==saved[0]->identity.dwVolumeSerialNumber);
            for(std::size_t j=0;j<i;++j)req(!same_id(saved[i]->identity,saved[j]->identity));
        }
        for(const auto& a:ancestors)a.verify();
        manifest.verify();controller.verify();child.verify();closure.verify();
    }
    std::array<Fact,5> facts()const{
        verify();const pin* const p[]={&ancestors.back(),&manifest,&controller,&child,&closure};
        std::array<Fact,5> out{};
        for(std::size_t i=0;i<out.size();++i){const auto& q=p[i]->identity;
            out[i]={q.dwVolumeSerialNumber,q.nFileIndexHigh,q.nFileIndexLow,q.nNumberOfLinks};}
        return out;
    }
    // Only check controller module/path and process's any-Job state. A real
    // independent retained launcher token/handle/birth observation is separate.
    void check_current_controller_path_and_no_job()const{
        verify();std::array<wchar_t,4096> module{};DWORD n=GetModuleFileNameW(nullptr,module.data(),static_cast<DWORD>(module.size()));
        req(n>0&&n<module.size()&&same_path(wstring(module.data(),n),controller_image));
        BOOL in=TRUE;req(IsProcessInJob(GetCurrentProcess(),nullptr,&in)&&!in);
        HANDLE token=nullptr;req(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));handle lease(token);
        TOKEN_ELEVATION elevation{};DWORD count=0;
        req(GetTokenInformation(lease.h,TokenElevation,&elevation,sizeof(elevation),&count)&&count==sizeof(elevation)&&!elevation.TokenIsElevated);
        token=nullptr;if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)){handle unexpected(token);req(false);}
        req(GetLastError()==ERROR_NO_TOKEN);
    }
    static constexpr bool native_authority=false,dependency_closure_verified=false,launcher_proven=false;
};
}
