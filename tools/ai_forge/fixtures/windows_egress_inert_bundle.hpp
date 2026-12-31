// Separate inert-purpose retained artifact lease. Include after the reviewed
// startup_native read-only primitives and stage_frame_v2 codec. No entry,
// process access, execution, write, permission change, or provider operation.
#pragma once
#include "windows_egress_inert_contract.hpp"
namespace inert_egress_native {
using namespace startup_native;
inline std::string ascii_exact(const wstring& wide){
    std::string raw;raw.reserve(wide.size());
    for(wchar_t c:wide){req(c==10||(c>=32&&c<=126));raw.push_back(static_cast<char>(c));}
    return raw;
}
struct ArtifactFact {DWORD volume,index_high,index_low,links;};
class ArtifactPins {
public:
    const wstring drive,run,manifest_sha,bootstrap_sha,root,image;
private:
    std::vector<pin> ancestors;
    pin manifest,bootstrap;
    static std::vector<pin> roots(const wstring& d,const wstring& r){std::vector<pin> v;v.emplace_back(d+L"\\",true,false,false);v.emplace_back(d+L"\\Program Files",true,false,true);v.emplace_back(r,true,true,false);return v;}
    std::vector<pin> checked_roots()const{req(canonical_drive(drive)&&lower_hex(run,32)&&lower_hex(manifest_sha,64)&&lower_hex(bootstrap_sha,64));return roots(drive,root);}
public:
    ArtifactPins(wstring r,wstring manifest_hash,wstring image_hash):drive(system_drive()),run(std::move(r)),manifest_sha(std::move(manifest_hash)),bootstrap_sha(std::move(image_hash)),root(drive+L"\\Program Files\\AIOSGovernorEgressInert-"+run),image(root+L"\\egress-bootstrap.exe"),ancestors(checked_roots()),manifest(root+L"\\approved-run.txt",false,true,false),bootstrap(image,false,true,false){verify();}
    void verify()const{
        for(const auto& a:ancestors)a.verify();manifest.verify();bootstrap.verify();
        exact_inventory(root,{L"approved-run.txt",L"egress-bootstrap.exe"});
        req(digest(manifest.lease.h,512)==manifest_sha&&
            inert_egress::exact_manifest(ascii_exact(ascii_manifest(manifest.lease.h)),ascii_exact(run),ascii_exact(bootstrap_sha))&&
            digest(bootstrap.lease.h,4u*1024u*1024u)==bootstrap_sha);
        for(const auto& a:ancestors)a.verify();manifest.verify();bootstrap.verify();
    }
    std::array<ArtifactFact,3> facts()const{
        verify();const pin* const observed[]={&ancestors.back(),&manifest,&bootstrap};
        std::array<ArtifactFact,3> out{};
        for(std::size_t i=0;i<out.size();++i){const auto& saved=observed[i]->identity;out[i]={saved.dwVolumeSerialNumber,saved.nFileIndexHigh,saved.nFileIndexLow,saved.nNumberOfLinks};}
        req(out[0].volume==out[1].volume&&out[0].volume==out[2].volume&&
            !same_id(ancestors.back().identity,manifest.identity)&&!same_id(ancestors.back().identity,bootstrap.identity)&&!same_id(manifest.identity,bootstrap.identity));
        return out;
    }
};
// Runtime remains a distinct nonconvertible private-base type. Own-module
// verification is never optional in a runtime Pair; external verifier uses
// ArtifactPins and cannot be passed to the runtime transport.
class Bundle : private ArtifactPins {
    void own_module()const{
        std::array<wchar_t,4096> module{};DWORD n=GetModuleFileNameW(nullptr,module.data(),static_cast<DWORD>(module.size()));req(n>0&&n<module.size()&&same_path(wstring(module.data(),n),image));
    }
public:
    using ArtifactPins::drive;using ArtifactPins::run;using ArtifactPins::manifest_sha;
    using ArtifactPins::bootstrap_sha;using ArtifactPins::root;using ArtifactPins::image;
    Bundle(wstring r,wstring manifest_hash,wstring image_hash):ArtifactPins(std::move(r),std::move(manifest_hash),std::move(image_hash)){verify();}
    void verify()const{own_module();ArtifactPins::verify();own_module();}
    wstring pipe_name()const{return L"\\\\.\\pipe\\aios-egress-inert-"+run;}
};
}
