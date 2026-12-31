// OBS8-only protected read-only bundle. Reuses startup_native file/ACL leases.
// Include after the reviewed native startup primitives. No Main or staging.
#pragma once
namespace startup_native {
struct obs8_scope {
    wstring drive,run,manifest_sha,controller_sha,fixture_sha,bootstrap_sha;
    bool valid() const {return canonical_drive(drive)&&lower_hex(run,32)&&lower_hex(manifest_sha,64)&&lower_hex(controller_sha,64)&&lower_hex(fixture_sha,64)&&lower_hex(bootstrap_sha,64);}
    wstring directory() const{return drive+L"\\Program Files\\AIOSGovernorW3BOBS8-"+run;}
    wstring controller() const{return directory()+L"\\stage-control.exe";}
    wstring bootstrap() const{return directory()+L"\\startup-bootstrap.exe";}
    wstring temp() const{return drive+L"\\Program Files\\AIOSGovernorW3BOBS8Temp-"+run;}
};
inline obs8_scope parse_obs8_manifest(const wstring& text,const wstring& drive,const wstring& run,const wstring& manifest,const wstring& boot){
    const wstring magic=L"AIOS_GOVERNOR_W3B_OBS8_V1\n";
    req(text.size()<=512&&text.compare(0,magic.size(),magic)==0);
    size_t pos=magic.size();obs8_scope s{};s.drive=drive;
    s.run=field(text,pos,L"run ",32);s.controller_sha=field(text,pos,L"stage_control_sha256 ",64);
    s.fixture_sha=field(text,pos,L"fixture_sha256 ",64);s.bootstrap_sha=field(text,pos,L"bootstrap_sha256 ",64);s.manifest_sha=manifest;
    req(pos==text.size()&&s.valid()&&s.run==run&&s.bootstrap_sha==boot);return s;
}
// Strict retained artifact facts; no process/role/launch evidence.
struct obs8_artifact_fact {DWORD volume,index_high,index_low,links;};
class obs8_artifact_pins {
    obs8_scope scope; std::vector<pin> ancestors; pin manifest,controller,fixture,boot,temp;
    static obs8_scope initial(const wstring& run,const wstring& manifest,const wstring& boot){
        obs8_scope s{};s.drive=system_drive();s.run=run;s.manifest_sha=manifest;s.bootstrap_sha=boot;
        s.controller_sha=wstring(64,L'a');s.fixture_sha=wstring(64,L'b');req(s.valid());return s;
    }
    static std::vector<pin> roots(const obs8_scope& s){std::vector<pin> v;v.emplace_back(s.drive+L"\\",true,false,false);v.emplace_back(s.drive+L"\\Program Files",true,false,true);v.emplace_back(s.directory(),true,true,false);return v;}
public:
    obs8_artifact_pins(const wstring& run,const wstring& manifest_hash,const wstring& bootstrap_hash):scope(initial(run,manifest_hash,bootstrap_hash)),ancestors(roots(scope)),manifest(scope.directory()+L"\\approved-run.txt",false,true,false),controller(scope.controller(),false,true,false),fixture(scope.directory()+L"\\fixture.exe",false,true,false),boot(scope.bootstrap(),false,true,false),temp(scope.temp(),true,true,false){
        req(digest(manifest.lease.h,512)==manifest_hash);
        scope=parse_obs8_manifest(ascii_manifest(manifest.lease.h),scope.drive,run,manifest_hash,bootstrap_hash);
        verify();
    }
    const obs8_scope& pins() const{return scope;}
    void verify() const {
        for(const auto& a:ancestors)a.verify();manifest.verify();controller.verify();fixture.verify();boot.verify();temp.verify();
        exact_inventory(scope.directory(),{L"approved-run.txt",L"stage-control.exe",L"fixture.exe",L"startup-bootstrap.exe"});exact_inventory(scope.temp(),{});
        req(digest(manifest.lease.h,512)==scope.manifest_sha&&digest(controller.lease.h,64u*1024u*1024u)==scope.controller_sha&&digest(fixture.lease.h,4u*1024u*1024u)==scope.fixture_sha&&digest(boot.lease.h,4u*1024u*1024u)==scope.bootstrap_sha);
        for(const auto& a:ancestors)a.verify();manifest.verify();controller.verify();fixture.verify();boot.verify();temp.verify();
    }
    std::array<obs8_artifact_fact,6> facts() const {
        // Reobserve the exact same named and retained direct paths immediately
        // before reporting their immutable pins. Files were independently
        // checked for single links; directory link counts are informational.
        verify();
        const pin* const observe[]={&ancestors.back(),&temp,&manifest,&controller,&fixture,&boot};
        std::array<obs8_artifact_fact,6> result{};
        for(std::size_t i=0;i<result.size();++i){const auto& saved=observe[i]->identity;
            result[i]={saved.dwVolumeSerialNumber,saved.nFileIndexHigh,saved.nFileIndexLow,saved.nNumberOfLinks};}
        return result;
    }
};
// Actual runtime type still requires its own image to be the independently
// pinned startup bootstrap; external artifact observers use the distinct
// read-only type above and cannot be passed to any runtime role.
class obs8_bundle {
    obs8_artifact_pins artifacts;
    void require_own_module() const {
        std::array<wchar_t,4096> path{};DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
        req(n>0&&n<path.size()&&same_path(wstring(path.data(),n),artifacts.pins().bootstrap()));
    }
public:
    obs8_bundle(const wstring& run,const wstring& manifest_hash,const wstring& bootstrap_hash):artifacts(run,manifest_hash,bootstrap_hash){require_own_module();artifacts.verify();}
    const obs8_scope& pins() const{return artifacts.pins();}
    void verify() const {require_own_module();artifacts.verify();}
};
}
