// Source-only read-only observer for ONE already-retained W3-A account archive.
// Historical manifest and receipt digests were independently read back on
// 2026-12-30; this adds actual file IDs, not account/process/service proof.
// No UAC request, launch, service/account API, write, delete, or dispatch.
#define AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef AIOS_W3B_ARTIFACT_PRIMITIVES_ONLY
#include <shlobj.h>
#include <iostream>
#include <cstdio>
#include "windows_service_w3b_lifecycle_account_json.hpp"
namespace w3a_retained_archive {
using namespace startup_native;
static constexpr const wchar_t* run=L"cab417647ec444b0967c44cf1018bf84";
static constexpr std::array<const wchar_t*,7> names{{L"account-intent.json",L"account-added.json",L"account-pinned.json",L"process-cleaned.json",L"account-remove-intent.json",L"account-removed.json",L"archive-manifest.json"}};
static constexpr std::array<const wchar_t*,7> hashes{{
    L"edff4bf545bfa8252b36eb8cb1fedccb57e87466e3b0f7c6dfdbf6c466f6ea04",
    L"9511b4ce26c56437ce20315bdbca909b1959fb71fe70f307be0153e7e7f3ff50",
    L"32fbcceb5b47b768871315695b6bb39f26cf74265d28de9edb43648c50f26dff",
    L"3424cf9845f0ddc540d3defcb6caba2a62f9dbe424b40b9873295580a0914472",
    L"9135a4766553b0cb33230020b5e03238d4dd71c1b4e191b995fdc3db4e2787e7",
    L"a390984419372afe7ad9cefb3b58ebd452f40af8ca0051149692d10238fbea7c",
    L"cd60f37f260d24bd0e02f685aaa891242ab86aefa2831965eda19cabaffdb5c7"
}};
// Exact original RecoveryRootDraft protected descriptor: owner BA, two
// allow ACEs only, order-independent as its sorted binary-ACE comparison.
static void archive_acl(HANDLE h,bool directory){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    req(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
    local_ptr release{reinterpret_cast<HLOCAL>(sd)};
    SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;
    req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&GetSecurityDescriptorControl(sd,&control,&revision)&&(control&SE_DACL_PROTECTED)&&dacl->AceCount==2);
    const wchar_t* literal=directory?L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)":L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    PSECURITY_DESCRIPTOR expected=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal,SDDL_REVISION_1,&expected,nullptr));
    local_ptr release_expected{reinterpret_cast<HLOCAL>(expected)};
    BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;
    req(GetSecurityDescriptorDacl(expected,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==2);
    std::array<bool,2> matched{};
    for(DWORD i=0;i<2;++i){
        void *a=nullptr;req(GetAce(dacl,i,&a)&&a);
        const auto* aa=static_cast<const ACE_HEADER*>(a);req(aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE));
        bool found=false;
        for(DWORD j=0;j<2;++j){
            void *b=nullptr;req(GetAce(exact,j,&b)&&b);
            const auto* bb=static_cast<const ACE_HEADER*>(b);
            if(!matched[j]&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0){matched[j]=true;found=true;break;}
        }
        req(found);
    }
    req(matched[0]&&matched[1]);
}
struct ArchivePin {
    const wstring path;const bool directory;handle lease;const BY_HANDLE_FILE_INFORMATION saved;
    ArchivePin(wstring p,bool d):path(std::move(p)),directory(d),lease(pin::open(path,d)),saved(inspect(lease.h,d)){exact_path(lease.h,path);archive_acl(lease.h,directory);}
    void verify()const{
        req(same_id(saved,inspect(lease.h,directory)));exact_path(lease.h,path);archive_acl(lease.h,directory);
        handle named=pin::open(path,directory);req(same_id(saved,inspect(named.h,directory)));exact_path(named.h,path);archive_acl(named.h,directory);
    }
};
static std::string ascii(const wstring& s){std::string out;for(wchar_t c:s){req(c>=32&&c<=126);out.push_back(static_cast<char>(c));}return out;}
static std::string file_id(const BY_HANDLE_FILE_INFORMATION& i){
    char text[26]{};const int n=std::snprintf(text,sizeof(text),"%08lx:%08lx%08lx",static_cast<unsigned long>(i.dwVolumeSerialNumber),static_cast<unsigned long>(i.nFileIndexHigh),static_cast<unsigned long>(i.nFileIndexLow));req(n==25);return std::string(text,25);
}
static std::string read_manifest(HANDLE h){
    LARGE_INTEGER size{},zero{};req(GetFileSizeEx(h,&size)&&size.QuadPart>0&&size.QuadPart<=16384&&SetFilePointerEx(h,zero,nullptr,FILE_BEGIN));
    std::array<char,16385> raw{};DWORD n=0;req(ReadFile(h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==static_cast<DWORD>(size.QuadPart));
    return std::string(raw.data(),n);
}
static void check_manifest_links(const ArchivePin& archive,const std::vector<ArchivePin>& files){
    using w3b_account_json::consume;using w3b_account_json::id;
    const auto raw=read_manifest(files.back().lease.h);std::size_t off=0;
    const auto actual_root=file_id(archive.saved);
    std::set<std::string> seen{actual_root};for(const auto& f:files)req(seen.insert(file_id(f.saved)).second);
    req(consume(raw,off,"{\"schema\":1,\"run\":\""+ascii(run)+"\",\"journal_identity\":\""));
    const auto journal=raw.substr(off,25);req(id(journal)&&journal.substr(0,8)==actual_root.substr(0,8)&&seen.insert(journal).second);off+=25;
    req(consume(raw,off,"\",\"archive_identity\":\""+actual_root+"\",\"receipts\":["));
    for(std::size_t i=0;i<w3b_account_json::states.size();++i){
        req(consume(raw,off,(i?std::string(","):std::string())+"{\"state\":\""+w3b_account_json::states[i]+"\",\"source_id\":\""));
        const auto historical=raw.substr(off,25);req(id(historical)&&historical.substr(0,8)==actual_root.substr(0,8)&&seen.insert(historical).second);off+=25;
        req(consume(raw,off,"\",\"archive_id\":\""+file_id(files[i].saved)+"\",\"sha256\":\""+ascii(hashes[i])+"\"}"));
    }
    req(consume(raw,off,"],\"decision\":\"HOLD\",\"authorizes_dispatch\":false}\n")&&off==raw.size());
}
static wstring common_root(const wstring& drive){
    std::array<wchar_t,MAX_PATH> path{};
    req(SHGetFolderPathW(nullptr,CSIDL_COMMON_APPDATA,nullptr,SHGFP_TYPE_CURRENT,path.data())==S_OK);
    const wstring expected=drive+L"\\ProgramData";req(same_path(wstring(path.data()),expected));return expected;
}
static void observe(){
    const auto drive=system_drive(),common=common_root(drive),root=common+L"\\AIOSGovernorAccountEvidence-"+run;
    pin volume(drive+L"\\",true,false,false),program_data(common,true,false,false);
    ArchivePin archive(root,true);std::vector<ArchivePin> files;files.reserve(names.size());
    req(volume.identity.dwVolumeSerialNumber==program_data.identity.dwVolumeSerialNumber&&archive.saved.dwVolumeSerialNumber==program_data.identity.dwVolumeSerialNumber);
    const std::set<wstring> inventory(names.begin(),names.end());
    exact_inventory(root,inventory);
    for(const auto* name:names)files.emplace_back(root+L"\\"+name,false);
    const auto verify_all=[&](){
        volume.verify();program_data.verify();archive.verify();exact_inventory(root,inventory);
        std::set<std::string> ids{file_id(archive.saved)};
        for(std::size_t i=0;i<files.size();++i){
            const auto& file=files[i];file.verify();
            req(file.saved.dwVolumeSerialNumber==archive.saved.dwVolumeSerialNumber&&ids.insert(file_id(file.saved)).second&&lower_hex(hashes[i],64));
            req(digest(file.lease.h,i+1==files.size()?16384u:4096u)==hashes[i]);
            // Exact historic SHA-256 already pins all receipt bytes. Do not
            // reread via the unrelated 512-byte startup-manifest parser.
        }
        check_manifest_links(archive,files);
        volume.verify();program_data.verify();archive.verify();exact_inventory(root,inventory);
        for(const auto& file:files)file.verify();
    };
    verify_all();verify_all();
    // The pinned historical source manifest is not a new observation of
    // deleted source IDs, caller roles, account/SCM state or resource inventory.
    std::cout<<"{\"status\":\"W3A_ARCHIVE_READ_ONLY\",\"run\":\""<<ascii(run)<<"\",\"archive_id\":\""<<file_id(archive.saved)
        <<"\",\"manifest_sha256\":\""<<ascii(hashes.back())<<"\",\"protected_acls\":true,\"exact_inventory\":true,\"native_file_ids_reobserved\":true,\"archive_manifest_links_match\":true,"
        <<"\"historical_source_ids_reobserved\":false,\"account_absence_verified\":false,\"service_absence_verified\":false,\"inventory_verified\":false,\"authorizes_dispatch\":false,\"native_service_verified\":false,\"files\":[";
    for(std::size_t i=0;i<files.size();++i){if(i)std::cout<<',';const auto& file=files[i];
        std::cout<<"{\"name\":\""<<ascii(names[i])<<"\",\"id\":\""<<file_id(file.saved)<<"\",\"sha256\":\""<<ascii(hashes[i])<<"\",\"links\":"<<file.saved.nNumberOfLinks<<'}';}
    std::cout<<"]}\n"<<std::flush;req(std::cout.good());
}
}
int wmain(int argc,wchar_t**argv){
    if(argc!=2||!argv[1]||std::wstring(argv[1])!=L"w3a-retained-archive-read-only")return 2;
    try{startup_native::req(SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)!=0);w3a_retained_archive::observe();return 0;}
    catch(...){return 47;}
}
