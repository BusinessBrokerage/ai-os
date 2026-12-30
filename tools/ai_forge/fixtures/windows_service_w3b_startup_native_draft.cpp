// W3-B native bootstrap implementation draft. HOLD-only entrypoint: it
// performs bounded read-only preparation, never starts a process, never
// requests elevation. The unreachable suspended-child primitive is reserved
// for a separately reviewed authenticated native handoff integration.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <bcrypt.h>
#include <array>
#include <cstddef>
#include <cstdlib>
#include <set>
#include <stdexcept>
#include <utility>
#include "windows_service_w3b_startup_contract.hpp"
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"bcrypt.lib")
namespace startup_native {
using namespace w3b_startup;
static void req(bool b){if(!b)throw std::runtime_error("W3B STARTUP HOLD");}
struct handle {
    HANDLE h=INVALID_HANDLE_VALUE;
    handle()=default;explicit handle(HANDLE v):h(v){};handle(const handle&)=delete;handle& operator=(const handle&)=delete;
    handle(handle&& other) noexcept:h(other.h){other.h=INVALID_HANDLE_VALUE;}
    handle& operator=(handle&& other) noexcept {if(this!=&other){close();h=other.h;other.h=INVALID_HANDLE_VALUE;}return *this;}
    void close() noexcept {if(h!=INVALID_HANDLE_VALUE&&h!=nullptr)CloseHandle(h);h=INVALID_HANDLE_VALUE;}
    ~handle(){close();}
};
struct local_ptr {HLOCAL p=nullptr;~local_ptr(){if(p)LocalFree(p);}};
struct algo {BCRYPT_ALG_HANDLE h=nullptr;~algo(){if(h)BCryptCloseAlgorithmProvider(h,0);}};
struct hash_handle {BCRYPT_HASH_HANDLE h=nullptr;~hash_handle(){if(h)BCryptDestroyHash(h);}};
static bool good(HANDLE h){return h!=nullptr&&h!=INVALID_HANDLE_VALUE;}
static bool same_id(const BY_HANDLE_FILE_INFORMATION&a,const BY_HANDLE_FILE_INFORMATION&b){return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow;}
static BY_HANDLE_FILE_INFORMATION inspect(HANDLE h,bool directory){
    BY_HANDLE_FILE_INFORMATION i{};req(good(h)&&GetFileInformationByHandle(h,&i)!=0);
    req(!(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&((i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)==directory&&(directory||i.nNumberOfLinks==1)&&(i.nFileIndexHigh||i.nFileIndexLow));return i;
}
static void exact_path(HANDLE h,const wstring &expected){
    std::array<wchar_t,4096> path{};DWORD n=GetFinalPathNameByHandleW(h,path.data(),static_cast<DWORD>(path.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    req(n>0&&n<path.size()&&wstring(path.data(),n)==L"\\\\?\\"+expected);
}
static wstring sid_text(PSID sid){req(sid&&IsValidSid(sid));LPWSTR text=nullptr;req(ConvertSidToStringSidW(sid,&text)!=0&&text);local_ptr free_text{reinterpret_cast<HLOCAL>(text)};return text;}
static bool trusted(const wstring &s){return s==L"S-1-5-18"||s==L"S-1-5-32-544"||s==L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";}
static void acl(HANDLE h,bool exact,bool pf){
    PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
    req(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
    local_ptr release{reinterpret_cast<HLOCAL>(sd)};req(owner&&dacl&&IsValidAcl(dacl));wstring owner_sid=sid_text(owner);
    SECURITY_DESCRIPTOR_CONTROL control=0;DWORD revision=0;req(GetSecurityDescriptorControl(sd,&control,&revision)!=0);
    req(trusted(owner_sid));if(exact)req(owner_sid==L"S-1-5-32-544"&&(control&SE_DACL_PROTECTED)&&dacl->AceCount==3);
    bool admin=false,system=false,users=false;
    for(DWORD j=0;j<dacl->AceCount;++j){void *raw=nullptr;req(GetAce(dacl,j,&raw)!=0&&raw);auto *header=static_cast<ACE_HEADER*>(raw);
        req(header->AceType==ACCESS_ALLOWED_ACE_TYPE||header->AceType==ACCESS_DENIED_ACE_TYPE);
        req(header->AceSize>=sizeof(ACCESS_ALLOWED_ACE));auto *ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);PSID sid=reinterpret_cast<PSID>(&ace->SidStart);
        // Bound SID length inside reported ACE before conversion.
        const auto *sb=static_cast<const unsigned char*>(sid);req(header->AceSize>=offsetof(ACCESS_ALLOWED_ACE,SidStart)+8);
        req(sb[1]<=SID_MAX_SUB_AUTHORITIES&&offsetof(ACCESS_ALLOWED_ACE,SidStart)+8u+4u*sb[1]<=header->AceSize);
        wstring principal=sid_text(sid);
        if(exact){req(header->AceType==ACCESS_ALLOWED_ACE_TYPE&&header->AceFlags==0);
            if(principal==L"S-1-5-32-544"&&!admin&&ace->Mask==0x1f01ff)admin=true;
            else if(principal==L"S-1-5-18"&&!system&&ace->Mask==0x1f01ff)system=true;
            else if(principal==L"S-1-5-32-545"&&!users&&ace->Mask==0x1200a9)users=true;else req(false);
        }else if(header->AceType==ACCESS_ALLOWED_ACE_TYPE&&!(header->AceFlags&INHERIT_ONLY_ACE)&&!trusted(principal)){
            // ProgramData allows ordinary creation, not replacement of existing
            // protected children. Program Files disallows child creation too.
            req(!(ace->Mask&(0x500d0150u|(pf?0x6u:0u))));
        }
    }
    if(exact)req(admin&&system&&users);
}
struct pin {
    wstring path;bool directory=false,exact=false,pf=false;handle lease;BY_HANDLE_FILE_INFORMATION identity{};
    pin(wstring name,bool dir,bool protected_acl,bool program_files):path(std::move(name)),directory(dir),exact(protected_acl),pf(program_files),lease(open(path,dir)){
        identity=inspect(lease.h,directory);exact_path(lease.h,path);acl(lease.h,exact,pf);
    }
    static handle open(const wstring &p,bool dir){return handle(CreateFileW(p.c_str(),READ_CONTROL|(dir?FILE_READ_ATTRIBUTES:GENERIC_READ),dir?FILE_SHARE_READ|FILE_SHARE_WRITE:FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|(dir?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr));}
    void verify() const {req(same_id(identity,inspect(lease.h,directory)));acl(lease.h,exact,pf);handle named=open(path,directory);req(same_id(identity,inspect(named.h,directory)));exact_path(named.h,path);acl(named.h,exact,pf);}
};
static wstring digest(HANDLE file,uint64_t limit){
    LARGE_INTEGER size{},zero{};req(GetFileSizeEx(file,&size)&&size.QuadPart>0&&static_cast<uint64_t>(size.QuadPart)<=limit&&SetFilePointerEx(file,zero,nullptr,FILE_BEGIN));
    algo a;req(BCryptOpenAlgorithmProvider(&a.h,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0);
    DWORD object_length=0,used=0;req(BCryptGetProperty(a.h,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&object_length),sizeof(object_length),&used,0)>=0&&used==sizeof(object_length)&&object_length>0&&object_length<=65536);
    std::vector<unsigned char> obj(object_length);hash_handle hash;req(BCryptCreateHash(a.h,&hash.h,obj.data(),object_length,nullptr,0,0)>=0);
    std::array<unsigned char,32768> buf{};uint64_t total=0;DWORD count=0;
    do{req(ReadFile(file,buf.data(),static_cast<DWORD>(buf.size()),&count,nullptr));total+=count;req(total<=static_cast<uint64_t>(size.QuadPart));if(count)req(BCryptHashData(hash.h,buf.data(),count,0)>=0);}while(count);
    req(total==static_cast<uint64_t>(size.QuadPart));std::array<unsigned char,32> bytes{};req(BCryptFinishHash(hash.h,bytes.data(),static_cast<ULONG>(bytes.size()),0)>=0);
    static constexpr wchar_t hex[]=L"0123456789abcdef";wstring ret;for(unsigned char b:bytes){ret.push_back(hex[b>>4]);ret.push_back(hex[b&15]);}req(SetFilePointerEx(file,zero,nullptr,FILE_BEGIN));return ret;
}
static wstring ascii_manifest(HANDLE h){
    LARGE_INTEGER size{},zero{};req(GetFileSizeEx(h,&size)&&size.QuadPart>0&&size.QuadPart<=512&&SetFilePointerEx(h,zero,nullptr,FILE_BEGIN));
    std::array<unsigned char,513> buf{};DWORD n=0;req(ReadFile(h,buf.data(),static_cast<DWORD>(buf.size()),&n,nullptr)&&n==static_cast<DWORD>(size.QuadPart));wstring text;
    for(DWORD i=0;i<n;++i){req(buf[i]==10||(buf[i]>=32&&buf[i]<=126));text.push_back(static_cast<wchar_t>(buf[i]));}return text;
}
static wstring field(const wstring &text,size_t &pos,const wchar_t *prefix,size_t length){
    const wstring label(prefix);req(text.compare(pos,label.size(),label)==0);pos+=label.size();req(pos+length<text.size()&&text[pos+length]==L'\n');wstring value=text.substr(pos,length);req(lower_hex(value,length));pos+=length+1;return value;
}
static fixed_scope parse_manifest(const wstring& text,const wstring& drive,const wstring& run,const wstring& manifest,const wstring& boot){
    const wstring magic=L"AIOS_GOVERNOR_W3B_STAGE_ONLY_V2\n";req(text.compare(0,magic.size(),magic)==0);size_t pos=magic.size();fixed_scope s{};s.drive=drive;
    s.run=field(text,pos,L"run ",32);s.controller_sha=field(text,pos,L"stage_control_sha256 ",64);s.fixture_sha=field(text,pos,L"fixture_sha256 ",64);s.bootstrap_sha=field(text,pos,L"bootstrap_sha256 ",64);s.manifest_sha=manifest;
    req(pos==text.size()&&s.valid()&&s.run==run&&s.bootstrap_sha==boot);return s;
}
static void exact_inventory(const wstring& folder,std::set<wstring> expected){
    WIN32_FIND_DATAW data{};HANDLE search=FindFirstFileW((folder+L"\\*").c_str(),&data);req(good(search));
    try{do{wstring n=data.cFileName;if(n==L"."||n==L"..")continue;req(expected.erase(n)==1);}while(FindNextFileW(search,&data));req(GetLastError()==ERROR_NO_MORE_FILES&&expected.empty());}catch(...){FindClose(search);throw;}req(FindClose(search)!=0);
}
static wstring system_drive(){
    std::array<wchar_t,4096> b{};UINT n=GetSystemDirectoryW(b.data(),static_cast<UINT>(b.size()));req(n>0&&n<b.size());wstring path(b.data(),n);req(path.size()>=2);wstring d=path.substr(0,2);req(canonical_drive(d)&&path==d+L"\\Windows\\System32");
    wstring volume=d+L"\\";std::array<wchar_t,32> fs{};req(GetDriveTypeW(volume.c_str())==DRIVE_FIXED&&GetVolumeInformationW(volume.c_str(),nullptr,0,nullptr,nullptr,nullptr,fs.data(),static_cast<DWORD>(fs.size()))&&wstring(fs.data())==L"NTFS");return d;
}
class prepared_bundle {
    fixed_scope scope;std::vector<pin> ancestors;pin manifest,controller,fixture,boot,temp;
    static fixed_scope initial(const wstring &run,const wstring &manifest,const wstring &boot){fixed_scope s{};s.drive=system_drive();s.run=run;s.manifest_sha=manifest;s.bootstrap_sha=boot;s.controller_sha=wstring(64,L'a');s.fixture_sha=wstring(64,L'b');req(s.valid());return s;}
    static std::vector<pin> roots(const fixed_scope &s){std::vector<pin> v;v.emplace_back(s.drive+L"\\",true,false,false);v.emplace_back(s.drive+L"\\Program Files",true,false,true);v.emplace_back(s.directory(),true,true,false);v.emplace_back(s.drive+L"\\ProgramData",true,false,false);return v;}
public:
    prepared_bundle(const wstring &run,const wstring &manifest_hash,const wstring &bootstrap_hash):scope(initial(run,manifest_hash,bootstrap_hash)),ancestors(roots(scope)),manifest(scope.directory()+L"\\approved-run.txt",false,true,false),controller(scope.controller(),false,true,false),fixture(scope.directory()+L"\\fixture.exe",false,true,false),boot(scope.bootstrap(),false,true,false),temp(scope.temp(),true,true,false){
        req(digest(manifest.lease.h,512)==manifest_hash);scope=parse_manifest(ascii_manifest(manifest.lease.h),scope.drive,run,manifest_hash,bootstrap_hash);
        std::array<wchar_t,4096> path{};DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));req(n>0&&n<path.size()&&wstring(path.data(),n)==scope.bootstrap());verify();
    }
    const fixed_scope& pins() const{return scope;}
    void verify() const {
        for(const auto &a:ancestors)a.verify();manifest.verify();controller.verify();fixture.verify();boot.verify();temp.verify();
        exact_inventory(scope.directory(),{L"approved-run.txt",L"stage-control.exe",L"fixture.exe",L"startup-bootstrap.exe"});exact_inventory(scope.temp(),{});
        req(digest(manifest.lease.h,512)==scope.manifest_sha&&digest(controller.lease.h,64u*1024u*1024u)==scope.controller_sha&&digest(fixture.lease.h,4u*1024u*1024u)==scope.fixture_sha&&digest(boot.lease.h,4u*1024u*1024u)==scope.bootstrap_sha);
        for(const auto &a:ancestors)a.verify();manifest.verify();controller.verify();fixture.verify();boot.verify();temp.verify();
    }
    // UNREACHABLE in this source draft. Not an authenticated launch API:
    // caller integration must first independently establish normal/elevated
    // bootstrap/parent token+handle pins and one-time consent. No use of native
    // wrapper without retained process/thread handles and verified cleanup.
    PROCESS_INFORMATION create_suspended_managed_candidate(bool high,const identity& parent,HANDLE owned_job) const {
        verify();std::vector<wchar_t> env;req(environment_block(scope,high,env));wstring cmd=L"\""+scope.controller()+L"\" ";
        if(high){req(role(parent,scope.controller(),scope.controller_sha,false));cmd+=L"w3b-child "+scope.run+L" "+scope.manifest_sha+L" "+std::to_wstring(parent.pid)+L" "+std::to_wstring(parent.birth)+L" "+parent.user;}
        else cmd+=L"w3b-parent "+scope.manifest_sha;
        std::vector<wchar_t> mutable_cmd(cmd.begin(),cmd.end());mutable_cmd.push_back(0);STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);PROCESS_INFORMATION pi{};
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};DWORD returned=0;req(good(owned_job)&&QueryInformationJobObject(owned_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits),&returned)&&limits.BasicLimitInformation.LimitFlags==(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS)&&limits.BasicLimitInformation.ActiveProcessLimit==4);
        SIZE_T size=0;req(!InitializeProcThreadAttributeList(nullptr,1,0,&size)&&GetLastError()==ERROR_INSUFFICIENT_BUFFER&&size>0&&size<=65536);
        std::vector<unsigned char> attributes(size);si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());req(InitializeProcThreadAttributeList(si.lpAttributeList,1,0,&size));
        try{req(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&owned_job,sizeof(owned_job),nullptr,nullptr));
            req(CreateProcessW(scope.controller().c_str(),mutable_cmd.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT,env.data(),scope.directory().c_str(),&si.StartupInfo,&pi)!=0);
        }catch(...){DeleteProcThreadAttributeList(si.lpAttributeList);throw;}DeleteProcThreadAttributeList(si.lpAttributeList);
        BOOL contained=FALSE;if(!IsProcessInJob(pi.hProcess,owned_job,&contained)||!contained){CloseHandle(pi.hThread);CloseHandle(pi.hProcess);req(false);}return pi; // ownership transferred; separate authenticated handoff not implemented.
    }
};
}
#include "windows_service_w3b_startup_control_draft.hpp"
#include "windows_service_w3b_startup_ownership_draft.hpp"
#include "windows_service_w3b_parent_consent_draft.hpp"
// Deliberately no native launch, UAC, CreateProcessW call or success status
// reachable from this executable entrypoint. Even reviewed read-only prep
// yields HOLD until managed handshake and protected TEMP cleanup implemented.
int wmain(int argc,wchar_t**argv){
    if(argc!=9||std::wstring(argv[1])!=L"prepare-only")return 2;
    try{startup_native::prepared_bundle p(argv[2],argv[3],argv[4]);p.verify();
        const uint64_t pid=startup_native::canonical_u64(argv[5]),birth=startup_native::canonical_u64(argv[6]),session=startup_native::canonical_u64(argv[7]);
        startup_native::req(pid<=UINT32_MAX&&session<=UINT32_MAX);
        startup_native::parent_consent consent(p.pins(),static_cast<DWORD>(pid),birth,static_cast<DWORD>(session),argv[8]);
        consent.require_consent();p.verify();return 46;
    }catch(...){return 47;}
}
