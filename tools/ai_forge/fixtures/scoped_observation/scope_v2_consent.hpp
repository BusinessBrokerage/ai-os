// Review only: exact protected consent journal primitives. No entrypoint,
// deployment, elevation request, grant factory, launch or authenticated owner event.
#pragma once
#include "scope_v2_artifact.hpp"
namespace scope_v2_consent {
using namespace startup_native;
using namespace scope_v2_authority;
inline bool owner_sid_shape(std::wstring_view s){
    if(s.size()<5||s.size()>184||s.substr(0,4)!=L"S-1-")return false;
    for(auto c:s.substr(4))if((c<L'0'||c>L'9')&&c!=L'-')return false;
    return s.back()!=L'-';
}
class ProtectedConsentDeployment;
class ProtectedConsentJournal final{
    friend class ProtectedConsentDeployment;
    const wstring run_,drive_;
    std::vector<pin> ancestors_;
    pin root_;
    static std::vector<pin> roots(const wstring& d){std::vector<pin> p;p.emplace_back(d+L"\\",true,false,false);p.emplace_back(d+L"\\ProgramData",true,false,false);return p;}
    static wstring checked_run(wstring run){req(hex(run,32));return run;}
    explicit ProtectedConsentJournal(wstring run):run_(checked_run(std::move(run))),drive_(system_drive()),ancestors_(roots(drive_)),
        root_(drive_+L"\\ProgramData\\AIOSScopedInertConsent-"+run_,true,true,false){req(hex(run_,32));verify_root();}
    void verify_root()const{for(const auto& p:ancestors_)p.verify();root_.verify();}
    void privileged_owner(std::wstring_view expected)const{
        verify_root();exact_inventory(root_.path,{});
        req(owner_sid_shape(expected));HANDLE token=nullptr;
        if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&token)){handle unexpected(token);req(false);}req(GetLastError()==ERROR_NO_TOKEN);
        req(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token));handle t(token);
        TOKEN_ELEVATION elevation{};DWORD n=0;
        req(GetTokenInformation(t.h,TokenElevation,&elevation,sizeof(elevation),&n)&&n==sizeof(elevation)&&elevation.TokenIsElevated);
        std::array<unsigned char,1024> buf{};
        req(GetTokenInformation(t.h,TokenUser,buf.data(),static_cast<DWORD>(buf.size()),&n)&&n>=sizeof(TOKEN_USER));
        req(sid_text(reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid)==expected);
        DWORD sid_size=SECURITY_MAX_SID_SIZE;std::array<unsigned char,SECURITY_MAX_SID_SIZE> administrators{};
        req(CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,administrators.data(),&sid_size));BOOL member=FALSE;
        req(CheckTokenMembership(nullptr,administrators.data(),&member)&&member);
    }
public:
    ProtectedConsentJournal(const ProtectedConsentJournal&)=delete;ProtectedConsentJournal(ProtectedConsentJournal&&)=delete;
    static constexpr bool deployment_integrated=false,owner_event_authenticated=false,authorizes_launch=false,authorizes_dispatch=false;
};
static_assert(!std::is_constructible_v<ProtectedConsentJournal,wstring>);
static_assert(!std::is_constructible_v<ConsumedLaunchGrant>);
}
