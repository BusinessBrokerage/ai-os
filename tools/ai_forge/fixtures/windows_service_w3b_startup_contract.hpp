// Pure W3-B native startup contract; no Win32 calls or launch/elevation paths.
// A real protected native shim must supply independently observed facts.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace w3b_startup {
using std::wstring;
inline bool lower_hex(const wstring &s, size_t n) {
    if (s.size()!=n) return false;
    bool nonzero=false;
    for (wchar_t c:s) { if (!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'))) return false; nonzero|=c!=L'0'; }
    return nonzero;
}
inline bool canonical_number(const wstring &text,uint64_t &n){n=0;if(text.empty()||text[0]==L'0')return false;for(wchar_t c:text){if(c<L'0'||c>L'9')return false;auto d=static_cast<uint64_t>(c-L'0');if(n>(UINT64_MAX-d)/10)return false;n=n*10+d;}return n!=0;}
inline bool canonical_drive(const wstring &s) { return s.size()==2&&s[0]>=L'A'&&s[0]<=L'Z'&&s[1]==L':'; }
inline bool sid(const wstring &s) {
    if (s.size()<14||s.size()>80||s.compare(0,9,L"S-1-5-21-")!=0) return false;
    size_t i=9; unsigned fields=0;
    while(i<s.size()) { const size_t start=i; uint64_t value=0;
        while(i<s.size()&&s[i]>=L'0'&&s[i]<=L'9') { value=value*10+static_cast<unsigned>(s[i]-L'0'); if(value>UINT32_MAX)return false; ++i; }
        if(i==start||value==0||(i-start>1&&s[start]==L'0'))return false;
        ++fields;if(i==s.size())break;if(s[i++]!=L'-'||i==s.size())return false;
    }
    return fields==4;
}
struct fixed_scope {
    wstring drive,run,manifest_sha,controller_sha,fixture_sha,bootstrap_sha;
    bool valid() const { return canonical_drive(drive)&&lower_hex(run,32)&&lower_hex(manifest_sha,64)&&lower_hex(controller_sha,64)&&lower_hex(fixture_sha,64)&&lower_hex(bootstrap_sha,64); }
    wstring directory() const { return drive+L"\\Program Files\\AIOSGovernorW3B-"+run; }
    wstring controller() const { return directory()+L"\\stage-control.exe"; }
    wstring bootstrap() const { return directory()+L"\\startup-bootstrap.exe"; }
    wstring temp() const { return drive+L"\\ProgramData\\AIOSGovernorStartupTemp-"+run; }
};
// No environment of the invoking process is accepted. Drive and exact scoped
// TEMP directory must independently be verified as system and protected.
// Medium role has read-only access to the private temp root, not write access.
// If it requires writable TEMP, fail HOLD instead of widening trusted ACLs.
inline bool environment_block(const fixed_scope &scope,bool high,std::vector<wchar_t> &out) {
    out.clear();if(!scope.valid())return false;
    const wstring win=scope.drive+L"\\Windows";
    std::vector<wstring> entries;
    if(!high)entries.push_back(L"AIOS_GOVERNOR_W3B_STAGE="+scope.run);
    entries.push_back(L"PATH="+win+L"\\System32");
    entries.push_back(L"SystemDrive="+scope.drive);
    entries.push_back(L"SystemRoot="+win);
    entries.push_back(L"TEMP="+scope.temp());
    entries.push_back(L"TMP="+scope.temp());
    entries.push_back(L"windir="+win);
    for(const auto &entry:entries){out.insert(out.end(),entry.begin(),entry.end());out.push_back(L'\0');}
    out.push_back(L'\0');return true;
}
inline bool matches_environment(const fixed_scope &scope,bool high,const std::vector<wchar_t> &actual){
    std::vector<wchar_t> exact;return environment_block(scope,high,exact)&&actual==exact;
}
struct identity {
    uint32_t pid=0,session=0,parent_pid=0;uint64_t birth=0;
    wstring user,path,sha;
    bool elevated=false,limited=false,admin_enabled=false;
    uint32_t integrity=0;
};
inline bool exact(const identity &a,const identity &b){return a.pid==b.pid&&a.birth==b.birth&&a.session==b.session&&a.parent_pid==b.parent_pid&&a.user==b.user&&a.path==b.path&&a.sha==b.sha&&a.elevated==b.elevated&&a.limited==b.limited&&a.admin_enabled==b.admin_enabled&&a.integrity==b.integrity;}
inline bool role(const identity &p,const wstring &path,const wstring &hash,bool high){return p.pid&&p.birth&&p.session&&sid(p.user)&&p.path==path&&p.sha==hash&&p.elevated==high&&p.limited!=high&&p.admin_enabled==high&&p.integrity==(high?12288u:8192u);}
// Binding for separately authenticated PID/birth observations: normal shim
// and peer, elevated shim from exact retained runas handle, managed child
// from native handshake and independently opened query/sync handle. A
// claimed PID or parent PID alone is never sufficient.
struct startup_pins {
    identity normal_bootstrap,normal_parent,elevated_bootstrap,claimed_child,observed_child;
    bool native_loader_chain=false,protected_manifest=false,protected_temp=false;
    bool explicit_environment=false,fixed_command=false,handle_scope=false;
    bool normal_handle_live=false,runas_handle_live=false,child_handle_live=false;
    bool authenticated_native_handoff=false,peer_reversion_verified=false;
    bool launch_staging_reviewed=false;
};
inline bool prepared(const fixed_scope &s,const startup_pins &p){
    if(!s.valid()||!p.native_loader_chain||!p.protected_manifest||!p.protected_temp||!p.explicit_environment||!p.fixed_command||!p.handle_scope||!p.normal_handle_live||!p.runas_handle_live||!p.child_handle_live||!p.authenticated_native_handoff||!p.peer_reversion_verified||!p.launch_staging_reviewed)return false;
    const auto &n=p.normal_bootstrap;const auto &m=p.normal_parent;const auto &e=p.elevated_bootstrap;const auto &c=p.observed_child;
    if(!role(n,s.bootstrap(),s.bootstrap_sha,false)||!role(m,s.controller(),s.controller_sha,false)||!role(e,s.bootstrap(),s.bootstrap_sha,true)||!role(c,s.controller(),s.controller_sha,true)||!exact(c,p.claimed_child))return false;
    if(m.parent_pid!=n.pid||c.parent_pid!=e.pid||n.birth>m.birth||e.birth>c.birth||m.session!=n.session||e.session!=n.session||c.session!=n.session||m.user!=n.user||e.user!=n.user||c.user!=n.user)return false;
    const uint32_t ids[]={n.pid,m.pid,e.pid,c.pid};for(size_t i=0;i<4;i++)for(size_t j=i+1;j<4;j++)if(ids[i]==ids[j])return false;
    return true; // prepared fact reconciliation ONLY; dispatch always false.
}
inline bool consent_suffix(const fixed_scope& s,const identity& shim,const identity& parent,const std::string& nonce,std::string& out){
    out.clear();if(!s.valid()||!role(shim,s.bootstrap(),s.bootstrap_sha,true)||!role(parent,s.controller(),s.controller_sha,false)||shim.pid==parent.pid||shim.session!=parent.session||shim.user!=parent.user||nonce.size()!=64)return false;
    bool nonzero=false;for(char c:nonce){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;nonzero|=c!='0';}if(!nonzero)return false;
    out=" ";for(wchar_t c:s.run)out.push_back(static_cast<char>(c));out+=" ";for(wchar_t c:s.manifest_sha)out.push_back(static_cast<char>(c));out+=" "+std::to_string(shim.pid)+" "+std::to_string(shim.birth)+" "+std::to_string(parent.pid)+" "+std::to_string(parent.birth)+" "+nonce;return true;
}
inline constexpr bool authorizes_dispatch(){return false;}
}
