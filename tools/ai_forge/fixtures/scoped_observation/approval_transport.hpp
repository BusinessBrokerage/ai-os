#pragma once
#include "controller_exit_observer.hpp"
#include "approval_contract.hpp"
#include "deployment.hpp"
namespace scope_v2_ordinary_peer {
inline wstring channel(const wstring& run) {
    req(hex(run,32));
    return L"\\\\.\\pipe\\aios-observation-owner-v1-"+run;
}
inline identity medium(const ObservationScope& s,HANDLE process,const wstring& path,const wstring& sha) {
    identity id{};
    id.pid=GetProcessId(process);
    id.birth=process_birth(process,id.pid);
    id.session=s.session; id.user=s.user; id.path=path; id.sha=sha;
    id.limited=true; id.integrity=8192;
    exact_role_process(process,id);
    BOOL member=TRUE;
    req(IsProcessInJob(process,nullptr,&member) && !member);
    return id;
}
struct ObserverPins {
    const wstring drive=system_drive(), base=drive+L"\\Program Files";
    const wstring root=base+L"\\AIOSObservationHost", path=root+L"\\observer.exe";
    pin volume{drive+L"\\",true,false,false}, pf{base,true,false,true},
        directory{root,true,true,false}, image{path,false,true,false};
    void verify(const wstring& expected) const {
        volume.verify(); pf.verify(); directory.verify(); image.verify();
        exact_inventory(root,{L"observer.exe"});
        req(hex(expected,64) && digest(image.lease.h,16u*1024u*1024u)==expected);
    }
};
inline void fresh(const ObservationScope& s) {
    const auto now=GetTickCount64();
    req(s.issued<=now && now<s.expires && s.expires-s.issued<=240000);
}
inline wstring frame(const ObservationScope& s,const identity& parent) {
    return approved_text(s,parent.pid,parent.birth,parent.sha);
}
// Header contains timestamps only. Compare every byte of the signed scope
// against the independently measured identities on both ends.
struct Reply {
    uint64_t issued{}, expires{};
    wchar_t text[2048]{};
};
inline Reply reply(const ObservationScope& s,const identity& parent) {
    Reply value{};
    value.issued=s.issued; value.expires=s.expires;
    const auto text=frame(s,parent);
    req(text.size()<2048);
    std::copy(text.begin(),text.end(),value.text);
    return value;
}
}
