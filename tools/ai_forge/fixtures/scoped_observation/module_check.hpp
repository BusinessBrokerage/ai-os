#pragma once
namespace scope_v2_artifact {
// The reviewed closure lists allowed System32 basenames and exact SHA-256
// values, one lowercase basename, space, digest and LF per line.
inline std::string ascii_only(const wstring& value) {
    std::string result;
    for (auto c:value) {req(c<128); result.push_back(static_cast<char>(c));}
    return result;
}
inline void verify_loaded(const ArtifactPins& a,const wstring& own) {
    pin file(a.root+L"\\dependency-closure.txt",false,true,false);
    req(digest(file.lease.h,262144)==a.hashes.closure);
    std::vector<char> bytes(262144);
    DWORD n=0;
    req(ReadFile(file.lease.h,bytes.data(),262144,&n,nullptr) && n && bytes[n-1]=='\n');
    const std::string list(bytes.data(),n);
    std::set<std::string> entries,names;
    for(size_t i=0;i<list.size();) {
        const auto end=list.find('\n',i);
        req(end!=std::string::npos && end-i>65);
        const auto row=list.substr(i,end-i), name=row.substr(0,row.size()-65);
        req(row[name.size()]==' ' && name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.")==std::string::npos);
        req(names.insert(name).second && entries.insert(row).second);
        const auto hash=row.substr(name.size()+1);
        req(scope_v2_authority::hex(wstring(hash.begin(),hash.end()),64));
        i=end+1;
    }
    wchar_t system[MAX_PATH]{};
    const auto count=GetSystemDirectoryW(system,MAX_PATH);
    req(count && count<MAX_PATH);
    handle modules(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetCurrentProcessId()));
    MODULEENTRY32W item{}; item.dwSize=sizeof(item);
    req(good(modules.h) && Module32FirstW(modules.h,&item));
    bool main=false;
    do {
        if(item.hModule==GetModuleHandleW(nullptr)) {
            req(!main && same_path(item.szExePath,own)); main=true; continue;
        }
        wstring name=item.szModule;
        const wstring path=wstring(system)+L"\\"+name;
        req(same_path(item.szExePath,path));
        for(auto& c:name) {
            req(c>0 && c<128);
            if(c>=L'A' && c<=L'Z') c=static_cast<wchar_t>(c+32);
        }
        handle binary=pin::open(path,false);
        req(good(binary.h)); exact_path(binary.h,path);
        const auto sha=digest(binary.h,128u*1024u*1024u);
        req(entries.count(ascii_only(name)+" "+ascii_only(sha))==1);
    } while(Module32NextW(modules.h,&item));
    req(GetLastError()==ERROR_NO_MORE_FILES && main);
}
}
