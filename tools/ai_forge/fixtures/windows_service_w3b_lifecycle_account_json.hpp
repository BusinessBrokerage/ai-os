// Pure closed account-only archive JSON decoder. No filesystem, crypto or authority.
// Callers must independently pin identities and hash the exact captured bytes.
// Source receipt IDs are historical manifest claims, NOT observations of deleted objects.
#pragma once
#include <array>
#include <cstdint>
#include <set>
#include <string>
namespace w3b_account_json {
using Text=std::string;
inline constexpr std::array<const char*,6> states{{"account-intent","account-added","account-pinned","process-cleaned","account-remove-intent","account-removed"}};
inline bool hex(const Text&s,size_t n){if(s.size()!=n)return false;for(char c:s)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;}
inline bool nonzero_hex(const Text&s,size_t n){return hex(s,n)&&s!=Text(n,'0');}
inline bool id(const Text&s){return s.size()==25&&s[8]==':'&&hex(s.substr(0,8),8)&&nonzero_hex(s.substr(9),16);}
inline bool machine(const Text&s){if(s.empty()||s.size()>255)return false;for(char c:s)if(!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'||c==' '))return false;return true;}
inline bool sid(const Text&s){
    if(s.size()>80||s.compare(0,9,"S-1-5-21-")!=0)return false;
    size_t i=9;for(unsigned n=0;n<4;n++){
        const size_t start=i;uint64_t value=0;
        while(i<s.size()&&s[i]>='0'&&s[i]<='9'){
            value=value*10+static_cast<unsigned>(s[i]-'0');if(value>UINT32_MAX)return false;++i;
        }
        if(i==start||(i-start>1&&s[start]=='0'))return false;
        if(n<3){if(i==s.size()||s[i++]!='-')return false;}
    }return i==s.size();
}
struct Expected {
    Text run,machine_name,journal_id,archive_id,denied_sid,terminal_manifest_sha;
    uint32_t controller_pid=0;uint64_t controller_birth=0;
};
struct Readback { Text name,id,sha,bytes; };
struct ParsedLink { Text state,source_id,archive_id,sha,journal_id,sid;uint32_t controller_pid=0;uint64_t controller_birth=0; };
using Files=std::array<Readback,7>;using Links=std::array<ParsedLink,6>;
inline bool identity(const Expected&e,const Files&f){
    if(!nonzero_hex(e.run,32)||!nonzero_hex(e.terminal_manifest_sha,64)||f.back().sha!=e.terminal_manifest_sha||!machine(e.machine_name)||!id(e.journal_id)||!id(e.archive_id)||!sid(e.denied_sid)||!e.controller_pid||!e.controller_birth)return false;
    std::set<Text> ids{e.journal_id};if(!ids.insert(e.archive_id).second||e.archive_id.substr(0,8)!=e.journal_id.substr(0,8))return false;
    for(size_t i=0;i<f.size();i++){
        const auto&x=f[i];const Text name=i<states.size()?Text(states[i])+".json":"archive-manifest.json";
        if(x.name!=name||!id(x.id)||!ids.insert(x.id).second||x.id.substr(0,8)!=e.journal_id.substr(0,8)||!nonzero_hex(x.sha,64)||x.bytes.empty()||x.bytes.size()>(i<states.size()?4096u:16384u))return false;
    }return true;
}
inline Text receipt(const Expected&e,size_t i){
    return "{\"schema\":1,\"run\":\""+e.run+"\",\"name\":\"AGF"+e.run.substr(0,16)+"\",\"comment\":\"AIOS disposable fixture "+e.run+"\",\"machine\":\""+e.machine_name+"\",\"journal_identity\":\""+e.journal_id+"\",\"controller_pid\":"+std::to_string(e.controller_pid)+",\"controller_birth_filetime\":"+std::to_string(e.controller_birth)+",\"state\":\""+states.at(i)+"\",\"sid\":"+(i<2?Text("null"):"\""+e.denied_sid+"\"")+",\"pid\":0,\"birth_filetime\":0,\"authorizes_dispatch\":false}\n";
}
inline bool consume(const Text&raw,size_t&off,const Text&literal){if(raw.compare(off,literal.size(),literal)!=0)return false;off+=literal.size();return true;}
// The exact RecoveryRootDraft manifest grammar has only six historical source
// IDs to extract. Everything else is exact equality against independent pins,
// exact filenames, externally computed SHA256 and the closed receipt bytes.
// The separately expected terminal manifest digest must match the captured
// manifest hash, not a digest derived solely from the current readback.
inline bool decode(const Expected&e,const Files&f,Links&out){
    if(!identity(e,f))return false;
    for(size_t i=0;i<states.size();i++)if(f[i].bytes!=receipt(e,i))return false;
    const auto&raw=f.back().bytes;size_t off=0;Links local{};
    std::set<Text> used{e.journal_id,e.archive_id};for(const auto&x:f)used.insert(x.id);
    if(!consume(raw,off,"{\"schema\":1,\"run\":\""+e.run+"\",\"journal_identity\":\""+e.journal_id+"\",\"archive_identity\":\""+e.archive_id+"\",\"receipts\":["))return false;
    for(size_t i=0;i<states.size();i++){
        if(!consume(raw,off,(i?Text(","):Text())+"{\"state\":\""+states[i]+"\",\"source_id\":\""))return false;
        const Text source=raw.substr(off,25);if(!id(source)||source.substr(0,8)!=e.journal_id.substr(0,8)||!used.insert(source).second)return false;
        off+=25;
        if(!consume(raw,off,"\",\"archive_id\":\""+f[i].id+"\",\"sha256\":\""+f[i].sha+"\"}"))return false;
        local[i]={states[i],source,f[i].id,f[i].sha,e.journal_id,i<2?Text():e.denied_sid,e.controller_pid,e.controller_birth};
    }
    if(!consume(raw,off,"],\"decision\":\"HOLD\",\"authorizes_dispatch\":false}\n")||off!=raw.size())return false;
    out=local;return true;
}
} // namespace w3b_account_json
