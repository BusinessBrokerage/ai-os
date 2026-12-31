// Pure synthetic byte vectors: no native call or proof of archive provenance.
#include "windows_service_w3b_lifecycle_account_json.hpp"
#include <cassert>
#include <iostream>
using namespace w3b_account_json;
static void replace_once(Text&s,const Text&a,const Text&b){auto at=s.find(a);assert(at!=Text::npos);s.replace(at,a.size(),b);}
int main(){
    const Expected e{"0123456789abcdef0123456789abcdef","GM","abcdef00:0000000000000001","abcdef00:0000000000000002","S-1-5-21-1-2-3-1005",Text(64,'9'),42,12345678901234567ull};
    Files f{};
    // Independent literal receipt and manifest grammar; do not generate with decoder.
    for(size_t i=0;i<6;i++) {
        const Text state=states[i],archive="abcdef00:000000000000000"+Text(1,char('3'+i)),digest(64,char('a'+i));
        f[i]={state+".json",archive,digest,
            "{\"schema\":1,\"run\":\"0123456789abcdef0123456789abcdef\",\"name\":\"AGF0123456789abcdef\",\"comment\":\"AIOS disposable fixture 0123456789abcdef0123456789abcdef\",\"machine\":\"GM\",\"journal_identity\":\"abcdef00:0000000000000001\",\"controller_pid\":42,\"controller_birth_filetime\":12345678901234567,\"state\":\""+state+"\",\"sid\":"+(i<2?Text("null"):Text("\"S-1-5-21-1-2-3-1005\""))+",\"pid\":0,\"birth_filetime\":0,\"authorizes_dispatch\":false}\n"};
    }
    f[6]={"archive-manifest.json","abcdef00:0000000000000009",Text(64,'9'),"{\"schema\":1,\"run\":\"0123456789abcdef0123456789abcdef\",\"journal_identity\":\"abcdef00:0000000000000001\",\"archive_identity\":\"abcdef00:0000000000000002\",\"receipts\":["};
    for(size_t i=0;i<6;i++)f[6].bytes+=(i?Text(","):Text())+"{\"state\":\""+states[i]+"\",\"source_id\":\"abcdef00:000000000000001"+Text(1,char('a'+i))+"\",\"archive_id\":\""+f[i].id+"\",\"sha256\":\""+f[i].sha+"\"}";
    f[6].bytes+="],\"decision\":\"HOLD\",\"authorizes_dispatch\":false}\n";
    Links result{};assert(decode(e,f,result));assert(result[0].sid.empty()&&result[5].sid==e.denied_sid&&result[5].controller_pid==42&&result[5].controller_birth==e.controller_birth&&result[5].source_id=="abcdef00:000000000000001f");
    unsigned rejected=0;
    const auto bad=[&](const Expected&p,const Files&v){Links out{};out[0].state="unchanged";assert(!decode(p,v,out));assert(out[0].state=="unchanged");++rejected;};
    for(size_t i=0;i<6;i++){
        auto v=f;v[i].bytes+=" ";bad(e,v);
        v=f;replace_once(v[i].bytes,"\"pid\":0","\"pid\":1");bad(e,v);
        v=f;replace_once(v[i].bytes,"\"birth_filetime\":0","\"birth_filetime\":1");bad(e,v);
        v=f;replace_once(v[i].bytes,"\"authorizes_dispatch\":false","\"authorizes_dispatch\":true");bad(e,v);
        v=f;replace_once(v[i].bytes,"\"sid\":"+(i<2?Text("null"):Text("\"S-1-5-21-1-2-3-1005\"")),"\"sid\":"+(i<2?Text("\"S-1-5-21-1-2-3-1005\""):Text("null")));bad(e,v);
        v=f;v[i].sha=Text(64,'0');bad(e,v);
        v=f;v[i].bytes[0]='[';bad(e,v);
        v=f;replace_once(v[i].bytes,"\n","\r\n");bad(e,v);
        v=f;v[i].name="launch-intent.json";bad(e,v);
    }
    const auto manifest=[&](const Text&a,const Text&b){auto v=f;replace_once(v[6].bytes,a,b);bad(e,v);};
    manifest("account-intent","launch-intent");manifest("\"schema\":1","\"schema\":01");manifest("\"decision\":\"HOLD\"","\"decision\":\"READY\"");manifest("\"authorizes_dispatch\":false","\"authorizes_dispatch\":true");
    manifest("abcdef00:000000000000001a","abcdef00:000000000000001b");manifest("abcdef00:000000000000001a",e.journal_id);manifest("abcdef00:000000000000001a",f[6].id);manifest("abcdef00:000000000000001a","abcdef01:000000000000001a");manifest("abcdef00:000000000000001a","abcdef00:0000000000000000");manifest("abcdef00:000000000000001a","ABCDEF00:000000000000001A");
    manifest(f[0].id,f[1].id);manifest("\"receipts\":[","\"extra\":0,\"receipts\":[");manifest("\n","\r\n");
    auto v=f;v[6].bytes.push_back('\0');bad(e,v);v=f;v[6].bytes.resize(16385,'x');bad(e,v);v=f;v[0].bytes.resize(4097,'x');bad(e,v);
    v=f;v[0].id=f[1].id;bad(e,v);v=f;v[6].id=e.archive_id;bad(e,v);v=f;v[6].sha="invalid";bad(e,v);v=f;std::swap(v[0],v[1]);bad(e,v);
    auto p=e;p.machine_name="OTHER";bad(p,f);p=e;p.controller_pid++;bad(p,f);p=e;p.controller_birth++;bad(p,f);p=e;p.denied_sid="S-1-5-21-1-2-3-1006";bad(p,f);p=e;p.denied_sid="S-1-5-21-4294967296-2-3-1005";bad(p,f);p=e;p.journal_id="abcdef00:0000000000000021";bad(p,f);p=e;p.archive_id="abcdef00:0000000000000022";bad(p,f);p=e;p.run=Text(32,'1');bad(p,f);
    // Explicit nonzero guards are not merely a mismatch with another field.
    assert(!nonzero_hex(Text(32,'0'),32)&&!nonzero_hex(Text(64,'0'),64));
    p=e;p.run=Text(32,'0');assert(!identity(p,f));bad(p,f);
    p=e;p.terminal_manifest_sha=Text(64,'8');bad(p,f);
    v=f;v[6].sha=Text(64,'8');bad(e,v);
    p=e;p.terminal_manifest_sha=Text(64,'0');v=f;v[6].sha=p.terminal_manifest_sha;bad(p,v);
    v=f;const Text prior=v[0].sha;v[0].sha=Text(64,'0');replace_once(v[6].bytes,prior,v[0].sha);bad(e,v);
    v=f;v[0].id="abcdef00:0000000000000000";bad(e,v);
    // A changed but syntactically valid historical source ID with a changed
    // external manifest hash cannot be accepted under the old terminal pin.
    v=f;replace_once(v[6].bytes,"abcdef00:000000000000001a","abcdef00:000000000000002a");v[6].sha=Text(64,'8');bad(e,v);
    assert(rejected==89);std::cout<<"account JSON pure: 1 positive, "<<rejected<<" negatives\n";
}
