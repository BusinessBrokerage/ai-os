// Pure closed StageIntentJournal / FixtureW3BStageEvidence decoder, no native I/O.
// IDs and SHA256 of retained files are independently observed inputs; historical
// four removed stage object IDs are claims, corroborated across two saved writers.
// Broker SID must be independently derived from the exact run by the caller.
#pragma once
#include "windows_service_w3b_lifecycle_account_json.hpp"
namespace w3b_stage_receipts {
using w3b_account_json::Text;
using w3b_account_json::id;
using w3b_account_json::nonzero_hex;
using w3b_account_json::consume;
using w3b_account_json::Readback;
inline constexpr std::array<const char*,6> names{{"stage-intent.txt","stage-pins.txt","stage-remove-intent.txt","stage-removed.txt","stage-observation.txt","stage-final.txt"}};
struct Expected {
    Text run,common,manifest_sha,fixture_sha,account_journal_id,client_sid,denied_sid,broker_sid;
    uint32_t controller_pid=0;uint64_t controller_birth=0;
    // Controller-authenticated terminal journal digest, independent of the
    // bytes captured by this reader; exact Report.StageJournalSha256 pin.
    Text stage_journal_id,evidence_id,account_manifest_sha,stage_journal_sha;
    // Previously validated account archive root + seven archive file IDs +
    // six historical source receipt IDs, excluding account_journal_id.
    std::array<Text,14> account_ids{};
};
using Files=std::array<Readback,6>;
struct Parsed { std::array<Text,4> historical_stage_ids{}; std::array<Text,3> previous_hashes{};Text journal_id,observation_id,observation_sha,final_id; };
inline bool service_sid(const Text&s){
    if(s.size()>80||s=="S-1-5-80-0-0-0-0-0"||s.compare(0,9,"S-1-5-80-")!=0)return false;
    size_t i=9;for(unsigned n=0;n<5;n++){
        const size_t start=i;uint64_t v=0;
        while(i<s.size()&&s[i]>='0'&&s[i]<='9'){
            v=v*10+static_cast<unsigned>(s[i]-'0');if(v>UINT32_MAX)return false;++i;
        }
        if(i==start||(i-start>1&&s[start]=='0'))return false;
        if(n<4&&(i==s.size()||s[i++]!='-'))return false;
    }return i==s.size();
}
inline bool stage_id(const Text&s){return s.size()==42&&id(s.substr(0,25))&&s[25]==':'&&nonzero_hex(s.substr(26),16);}
inline Text b64(const Text&s){
    constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    Text result;for(size_t i=0;i<s.size();i+=3){
        unsigned a=static_cast<unsigned char>(s[i]),b=i+1<s.size()?static_cast<unsigned char>(s[i+1]):0,c=i+2<s.size()?static_cast<unsigned char>(s[i+2]):0;
        result+=alphabet[a>>2];result+=alphabet[((a&3)<<4)|(b>>4)];
        result+=i+1<s.size()?alphabet[((b&15)<<2)|(c>>6)]:'=';
        result+=i+2<s.size()?alphabet[c&63]:'=';
    }return result;
}
inline Text root(const Expected&e){return e.common+"\\AIOSGovernorFixture-"+e.run;}
inline bool identities(const Expected&e,const Files&f,std::set<Text>&used){
    using w3b_account_json::sid;
    if(!nonzero_hex(e.run,32)||e.common.size()!=14||!((e.common[0]>='A'&&e.common[0]<='Z')||(e.common[0]>='a'&&e.common[0]<='z'))||e.common.substr(1)!=":\\ProgramData"||!nonzero_hex(e.manifest_sha,64)||!nonzero_hex(e.fixture_sha,64)||!nonzero_hex(e.account_manifest_sha,64)||!nonzero_hex(e.stage_journal_sha,64)||f[3].sha!=e.stage_journal_sha||!sid(e.client_sid)||!sid(e.denied_sid)||e.client_sid==e.denied_sid||!service_sid(e.broker_sid)||!e.controller_pid||!e.controller_birth||!id(e.account_journal_id))return false;
    const auto add=[&](const Text&v){return id(v)&&v.substr(0,8)==e.account_journal_id.substr(0,8)&&used.insert(v).second;};
    if(!add(e.account_journal_id)||!add(e.stage_journal_id)||!add(e.evidence_id))return false;
    for(const auto&v:e.account_ids)if(!add(v))return false;
    for(size_t i=0;i<f.size();i++)if(f[i].name!=names[i]||!add(f[i].id)||!nonzero_hex(f[i].sha,64)||f[i].bytes.empty()||f[i].bytes.size()>16384)return false;
    return true;
}
inline Text header(const Expected&e,const Text&magic){
    return magic+"\nrun "+e.run+"\ncontroller_pid "+std::to_string(e.controller_pid)+"\ncontroller_birth "+std::to_string(e.controller_birth)+"\nmanifest_sha256 "+e.manifest_sha+"\nfixture_sha256 "+e.fixture_sha+"\naccount_journal_identity "+e.account_journal_id+"\nclient_sid "+e.client_sid+"\ndenied_sid "+e.denied_sid+"\nbroker_sid "+e.broker_sid+"\nstage_root "+b64(root(e))+"\njournal_identity "+e.stage_journal_id+"\n";
}
inline std::array<Text,4> acls(const Expected&e){
    const Text p="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",i="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",b=e.broker_sid,c=e.client_sid,d=e.denied_sid;
    return {{p+"(A;;0x001200ad;;;"+b+")(A;;0x001000a0;;;"+c+")(A;;0x001000a0;;;"+d+")",p+"(A;;FRFX;;;"+b+")(A;;FRFX;;;"+c+")(A;;FRFX;;;"+d+")",i+"(A;OICI;FRFX;;;"+b+")(A;;0x001000a0;;;"+c+")",i+"(A;;0x001200ab;;;"+b+")(A;OIIO;0x001301bf;;;"+b+")"}};
}
inline Text observation(const Expected&e,const Text&rows){
    return "AIOS_W3B_STAGE_OBSERVATION_V1\nrun "+e.run+"\nmanifest_sha256 "+e.manifest_sha+"\nfixture_sha256 "+e.fixture_sha+"\nclient_sid "+e.client_sid+"\ndenied_sid "+e.denied_sid+"\nbroker_sid "+e.broker_sid+"\ncontroller_pid "+std::to_string(e.controller_pid)+"\ncontroller_birth "+std::to_string(e.controller_birth)+"\njournal_identity "+e.account_journal_id+"\n"+rows+"protected_absent true\nservice_absent true\ncontrol_empty true\nobservation_empty true\ndecision HOLD\nauthorizes_dispatch false\ninventory_verified false\nmodel_invoked false\n";
}
inline Text final(const Expected&e,const Files&f){
    return "AIOS_W3B_STAGE_FINAL_V1\nrun "+e.run+"\nmanifest_sha256 "+e.manifest_sha+"\narchive_identity "+e.evidence_id+"\nobservation_identity "+f[4].id+"\nobservation_sha256 "+f[4].sha+"\naccount_manifest_sha256 "+e.account_manifest_sha+"\nstage_journal_identity "+e.stage_journal_id+"\nstage_journal_sha256 "+f[3].sha+"\naccount_absent true\nservice_absent true\npipe_absent true\nstage_absent true\nservice_evidence_absent true\njournal_absent true\nfixture_processes_absent true\ndecision HOLD\nauthorizes_dispatch false\ninventory_verified false\nmodel_invoked false\n";
}
inline bool decode(const Expected&e,const Files&f,Parsed&out){
    std::set<Text> used;Parsed local{};
    if(!identities(e,f,used))return false;
    const Text hold="decision HOLD\nauthorizes_dispatch false\n";
    if(f[0].bytes!=header(e,"AIOS_W3B_STAGE_INTENT_V1")+hold||
       f[2].bytes!=header(e,"AIOS_W3B_STAGE_REMOVE_INTENT_V1")+"pins_sha256 "+f[1].sha+"\n"+hold||
       f[3].bytes!=header(e,"AIOS_W3B_STAGE_REMOVED_V1")+"remove_intent_sha256 "+f[2].sha+"\naccount_absent true\nservice_absent true\npipe_absent true\nstage_absent true\nfixture_processes_absent true\n"+hold)return false;
    const auto&raw=f[1].bytes;size_t off=0;
    if(!consume(raw,off,header(e,"AIOS_W3B_STAGE_PINS_V1")+"intent_sha256 "+f[0].sha+"\n"))return false;
    const size_t rows_begin=off;const auto expected_acl=acls(e);const Text r=root(e);
    const std::array<Text,4> paths{{r,r+"\\fixture.exe",r+"\\control",r+"\\observation"}};
    for(size_t i=0;i<paths.size();i++){
        if(!consume(raw,off,"object "+b64(paths[i])+(i==1?" file ":" directory ")))return false;
        const Text v=raw.substr(off,42);
        if(!stage_id(v)||v.substr(0,8)!=e.account_journal_id.substr(0,8)||!used.insert(v.substr(0,25)).second)return false;
        off+=42;local.historical_stage_ids[i]=v;
        if(!consume(raw,off," "+b64(expected_acl[i])+"\n"))return false;
    }
    const Text rows=raw.substr(rows_begin,off-rows_begin);
    if(!consume(raw,off,hold)||off!=raw.size()||f[4].bytes!=observation(e,rows)||f[5].bytes!=final(e,f))return false;
    local.previous_hashes={{f[0].sha,f[1].sha,f[2].sha}};local.journal_id=e.stage_journal_id;local.observation_id=f[4].id;local.observation_sha=f[4].sha;local.final_id=f[5].id;
    out=local;return true;
}
} // namespace w3b_stage_receipts
