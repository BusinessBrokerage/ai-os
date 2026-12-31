// Pure test only; no Windows handles/network or native endpoint invocation.
#include "windows_service_w3b_stage_frame_codec.cpp"
#include "windows_egress_inert_contract.hpp"
using namespace inert_egress;
int main(){
    Scope s{Text(32,'a'),Text(64,'b'),1,10,2,20};Text n(64,'c');
    auto good=frame(s,"EGRESS-INERT-CONSENT",n);
    Consume ok(s,n,100);require(challenge_nonce(s,ok.challenge())==n);
    require(ok.consume(good,1099)==frame(s,"EGRESS-INERT-RESULT",n)&&ok.sink_count()==1);
    try{ok.consume(good,1099);return 1;}catch(const stage_frame_v2::Rejected&){}
    require(ok.failed()&&ok.sink_count()==1);
    Scope other_run{Text(32,'e'),s.manifest,s.medium_pid,s.medium_birth,s.high_pid,s.high_birth};
    Scope other_manifest{s.run,Text(64,'e'),s.medium_pid,s.medium_birth,s.high_pid,s.high_birth};
    Scope other_birth{s.run,s.manifest,s.medium_pid,s.medium_birth,s.high_pid,s.high_birth+1};
    auto other_purpose=good;other_purpose.replace(other_purpose.find(purpose),Text(purpose).size(),"OTHER-PURPOSE");
    auto other_ticket=good;other_ticket.replace(other_ticket.find(ticket),64,Text(64,'d'));
    for(const auto& bad:{frame(other_run,"EGRESS-INERT-CONSENT",n),frame(other_manifest,"EGRESS-INERT-CONSENT",n),frame(other_birth,"EGRESS-INERT-CONSENT",n),other_purpose,other_ticket,frame(s,"EGRESS-INERT-CONSENT",Text(64,'d')),frame(s,"EGRESS-INERT-CHALLENGE",n),good+"extra\n",good.substr(0,good.size()-1)}){
        Consume g(s,n,100);try{g.consume(bad,101);return 2;}catch(const stage_frame_v2::Rejected&){}
        require(g.failed()&&g.sink_count()==0);try{g.consume(good,102);return 3;}catch(const stage_frame_v2::Rejected&){}
    }
    for(U when:{U(99),U(1100),U(1101)}){
        Consume g(s,n,100);try{g.consume(good,when);return 4;}catch(const stage_frame_v2::Rejected&){}
        require(g.failed()&&g.sink_count()==0);
    }
    Consume rejected(s,n,100);rejected.reject();try{rejected.consume(good,101);return 5;}catch(const stage_frame_v2::Rejected&){}
    require(rejected.sink_count()==0&&!Consume::authorizes_dispatch&&!Consume::network_allowed);
    const auto boot=Text(64,'f'),manifest=manifest_text(s.run,boot);
    require(exact_manifest(manifest,s.run,boot));
    require(!exact_manifest(manifest,Text(32,'d'),boot)&&!exact_manifest(manifest,s.run,Text(64,'d')));
    auto wrong_ticket=manifest;wrong_ticket.replace(wrong_ticket.find(ticket),64,Text(64,'d'));
    auto wrong_purpose=manifest;wrong_purpose.replace(wrong_purpose.find(purpose),Text(purpose).size(),"OTHER-PURPOSE");
    auto wrong_magic=manifest;wrong_magic.replace(0,4,"FAKE");
    auto crlf=manifest;crlf.insert(crlf.find('\n'),"\r");
    for(const auto& raw:{wrong_ticket,wrong_purpose,wrong_magic,crlf,manifest+"extra true\n",manifest.substr(0,manifest.size()-1)})
        require(!exact_manifest(raw,s.run,boot));
    try{(void)manifest_text(Text(32,'0'),boot);return 8;}catch(const stage_frame_v2::Rejected&){}
    try{(void)manifest_text(s.run,Text(64,'A'));return 9;}catch(const stage_frame_v2::Rejected&){}
    const auto receipt=success_receipt(s,46,239999);
    const auto parsed=parse_success_receipt(s,receipt,46);
    require(parsed.high_exit==46&&parsed.parent_elapsed_ms==239999&&!Receipt::authorizes_dispatch&&!Receipt::native_evidence&&!Receipt::network_allowed);
    auto reject_receipt=[&](const Scope& expected,const Text& raw,U exit){
        try{(void)parse_success_receipt(expected,raw,exit);return false;}catch(const stage_frame_v2::Rejected&){return true;}
    };
    for(U exit:{U(0),U(47),U(48),U(49),U(50)})require(reject_receipt(s,receipt,exit));
    for(auto raw:{success_receipt(other_run,46,1),success_receipt(other_manifest,46,1),success_receipt(other_birth,46,1),
                  receipt+"extra\n",receipt.substr(0,receipt.size()-1),Text("EGRESS_INERT_V1 ")+s.run+" "+s.manifest+" HOLD 1 0 0\n"})require(reject_receipt(s,raw,46));
    const auto base=stage_frame_v2::tokenize(receipt);
    for(const auto& changed:std::vector<std::pair<std::size_t,Text>>{{3,Text(64,'f')},{4,"OTHER-PURPOSE"},{5,"03"},{6,"11"},{7,"1"},{8,"9"},{9,"47"},{10,"240000"},{10,"0"},{10,"01"},{11,"READY"},{12,"0"},{13,"1"},{14,"1"}}){
        auto t=base;t[changed.first]=changed.second;require(reject_receipt(s,stage_frame_v2::canonical(t),46));
    }
    for(U elapsed:{U(0),U(240000),U(240001)}){
        try{(void)success_receipt(s,46,elapsed);return 6;}catch(const stage_frame_v2::Rejected&){}
    }
    try{(void)success_receipt(s,47,1);return 7;}catch(const stage_frame_v2::Rejected&){}
}
