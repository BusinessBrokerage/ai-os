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
}
