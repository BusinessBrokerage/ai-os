// Pure test only; no Windows handles/network or native endpoint invocation.
#include "windows_service_w3b_stage_frame_codec.cpp"
#include "windows_egress_inert_contract.hpp"
#include <type_traits>
using namespace inert_egress;
static_assert(!std::is_copy_constructible_v<Consume> && !std::is_move_constructible_v<Consume> &&
              !std::is_copy_assignable_v<Consume> && !std::is_move_assignable_v<Consume>);
static_assert(!std::is_copy_constructible_v<ObservationOrder> && !std::is_move_constructible_v<ObservationOrder> &&
              !std::is_copy_assignable_v<ObservationOrder> && !std::is_move_assignable_v<ObservationOrder>);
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

    // Independent observer event order (mock clock only; no handle authority).
    auto good_order=std::array<ObservationStep,8>{
        ObservationStep::medium_launch_begin,ObservationStep::medium_retained,
        ObservationStep::high_launch_begin,ObservationStep::high_retained,
        ObservationStep::before_exchange,ObservationStep::high_exit,
        ObservationStep::medium_exit,ObservationStep::closed};
    ObservationOrder order(100);
    for(U i=0;i<good_order.size();++i)order.step(good_order[i],100+i);
    require(order.complete()&&!order.failed()&&!ObservationOrder::authorizes_dispatch&&
        !ObservationOrder::native_evidence&&!ObservationOrder::network_allowed);
    auto bad_order=[&](unsigned advance,ObservationStep wrong,U tick){
        ObservationOrder o(100);
        for(U i=0;i<advance;++i)o.step(good_order[i],100+i);
        try{o.step(wrong,tick);return false;}catch(const stage_frame_v2::Rejected&){}
        require(o.failed()&&!o.complete());
        try{o.step(good_order[advance],200);return false;}catch(const stage_frame_v2::Rejected&){}
        return true;
    };
    require(bad_order(0,ObservationStep::medium_retained,101)); // no prelaunch
    require(bad_order(2,ObservationStep::before_exchange,102)); // no high retain
    require(bad_order(3,ObservationStep::medium_retained,103)); // replay
    require(bad_order(5,ObservationStep::medium_exit,105)); // wrong exit order
    require(bad_order(6,ObservationStep::closed,106)); // premature close
    require(bad_order(4,ObservationStep::before_exchange,99)); // backward clock
    require(bad_order(4,ObservationStep::before_exchange,240100)); // original cap
    ObservationOrder timeout(100);timeout.step(good_order[0],100);
    try{timeout.check(240100);return 10;}catch(const stage_frame_v2::Rejected&){}
    require(timeout.failed()&&!timeout.complete());
    // Missing/crashed partial terminal sequences never complete or recover after poison.
    for(std::size_t prefix=0;prefix<good_order.size();++prefix){
        ObservationOrder partial(100);
        for(std::size_t i=0;i<prefix;++i)partial.step(good_order[i],100+static_cast<U>(i));
        require(!partial.complete());partial.poison();
        try{partial.step(good_order[prefix],100+static_cast<U>(prefix));return 11;}catch(const stage_frame_v2::Rejected&){}
        require(partial.failed()&&!partial.complete());
    }
    ObservationOrder duplicate(100);
    for(std::size_t i=0;i<good_order.size();++i)duplicate.step(good_order[i],100+static_cast<U>(i));
    require(duplicate.complete());
    try{duplicate.step(ObservationStep::closed,108);return 12;}catch(const stage_frame_v2::Rejected&){}
    require(duplicate.failed()&&!duplicate.complete());
    // Near uint64 end, subtraction remains safe; a wrapped clock is backwards.
    ObservationOrder edge(stage_frame_v2::maxu-239999);
    for(std::size_t i=0;i<good_order.size();++i)edge.step(good_order[i],stage_frame_v2::maxu);
    require(edge.complete());
    ObservationOrder wrapped(stage_frame_v2::maxu-1);wrapped.step(good_order[0],stage_frame_v2::maxu);
    try{wrapped.step(good_order[1],0);return 13;}catch(const stage_frame_v2::Rejected&){}
    require(wrapped.failed()&&!wrapped.complete());
    Consume cedge(s,n,stage_frame_v2::maxu-999);
    require(cedge.consume(good,stage_frame_v2::maxu)==frame(s,"EGRESS-INERT-RESULT",n));
    Consume expired(s,n,stage_frame_v2::maxu-1000);
    try{expired.consume(good,stage_frame_v2::maxu);return 14;}catch(const stage_frame_v2::Rejected&){}
    require(expired.failed()&&expired.sink_count()==0);
    require(reject_receipt(s,Text(),46)&&reject_receipt(s,receipt+receipt,46));
    require(reject_receipt(s,receipt,0)&&reject_receipt(s,receipt,UINT32_MAX));
}
