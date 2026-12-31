// Pure closed egress canary transcript. No URI, provider, callback or dispatch.
#pragma once
#include <utility>
namespace inert_egress {
using stage_frame_v2::Text;using stage_frame_v2::Tokens;using stage_frame_v2::U;
using stage_frame_v2::require;
inline constexpr const char* ticket="fa269925eb937d78ec4c73c2ce5635bc9f657a69fb18ed6b737ab167fe2380b8";
inline constexpr const char* purpose="SYNTHETIC-EGRESS-INERT";
struct Scope {
    const Text run,manifest;
    const U medium_pid,medium_birth,high_pid,high_birth;
    Tokens fields()const {
        stage_frame_v2::hexpin(run,32);stage_frame_v2::hexpin(manifest,64);
        require(medium_pid&&high_pid&&medium_pid!=high_pid&&medium_pid<=0xffffffffu&&high_pid<=0xffffffffu&&medium_birth&&high_birth>=medium_birth);
        return {run,manifest,ticket,purpose,std::to_string(medium_pid),std::to_string(medium_birth),std::to_string(high_pid),std::to_string(high_birth)};
    }
};
inline Text frame(const Scope& s,const Text& verb,const Text& nonce){
    require(verb=="EGRESS-INERT-CHALLENGE"||verb=="EGRESS-INERT-CONSENT"||verb=="EGRESS-INERT-RESULT");
    stage_frame_v2::hexpin(nonce,64);auto fields=s.fields();Tokens t{verb};t.insert(t.end(),fields.begin(),fields.end());t.push_back(nonce);
    if(verb=="EGRESS-INERT-RESULT"){t.push_back("HOLD");t.push_back("1");t.push_back("0");t.push_back("0");}
    auto raw=stage_frame_v2::canonical(t);require(raw.size()<=512);return raw;
}
inline Text challenge_nonce(const Scope& s,const Text& raw){
    auto t=stage_frame_v2::tokenize(raw);require(t.size()==10&&raw==frame(s,"EGRESS-INERT-CHALLENGE",t.back()));return t.back();
}
class Consume {
    const Scope scope_;const Text nonce_;const U started_;
    U last_;bool spent_=false,failed_=false;unsigned sink_count_=0;
public:
    static constexpr bool authorizes_dispatch=false,native_evidence=false,network_allowed=false;
    Consume(Scope s,Text nonce,U started):scope_(std::move(s)),nonce_(std::move(nonce)),started_(started),last_(started){(void)frame(scope_,"EGRESS-INERT-CHALLENGE",nonce_);}
    Text challenge() const {require(!spent_&&!failed_);return frame(scope_,"EGRESS-INERT-CHALLENGE",nonce_);}
    void reject(){failed_=true;}
    Text consume(const Text& raw,U now){
        try {
            require(!failed_&&!spent_&&now>=last_&&now>=started_&&now-started_<1000);
            require(raw==frame(scope_,"EGRESS-INERT-CONSENT",nonce_));
            last_=now;spent_=true;++sink_count_; // ONLY inert operation; never a callback.
            return frame(scope_,"EGRESS-INERT-RESULT",nonce_);
        } catch(...) {failed_=true;throw;}
    }
    unsigned sink_count() const{return sink_count_;}
    bool failed()const{return failed_;}
};
}
