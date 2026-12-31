// Pure closed egress canary transcript. No URI, provider, callback or dispatch.
#pragma once
#include <utility>
namespace inert_egress {
using stage_frame_v2::Text;using stage_frame_v2::Tokens;using stage_frame_v2::U;
using stage_frame_v2::require;
inline constexpr const char* ticket="fa269925eb937d78ec4c73c2ce5635bc9f657a69fb18ed6b737ab167fe2380b8";
inline constexpr const char* purpose="SYNTHETIC-EGRESS-INERT";
// Exact manifest is shared by the runtime role and independent read-only
// artifact observer. It permits only a named inert ticket, never real egress.
inline Text manifest_text(const Text& run,const Text& bootstrap){
    stage_frame_v2::hexpin(run,32);stage_frame_v2::hexpin(bootstrap,64);
    return Text("AIOS_GOVERNOR_EGRESS_INERT_V1\nrun ")+run+"\nbootstrap_sha256 "+bootstrap+
        "\nticket_sha256 "+ticket+"\npurpose "+purpose+"\n";
}
inline bool exact_manifest(const Text& raw,const Text& run,const Text& bootstrap){
    return raw.size()<=512&&raw==manifest_text(run,bootstrap);
}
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
// Source-produced success receipt, not authenticated evidence. Independently
// supplied expected scope and actual wrapper exit must be checked by the owner.
struct Receipt {
    const U high_exit,parent_elapsed_ms;
    static constexpr bool authorizes_dispatch=false,native_evidence=false,network_allowed=false;
};
inline Text success_receipt(const Scope& s,U high_exit,U elapsed){
    require(high_exit==46&&elapsed>0&&elapsed<240000);
    Tokens t{"EGRESS_INERT_V2"};auto fields=s.fields();t.insert(t.end(),fields.begin(),fields.end());
    t.push_back(std::to_string(high_exit));t.push_back(std::to_string(elapsed));
    t.insert(t.end(),{"HOLD","1","0","0"});
    auto raw=stage_frame_v2::canonical(t);require(raw.size()<=512);return raw;
}
inline Receipt parse_success_receipt(const Scope& expected,const Text& raw,U actual_parent_exit){
    require(actual_parent_exit==46);
    auto t=stage_frame_v2::tokenize(raw);require(t.size()==15);
    Receipt r{stage_frame_v2::number(t[9],UINT32_MAX),stage_frame_v2::number(t[10],239999)};
    require(raw==success_receipt(expected,r.high_exit,r.parent_elapsed_ms));
    return r;
}
class Consume {
    const Scope scope_;const Text nonce_;const U started_;
    U last_;bool spent_=false,failed_=false;unsigned sink_count_=0;
public:
    static constexpr bool authorizes_dispatch=false,native_evidence=false,network_allowed=false;
    Consume(Scope s,Text nonce,U started):scope_(std::move(s)),nonce_(std::move(nonce)),started_(started),last_(started){(void)frame(scope_,"EGRESS-INERT-CHALLENGE",nonce_);}
    // In-memory one-use state must not be forked; durable replay prevention is
    // still an independent caller requirement, not established by this type.
    Consume(const Consume&)=delete;
    Consume& operator=(const Consume&)=delete;
    Consume(Consume&&)=delete;
    Consume& operator=(Consume&&)=delete;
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
// Pure observer sequencing. Not an authenticated clock/handle observation.
// The eventual independent observer must record each step on its own QPC.
// This eight-step lifecycle is a strict projection of the twelve-event
// Python supplied comparison, indices 0,3,4,7,8,9,10,11. Original launch
// and peer handle acquisition plus authenticated identity events (1,2,5,6)
// are deliberately absent here: live-role checks cannot prove those origins.
enum class ObservationStep : unsigned {
    medium_launch_begin, medium_retained, high_launch_begin, high_retained,
    before_exchange, high_exit, medium_exit, closed
};
class ObservationOrder {
    const U born_;
    U last_;
    unsigned next_=0;
    bool failed_=false;
public:
    static constexpr bool authorizes_dispatch=false,native_evidence=false,network_allowed=false;
    explicit ObservationOrder(U born):born_(born),last_(born){}
    // A partial observation chain cannot be cloned and completed twice.
    ObservationOrder(const ObservationOrder&)=delete;
    ObservationOrder& operator=(const ObservationOrder&)=delete;
    ObservationOrder(ObservationOrder&&)=delete;
    ObservationOrder& operator=(ObservationOrder&&)=delete;
    void poison(){failed_=true;}
    void check(U now){
        try {
            require(!failed_&&next_<8&&now>=last_&&now>=born_&&now-born_<240000);
            last_=now;
        }catch(...){poison();throw;}
    }
    void expect(ObservationStep phase,U now){
        try{check(now);require(static_cast<unsigned>(phase)==next_);}
        catch(...){poison();throw;}
    }
    void step(ObservationStep phase,U now){expect(phase,now);++next_;}
    U remaining(U now){check(now);return 240000-(now-born_);}
    bool complete()const{return next_==8&&!failed_;}
    bool failed()const{return failed_;}
};
}
