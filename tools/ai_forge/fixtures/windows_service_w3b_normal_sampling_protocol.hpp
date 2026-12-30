// Pure W3-B normal-parent sampling protocol. No pipe, launch, elevation,
// sensor or workload calls. Valid frames establish shape only; the native
// caller must independently verify actual protected artifact/peer handles
// and time the full transfer including its own revalidation. Always HOLD.
#pragma once
#include "windows_service_w3b_startup_contract.hpp"
#include <string>
#include <vector>
#include <cstdint>

namespace w3b_sampling_protocol {
using namespace w3b_startup;
inline bool normal_temp_path(const fixed_scope& scope,wstring& out){
    out.clear();if(!scope.valid())return false;
    out=scope.drive+L"\\Program Files\\AIOSGovernorStartupTemp-"+scope.run;return true;
}
inline bool ascii_frame(const std::string& s){
    if(s.empty()||s.size()>512||s.back()!='\n')return false;
    for(size_t i=0;i+1<s.size();++i)if(s[i]<32||s[i]>126)return false;
    return true;
}
inline bool nonce(const std::string& s){
    if(s.size()!=64)return false;bool nonzero=false;
    for(char c:s){if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;nonzero|=c!='0';}
    return nonzero;
}
inline bool number(const std::string& s,uint64_t& value){
    value=0;if(s.empty()||(s.size()>1&&s[0]=='0'))return false;
    for(char c:s){if(c<'0'||c>'9')return false;uint64_t d=static_cast<uint64_t>(c-'0');if(value>(UINT64_MAX-d)/10)return false;value=value*10+d;}
    return true;
}
inline bool suffix(const fixed_scope& scope,const identity& parent,const identity& actor,const std::string& token,std::string& out){
    out.clear();
    if(!scope.valid()||!role(parent,scope.bootstrap(),scope.bootstrap_sha,false)||!role(actor,scope.controller(),scope.controller_sha,false)||
        parent.pid==actor.pid||parent.session!=actor.session||parent.user!=actor.user||parent.birth>actor.birth||!nonce(token))return false;
    out=" ";for(wchar_t c:scope.run)out.push_back(static_cast<char>(c));out+=" ";
    for(wchar_t c:scope.manifest_sha)out.push_back(static_cast<char>(c));
    out+=" "+std::to_string(parent.pid)+" "+std::to_string(parent.birth)+" "+std::to_string(actor.pid)+" "+std::to_string(actor.birth)+" "+token;
    return true;
}
inline bool fields(const std::string& frame,const std::string& prefix,size_t count,std::vector<std::string>& values){
    values.clear();if(!ascii_frame(frame)||frame.compare(0,prefix.size(),prefix)!=0||frame.size()<=prefix.size()+1)return false;
    size_t i=prefix.size(),end=frame.size()-1;
    while(i<end){size_t e=frame.find(' ',i);if(e==std::string::npos||e>end)e=end;
        if(e==i||values.size()>=count)return false;
        values.push_back(frame.substr(i,e-i));i=e+1;if(e<end&&i==end)return false;}
    return values.size()==count;
}
struct sample {
    uint64_t sequence=0,started=0,elapsed=0,age=0,ram=0,vram=0,available=0,commit=0;
};
inline bool ceiling(const sample& s){
    // Identical conservative W2/W3 setup policy (13500 - 768 MiB margin,
    // 4800 MiB for either display mode, available and commit >=768 MiB).
    return s.ram<=12732&&s.vram<=4800&&s.available>=768&&s.commit>=768;
}
inline bool fresh(const sample& s,uint64_t transfer){
    return s.sequence>=1&&s.sequence<=241&&s.started<=s.elapsed&&s.elapsed<240000&&
        s.age==s.elapsed-s.started&&s.age<5000&&transfer<5000&&s.age<5000-transfer&&ceiling(s);
}
inline bool aggregate(const sample& previous,const sample& now){
    return now.ram>=previous.ram&&now.vram>=previous.vram&&now.available<=previous.available&&now.commit<=previous.commit;
}
inline bool same_aggregate(const sample& a,const sample& b){
    return a.ram==b.ram&&a.vram==b.vram&&a.available==b.available&&a.commit==b.commit;
}
inline bool parse_live(const std::vector<std::string>& fields,sample& s){
    s=sample{};if(fields.size()!=11||fields[8]!="HOLD"||fields[9]!="0"||fields[10]!="0")return false;
    return number(fields[0],s.sequence)&&number(fields[1],s.started)&&number(fields[2],s.elapsed)&&number(fields[3],s.age)&&
        number(fields[4],s.ram)&&number(fields[5],s.vram)&&number(fields[6],s.available)&&number(fields[7],s.commit);
}
inline bool parse_final(const std::vector<std::string>& fields,sample& s,uint64_t& samples){
    s=sample{};samples=0;
    if(fields.size()!=14||fields[8]!="1"||fields[9]!="1"||fields[10]!="0"||fields[11]!="HOLD"||fields[12]!="0"||fields[13]!="0")return false;
    if(!number(fields[0],samples)||!number(fields[1],s.sequence)||!number(fields[2],s.elapsed)||!number(fields[3],s.age)||
        !number(fields[4],s.ram)||!number(fields[5],s.vram)||!number(fields[6],s.available)||!number(fields[7],s.commit)||
        s.age>s.elapsed)return false;
    s.started=s.elapsed-s.age;
    return samples==s.sequence&&samples>=3&&samples<=241&&s.elapsed>=4000;
}
class parent_protocol {
    enum class state{challenge,ready,pre_get,pre_live,post_uac_get,post_uac_live,post_shim_get,post_shim_live,stop,final,complete,failed};
    state step=state::failed;std::string bound;
    sample previous{},final_sample{};uint64_t final_count=0,window_end=0,window_remaining=0;
    bool action_consumed=false;
    bool reject(){step=state::failed;return false;}
    bool issue(std::string& out,state expected,state next,const std::string& text){
        out.clear();if(step!=expected||!ascii_frame(text))return reject();
        out=text;step=next;return true;
    }
    bool live(const std::string& frame,uint64_t transfer,uint64_t completed_at,state expected,state next,const char* phase,unsigned request){
        std::vector<std::string> values;sample now{};
        if(step!=expected||!fields(frame,"SAMPLE-LIVE"+bound+" "+phase+" "+std::to_string(request)+" ",11,values)||
            !parse_live(values,now)||!fresh(now,transfer))return reject();
        if(previous.sequence&&(now.sequence<=previous.sequence||now.started<=previous.started||now.elapsed<=previous.elapsed||!aggregate(previous,now)))return reject();
        previous=now;window_end=completed_at;window_remaining=5000-now.age-transfer;action_consumed=false;step=next;return true;
    }
public:
    parent_protocol(const fixed_scope& scope,const identity& parent,const identity& actor,const std::string& token){
        if(suffix(scope,parent,actor,token,bound))step=state::challenge;
    }
    parent_protocol(const parent_protocol&)=delete;parent_protocol& operator=(const parent_protocol&)=delete;
    parent_protocol(parent_protocol&&)=delete;parent_protocol& operator=(parent_protocol&&)=delete;
    bool challenge_frame(std::string& out){return issue(out,state::challenge,state::ready,"SAMPLE-CHALLENGE"+bound+"\n");}
    bool accept_ready(const std::string& frame,uint64_t transfer){
        if(step!=state::ready||transfer>=5000||!ascii_frame(frame)||frame!="SAMPLE-READY"+bound+"\n")return reject();
        step=state::pre_get;return true;
    }
    bool get_pre(std::string& out){return issue(out,state::pre_get,state::pre_live,"SAMPLE-GET"+bound+" PRE 1 0\n");}
    bool accept_pre(const std::string& frame,uint64_t transfer,uint64_t completed_at=0){return live(frame,transfer,completed_at,state::pre_live,state::post_uac_get,"PRE",1);}
    // Caller separately verifies real UAC result and authenticated retained shim;
    // this protocol only sequences the next fresh read, never authorizes UAC.
    bool get_post_uac(std::string& out){return issue(out,state::post_uac_get,state::post_uac_live,"SAMPLE-GET"+bound+" POST-UAC 2 "+std::to_string(previous.sequence)+"\n");}
    bool accept_post_uac(const std::string& frame,uint64_t transfer,uint64_t completed_at=0){return live(frame,transfer,completed_at,state::post_uac_live,state::post_shim_get,"POST-UAC",2);}
    // Caller separately verifies intentional shim exit46 on original handle.
    bool get_post_shim(std::string& out){return issue(out,state::post_shim_get,state::post_shim_live,"SAMPLE-GET"+bound+" POST-SHIM 3 "+std::to_string(previous.sequence)+"\n");}
    bool accept_post_shim(const std::string& frame,uint64_t transfer,uint64_t completed_at=0){return live(frame,transfer,completed_at,state::post_shim_live,state::stop,"POST-SHIM",3);}
    // One-use check immediately before the specific action, not authorization.
    // completed_at is the parent's monotonic full-transfer completion instant;
    // age plus whole transfer and subsequent elapsed time must remain <5s.
    bool consume_action_window(unsigned request,uint64_t now){
        if(action_consumed||(request==1?step!=state::post_uac_get:request==2?step!=state::post_shim_get:true)||
            window_remaining==0||window_remaining>5000||now<window_end||now-window_end>=window_remaining)return reject();
        action_consumed=true;return true;
    }
    bool stop_frame(std::string& out){return issue(out,state::stop,state::final,"SAMPLE-STOP"+bound+" 4\n");}
    bool accept_final(const std::string& frame,uint64_t transfer){
        std::vector<std::string> values;sample now{};uint64_t samples=0;
        if(step!=state::final||!fields(frame,"SAMPLE-FINAL"+bound+" 4 ",14,values)||!parse_final(values,now,samples)||
            !fresh(now,transfer)||now.sequence<previous.sequence||now.elapsed<previous.elapsed||!aggregate(previous,now)||
            (now.sequence==previous.sequence?(now.started!=previous.started||!same_aggregate(previous,now)):(now.started<=previous.started||now.elapsed<=previous.elapsed)))return reject();
        final_sample=now;final_count=samples;step=state::complete;return true;
    }
    bool matched_shape() const{return step==state::complete;}
    bool failed() const{return step==state::failed;}
    // Shape-only output; native peer/resource and actual cleanup evidence separate.
    bool final_observation(sample& value,uint64_t& samples) const {
        value=sample{};samples=0;if(!matched_shape())return false;value=final_sample;samples=final_count;return true;
    }
    static constexpr bool authorizes_dispatch(){return false;}
};
}
