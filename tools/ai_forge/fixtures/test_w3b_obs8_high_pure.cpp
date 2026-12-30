// Compile the actual OBS8 high native source, execute only pure arithmetic,
// frame construction/codec and original-window checks. No Win32 API call.
#define wmain aios_uninvoked_observation_candidate_entry
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
#include "windows_service_w3b_obs8_high_controller.hpp"

int main(){using namespace obs8_native;using stage_frame_v2::Session;using stage_frame_v2::canonical;
    try{
        constexpr StageU mib=1048576,total=13500*mib,margin=768*mib;StageRam direct{};
        auto ram_ok=[&](StageU start,StageU finish,bool ok,StageU t,StageU a,StageU ct,StageU ca,DWORD load){return project_high_ram(start,finish,ok,t,a,ct,ca,load,direct);};
        if(!ram_ok(10,10,true,total,margin,total,margin,94)||direct.tick!=10||direct.used!=12732||direct.available!=768||direct.commit!=768)return 1;
        if(!ram_ok(10,10,true,total,margin+1,total,margin+mib-1,94)||direct.used!=12732||direct.available!=768||direct.commit!=768)return 2;
        if(ram_ok(10,11,true,total,margin,total,margin,94)||ram_ok(10,9,true,total,margin,total,margin,94)||ram_ok(10,10,false,total,margin,total,margin,94))return 3;
        if(ram_ok(10,10,true,total+1,margin,total,margin,94)||ram_ok(10,10,true,8192*mib,margin-1,total,margin,94)||ram_ok(10,10,true,total,margin,total,margin-1,94))return 4;
        if(ram_ok(10,10,true,8192*mib-1,margin,total,margin,94)||ram_ok(10,10,true,total,total+1,total,margin,94)||ram_ok(10,10,true,total,margin,0,0,94)||ram_ok(10,10,true,total,margin,total,total+1,94)||ram_ok(10,10,true,total,margin,total,margin,101))return 5;
        if(ram_ok(10,10,true,stage_frame_v2::maxu,margin,total,margin,94))return 6;
        HighObservationWindow window;window.accept(100,200,100,false);
        if(!window.fresh(4999)||window.fresh(5000)||window.left(4999)!=1)return 7;
        window.accept(4000,4100,10,true);if(window.remaining!=900||!window.fresh(4999)||window.fresh(5000))return 8;
        bool late=false;try{window.accept(4990,5000,0,true);}catch(const stage_frame_v2::Rejected&){late=true;}if(!late)return 9;
        if(!high_floor_needs_yield(99,100,100)||high_floor_needs_yield(100,100,100)||high_floor_needs_yield(101,102,100))return 14;
        bool regression=false;try{(void)high_floor_needs_yield(98,99,100);}catch(const stage_frame_v2::Rejected&){regression=true;}if(!regression)return 15;
        const StageTokens bound={StageText(32,'a'),StageText(64,'b'),"10","100","11","101","12","102"};
        Session codec(bound);
        const auto frame=[&](const char* verb,const StageTokens& tail){StageTokens t{verb};t.insert(t.end(),bound.begin(),bound.end());t.insert(t.end(),tail.begin(),tail.end());return canonical(t);};
        const auto challenge=high_request(bound,0,StageText(64,'1'),0);codec.accept(challenge,100);
        codec.accept(frame("STAGE-SAMPLE-READY",{StageText(64,'1')}),101);
        static constexpr std::array<const char*,8> names={"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"};
        StageU tick=100;for(unsigned i=1;i<=8;++i){
            tick+=1000;const StageText nonce(64,"0123456789abcdef"[i+1]);const StageText seq=std::to_string(i);
            codec.accept(high_request(bound,i,nonce,i-1),tick);
            const StageText began=std::to_string(tick),elapsed=std::to_string(tick+100);
            codec.accept(frame("STAGE-SAMPLE-LIVE",{names[i-1],seq,nonce,seq,began,began,elapsed,"100","12000","1000","1000","1000","HOLD","0","0"}),tick+1);
            if(!ram_ok(tick+1,tick+1,true,total,margin,total,margin,94))return 10;
            codec.require_current(tick+1,direct);if(i==8)codec.assert_synthetic_high_final_verified(tick+1,true);
        }
        const StageText stop_nonce(64,'f');codec.accept(high_request(bound,9,stop_nonce,8),tick+2);
        codec.accept(frame("STAGE-SAMPLE-FINAL",{"9",stop_nonce,"8","8",std::to_string(tick+100),"100","12000","1000","1000","1000","1","1","0","HOLD","0","0"}),tick+3);
        if(!ram_ok(tick+3,tick+3,true,total,margin,total,margin,94))return 11;
        codec.require_current(tick+3,direct);if(!codec.shape_complete()||codec.authorizes_dispatch||codec.native_evidence||codec.complete_inventory)return 12;
        return 0;
    }catch(...){return 13;}
}
