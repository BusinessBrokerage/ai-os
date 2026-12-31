// Compile the actual OBS8 high native source, execute only pure arithmetic,
// frame construction/codec and original-window checks. No Win32 API call.
#define wmain aios_uninvoked_observation_candidate_entry
#include "windows_service_w3b_native_sampling_parent_candidate.cpp"
#undef wmain
#include "windows_service_w3b_obs8_high_controller.hpp"
#include "windows_service_w3b_lifecycle_parent_setup.hpp"
#include "windows_service_w3b_lifecycle_parent_stage_relay.hpp"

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
        using startup_native::sampling_time;
        if(high_alignment_ready({10,11},{10,11},{11,11})||!high_alignment_ready({10,11},{11,11},{11,12}))return 16;
        auto alignment_reject=[](sampling_time a,sampling_time b,sampling_time c){try{(void)high_alignment_ready(a,b,c);return false;}catch(const stage_frame_v2::Rejected&){return true;}};
        if(!alignment_reject({10,11},{10,11},{12,13})||!alignment_reject({10,11},{11,11},{10,11})||!alignment_reject({10,11},{10,11},{12,12})||!alignment_reject({10,12},{10,12},{11,12}))return 17;
        const std::array<sampling_time,4> clock={{{10,11},{10,11},{11,11},{11,12}}};unsigned clock_index=0,checks=0;
        if(aligned_high_sample_tick([&](){return clock.at(clock_index++);},[&](StageU now){++checks;stage_frame_v2::require(now<13);})!=12||clock_index!=4||checks!=4)return 18;
        clock_index=0;bool expired=false;try{(void)aligned_high_sample_tick([&](){return clock.at(clock_index++);},[](StageU now){stage_frame_v2::require(now<12);});}catch(const stage_frame_v2::Rejected&){expired=true;}if(!expired||clock_index!=4)return 19;
        if(!alignment_reject({UINT64_MAX,UINT64_MAX},{UINT64_MAX,UINT64_MAX},{UINT64_MAX,UINT64_MAX}))return 20;
        unsigned stagnant_reads=0;bool stagnant=false;try{(void)aligned_high_sample_tick([&](){++stagnant_reads;return sampling_time{10,11};},[](StageU){});}catch(const stage_frame_v2::Rejected&){stagnant=true;}if(!stagnant||stagnant_reads!=100001)return 21;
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
        using w3b_lifecycle_native::PostReceipt;using w3b_lifecycle_native::encode_post;
        auto postPrefix=bound;postPrefix.push_back("13");postPrefix.push_back("103");PostReceipt post{5,1000,1100,1200,100,2000,4500,{12000,500,1000,1000}};
        auto postNonce=StageText(64,'a');if(!post.fresh(2000)||post.left(2001)!=4499||post.fresh(6500))return 14;
        auto postWire=stage_frame_v2::tokenize(encode_post(postPrefix,postNonce,post,2100));
        if(postWire.size()!=25||postWire[0]!="W3B-LIFECYCLE-POST-LIVE"||postWire[11]!=postNonce||postWire[12]!="5"||postWire[13]!="1000"||postWire[21]!="4400"||postWire[22]!="HOLD"||postWire[23]!="0"||postWire[24]!="0")return 15;
        bool held=false;try{(void)encode_post(postPrefix,postNonce,post,6500);}catch(...){held=true;}if(!held)return 16;
        auto badPost=post;badPost.cutoff=1101;held=false;try{(void)encode_post(postPrefix,postNonce,badPost,2100);}catch(...){held=true;}if(!held)return 17;
        using w3b_lifecycle_native::LifecycleRelayShape;
        std::set<StageText> setupNonces;for(char n='1';n<='5';++n)setupNonces.insert(StageText(64,n));
        const auto lifecycleFrame=[&](const char* verb,const StageTokens& tail){StageTokens t{verb};t.insert(t.end(),bound.begin(),bound.end());t.insert(t.end(),tail.begin(),tail.end());return canonical(t);};
        auto readyGate=[&](LifecycleRelayShape&g){auto n=StageText(64,'6');g.challenge(lifecycleFrame("STAGE-SAMPLE-CHALLENGE",{n}),2000,2001);g.ready(lifecycleFrame("STAGE-SAMPLE-READY",{n}),2002);};
        LifecycleRelayShape g(bound,1000,post,setupNonces,2000);readyGate(g);StageU reqTick=2100,seq=5,elapsed=1200;
        for(unsigned p=1;p<=8;++p){auto n=StageText(64,"0123456789abcdef"[p+6]);auto phase=std::to_string(p);g.get(lifecycleFrame("STAGE-SAMPLE-GET",{names[p-1],phase,n,p==1?"0":std::to_string(seq)}),reqTick,reqTick+1);g.require_window(reqTick+2);++seq;
            auto cut=std::to_string(elapsed);auto began=std::to_string(elapsed+100);elapsed+=200;g.live(lifecycleFrame("STAGE-SAMPLE-LIVE",{names[p-1],phase,n,std::to_string(seq),cut,began,std::to_string(elapsed),"100","12000","500","1000","1000","HOLD","0","0"}),reqTick+3);g.require_window(reqTick+4);reqTick+=100;}
        if(!g.holding()||g.observed_phases()!=8||g.authorizes_dispatch||g.native_evidence||g.inventory_verified)return 18;
        held=false;try{g.get(lifecycleFrame("STAGE-SAMPLE-STOP",{"9",StageText(64,'f'),std::to_string(seq)}),reqTick,reqTick+1);}catch(...){held=true;}if(!held||!g.failed())return 19;
        LifecycleRelayShape reused(bound,1000,post,setupNonces,2000);held=false;try{reused.challenge(lifecycleFrame("STAGE-SAMPLE-CHALLENGE",{StageText(64,'1')}),2000,2001);}catch(...){held=true;}if(!held||!reused.failed())return 20;
        LifecycleRelayShape expiry(bound,1000,post,setupNonces,2000);readyGate(expiry);auto n=StageText(64,'7');expiry.get(lifecycleFrame("STAGE-SAMPLE-GET",{names[0],"1",n,"0"}),6498,6499);held=false;try{expiry.require_window(6500);}catch(...){held=true;}if(!held||!expiry.failed())return 21;
        LifecycleRelayShape staleLive(bound,1000,post,setupNonces,2000);readyGate(staleLive);staleLive.get(lifecycleFrame("STAGE-SAMPLE-GET",{names[0],"1",n,"0"}),2100,2101);held=false;try{staleLive.live(lifecycleFrame("STAGE-SAMPLE-LIVE",{names[0],"1",n,"5","1200","1300","1400","100","12000","500","1000","1000","HOLD","0","0"}),2102);}catch(...){held=true;}if(!held||!staleLive.failed())return 22;
        LifecycleRelayShape wrongNonce(bound,1000,post,setupNonces,2000);readyGate(wrongNonce);wrongNonce.get(lifecycleFrame("STAGE-SAMPLE-GET",{names[0],"1",n,"0"}),2100,2101);held=false;try{wrongNonce.live(lifecycleFrame("STAGE-SAMPLE-LIVE",{names[0],"1",StageText(64,'8'),"6","1200","1300","1400","100","12000","500","1000","1000","HOLD","0","0"}),2102);}catch(...){held=true;}if(!held||!wrongNonce.failed())return 23;
        using namespace w3b_lifecycle_native;
        shape::Scope scope{L"AIOS_GOVERNOR_W3B_LIFECYCLE_V1",L"C:",std::wstring(32,L'a'),std::wstring(64,L'b'),std::wstring(64,L'c'),std::wstring(64,L'd'),std::wstring(64,L'e'),std::wstring(64,L'f')};
        auto rolePin=[](uint32_t pid,U birth,uint32_t parent,const std::wstring&path,const std::wstring&hash,bool high){identity r;r.pid=pid;r.birth=birth;r.parent_pid=parent;r.session=2;r.user=L"S-1-5-21-1-2-3-1001";r.path=path;r.sha=hash;r.elevated=high;r.limited=!high;r.admin_enabled=high;r.integrity=high?12288u:8192u;return r;};
        shape::Pins roles{rolePin(10,100,1,scope.bootstrap(),scope.bootstrap_sha,false),rolePin(11,101,10,scope.actor(),scope.actor_sha,false),rolePin(12,102,2,scope.bootstrap(),scope.bootstrap_sha,true),rolePin(13,103,12,scope.controller(),scope.controller_sha,true)};
        const std::wstring broker=L"S-1-5-80-278864509-716417496-437406818-2088614628-1978329724";
        auto id=[](unsigned i){auto n=std::to_string(i);return StageText("12345678:")+StageText(16-n.size(),'0')+n;};auto digest=[](unsigned i){auto n=std::to_string(i);return StageText(64-n.size(),'0')+n;};unsigned next=1;
        auto rootFact=[&](const std::wstring&path,const std::vector<Text>&names){TerminalRootFact r;r.path=path;r.id=id(next++);r.direct=r.exact_acl=r.inventory_complete=true;for(const auto&name:names){unsigned pin=next++;r.files.push_back(TerminalFileFact{name,id(pin),digest(pin),100,1,true,true});}return r;};
        TerminalArchiveSnapshot archive{};archive.scope=scope;archive.roles=roles;archive.started=2900;archive.finished=2901;archive.source_journal_id=id(90);archive.denied_sid=L"S-1-5-21-1-2-3-1002";archive.broker_sid=broker;
        archive.account=rootFact(L"C:\\ProgramData\\AIOSGovernorAccountEvidence-"+scope.run,{"account-intent.json","account-added.json","account-pinned.json","process-cleaned.json","account-remove-intent.json","account-removed.json","archive-manifest.json"});
        archive.journal=rootFact(L"C:\\ProgramData\\AIOSGovernorStageJournal-"+scope.run,{"stage-intent.txt","stage-pins.txt","stage-remove-intent.txt","stage-removed.txt"});
        archive.evidence=rootFact(L"C:\\ProgramData\\AIOSGovernorStageEvidence-"+scope.run,{"stage-observation.txt","stage-final.txt"});
        for(size_t i=0;i<6;i++){const auto&f=archive.account.files[i];archive.account_links[i]=TerminalAccountLink{f.name.substr(0,f.name.size()-5),id(91+static_cast<unsigned>(i)),f.id,f.sha,archive.source_journal_id,i<2?std::wstring{}:archive.denied_sid,13,0,103,0,false};}
        TerminalReceiptBinding header{StageText(32,'a'),StageText(64,'b'),StageText(64,'f'),archive.source_journal_id,roles.child.user,archive.denied_sid,broker,13,103,true,false};for(auto&binding:archive.parsed_bindings)binding=header;
        for(size_t i=0;i<4;i++){archive.journal_root_links[i]=archive.journal.id;archive.stage_source_ids[i]=id(101+static_cast<unsigned>(i))+":0000000000000001";archive.journal_source_ids[i]=archive.stage_source_ids[i];if(i<3)archive.journal_previous_hashes[i]=archive.journal.files[i].sha;}
        archive.final_links=TerminalFinalLinks{StageText(32,'a'),StageText(64,'b'),archive.evidence.id,archive.evidence.files[0].id,archive.evidence.files[0].sha,archive.account.files[6].sha,archive.journal.id,archive.journal.files[3].sha,true,false,false,false};
        archive.absence=TerminalAbsence{2221,1060,2,{{UINT32_MAX,UINT32_MAX,UINT32_MAX}},{{2,2,2}},0,true};
        auto second=archive;second.started=2902;second.finished=2903;if(!terminal_snapshot_shape(scope,roles,broker,archive)||!same_terminal_archive(archive,second))return 24;
        auto changed=archive;changed.account_links[2].worker_pid=1;if(terminal_snapshot_shape(scope,roles,broker,changed))return 25;
        changed=archive;changed.journal.files[0].links=2;if(terminal_snapshot_shape(scope,roles,broker,changed))return 26;
        changed=archive;changed.final_links.account_manifest_sha=digest(99);if(terminal_snapshot_shape(scope,roles,broker,changed))return 27;
        changed=archive;changed.absence.service_error=5;if(terminal_snapshot_shape(scope,roles,broker,changed))return 28;
        changed=archive;changed.parsed_bindings[4].controller_pid=12;if(terminal_snapshot_shape(scope,roles,broker,changed))return 29;
        auto fillEight=[&](LifecycleRelayShape&gate){readyGate(gate);U start=2100,seq2=5,elapsed2=1200;for(unsigned p=1;p<=8;++p){auto n=StageText(64,"0123456789abcdef"[p+6]);auto phase=std::to_string(p);gate.get(lifecycleFrame("STAGE-SAMPLE-GET",{names[p-1],phase,n,p==1?"0":std::to_string(seq2)}),start,start+1);++seq2;auto cut=std::to_string(elapsed2);auto began=std::to_string(elapsed2+100);elapsed2+=200;gate.live(lifecycleFrame("STAGE-SAMPLE-LIVE",{names[p-1],phase,n,std::to_string(seq2),cut,began,std::to_string(elapsed2),"100","12000","500","1000","1000","HOLD","0","0"}),start+3);start+=100;}};
        auto finishWire=shape::frame(scope,roles,"FINISH",8,StageText(63,'a')+"b");
        auto stop=lifecycleFrame("STAGE-SAMPLE-STOP",{"9",StageText(64,'f'),"13"});auto final=lifecycleFrame("STAGE-SAMPLE-FINAL",{"9",StageText(64,'f'),"13","13","2800","100","12000","500","1000","1000","1","1","0","HOLD","0","0"});
        LifecycleRelayShape terminal(bound,1000,post,setupNonces,2000);fillEight(terminal);terminal.prepare_terminal_shape(scope,roles,broker,finishWire,2899,archive,second,2903);terminal.stop_shape(stop,2904,2905);terminal.final_shape(final,2906);if(terminal.terminal_shape_complete())return 30;
        auto after1=archive;after1.started=2907;after1.finished=2908;auto after2=after1;after2.started=2909;after2.finished=2910;terminal.terminal_recheck_shape(after1,after2,StageRam{2910,12000,1000,1000},2910);
        if(!terminal.terminal_shape_complete()||terminal.authorizes_dispatch||terminal.native_evidence||terminal.inventory_verified)return 31;
        LifecycleRelayShape earlyStop(bound,1000,post,setupNonces,2000);fillEight(earlyStop);held=false;try{earlyStop.stop_shape(stop,2904,2905);}catch(...){held=true;}if(!held||!earlyStop.failed())return 32;
        LifecycleRelayShape mismatch(bound,1000,post,setupNonces,2000);fillEight(mismatch);changed=second;changed.evidence.files[1].sha=digest(99);held=false;try{mismatch.prepare_terminal_shape(scope,roles,broker,finishWire,2899,archive,changed,2903);}catch(...){held=true;}if(!held||!mismatch.failed())return 33;
        LifecycleRelayShape lateFinal(bound,1000,post,setupNonces,2000);fillEight(lateFinal);lateFinal.prepare_terminal_shape(scope,roles,broker,finishWire,2899,archive,second,2903);lateFinal.stop_shape(stop,7698,7699);held=false;try{lateFinal.final_shape(final,7700);}catch(...){held=true;}if(!held||!lateFinal.failed())return 34;
        LifecycleRelayShape changedAfter(bound,1000,post,setupNonces,2000);fillEight(changedAfter);changedAfter.prepare_terminal_shape(scope,roles,broker,finishWire,2899,archive,second,2903);changedAfter.stop_shape(stop,2904,2905);changedAfter.final_shape(final,2906);changed=after2;changed.account.files[6].bytes=101;held=false;try{changedAfter.terminal_recheck_shape(after1,changed,StageRam{2910,12000,1000,1000},2910);}catch(...){held=true;}if(!held||!changedAfter.failed())return 35;
        LifecycleRelayShape wrongFinish(bound,1000,post,setupNonces,2000);fillEight(wrongFinish);held=false;try{wrongFinish.prepare_terminal_shape(scope,roles,broker,shape::frame(scope,roles,"FINISH",8,StageText(64,'1')),2899,archive,second,2903);}catch(...){held=true;}if(!held||!wrongFinish.failed())return 36;
        changed=archive;changed.account.files[0].id="abcdef01:0000000000000033";changed.account_links[0].archive_id=changed.account.files[0].id;if(terminal_snapshot_shape(scope,roles,broker,changed))return 37;
        return 0;
    }catch(...){return 13;}
}
