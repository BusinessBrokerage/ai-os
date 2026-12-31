// Source-only dedicated lifecycle parent stage relay. Consumes the actual
// verified one-use POST handoff; no reconnect, re-sample, stage action, launch,
// service/account mutation, reservation or dispatch. Terminal STOP/FINAL are
// deliberately unavailable until an independently verified archive protocol.
#pragma once
#include "windows_service_w3b_lifecycle_parent_setup.hpp"
namespace w3b_lifecycle_native {
// Synthetic terminal archive/absence contract ONLY. A future independent
// high read-only verifier must obtain these values from protected retained
// direct handles and strict parsing of the actual existing receipt schemas.
// A child report, exit code, caller booleans or this shape are NOT evidence.
struct TerminalFileFact {
    Text name,id,sha;U bytes=0,links=0;bool direct=false,exact_acl=false;
    bool same(const TerminalFileFact&o)const{return name==o.name&&id==o.id&&sha==o.sha&&bytes==o.bytes&&links==o.links&&direct==o.direct&&exact_acl==o.exact_acl;}
};
struct TerminalRootFact {
    std::wstring path;Text id;bool direct=false,exact_acl=false,inventory_complete=false;std::vector<TerminalFileFact> files;
    bool same(const TerminalRootFact&o)const{if(path!=o.path||id!=o.id||direct!=o.direct||exact_acl!=o.exact_acl||inventory_complete!=o.inventory_complete||files.size()!=o.files.size())return false;for(size_t i=0;i<files.size();i++)if(!files[i].same(o.files[i]))return false;return true;}
};
struct TerminalAccountLink {
    Text state,source_id,archive_id,sha,journal_id;std::wstring sid;uint32_t controller_pid=0,worker_pid=0;U controller_birth=0,worker_birth=0;bool authorizes_dispatch=true;
    bool same(const TerminalAccountLink&o)const{return state==o.state&&source_id==o.source_id&&archive_id==o.archive_id&&sha==o.sha&&journal_id==o.journal_id&&sid==o.sid&&controller_pid==o.controller_pid&&worker_pid==o.worker_pid&&controller_birth==o.controller_birth&&worker_birth==o.worker_birth&&authorizes_dispatch==o.authorizes_dispatch;}
};
struct TerminalReceiptBinding {
    Text run,manifest,fixture,account_journal;std::wstring client,denied,broker;uint32_t controller_pid=0;U controller_birth=0;bool hold=false,dispatch=true;
    bool same(const TerminalReceiptBinding&o)const{return run==o.run&&manifest==o.manifest&&fixture==o.fixture&&account_journal==o.account_journal&&client==o.client&&denied==o.denied&&broker==o.broker&&controller_pid==o.controller_pid&&controller_birth==o.controller_birth&&hold==o.hold&&dispatch==o.dispatch;}
};
struct TerminalFinalLinks {
    Text run,manifest,archive_id,observation_id,observation_sha,account_manifest_sha,journal_id,journal_sha;
    bool hold=false,dispatch=true,inventory=true,model_invoked=true;
    bool same(const TerminalFinalLinks&o)const{return run==o.run&&manifest==o.manifest&&archive_id==o.archive_id&&observation_id==o.observation_id&&observation_sha==o.observation_sha&&account_manifest_sha==o.account_manifest_sha&&journal_id==o.journal_id&&journal_sha==o.journal_sha&&hold==o.hold&&dispatch==o.dispatch&&inventory==o.inventory&&model_invoked==o.model_invoked;}
};
struct TerminalAbsence {
    uint32_t account_status=0;int service_error=0,pipe_error=0;std::array<uint32_t,3> attrs{};std::array<int,3> errors{};U matching_fixture_processes=1;bool scoped_census_complete=false;
    bool exact()const{return account_status==2221&&service_error==1060&&pipe_error==2&&attrs==std::array<uint32_t,3>{{UINT32_MAX,UINT32_MAX,UINT32_MAX}}&&errors==std::array<int,3>{{2,2,2}}&&matching_fixture_processes==0&&scoped_census_complete;}
};
struct TerminalArchiveSnapshot {
    shape::Scope scope;shape::Pins roles;U started=0,finished=0;
    TerminalRootFact account,journal,evidence;Text source_journal_id;std::wstring denied_sid,broker_sid;
    std::array<TerminalAccountLink,6> account_links{};std::array<TerminalReceiptBinding,5> parsed_bindings{}; // four journal headers and observation header
    std::array<Text,4> journal_root_links{},stage_source_ids{},journal_source_ids{};
    std::array<Text,3> journal_previous_hashes{};TerminalFinalLinks final_links;TerminalAbsence absence;
};
inline bool terminal_id(const Text&s){if(s.size()!=25||s[8]!=':')return false;bool nonzero=false;for(size_t i=0;i<s.size();i++){if(i==8)continue;char c=s[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;if(i>8)nonzero|=c!='0';}return nonzero;}
inline bool terminal_service_sid(const std::wstring&s){
    if(s.size()>80||s.compare(0,9,L"S-1-5-80-")!=0)return false;size_t i=9;unsigned fields=0;
    while(i<s.size()){size_t start=i;U n=0;while(i<s.size()&&s[i]>=L'0'&&s[i]<=L'9'){n=n*10+static_cast<unsigned>(s[i]-L'0');if(n>UINT32_MAX)return false;++i;}
        if(i==start||(i-start>1&&s[start]==L'0'))return false;
        ++fields;if(i==s.size())break;if(s[i++]!=L'-'||i==s.size())return false;}
    return fields==5;
}
inline Text terminal_path_run(const shape::Scope&s){return shape::narrow(s.run);}
inline bool terminal_root(const TerminalRootFact&r,const std::wstring&path,const std::vector<Text>&names,std::set<Text>&ids){
    if(r.path!=path||!r.direct||!r.exact_acl||!r.inventory_complete||!terminal_id(r.id)||!ids.insert(r.id).second||r.files.size()!=names.size())return false;
    for(size_t i=0;i<names.size();i++){const auto&f=r.files[i];if(f.name!=names[i]||!terminal_id(f.id)||!ids.insert(f.id).second||f.id.substr(0,8)!=r.id.substr(0,8)||!shape::nonce_valid(f.sha)||f.bytes==0||f.bytes>16384||f.links!=1||!f.direct||!f.exact_acl)return false;}return true;
}
inline bool terminal_snapshot_shape(const shape::Scope&s,const shape::Pins&p,const std::wstring&independent_broker,const TerminalArchiveSnapshot&v){
    if(!shape::valid(s,p)||!shape::same_scope(s,v.scope)||!shape::same(p,v.roles)||v.finished<v.started||v.finished-v.started>=5000||!v.absence.exact()||!w3b_startup::sid(v.denied_sid)||v.denied_sid==p.child.user||v.broker_sid!=independent_broker||!terminal_service_sid(independent_broker)||!terminal_id(v.source_journal_id))return false;
    std::set<Text> ids{v.source_journal_id};const std::wstring common=s.drive+L"\\ProgramData\\";
    const std::vector<Text> accountNames={"account-intent.json","account-added.json","account-pinned.json","process-cleaned.json","account-remove-intent.json","account-removed.json","archive-manifest.json"};
    if(!terminal_root(v.account,common+L"AIOSGovernorAccountEvidence-"+s.run,accountNames,ids)||!terminal_root(v.journal,common+L"AIOSGovernorStageJournal-"+s.run,{"stage-intent.txt","stage-pins.txt","stage-remove-intent.txt","stage-removed.txt"},ids)||!terminal_root(v.evidence,common+L"AIOSGovernorStageEvidence-"+s.run,{"stage-observation.txt","stage-final.txt"},ids))return false;
    for(size_t i=0;i<6;i++){const auto&link=v.account_links[i];const auto&file=v.account.files[i];if(link.state+".json"!=file.name||!terminal_id(link.source_id)||!ids.insert(link.source_id).second||link.archive_id!=file.id||link.sha!=file.sha||link.journal_id!=v.source_journal_id||link.sid!=(i<2?std::wstring{}:v.denied_sid)||link.controller_pid!=p.child.pid||link.controller_birth!=p.child.birth||link.worker_pid||link.worker_birth||link.authorizes_dispatch)return false;}
    TerminalReceiptBinding expected{terminal_path_run(s),shape::narrow(s.manifest_sha),shape::narrow(s.fixture_sha),v.source_journal_id,p.child.user,v.denied_sid,independent_broker,p.child.pid,p.child.birth,true,false};
    for(const auto&h:v.parsed_bindings)if(!h.same(expected))return false;
    for(size_t i=0;i<4;i++){if(v.journal_root_links[i]!=v.journal.id||v.stage_source_ids[i].size()!=42||v.stage_source_ids[i][25]!=':'||!terminal_id(v.stage_source_ids[i].substr(0,25))||!w3b_startup::lower_hex(std::wstring(v.stage_source_ids[i].begin()+26,v.stage_source_ids[i].end()),16)||!ids.insert(v.stage_source_ids[i].substr(0,25)).second||v.journal_source_ids[i]!=v.stage_source_ids[i])return false;if(i<3&&v.journal_previous_hashes[i]!=v.journal.files[i].sha)return false;}
    for(const auto&value:ids)if(value.substr(0,8)!=v.source_journal_id.substr(0,8))return false;
    TerminalFinalLinks final{terminal_path_run(s),shape::narrow(s.manifest_sha),v.evidence.id,v.evidence.files[0].id,v.evidence.files[0].sha,v.account.files[6].sha,v.journal.id,v.journal.files[3].sha,true,false,false,false};
    return v.final_links.same(final);
}
inline bool same_terminal_archive(const TerminalArchiveSnapshot&a,const TerminalArchiveSnapshot&b){
    if(!shape::same_scope(a.scope,b.scope)||!shape::same(a.roles,b.roles)||a.source_journal_id!=b.source_journal_id||a.denied_sid!=b.denied_sid||a.broker_sid!=b.broker_sid||!a.account.same(b.account)||!a.journal.same(b.journal)||!a.evidence.same(b.evidence)||a.journal_root_links!=b.journal_root_links||a.stage_source_ids!=b.stage_source_ids||a.journal_source_ids!=b.journal_source_ids||a.journal_previous_hashes!=b.journal_previous_hashes||!a.final_links.same(b.final_links)||!a.absence.exact()||!b.absence.exact())return false;
    for(size_t i=0;i<6;i++)if(!a.account_links[i].same(b.account_links[i]))return false;
    for(size_t i=0;i<5;i++)if(!a.parsed_bindings[i].same(b.parsed_bindings[i]))return false;
    return true;
}
// Pure original-window/sequence/nonce gate. Native caller independently
// authenticates exact retained roles and actual actor/parent/high channels.
class LifecycleRelayShape {
    enum class State { challenge,ready,get,live,holding,terminal_ready,terminal_final,terminal_recheck,terminal_shape_complete,failed };
    const Tokens bound_;const U born_;std::set<Text> nonces_;State state_=State::challenge;
    U last_,start_=0,accepted_,remaining_,prior_wire_=0,baseline_seq_,baseline_start_,baseline_elapsed_;
    stage_frame_v2::Metrics baseline_;unsigned phase_=0;Text nonce_;TerminalArchiveSnapshot terminal_{};std::wstring broker_;U terminal_final_at_=0;
    static constexpr std::array<const char*,8> names_{{"RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE","STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"}};
    void check(bool yes){if(!yes){state_=State::failed;throw stage_frame_v2::Rejected();}}
    void clock(U now){check(state_!=State::failed&&now>=last_&&now>=born_&&now-born_<240000);last_=now;}
    void transfer(U now){check(now>=start_&&now-start_<5000);}
    Tokens fields(const Text&raw,const Text&verb,size_t count){auto t=stage_frame_v2::tokenize(raw);check(raw.size()<=512&&t.size()==9+count&&t[0]==verb&&stage_frame_v2::binding(Tokens(t.begin()+1,t.begin()+9))==bound_&&stage_frame_v2::canonical(t)==raw);return Tokens(t.begin()+9,t.end());}
    void unique(const Text&n){check(shape::nonce_valid(n)&&nonces_.insert(n).second);nonce_=n;}
public:
    LifecycleRelayShape(Tokens bound,U born,const PostReceipt&post,std::set<Text> nonces,U now):bound_(stage_frame_v2::binding(bound)),born_(born),nonces_(std::move(nonces)),last_(now),accepted_(post.accepted),remaining_(post.remaining),baseline_seq_(post.sequence),baseline_start_(post.started),baseline_elapsed_(post.elapsed),baseline_(post.metrics){
        check(now>=born_&&now-born_<240000&&post.fresh(now)&&post.metrics.ram<=12732&&post.metrics.vram<=4800&&post.metrics.available>=768&&post.metrics.commit>=768&&nonces_.size()==5);
        for(const auto&n:nonces_)check(shape::nonce_valid(n));
    }
    void reject(){state_=State::failed;}
    bool failed()const{return state_==State::failed;}
    bool holding()const{return state_==State::holding;}
    unsigned observed_phases()const{return phase_;} // parsed/observed only; not terminal proof
    void require_window(U now){clock(now);check(now>=accepted_&&now-accepted_<remaining_);}
    void challenge(const Text&raw,U start,U now){try{require_window(now);check(state_==State::challenge&&start>=born_);start_=start;transfer(now);auto a=fields(raw,"STAGE-SAMPLE-CHALLENGE",1);unique(a[0]);state_=State::ready;}catch(...){reject();throw;}}
    void ready(const Text&raw,U now){try{require_window(now);check(state_==State::ready);transfer(now);auto a=fields(raw,"STAGE-SAMPLE-READY",1);check(a[0]==nonce_);state_=State::get;}catch(...){reject();throw;}}
    // Actual GET arrival and forwarding use OLD window. Only genuine later
    // LIVE may advance it. The pre-request floor covers full transit.
    void get(const Text&raw,U start,U now){try{require_window(now);check(state_==State::get&&phase_<8&&start>=born_);start_=start;transfer(now);auto a=fields(raw,"STAGE-SAMPLE-GET",4);
        check(a[0]==names_[phase_]&&a[1]==std::to_string(phase_+1)&&stage_frame_v2::number(a[3],241)==prior_wire_);unique(a[2]);state_=State::live;
    }catch(...){reject();throw;}}
    void live(const Text&raw,U now){try{clock(now);check(state_==State::live&&phase_<8);transfer(now);auto a=fields(raw,"STAGE-SAMPLE-LIVE",15);using stage_frame_v2::number;
        check(a[0]==names_[phase_]&&a[1]==std::to_string(phase_+1)&&a[2]==nonce_&&a[12]=="HOLD"&&a[13]=="0"&&a[14]=="0");
        U seq=number(a[3],241),cut=number(a[4]),began=number(a[5]),elapsed=number(a[6]),age=number(a[7]);stage_frame_v2::Metrics m{number(a[8]),number(a[9]),number(a[10]),number(a[11])};
        check(obs8_native::live_continuity(seq,cut,began,elapsed,age,baseline_seq_,baseline_start_,baseline_elapsed_)&&obs8_native::monotone_metrics(m,baseline_)&&age<5000-(now-start_));
        prior_wire_=seq;baseline_seq_=seq;baseline_start_=began;baseline_elapsed_=elapsed;baseline_=m;accepted_=now;remaining_=5000-age-(now-start_);phase_++;state_=phase_==8?State::holding:State::get;
    }catch(...){reject();throw;}}
    // Synthetic gate only. Actual native parent run below never invokes any
    // terminal methods: high independent protected readback and authenticated
    // terminal attestation must first be implemented and separately reviewed.
    void prepare_terminal_shape(const shape::Scope&s,const shape::Pins&p,const std::wstring&independent_broker,const Text&child_finish,U finish_at,const TerminalArchiveSnapshot&first,const TerminalArchiveSnapshot&second,U now){try{
        require_window(now);check(state_==State::holding&&phase_==8&&finish_at>=accepted_&&finish_at<=now);shape::Request finish{};
        // Future authenticated high attestation must carry its exact accepted
        // child FINISH request and conservative receiver-local acceptance.
        check(shape::decode(s,p,child_finish,finish)&&finish.verb=="FINISH"&&finish.phase==8);unique(finish.nonce);
        Tokens expected{shape::narrow(s.run),shape::narrow(s.manifest_sha),std::to_string(p.parent.pid),std::to_string(p.parent.birth),std::to_string(p.actor.pid),std::to_string(p.actor.birth),std::to_string(p.high.pid),std::to_string(p.high.birth)};
        check(expected==bound_&&first.started>=finish_at&&first.finished<=second.started&&second.finished<=now&&terminal_snapshot_shape(s,p,independent_broker,first)&&terminal_snapshot_shape(s,p,independent_broker,second)&&same_terminal_archive(first,second));
        terminal_=second;broker_=independent_broker;state_=State::terminal_ready;
    }catch(...){reject();throw;}}
    void stop_shape(const Text&raw,U start,U now){try{require_window(now);check(state_==State::terminal_ready&&start>=born_);start_=start;transfer(now);auto a=fields(raw,"STAGE-SAMPLE-STOP",3);check(a[0]=="9"&&stage_frame_v2::number(a[2],241)==prior_wire_);unique(a[1]);state_=State::terminal_final;}catch(...){reject();throw;}}
    void final_shape(const Text&raw,U now){try{
        require_window(now);check(state_==State::terminal_final);transfer(now);auto a=fields(raw,"STAGE-SAMPLE-FINAL",16);using stage_frame_v2::number;
        check(a[0]=="9"&&a[1]==nonce_&&a[10]=="1"&&a[11]=="1"&&a[12]=="0"&&a[13]=="HOLD"&&a[14]=="0"&&a[15]=="0");
        U samples=number(a[2],241),seq=number(a[3],241),elapsed=number(a[4]),age=number(a[5]);stage_frame_v2::Metrics m{number(a[6]),number(a[7]),number(a[8]),number(a[9])};
        check(samples==seq&&seq>=8&&seq>=baseline_seq_&&elapsed>=baseline_elapsed_&&elapsed<240000&&age<=elapsed&&elapsed-age>=baseline_start_&&age<5000-(now-start_)&&obs8_native::monotone_metrics(m,baseline_));
        // FINAL intersects its new transfer/age budget with ORIGINAL eighth
        // LIVE expiry. Neither archive receipt nor STOP/FINAL renews it.
        U old=remaining_-(now-accepted_),fresh=5000-age-(now-start_);accepted_=now;remaining_=std::min(old,fresh);terminal_final_at_=now;state_=State::terminal_recheck;
    }catch(...){reject();throw;}}
    void terminal_recheck_shape(const TerminalArchiveSnapshot&first,const TerminalArchiveSnapshot&second,const stage_frame_v2::DirectRam&ram,U now){try{
        require_window(now);check(state_==State::terminal_recheck&&first.started>=terminal_final_at_&&first.finished<=second.started&&second.finished<=now&&ram.tick==now&&ram.used<=12732&&ram.available>=768&&ram.commit>=768);
        check(terminal_snapshot_shape(terminal_.scope,terminal_.roles,broker_,first)&&terminal_snapshot_shape(terminal_.scope,terminal_.roles,broker_,second)&&same_terminal_archive(terminal_,first)&&same_terminal_archive(first,second));state_=State::terminal_shape_complete;
    }catch(...){reject();throw;}}
    bool terminal_shape_complete()const{return state_==State::terminal_shape_complete;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
class LifecycleParentStageRelay {
    const ArtifactLease&bundle_;const shape::Pins pins_;const std::array<HANDLE,4> handles_;const U born_;handle actor_pipe_,high_pipe_;
    LifecycleRelayShape gate_;bool attempted_=false,failed_=false,close_uncertain_=false;unsigned forwarded_=0;
    static const ArtifactLease& consume(LifecycleParentSetup::Handoff&h){req(!h.consumed_&&h.bundle_&&good(h.actor_.h)&&good(h.high_.h)&&h.actor_.h!=h.high_.h);h.consumed_=true;return *h.bundle_;}
    static Tokens wire(const ArtifactLease&bundle,const shape::Pins&p){return {shape::narrow(bundle.pins().run),shape::narrow(bundle.pins().manifest_sha),std::to_string(p.parent.pid),std::to_string(p.parent.birth),std::to_string(p.actor.pid),std::to_string(p.actor.birth),std::to_string(p.high.pid),std::to_string(p.high.birth)};}
    U now()const{auto n=sampling_now().ceil_ms;req(!failed_&&n>=born_&&n-born_<240000);return n;}
    void deadline(U start)const{auto n=now();req(n>=start&&n-start<5000);}
    void roles()const{req(shape::valid(bundle_.pins(),pins_)&&GetCurrentProcessId()==pins_.parent.pid&&std::set<HANDLE>(handles_.begin(),handles_.end()).size()==4);const identity* p[]={&pins_.parent,&pins_.actor,&pins_.high,&pins_.child};for(size_t i=0;i<4;i++)exact_role_process(handles_[i],*p[i]);bundle_.verify();startup_native::memory_margin();bundle_.verify();now();}
    void high_acl()const{
        PSID owner=nullptr;PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;req(GetSecurityInfo(high_pipe_.h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,nullptr,&dacl,nullptr,&sd)==ERROR_SUCCESS&&sd);
        local_ptr release{reinterpret_cast<HLOCAL>(sd)};SECURITY_DESCRIPTOR_CONTROL c=0;DWORD revision=0;req(owner&&dacl&&IsValidAcl(dacl)&&sid_text(owner)==L"S-1-5-32-544"&&dacl->AceCount==3&&GetSecurityDescriptorControl(sd,&c,&revision)&&(c&SE_DACL_PROTECTED));
        auto literal=L"O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00120183;;;"+pins_.parent.user+L")";PSECURITY_DESCRIPTOR desired=nullptr;req(ConvertStringSecurityDescriptorToSecurityDescriptorW(literal.c_str(),SDDL_REVISION_1,&desired,nullptr));local_ptr free_desired{reinterpret_cast<HLOCAL>(desired)};
        BOOL present=FALSE,defaulted=FALSE;PACL exact=nullptr;req(GetSecurityDescriptorDacl(desired,&present,&exact,&defaulted)&&present&&exact&&IsValidAcl(exact)&&exact->AceCount==3);
        for(DWORD i=0;i<3;i++){void*a=nullptr,*b=nullptr;req(GetAce(dacl,i,&a)&&GetAce(exact,i,&b));auto aa=static_cast<ACE_HEADER*>(a),bb=static_cast<ACE_HEADER*>(b);req(aa&&bb&&aa->AceSize>=sizeof(ACCESS_ALLOWED_ACE)&&aa->AceSize==bb->AceSize&&std::memcmp(a,b,aa->AceSize)==0);}
    }
    void peer(bool actor){roles();if(actor){obs8_native::endpoint(actor_pipe_.h,pins_.actor.pid,true);startup_native::sampling_acl(actor_pipe_.h,pins_.parent);roles();obs8_native::endpoint(actor_pipe_.h,pins_.actor.pid,true);}
        else{obs8_native::endpoint(high_pipe_.h,pins_.high.pid,false);high_acl();roles();obs8_native::endpoint(high_pipe_.h,pins_.high.pid,false);}}
    void budget(U start,bool window){deadline(start);if(window)gate_.require_window(now());}
    Text read(bool actor,U start,bool window){HANDLE h=actor?actor_pipe_.h:high_pipe_.h;std::array<char,512> b{};DWORD n=0;
        for(;;){peer(actor);budget(start,window);if(ReadFile(h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr))break;req(n==0&&GetLastError()==ERROR_NO_DATA);Sleep(10);}req(n>=2&&n<=b.size());peer(actor);if(actor){effective_role(h,pins_.actor);no_thread_token();peer(actor);}obs8_native::proof_empty(h);peer(actor);budget(start,window);return Text(b.data(),n);}
    void send(bool actor,const Text&raw,U start,bool window){HANDLE h=actor?actor_pipe_.h:high_pipe_.h;peer(actor);obs8_native::proof_empty(h);peer(actor);budget(start,window);DWORD n=0;req(raw.size()>=2&&raw.size()<=512&&WriteFile(h,raw.data(),static_cast<DWORD>(raw.size()),&n,nullptr)&&n==raw.size());peer(actor);budget(start,window);}
    void reject(){failed_=true;gate_.reject();if(good(actor_pipe_.h)&&!exact_close(actor_pipe_))close_uncertain_=true;if(good(high_pipe_.h)&&!exact_close(high_pipe_))close_uncertain_=true;}
    // Until actual archive terminal protocol exists, never interpret EOF or
    // STOP as success. Keep original eighth observation deadline; close only
    // the two owned handles on failure, never stop/kill another process.
    void wait_without_terminal_authority(){const U start=sampling_now().floor_ms;std::array<char,512>b{};DWORD n=0;for(;;){peer(false);budget(start,true);BOOL ok=ReadFile(high_pipe_.h,b.data(),static_cast<DWORD>(b.size()),&n,nullptr);DWORD error=ok?0:GetLastError();req(!ok&&n==0&&error==ERROR_NO_DATA);Sleep(10);}}
public:
    explicit LifecycleParentStageRelay(LifecycleParentSetup::Handoff&&h):bundle_(consume(h)),pins_(h.pins_),handles_(h.handles_),born_(h.born_),actor_pipe_(std::move(h.actor_)),high_pipe_(std::move(h.high_)),gate_(wire(bundle_,pins_),born_,h.post_,h.nonces_,sampling_now().ceil_ms){roles();peer(true);peer(false);gate_.require_window(now());}
    LifecycleParentStageRelay(const LifecycleParentStageRelay&)=delete;LifecycleParentStageRelay&operator=(const LifecycleParentStageRelay&)=delete;
    void run_observation_only_draft(){try{
        req(!attempted_&&!failed_);attempted_=true;
        U start=sampling_now().floor_ms;auto high=read(false,start,true);gate_.challenge(high,start,now());send(true,high,start,true);auto actor=read(true,start,true);gate_.ready(actor,now());send(false,actor,start,true);
        for(unsigned i=0;i<8;i++){start=sampling_now().floor_ms;high=read(false,start,true);gate_.get(high,start,now());send(true,high,start,true);actor=read(true,start,false);gate_.live(actor,now());send(false,actor,start,true);++forwarded_;}
        req(gate_.holding()&&forwarded_==8);wait_without_terminal_authority();req(false);
    }catch(...){reject();throw;}}
    unsigned forwarded_observations()const{return forwarded_;} // never a lifecycle success
    bool failed()const{return failed_;}bool close_uncertain()const{return close_uncertain_;}
    static constexpr bool authorizes_dispatch=false,native_evidence=false,inventory_verified=false;
};
} // namespace w3b_lifecycle_native
