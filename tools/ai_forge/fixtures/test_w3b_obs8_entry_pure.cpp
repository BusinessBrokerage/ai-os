// Pure role/argv/env assertions only. The included OBS8 and legacy launch
// functions are not called. This test never creates a process or opens a pipe.
#define AIOS_OBS8_PURE_HARNESS
#include "windows_service_w3b_obs8_native_candidate.cpp"
#include <iostream>
int main(){
    try{
        using namespace obs8_native;using namespace startup_native;
        obs8_scope s{L"C:",std::wstring(32,L'a'),std::wstring(64,L'b'),std::wstring(64,L'c'),std::wstring(64,L'd'),std::wstring(64,L'e')};
        identity parent{};parent.pid=10;parent.birth=100;parent.session=2;parent.user=L"S-1-5-21-1-2-3-1001";parent.path=s.bootstrap();parent.sha=s.bootstrap_sha;parent.limited=true;parent.integrity=8192;
        identity actor=parent;actor.pid=11;actor.birth=101;actor.path=s.controller();actor.sha=s.controller_sha;
        req(role_mode(5,L"obs8-parent")&&role_mode(11,L"obs8-high")&&!role_mode(5,L"native-prepare-parent")&&!role_mode(9,L"obs8-high")&&!role_mode(11,L"obs8-parent")&&!role_mode(5,L"OBS8-PARENT"));
        req(actor_command(s,parent)==L"\""+s.controller()+L"\" --obs8-actor "+s.run+L" "+s.manifest_sha+L" "+s.controller_sha+L" "+s.bootstrap_sha+L" 10 100 2 S-1-5-21-1-2-3-1001");
        req(high_params(s,parent,actor)==L"obs8-high "+s.run+L" "+s.manifest_sha+L" "+s.bootstrap_sha+L" 10 100 2 S-1-5-21-1-2-3-1001 11 101");
        const std::vector<std::wstring> values={L"PATH=C:\\Windows\\System32",L"ProgramFiles=C:\\Program Files",L"SystemDrive=C:",L"SystemRoot=C:\\Windows",L"TEMP="+s.temp(),L"TMP="+s.temp(),L"windir=C:\\Windows"};
        std::vector<wchar_t> expected;for(const auto& v:values){expected.insert(expected.end(),v.begin(),v.end());expected.push_back(0);}expected.push_back(0);req(actor_environment(s)==expected);
        bool held=false;auto bad=actor;bad.session=3;try{(void)high_params(s,parent,bad);}catch(const std::runtime_error&){held=true;}req(held);
        held=false;auto bad_parent=parent;bad_parent.path=L"C:\\other.exe";try{(void)actor_command(s,bad_parent);}catch(const std::runtime_error&){held=true;}req(held);
        // First stage previous=0 on the wire cannot waive POST continuity.
        req(live_continuity(6,2200,2300,2400,100,5,2100,2200));
        req(!live_continuity(5,2200,2300,2400,100,5,2100,2200));
        req(!live_continuity(6,2199,2300,2400,100,5,2100,2200));
        const stage_frame_v2::Metrics post{12000,500,1000,1000};
        req(monotone_metrics({12001,501,999,999},post));
        req(!monotone_metrics({11999,501,999,999},post));
        req(!monotone_metrics({12001,501,1001,999},post));
        return 0;
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
