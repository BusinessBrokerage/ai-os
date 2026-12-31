// Synthetic exact bytes copied in the closed C# writer field order.
#include "windows_service_w3b_lifecycle_stage_receipts.hpp"
#include <cassert>
#include <iostream>
using namespace w3b_stage_receipts;
static void replace_once(Text&s,const Text&a,const Text&b){auto at=s.find(a);assert(at!=Text::npos);s.replace(at,a.size(),b);}
int main(){
    const Expected e{"0123456789abcdef0123456789abcdef","C:\\ProgramData",Text(64,'a'),Text(64,'b'),"abcdef00:0000000000000001","S-1-5-21-1-2-3-1004","S-1-5-21-1-2-3-1005","S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345",42,12345678901234567ull,"abcdef00:0000000000000002","abcdef00:0000000000000003",Text(64,'9'),Text(64,'4'),{{"abcdef00:000000000000000a","abcdef00:000000000000000b","abcdef00:000000000000000c","abcdef00:000000000000000d","abcdef00:000000000000000e","abcdef00:000000000000000f","abcdef00:0000000000000010","abcdef00:0000000000000011","abcdef00:0000000000000012","abcdef00:0000000000000013","abcdef00:0000000000000014","abcdef00:0000000000000015","abcdef00:0000000000000016","abcdef00:0000000000000017"}}};
    const Files f{{
        {"stage-intent.txt","abcdef00:000000000000001e",Text(64,'1'),R"RECEIPT(AIOS_W3B_STAGE_INTENT_V1
run 0123456789abcdef0123456789abcdef
controller_pid 42
controller_birth 12345678901234567
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fixture_sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
account_journal_identity abcdef00:0000000000000001
client_sid S-1-5-21-1-2-3-1004
denied_sid S-1-5-21-1-2-3-1005
broker_sid S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345
stage_root QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==
journal_identity abcdef00:0000000000000002
decision HOLD
authorizes_dispatch false
)RECEIPT"},
        {"stage-pins.txt","abcdef00:000000000000001f",Text(64,'2'),R"RECEIPT(AIOS_W3B_STAGE_PINS_V1
run 0123456789abcdef0123456789abcdef
controller_pid 42
controller_birth 12345678901234567
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fixture_sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
account_journal_identity abcdef00:0000000000000001
client_sid S-1-5-21-1-2-3-1004
denied_sid S-1-5-21-1-2-3-1005
broker_sid S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345
stage_root QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==
journal_identity abcdef00:0000000000000002
intent_sha256 1111111111111111111111111111111111111111111111111111111111111111
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg== directory abcdef00:0000000000000028:0000000000000001 TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOzsweDAwMTIwMGFkOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7OzB4MDAxMDAwYTA7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOzsweDAwMTAwMGEwOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxmaXh0dXJlLmV4ZQ== file abcdef00:0000000000000029:0000000000000001 TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOztGUkZYOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7O0ZSRlg7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOztGUkZYOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxjb250cm9s directory abcdef00:000000000000002a:0000000000000001 TzpCQUQ6UChBO09JQ0k7RkE7OztTWSkoQTtPSUNJO0ZBOzs7QkEpKEE7T0lDSTtGUkZYOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7OzB4MDAxMDAwYTA7OztTLTEtNS0yMS0xLTItMy0xMDA0KQ==
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxvYnNlcnZhdGlvbg== directory abcdef00:000000000000002b:0000000000000001 TzpCQUQ6UChBO09JQ0k7RkE7OztTWSkoQTtPSUNJO0ZBOzs7QkEpKEE7OzB4MDAxMjAwYWI7OztTLTEtNS04MC0zMTE3MDczNzA2LTI1OTE3MjU0NzUtMTE0NzQxMTM1Mi0zMDU3NzQ0NjY2LTkzODY3NjM0NSkoQTtPSUlPOzB4MDAxMzAxYmY7OztTLTEtNS04MC0zMTE3MDczNzA2LTI1OTE3MjU0NzUtMTE0NzQxMTM1Mi0zMDU3NzQ0NjY2LTkzODY3NjM0NSk=
decision HOLD
authorizes_dispatch false
)RECEIPT"},
        {"stage-remove-intent.txt","abcdef00:0000000000000020",Text(64,'3'),R"RECEIPT(AIOS_W3B_STAGE_REMOVE_INTENT_V1
run 0123456789abcdef0123456789abcdef
controller_pid 42
controller_birth 12345678901234567
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fixture_sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
account_journal_identity abcdef00:0000000000000001
client_sid S-1-5-21-1-2-3-1004
denied_sid S-1-5-21-1-2-3-1005
broker_sid S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345
stage_root QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==
journal_identity abcdef00:0000000000000002
pins_sha256 2222222222222222222222222222222222222222222222222222222222222222
decision HOLD
authorizes_dispatch false
)RECEIPT"},
        {"stage-removed.txt","abcdef00:0000000000000021",Text(64,'4'),R"RECEIPT(AIOS_W3B_STAGE_REMOVED_V1
run 0123456789abcdef0123456789abcdef
controller_pid 42
controller_birth 12345678901234567
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fixture_sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
account_journal_identity abcdef00:0000000000000001
client_sid S-1-5-21-1-2-3-1004
denied_sid S-1-5-21-1-2-3-1005
broker_sid S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345
stage_root QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==
journal_identity abcdef00:0000000000000002
remove_intent_sha256 3333333333333333333333333333333333333333333333333333333333333333
account_absent true
service_absent true
pipe_absent true
stage_absent true
fixture_processes_absent true
decision HOLD
authorizes_dispatch false
)RECEIPT"},
        {"stage-observation.txt","abcdef00:0000000000000022",Text(64,'5'),R"RECEIPT(AIOS_W3B_STAGE_OBSERVATION_V1
run 0123456789abcdef0123456789abcdef
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
fixture_sha256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
client_sid S-1-5-21-1-2-3-1004
denied_sid S-1-5-21-1-2-3-1005
broker_sid S-1-5-80-3117073706-2591725475-1147411352-3057744666-938676345
controller_pid 42
controller_birth 12345678901234567
journal_identity abcdef00:0000000000000001
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg== directory abcdef00:0000000000000028:0000000000000001 TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOzsweDAwMTIwMGFkOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7OzB4MDAxMDAwYTA7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOzsweDAwMTAwMGEwOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxmaXh0dXJlLmV4ZQ== file abcdef00:0000000000000029:0000000000000001 TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOztGUkZYOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7O0ZSRlg7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOztGUkZYOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxjb250cm9s directory abcdef00:000000000000002a:0000000000000001 TzpCQUQ6UChBO09JQ0k7RkE7OztTWSkoQTtPSUNJO0ZBOzs7QkEpKEE7T0lDSTtGUkZYOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7OzB4MDAxMDAwYTA7OztTLTEtNS0yMS0xLTItMy0xMDA0KQ==
object QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxvYnNlcnZhdGlvbg== directory abcdef00:000000000000002b:0000000000000001 TzpCQUQ6UChBO09JQ0k7RkE7OztTWSkoQTtPSUNJO0ZBOzs7QkEpKEE7OzB4MDAxMjAwYWI7OztTLTEtNS04MC0zMTE3MDczNzA2LTI1OTE3MjU0NzUtMTE0NzQxMTM1Mi0zMDU3NzQ0NjY2LTkzODY3NjM0NSkoQTtPSUlPOzB4MDAxMzAxYmY7OztTLTEtNS04MC0zMTE3MDczNzA2LTI1OTE3MjU0NzUtMTE0NzQxMTM1Mi0zMDU3NzQ0NjY2LTkzODY3NjM0NSk=
protected_absent true
service_absent true
control_empty true
observation_empty true
decision HOLD
authorizes_dispatch false
inventory_verified false
model_invoked false
)RECEIPT"},
        {"stage-final.txt","abcdef00:0000000000000023",Text(64,'6'),R"RECEIPT(AIOS_W3B_STAGE_FINAL_V1
run 0123456789abcdef0123456789abcdef
manifest_sha256 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
archive_identity abcdef00:0000000000000003
observation_identity abcdef00:0000000000000022
observation_sha256 5555555555555555555555555555555555555555555555555555555555555555
account_manifest_sha256 9999999999999999999999999999999999999999999999999999999999999999
stage_journal_identity abcdef00:0000000000000002
stage_journal_sha256 4444444444444444444444444444444444444444444444444444444444444444
account_absent true
service_absent true
pipe_absent true
stage_absent true
service_evidence_absent true
journal_absent true
fixture_processes_absent true
decision HOLD
authorizes_dispatch false
inventory_verified false
model_invoked false
)RECEIPT"}
    }};
    assert(service_sid(e.broker_sid)&&!service_sid("S-1-5-80-0-0-0-0-0"));
    Parsed out{};assert(decode(e,f,out));assert(out.historical_stage_ids[3]=="abcdef00:000000000000002b:0000000000000001"&&out.journal_id==e.stage_journal_id&&out.observation_id==f[4].id&&out.previous_hashes[2]==f[2].sha&&out.final_id==f[5].id);
    unsigned negatives=0;
    const auto bad=[&](const Expected&p,const Files&v){Parsed x{};x.journal_id="unchanged";assert(!decode(p,v,x)&&x.journal_id=="unchanged");++negatives;};
    const auto change=[&](size_t k,const Text&a,const Text&b){auto v=f;replace_once(v[k].bytes,a,b);bad(e,v);};
    for(size_t j=0;j<f.size();j++){
        change(j,"decision HOLD","decision READY");
        change(j,"authorizes_dispatch false","authorizes_dispatch true");
        change(j,"\n","\r\n");
        auto v=f;v[j].bytes.push_back('\0');bad(e,v);
        v=f;v[j].bytes.resize(16385,'x');bad(e,v);
        v=f;v[j].name="wrong.txt";bad(e,v);
        v=f;v[j].id=e.evidence_id;bad(e,v);
    }
    change(1,"intent_sha256 "+f[0].sha,"intent_sha256 "+Text(64,'x'));
    change(2,"pins_sha256 "+f[1].sha,"pins_sha256 "+f[0].sha);
    change(3,"remove_intent_sha256 "+f[2].sha,"remove_intent_sha256 "+f[1].sha);
    change(1,"abcdef00:0000000000000028:0000000000000001","abcdef00:0000000000000029:0000000000000001");
    change(1,"abcdef00:0000000000000028:0000000000000001","abcdef00:0000000000000028:0000000000000000");
    change(1,"abcdef00:0000000000000028:0000000000000001",e.account_ids[0]+":0000000000000001");
    change(1,"abcdef00:0000000000000028:0000000000000001","abcdef01:0000000000000028:0000000000000001");
    change(1,"QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg== directory","QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg== file");
    change(1,"QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg== directory","QzpcUHJvZ3JhbURhdGFcQUlPU0dvdmVybm9yRml4dHVyZS0wMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZlxjb250cm9s directory");
    change(1,"TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOzsweDAwMTIwMGFkOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7OzB4MDAxMDAwYTA7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOzsweDAwMTAwMGEwOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=","TzpCQUQ6UChBOztGQTs7O1NZKShBOztGQTs7O0JBKShBOztGUkZYOzs7Uy0xLTUtODAtMzExNzA3MzcwNi0yNTkxNzI1NDc1LTExNDc0MTEzNTItMzA1Nzc0NDY2Ni05Mzg2NzYzNDUpKEE7O0ZSRlg7OztTLTEtNS0yMS0xLTItMy0xMDA0KShBOztGUkZYOzs7Uy0xLTUtMjEtMS0yLTMtMTAwNSk=");
    change(4,"abcdef00:0000000000000028:0000000000000001","abcdef00:0000000000000028:0000000000000002");
    change(4,"inventory_verified false","inventory_verified true");
    change(4,"model_invoked false","model_invoked true");
    change(5,"account_manifest_sha256 "+e.account_manifest_sha,"account_manifest_sha256 "+f[0].sha);
    change(5,"stage_journal_sha256 "+f[3].sha,"stage_journal_sha256 "+f[2].sha);
    change(5,"observation_sha256 "+f[4].sha,"observation_sha256 "+f[2].sha);
    change(5,"observation_identity "+f[4].id,"observation_identity "+f[3].id);
    change(5,"service_evidence_absent true","service_evidence_absent false");
    auto p=e;p.controller_birth++;bad(p,f);p=e;p.client_sid=e.denied_sid;bad(p,f);
    p=e;p.broker_sid="S-1-5-80-4294967296-2-3-4-5";bad(p,f);
    p=e;p.common="D:\\ProgramData";bad(p,f);p=e;p.stage_journal_id=e.account_journal_id;bad(p,f);
    p=e;p.account_ids[0]=p.account_ids[1];bad(p,f);
    p=e;p.stage_journal_sha=f[2].sha;bad(p,f);
    p=e;p.stage_journal_sha=Text(64,'0');bad(p,f);
    // Internally consistent changed terminal record digest is not the
    // independently authenticated terminal report pin.
    auto v=f;v[3].sha=Text(64,'7');replace_once(v[5].bytes,"stage_journal_sha256 "+f[3].sha,"stage_journal_sha256 "+v[3].sha);bad(e,v);
    assert(negatives==69);std::cout<<"stage receipts pure: 1 positive, "<<negatives<<" negatives\n";
}
