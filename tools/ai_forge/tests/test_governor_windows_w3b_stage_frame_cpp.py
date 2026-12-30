"""Pure C++17 golden-vector regression, no native IPC or elevated entrypoint."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1] / "fixtures"
from tools.ai_forge.tests import test_governor_windows_w3b_startup as compiler_helper


def literal(s):
    # Every UTF-8 byte is explicitly escaped, avoiding locale/encoding ambiguity.
    return '"' + "".join(f"\\x{b:02x}" for b in s.encode("utf-8")) + '"'


@unittest.skipUnless(os.name == "nt", "Windows MSVC x64 compiler required")
class CppConformance(unittest.TestCase):
    def test_shared_trace(self):
        compiler, env = compiler_helper.W3BStartupTests._compiler_environment(self)
        v = json.loads((ROOT / "windows_service_w3b_stage_frame_vectors.json").read_text(encoding="utf-8"))
        frames = v["valid_ordered_frames"]
        contexts = {"after READY": 2, "after phase1 GET": 3, "after phase2 GET": 5,
                    "after phase2 GET and phase1 elapsed1200": 5, "after STOP": 19, "any state": 0}
        def tick(i):
            row = frames[i]
            if row["kind"] == "CHALLENGE":
                return 0
            if row["kind"] == "READY":
                return 1
            if row["kind"] in ("GET", "STOP"):
                return frames[i + 1]["receiver_request_ms"]
            return row["receiver_verified_ms"]
        def decl(name, values):
            return "const Tokens " + name + "{" + ",".join(map(literal, values)) + "};\n"
        source = (ROOT / "windows_service_w3b_stage_frame_codec.cpp").read_text(encoding="utf-8")
        declarations = (
            decl("pins", frames[0]["frame"].split()[1:9]) +
            decl("frames", [r["frame"] for r in frames]) +
            decl("kinds", [r["kind"] for r in frames]) +
            decl("bad", [r["frame"] for r in v["reject_frames"]]) +
            "const std::vector<U> ticks{" + ",".join(str(tick(i)) for i in range(len(frames))) + "};\n" +
            "const std::vector<std::size_t> prefixes{" + ",".join(str(contexts[r["context"]]) for r in v["reject_frames"]) + "};\n")
        timing = {r["name"]: r for r in v["reject_timing"]}
        equal_ms = tick(2) + timing["equal_freshness_limit"]["full_transfer_ms"]
        expire_ms = tick(2) + timing["expiry_after_peer_validation"]["full_transfer_ms"] + timing["expiry_after_peer_validation"]["subsequent_elapsed_ms"]
        nonce = literal(timing["duplicate_nonce"]["request_nonce"])
        declarations += f"constexpr U equal_ms={equal_ms}, expire_ms={expire_ms};\nconst Text replay_nonce={nonce};\n"
        harness = r'''
#include <memory>
#include <iostream>
using namespace stage_frame_v2;
''' + declarations + r'''
void check(bool yes){if(!yes) throw std::runtime_error("pure C++ stage conformance failure");}
template<class F> void reject(F f){try{f();}catch(const Rejected&){return;}throw std::runtime_error("accepted invalid stage frame");}
void current(Session& s,U tick){s.require_current(tick,DirectRam{tick,12000,1000,1000});}
std::unique_ptr<Session> prefix(std::size_t count,bool high=true,bool checkLive=true){
    auto s=std::make_unique<Session>(pins);
    for(std::size_t i=0;i<count;++i){
        check(s->accept(frames[i],ticks[i])==frames[i]);
        if(checkLive&&(kinds[i]=="LIVE"||kinds[i]=="FINAL"))current(*s,ticks[i]);
        if(i==17&&high)s->assert_synthetic_high_final_verified(ticks[i],true);
    }
    return s;
}
template<class F> void poison(Session& s,F f){
    reject(f);check(s.failed()&&!s.shape_complete()&&!s.authenticated_transport&&!s.native_evidence&&
      !s.authorizes_dispatch&&!s.complete_inventory&&Text(s.decision)=="HOLD");
    reject([&]{s.accept(frames[0],0);});
}
int main(){
    try{
        auto s=prefix(frames.size());
        check(s->shape_complete()&&!s->authenticated_transport&&!s->native_evidence&&!s->authorizes_dispatch&&!s->complete_inventory);
        poison(*s,[&]{s->accept(frames[19],9200);});
        for(std::size_t i=0;i<bad.size();++i){
            const auto n=prefixes[i];s=prefix(n);poison(*s,[&]{s->accept(bad[i],ticks[n]);});
        }
        s=prefix(3);poison(*s,[&]{s->accept(frames[3],equal_ms);});
        s=prefix(4);current(*s,expire_ms-1);poison(*s,[&]{current(*s,expire_ms);});
        s=prefix(4);poison(*s,[&]{s->accept(frames[4],expire_ms);});
        s=prefix(4,false,false);poison(*s,[&]{s->accept(frames[4],ticks[4]);});
        s=prefix(18,false);poison(*s,[&]{s->accept(frames[18],ticks[18]);});
        s=prefix(18,false);poison(*s,[&]{s->assert_synthetic_high_final_verified(ticks[17],false);});
        // Unlike STOP's fresh arrival, FINAL's own age/transfer budget cannot
        // extend the original phase-8 LIVE expiry (8100 + 5000 - 100 - 100).
        constexpr U phase8_expiry=12900;
        s=prefix(18);poison(*s,[&]{s->accept(frames[18],phase8_expiry);});
        s=prefix(19);poison(*s,[&]{s->accept(frames[19],phase8_expiry);});
        s=prefix(19);check(s->accept(frames[19],phase8_expiry-1)==frames[19]);
        check(!s->shape_complete());current(*s,phase8_expiry-1);check(s->shape_complete());
        poison(*s,[&]{current(*s,phase8_expiry);});
        s=prefix(19);check(s->accept(frames[19],ticks[19])==frames[19]);
        check(!s->shape_complete());current(*s,phase8_expiry-1);check(s->shape_complete());
        poison(*s,[&]{current(*s,phase8_expiry);});
        s=prefix(19);check(s->accept(frames[19],ticks[19])==frames[19]);
        check(!s->shape_complete());poison(*s,[&]{current(*s,phase8_expiry);});
        // The FINAL's own window can be shorter; preserve the intersection,
        // not just the preceding LIVE budget.
        s=prefix(18);check(s->accept(frames[18],ticks[17])==frames[18]);
        auto shorter_final=tokenize(frames[19]);shorter_final[13]="12800";shorter_final[14]="4700";
        const auto short_frame=canonical(shorter_final);
        check(s->accept(short_frame,8200)==short_frame);check(!s->shape_complete());
        current(*s,8399);check(s->shape_complete());poison(*s,[&]{current(*s,8400);});
        s=prefix(4);poison(*s,[&]{s->require_current(1100,DirectRam{1099,12000,1000,1000});});
        s=prefix(4);poison(*s,[&]{s->require_current(1100,DirectRam{1100,12733,1000,1000});});
        s=prefix(4);poison(*s,[&]{current(*s,1099);});
        s=prefix(4);auto fields=tokenize(frames[4]);fields[11]=replay_nonce;
        poison(*s,[&]{s->accept(canonical(fields),ticks[4]);});
        s=prefix(19);fields=tokenize(frames[19]);fields[14]="9201";
        poison(*s,[&]{s->accept(canonical(fields),ticks[19]);});
        auto changed=pins;Session copied(changed);changed[0]=Text(32,'f');check(copied.accept(frames[0],0)==frames[0]);
        for(const Text& badPin:Tokens{"4294967296","0","01","+1"}){changed=pins;changed[2]=badPin;reject([&]{Session invalid(changed);});}
        changed=pins;changed[3]="18446744073709551616";reject([&]{Session invalid(changed);});
        // 4999ms combined freshness is valid only at receipt; 5000 is HOLD.
        s=prefix(3);check(s->accept(frames[3],5899)==frames[3]);current(*s,5899);
        poison(*s,[&]{current(*s,5900);});
        return 0;
    } catch (const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
'''
        # Compile and execute this pure harness only, never any native bootstrap.
        with tempfile.TemporaryDirectory(prefix="aios-stage-cpp-pure-") as temp:
            path = Path(temp) / "stage-frame-conformance.cpp"
            path.write_text(source + "\n" + harness, encoding="utf-8")
            exe = Path(temp) / "pure-stage-frame-conformance.exe"
            built = subprocess.run([str(compiler), "/nologo", "/std:c++17", "/W4", "/WX",
                                    "/EHsc", "/MT", str(path), f"/Fe:{exe}",
                                    "/link", "/MACHINE:X64"], cwd=temp, env=env,
                                   capture_output=True, text=True, timeout=45)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            tested = subprocess.run([str(exe)], cwd=temp, capture_output=True,
                                    text=True, timeout=5)
            self.assertEqual(tested.returncode, 0, tested.stdout + tested.stderr)


if __name__ == "__main__":
    unittest.main()
