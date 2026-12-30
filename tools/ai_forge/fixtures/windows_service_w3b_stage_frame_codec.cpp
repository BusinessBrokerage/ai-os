// Pure reference only. High requests, actor replies, relay preserves exact bytes.
// No Windows APIs, transport, identity proof, telemetry capture, dispatch or inventory.
#include <array>
#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace stage_frame_v2 {
using U = std::uint64_t;
using Text = std::string;
using Tokens = std::vector<Text>;
constexpr U maxu = (std::numeric_limits<U>::max)();
struct Rejected : std::runtime_error { Rejected() : std::runtime_error("stage frame rejected; HOLD") {} };
inline void require(bool yes) { if (!yes) throw Rejected(); }
inline U number(const Text& token, U maximum = maxu) {
    require(!token.empty() && token.size() <= 20 && (token.size() == 1 || token[0] != '0'));
    U n = 0;
    for (char c : token) {
        require(c >= '0' && c <= '9');
        const U digit = static_cast<U>(c - '0');
        require(digit <= maximum && n <= (maximum - digit) / 10u);
        n = n * 10u + digit;
    }
    return n;
}
inline void hexpin(const Text& token, std::size_t width) {
    require(token.size() == width);
    bool nonzero = false;
    for (char c : token) {
        require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
        nonzero = nonzero || c != '0';
    }
    require(nonzero);
}
inline Tokens binding(const Tokens& t) {
    require(t.size() == 8);
    hexpin(t[0], 32); hexpin(t[1], 64);
    const U p = number(t[2], (std::numeric_limits<std::uint32_t>::max)());
    const U a = number(t[4], (std::numeric_limits<std::uint32_t>::max)());
    const U c = number(t[6], (std::numeric_limits<std::uint32_t>::max)());
    const U pb = number(t[3]), ab = number(t[5]), cb = number(t[7]);
    require(p && a && c && p != a && p != c && a != c && pb && ab && cb && pb <= ab && pb <= cb);
    return t;
}
inline Tokens tokenize(const Text& frame) {
    require(frame.size() >= 2 && frame.size() <= 512 && frame.back() == '\n');
    Tokens tokens;
    Text token;
    for (std::size_t i = 0; i + 1 < frame.size(); ++i) {
        const auto c = static_cast<unsigned char>(frame[i]);
        require(c >= 32 && c <= 126);
        if (c == 32) { require(!token.empty()); tokens.push_back(token); token.clear(); }
        else token.push_back(static_cast<char>(c));
    }
    require(!token.empty()); tokens.push_back(token);
    return tokens;
}
inline Text canonical(const Tokens& tokens) {
    Text text;
    for (const auto& t : tokens) { if (!text.empty()) text += ' '; text += t; }
    text += '\n'; return text;
}

struct DirectRam { U tick, used, available, commit; };
struct Metrics { U ram, vram, available, commit; };
struct Sample { U seq, start, elapsed; Metrics metrics; };

class Session {
    enum class State { challenge, ready, get, live, stop, final, complete };
    const Tokens bound_;
    State state_ = State::challenge;
    std::set<Text> nonces_;
    Text nonce_;
    std::size_t phase_ = 0;
    bool previous_ = false, begun_ = false, accepted_ = false, checked_ = false, high_ = false, failed_ = false;
    U first_ = 0, last_ = 0, request_ = 0, received_ = 0, remaining_ = 0, checked_at_ = 0;
    Sample prev_{};
    static constexpr std::array<const char*, 8> phases_{
        "RECOVERY-ROOT","ACCOUNT-CREATE","STAGE-CREATE","STAGE-EVIDENCE",
        "STAGE-REMOVE","ACCOUNT-ARCHIVE","STAGE-EVIDENCE-FINALIZE","FINAL-VERIFY"};
    static const char* verb(State s) {
        switch (s) {
            case State::challenge: return "STAGE-SAMPLE-CHALLENGE";
            case State::ready: return "STAGE-SAMPLE-READY";
            case State::get: return "STAGE-SAMPLE-GET";
            case State::live: return "STAGE-SAMPLE-LIVE";
            case State::stop: return "STAGE-SAMPLE-STOP";
            case State::final: return "STAGE-SAMPLE-FINAL";
            default: throw Rejected();
        }
    }
    void clock(U now) {
        if (!begun_) { begun_ = true; first_ = now; }
        else require(now >= last_);
        require(now >= first_ && now - first_ < 240000);
        last_ = now;
    }
    void nonce(const Text& value) {
        hexpin(value, 64);
        require(nonces_.insert(value).second);
        nonce_ = value;
    }
    bool fresh(U now) const { return accepted_ && now >= received_ && now - received_ < remaining_; }
    void reply(U age, U now) {
        require(now >= request_ && now - request_ < 5000);
        const U transfer = now - request_;
        require(age < 5000 - transfer);
        received_ = now; remaining_ = 5000 - age - transfer; accepted_ = true;
    }
    void metrics(const Metrics& m) const {
        require(m.ram <= 12732 && m.vram <= 4800 && m.available >= 768 && m.commit >= 768);
        const Metrics p = prev_.metrics;
        if (previous_) require(m.ram >= p.ram && m.vram >= p.vram && m.available <= p.available && m.commit <= p.commit);
    }
    static bool hold(const Tokens& a, std::size_t offset) {
        return a[offset]=="HOLD" && a[offset+1]=="0" && a[offset+2]=="0";
    }
public:
    explicit Session(const Tokens& pins) : bound_(binding(pins)) {}
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    bool failed() const { return failed_; }
    bool shape_complete() const { return !failed_ && state_ == State::complete && checked_; }
    static constexpr bool authenticated_transport = false, native_evidence = false,
        authorizes_dispatch = false, complete_inventory = false;
    static constexpr const char* decision = "HOLD";

    void require_current(U now, const DirectRam& ram) {
        try {
            require(!failed_); clock(now);
            require((state_ == State::get || state_ == State::stop || state_ == State::complete) && fresh(now));
            require(ram.tick == now && ram.used <= 12732 && ram.available >= 768 && ram.commit >= 768);
            checked_ = true; checked_at_ = now;
        } catch (...) { failed_ = true; throw Rejected(); }
    }
    void assert_synthetic_high_final_verified(U now, bool assertion) {
        try {
            require(!failed_ && state_ == State::stop && phase_ == 8 && checked_ && assertion);
            clock(now); require(checked_at_ == now && fresh(now)); high_ = true;
        } catch (...) { failed_ = true; throw Rejected(); }
    }
    Text accept(const Text& frame, U now) {
        try {
            require(!failed_); clock(now);
            const Tokens t = tokenize(frame);
            require(t.size() >= 10 && t[0] == verb(state_));
            require(binding(Tokens(t.begin()+1, t.begin()+9)) == bound_);
            const Tokens a(t.begin()+9, t.end());
            switch (state_) {
            case State::challenge:
                require(a.size() == 1); nonce(a[0]); request_ = now; state_ = State::ready; break;
            case State::ready:
                require(a.size() == 1 && a[0] == nonce_ && now >= request_ && now-request_ < 5000);
                state_ = State::get; break;
            case State::get:
                require(a.size() == 4 && phase_ < 8 && (phase_ == 0 || (checked_ && fresh(now))));
                checked_ = false; ++phase_;
                require(a[0] == phases_[phase_-1] && a[1] == std::to_string(phase_));
                require(number(a[3], 241) == (previous_ ? prev_.seq : 0));
                nonce(a[2]); request_ = now; state_ = State::live; break;
            case State::live: {
                require(a.size() == 15 && a[0] == phases_[phase_-1] && a[1] == std::to_string(phase_) && a[2] == nonce_ && hold(a,12));
                const U seq=number(a[3],241), cut=number(a[4]), start=number(a[5]), elapsed=number(a[6]), age=number(a[7]);
                require(seq >= 1 && cut <= start && start <= elapsed && elapsed < 240000 && age == elapsed-start);
                if (previous_) require(seq > prev_.seq && cut >= prev_.elapsed && start > prev_.start && elapsed >= prev_.elapsed);
                const Metrics m{number(a[8]),number(a[9]),number(a[10]),number(a[11])};
                metrics(m); reply(age,now); prev_ = Sample{seq,start,elapsed,m}; previous_ = true;
                state_ = phase_ == 8 ? State::stop : State::get; break;
            }
            case State::stop:
                require(checked_ && high_ && fresh(now) && a.size() == 3 && a[0] == "9" && number(a[2],241) == prev_.seq);
                nonce(a[1]); request_=now; checked_=false; state_=State::final; break;
            case State::final: {
                require(a.size()==16 && a[0]=="9" && a[1]==nonce_ && a[10]=="1" && a[11]=="1" && a[12]=="0" && hold(a,13));
                const U samples=number(a[2],241), seq=number(a[3],241), elapsed=number(a[4]), age=number(a[5]);
                require(samples==seq && seq>=8 && seq>=prev_.seq && elapsed>=prev_.elapsed && elapsed<240000 && age<=elapsed && elapsed-age>=prev_.start);
                const Metrics m{number(a[6]),number(a[7]),number(a[8]),number(a[9])};
                // FINAL must fit both its own transfer/age budget and the
                // original phase-8 LIVE window; STOP never renews it.
                require(fresh(now));
                const U prior_remaining = remaining_ - (now - received_);
                metrics(m); reply(age,now);
                if (prior_remaining < remaining_) remaining_ = prior_remaining;
                state_=State::complete; break;
            }
            default: throw Rejected();
            }
            const Text out=canonical(t); require(out==frame); return out;
        } catch (...) { failed_=true; throw Rejected(); }
    }
};
} // namespace stage_frame_v2
