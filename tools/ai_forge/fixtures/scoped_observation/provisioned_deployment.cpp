#include "deployment.hpp"
#include "scope_v2_authority.hpp"
#include "windows_service_w3b_startup_contract.hpp"
#include <cstddef>

#if !defined(AIOS_REVIEWED_RUN) || !defined(AIOS_REVIEWED_OWNER) || \
    !defined(AIOS_REVIEWED_CHILD) || !defined(AIOS_REVIEWED_CLOSURE) || \
    !defined(AIOS_REVIEWED_ACTOR) || !defined(AIOS_REVIEWED_OBSERVER)
#error "All AIOS_REVIEWED_* deployment pins must be provided at build time."
#endif

#define AIOS_STR_IMPL(x) #x
#define AIOS_STR(x) AIOS_STR_IMPL(x)
#define AIOS_WSTR_IMPL(x) L"" x
#define AIOS_WSTR(x) AIOS_WSTR_IMPL(x)

namespace scope_v2_ordinary_peer {
namespace {
constexpr std::wstring_view kReviewedRun = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_RUN));
constexpr std::wstring_view kReviewedOwner = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_OWNER));
constexpr std::wstring_view kReviewedChild = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_CHILD));
constexpr std::wstring_view kReviewedClosure = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_CLOSURE));
constexpr std::wstring_view kReviewedActor = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_ACTOR));
constexpr std::wstring_view kReviewedObserver = AIOS_WSTR(AIOS_STR(AIOS_REVIEWED_OBSERVER));

constexpr bool sid_shape_const(std::wstring_view s) noexcept {
    if (s.size() < 14 || s.size() > 80 || s.substr(0, 9) != L"S-1-5-21-") return false;
    std::size_t i = 9;
    unsigned fields = 0;
    while (i < s.size()) {
        const std::size_t start = i;
        std::uint64_t value = 0;
        while (i < s.size() && s[i] >= L'0' && s[i] <= L'9') {
            value = value * 10u + static_cast<unsigned>(s[i] - L'0');
            if (value > 0xffffffffu) return false;
            ++i;
        }
        if (i == start || value == 0 || (i - start > 1 && s[start] == L'0')) return false;
        ++fields;
        if (i == s.size()) break;
        if (s[i++] != L'-' || i == s.size()) return false;
    }
    return fields == 4;
}

static_assert(scope_v2_authority::hex(kReviewedRun, 32));
static_assert(sid_shape_const(kReviewedOwner));
static_assert(scope_v2_authority::hex(kReviewedChild, 64));
static_assert(scope_v2_authority::hex(kReviewedClosure, 64));
static_assert(scope_v2_authority::hex(kReviewedActor, 64));
static_assert(scope_v2_authority::hex(kReviewedObserver, 64));
} // namespace

Deployment reviewed_deployment() {
    Deployment d{
        std::wstring(kReviewedRun),
        std::wstring(kReviewedOwner),
        std::wstring(kReviewedChild),
        std::wstring(kReviewedClosure),
        std::wstring(kReviewedActor),
        std::wstring(kReviewedObserver)
    };
    if (!w3b_startup::sid(d.owner)) return {};
    return d;
}

} // namespace scope_v2_ordinary_peer
