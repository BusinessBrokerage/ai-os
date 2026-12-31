#include "issuer.hpp"
using namespace scope_v2_ordinary_peer::issuer_policy;
static_assert(displayable("run 123\nmanifest abc"));
static_assert(!displayable(""));
static_assert(!displayable(" \n"));
static_assert(!displayable(std::string_view("run\0extra",9)));
static_assert(!displayable("a\rb"));
static_assert(!displayable("a\x1b"));
static_assert(active(10,11,15));
static_assert(!active(10,9,15));
static_assert(!active(10,15,15));
static_assert(!active(10,10,240011));
static_assert(!active(UINT64_MAX,0,1));
static_assert(assertion_shape(37,5));
static_assert(!assertion_shape(36,5));
static_assert(!assertion_shape(38,5));
constexpr bool only_verified() {
    for (int i=0;i<256;++i)
        if (assertion_shape(37,static_cast<unsigned char>(i))!=(i==5)) return false;
    return true;
}
static_assert(only_verified());
