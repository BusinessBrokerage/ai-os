#include "issuer_policy.hpp"
#include <cstdint>
#include <string_view>

using namespace scope_v2_ordinary_peer::issuer_policy;

static_assert(displayable("run 123\nmanifest abc"));
static_assert(!displayable(""));
static_assert(!displayable(" \n"));
static_assert(!displayable(std::string_view("run\0extra", 9)));
static_assert(!displayable("a\rb"));
static_assert(!displayable("a\x1b"));
static_assert(active(10, 11, 15));
static_assert(!active(10, 9, 15));
static_assert(!active(10, 15, 15));
static_assert(!active(10, 10, 240011));
static_assert(!active(UINT64_MAX, 0, 1));
static_assert(assertion_shape(37, 5));
static_assert(!assertion_shape(36, 5));
static_assert(!assertion_shape(38, 5));

constexpr bool only_verified() {
    for (int i = 0; i < 256; ++i) {
        if (assertion_shape(37, static_cast<unsigned char>(i)) != (i == 5)) return false;
    }
    return true;
}
static_assert(only_verified());

static_assert(is_base64url_challenge("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_"));
static_assert(!is_base64url_challenge("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-"));
static_assert(!is_base64url_challenge("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_="));
static_assert(!is_base64url_challenge("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678+/"));
static_assert(!is_base64url_challenge(""));

constexpr unsigned char kExpected[] =
    "{\"type\":\"webauthn.get\",\"challenge\":\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_\","
    "\"origin\":\"https://aios-observation.localhost\",\"crossOrigin\":false}";
constexpr unsigned char kTampered[] =
    "{\"type\":\"webauthn.get\",\"challenge\":\"BBCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_\","
    "\"origin\":\"https://aios-observation.localhost\",\"crossOrigin\":false}";
constexpr unsigned char kExtra[] =
    "{\"type\":\"webauthn.get\",\"challenge\":\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_\","
    "\"origin\":\"https://aios-observation.localhost\",\"crossOrigin\":false} ";
constexpr std::string_view kExpectedView(
    "{\"type\":\"webauthn.get\",\"challenge\":\"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef012345678-_\","
    "\"origin\":\"https://aios-observation.localhost\",\"crossOrigin\":false}");

static_assert(returned_client_data_valid(6, 6, kExpected, static_cast<unsigned long>(kExpectedView.size()), false, kExpectedView));
static_assert(returned_client_data_valid(6, 6, kExpected, static_cast<unsigned long>(kExpectedView.size()), true, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, kTampered, static_cast<unsigned long>(kExpectedView.size()), false, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, kExpected, static_cast<unsigned long>(kExpectedView.size() - 1), false, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, kExtra, static_cast<unsigned long>(kExpectedView.size() + 1), false, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, nullptr, static_cast<unsigned long>(kExpectedView.size()), false, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, kExpected, 0, false, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, nullptr, 0, true, kExpectedView));
static_assert(returned_client_data_valid(6, 6, nullptr, 0, false, kExpectedView));
static_assert(returned_client_data_valid(5, 6, nullptr, 0, false, kExpectedView));
static_assert(returned_client_data_valid(1, 6, nullptr, 0, false, kExpectedView));
static_assert(!returned_client_data_valid(5, 6, kExpected, static_cast<unsigned long>(kExpectedView.size()), false, kExpectedView));
static_assert(!returned_client_data_valid(5, 6, nullptr, 0, true, kExpectedView));
static_assert(!returned_client_data_valid(6, 6, kExpected, static_cast<unsigned long>(kExpectedView.size()), false, ""));
constexpr char kOversized[max_client_data_size + 1]{};
static_assert(!returned_client_data_valid(6, 6, nullptr, 0, false, std::string_view(kOversized, sizeof(kOversized))));

static_assert(assertion_transport_allowed(0));
static_assert(assertion_transport_allowed(0x10));
static_assert(!assertion_transport_allowed(0x01));
static_assert(!assertion_transport_allowed(0x02));
static_assert(!assertion_transport_allowed(0x04));
static_assert(!assertion_transport_allowed(0x08));
static_assert(!assertion_transport_allowed(0x11));
