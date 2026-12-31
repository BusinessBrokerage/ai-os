#pragma once
#include <string>
namespace scope_v2_ordinary_peer {
// Controller pins the independent observer built first. No runtime override.
struct Deployment {
    std::wstring run, owner, child, closure, actor, observer;
};
Deployment reviewed_deployment();
}
