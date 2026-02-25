#pragma once

#include <string>

class AuthFlow {
public:
    static std::string GetSessionToken();

private:
    static std::string PerformLogin();
    // Inlined into PerformLogin: static std::string RunCallbackServer();
};
