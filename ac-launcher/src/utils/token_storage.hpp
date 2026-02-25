#pragma once

#include <string>
#include <windows.h>

class TokenStorage {
public:
    static std::string GetTokenPath();
    static bool StoreToken(const std::string& token);
    static bool LoadToken(std::string& token);
    static bool TokenExists();
    static bool DeleteToken();
};
