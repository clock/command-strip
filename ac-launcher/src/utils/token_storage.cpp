#include "token_storage.hpp"
#include <shlobj.h>
#include <fstream>
#include <vector>
#include <filesystem>

#pragma comment(lib, "crypt32.lib")

namespace fs = std::filesystem;

std::string TokenStorage::GetTokenPath() {
    wchar_t appdata_path[MAX_PATH];
    if (SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, appdata_path) != S_OK) {
        return "";
    }

    fs::path dir_path = fs::path(appdata_path) / "CommandStrip";
    if (!fs::exists(dir_path)) {
        fs::create_directories(dir_path);
    }
    
    return (dir_path / "token.dat").string();
}

bool TokenStorage::StoreToken(const std::string& token) {
    if (token.empty()) return false;

    // Encrypt with DPAPI
    DATA_BLOB data_in = {};
    DATA_BLOB data_out = {};
    
    data_in.pbData = (BYTE*)token.data();
    data_in.cbData = (DWORD)token.length();

    if (!CryptProtectData(&data_in, L"CommandStrip_Token", nullptr, nullptr, nullptr, 0, &data_out)) {
        return false;
    }

    // Write to file
    std::string path = GetTokenPath();
    if (path.empty()) {
        LocalFree(data_out.pbData);
        return false;
    }

    std::ofstream file(path, std::ios::binary);
    if (!file.is_open()) {
        LocalFree(data_out.pbData);
        return false;
    }

    file.write((const char*)data_out.pbData, data_out.cbData);
    file.close();

    LocalFree(data_out.pbData);
    return true;
}

bool TokenStorage::LoadToken(std::string& token) {
    std::string path = GetTokenPath();
    if (path.empty() || !fs::exists(path)) return false;

    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;
    
    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);

    if (size <= 0) return false;

    std::vector<BYTE> encrypted_data(size);
    if (!file.read((char*)encrypted_data.data(), size)) return false;

    // Decrypt
    DATA_BLOB data_in = {};
    DATA_BLOB data_out = {};
    
    data_in.pbData = encrypted_data.data();
    data_in.cbData = (DWORD)size;

    if (!CryptUnprotectData(&data_in, nullptr, nullptr, nullptr, nullptr, 0, &data_out)) {
        return false;
    }

    token.assign((char*)data_out.pbData, data_out.cbData);
    LocalFree(data_out.pbData);

    return !token.empty();
}

bool TokenStorage::TokenExists() {
    std::string path = GetTokenPath();
    return !path.empty() && fs::exists(path);
}

bool TokenStorage::DeleteToken() {
    std::string path = GetTokenPath();
    if (path.empty()) return false;
    return fs::remove(path);
}
