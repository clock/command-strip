// winsock2.h must be included before windows.h to avoid conflicts
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>  // include windows.h here in the implementation file
#include <wincrypt.h>  // for CryptStringToBinaryA

#include "auth_callback_server.hpp"
#include "obf_str.hpp"
#include <sstream>
#include <regex>
#include <algorithm>
#include <random>
#include <thread>
#include <chrono>
#include <iostream>
#include <vector>
#include "../common/json_utils.hpp"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "crypt32.lib")  // for CryptStringToBinaryA

auth_callback_server::auth_callback_server()
    : m_running(false)
    , m_listen_socket(INVALID_SOCKET)
    , m_port(0)
    , m_winsock_initialized(false)
    , m_token_received(false)
{
}

auth_callback_server::~auth_callback_server()
{
    // set running to false first to signal thread to stop
    m_running = false;
    
    // close socket to wake up accept() if it's blocking
    if (m_listen_socket != INVALID_SOCKET)
    {
        closesocket(m_listen_socket);
        m_listen_socket = INVALID_SOCKET;
    }
    
    // wait for thread to finish (with timeout protection)
    if (m_server_thread.joinable())
    {
        // give thread a moment to finish
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (m_server_thread.joinable())
        {
            m_server_thread.join();
        }
    }
    
    // cleanup winsock if we initialized it
    if (m_winsock_initialized)
    {
        WSACleanup();
        m_winsock_initialized = false;
    }
}

int auth_callback_server::find_available_port()
{
    // try random ports in range 49152-65535 (dynamic/private ports)
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(49152, 65535);
    
    for (int attempts = 0; attempts < 10; attempts++)
    {
        int test_port = dis(gen);
        
        // try to bind to this port
        SOCKET test_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (test_socket == INVALID_SOCKET)
            continue;
        
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        InetPtonA(AF_INET, OBF_("127.0.0.1"), &addr.sin_addr);
        addr.sin_port = htons((unsigned short)test_port);
        
        int opt = 1;
        setsockopt(test_socket, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
        
        if (bind(test_socket, (sockaddr*)&addr, sizeof(addr)) == 0)
        {
            closesocket(test_socket);
            return test_port;
        }
        
        closesocket(test_socket);
    }
    
    return 0;  // failed to find port
}

int auth_callback_server::start(token_callback callback)
{
    if (m_running.load())
        return 0;
    
    m_callback = callback;
    m_token_received = false;
    
    // initialize winsock
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0)
    {
        return 0;
    }
    m_winsock_initialized = true;
    
    // find available port
    m_port = find_available_port();
    if (m_port == 0)
    {
        WSACleanup();
        m_winsock_initialized = false;
        return 0;
    }
    
    // create socket
    m_listen_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (m_listen_socket == INVALID_SOCKET)
    {
        WSACleanup();
        m_winsock_initialized = false;
        return 0;
    }
    
    // set socket options (reuse address)
    int opt = 1;
    setsockopt(m_listen_socket, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    
    // bind to localhost:port
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    InetPtonA(AF_INET, OBF_("127.0.0.1"), &addr.sin_addr);
    addr.sin_port = htons((unsigned short)m_port);
    
    if (bind(m_listen_socket, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR)
    {
        closesocket(m_listen_socket);
        m_listen_socket = INVALID_SOCKET;
        WSACleanup();
        m_winsock_initialized = false;
        return 0;
    }
    
    // listen (only accept one connection)
    if (listen(m_listen_socket, 1) == SOCKET_ERROR)
    {
        closesocket(m_listen_socket);
        m_listen_socket = INVALID_SOCKET;
        WSACleanup();
        m_winsock_initialized = false;
        return 0;
    }
    
    m_running = true;
    m_server_thread = std::thread(&auth_callback_server::server_thread, this);
    
    return m_port;
}

void auth_callback_server::stop()
{
    if (!m_running.load())
        return;
    
    m_running = false;
    
    // close socket to wake up accept()
    if (m_listen_socket != INVALID_SOCKET)
    {
        closesocket(m_listen_socket);
        m_listen_socket = INVALID_SOCKET;
    }
    
    // wait for thread to finish
    if (m_server_thread.joinable())
    {
        m_server_thread.join();
    }
    
    // cleanup winsock
    if (m_winsock_initialized)
    {
        WSACleanup();
        m_winsock_initialized = false;
    }
}

void auth_callback_server::server_thread()
{
    // only accept one connection (one-time use)
    sockaddr_in client_addr = {};
    int client_addr_len = sizeof(client_addr);
    
    SOCKET client_socket = accept(m_listen_socket, (sockaddr*)&client_addr, &client_addr_len);
    
    if (client_socket == INVALID_SOCKET)
    {
        m_running = false;
        return;
    }
    
    // verify it's from localhost (security check)
    sockaddr_in localhost_addr = {};
    localhost_addr.sin_family = AF_INET;
    InetPtonA(AF_INET, OBF_("127.0.0.1"), &localhost_addr.sin_addr);
    if (client_addr.sin_addr.s_addr != localhost_addr.sin_addr.s_addr)
    {
        closesocket(client_socket);
        m_running = false;
        return;
    }
    
    // handle client
    handle_client(client_socket);
    closesocket(client_socket);
    
    // mark as stopped (don't call stop() from thread - let destructor handle cleanup)
    m_running = false;
    
    // close socket
    if (m_listen_socket != INVALID_SOCKET)
    {
        closesocket(m_listen_socket);
        m_listen_socket = INVALID_SOCKET;
    }
}

void auth_callback_server::handle_client(SOCKET client_socket)
{
    // read request
    char buffer[4096] = {};
    int bytes_received = recv(client_socket, buffer, sizeof(buffer) - 1, 0);
    
    if (bytes_received <= 0)
        return;
    
    buffer[bytes_received] = '\0';
    std::string request(buffer);
    
    #ifdef _DEBUG
    // log first 200 chars of request for debugging (both debug output and console)
    std::string request_preview = request.length() > 200 ? request.substr(0, 200) + "..." : request;
    OutputDebugStringA(("[Auth Callback] Received request: " + request_preview + "\n").c_str());
    std::wcout << L"[Auth Callback] Received request (first 200 chars): " << std::wstring(request_preview.begin(), request_preview.end()) << std::endl;
    #endif
    
    // parse url from request (GET /callback?token=...)
    std::string url = parse_token_from_url(request);
    if (url.empty())
    {
        #ifdef _DEBUG
        OutputDebugStringA("[Auth Callback] Failed to parse URL from request\n");
        std::wcout << L"[Auth Callback] ERROR: Failed to parse URL from request" << std::endl;
        std::wcout << L"[Auth Callback] Request preview: " << std::wstring(request.substr(0, 500).begin(), request.substr(0, 500).end()) << std::endl;
        #endif
        // send error response with more details
        std::string error_html = "<!DOCTYPE html><html><head><title>Error</title></head><body><h1>400 Bad Request</h1><p>Failed to parse callback URL. Please check the debug output.</p></body></html>";
        std::ostringstream response;
        response << "HTTP/1.1 400 Bad Request\r\n"
                 << "Content-Type: text/html\r\n"
                 << "Content-Length: " << error_html.length() << "\r\n"
                 << "\r\n"
                 << error_html;
        send(client_socket, response.str().c_str(), (int)response.str().length(), 0);
        return;
    }
    
    #ifdef _DEBUG
    OutputDebugStringA(("[Auth Callback] Parsed URL: " + url + "\n").c_str());
    std::wcout << L"[Auth Callback] Parsed URL: " << std::wstring(url.begin(), url.end()) << std::endl;
    #endif
    
    // parse token from url: token=base64url_encoded_json
    // token might be URL-encoded, so we need to extract it properly
    size_t token_start = url.find("token=");
    if (token_start == std::string::npos)
    {
        #ifdef _DEBUG
        OutputDebugStringA("[Auth Callback] token= not found in URL\n");
        std::wcout << L"[Auth Callback] ERROR: token= not found in parsed URL" << std::endl;
        std::wcout << L"[Auth Callback] Parsed URL was: " << std::wstring(url.begin(), url.end()) << std::endl;
        #endif
        // invalid format - send error response
        std::string error_html = "<!DOCTYPE html><html><head><title>Error</title></head><body><h1>400 Bad Request</h1><p>Token parameter not found in callback URL.</p></body></html>";
        std::ostringstream response;
        response << "HTTP/1.1 400 Bad Request\r\n"
                 << "Content-Type: text/html\r\n"
                 << "Content-Length: " << error_html.length() << "\r\n"
                 << "\r\n"
                 << error_html;
        send(client_socket, response.str().c_str(), (int)response.str().length(), 0);
        return;
    }
    
    // extract token value (everything after "token=" until next & or end of string)
    size_t token_value_start = token_start + 6; // length of "token="
    size_t token_value_end = url.find('&', token_value_start);
    if (token_value_end == std::string::npos)
    {
        // also check for fragment (#)
        token_value_end = url.find('#', token_value_start);
    }
    if (token_value_end == std::string::npos)
    {
        token_value_end = url.length();
    }
    
    std::string token_encoded = url.substr(token_value_start, token_value_end - token_value_start);
    
    #ifdef _DEBUG
    std::string token_preview = token_encoded.length() > 50 ? token_encoded.substr(0, 50) + "..." : token_encoded;
    OutputDebugStringA(("[Auth Callback] Extracted token (encoded): " + token_preview + "\n").c_str());
    std::wcout << L"[Auth Callback] Extracted token (encoded, length: " << token_encoded.length() << L")" << std::endl;
    #endif
    
    // url decode
    std::string token_url_decoded;
    token_url_decoded.reserve(token_encoded.length());  // pre-allocate to avoid reallocations
    for (size_t i = 0; i < token_encoded.length(); i++)
    {
        if (token_encoded[i] == '%' && i + 2 < token_encoded.length())
        {
            int hex_val = 0;
            std::istringstream hex_stream(token_encoded.substr(i + 1, 2));
            hex_stream >> std::hex >> hex_val;
            token_url_decoded += static_cast<char>(hex_val);
            i += 2;
        }
        else if (token_encoded[i] == '+')
        {
            token_url_decoded += ' ';
        }
        else
        {
            token_url_decoded += token_encoded[i];
        }
    }
    
    #ifdef _DEBUG
    std::wcout << L"[Auth Callback] URL decoded token (length: " << token_url_decoded.length() << L")" << std::endl;
    #endif
    
    // decode base64url to get json
    // base64url uses - and _ instead of + and /
    std::string base64 = token_url_decoded;
    std::replace(base64.begin(), base64.end(), '-', '+');
    std::replace(base64.begin(), base64.end(), '_', '/');
    
    #ifdef _DEBUG
    std::wcout << L"[Auth Callback] Converted to base64 (length: " << base64.length() << L")" << std::endl;
    #endif
    
    // add padding if needed
    while (base64.length() % 4 != 0)
    {
        base64 += '=';
    }
    
    #ifdef _DEBUG
    std::wcout << L"[Auth Callback] Base64 with padding (length: " << base64.length() << L")" << std::endl;
    #endif
    
    // decode base64 using Windows CryptStringToBinary (more reliable than manual decoder)
    std::string token_json;
    try
    {
        // use Windows API for base64 decoding (more reliable)
        DWORD decoded_len = 0;
        if (!CryptStringToBinaryA(base64.c_str(), static_cast<DWORD>(base64.length()), CRYPT_STRING_BASE64, nullptr, &decoded_len, nullptr, nullptr))
        {
            #ifdef _DEBUG
            std::wcout << L"[Auth Callback] ERROR: CryptStringToBinaryA failed to get size" << std::endl;
            #endif
            throw std::runtime_error("Failed to get decoded size");
        }
        
        std::vector<BYTE> decoded_data(decoded_len);
        if (!CryptStringToBinaryA(base64.c_str(), static_cast<DWORD>(base64.length()), CRYPT_STRING_BASE64, decoded_data.data(), &decoded_len, nullptr, nullptr))
        {
            #ifdef _DEBUG
            std::wcout << L"[Auth Callback] ERROR: CryptStringToBinaryA failed to decode" << std::endl;
            #endif
            throw std::runtime_error("Failed to decode base64");
        }
        
        token_json.assign(reinterpret_cast<const char*>(decoded_data.data()), decoded_len);
        
        // check if we got any data and it's a reasonable size (prevent buffer overflow)
        if (token_json.empty() || token_json.length() > 4096)  // max 4KB for token JSON
        {
            #ifdef _DEBUG
            std::wcout << L"[Auth Callback] ERROR: Base64 decode failed - empty result or too large (length: " << token_json.length() << L")" << std::endl;
            #endif
            // decode failed - empty result or too large
            std::string response = "HTTP/1.1 400 Bad Request\r\n"
                                   "Content-Type: text/html\r\n"
                                   "Content-Length: 0\r\n"
                                   "\r\n";
            send(client_socket, response.c_str(), (int)response.length(), 0);
            return;
        }
        
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] Base64 decoded JSON (length: " << token_json.length() << L")" << std::endl;
        std::string json_preview = token_json.length() > 100 ? token_json.substr(0, 100) + "..." : token_json;
        std::wcout << L"[Auth Callback] JSON preview: " << std::wstring(json_preview.begin(), json_preview.end()) << std::endl;
        #endif
    }
    catch (const std::exception& e)
    {
        // decode failed - send error response
        std::string response = "HTTP/1.1 400 Bad Request\r\n"
                               "Content-Type: text/html\r\n"
                               "Content-Length: 0\r\n"
                               "\r\n";
        send(client_socket, response.c_str(), (int)response.length(), 0);
        return;
    }
    catch (...)
    {
        // decode failed - unknown error
        std::string response = "HTTP/1.1 400 Bad Request\r\n"
                               "Content-Type: text/html\r\n"
                               "Content-Length: 0\r\n"
                               "\r\n";
        send(client_socket, response.c_str(), (int)response.length(), 0);
        return;
    }
    
    // parse json
    json_utils::json_object token_data;
    try
    {
        if (token_json.empty())
        {
            #ifdef _DEBUG
            std::wcout << L"[Auth Callback] ERROR: token_json is empty after base64 decode" << std::endl;
            #endif
            // empty json - send error
            std::string response = "HTTP/1.1 400 Bad Request\r\n"
                                   "Content-Type: text/html\r\n"
                                   "Content-Length: 0\r\n"
                                   "\r\n";
            send(client_socket, response.c_str(), (int)response.length(), 0);
            return;
        }
        
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] Parsing JSON..." << std::endl;
        #endif
        
        token_data = json_utils::parse(token_json);
        
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] JSON parsed successfully, found " << token_data.size() << L" keys" << std::endl;
        #endif
    }
    catch (const std::exception& e)
    {
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] ERROR: Exception parsing JSON: " << e.what() << std::endl;
        #endif
        // invalid json - send error
        std::string response = "HTTP/1.1 400 Bad Request\r\n"
                               "Content-Type: text/html\r\n"
                               "Content-Length: 0\r\n"
                               "\r\n";
        send(client_socket, response.c_str(), (int)response.length(), 0);
        return;
    }
    catch (...)
    {
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] ERROR: Unknown exception parsing JSON" << std::endl;
        #endif
        // invalid json - unknown error
        std::string response = "HTTP/1.1 400 Bad Request\r\n"
                               "Content-Type: text/html\r\n"
                               "Content-Length: 0\r\n"
                               "\r\n";
        send(client_socket, response.c_str(), (int)response.length(), 0);
        return;
    }
    
    // safely extract token data with bounds checking
    std::string steamid;
    std::string token_value;
    int64_t expires_at = 0;
    
    auto steamid_it = token_data.find("steamid");
    if (steamid_it != token_data.end())
    {
        steamid = steamid_it->second;
    }
    
    auto token_it = token_data.find("token");
    if (token_it != token_data.end())
    {
        token_value = token_it->second;
    }
    
    auto expires_it = token_data.find("expires_at");
    if (expires_it != token_data.end())
    {
        try
        {
            expires_at = std::stoll(expires_it->second);
        }
        catch (const std::exception&)
        {
            expires_at = 0;
        }
        catch (...)
        {
            expires_at = 0;
        }
    }
    
    // validate that we have required fields
    if (token_value.empty())
    {
        // missing token - send error
        std::string response = "HTTP/1.1 400 Bad Request\r\n"
                               "Content-Type: text/html\r\n"
                               "Content-Length: 0\r\n"
                               "\r\n";
        send(client_socket, response.c_str(), (int)response.length(), 0);
        return;
    }
    
    // send success response (no redirect - watchdog handles this)
    std::string html_response = 
        "<!DOCTYPE html>"
        "<html>"
        "<head>"
        "<title>Authentication Successful</title>"
        "</head>"
        "<body>"
        "<h1>Authentication Successful</h1>"
        "<p>You can close this window.</p>"
        "</body>"
        "</html>";
    
    std::ostringstream response;
    response << "HTTP/1.1 200 OK\r\n"
            << "Content-Type: text/html\r\n"
            << "Content-Length: " << html_response.length() << "\r\n"
            << "\r\n"
            << html_response;
    
    send(client_socket, response.str().c_str(), (int)response.str().length(), 0);
    
    // call callback with token (only once)
    #ifdef _DEBUG
    std::wcout << L"[Auth Callback] About to call callback. token_value empty: " << (token_value.empty() ? L"yes" : L"no") 
               << L", steamid empty: " << (steamid.empty() ? L"yes" : L"no") 
               << L", callback exists: " << (m_callback ? L"yes" : L"no")
               << L", token_received: " << (m_token_received ? L"yes" : L"no") << std::endl;
    #endif
    
    if (m_callback && !token_value.empty() && !m_token_received)
    {
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] Calling callback with token..." << std::endl;
        #endif
        m_token_received = true;
        m_callback(token_value, steamid, expires_at);
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] Callback completed" << std::endl;
        #endif
    }
    else
    {
        #ifdef _DEBUG
        std::wcout << L"[Auth Callback] WARNING: Not calling callback - conditions not met" << std::endl;
        #endif
    }
}

std::string auth_callback_server::parse_token_from_url(const std::string& request)
{
    // look for GET /callback?token=... (case-insensitive, flexible whitespace)
    // try multiple regex patterns to handle different request formats
    std::regex url_regex1(R"(GET\s+/callback\?([^\s]+))", std::regex_constants::icase);
    std::regex url_regex2(R"(GET\s+/callback\?([^\s\r\n]+))", std::regex_constants::icase);
    std::regex url_regex3(R"((?:GET|POST)\s+[^\s]+\?([^\s\r\n]+))", std::regex_constants::icase);
    
    std::smatch match;
    
    // try first pattern (standard GET /callback?token=...)
    if (std::regex_search(request, match, url_regex1))
    {
        return match[1].str();
    }
    
    // try second pattern (with newline handling)
    if (std::regex_search(request, match, url_regex2))
    {
        return match[1].str();
    }
    
    // try third pattern (more flexible, any method)
    if (std::regex_search(request, match, url_regex3))
    {
        std::string query_string = match[1].str();
        // check if it contains token=
        if (query_string.find("token=") != std::string::npos)
        {
            return query_string;
        }
    }
    
    // fallback: manual parsing
    // find the first line (request line)
    size_t first_line_end = request.find('\n');
    if (first_line_end == std::string::npos)
        first_line_end = request.find('\r');
    if (first_line_end == std::string::npos)
        first_line_end = request.length();
    
    std::string first_line = request.substr(0, first_line_end);
    
    // look for /callback? in the first line
    size_t callback_pos = first_line.find("/callback?");
    if (callback_pos != std::string::npos)
    {
        size_t query_start = callback_pos + 10; // length of "/callback?"
        size_t query_end = first_line.find(' ', query_start);
        if (query_end == std::string::npos)
            query_end = first_line.find('\r', query_start);
        if (query_end == std::string::npos)
            query_end = first_line.find('\n', query_start);
        if (query_end == std::string::npos)
            query_end = first_line.length();
        
        return first_line.substr(query_start, query_end - query_start);
    }
    
    return "";
}

