#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include "auth_flow.hpp"
#include "../utils/token_storage.hpp"
#include <windows.h>
#include <iostream>
#include <shellapi.h>

std::string AuthFlow::GetSessionToken() {
    std::string token;
    if (TokenStorage::LoadToken(token)) {
        // Ideally verify expiration here if we stored it
        std::cout << "[Launcher] Found cached session token." << std::endl;
        return token;
    }

    std::cout << "[Launcher] No valid session found. Starting login flow..." << std::endl;
    token = PerformLogin();
    
    if (!token.empty()) {
        TokenStorage::StoreToken(token);
        std::cout << "[Launcher] Login successful! Token saved." << std::endl;
    }

    return token;
}

std::string AuthFlow::PerformLogin() {
    // 1. Setup Local Server (Bind & Listen)
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "[Launcher] WSAStartup failed." << std::endl;
        return "";
    }

    SOCKET listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSocket == INVALID_SOCKET) {
        std::cerr << "[Launcher] Failed to create socket." << std::endl;
        WSACleanup();
        return "";
    }

    sockaddr_in service;
    service.sin_family = AF_INET;
    service.sin_addr.s_addr = inet_addr("127.0.0.1");
    service.sin_port = htons(1337);

    if (bind(listenSocket, (SOCKADDR*)&service, sizeof(service)) == SOCKET_ERROR) {
        std::cerr << "[Launcher] Failed to bind callback port 1337." << std::endl;
        closesocket(listenSocket);
        WSACleanup();
        return "";
    }

    if (listen(listenSocket, 1) == SOCKET_ERROR) {
        std::cerr << "[Launcher] Failed to listen on port 1337." << std::endl;
        closesocket(listenSocket);
        WSACleanup();
        return "";
    }

    std::cout << "[Launcher] Listening for callback on port 1337..." << std::endl;

    // 2. Open Browser
    std::string authUrl = "http://localhost:3000/auth/steam?callback=http://localhost:1337/";
    ShellExecuteA(NULL, "open", authUrl.c_str(), NULL, NULL, SW_SHOWNORMAL);
    
    std::cout << "[Launcher] Browser opened. Please log in..." << std::endl;

    // 3. Accept Connection
    SOCKET clientSocket = accept(listenSocket, NULL, NULL);
    if (clientSocket == INVALID_SOCKET) {
        std::cerr << "[Launcher] Accept failed." << std::endl;
        closesocket(listenSocket);
        WSACleanup();
        return "";
    }

    // Read Request
    char buf[4096] = {0};
    recv(clientSocket, buf, 4096, 0);
    std::string request(buf);

    std::string token = "";
    
    // Parse "GET /?token=XYZ HTTP/1.1"
    size_t tokenPos = request.find("token=");
    if (tokenPos != std::string::npos) {
        size_t endPos = request.find(' ', tokenPos);
        if (endPos != std::string::npos) {
            token = request.substr(tokenPos + 6, endPos - (tokenPos + 6));
        }
    }

    // Send Response
    std::string response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Login Successful</h1><p>You can close this window and return to the launcher.</p><script>window.close();</script>";
    send(clientSocket, response.c_str(), (int)response.length(), 0);

    closesocket(clientSocket);
    closesocket(listenSocket);
    WSACleanup();

    return token;
}


