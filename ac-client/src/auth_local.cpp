#include <winsock2.h>
#include <ws2tcpip.h>
#include <string>
#include <vector>
#include <iostream>
#include "../common/obf_str.hpp"

#pragma comment(lib, "ws2_32.lib")

namespace auth {

    bool start_callback_server(int& assigned_port) {
        WSADATA wsaData;
        int iResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
        if (iResult != 0) {
            return false;
        }

        struct addrinfo* result = NULL;
        struct addrinfo hints;

        ZeroMemory(&hints, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        hints.ai_flags = AI_PASSIVE;

        // Port 0 lets the OS assign a free port from the ephemeral range
        iResult = getaddrinfo(NULL, "0", &hints, &result);
        if (iResult != 0) {
            WSACleanup();
            return false;
        }

        SOCKET ListenSocket = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
        if (ListenSocket == INVALID_SOCKET) {
            freeaddrinfo(result);
            WSACleanup();
            return false;
        }

        iResult = bind(ListenSocket, result->ai_addr, (int)result->ai_addrlen);
        if (iResult == SOCKET_ERROR) {
            freeaddrinfo(result);
            closesocket(ListenSocket);
            WSACleanup();
            return false;
        }

        // Retrieve the assigned port
        struct sockaddr_in sin;
        int len = sizeof(sin);
        if (getsockname(ListenSocket, (struct sockaddr*)&sin, &len) == -1) {
             // Handle error
        }
        assigned_port = ntohs(sin.sin_port);

        freeaddrinfo(result);

        iResult = listen(ListenSocket, SOMAXCONN);
        if (iResult == SOCKET_ERROR) {
            closesocket(ListenSocket);
            WSACleanup();
            return false;
        }

        // TODO: Start accept loop in a new thread
        return true;
    }
}
