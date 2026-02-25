#include "websocket_client.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <thread>
#include <atomic>
#include <vector>
#include <iostream>
#include <random>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

// Helper for parsing URL
static bool ParseUrl(const std::string& url, std::string& host, std::string& path, int& port, bool& secure) {
    size_t protocol_end = url.find("://");
    if (protocol_end == std::string::npos) return false;

    std::string protocol = url.substr(0, protocol_end);
    if (protocol == "ws") secure = false;
    else if (protocol == "wss") secure = true;
    else return false;

    size_t host_start = protocol_end + 3;
    size_t path_start = url.find('/', host_start);
    
    std::string host_port;
    if (path_start == std::string::npos) {
        host_port = url.substr(host_start);
        path = "/";
    } else {
        host_port = url.substr(host_start, path_start - host_start);
        path = url.substr(path_start);
    }

    size_t port_pos = host_port.find(':');
    if (port_pos != std::string::npos) {
        host = host_port.substr(0, port_pos);
        port = std::stoi(host_port.substr(port_pos + 1));
    } else {
        host = host_port;
        port = secure ? 443 : 80;
    }
    return true;
}

class WebSocketClientImpl {
public:
    WebSocketClientImpl() : m_connected(false), m_socket(INVALID_SOCKET), m_ssl_ctx(nullptr), m_ssl(nullptr) {}

    ~WebSocketClientImpl() {
        Disconnect();
    }

    bool Connect(const std::string& url) {
        if (m_connected) return true;
        
        std::string host, path;
        int port;
        bool secure;
        if (!ParseUrl(url, host, path, port, secure)) return false;

        m_host = host; m_path = path; m_port = port; m_secure = secure;

        std::thread([this]() {
            ConnectInternal();
        }).detach();

        return true;
    }

    void Disconnect() {
        m_connected = false;
        if (m_ssl) { SSL_shutdown(m_ssl); SSL_free(m_ssl); m_ssl = nullptr; }
        if (m_socket != INVALID_SOCKET) { closesocket(m_socket); m_socket = INVALID_SOCKET; }
        if (m_ssl_ctx) { SSL_CTX_free(m_ssl_ctx); m_ssl_ctx = nullptr; }
    }

    bool SendText(const std::string& msg) {
        if (!m_connected) return false;

        std::vector<uint8_t> frame;
        frame.push_back(0x81); // FIN + Text
        
        size_t len = msg.length();
        if (len < 126) {
            frame.push_back((uint8_t)(len | 0x80)); // Masked
        } else if (len < 65536) {
            frame.push_back(126 | 0x80);
            frame.push_back((len >> 8) & 0xFF);
            frame.push_back(len & 0xFF);
        } else {
            frame.push_back(127 | 0x80);
            for (int i = 7; i >= 0; i--) frame.push_back((len >> (i * 8)) & 0xFF);
        }

        uint8_t mask[4];
        std::random_device rd;
        std::generate_n(mask, 4, std::ref(rd));
        
        frame.insert(frame.end(), mask, mask + 4);

        for (size_t i = 0; i < len; i++) {
            frame.push_back(msg[i] ^ mask[i % 4]);
        }

        if (m_secure && m_ssl) {
            return SSL_write(m_ssl, frame.data(), (int)frame.size()) > 0;
        } else {
            return send(m_socket, (char*)frame.data(), (int)frame.size(), 0) != SOCKET_ERROR;
        }
    }

    bool IsConnected() const { return m_connected; }
    
    void SetCallbacks(WebSocketClient::MessageCallback m, WebSocketClient::ConnectionCallback c) {
        m_msg_cb = m;
        m_conn_cb = c;
    }

private:
    void ConnectInternal() {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            if (m_conn_cb) m_conn_cb(false);
            return;
        }

        struct addrinfo hints = {}, *result = nullptr;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        if (getaddrinfo(m_host.c_str(), std::to_string(m_port).c_str(), &hints, &result) != 0) {
            if (m_conn_cb) m_conn_cb(false);
            return;
        }

        m_socket = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
        if (::connect(m_socket, result->ai_addr, (int)result->ai_addrlen) == SOCKET_ERROR) {
            closesocket(m_socket);
            m_socket = INVALID_SOCKET;
            freeaddrinfo(result);
            if (m_conn_cb) m_conn_cb(false);
            return;
        }
        freeaddrinfo(result);

        if (m_secure) {
            m_ssl_ctx = SSL_CTX_new(TLS_client_method());
            if (!m_ssl_ctx) return;
            
            m_ssl = SSL_new(m_ssl_ctx);
            SSL_set_fd(m_ssl, (int)m_socket);
            SSL_set_tlsext_host_name(m_ssl, m_host.c_str());

            if (SSL_connect(m_ssl) <= 0) {
                if (m_conn_cb) m_conn_cb(false);
                return;
            }
        }

        std::string key = "dGhlIHNhbXBsZSBub25jZQ=="; 
        std::string req = "GET " + m_path + " HTTP/1.1\r\n" +
                          "Host: " + m_host + "\r\n" +
                          "Upgrade: websocket\r\n" +
                          "Connection: Upgrade\r\n" +
                          "Sec-WebSocket-Key: " + key + "\r\n" +
                          "Sec-WebSocket-Version: 13\r\n\r\n";
                          
        if (m_secure) SSL_write(m_ssl, req.c_str(), (int)req.length());
        else send(m_socket, req.c_str(), (int)req.length(), 0);

        char buf[1024];
        int read = m_secure ? SSL_read(m_ssl, buf, 1024) : recv(m_socket, buf, 1024, 0);
        if (read > 0 && std::string(buf, read).find("101 Switching Protocols") != std::string::npos) {
            m_connected = true;
            if (m_conn_cb) m_conn_cb(true);
            ReadLoop();
        } else {
             if (m_conn_cb) m_conn_cb(false);
        }
    }

    void ReadLoop() {
        std::vector<uint8_t> buffer(4096);
        while (m_connected) {
            int r = m_secure ? SSL_read(m_ssl, buffer.data(), (int)buffer.size()) : recv(m_socket, (char*)buffer.data(), (int)buffer.size(), 0);
            if (r <= 0) break;
            
            // Minimal parser
            if ((buffer[0] & 0x0F) == 1) { // Text
                size_t payload_len = buffer[1] & 0x7F;
                size_t header_len = 2;
                if (payload_len == 126) { payload_len = (buffer[2] << 8) | buffer[3]; header_len = 4; }
                else if (payload_len == 127) { header_len = 10; }
                
                if (r >= header_len + payload_len) {
                    std::string msg((char*)buffer.data() + header_len, payload_len);
                    if (m_msg_cb) m_msg_cb(msg);
                }
            }
        }
        Disconnect();
        if (m_conn_cb) m_conn_cb(false);
    }

    std::atomic<bool> m_connected;
    SOCKET m_socket;
    SSL_CTX* m_ssl_ctx;
    SSL* m_ssl;
    std::string m_host, m_path;
    int m_port; 
    bool m_secure;
    
    WebSocketClient::MessageCallback m_msg_cb;
    WebSocketClient::ConnectionCallback m_conn_cb;
};

WebSocketClient::WebSocketClient() : m_impl(std::make_shared<WebSocketClientImpl>()) {}
WebSocketClient::~WebSocketClient() {}
bool WebSocketClient::Connect(const std::string& url) { return m_impl->Connect(url); }
void WebSocketClient::Disconnect() { m_impl->Disconnect(); }
bool WebSocketClient::SendText(const std::string& message) { return m_impl->SendText(message); }
bool WebSocketClient::IsConnected() const { return m_impl->IsConnected(); }
void WebSocketClient::SetMessageCallback(MessageCallback callback) { m_impl->SetCallbacks(callback, nullptr); }
void WebSocketClient::SetConnectionCallback(ConnectionCallback callback) { m_impl->SetCallbacks(nullptr, callback); }
