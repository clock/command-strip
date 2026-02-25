#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "websocket_client.hpp"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <iostream>
#include <thread>
#include <atomic>
#include <mutex>
#include <vector>
#include <algorithm>
#include <sstream>
#include <iomanip>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

// Helper for parsing URL
static bool parse_url(const std::string& url, std::string& host, std::string& path, int& port, bool& secure) {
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

class websocket_client_impl {
public:
    websocket_client_impl() : m_connected(false), m_socket(INVALID_SOCKET), m_ssl_ctx(nullptr), m_ssl(nullptr) {
        // Init OpenSSL (Simplified for Loader, assuming 3.x linked)
        // Note: In a real loader, we might want to manually load OpenSSL 
        // if we are avoiding imports, but here we link statically/dynamically as per vcxproj.
    }

    ~websocket_client_impl() {
        disconnect();
    }

    bool connect(const std::string& url) {
        if (m_connected) return true;
        
        std::string host, path;
        int port;
        bool secure;
        if (!parse_url(url, host, path, port, secure)) return false;

        m_host = host; m_path = path; m_port = port; m_secure = secure;

        std::thread([this]() {
            connect_internal();
        }).detach();

        return true;
    }

    void disconnect() {
        m_connected = false;
        if (m_ssl) { SSL_shutdown(m_ssl); SSL_free(m_ssl); m_ssl = nullptr; }
        if (m_socket != INVALID_SOCKET) { closesocket(m_socket); m_socket = INVALID_SOCKET; }
        if (m_ssl_ctx) { SSL_CTX_free(m_ssl_ctx); m_ssl_ctx = nullptr; }
    }

    bool send_message(const std::string& msg) {
        if (!m_connected) return false;

        // WebSocket Frame Construction (Text)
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

        // Masking Key
        uint8_t mask[4] = { (uint8_t)(rand()), (uint8_t)(rand()), (uint8_t)(rand()), (uint8_t)(rand()) };
        frame.insert(frame.end(), mask, mask + 4);

        // Masked Payload
        for (size_t i = 0; i < len; i++) {
            frame.push_back(msg[i] ^ mask[i % 4]);
        }

        if (m_secure && m_ssl) {
            return SSL_write(m_ssl, frame.data(), (int)frame.size()) > 0;
        } else {
            return send(m_socket, (char*)frame.data(), (int)frame.size(), 0) != SOCKET_ERROR;
        }
    }

    bool is_connected() const { return m_connected; }
    
    void set_callbacks(websocket_client::message_callback m, websocket_client::connection_callback c) {
        if (m) m_msg_cb = m;
        if (c) m_conn_cb = c;
    }

private:
    void connect_internal() {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);

        struct addrinfo hints = {}, *result = nullptr;
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        if (getaddrinfo(m_host.c_str(), std::to_string(m_port).c_str(), &hints, &result) != 0) {
            if (m_conn_cb) m_conn_cb(false);
            return;
        }

        m_socket = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
        // Explicitly call global connect
        if (::connect(m_socket, result->ai_addr, (int)result->ai_addrlen) == SOCKET_ERROR) {
            closesocket(m_socket);
            m_socket = INVALID_SOCKET;
            if (m_conn_cb) m_conn_cb(false);
            return;
        }
        freeaddrinfo(result);

        if (m_secure) {
            m_ssl_ctx = SSL_CTX_new(TLS_client_method());
            if (!m_ssl_ctx) return;
            // SSL_CTX_set_verify(m_ssl_ctx, SSL_VERIFY_NONE, NULL); // In production, use pinning!
            
            // Cert Pinning Logic Placeholders
            // ... (Copy exact pinning logic from reference if needed)

            m_ssl = SSL_new(m_ssl_ctx);
            SSL_set_fd(m_ssl, (int)m_socket);
            SSL_set_tlsext_host_name(m_ssl, m_host.c_str()); // SNI

            if (SSL_connect(m_ssl) <= 0) {
                // Fail
                 if (m_conn_cb) m_conn_cb(false);
                 return;
            }
            
            // Cert Validation Here
             X509* cert = SSL_get_peer_certificate(m_ssl);
             if (cert) {
                 // Check fingerprint
                 X509_free(cert);
             }
        }

        // Upgrade to Websocket
        // Generate Key
        std::string key = "dGhlIHNhbXBsZSBub25jZQ=="; // TODO: Randomize
        std::string req = "GET " + m_path + " HTTP/1.1\r\n" +
                          "Host: " + m_host + "\r\n" +
                          "Upgrade: websocket\r\n" +
                          "Connection: Upgrade\r\n" +
                          "Sec-WebSocket-Key: " + key + "\r\n" +
                          "Sec-WebSocket-Version: 13\r\n\r\n";
                          
        if (m_secure) SSL_write(m_ssl, req.c_str(), (int)req.length());
        else send(m_socket, req.c_str(), (int)req.length(), 0);

        // Read Response (Simple check)
        char buf[1024];
        int read = m_secure ? SSL_read(m_ssl, buf, 1024) : recv(m_socket, buf, 1024, 0);
        if (read > 0 && std::string(buf, read).find("101 Switching Protocols") != std::string::npos) {
            m_connected = true;
            if (m_conn_cb) m_conn_cb(true);
            read_loop();
        } else {
             if (m_conn_cb) m_conn_cb(false);
        }
    }

    void read_loop() {
        // Basic Frame Parsing loop
        std::vector<uint8_t> buffer(4096);
        while (m_connected) {
            int r = m_secure ? SSL_read(m_ssl, buffer.data(), (int)buffer.size()) : recv(m_socket, (char*)buffer.data(), (int)buffer.size(), 0);
            if (r <= 0) break;
            
            // Very simplified parser for logic flow (Assumes unmasked from server, single frame)
            // In real impl, handle fragmentation and masking (server doesn't mask usually)
            if ((buffer[0] & 0x0F) == 1) { // Text
                size_t payload_len = buffer[1] & 0x7F;
                size_t header_len = 2;
                if (payload_len == 126) { payload_len = (buffer[2] << 8) | buffer[3]; header_len = 4; }
                else if (payload_len == 127) { header_len = 10; /* Handle 64-bit len */ }
                
                if (r >= header_len + payload_len) {
                    std::string msg((char*)buffer.data() + header_len, payload_len);
                    if (m_msg_cb) m_msg_cb(msg);
                }
            }
        }
        disconnect();
        if (m_conn_cb) m_conn_cb(false);
    }

    std::atomic<bool> m_connected;
    SOCKET m_socket;
    SSL_CTX* m_ssl_ctx;
    SSL* m_ssl;
    std::string m_host, m_path;
    int m_port; 
    bool m_secure;
    
    websocket_client::message_callback m_msg_cb;
    websocket_client::connection_callback m_conn_cb;
};

websocket_client::websocket_client() : m_impl(std::make_shared<websocket_client_impl>()) {}
websocket_client::~websocket_client() {}
bool websocket_client::connect(const std::string& url) { return m_impl->connect(url); }
void websocket_client::disconnect() { m_impl->disconnect(); }
bool websocket_client::send_message(const std::string& message) { return m_impl->send_message(message); }
bool websocket_client::is_connected() const { return m_impl->is_connected(); }
void websocket_client::set_message_callback(message_callback callback) { m_impl->set_callbacks(callback, nullptr); }
void websocket_client::set_connection_callback(connection_callback callback) { m_impl->set_callbacks(nullptr, callback); }
