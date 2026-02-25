#pragma once

// winsock2.h must be included before windows.h to avoid conflicts
// we only need SOCKET type here, which is defined in winsock2.h
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
// don't include windows.h here - it causes conflicts if included elsewhere first
// SOCKET is defined in winsock2.h, which is sufficient

#include <string>
#include <functional>
#include <thread>
#include <atomic>

// secure local http server for oauth callback
// listens on random port, accepts one callback, then closes
// more secure than file-based: no file system access needed
class auth_callback_server
{
public:
    // callback type: (token, steamid, expires_at) -> void
    typedef std::function<void(const std::string& token, const std::string& steamid, int64_t expires_at)> token_callback;
    
    auth_callback_server();
    ~auth_callback_server();
    
    // start server on random available port
    // returns the port number, or 0 on failure
    // callback is called when token is received
    int start(token_callback callback);
    
    // stop server
    void stop();
    
    // check if server is running
    bool is_running() const { return m_running.load(); }
    
    // get the port the server is listening on
    int get_port() const { return m_port; }
    
private:
    void server_thread();
    void handle_client(SOCKET client_socket);
    std::string parse_token_from_url(const std::string& url);
    int find_available_port();  // find random available port
    
    std::atomic<bool> m_running;
    std::thread m_server_thread;
    SOCKET m_listen_socket;
    int m_port;
    token_callback m_callback;
    bool m_winsock_initialized;
    bool m_token_received;  // one-time use flag
};

