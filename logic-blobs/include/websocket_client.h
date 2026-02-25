#pragma once

#include <string>
#include <functional>
#include <memory>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>

// forward declarations
class websocket_client_impl;

// callback types
using message_callback = std::function<void(const std::string& message)>;
using connection_callback = std::function<void(bool connected)>;

class websocket_client
{
public:
    websocket_client();
    ~websocket_client();

    // connect to websocket server
    bool connect(const std::string& url);
    
    // disconnect from server
    void disconnect();
    
    // send message to server
    bool send_message(const std::string& message);
    
    // check if connected
    bool is_connected() const;
    
    // set callbacks
    void set_message_callback(message_callback callback);
    void set_connection_callback(connection_callback callback);

private:
    std::shared_ptr<websocket_client_impl> m_impl;
};
