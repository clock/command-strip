#pragma once

#include <string>
#include <functional>
#include <memory>
#include <vector>

// Forward declaration
class websocket_client_impl;

class websocket_client {
public:
    using message_callback = std::function<void(const std::string&)>;
    using connection_callback = std::function<void(bool)>;

    websocket_client();
    ~websocket_client();

    bool connect(const std::string& url);
    void disconnect();
    bool send_message(const std::string& message);
    bool is_connected() const;

    void set_message_callback(message_callback callback);
    void set_connection_callback(connection_callback callback);

private:
    std::shared_ptr<websocket_client_impl> m_impl;
};
