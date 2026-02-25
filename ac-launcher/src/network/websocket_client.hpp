#pragma once

#include <string>
#include <functional>
#include <memory>

class WebSocketClientImpl;

class WebSocketClient {
public:
    using MessageCallback = std::function<void(const std::string&)>;
    using ConnectionCallback = std::function<void(bool)>;

    WebSocketClient();
    ~WebSocketClient();

    bool Connect(const std::string& url);
    void Disconnect();
    bool SendText(const std::string& message);
    bool IsConnected() const;

    void SetMessageCallback(MessageCallback callback);
    void SetConnectionCallback(ConnectionCallback callback);

private:
    std::shared_ptr<WebSocketClientImpl> m_impl;
};
