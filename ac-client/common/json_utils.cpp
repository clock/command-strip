#include "json_utils.hpp"
#include <sstream>

namespace json_utils
{
    std::string extract_string(const std::string& json, const std::string& key)
    {
        try {
            auto j = nlohmann::json::parse(json);
            if (j.contains(key) && j[key].is_string()) {
                return j[key].get<std::string>();
            }
        } catch (...) {}
        return "";
    }

    int64_t extract_number(const std::string& json, const std::string& key)
    {
        try {
            auto j = nlohmann::json::parse(json);
            if (j.contains(key) && j[key].is_number()) {
                return j[key].get<int64_t>();
            }
        } catch (...) {}
        return 0;
    }

    bool extract_bool(const std::string& json, const std::string& key)
    {
        try {
            auto j = nlohmann::json::parse(json);
            if (j.contains(key) && j[key].is_boolean()) {
                return j[key].get<bool>();
            }
        } catch (...) {}
        return false;
    }

    json_object parse(const std::string& json_str)
    {
        json_object result;
        try {
            auto j = nlohmann::json::parse(json_str);
            if (j.is_object()) {
                for (auto& element : j.items()) {
                    if (element.value().is_string()) {
                        result[element.key()] = element.value().get<std::string>();
                    } else if (element.value().is_number()) {
                         result[element.key()] = std::to_string(element.value().get<int64_t>());
                    }
                }
            }
        } catch (...) {}
        return result;
    }

    std::string to_string(const json_object& obj)
    {
        nlohmann::json j;
        for (const auto& pair : obj) {
            j[pair.first] = pair.second;
        }
        return j.dump();
    }
}
