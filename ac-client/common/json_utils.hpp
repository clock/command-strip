#pragma once

#include <string>
#include <map>
#include "../include/nlohmann/json.hpp"

// json parsing utilities using nlohmann/json library
namespace json_utils
{
    // json object type (map of string to string for simplicity)
    typedef std::map<std::string, std::string> json_object;
    
    // extract string value from JSON
    // returns empty string if not found or invalid
    std::string extract_string(const std::string& json, const std::string& key);
    
    // extract number value from JSON
    // returns 0 if not found or invalid
    int64_t extract_number(const std::string& json, const std::string& key);
    
    // extract boolean value from JSON
    bool extract_bool(const std::string& json, const std::string& key);
    
    // parse json string into json_object
    json_object parse(const std::string& json_str);
    
    // convert json_object to string
    std::string to_string(const json_object& obj);
}

