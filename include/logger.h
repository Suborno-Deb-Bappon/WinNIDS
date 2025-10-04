#pragma once
#include <string>
#include <mutex>
#include <fstream>

class Logger {
public:
    explicit Logger(const std::string& path);
    void info(const std::string& msg);
    void warn(const std::string& msg);
    void alert(const std::string& msg);

private:
    std::mutex mtx_;
    std::ofstream file_;
    void write(const char* level, const std::string& msg);
};
