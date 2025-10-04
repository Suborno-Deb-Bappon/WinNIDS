#include "logger.h"
#include <iostream>
#include <filesystem>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

static std::string timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

Logger::Logger(const std::string& path) {
    std::filesystem::create_directories("logs");
    file_.open(path, std::ios::app);
}

void Logger::write(const char* level, const std::string& msg) {
    std::lock_guard<std::mutex> lock(mtx_);
    std::string line = "[" + timestamp() + "][" + level + "] " + msg;
    std::cout << line << std::endl;
    if (file_.is_open()) file_ << line << std::endl;
}

void Logger::info(const std::string& msg)  { write("INFO", msg); }
void Logger::warn(const std::string& msg)  { write("WARN", msg); }
void Logger::alert(const std::string& msg) { write("ALERT", msg); }
