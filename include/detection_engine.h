#pragma once
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <deque>
#include <chrono>
#include "logger.h"

class DetectionEngine {
public:
    explicit DetectionEngine(Logger& logger);
    void on_tcp_packet(const std::string& srcIP, const std::string& dstIP,
                       uint16_t srcPort, uint16_t dstPort, uint8_t flags);

private:
    struct SourceStats {
        std::deque<std::chrono::steady_clock::time_point> syn_times;
        std::unordered_map<uint16_t, std::chrono::steady_clock::time_point> port_activity;
        std::chrono::steady_clock::time_point last_syn_alert{};
        std::chrono::steady_clock::time_point last_scan_alert{};
    };

    Logger& log_;
    std::unordered_map<std::string, SourceStats> table_;

    void detect_syn_flood(SourceStats& stats, const std::string& srcIP);
    void detect_port_scan(SourceStats& stats, const std::string& srcIP);
};
