#include "detection_engine.h"
#include <iostream>
using Clock = std::chrono::steady_clock;
using ms = std::chrono::milliseconds;

static const int SYN_FLOOD_THRESHOLD = 20;
static const ms SYN_WINDOW = ms(10000);
static const int PORT_SCAN_THRESHOLD = 5;
static const ms PORT_SCAN_WINDOW = ms(5000);
static const ms ALERT_COOLDOWN = ms(20000);

DetectionEngine::DetectionEngine(Logger& logger) : log_(logger) {}

void DetectionEngine::on_tcp_packet(const std::string& srcIP, const std::string&, 
                                    uint16_t, uint16_t dstPort, uint8_t flags) {
    std::cout << "[DEBUG] SYN packet from " << srcIP
              << " to port " << dstPort
              << " flags=" << (int)flags << std::endl;
    auto now = Clock::now();
    auto& stats = table_[srcIP];

    bool isSYN = flags & 0x02;
    bool isACK = flags & 0x10;
    bool isFIN = flags & 0x01;

    if (isSYN && isFIN) log_.warn("Weird TCP flags (SYN+FIN) from " + srcIP);

    if (isSYN && !isACK) {
        log_.info("SYN packet detected from " + srcIP + " to port " + std::to_string(dstPort));
        stats.syn_times.push_back(now);
        while (!stats.syn_times.empty() && now - stats.syn_times.front() > SYN_WINDOW)
            stats.syn_times.pop_front();
        detect_syn_flood(stats, srcIP);

        stats.port_activity[dstPort] = now;
        detect_port_scan(stats, srcIP);
    }
}

void DetectionEngine::detect_syn_flood(SourceStats& s, const std::string& srcIP) {
    auto now = Clock::now();
    if ((int)s.syn_times.size() >= SYN_FLOOD_THRESHOLD &&
        (now - s.last_syn_alert > ALERT_COOLDOWN)) {
        s.last_syn_alert = now;
        log_.alert("SYN flood suspected from " + srcIP + 
                   " (" + std::to_string(s.syn_times.size()) + " SYNs in 10s)");
    }
}

void DetectionEngine::detect_port_scan(SourceStats& s, const std::string& srcIP) {
    auto now = Clock::now();
    for (auto it = s.port_activity.begin(); it != s.port_activity.end(); )
        if (now - it->second > PORT_SCAN_WINDOW) it = s.port_activity.erase(it);
        else ++it;

    if ((int)s.port_activity.size() >= PORT_SCAN_THRESHOLD &&
        (now - s.last_scan_alert > ALERT_COOLDOWN)) {
        s.last_scan_alert = now;
        log_.alert("Port scan detected from " + srcIP + 
                   " (" + std::to_string(s.port_activity.size()) + " ports in 5s)");
    }
}
