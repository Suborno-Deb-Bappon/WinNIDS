#pragma once
#include <pcap.h>
#include <atomic>
#include "logger.h"
#include "detection_engine.h"

// Context struct shared between main and packet handler
struct CaptureContext {
    pcap_t* handle;
    Logger* logger;
    DetectionEngine* engine;

    // Packet counters
    std::atomic<uint64_t> total{0};
    std::atomic<uint64_t> tcpCount{0};
    std::atomic<uint64_t> udpCount{0};
    std::atomic<uint64_t> icmpCount{0};
};

// Packet capture callback
void packet_handler(u_char* user, const pcap_pkthdr* header, const u_char* packet);
