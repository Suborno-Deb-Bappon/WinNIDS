#include "logger.h"
#include "detection_engine.h"
#include "packet_parser.h"
#include <pcap.h>
#include <winsock2.h>
#include <iostream>
#include <string>
#include <chrono>
#include <thread>

using Clock = std::chrono::steady_clock;
using ms = std::chrono::milliseconds;

int main() {
    // Initialize Winsock (required by Npcap)
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }

    Logger log("logs/alerts.log");
    DetectionEngine engine(log);

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;

    // List all available capture devices
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        log.warn(std::string("pcap_findalldevs failed: ") + errbuf);
        return 1;
    }

    if (alldevs == nullptr) {
        log.warn("No network interfaces found. Ensure Npcap is installed.");
        return 1;
    }

    std::cout << "Available Network Interfaces:\n";
    int i = 0;
    for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
        std::cout << ++i << ": "
                  << (d->description ? d->description : "No description")
                  << " [" << d->name << "]" << std::endl;
    }

    int inum;
    std::cout << "\nEnter interface number to capture: ";
    std::cin >> inum;

    pcap_if_t* devptr = alldevs;
    for (int j = 1; j < inum && devptr != nullptr; j++)
        devptr = devptr->next;

    if (devptr == nullptr) {
        log.warn("Invalid interface number.");
        pcap_freealldevs(alldevs);
        return 1;
    }

    std::string devName = devptr->name;
    log.info("Capturing on: " + devName);
    pcap_freealldevs(alldevs);

    // Open selected device
    pcap_t* handle = pcap_open_live(devName.c_str(), 65535, 1, 1000, errbuf);
    if (!handle) {
        log.warn(std::string("Failed to open device: ") + errbuf);
        return 1;
    }

    CaptureContext ctx{handle, &log, &engine};
    log.info("Press Ctrl+C to stop...");

    // 🔧 TEST: Simulate packets to trigger alerts
    // for (int i = 0; i < 25; ++i) {
    //     engine.on_tcp_packet("192.168.1.10", "10.237.84.15", 1000 + i, 80 + i, 0x02);  // SYN packets
    // }


    auto lastStats = Clock::now();

    while (true) {
        int ret = pcap_dispatch(handle, 10, packet_handler, reinterpret_cast<u_char*>(&ctx));
        if (ret == -1) {
            log.warn(std::string("pcap_dispatch error: ") + pcap_geterr(handle));
            break;
        }

        auto now = Clock::now();
        if (now - lastStats > ms(5000)) {
            lastStats = now;
            log.info("Stats: total=" + std::to_string(ctx.total.load()) +
                     " TCP=" + std::to_string(ctx.tcpCount.load()) +
                     " UDP=" + std::to_string(ctx.udpCount.load()) +
                     " ICMP=" + std::to_string(ctx.icmpCount.load()));
        }

        std::this_thread::sleep_for(ms(100));
    }

    pcap_close(handle);
    WSACleanup();
    return 0;
}
