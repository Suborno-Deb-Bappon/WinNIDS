#include "packet_parser.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <cstdint>
#include <string>

#pragma pack(push, 1)
struct eth_hdr {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t ethertype;
};

struct ipv4_hdr {
    uint8_t ver_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t frag_off;
    uint8_t ttl;
    uint8_t proto;
    uint16_t checksum;
    uint32_t src;
    uint32_t dst;
};

struct tcp_hdr {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t offset_reserved;
    uint8_t flags;
};
#pragma pack(pop)

static uint8_t ip_hdr_len(const ipv4_hdr* ip) {
    return (ip->ver_ihl & 0x0F) * 4;
}

void packet_handler(u_char* user, const pcap_pkthdr* header, const u_char* packet) {
    auto* ctx = reinterpret_cast<CaptureContext*>(user);

    // Increment total packet count
    ctx->total++;

    if (header->caplen < sizeof(eth_hdr)) return;
    const eth_hdr* eth = reinterpret_cast<const eth_hdr*>(packet);

    // Only handle IPv4
    if (ntohs(eth->ethertype) != 0x0800) return;

    const ipv4_hdr* ip = reinterpret_cast<const ipv4_hdr*>(packet + sizeof(eth_hdr));
    if (header->caplen < sizeof(eth_hdr) + ip_hdr_len(ip)) return;

    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->src, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->dst, dst_ip, sizeof(dst_ip));

    // Increment per-protocol counters and analyze TCP packets
    if (ip->proto == 6) { // TCP
        ctx->tcpCount++;
        const tcp_hdr* tcp = reinterpret_cast<const tcp_hdr*>(
            (const u_char*)ip + ip_hdr_len(ip));

        ctx->engine->on_tcp_packet(src_ip, dst_ip, tcp->src_port, tcp->dst_port, tcp->flags);
    }
    else if (ip->proto == 17) { // UDP
        ctx->udpCount++;
    }
    else if (ip->proto == 1) { // ICMP
        ctx->icmpCount++;
    }
}
