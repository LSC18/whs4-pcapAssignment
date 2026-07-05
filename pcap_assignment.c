#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <net/ethernet.h>

void print_mac(const u_char *mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ether_header *eth_header;
    struct ip *ip_header;
    struct tcphdr *tcp_header;

    eth_header = (struct ether_header *)packet;

    // IPv4 패킷만 처리
    if (ntohs(eth_header->ether_type) != ETHERTYPE_IP) {
        return;
    }

    ip_header = (struct ip *)(packet + sizeof(struct ether_header));

    // TCP 패킷만 처리
    if (ip_header->ip_p != IPPROTO_TCP) {
        return;
    }

    int ip_header_len = ip_header->ip_hl * 4;

    tcp_header = (struct tcphdr *)(packet + sizeof(struct ether_header) + ip_header_len);

    int tcp_header_len = tcp_header->th_off * 4;

    const u_char *payload = packet + sizeof(struct ether_header) + ip_header_len + tcp_header_len;

    int total_header_size = sizeof(struct ether_header) + ip_header_len + tcp_header_len;
    int payload_len = header->caplen - total_header_size;

    printf("\n================ Packet Captured ================\n");

    printf("[Ethernet Header]\n");
    printf("Src MAC: ");
    print_mac(eth_header->ether_shost);
    printf("\nDst MAC: ");
    print_mac(eth_header->ether_dhost);
    printf("\n");

    printf("\n[IP Header]\n");
    printf("Src IP: %s\n", inet_ntoa(ip_header->ip_src));
    printf("Dst IP: %s\n", inet_ntoa(ip_header->ip_dst));

    printf("\n[TCP Header]\n");
    printf("Src Port: %d\n", ntohs(tcp_header->th_sport));
    printf("Dst Port: %d\n", ntohs(tcp_header->th_dport));

    printf("\n[HTTP Message / Payload]\n");
    if (payload_len > 0) {
        for (int i = 0; i < payload_len; i++) {
            if (payload[i] >= 32 && payload[i] <= 126) {
                printf("%c", payload[i]);
            } else {
                printf(".");
            }
        }
        printf("\n");
    } else {
        printf("No HTTP Payload\n");
    }
}

int main(int argc, char *argv[]) {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (argc != 2) {
        printf("Usage: %s <interface>\n", argv[0]);
        return 1;
    }

    char *dev = argv[1];

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live failed: %s\n", errbuf);
        return 1;
    }

    printf("Sniffing on interface: %s\n", dev);

    pcap_loop(handle, 0, packet_handler, NULL);

    pcap_close(handle);

    return 0;
}