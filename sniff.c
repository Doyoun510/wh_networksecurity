/* sniff.c
 *
 * WhiteHat School - PCAP Programming 과제
 * libpcap 을 이용해 TCP 패킷을 캡처하고 다음 정보를 출력한다.
 *   - Ethernet Header : src MAC / dst MAC
 *   - IP Header       : src IP  / dst IP
 *   - TCP Header      : src port / dst port
 *   - HTTP Message    : TCP payload (application 계층 데이터)
 *
 * 핵심: IP 헤더/TCP 헤더는 옵션 때문에 길이가 가변이므로,
 *       고정 sizeof() 가 아니라 헤더의 "길이 필드"로 payload 위치를 계산한다.
 *         - ip_header_len  = ip->iph_ihl * 4
 *         - tcp_header_len = TH_OFF(tcp) * 4
 *
 * 사용법:
 *   sudo ./sniff <interface> ["BPF filter"]
 *   예) sudo ./sniff ens33 "tcp port 80"
 *       (filter 를 생략하면 기본값 "tcp" 사용)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h"

#define ETHER_HDR_LEN     14      /* Ethernet 헤더는 항상 14바이트 */
#define MAX_PAYLOAD_PRINT 512     /* payload 출력 최대 길이(데모용 잘라내기) */

/* MAC 주소를 aa:bb:cc:dd:ee:ff 형태로 출력 */
static void print_mac(const u_char *m)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           m[0], m[1], m[2], m[3], m[4], m[5]);
}

/* payload(HTTP 메시지)를 출력.
 * 출력 가능한 문자는 그대로, 그 외(제어문자 등)는 '.' 으로 표시. */
static void print_payload(const u_char *payload, int len)
{
    int i;
    int print_len = (len > MAX_PAYLOAD_PRINT) ? MAX_PAYLOAD_PRINT : len;

    for (i = 0; i < print_len; i++) {
        u_char c = payload[i];
        if (isprint(c) || c == '\n' || c == '\r' || c == '\t')
            putchar(c);
        else
            putchar('.');
    }
    if (len > MAX_PAYLOAD_PRINT)
        printf("\n... (%d bytes truncated)", len - MAX_PAYLOAD_PRINT);
    putchar('\n');
}

/* 캡처된 패킷마다 호출되는 콜백 */
void got_packet(u_char *args, const struct pcap_pkthdr *header,
                const u_char *packet)
{
    (void)args;   /* 사용하지 않는 콜백 인자 */
    struct ethheader *eth = (struct ethheader *)packet;

    /* IPv4 패킷이 아니면 무시 */
    if (ntohs(eth->ether_type) != 0x0800)
        return;

    /* IP 헤더: Ethernet(14) 다음에 위치 */
    struct ipheader *ip = (struct ipheader *)(packet + ETHER_HDR_LEN);

    /* TCP 만 대상 (과제 조건: UDP 무시) */
    if (ip->iph_protocol != IPPROTO_TCP)
        return;

    /* --- 길이 필드로 각 헤더 크기 계산 (과제 핵심) --- */
    int ip_header_len  = ip->iph_ihl * 4;                 /* IP 헤더 실제 길이 */
    struct tcpheader *tcp =
        (struct tcpheader *)((u_char *)ip + ip_header_len);
    int tcp_header_len = TH_OFF(tcp) * 4;                  /* TCP 헤더 실제 길이 */

    /* payload 길이 = IP 전체 길이 - IP 헤더 - TCP 헤더 */
    int ip_total_len = ntohs(ip->iph_len);
    int payload_len  = ip_total_len - ip_header_len - tcp_header_len;

    /* 실제 캡처된 바이트를 넘지 않도록 보정 (snaplen 으로 잘렸을 수 있음) */
    int avail = (int)header->caplen - (ETHER_HDR_LEN + ip_header_len + tcp_header_len);
    if (payload_len > avail)
        payload_len = avail;
    if (payload_len < 0)
        payload_len = 0;

    const u_char *payload = (const u_char *)tcp + tcp_header_len;

    /* ---------------- 출력 ---------------- */
    printf("\n================= TCP Packet =================\n");

    /* Ethernet Header */
    printf("[Ethernet] Src MAC : ");
    print_mac(eth->ether_shost);
    printf("\n           Dst MAC : ");
    print_mac(eth->ether_dhost);
    printf("\n");

    /* IP Header
     * 주의: inet_ntoa() 는 내부 정적 버퍼를 재사용하므로
     *       한 printf 안에서 두 번 호출하면 안 되고, 분리해서 호출한다. */
    printf("[IP]       Src IP  : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("           Dst IP  : %s\n", inet_ntoa(ip->iph_destip));

    /* TCP Header */
    printf("[TCP]      Src Port: %u\n", ntohs(tcp->tcp_sport));
    printf("           Dst Port: %u\n", ntohs(tcp->tcp_dport));
    printf("           (IP hdr=%dB, TCP hdr=%dB, payload=%dB)\n",
           ip_header_len, tcp_header_len, payload_len);

    /* HTTP Message (application 계층 데이터) */
    if (payload_len > 0) {
        printf("[HTTP Message]\n");
        printf("---------------------------------------------\n");
        print_payload(payload, payload_len);
        printf("---------------------------------------------\n");
    } else {
        printf("[HTTP Message] (no payload)\n");
    }
}

int main(int argc, char *argv[])
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char default_filter[] = "tcp";   /* 기본: TCP 만 캡처 */
    char *dev;
    char *filter_exp;
    bpf_u_int32 net = 0;

    if (argc < 2) {
        fprintf(stderr, "Usage: sudo %s <interface> [\"BPF filter\"]\n", argv[0]);
        fprintf(stderr, "  ex) sudo %s ens33 \"tcp port 80\"\n", argv[0]);
        return EXIT_FAILURE;
    }
    dev        = argv[1];
    filter_exp = (argc >= 3) ? argv[2] : default_filter;

    /* Step 1: NIC 에서 live 캡처 세션 열기 (promiscuous mode = 1) */
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "pcap_open_live(%s) failed: %s\n", dev, errbuf);
        return EXIT_FAILURE;
    }

    /* Step 2: filter 를 BPF 코드로 컴파일 후 적용 */
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
        return EXIT_FAILURE;
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
        return EXIT_FAILURE;
    }

    printf("[*] Interface : %s\n", dev);
    printf("[*] Filter    : %s\n", filter_exp);
    printf("[*] Capturing TCP packets... (Ctrl+C to stop)\n");

    /* Step 3: 패킷 캡처 루프 (-1 = 무한) */
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);
    return 0;
}
