/* myheader.h
 *
 * WhiteHat School - PCAP Programming
 * Ethernet / IP / TCP 헤더 구조체 정의
 * (network_security_codes/Sniffing_Spoofing/C_spoof/myheader.h 참고)
 */
#ifndef MYHEADER_H
#define MYHEADER_H

#include <arpa/inet.h>   /* struct in_addr, ntohs 등 */

#define ETHER_ADDR_LEN 6

/* ===== Ethernet 헤더 (14 bytes 고정) ===== */
struct ethheader {
    u_char  ether_dhost[ETHER_ADDR_LEN];  /* 목적지 MAC 주소 */
    u_char  ether_shost[ETHER_ADDR_LEN];  /* 출발지 MAC 주소 */
    u_short ether_type;                   /* 상위 프로토콜 (0x0800 = IPv4) */
};

/* ===== IP 헤더 (가변 길이: iph_ihl * 4 bytes) =====
 * 비트필드 순서는 리틀엔디언 x86 기준(참고 코드와 동일).
 */
struct ipheader {
    unsigned char      iph_ihl:4,        /* IP 헤더 길이 (4바이트 단위) */
                       iph_ver:4;        /* IP 버전 */
    unsigned char      iph_tos;          /* Type of Service */
    unsigned short int iph_len;          /* 전체 길이 (헤더 + 데이터) */
    unsigned short int iph_ident;        /* 식별자 */
    unsigned short int iph_flag:3,       /* Fragmentation flags */
                       iph_offset:13;    /* Fragment offset */
    unsigned char      iph_ttl;          /* Time To Live */
    unsigned char      iph_protocol;     /* 상위 프로토콜 (6 = TCP) */
    unsigned short int iph_chksum;       /* 체크섬 */
    struct in_addr     iph_sourceip;     /* 출발지 IP */
    struct in_addr     iph_destip;       /* 목적지 IP */
};

/* ===== TCP 헤더 (가변 길이: data offset * 4 bytes) ===== */
struct tcpheader {
    u_short tcp_sport;   /* 출발지 포트 */
    u_short tcp_dport;   /* 목적지 포트 */
    u_int   tcp_seq;     /* 시퀀스 번호 */
    u_int   tcp_ack;     /* ACK 번호 */
    u_char  tcp_offx2;   /* 상위 4비트: data offset(헤더 길이), 하위 4비트: reserved */
#define TH_OFF(th)  (((th)->tcp_offx2 & 0xf0) >> 4)   /* data offset(워드 수) 추출 */
    u_char  tcp_flags;   /* 플래그 (SYN/ACK/FIN/RST ...) */
#define TH_FIN  0x01
#define TH_SYN  0x02
#define TH_RST  0x04
#define TH_PUSH 0x08
#define TH_ACK  0x10
#define TH_URG  0x20
    u_short tcp_win;     /* 윈도우 크기 */
    u_short tcp_sum;     /* 체크섬 */
    u_short tcp_urp;     /* Urgent 포인터 */
};

#endif /* MYHEADER_H */
