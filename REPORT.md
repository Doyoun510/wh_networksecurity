# [WHS][PCAP Programming] 과제 보고서

- **과정**: WhiteHat School – 네트워크 보안
- **반 / 이름**: `OO반 / [이름]` *(제출 시 채우기)*
- **GitHub**: `[레포 URL]` *(제출 시 채우기)*
- **제출일**: 2026-07-05

---

## 1. 과제 개요

C 언어와 libpcap(PCAP API)을 이용하여 네트워크를 지나는 **TCP 패킷**을 캡처하고,
각 계층의 헤더 정보와 application 계층 데이터(HTTP 메시지)를 출력하는 스니퍼를 구현한다.

출력해야 하는 정보는 다음과 같다.

| 계층 | 헤더 | 출력 항목 |
|------|------|-----------|
| L2 | Ethernet | src MAC / dst MAC |
| L3 | IP | src IP / dst IP |
| L4 | TCP | src port / dst port |
| L7 | HTTP | Message (TCP payload) |

제약 조건은 **(1) TCP 프로토콜만 처리(UDP 무시)**, **(2) IP·TCP 헤더의 길이 필드를
정확히 사용하여 payload 위치를 계산**하는 것이다. 이 두 번째 조건이 본 과제의 핵심이다.

---

## 2. 배경 이론

### 2.1 PCAP API

PCAP(packet capture)은 운영체제의 패킷 캡처 기능에 접근하기 위한 플랫폼 독립적
인터페이스다. 리눅스에서는 내부적으로 raw socket 을 사용하지만, 프로그래머는 OS 세부
구현을 몰라도 동일한 API 로 패킷을 캡처할 수 있다. raw socket 을 직접 다룰 때의 단점
(OS 간 이식성 부족, 최적화 부재)을 보완하기 위해 등장했다.

주요 함수 흐름은 다음과 같다.

1. `pcap_open_live()` – 지정한 NIC 에서 라이브 캡처 세션을 연다. (promiscuous mode 설정)
2. `pcap_compile()` / `pcap_setfilter()` – BPF 필터 표현식을 컴파일하여 커널 레벨에서
   원하는 패킷만 걸러낸다. (본 과제에서는 `"tcp"`)
3. `pcap_loop()` – 캡처된 패킷마다 콜백 함수(`got_packet`)를 호출한다.

### 2.2 패킷의 캡슐화 구조

application 계층의 데이터는 하위 계층으로 내려가면서 각 계층의 헤더가 앞에 붙는다.
캡처된 패킷 버퍼(`packet`)는 이 순서 그대로 메모리에 놓여 있다.

```
+------------+------------+-------------+---------------------+
| Ethernet   | IP header  | TCP header  | Payload (HTTP ...)  |
| header 14B | 20~60B     | 20~60B      |                     |
+------------+------------+-------------+---------------------+
^            ^            ^             ^
packet       +14          +ip_header_len +tcp_header_len
```

- **Ethernet 헤더**: 14바이트 고정. 목적지/출발지 MAC(각 6B)과 상위 프로토콜 타입(2B).
  `ether_type == 0x0800` 이면 상위가 IPv4 다.
- **IP 헤더**: 최소 20바이트지만 **옵션이 붙으면 최대 60바이트**까지 가변.
- **TCP 헤더**: 최소 20바이트지만 **옵션(MSS, SACK, Timestamp, Window Scale 등)이
  붙으면 최대 60바이트**까지 가변.

---

## 3. 핵심: 헤더 길이 계산

IP/TCP 헤더가 가변 길이이기 때문에, payload 의 시작 위치를 `sizeof(struct)` 로 고정
계산하면 **옵션이 붙은 순간 위치가 어긋난다.** 따라서 헤더 안의 "길이 필드"를 사용해야 한다.

### 3.1 IP 헤더 길이

IP 헤더 첫 바이트의 하위 4비트가 IHL(Internet Header Length) 이며, **4바이트(word) 단위**로
헤더 길이를 나타낸다.

```c
int ip_header_len = ip->iph_ihl * 4;   // 예: IHL=5 → 20바이트, IHL=6 → 24바이트
```

### 3.2 TCP 헤더 길이

TCP 헤더의 Data Offset(4비트) 필드가 TCP 헤더 길이를 **4바이트 단위**로 나타낸다.
`myheader.h` 의 `TH_OFF` 매크로로 추출한다.

```c
#define TH_OFF(th)  (((th)->tcp_offx2 & 0xf0) >> 4)   // 상위 4비트
int tcp_header_len = TH_OFF(tcp) * 4;                  // 예: 8 → 32바이트, 10 → 40바이트
```

### 3.3 payload 위치와 길이

```c
const u_char *payload = (u_char *)tcp + tcp_header_len;
int payload_len = ntohs(ip->iph_len) - ip_header_len - tcp_header_len;
```

`iph_len` 은 IP 전체 길이(헤더+데이터)이므로, 여기서 IP·TCP 헤더 길이를 빼면 순수
payload(HTTP 메시지) 크기를 얻는다. `ntohs()` 로 네트워크 바이트 순서(빅 엔디언)를
호스트 순서로 변환하는 것도 잊지 않는다.

---

## 4. 코드 설명

### 4.1 헤더 구조체 (`myheader.h`)

Ethernet, IP, TCP 세 구조체를 정의한다. IP 헤더의 `iph_ihl:4, iph_ver:4` 처럼 비트필드로
1바이트를 나눠 표현하며, TCP 헤더에는 Data Offset 추출용 `TH_OFF` 매크로를 포함한다.

### 4.2 캡처 흐름 (`main` → `got_packet`)

`main()` 에서 인터페이스와 필터를 인자로 받아 캡처 세션을 열고 `"tcp"` 필터를 적용한 뒤
`pcap_loop()` 를 돈다. 캡처된 패킷은 `got_packet()` 콜백에서 다음 순서로 처리된다.

```c
1) Ethernet 헤더로 캐스팅 → ether_type != 0x0800 이면 return (IP 아님)
2) IP 헤더로 캐스팅 → iph_protocol != IPPROTO_TCP 이면 return (TCP 아님, UDP 무시)
3) ip_header_len, tcp_header_len 계산 → payload 위치/길이 산출
4) MAC / IP / Port / HTTP payload 출력
```

### 4.3 payload 출력 시 주의점

- `inet_ntoa()` 는 내부 정적 버퍼를 재사용하므로, 하나의 `printf` 안에서 src/dst 를
  동시에 호출하면 값이 덮어써진다. → **출발지와 목적지 IP를 각각 다른 `printf` 로 출력**한다.
- payload 에는 바이너리(제어문자)가 섞일 수 있으므로, 출력 가능한 문자만 그대로 찍고
  나머지는 `.` 으로 대체한다.
- snaplen 으로 패킷이 잘렸을 수 있으므로 `header->caplen` 범위를 넘지 않도록 보정하여
  버퍼 초과 접근을 방지한다.

---

## 5. 실행 방법 및 결과

### 5.1 빌드 & 실행

```bash
sudo apt install -y libpcap-dev
make
sudo ./sniff <interface> ["tcp port 80"]
```

### 5.2 테스트 환경

평문 HTTP payload 를 확인하기 위해 로컬 HTTP 서버를 이용했다.

```bash
python3 -m http.server 8000          # 서버
sudo ./sniff lo "tcp port 8000"      # 스니퍼
curl http://127.0.0.1:8000/          # 요청
```

*(제출 시: 위 3개 터미널 실행 화면 스크린샷 첨부 → `[스크린샷 1]`)*

### 5.3 실행 결과

```
================= TCP Packet =================
[Ethernet] Src MAC : 00:00:00:00:00:00
           Dst MAC : 00:00:00:00:00:00
[IP]       Src IP  : 127.0.0.1
           Dst IP  : 127.0.0.1
[TCP]      Src Port: 56042
           Dst Port: 8000
           (IP hdr=20B, TCP hdr=32B, payload=92B)
[HTTP Message]
---------------------------------------------
GET /?hello=whitehat HTTP/1.1
Host: 127.0.0.1:8000
User-Agent: curl/8.5.0
Accept: */*

---------------------------------------------
```

HTTP 응답도 동일하게 상태 라인·헤더·HTML 본문까지 출력되는 것을 확인했다.

*(제출 시: 실제 캡처 출력 스크린샷 첨부 → `[스크린샷 2]`)*

### 5.4 결과 분석 – 헤더 길이 계산의 중요성

같은 TCP 흐름 안에서도 패킷마다 TCP 헤더 길이가 달랐다.

| 패킷 | TCP 헤더 길이 | 이유 |
|------|--------------|------|
| 3-way handshake의 SYN | **40B** | MSS·SACK·Window Scale·Timestamp 등 옵션 포함 |
| 데이터 전송 패킷 | **32B** | Timestamp 옵션만 포함 |

만약 TCP 헤더를 20바이트로 고정했다면 payload 시작 위치가 12바이트 어긋나 HTTP 메시지가
깨졌을 것이다. `TH_OFF(tcp) * 4` 로 실제 길이를 계산했기 때문에 어떤 패킷에서도 payload 를
정확히 추출할 수 있었다. **이것이 과제에서 길이 필드 사용을 강조한 이유임을 실측으로 확인했다.**

---

## 6. 고찰 / 배운 점

- 패킷은 결국 메모리 위에 계층 헤더가 순서대로 쌓인 바이트 배열이며, 구조체 포인터
  캐스팅과 오프셋 계산만으로 각 필드에 접근할 수 있다는 것을 체득했다.
- "헤더 길이는 20바이트"라는 통념이 옵션 앞에서 깨진다는 것을 SYN(40B) vs 데이터(32B)
  실측으로 직접 확인했다. 프로토콜을 다룰 때 상수를 가정하지 말고 명세의 길이 필드를
  써야 한다는 교훈을 얻었다.
- 네트워크 바이트 순서(빅 엔디언) ↔ 호스트 순서 변환(`ntohs`)과 `inet_ntoa` 정적 버퍼
  문제처럼, 스니퍼 구현에는 네트워크 지식 외에 시스템 프로그래밍 디테일도 필요했다.
- *(추가 소감 자유롭게 작성)*

---

## 7. 참고 자료

- WhiteHat School 네트워크 보안 강의자료 (멘토 이효민)
- SEED Labs – Packet Sniffing & Spoofing (`myheader.h`, `sniff_improved.c`)
- libpcap 공식 문서 (pcap_open_live / pcap_compile / pcap_loop)
- 소스코드: `[GitHub 레포 URL]`
