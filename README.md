# WhiteHat School – PCAP Programming

libpcap 을 이용해 **TCP 패킷**을 캡처하고 Ethernet / IP / TCP 헤더 정보와
HTTP 메시지(application 계층 payload)를 출력하는 패킷 스니퍼.

## 출력 항목
- Ethernet Header : src MAC / dst MAC
- IP Header       : src IP / dst IP
- TCP Header      : src port / dst port
- HTTP Message    : TCP payload

> IP·TCP 헤더는 옵션 때문에 길이가 가변이므로, 고정 `sizeof()` 가 아니라
> 헤더의 **길이 필드**(`iph_ihl`, TCP data offset)로 payload 위치를 계산한다.

## 빌드
```bash
sudo apt install -y libpcap-dev   # 최초 1회
make
```

## 실행
```bash
sudo ./sniff <interface> ["BPF filter"]

# 예시
sudo ./sniff ens33                 # 기본 필터 "tcp"
sudo ./sniff ens33 "tcp port 80"   # HTTP 트래픽만
```
> 인터페이스 이름은 `ip -br address` 로 확인 (예: `ens33`, `enp0s3`, `eth0`).

## 테스트 방법 (평문 HTTP)
요즘 웹은 대부분 HTTPS 라 평문 HTTP payload 를 보려면 로컬 서버를 이용한다.
```bash
# 터미널 1: 로컬 HTTP 서버
python3 -m http.server 8000

# 터미널 2: 스니퍼
sudo ./sniff lo "tcp port 8000"

# 터미널 3: 요청 발생
curl http://127.0.0.1:8000/
```

## 파일 구성
| 파일 | 설명 |
|------|------|
| `myheader.h` | Ethernet / IP / TCP 헤더 구조체 정의 |
| `sniff.c`    | 캡처 · 파싱 · 출력 메인 코드 |
| `Makefile`   | 빌드 스크립트 |
