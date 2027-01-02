#pragma once

#include <string>
#include <cstring>
#include <vector>
#include <cstdint>
#include "ip.h"
#include "mac.h"
#include "arphdr.h"
#include "ethhdr.h"
    #if defined(_WIN32) || defined(_WIN64)
        // Windows 헤더
        #include <winsock2.h>
        #include <ws2tcpip.h>
        #include <windows.h>
        #include <iphlpapi.h>
        #include <netioapi.h>
        #include <wintun.h>
        #include <pcap.h>
        #include <windivert.h>
    #elif defined(__linux__)
        // 리눅스 헤더
        #include <unistd.h>
        #include <linux/types.h>
        #include <linux/netfilter.h>
        #include <libnetfilter_queue/libnetfilter_queue.h>
        extern char **environ; // posix_spawnp에 필요한 환경 변수
    #endif
namespace OsUtil {
    #if defined(_WIN32) || defined(_WIN64)
        // NIC에서 IP를 가져오는 함수
        Ip get_source_ip(const char* source_nic);

        // NIC에서 MAC을 가져오는 함수
        Mac get_source_mac(const char* source_nic);

        // NIC에서 MTU를 가져오는 함수
        int get_source_mtu(const char* source_nic);

        // NIC의 Adapter Name을 가져오는 함수
        std::string get_source_nic_adapter_name(const char* source_nic);

        // NIC의 Index를 가져오는 함수
        ULONG get_source_nic_index(const char* source_nic);

        // NIC의 LUID를 가져오는 함수
        NET_LUID get_source_nic_luid(const char* source_nic);

        // Utility 명령어 사용 함수
        int exec_cmd_util(const std::vector<std::string>& args);

        // IPv4 포워딩 활성화 함수
        bool enable_ipv4_forwarding();

        // NIC의 Offload 기능 비활성화 함수
        bool disable_offload(const char* source_nic);

        // NIC의 Offload 기능 활성화 함수
        bool enable_offload(const char* source_nic);

        // IPv6 바인딩 비활성화 함수
        bool disable_ipv6();

        // IPv6 바인딩 활성화 함수
        bool enable_ipv6();

        // 대상 IP의 MAC 주소를 가져오는 함수
        Mac get_target_mac(const char* source_nic, Ip source_ip, Mac source_mac, Ip target_ip, uint64_t timeout);

        // tcp 소켓 할당 함수
        SOCKET get_tcp_socket(Ip source_ip, uint16_t source_port);

        // 소켓 논블럭 설정 함수
        int set_nonblock_socket(SOCKET socket);

        // l4 프로토콜 port 가져오는 함수
        int get_port_from_l4_socket(SOCKET l4_socket);

        // 소켓 리소스 해제 함수
        int close_socket(SOCKET socket);

        // Wintun DLL 로드 함수
        HMODULE load_wintun_dll();

        // Wintun 가상 어댑터 생성 함수
        WINTUN_ADAPTER_HANDLE create_wintun_adapter(HMODULE wintun_dll, const char* adapter_name);

        // Wintun 패킷 송수신 세션 시작 함수
        WINTUN_SESSION_HANDLE start_wintun_session(HMODULE wintun_dll, WINTUN_ADAPTER_HANDLE tun_adapter, DWORD ring_size);

        // Wintun 패킷 송수신 세션 종료 함수
        int end_wintun_session(HMODULE wintun_dll, WINTUN_SESSION_HANDLE& tun_session);

        // Wintun 가상 어댑터 핸들 해제 함수
        int close_wintun_adapter(HMODULE wintun_dll, WINTUN_ADAPTER_HANDLE& tun_adapter);

        // Wintun DLL 해제 함수
        int free_wintun_dll(HMODULE& wintun_dll);

        // Npcap 송신 핸들 열기 함수
        pcap_t* open_pcap_handle(const std::string& adapter_name);

        // Npcap 핸들 리소스 해제 함수
        int close_pcap_handle(pcap_t* pcap_handle);

        // WinDivert 수신 핸들 열기 함수
        HANDLE open_windivert_handle(const std::string& filter, INT16 priority);

        // WinDivert 수신 큐 설정 함수
        int set_windivert_queue(HANDLE windivert_handle, UINT64 queue_len, UINT64 queue_size, UINT64 queue_time);

        // WinDivert 핸들 리소스 해제 함수
        int close_windivert_handle(HANDLE windivert_handle);

        // 이벤트 생성 함수
        HANDLE get_event_handle(LPSECURITY_ATTRIBUTES event_attributes, BOOL manual_reset, BOOL initial_state, LPCWSTR event_name);
    
        // Windows 핸들 리소스 해제 함수
        int close_handle(HANDLE handle);

        // Winsock 초기화 함수
        int init_winsock();

        // Winsock 리소스 해제 함수
        int cleanup_winsock();

    #elif defined(__linux__)
        // Utility 명령어 사용 함수
        int exec_cmd_util(const std::vector<std::string>& args);
        // 오프로드 제어 함수
        bool set_offload(const char* source_nic, __u32 cmd, const char* name, bool enable);
        // 시그널 핸들러 등록 함수
        bool set_signal_handler(int signal, void (*handler_func)(int));
        // epoll fd 할당 함수
        int get_epoll_fd();
        // fd 리소스 해제 함수
        int close_fd(int fd);
        // epll fd 설정 함수
        int ctl_epoll_fd(int epoll_fd, int option, int target_fd, int flags);
        //ipv4 nfq 핸들 오픈 함수
        struct nfq_handle* open_nfq_ipv4_handle();
        //ipv4 nfq 큐 생성 함수
        struct nfq_q_handle* create_nfq_q_ipv4_handle(struct nfq_handle* nfq_ipv4_handle, uint16_t nfq_q_num, uint32_t nfq_q_len, nfq_callback* nfq_callback_func, void* nfq_callback_arg);
        //nfq fd 할당 함수
        int get_nfq_fd(struct nfq_handle* _nfq_handle);
        // nfq 리소스 해제 함수
        int close_nfq(struct nfq_handle* _nfq_handle, nfq_q_handle* _nfq_q_handle);
        // l2 raw_socket 할당 함수
        int get_l2_raw_socket_fd(const char* source_nic);

        // l3 raw_socket 할당 함수
        int get_l3_raw_socket_fd(const char* source_nic);

        // L3 Raw Socket 목적지 설정 함수
        int connect_l3_raw_socket(int raw_socket_fd, uint32_t dest_ip);

        // bpf 필터 적용 함수
        int set_bpf_filter(int fd, const std::string& filter_str);
        // bpf 필터 제거 함수
        int del_bpf_filter(int fd);
        // fd 논블럭 설정 함수
        int set_nonblock_fd(int fd);
        // nic에서 ip를 가져오는 함수
        Ip get_source_ip(const char* source_nic);
        // nic에서 mac을 가져오는 함수
        Mac get_source_mac(const char* source_nic);
        // nic에서 mtu를 가져오는 함수
        int get_source_mtu(const char* source_nic);
        // target의 mac을 알아내는 함수
        Mac get_target_mac(const char* source_nic, Ip source_ip, Mac source_mac, Ip target_ip,uint64_t timeout);
        // tun fd 할당함수
        int get_tun_fd(const char* virtual_nic,int virtual_nic_mtu, Ip virtual_ip, Ip virtual_subnet);
        // tun fd 할당함수 오버로드
        int get_tun_fd(const char* virtual_nic);
        //서브넷 prefix 계산 함수
        
        // tcp 소켓 fd 할당 함수
        int get_tcp_socket_fd(Ip source_ip, uint16_t source_port);
        // udp 소켓 fd 할당 함수
        int get_udp_socket_fd(Ip source_ip, uint16_t source_port);
        // l4 프로토콜 port 가져오는 함수
        int get_port_from_l4_socket_fd(int l4_socket_fd);
        // can 소켓 fd 할당 함수
        int get_can_socket_fd(const char* source_nic);

    #endif
        int calc_subnet_prefix_len(Ip subnet);
}

