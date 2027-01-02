#include "osutil.h"
#include <string>
#include <vector>
#include <cstdint>
#include <iostream>
#include <chrono>
#include <cerrno>
#include <cstring>
#include <csignal>

#define MAX_BUFFER_SIZE 65535

#if defined(_WIN32) || defined(_WIN64)
    // Windows 헤더
    #include <pcap.h>
    #include <ntddndis.h>

    #pragma comment(lib, "Iphlpapi.lib")

    #include <objbase.h>
    #include <netcfgx.h>
    #include <netcfgn.h>

    #pragma comment(lib, "Ole32.lib")
    #pragma comment(lib, "Uuid.lib")
    #pragma comment(lib, "Ws2_32.lib")

#elif defined(__linux__)
    // Linux 헤더
    #include <unistd.h>
    #include <spawn.h>
    #include <sys/ioctl.h>
    #include <sys/wait.h>
    #include <sys/socket.h>
    #include <linux/can.h>
    #include <linux/can/raw.h>
    #include <sys/epoll.h>
    #include <net/if.h>
    #include <linux/sockios.h>
    #include <linux/ethtool.h>
    #include <linux/if_packet.h> 
    #include <linux/filter.h>
    #include <arpa/inet.h>
    #include <pcap.h>
    #include <fcntl.h>
    #include <linux/if_tun.h>
#endif

#if defined(_WIN32) || defined(_WIN64)
    //Windows 함수

// NIC 검색 공통 함수
static PIP_ADAPTER_ADDRESSES find_adapter(const char* source_nic, std::vector<BYTE>& buffer)
{
    if (source_nic == nullptr || source_nic[0] == '\0') {
        std::cerr << "[ERROR] find_adapter : Invalid NIC name\n";
        return nullptr;
    }

    // NIC 이름을 Windows 유니코드 문자열로 변환하기 위한 크기 조회
    int wide_len = MultiByteToWideChar(CP_ACP, 0, source_nic, -1, nullptr, 0);
    if (wide_len == 0) {
        std::cerr << "[ERROR] MultiByteToWideChar : " << GetLastError() << '\n';
        return nullptr;
    }

    // NIC 이름을 wchar_t 문자열로 변환
    std::wstring wide_source_nic(wide_len, L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, source_nic, -1, wide_source_nic.data(), wide_len) == 0) {
        std::cerr << "[ERROR] MultiByteToWideChar : " << GetLastError() << '\n';
        return nullptr;
    }

    // 문자열 끝의 NULL 문자 제거
    wide_source_nic.resize(wide_len - 1);

    ULONG bufferSize = 15000;
    ULONG result;

    PIP_ADAPTER_ADDRESSES adapters = nullptr;

    do {
        buffer.resize(bufferSize);

        adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(
            buffer.data());

        result = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_INCLUDE_ALL_INTERFACES,
            nullptr,
            adapters,
            &bufferSize);

    } while (result == ERROR_BUFFER_OVERFLOW);

    if (result != NO_ERROR) {
        std::cerr << "[ERROR] GetAdaptersAddresses : "
            << result << '\n';

        return nullptr;
    }

    for (PIP_ADAPTER_ADDRESSES adapter = adapters;
        adapter != nullptr;
        adapter = adapter->Next) {

        if (adapter->FriendlyName != nullptr && wide_source_nic == adapter->FriendlyName)
            return adapter;
    }

    std::cerr << "[ERROR] find_adapter : NIC not found\n";

    return nullptr;
}

// Winsock 초기화 함수
int OsUtil::init_winsock() {
    WSADATA wsa_data{};
    int result = WSAStartup(MAKEWORD(2, 2), &wsa_data);
    if (result != 0) {
        std::cerr << "[ERROR] WSAStartup: " << result << '\n';
        return -1;
    }
    return 0;
}

// Winsock 리소스 해제 함수
int OsUtil::cleanup_winsock() {
    if (WSACleanup() == SOCKET_ERROR) {
        std::cerr << "[ERROR] WSACleanup: " << WSAGetLastError() << '\n';
        return -1;
    }
    return 0;
}

// NIC에서 IP를 가져오는 함수
Ip OsUtil::get_source_ip(const char* source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_ip : IPv4 not found\n";
        return Ip(0);
    }
        

    for (PIP_ADAPTER_UNICAST_ADDRESS addr = adapter->FirstUnicastAddress;
        addr != nullptr;
        addr = addr->Next) {

        LPSOCKADDR sa = addr->Address.lpSockaddr;

        if (sa == nullptr || sa->sa_family != AF_INET)
            continue;

        sockaddr_in* ipv4 = reinterpret_cast<sockaddr_in*>(sa);

        return Ip(ntohl(ipv4->sin_addr.s_addr));
    }

    std::cerr << "[ERROR] get_source_ip : IPv4 not found\n";

    return Ip(0);
}

// NIC에서 MAC을 가져오는 함수
Mac OsUtil::get_source_mac(const char* source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_mac : " << "MAC not found\n";
        return Mac::nullMac();
    }

    if (adapter->PhysicalAddressLength != Mac::SIZE) {
        std::cerr << "[ERROR] get_source_mac : " << "Invalid MAC address length\n";

        return Mac::nullMac();
    }

    return Mac(adapter->PhysicalAddress);
}

// NIC에서 MTU를 가져오는 함수
int OsUtil::get_source_mtu(const char* source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_mtu : " << "MTU not found\n";
        return -1;
    }

    if (adapter->Mtu == 0) {
        std::cerr << "[ERROR] get_source_mtu : Invalid MTU\n";
        return -1;
    }

    return static_cast<int>(adapter->Mtu);
}


// NIC의 어댑터 식별 이름을 가져오는 함수
std::string OsUtil::get_source_nic_adapter_name(const char* source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_adapter_name : "
            << "Adapter lookup failed\n";

        return "";
    }

    return std::string(adapter->AdapterName);
}


// NIC의 Index를 가져오는 함수
ULONG OsUtil::get_source_nic_index(const char * source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_index : "
            << "Adapter lookup failed\n";

        return 0;
    }

    return adapter->IfIndex;
}


// NIC의 LUID를 가져오는 함수
NET_LUID OsUtil::get_source_nic_luid(const char* source_nic)
{
    std::vector<BYTE> buffer;

    PIP_ADAPTER_ADDRESSES adapter = find_adapter(source_nic, buffer);

    if (adapter == nullptr) {
        std::cerr << "[ERROR] get_source_luid : "
            << "Adapter lookup failed\n";

        return NET_LUID{};
    }

    return adapter->Luid;
}

bool OsUtil::enable_ipv4_forwarding()
{
    // Windows IP 인터페이스 정보 테이블을 가리킬 포인터
    // GetIpInterfaceTable()에서 필요한 메모리를 직접 할당함
    PMIB_IPINTERFACE_TABLE table = nullptr;


    // 시스템에 존재하는 전체 IPv4 인터페이스 정보 조회
    // AF_INET  : IPv4 인터페이스 조회
    // &table   : 할당된 인터페이스 테이블의 주소를 전달받을 포인터
    ULONG result = GetIpInterfaceTable(AF_INET, &table);

    // 인터페이스 정보 조회 실패 시 오류 코드 출력
    if (result != NO_ERROR) {
        std::cerr << "[ERROR] GetIpInterfaceTable : "
            << result << '\n';
        return false;
    }

    // 조회된 IPv4 인터페이스 목록 순회
    // NumEntries : 테이블에 저장된 인터페이스 항목 개수
    for (ULONG i = 0; i < table->NumEntries; i++) {

        // 현재 인터페이스 정보를 복사
        // 기존 인터페이스 설정을 유지하면서 필요한 항목만 변경하기 위함
        MIB_IPINTERFACE_ROW row = table->Table[i];

        // 이미 IPv4 포워딩이 활성화된 인터페이스는 건너뜀
        // 불필요한 설정 변경 방지
        if (row.ForwardingEnabled)
            continue;

        // IPv4 패킷 포워딩 활성화
        // 해당 인터페이스로 수신한 패킷을 다른 인터페이스로
        // 전달할 수 있도록 설정
        row.ForwardingEnabled = TRUE;

        // IPv6의 사이트 접두사 길이를 나타내는 필드
        // IPv4 인터페이스 설정 시 반드시 0으로 지정해야 함
        // 잘못된 값이 전달되면 ERROR_INVALID_PARAMETER(87)가 발생할 수 있음
        row.SitePrefixLength = 0;

        // 변경한 인터페이스 정보를 Windows 네트워크 스택에 적용
        result = SetIpInterfaceEntry(&row);

        // 인터페이스 설정 변경 실패 시 오류 코드와 NIC 인덱스 출력
        if (result != NO_ERROR) {
            std::cerr << "[ERROR] SetIpInterfaceEntry : "
                << result
                << " (NIC Index: " << row.InterfaceIndex << ")\n";

            // GetIpInterfaceTable()에서 할당한 메모리 해제
            FreeMibTable(table);
            return false;
        }
    }

    // 전체 인터페이스 설정 완료 후 테이블 메모리 해제
    // Windows API에서 할당한 메모리이므로 delete 또는 free()가 아닌
    // FreeMibTable()을 사용하여 해제해야 함
    FreeMibTable(table);

    return true;
}

// NIC의 Offload 기능 비활성화 함수
bool OsUtil::disable_offload(const char* source_nic)
{
    // source_nic : Windows NIC의 Friendly Name (예: "Wi-Fi")
    // 반환값: OID 설정 요청 성공 시 true, 실패 시 false



    // NIC의 Friendly Name을 사용하여 Adapter Name 조회
    // Friendly Name 예시 : Wi-Fi
    // Adapter Name 예시 : {D96B3441-930F-4B81-9D65-AF78B3540923}
    std::string adapter_name =
        OsUtil::get_source_nic_adapter_name(source_nic);

    // NIC를 찾지 못했거나 Adapter Name 조회에 실패한 경우
    if (adapter_name.empty()) {
        std::cerr << "[ERROR] disable_offload : Adapter not found\n";
        return false;
    }

    // Npcap에서 사용하는 네트워크 장치 이름 생성
    // NPF : NetGroup Packet Filter
    // Npcap 장치는 일반적으로 \Device\NPF_{GUID} 형태로 식별됨
    std::string device = "\\Device\\NPF_" + adapter_name;

    // Npcap API 호출 실패 시 오류 메시지를 전달받을 버퍼
    // PCAP_ERRBUF_SIZE : Npcap에서 정의한 오류 메시지 버퍼 크기
    char errbuf[PCAP_ERRBUF_SIZE] = {};

    // 지정된 NIC에 접근하기 위한 Npcap 핸들 생성
    pcap_t* handle = pcap_open_live(
        device.c_str(),         // Npcap 장치 이름
        65535,                  // Snap Length: 패킷당 최대 캡처 바이트 수
        0,                      // Promiscuous Mode 비활성화
        100,                    // 패킷 캡처 버퍼 타임아웃(ms)
        errbuf                  // 오류 메시지 저장 버퍼
    );

    // Npcap 핸들 생성 실패 시 오류 메시지 출력
    if (handle == nullptr) {
        std::cerr << "[ERROR] pcap_open_live : "
            << errbuf << '\n';
        return false;
    }

    // NIC의 Offload 지원 기능을 저장할 구조체
    NDIS_OFFLOAD capabilities{};

    // 구조체 버퍼 크기
    size_t capabilities_size = sizeof(capabilities);

    // NIC의 Offload 지원 기능 조회
    int query_result = pcap_oid_get_request(
        handle,
        OID_TCP_OFFLOAD_HARDWARE_CAPABILITIES,
        &capabilities,
        &capabilities_size
    );

    // 조회 실패 처리
    if (query_result != 0) {
        std::cerr << "[ERROR] Offload capabilities query : "
            << pcap_geterr(handle) << '\n';

        pcap_close(handle);
        return false;
    }

    // 조회 결과 출력
    std::cout << "Offload capabilities query success\n";

    std::cout << "Revision : "
        << static_cast<int>(capabilities.Header.Revision)
        << '\n';

    std::cout << "Header Size : "
        << capabilities.Header.Size
        << '\n';

    std::cout << "Returned Size : "
        << capabilities_size
        << '\n';

    /////
    // 반환된 Offload 지원 정보 구조체 검증
    if (capabilities_size < sizeof(NDIS_OBJECT_HEADER) ||
        capabilities_size > sizeof(NDIS_OFFLOAD) ||
        capabilities.Header.Type != NDIS_OBJECT_TYPE_OFFLOAD ||
        capabilities.Header.Revision < NDIS_OFFLOAD_REVISION_1 ||
        capabilities.Header.Size < NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_1 ||
        capabilities.Header.Size > capabilities_size) {

        std::cerr << "[ERROR] Invalid offload structure\n";

        pcap_close(handle);
        return false;
    }
    /////


    // NIC의 Offload 지원 정보 출력
    std::cout << "\n===== HARDWARE CAPABILITIES =====\n";

    // Checksum Offload
    std::cout << "IPv4 Checksum TX : "
        << capabilities.Checksum.IPv4Transmit.IpChecksum << '\n';

    std::cout << "IPv4 Checksum RX : "
        << capabilities.Checksum.IPv4Receive.IpChecksum << '\n';

    std::cout << "TCP IPv4 TX : "
        << capabilities.Checksum.IPv4Transmit.TcpChecksum << '\n';

    std::cout << "TCP IPv4 RX : "
        << capabilities.Checksum.IPv4Receive.TcpChecksum << '\n';

    std::cout << "UDP IPv4 TX : "
        << capabilities.Checksum.IPv4Transmit.UdpChecksum << '\n';

    std::cout << "UDP IPv4 RX : "
        << capabilities.Checksum.IPv4Receive.UdpChecksum << '\n';

    std::cout << "TCP IPv6 TX : "
        << capabilities.Checksum.IPv6Transmit.TcpChecksum << '\n';

    std::cout << "TCP IPv6 RX : "
        << capabilities.Checksum.IPv6Receive.TcpChecksum << '\n';

    std::cout << "UDP IPv6 TX : "
        << capabilities.Checksum.IPv6Transmit.UdpChecksum << '\n';

    std::cout << "UDP IPv6 RX : "
        << capabilities.Checksum.IPv6Receive.UdpChecksum << '\n';

    // LSO
    std::cout << "LSOv1 IPv4 MaxSize : "
        << capabilities.LsoV1.IPv4.MaxOffLoadSize << '\n';

    std::cout << "LSOv2 IPv4 MaxSize : "
        << capabilities.LsoV2.IPv4.MaxOffLoadSize << '\n';

    std::cout << "LSOv2 IPv6 MaxSize : "
        << capabilities.LsoV2.IPv6.MaxOffLoadSize << '\n';

    // RSC
#if defined(NDIS_OFFLOAD_REVISION_3) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_3 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) {

        std::cout << "RSC IPv4 : "
            << static_cast<int>(capabilities.Rsc.IPv4.Enabled) << '\n';

        std::cout << "RSC IPv6 : "
            << static_cast<int>(capabilities.Rsc.IPv6.Enabled) << '\n';
    }
#endif


    // USO
#if defined(NDIS_OFFLOAD_REVISION_6) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_6 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) {

        std::cout << "USO IPv4 MaxSize : "
            << capabilities.UdpSegmentation.IPv4.MaxOffLoadSize << '\n';

        std::cout << "USO IPv6 MaxSize : "
            << capabilities.UdpSegmentation.IPv6.MaxOffLoadSize << '\n';
    }
#endif

    // UDP RSC (URO)
#if defined(NDIS_OFFLOAD_REVISION_8) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_8 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) {

        std::cout << "UDP RSC : "
            << static_cast<int>(capabilities.UdpRsc.Enabled) << '\n';
    }
#endif

    // NDIS(Network Driver Interface Specification)
    // Windows 네트워크 드라이버와 상위 네트워크 구성 요소 사이의
    // 표준 인터페이스

    // NIC의 Offload 설정을 변경하기 위한 NDIS 구조체
    // 전체 멤버를 0으로 초기화
    // Offload 설정 필드에서 NO_CHANGE에 해당하는 값은
    // 기존 설정을 변경하지 않음을 의미함
    // NIC의 Offload 설정을 변경하기 위한 NDIS 구조체
    // 전체 멤버를 0(NO_CHANGE)으로 초기화
    NDIS_OFFLOAD_PARAMETERS params{};

    // 비활성화할 Offload 기능이 존재하는지 확인
    bool need_update = false;

    // --------------------------------------------------------
    // NDIS 구조체 헤더 설정
    // --------------------------------------------------------

    // NDIS 구조체의 객체 유형 지정
    // 사용할 NDIS_OFFLOAD_PARAMETERS 구조체의 개정 버전 지정
    // 지정한 구조체 개정 버전에 대응하는 크기 설정
    // 컴파일에 사용된 전체 구조체 크기 대신 Revision에 맞는 크기를 전달
    // NDIS 구조체 헤더 설정
    // 기본적으로 Revision 1을 사용
    params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_1;
    params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_1;

    // --------------------------------------------------------
    // IPv4 Header Checksum Offload 비활성화
    // --------------------------------------------------------

    // NIC에서 수행하는 IPv4 헤더 체크섬 계산 및 검증 기능 비활성화
    // TX : 송신 시 IPv4 헤더 체크섬 계산
    // RX : 수신 시 IPv4 헤더 체크섬 검증
    if (capabilities.Checksum.IPv4Transmit.IpChecksum ||
        capabilities.Checksum.IPv4Receive.IpChecksum) {

        params.IPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_DISABLED;
        need_update = true;
    }


    // --------------------------------------------------------
    // TCP Checksum Offload 비활성화
    // --------------------------------------------------------

    // IPv4 기반 TCP 패킷의 송수신 체크섬 오프로드 비활성화
    // IPv4 기반 TCP Checksum Offload
    if (capabilities.Checksum.IPv4Transmit.TcpChecksum ||
        capabilities.Checksum.IPv4Receive.TcpChecksum) {

        params.TCPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_DISABLED;
        need_update = true;
    }

    // IPv6 기반 TCP Checksum Offload
    // IPv6 기반 TCP 패킷의 송수신 체크섬 오프로드 비활성화
    if (capabilities.Checksum.IPv6Transmit.TcpChecksum ||
        capabilities.Checksum.IPv6Receive.TcpChecksum) {

        params.TCPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_DISABLED;
        need_update = true;
    }

    // --------------------------------------------------------
    // UDP Checksum Offload 비활성화
    // --------------------------------------------------------

    
    // IPv4 기반 UDP Checksum Offload
    // IPv4 기반 UDP 패킷의 송수신 체크섬 오프로드 비활성화
    if (capabilities.Checksum.IPv4Transmit.UdpChecksum ||
        capabilities.Checksum.IPv4Receive.UdpChecksum) {

        params.UDPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_DISABLED;
        need_update = true;
    }

    // IPv6 기반 UDP Checksum Offload
    // IPv6 기반 UDP 패킷의 송수신 체크섬 오프로드 비활성화
    if (capabilities.Checksum.IPv6Transmit.UdpChecksum ||
        capabilities.Checksum.IPv6Receive.UdpChecksum) {

        params.UDPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_DISABLED;
        need_update = true;
    }


    // --------------------------------------------------------
    // LSO(Large Send Offload) 비활성화
    // --------------------------------------------------------

    // LSO:
    // 운영체제가 큰 TCP 송신 데이터를 NIC에 전달하면
    // NIC 측에서 이를 전송 가능한 크기의 TCP 세그먼트로 분할하는 기능
    // Linux의 TSO(TCP Segmentation Offload)와 유사한 기능

    // LSO Version 1 비활성화
    // LSO Version 1 IPv4
    if (capabilities.LsoV1.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV1.IPv4.MaxOffLoadSize > 0) {

        params.LsoV1 = NDIS_OFFLOAD_PARAMETERS_LSOV1_DISABLED;
        need_update = true;
    }

    // IPv4 기반 LSO Version 2 비활성화
    // LSO Version 2 IPv4
    if (capabilities.LsoV2.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV2.IPv4.MaxOffLoadSize > 0) {

        params.LsoV2IPv4 = NDIS_OFFLOAD_PARAMETERS_LSOV2_DISABLED;
        need_update = true;
    }


    // IPv6 기반 LSO Version 2 비활성화
    // LSO Version 2 IPv6
    if (capabilities.LsoV2.IPv6.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV2.IPv6.MaxOffLoadSize > 0) {

        params.LsoV2IPv6 = NDIS_OFFLOAD_PARAMETERS_LSOV2_DISABLED;
        need_update = true;
    }



    // --------------------------------------------------------
    // RSC(Receive Segment Coalescing) 비활성화
    // --------------------------------------------------------

#if defined(NDIS_OFFLOAD_REVISION_3) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_3) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_3)

    // RSC:
    // 수신한 여러 TCP 세그먼트를 하나의 큰 데이터 단위로 병합하여
    // 상위 네트워크 스택의 패킷 처리 횟수를 줄이는 기능
    // Linux의 GRO(Generic Receive Offload)와 유사한 기능

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_3 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) {

        // IPv4 기반 RSC
        if (capabilities.Rsc.IPv4.Enabled) {
            params.RscIPv4 = NDIS_OFFLOAD_PARAMETERS_RSC_DISABLED;
            need_update = true;
        }

        // IPv6 기반 RSC
        if (capabilities.Rsc.IPv6.Enabled) {
            params.RscIPv6 = NDIS_OFFLOAD_PARAMETERS_RSC_DISABLED;
            need_update = true;
        }

        // RSC 설정이 필요한 경우 Revision 3 사용
        if (capabilities.Rsc.IPv4.Enabled ||
            capabilities.Rsc.IPv6.Enabled) {

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_3;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_3;
        }
    }

#endif

    // --------------------------------------------------------
    // USO(UDP Segmentation Offload) 비활성화
    // --------------------------------------------------------
#if defined(NDIS_OFFLOAD_REVISION_6) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_5) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_5)
    // USO:
    // 큰 UDP 송신 데이터를 여러 개의 UDP 데이터그램으로
    // 분할하는 작업을 NIC 측에 위임하는 기능
    // TCP의 LSO에 대응하는 UDP 송신 오프로드 기능

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_6 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) {

        // IPv4 기반 USO
        if (capabilities.UdpSegmentation.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
            capabilities.UdpSegmentation.IPv4.MaxOffLoadSize > 0) {

            params.UdpSegmentation.IPv4 = NDIS_OFFLOAD_PARAMETERS_USO_DISABLED;
            need_update = true;
        }

        // IPv6 기반 USO
        if (capabilities.UdpSegmentation.IPv6.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
            capabilities.UdpSegmentation.IPv6.MaxOffLoadSize > 0) {

            params.UdpSegmentation.IPv6 = NDIS_OFFLOAD_PARAMETERS_USO_DISABLED;
            need_update = true;
        }

        // USO 설정이 필요한 경우 Revision 5 사용
        if (params.UdpSegmentation.IPv4 == NDIS_OFFLOAD_PARAMETERS_USO_DISABLED ||
            params.UdpSegmentation.IPv6 == NDIS_OFFLOAD_PARAMETERS_USO_DISABLED) {

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_5;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_5;
        }
    }

#endif

    // --------------------------------------------------------
    // UDP RSC(URO) 비활성화
    // --------------------------------------------------------

#if defined(NDIS_OFFLOAD_REVISION_8) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_6) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_6) && \
    defined(NDIS_OFFLOAD_PARAMETERS_UDP_RSC_DISABLED)

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_8 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) {

        if (capabilities.UdpRsc.Enabled) {

            params.UdpRsc.Enabled =
                NDIS_OFFLOAD_PARAMETERS_UDP_RSC_DISABLED;

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_6;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_6;

            need_update = true;
        }
    }

#endif

    // --------------------------------------------------------
    // 비활성화할 Offload 기능이 없는 경우
    // --------------------------------------------------------

    if (!need_update) {
        std::cout << "No supported offload features to disable\n";

        pcap_close(handle);
        return true;
    }


    // --------------------------------------------------------
    // NDIS OID 설정 요청
    // --------------------------------------------------------

    // OID(Object Identifier):
    // NDIS에서 네트워크 드라이버의 정보 조회 또는 설정 변경에
    // 사용하는 요청 식별자

    // NDIS에 전달할 설정 구조체의 크기
    // pcap_oid_set_request()에서 크기 정보에 접근할 수 있도록
    // size_t 변수로 선언한 뒤 주소를 전달

    std::cout << "\n===== OFFLOAD PARAMETERS =====\n";

    std::cout << "Revision : "
        << static_cast<int>(params.Header.Revision) << '\n';

    std::cout << "Size : " << params.Header.Size << '\n';

    //size_t size = params.Header.Size;
    size_t size = sizeof(params);

    std::cout << "NDIS_OFFLOAD_PARAMETERS Size : "
        << sizeof(params) << '\n';

    // Npcap을 통해 NIC의 NDIS Offload 설정 변경 요청
    int result = pcap_oid_set_request(
        handle,
        OID_TCP_OFFLOAD_PARAMETERS,
        &params,
        &size
    );



    // NDIS OID 설정 요청 실패 시 오류 메시지 출력
    // 성공 시 0, 실패 시 오류 코드 반환
    if (result != 0) {
        std::cerr << "[ERROR] pcap_oid_set_request : "
            << pcap_geterr(handle) << '\n';

        // 오류 발생 시에도 Npcap 핸들을 반드시 해제
        pcap_close(handle);
        return false;
    }

    // NDIS OID 설정 요청 완료 후 Npcap 핸들 해제
    // 핸들을 해제하더라도 변경된 Offload 설정은 유지됨
    pcap_close(handle);

    return true;
}

// NIC의 Offload 기능 활성화 함수
bool OsUtil::enable_offload(const char* source_nic)
{
    // source_nic : Windows NIC의 Friendly Name (예: "Wi-Fi")
    // 반환값: OID 설정 요청 성공 또는 변경 대상 없음 시 true, 실패 시 false

    // NIC의 Friendly Name을 사용하여 Adapter Name 조회
    // Friendly Name 예시 : Wi-Fi
    // Adapter Name 예시 : {D96B3441-930F-4B81-9D65-AF78B3540923}
    std::string adapter_name =
        OsUtil::get_source_nic_adapter_name(source_nic);

    // NIC를 찾지 못했거나 Adapter Name 조회에 실패한 경우
    if (adapter_name.empty()) {
        std::cerr << "[ERROR] enable_offload : Adapter not found\n";
        return false;
    }

    // Npcap에서 사용하는 네트워크 장치 이름 생성
    // NPF : NetGroup Packet Filter
    // Npcap 장치는 일반적으로 \Device\NPF_{GUID} 형태로 식별됨
    std::string device = "\\Device\\NPF_" + adapter_name;

    // Npcap API 호출 실패 시 오류 메시지를 전달받을 버퍼
    // PCAP_ERRBUF_SIZE : Npcap에서 정의한 오류 메시지 버퍼 크기
    char errbuf[PCAP_ERRBUF_SIZE] = {};

    // 지정된 NIC에 접근하기 위한 Npcap 핸들 생성
    pcap_t* handle = pcap_open_live(
        device.c_str(),         // Npcap 장치 이름
        65535,                  // Snap Length: 패킷당 최대 캡처 바이트 수
        0,                      // Promiscuous Mode 비활성화
        100,                    // 패킷 캡처 버퍼 타임아웃(ms)
        errbuf                  // 오류 메시지 저장 버퍼
    );

    // Npcap 핸들 생성 실패 시 오류 메시지 출력
    if (handle == nullptr) {
        std::cerr << "[ERROR] pcap_open_live : "
            << errbuf << '\n';
        return false;
    }

    // NIC의 Offload 지원 기능을 저장할 구조체
    NDIS_OFFLOAD capabilities{};

    // 구조체 버퍼 크기
    size_t capabilities_size = sizeof(capabilities);

    // NIC의 Offload 지원 기능 조회
    int query_result = pcap_oid_get_request(
        handle,
        OID_TCP_OFFLOAD_HARDWARE_CAPABILITIES,
        &capabilities,
        &capabilities_size
    );

    // 조회 실패 처리
    if (query_result != 0) {
        std::cerr << "[ERROR] Offload capabilities query : "
            << pcap_geterr(handle) << '\n';

        pcap_close(handle);
        return false;
    }

    // 조회 결과 출력
    std::cout << "Offload capabilities query success\n";

    std::cout << "Revision : "
        << static_cast<int>(capabilities.Header.Revision)
        << '\n';

    std::cout << "Header Size : "
        << capabilities.Header.Size
        << '\n';

    std::cout << "Returned Size : "
        << capabilities_size
        << '\n';

    // 반환된 Offload 지원 정보 구조체 검증
    if (capabilities_size < sizeof(NDIS_OBJECT_HEADER) ||
        capabilities_size > sizeof(NDIS_OFFLOAD) ||
        capabilities.Header.Type != NDIS_OBJECT_TYPE_OFFLOAD ||
        capabilities.Header.Revision < NDIS_OFFLOAD_REVISION_1 ||
        capabilities.Header.Size < NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_1 ||
        capabilities.Header.Size > capabilities_size) {

        std::cerr << "[ERROR] Invalid offload structure\n";

        pcap_close(handle);
        return false;
    }

    // NIC의 Offload 지원 정보 출력
    std::cout << "\n===== HARDWARE CAPABILITIES =====\n";

    // Checksum Offload
    std::cout << "IPv4 Checksum TX : "
        << capabilities.Checksum.IPv4Transmit.IpChecksum << '\n';

    std::cout << "IPv4 Checksum RX : "
        << capabilities.Checksum.IPv4Receive.IpChecksum << '\n';

    std::cout << "TCP IPv4 TX : "
        << capabilities.Checksum.IPv4Transmit.TcpChecksum << '\n';

    std::cout << "TCP IPv4 RX : "
        << capabilities.Checksum.IPv4Receive.TcpChecksum << '\n';

    std::cout << "UDP IPv4 TX : "
        << capabilities.Checksum.IPv4Transmit.UdpChecksum << '\n';

    std::cout << "UDP IPv4 RX : "
        << capabilities.Checksum.IPv4Receive.UdpChecksum << '\n';

    std::cout << "TCP IPv6 TX : "
        << capabilities.Checksum.IPv6Transmit.TcpChecksum << '\n';

    std::cout << "TCP IPv6 RX : "
        << capabilities.Checksum.IPv6Receive.TcpChecksum << '\n';

    std::cout << "UDP IPv6 TX : "
        << capabilities.Checksum.IPv6Transmit.UdpChecksum << '\n';

    std::cout << "UDP IPv6 RX : "
        << capabilities.Checksum.IPv6Receive.UdpChecksum << '\n';

    // LSO
    std::cout << "LSOv1 IPv4 MaxSize : "
        << capabilities.LsoV1.IPv4.MaxOffLoadSize << '\n';

    std::cout << "LSOv2 IPv4 MaxSize : "
        << capabilities.LsoV2.IPv4.MaxOffLoadSize << '\n';

    std::cout << "LSOv2 IPv6 MaxSize : "
        << capabilities.LsoV2.IPv6.MaxOffLoadSize << '\n';

    // RSC
#if defined(NDIS_OFFLOAD_REVISION_3) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_3 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) {

        std::cout << "RSC IPv4 : "
            << static_cast<int>(capabilities.Rsc.IPv4.Enabled) << '\n';

        std::cout << "RSC IPv6 : "
            << static_cast<int>(capabilities.Rsc.IPv6.Enabled) << '\n';
    }
#endif

    // USO
#if defined(NDIS_OFFLOAD_REVISION_6) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_6 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) {

        std::cout << "USO IPv4 MaxSize : "
            << capabilities.UdpSegmentation.IPv4.MaxOffLoadSize << '\n';

        std::cout << "USO IPv6 MaxSize : "
            << capabilities.UdpSegmentation.IPv6.MaxOffLoadSize << '\n';
    }
#endif

    // UDP RSC (URO)
#if defined(NDIS_OFFLOAD_REVISION_8) && defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8)
    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_8 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) {

        std::cout << "UDP RSC : "
            << static_cast<int>(capabilities.UdpRsc.Enabled) << '\n';
    }
#endif

    // NDIS(Network Driver Interface Specification)
   // Windows 네트워크 드라이버와 상위 네트워크 구성 요소 사이의
   // 표준 인터페이스

    // NIC의 Offload 설정을 변경하기 위한 NDIS 구조체
    // 전체 멤버를 0으로 초기화
    // NO_CHANGE에 해당하는 필드는 기존 설정을 유지함
    // Offload 설정 필드에서 NO_CHANGE에 해당하는 값은
    // 기존 설정을 변경하지 않음을 의미함
    NDIS_OFFLOAD_PARAMETERS params{};

    // 활성화할 Offload 기능이 존재하는지 확인
    bool need_update = false;

    // --------------------------------------------------------
    // NDIS 구조체 헤더 설정
    // --------------------------------------------------------

    // NDIS 구조체의 객체 유형 지정
    // 사용할 NDIS_OFFLOAD_PARAMETERS 구조체의 개정 버전 지정
    // 지정한 구조체 개정 버전에 대응하는 크기 설정
    // NDIS 구조체의 객체 유형 지정
    // 기본적으로 Revision 1을 사용
    params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_1;
    params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_1;


    // --------------------------------------------------------
    // IPv4 Header Checksum Offload 활성화
    // --------------------------------------------------------

    // NIC에서 수행하는 IPv4 헤더 체크섬 계산 및 검증 기능 활성화
    // TX : 송신 시 IPv4 헤더 체크섬 계산
    // RX : 수신 시 IPv4 헤더 체크섬 검증
    if (capabilities.Checksum.IPv4Transmit.IpChecksum &&
        capabilities.Checksum.IPv4Receive.IpChecksum) {

        params.IPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_ENABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Transmit.IpChecksum) {

        params.IPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_ENABLED_RX_DISABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Receive.IpChecksum) {

        params.IPv4Checksum = NDIS_OFFLOAD_PARAMETERS_RX_ENABLED_TX_DISABLED;
        need_update = true;
    }

    // --------------------------------------------------------
    // TCP Checksum Offload 활성화
    // --------------------------------------------------------

    // IPv4 기반 TCP 패킷의 송수신 체크섬 오프로드 활성화
    // IPv4 기반 TCP Checksum Offload
    if (capabilities.Checksum.IPv4Transmit.TcpChecksum &&
        capabilities.Checksum.IPv4Receive.TcpChecksum) {

        params.TCPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_ENABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Transmit.TcpChecksum) {

        params.TCPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_ENABLED_RX_DISABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Receive.TcpChecksum) {

        params.TCPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_RX_ENABLED_TX_DISABLED;
        need_update = true;
    }

    // IPv6 기반 TCP 패킷의 송수신 체크섬 오프로드 활성화
    // IPv6 기반 TCP Checksum Offload
    if (capabilities.Checksum.IPv6Transmit.TcpChecksum &&
        capabilities.Checksum.IPv6Receive.TcpChecksum) {

        params.TCPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_ENABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv6Transmit.TcpChecksum) {

        params.TCPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_ENABLED_RX_DISABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv6Receive.TcpChecksum) {

        params.TCPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_RX_ENABLED_TX_DISABLED;
        need_update = true;
    }

    // --------------------------------------------------------
    // UDP Checksum Offload 활성화
    // --------------------------------------------------------

    // IPv4 기반 UDP Checksum Offload
    // IPv4 기반 UDP Checksum Offload
    if (capabilities.Checksum.IPv4Transmit.UdpChecksum &&
        capabilities.Checksum.IPv4Receive.UdpChecksum) {

        params.UDPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_ENABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Transmit.UdpChecksum) {

        params.UDPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_TX_ENABLED_RX_DISABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv4Receive.UdpChecksum) {

        params.UDPIPv4Checksum = NDIS_OFFLOAD_PARAMETERS_RX_ENABLED_TX_DISABLED;
        need_update = true;
    }

    // IPv6 기반 UDP 패킷의 송수신 체크섬 오프로드 활성화
    // IPv6 기반 UDP Checksum Offload
    if (capabilities.Checksum.IPv6Transmit.UdpChecksum &&
        capabilities.Checksum.IPv6Receive.UdpChecksum) {

        params.UDPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_RX_ENABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv6Transmit.UdpChecksum) {

        params.UDPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_TX_ENABLED_RX_DISABLED;
        need_update = true;
    }
    else if (capabilities.Checksum.IPv6Receive.UdpChecksum) {

        params.UDPIPv6Checksum = NDIS_OFFLOAD_PARAMETERS_RX_ENABLED_TX_DISABLED;
        need_update = true;
    }

    // --------------------------------------------------------
    // LSO(Large Send Offload) 활성화
    // --------------------------------------------------------

    // 운영체제가 큰 TCP 송신 데이터를 NIC에 전달하면
    // NIC 측에서 전송 가능한 크기의 TCP 세그먼트로 분할

    // LSO Version 1 활성화
    // LSO Version 1 IPv4
    if (capabilities.LsoV1.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV1.IPv4.MaxOffLoadSize > 0) {

        params.LsoV1 = NDIS_OFFLOAD_PARAMETERS_LSOV1_ENABLED;
        need_update = true;
    }

    // IPv4 기반 LSO Version 2 활성화
    // LSO Version 2 IPv4
    if (capabilities.LsoV2.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV2.IPv4.MaxOffLoadSize > 0) {

        params.LsoV2IPv4 = NDIS_OFFLOAD_PARAMETERS_LSOV2_ENABLED;
        need_update = true;
    }

    // IPv6 기반 LSO Version 2 활성화
    // LSO Version 2 IPv6
    if (capabilities.LsoV2.IPv6.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
        capabilities.LsoV2.IPv6.MaxOffLoadSize > 0) {

        params.LsoV2IPv6 = NDIS_OFFLOAD_PARAMETERS_LSOV2_ENABLED;
        need_update = true;
    }

    // --------------------------------------------------------
    // RSC(Receive Segment Coalescing) 활성화
    // --------------------------------------------------------
#if defined(NDIS_OFFLOAD_REVISION_3) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_3) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_3)
    // 수신한 여러 TCP 세그먼트를 하나의 큰 데이터 단위로 병합하여
    // 상위 네트워크 스택의 패킷 처리 횟수를 줄이는 기능

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_3 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_3) {

        // IPv4 기반 RSC 활성화
        if (capabilities.Rsc.IPv4.Enabled) {
            params.RscIPv4 = NDIS_OFFLOAD_PARAMETERS_RSC_ENABLED;
            need_update = true;
        }

        // IPv6 기반 RSC 활성화
        if (capabilities.Rsc.IPv6.Enabled) {
            params.RscIPv6 = NDIS_OFFLOAD_PARAMETERS_RSC_ENABLED;
            need_update = true;
        }

        // RSC 설정이 필요한 경우 Revision 3 사용
        if (capabilities.Rsc.IPv4.Enabled ||
            capabilities.Rsc.IPv6.Enabled) {

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_3;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_3;
        }
    }

#endif

    // --------------------------------------------------------
    // USO(UDP Segmentation Offload) 활성화
    // --------------------------------------------------------

#if defined(NDIS_OFFLOAD_REVISION_6) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_5) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_5)

    // 큰 UDP 송신 데이터를 여러 개의 UDP 데이터그램으로
    // 분할하는 작업을 NIC 측에 위임하는 기능

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_6 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_6) {

        // IPv4 기반 USO 활성화
        if (capabilities.UdpSegmentation.IPv4.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
            capabilities.UdpSegmentation.IPv4.MaxOffLoadSize > 0) {

            params.UdpSegmentation.IPv4 = NDIS_OFFLOAD_PARAMETERS_USO_ENABLED;
            need_update = true;
        }

        // IPv6 기반 USO 활성화
        if (capabilities.UdpSegmentation.IPv6.Encapsulation != NDIS_ENCAPSULATION_NOT_SUPPORTED &&
            capabilities.UdpSegmentation.IPv6.MaxOffLoadSize > 0) {

            params.UdpSegmentation.IPv6 = NDIS_OFFLOAD_PARAMETERS_USO_ENABLED;
            need_update = true;
        }

        // USO 설정이 필요한 경우 Revision 5 사용
        if (params.UdpSegmentation.IPv4 == NDIS_OFFLOAD_PARAMETERS_USO_ENABLED ||
            params.UdpSegmentation.IPv6 == NDIS_OFFLOAD_PARAMETERS_USO_ENABLED) {

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_5;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_5;
        }
    }

#endif

    // --------------------------------------------------------
    // UDP RSC(URO) 활성화
    // --------------------------------------------------------

#if defined(NDIS_OFFLOAD_REVISION_8) && \
    defined(NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) && \
    defined(NDIS_OFFLOAD_PARAMETERS_REVISION_6) && \
    defined(NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_6) && \
    defined(NDIS_OFFLOAD_PARAMETERS_UDP_RSC_ENABLED)

    if (capabilities.Header.Revision >= NDIS_OFFLOAD_REVISION_8 &&
        capabilities.Header.Size >= NDIS_SIZEOF_NDIS_OFFLOAD_REVISION_8) {

        if (capabilities.UdpRsc.Enabled) {

            params.UdpRsc.Enabled =
                NDIS_OFFLOAD_PARAMETERS_UDP_RSC_ENABLED;

            params.Header.Revision = NDIS_OFFLOAD_PARAMETERS_REVISION_6;
            params.Header.Size = NDIS_SIZEOF_OFFLOAD_PARAMETERS_REVISION_6;

            need_update = true;
        }
    }

#endif


    // --------------------------------------------------------
    // 활성화할 Offload 기능이 없는 경우
    // --------------------------------------------------------

    if (!need_update) {
        std::cout << "No supported offload features to enable\n";

        pcap_close(handle);
        return true;
    }


    // --------------------------------------------------------
    // NDIS OID 설정 요청
    // --------------------------------------------------------

    // OID(Object Identifier):
    // NDIS에서 네트워크 드라이버의 정보 조회 또는 설정 변경에
    // 사용하는 요청 식별자

    std::cout << "\n===== OFFLOAD PARAMETERS =====\n";

    std::cout << "Revision : "
        << static_cast<int>(params.Header.Revision) << '\n';

    std::cout << "Size : "
        << params.Header.Size << '\n';

    // NDIS에 전달할 설정 구조체의 크기
    // 실제 NDIS_OFFLOAD_PARAMETERS 구조체 전체 크기 전달
    size_t size = sizeof(params);

    std::cout << "NDIS_OFFLOAD_PARAMETERS Size : "
        << sizeof(params) << '\n';

    // Npcap을 통해 NIC의 NDIS Offload 설정 변경 요청
    int result = pcap_oid_set_request(
        handle,
        OID_TCP_OFFLOAD_PARAMETERS,
        &params,
        &size
    );

    // NDIS OID 설정 요청 실패 시 오류 메시지 출력
    // 성공 시 0, 실패 시 오류 코드 반환
    if (result != 0) {
        std::cerr << "[ERROR] pcap_oid_set_request : "
            << pcap_geterr(handle) << '\n';

        // 오류 발생 시에도 Npcap 핸들을 반드시 해제
        pcap_close(handle);
        return false;
    }

    // NDIS OID 설정 요청 완료 후 Npcap 핸들 해제
    pcap_close(handle);

    // 전체 Offload 설정 요청 성공
    return true;
}

// 명령줄 인자 따옴표 처리 함수
static std::string quote_argument(const std::string& arg)
{
    std::string result = "\"";
    size_t backslashes = 0;

    for (char ch : arg) {
        if (ch == '\\') {
            ++backslashes;
        }
        else {
            if (ch == '"')
                result.append(backslashes * 2 + 1, '\\');
            else
                result.append(backslashes, '\\');

            result += ch;
            backslashes = 0;
        }
    }

    result.append(backslashes * 2, '\\');
    result += '"';

    return result;
}

// Utility 명령어 사용 함수
int OsUtil::exec_cmd_util(const std::vector<std::string>& args)
{
    if (args.empty() || args[0].empty()) {
        std::cerr << "[ERROR] exec_cmd_util : Empty arguments\n";
        return -1;
    }

    // 명령줄 문자열 생성
    std::string cmd;

    for (const std::string& arg : args) {
        if (!cmd.empty())
            cmd += ' ';

        cmd += quote_argument(arg);
    }

    STARTUPINFOA si{};
    PROCESS_INFORMATION pi{};

    si.cb = sizeof(si);

    // 자식 프로세스 생성
    if (!CreateProcessA(
        nullptr,
        &cmd[0],
        nullptr,
        nullptr,
        FALSE,
        0,
        nullptr,
        nullptr,
        &si,
        &pi)) {

        std::cerr << "[ERROR] CreateProcessA : "
            << GetLastError() << '\n';

        return -1;
    }

    // 자식 프로세스의 스레드 핸들 해제
    CloseHandle(pi.hThread);

    // 자식 프로세스 종료 대기
    if (WaitForSingleObject(pi.hProcess, INFINITE) != WAIT_OBJECT_0) {
        std::cerr << "[ERROR] WaitForSingleObject : "
            << GetLastError() << '\n';

        CloseHandle(pi.hProcess);
        return -1;
    }

    // 자식 프로세스 종료 코드 조회
    DWORD exit_code;

    if (!GetExitCodeProcess(pi.hProcess, &exit_code)) {
        std::cerr << "[ERROR] GetExitCodeProcess : "
            << GetLastError() << '\n';

        CloseHandle(pi.hProcess);
        return -1;
    }

    // 프로세스 핸들 해제
    CloseHandle(pi.hProcess);

    return static_cast<int>(exit_code);
}


// IPv6 바인딩 비활성화 함수
bool OsUtil::disable_ipv6()
{
    // Windows COM 기반 네트워크 구성 API(INetCfg)를 사용
    // 반환값: 설정 처리 성공 시 true, 실패 시 false

    // --------------------------------------------------------
    // COM 라이브러리 초기화
    // --------------------------------------------------------

    // COM(Component Object Model):
    // Windows에서 서로 다른 소프트웨어 구성 요소의 기능을
    // 표준화된 인터페이스를 통해 사용할 수 있도록 제공하는 기술

    // HRESULT : COM API의 실행 결과를 나타내는 자료형
    // nullptr : 예약된 인자로 반드시 nullptr 전달
    // COINIT_MULTITHREADED : 현재 스레드를 MTA 방식으로 초기화
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    // COM 초기화 실패 여부 검사
    // FAILED()는 HRESULT가 실패를 나타내는지 검사하는 매크로
    if (FAILED(hr)) {
        std::cerr << "[ERROR] CoInitializeEx : "
            << hr << '\n';
        return false;
    }

    // --------------------------------------------------------
    // COM 인터페이스 포인터 선언
    // --------------------------------------------------------

    // Windows 네트워크 구성 관리 인터페이스
    // 네트워크 구성 요소 검색, 초기화, 설정 적용 등의 기능 제공
    INetCfg* config = nullptr;

    // 네트워크 구성 변경을 위한 쓰기 잠금 관리 인터페이스
    // 다른 프로그램과 동시에 네트워크 설정을 변경하는 것을 방지
    INetCfgLock* lock = nullptr;

    // 개별 네트워크 구성 요소를 나타내는 인터페이스
    // 이 함수에서는 IPv6 프로토콜(ms_tcpip6)을 나타냄
    INetCfgComponent* component = nullptr;

    // 네트워크 구성 요소의 바인딩 정보를 관리하는 인터페이스
    // 프로토콜과 네트워크 구성 요소 사이의 연결 관계를 조회
    INetCfgComponentBindings* bindings = nullptr;

    // 바인딩 경로 목록을 순회하기 위한 열거자 인터페이스
    // C++ 컨테이너의 반복자(iterator)와 유사한 역할
    IEnumNetCfgBindingPath* paths = nullptr;

    // 개별 네트워크 바인딩 경로를 나타내는 인터페이스
    // 바인딩의 활성화 여부 조회 및 활성화/비활성화 기능 제공
    INetCfgBindingPath* path = nullptr;

    // --------------------------------------------------------
    // 상태 관리 변수
    // --------------------------------------------------------

    // 네트워크 구성 쓰기 잠금 획득 여부
    bool locked = false;

    // 네트워크 구성 객체 초기화 성공 여부
    bool initialized = false;

    // IPv6 바인딩 설정 변경 여부
    bool changed = false;

    // 전체 함수 동작 성공 여부
    bool success = false;

    // 오류가 발생한 API의 이름을 저장할 포인터
    // 공통 오류 처리 구간에서 실패한 함수의 이름을 출력하기 위함
    const char* error_func = nullptr;


    // --------------------------------------------------------
    // IPv6 바인딩 비활성화 처리
    // --------------------------------------------------------

    // do-while(false)를 사용하면 내부 코드가 한 번만 실행됨
    // 처리 도중 오류가 발생하면 break를 사용하여
    // 공통 오류 처리 및 리소스 해제 구간으로 이동할 수 있음
    // 각 단계마다 중복된 리소스 해제 코드를 작성하는 것을 방지

    do {
        
        // ----------------------------------------------------
        // 1. 네트워크 구성 COM 객체 생성
        // ----------------------------------------------------

        // 오류 발생 시 출력할 API 이름 지정
        error_func = "CoCreateInstance";

        // Windows 네트워크 구성 관리 COM 객체 생성
        hr = CoCreateInstance(
            CLSID_CNetCfg,  // 생성할 COM 클래스의 식별자(CLSID)
            nullptr,        // 다른 COM 객체와의 집합화 사용 안 함

            // 현재 프로세스 내부에서 실행되는 COM 서버 사용
            CLSCTX_INPROC_SERVER,

            IID_INetCfg,    // 획득할 COM 인터페이스의 식별자(IID)

            // 획득한 INetCfg 인터페이스의 주소를 저장할 포인터
            // COM API는 결과를 void** 형식으로 전달받음
            reinterpret_cast<void**>(&config));

        // 네트워크 구성 COM 객체 생성 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 2. 네트워크 구성 잠금 인터페이스 획득
        // ----------------------------------------------------

        error_func = "QueryInterface INetCfgLock";


        // QueryInterface():
        // COM 객체가 제공하는 다른 인터페이스를 획득하는 함수
        // 동일한 네트워크 구성 COM 객체에서
        // 쓰기 잠금 관리 기능을 제공하는 INetCfgLock 인터페이스 획득
        hr = config->QueryInterface(
            IID_INetCfgLock, // 획득할 인터페이스의 식별자
            reinterpret_cast<void**>(&lock));

        // INetCfgLock 인터페이스 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 3. 네트워크 설정 쓰기 잠금 획득
        // ----------------------------------------------------

        error_func = "AcquireWriteLock";

        // 다른 프로그램과 동시에 네트워크 설정이 변경되지 않도록
        // Windows 네트워크 구성에 대한 쓰기 잠금 획득
        // 현재 프로세스의 PID로 잠금 요청자 설명 생성
        wchar_t lock_client_description[32]{};
        swprintf_s(lock_client_description, _countof(lock_client_description), L"PID %lu", GetCurrentProcessId());

        hr = lock->AcquireWriteLock(
            5000,                    // 잠금 획득 최대 대기 시간(ms)
            lock_client_description, // 잠금을 요청하는 프로그램 식별자(PID)
            nullptr);                // 기존 잠금 소유자 정보는 받지 않음

        // S_OK    : 잠금 획득 성공
        // S_FALSE : 지정한 시간 내에 잠금을 획득하지 못함
        // 따라서 FAILED()만으로 검사하지 않고 S_OK와 직접 비교
        if (hr != S_OK)
            break;

        // 쓰기 잠금 획득 성공 상태 저장
        // 이후 리소스 해제 과정에서 잠금을 반환하기 위함
        locked = true;

        // ----------------------------------------------------
       // 4. 네트워크 구성 객체 초기화
       // ----------------------------------------------------

        error_func = "INetCfg::Initialize";

        // Windows의 현재 네트워크 구성 정보를 사용할 수 있도록 초기화
        // 설정을 변경하려면 쓰기 잠금을 획득한 후 초기화해야 함
        // nullptr : 예약된 인자
        hr = config->Initialize(nullptr);

        // 네트워크 구성 초기화 실패
        if (FAILED(hr))
            break;

        // 초기화 성공 상태 저장
        // 이후 리소스 해제 시 Uninitialize() 호출 여부를 판단
        initialized = true;

        // ----------------------------------------------------
        // 5. IPv6 프로토콜 구성 요소 검색
        // ----------------------------------------------------

        error_func = "FindComponent";

        // Windows 네트워크 구성 요소 ID를 사용하여 IPv6 검색
        // ms_tcpip  : IPv4 프로토콜 구성 요소 ID
        // ms_tcpip6 : IPv6 프로토콜 구성 요소 ID
        hr = config->FindComponent(
            L"ms_tcpip6", // 검색할 네트워크 구성 요소 ID
            &component);  // 검색된 구성 요소의 인터페이스 저장

        // S_OK    : 구성 요소 검색 성공
        // S_FALSE : 해당 구성 요소를 찾지 못함
        if (hr != S_OK)
            break;

        // ----------------------------------------------------
        // 6. IPv6 바인딩 관리 인터페이스 획득
        // ----------------------------------------------------

        error_func = "QueryInterface INetCfgComponentBindings";

        // 바인딩(Binding):
        // 네트워크 프로토콜, 필터, 네트워크 어댑터 등의
        // 구성 요소들이 서로 연결되어 통신할 수 있도록 하는 관계

        // IPv6 프로토콜 구성 요소에서 바인딩 관리 기능을 제공하는
        // INetCfgComponentBindings 인터페이스 획득
        hr = component->QueryInterface(
            IID_INetCfgComponentBindings,
            reinterpret_cast<void**>(&bindings));

        // 바인딩 관리 인터페이스 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 7. IPv6 바인딩 경로 목록 조회
        // ----------------------------------------------------

        error_func = "EnumBindingPaths";

        // IPv6 프로토콜을 기준으로 하위 바인딩 경로를 열거
        // NIC뿐 아니라 중간 네트워크 필터 등이 포함될 수 있음
        // EBP_BELOW : 현재 구성 요소에서 시작하는 하위 경로 조회
        hr = bindings->EnumBindingPaths(
            EBP_BELOW,
            &paths);

        // 바인딩 경로 열거자 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 8. IPv6 바인딩 경로 순회 및 비활성화
        // ----------------------------------------------------

        // IPv6 프로토콜의 하위 바인딩 경로를 하나씩 조회하여
        // 활성화된 바인딩을 비활성화
        while (true) {

            error_func = "IEnumNetCfgBindingPath::Next";

            // 열거자로부터 다음 바인딩 경로 획득
            // 1       : 한 번에 조회할 항목 개수
            // &path   : 조회된 바인딩 경로 인터페이스 저장
            // nullptr : 실제 조회된 항목 개수는 전달받지 않음
            // 한 개의 항목을 요청하는 경우 nullptr 사용 가능
            hr = paths->Next(1, &path, nullptr);

            // S_OK    : 다음 바인딩 경로 조회 성공
            // S_FALSE : 더 이상 조회할 바인딩 경로가 없음
            // 그 외 실패 코드 : 조회 도중 오류 발생
            if (hr != S_OK)
                break;

            error_func = "IsEnabled";

            // 현재 바인딩 경로의 활성화 여부 확인
            // S_OK    : 활성화 상태
            // S_FALSE : 비활성화 상태
            hr = path->IsEnabled();

            // 현재 활성화된 바인딩 경로만 비활성화
            // 이미 비활성화된 경로는 불필요하게 변경하지 않음
            if (hr == S_OK) {

                error_func = "INetCfgBindingPath::Enable";

                // IPv6 바인딩 경로 비활성화 요청
                // TRUE  : 바인딩 활성화
                // FALSE : 바인딩 비활성화
                hr = path->Enable(FALSE);

                // 바인딩 설정 변경 요청 성공 시 변경 상태 기록
                // 이후 Apply() 호출 여부를 판단하기 위함
                if (SUCCEEDED(hr))
                    changed = true;
            }

            // 현재 사용한 바인딩 경로 COM 인터페이스 해제
            // Release()는 COM 인터페이스의 참조 횟수를 감소시킴
            path->Release();

            // 해제된 인터페이스를 다시 참조하거나
            // 중복 해제하는 것을 방지하기 위해 nullptr로 초기화
            path = nullptr;

            // 바인딩 상태 조회 또는 설정 변경 실패 시
            // 바인딩 경로 순회 종료
            if (FAILED(hr))
                break;
        }

        // 내부 while문이 오류로 종료되었는지 확인
        // 정상적인 순회 종료인 S_FALSE는 FAILED()에 해당하지 않음
        // 실제 오류가 발생했을 때만 외부 do-while문 종료
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 9. 변경된 네트워크 구성 적용
        // ----------------------------------------------------

        // 실제로 변경한 바인딩 설정이 존재할 때만 Apply() 호출
        // 이미 모든 IPv6 바인딩이 비활성화되어 있다면
        // 불필요한 네트워크 구성 변경을 수행하지 않음
        if (changed) {

            error_func = "INetCfg::Apply";

            // 앞에서 변경한 바인딩 설정을 Windows에 적용
            // 실제 네트워크 구성 및 레지스트리 설정이 변경될 수 있음
            hr = config->Apply();

            // 네트워크 구성 변경 적용 실패
            if (FAILED(hr))
                break;

            // 설정은 적용되었지만 시스템 재부팅이 필요한 경우
            // 현재 함수에서는 경고를 출력하고 성공으로 처리
            if (hr == NETCFG_S_REBOOT) {
                std::cerr << "[WARNING] IPv6 setting requires reboot\n";
            }
        }

        // 모든 IPv6 바인딩 처리 및 설정 적용 성공
        success = true;

    } while (false);

    // --------------------------------------------------------
    // 오류 처리
    // --------------------------------------------------------

    // 전체 처리 과정에서 오류가 발생한 경우
    // 실패한 API 이름과 HRESULT 오류 코드 출력
    if (!success) {
        std::cerr << "[ERROR] " << error_func
            << " : " << hr << '\n';
    }

    // --------------------------------------------------------
    // COM 인터페이스 리소스 해제
    // --------------------------------------------------------

    // 개별 바인딩 경로 인터페이스 해제
    if (path)
        path->Release();

    // 바인딩 경로 열거자 인터페이스 해제
    if (paths)
        paths->Release();

    // 바인딩 관리 인터페이스 해제
    if (bindings)
        bindings->Release();

    // IPv6 네트워크 구성 요소 인터페이스 해제
    if (component)
        component->Release();

    // --------------------------------------------------------
    // 네트워크 구성 객체 초기화 해제
    // --------------------------------------------------------

    // Initialize()가 성공했던 경우에만 처리
    if (initialized) {

        // 전체 설정 변경 과정에서 오류가 발생한 경우
        // 아직 적용되지 않은 네트워크 구성 변경 사항 취소
        // 이미 적용된 설정까지 복원하는 기능은 아님
        if (!success)
            config->Cancel();

        // Windows 네트워크 구성 객체의 초기화 해제
        config->Uninitialize();
    }

    // --------------------------------------------------------
    // 네트워크 구성 쓰기 잠금 반환
    // --------------------------------------------------------

    // AcquireWriteLock()으로 잠금을 획득한 경우에만 반환
    // 다른 프로그램이 네트워크 설정을 변경할 수 있도록 잠금 해제
    if (locked)
        lock->ReleaseWriteLock();

    // 네트워크 구성 잠금 관리 인터페이스 해제
    if (lock)
        lock->Release();

    // 네트워크 구성 관리 인터페이스 해제
    if (config)
        config->Release();

    // --------------------------------------------------------
    // COM 라이브러리 초기화 해제
    // --------------------------------------------------------

    // CoInitializeEx() 호출에 대응하는 COM 초기화 해제 함수
    // 현재 스레드에서 COM 라이브러리 사용 종료
    CoUninitialize();

    // 전체 IPv6 바인딩 비활성화 처리 결과 반환
    return success;
}


// IPv6 바인딩 활성화 함수
bool OsUtil::enable_ipv6()
{
    // Windows COM 기반 네트워크 구성 API(INetCfg)를 사용
    // 반환값: 설정 처리 성공 시 true, 실패 시 false

    // --------------------------------------------------------
    // COM 라이브러리 초기화
    // --------------------------------------------------------

    // 현재 스레드를 MTA 방식으로 초기화
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    // COM 초기화 실패 여부 검사
    if (FAILED(hr)) {
        std::cerr << "[ERROR] CoInitializeEx : "
            << hr << '\n';
        return false;
    }

    // --------------------------------------------------------
    // COM 인터페이스 포인터 선언
    // --------------------------------------------------------

    // Windows 네트워크 구성 관리 인터페이스
    INetCfg* config = nullptr;

    // 네트워크 구성 변경을 위한 쓰기 잠금 관리 인터페이스
    INetCfgLock* lock = nullptr;

    // IPv6 프로토콜 구성 요소 인터페이스
    INetCfgComponent* component = nullptr;

    // 네트워크 구성 요소의 바인딩 관리 인터페이스
    INetCfgComponentBindings* bindings = nullptr;

    // 바인딩 경로 목록을 순회하기 위한 열거자 인터페이스
    IEnumNetCfgBindingPath* paths = nullptr;

    // 개별 네트워크 바인딩 경로 인터페이스
    INetCfgBindingPath* path = nullptr;

    // --------------------------------------------------------
    // 상태 관리 변수
    // --------------------------------------------------------

    // 네트워크 구성 쓰기 잠금 획득 여부
    bool locked = false;

    // 네트워크 구성 객체 초기화 성공 여부
    bool initialized = false;

    // IPv6 바인딩 설정 변경 여부
    bool changed = false;

    // 전체 함수 동작 성공 여부
    bool success = false;

    // 오류가 발생한 API의 이름을 저장할 포인터
    const char* error_func = nullptr;

    // --------------------------------------------------------
    // IPv6 바인딩 활성화 처리
    // --------------------------------------------------------

    // 처리 도중 오류가 발생하면 break를 사용하여
    // 공통 오류 처리 및 리소스 해제 구간으로 이동
    do {

        // ----------------------------------------------------
        // 1. 네트워크 구성 COM 객체 생성
        // ----------------------------------------------------

        error_func = "CoCreateInstance";

        // Windows 네트워크 구성 관리 COM 객체 생성
        hr = CoCreateInstance(
            CLSID_CNetCfg,
            nullptr,
            CLSCTX_INPROC_SERVER,
            IID_INetCfg,
            reinterpret_cast<void**>(&config));

        // 네트워크 구성 COM 객체 생성 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 2. 네트워크 구성 잠금 인터페이스 획득
        // ----------------------------------------------------

        error_func = "QueryInterface INetCfgLock";

        // 동일한 네트워크 구성 COM 객체에서
        // 쓰기 잠금 관리 기능을 제공하는 인터페이스 획득
        hr = config->QueryInterface(
            IID_INetCfgLock,
            reinterpret_cast<void**>(&lock));

        // INetCfgLock 인터페이스 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 3. 네트워크 설정 쓰기 잠금 획득
        // ----------------------------------------------------

        error_func = "AcquireWriteLock";

        // 현재 프로세스의 PID로 잠금 요청자 설명 생성
        wchar_t lock_client_description[32]{};

        swprintf_s(
            lock_client_description,
            _countof(lock_client_description),
            L"PID %lu",
            GetCurrentProcessId());

        // 다른 프로그램과 동시에 네트워크 설정을
        // 변경하지 않도록 쓰기 잠금 획득
        hr = lock->AcquireWriteLock(
            5000,
            lock_client_description,
            nullptr);

        // S_OK    : 잠금 획득 성공
        // S_FALSE : 지정한 시간 내에 잠금 획득 실패
        if (hr != S_OK)
            break;

        // 쓰기 잠금 획득 성공 상태 저장
        locked = true;

        // ----------------------------------------------------
        // 4. 네트워크 구성 객체 초기화
        // ----------------------------------------------------

        error_func = "INetCfg::Initialize";

        // Windows의 현재 네트워크 구성 정보를
        // 사용할 수 있도록 초기화
        hr = config->Initialize(nullptr);

        // 네트워크 구성 초기화 실패
        if (FAILED(hr))
            break;

        // 초기화 성공 상태 저장
        initialized = true;

        // ----------------------------------------------------
        // 5. IPv6 프로토콜 구성 요소 검색
        // ----------------------------------------------------

        error_func = "FindComponent";

        // ms_tcpip  : IPv4 프로토콜 구성 요소 ID
        // ms_tcpip6 : IPv6 프로토콜 구성 요소 ID
        hr = config->FindComponent(
            L"ms_tcpip6",
            &component);

        // S_OK    : 구성 요소 검색 성공
        // S_FALSE : 해당 구성 요소를 찾지 못함
        if (hr != S_OK)
            break;

        // ----------------------------------------------------
        // 6. IPv6 바인딩 관리 인터페이스 획득
        // ----------------------------------------------------

        error_func = "QueryInterface INetCfgComponentBindings";

        // IPv6 프로토콜 구성 요소에서 바인딩 관리 기능을
        // 제공하는 INetCfgComponentBindings 인터페이스 획득
        hr = component->QueryInterface(
            IID_INetCfgComponentBindings,
            reinterpret_cast<void**>(&bindings));

        // 바인딩 관리 인터페이스 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 7. IPv6 바인딩 경로 목록 조회
        // ----------------------------------------------------

        error_func = "EnumBindingPaths";

        // IPv6 프로토콜을 기준으로 하위 바인딩 경로 열거
        // NIC뿐 아니라 중간 네트워크 필터 등이 포함될 수 있음
        // EBP_BELOW : 현재 구성 요소에서 시작하는 하위 경로 조회
        hr = bindings->EnumBindingPaths(
            EBP_BELOW,
            &paths);

        // 바인딩 경로 열거자 획득 실패
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 8. IPv6 바인딩 경로 순회 및 활성화
        // ----------------------------------------------------

        // IPv6 프로토콜의 하위 바인딩 경로를 하나씩 조회하여
        // 비활성화된 바인딩을 활성화
        while (true) {

            error_func = "IEnumNetCfgBindingPath::Next";

            // 열거자로부터 다음 바인딩 경로 획득
            hr = paths->Next(1, &path, nullptr);

            // S_OK    : 다음 바인딩 경로 조회 성공
            // S_FALSE : 더 이상 조회할 바인딩 경로가 없음
            // 그 외 실패 코드 : 조회 도중 오류 발생
            if (hr != S_OK)
                break;

            error_func = "IsEnabled";

            // 현재 바인딩 경로의 활성화 여부 확인
            // S_OK    : 활성화 상태
            // S_FALSE : 비활성화 상태
            hr = path->IsEnabled();

            // 현재 비활성화된 바인딩 경로만 활성화
            // 이미 활성화된 경로는 불필요하게 변경하지 않음
            if (hr == S_FALSE) {

                error_func = "INetCfgBindingPath::Enable";

                // IPv6 바인딩 경로 활성화 요청
                // TRUE  : 바인딩 활성화
                // FALSE : 바인딩 비활성화
                hr = path->Enable(TRUE);

                // 바인딩 설정 변경 요청 성공 시 변경 상태 기록
                // 이후 Apply() 호출 여부를 판단하기 위함
                if (SUCCEEDED(hr))
                    changed = true;
            }

            // 현재 사용한 바인딩 경로 COM 인터페이스 해제
            path->Release();

            // 중복 해제 및 해제된 인터페이스 참조 방지
            path = nullptr;

            // 바인딩 상태 조회 또는 설정 변경 실패 시
            // 바인딩 경로 순회 종료
            if (FAILED(hr))
                break;
        }

        // 내부 while문이 오류로 종료되었는지 확인
        // 정상적인 순회 종료인 S_FALSE는 FAILED()에 해당하지 않음
        if (FAILED(hr))
            break;

        // ----------------------------------------------------
        // 9. 변경된 네트워크 구성 적용
        // ----------------------------------------------------

        // 실제로 변경한 바인딩 설정이 존재할 때만 Apply() 호출
        // 이미 모든 IPv6 바인딩이 활성화되어 있다면
        // 불필요한 네트워크 구성 변경을 수행하지 않음
        if (changed) {

            error_func = "INetCfg::Apply";

            // 앞에서 변경한 바인딩 설정을 Windows에 적용
            hr = config->Apply();

            // 네트워크 구성 변경 적용 실패
            if (FAILED(hr))
                break;

            // 설정은 적용되었지만 시스템 재부팅이 필요한 경우
            // 경고를 출력하고 성공으로 처리
            if (hr == NETCFG_S_REBOOT) {
                std::cerr
                    << "[WARNING] IPv6 setting requires reboot\n";
            }
        }

        // 모든 IPv6 바인딩 처리 및 설정 적용 성공
        success = true;

    } while (false);

    // --------------------------------------------------------
    // 오류 처리
    // --------------------------------------------------------

    // 전체 처리 과정에서 오류가 발생한 경우
    // 실패한 API 이름과 HRESULT 오류 코드 출력
    if (!success) {
        std::cerr << "[ERROR] " << error_func
            << " : " << hr << '\n';
    }

    // --------------------------------------------------------
    // COM 인터페이스 리소스 해제
    // --------------------------------------------------------

    // 개별 바인딩 경로 인터페이스 해제
    if (path)
        path->Release();

    // 바인딩 경로 열거자 인터페이스 해제
    if (paths)
        paths->Release();

    // 바인딩 관리 인터페이스 해제
    if (bindings)
        bindings->Release();

    // IPv6 네트워크 구성 요소 인터페이스 해제
    if (component)
        component->Release();

    // --------------------------------------------------------
    // 네트워크 구성 객체 초기화 해제
    // --------------------------------------------------------

    // Initialize()가 성공했던 경우에만 처리
    if (initialized) {

        // 전체 설정 변경 과정에서 오류가 발생한 경우
        // 아직 적용되지 않은 네트워크 구성 변경 사항 취소
        // 이미 적용된 설정까지 복원하는 기능은 아님
        if (!success)
            config->Cancel();

        // Windows 네트워크 구성 객체의 초기화 해제
        config->Uninitialize();
    }

    // --------------------------------------------------------
    // 네트워크 구성 쓰기 잠금 반환
    // --------------------------------------------------------

    // AcquireWriteLock()으로 잠금을 획득한 경우에만 반환
    if (locked)
        lock->ReleaseWriteLock();

    // 네트워크 구성 잠금 관리 인터페이스 해제
    if (lock)
        lock->Release();

    // 네트워크 구성 관리 인터페이스 해제
    if (config)
        config->Release();

    // --------------------------------------------------------
    // COM 라이브러리 초기화 해제
    // --------------------------------------------------------

    // CoInitializeEx() 호출에 대응하는 COM 초기화 해제 함수
    CoUninitialize();

    // 전체 IPv6 바인딩 활성화 처리 결과 반환
    return success;
}


// 대상 IP의 MAC 주소를 가져오는 함수
Mac OsUtil::get_target_mac(const char* source_nic, Ip source_ip, Mac source_mac, Ip target_ip, uint64_t timeout)
{
    std::string adapter_name = get_source_nic_adapter_name(source_nic);

    if (adapter_name.empty()) {
        std::cerr << "[ERROR] get_source_nic_adapter_name\n";
        return Mac::nullMac();
    }

    std::string device = "\\Device\\NPF_" + adapter_name;
    char errbuf[PCAP_ERRBUF_SIZE] = {};

    pcap_t* handle = pcap_open_live(device.c_str(), MAX_BUFFER_SIZE, 0, 100, errbuf);

    if (handle == nullptr) {
        std::cerr << "[ERROR] pcap_open_live : " << errbuf << '\n';
        return Mac::nullMac();
    }

    if (pcap_setnonblock(handle, 1, errbuf) != 0) {
        std::cerr << "[ERROR] pcap_setnonblock : " << errbuf << '\n';
        pcap_close(handle);
        return Mac::nullMac();
    }

    struct bpf_program fp;

    if (pcap_compile(handle, &fp, "arp", 0, PCAP_NETMASK_UNKNOWN) != 0) {
        std::cerr << "[ERROR] pcap_compile : " << pcap_geterr(handle) << '\n';
        pcap_close(handle);
        return Mac::nullMac();
    }

    if (pcap_setfilter(handle, &fp) != 0) {
        std::cerr << "[ERROR] pcap_setfilter : " << pcap_geterr(handle) << '\n';
        pcap_freecode(&fp);
        pcap_close(handle);
        return Mac::nullMac();
    }

    pcap_freecode(&fp);

    int new_eth_len = sizeof(EthHdr) + sizeof(ArpHdr);
    uint8_t new_eth[MAX_BUFFER_SIZE];
    EthHdr* new_ethhdr = (EthHdr*)new_eth;
    new_ethhdr->dmac_ = Mac::broadcastMac();
    new_ethhdr->smac_ = source_mac;
    new_ethhdr->type_ = htons(EthHdr::Arp);
    ArpHdr* new_arphdr = (ArpHdr*)(new_eth + sizeof(EthHdr));
    new_arphdr->hrd_ = htons(ArpHdr::ETHER);
    new_arphdr->pro_ = htons(EthHdr::Ip4);
    new_arphdr->hln_ = Mac::SIZE;
    new_arphdr->pln_ = Ip::SIZE;
    new_arphdr->op_ = htons(ArpHdr::Request);
    new_arphdr->smac_ = source_mac;
    new_arphdr->sip_ = htonl(source_ip);
    new_arphdr->tmac_ = Mac::nullMac();
    new_arphdr->tip_ = htonl(target_ip);
    std::chrono::time_point<std::chrono::steady_clock> send_start_time = std::chrono::steady_clock::now();

    while (1) {

        std::chrono::time_point<std::chrono::steady_clock> now = std::chrono::steady_clock::now();
        uint64_t elapsed = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - send_start_time).count());
        if (elapsed > timeout) {
            std::cerr << "[ERROR] Timeout while waiting for ARP reply. " << '\n';
            pcap_close(handle);
            return Mac::nullMac();
        }
        int send_res = pcap_sendpacket(handle, new_eth, new_eth_len);
        if (send_res != 0) {
            std::cerr << "[ERROR] pcap_sendpacket : "
                << pcap_geterr(handle) << '\n';
            pcap_close(handle);
            return Mac::nullMac();
        }
        else {
            struct pcap_pkthdr* header = nullptr;
            const uint8_t* recv_buffer = nullptr;
            while (true) {
                int recv_res = pcap_next_ex(handle, &header, &recv_buffer);
                if (recv_res == 0) {
                    // No more data to receive
                    break;
                }
                else if (recv_res < 0) {
                    std::cerr << "[ERROR] pcap_next_ex : " << pcap_geterr(handle) << '\n';
                    pcap_close(handle);
                    return Mac::nullMac();
                }
                else {
                    EthHdr* ethhdr = (EthHdr*)recv_buffer;
                    ArpHdr* arphdr = (ArpHdr*)(recv_buffer + sizeof(EthHdr));
                    if (ethhdr->type() == EthHdr::Arp && arphdr->op() == ArpHdr::Reply && arphdr->sip() == target_ip) {
                        Mac target_mac = arphdr->smac();
                        pcap_close(handle);
                        return target_mac;
                    }
                }
            }
        }
    }
}


SOCKET OsUtil::get_tcp_socket(Ip source_ip, uint16_t source_port) {
    SOCKET tcp_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tcp_socket == INVALID_SOCKET) {
        std::cerr << "[ERROR] socket: " << WSAGetLastError() << '\n';
        return INVALID_SOCKET;
    }

    int optval = 1;
    if (setsockopt(tcp_socket, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&optval), sizeof(optval)) == SOCKET_ERROR) {
        const int error = WSAGetLastError();
        std::cerr << "[ERROR] setsockopt SO_REUSEADDR: " << error << '\n';
        closesocket(tcp_socket);
        return INVALID_SOCKET;
    }

    // source_port가 0이면 Windows가 빈 로컬 포트를 배정한다.
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(source_ip);
    address.sin_port = htons(source_port);

    if (bind(tcp_socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == SOCKET_ERROR) {
        std::cerr << "[ERROR] bind: " << WSAGetLastError() << '\n';
        closesocket(tcp_socket);
        return INVALID_SOCKET;
    }

    return tcp_socket;
}

int OsUtil::set_nonblock_socket(SOCKET socket) {
    u_long nonblock = 1; // 1: 논블로킹, 0: 블로킹
    if (ioctlsocket(socket, FIONBIO, &nonblock) == SOCKET_ERROR) {
        const int error = WSAGetLastError();
        std::cerr << "[ERROR] ioctlsocket FIONBIO: " << error << '\n';
        return -1;
    }
    return 0;
}

int OsUtil::get_port_from_l4_socket(SOCKET l4_socket) {
    sockaddr_in addr{};
    int len = sizeof(addr);

    if (getsockname(l4_socket, reinterpret_cast<sockaddr*>(&addr), &len) == SOCKET_ERROR) {
        const int error = WSAGetLastError();
        std::cerr << "[ERROR] getsockname: " << error << '\n';
        return -1;
    }

    return ntohs(addr.sin_port);
}

// 소켓 리소스 해제 함수
int OsUtil::close_socket(SOCKET socket) {
    if (socket == INVALID_SOCKET) return 0;

    if (closesocket(socket) == SOCKET_ERROR) {
        const int error = WSAGetLastError();
        std::cerr << "[ERROR] closesocket: " << error << '\n';
        return -1;
    }

    return 0;
}

// Wintun DLL 로드 함수
HMODULE OsUtil::load_wintun_dll() {
    HMODULE wintun_dll = LoadLibraryExA("wintun.dll", nullptr, LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (wintun_dll == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] LoadLibraryExA(wintun.dll): " << error << '\n';
        return nullptr;
    }

    return wintun_dll;
}

// Wintun 가상 어댑터 생성 함수
WINTUN_ADAPTER_HANDLE OsUtil::create_wintun_adapter(HMODULE wintun_dll, const char* adapter_name) {
    WINTUN_CREATE_ADAPTER_FUNC* create_adapter = reinterpret_cast<WINTUN_CREATE_ADAPTER_FUNC*>(GetProcAddress(wintun_dll, "WintunCreateAdapter"));

    // 어댑터를 만들기 전에 닫는 함수도 확인한다.
    if (create_adapter == nullptr || GetProcAddress(wintun_dll, "WintunCloseAdapter") == nullptr) {
        std::cerr << "[ERROR] Wintun adapter API lookup failed\n";
        return nullptr;
    }

    // 어댑터 이름을 Windows 유니코드 문자열로 변환하기 위한 크기 조회
    int wide_len = MultiByteToWideChar(CP_ACP, 0, adapter_name, -1, nullptr, 0);
    if (wide_len == 0) {
        std::cerr << "[ERROR] MultiByteToWideChar : " << GetLastError() << '\n';
        return nullptr;
    }

    // 어댑터 이름을 wchar_t 문자열로 변환
    std::wstring wide_adapter_name(wide_len, L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, adapter_name, -1, wide_adapter_name.data(), wide_len) == 0) {
        std::cerr << "[ERROR] MultiByteToWideChar : " << GetLastError() << '\n';
        return nullptr;
    }

    // 문자열 끝의 NULL 문자 제거
    wide_adapter_name.resize(wide_len - 1);

    // Wintun 가상 어댑터 생성
    WINTUN_ADAPTER_HANDLE tun_adapter = create_adapter(wide_adapter_name.c_str(), L"CustomVPN", nullptr);
    if (tun_adapter == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WintunCreateAdapter: " << error << '\n';
        return nullptr;
    }

    return tun_adapter;
}

// Wintun 패킷 송수신 세션 시작 함수
WINTUN_SESSION_HANDLE OsUtil::start_wintun_session(HMODULE wintun_dll, WINTUN_ADAPTER_HANDLE tun_adapter, DWORD ring_size) {
    WINTUN_START_SESSION_FUNC* start_session = reinterpret_cast<WINTUN_START_SESSION_FUNC*>(GetProcAddress(wintun_dll, "WintunStartSession"));

    // 세션을 시작하기 전에 종료 함수도 확인한다.
    if (start_session == nullptr || GetProcAddress(wintun_dll, "WintunEndSession") == nullptr) {
        std::cerr << "[ERROR] Wintun session API lookup failed\n";
        return nullptr;
    }

    // 링 크기는 바이트 단위로 전달한다.
    WINTUN_SESSION_HANDLE tun_session = start_session(tun_adapter, ring_size);
    if (tun_session == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WintunStartSession: " << error << '\n';
        return nullptr;
    }

    return tun_session;
}

// Wintun 패킷 송수신 세션 종료 함수
int OsUtil::end_wintun_session(HMODULE wintun_dll, WINTUN_SESSION_HANDLE& tun_session) {
    if (tun_session == nullptr) return 0;

    WINTUN_END_SESSION_FUNC* end_session = reinterpret_cast<WINTUN_END_SESSION_FUNC*>(GetProcAddress(wintun_dll, "WintunEndSession"));
    if (end_session == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] GetProcAddress(WintunEndSession): " << error << '\n';
        return -1;
    }

    end_session(tun_session);
    tun_session = nullptr;
    return 0;
}

// Wintun 가상 어댑터 핸들 해제 함수
int OsUtil::close_wintun_adapter(HMODULE wintun_dll, WINTUN_ADAPTER_HANDLE& tun_adapter) {
    if (tun_adapter == nullptr) return 0;

    WINTUN_CLOSE_ADAPTER_FUNC* close_adapter = reinterpret_cast<WINTUN_CLOSE_ADAPTER_FUNC*>(GetProcAddress(wintun_dll, "WintunCloseAdapter"));
    if (close_adapter == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] GetProcAddress(WintunCloseAdapter): " << error << '\n';
        return -1;
    }

    close_adapter(tun_adapter);
    tun_adapter = nullptr;
    return 0;
}

// Wintun DLL 해제 함수
int OsUtil::free_wintun_dll(HMODULE& wintun_dll) {
    if (wintun_dll == nullptr) return 0;

    if (!FreeLibrary(wintun_dll)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] FreeLibrary(wintun.dll): " << error << '\n';
        return -1;
    }

    wintun_dll = nullptr;
    return 0;
}


// Npcap 송신 핸들 열기 함수
pcap_t* OsUtil::open_pcap_handle(const std::string& adapter_name) {
    if (adapter_name.empty()) {
        std::cerr << "[ERROR] Npcap adapter name is empty\n";
        return nullptr;
    }

    // 저장된 Adapter Name({GUID})을 Npcap 장치명으로 변환한다.
    const std::string device_name = "\\Device\\NPF_" + adapter_name;
    char error_buffer[PCAP_ERRBUF_SIZE]{};

    pcap_t* pcap_handle = pcap_open_live(device_name.c_str(), 65535, 0, 100, error_buffer);
    if (pcap_handle == nullptr) {
        std::cerr << "[ERROR] pcap_open_live: " << error_buffer << '\n';
        return nullptr;
    }

    return pcap_handle;
}

// Npcap 핸들 리소스 해제 함수
int OsUtil::close_pcap_handle(pcap_t* pcap_handle) {
    if (pcap_handle == nullptr) return 0;

    // pcap_close()는 실패 코드를 반환하지 않는다.
    pcap_close(pcap_handle);
    return 0;
}
// WinDivert 수신 핸들 열기 함수
HANDLE OsUtil::open_windivert_handle(const std::string& filter, INT16 priority) {
    HANDLE windivert_handle = WinDivertOpen(filter.c_str(), WINDIVERT_LAYER_NETWORK, priority, 0);
    if (windivert_handle == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WinDivertOpen: " << error << '\n';
        return INVALID_HANDLE_VALUE;
    }

    return windivert_handle;
}

// WinDivert 수신 큐 설정 함수
int OsUtil::set_windivert_queue(HANDLE windivert_handle, UINT64 queue_len, UINT64 queue_size, UINT64 queue_time) {
    // 큐에 보관할 최대 패킷 개수 설정
    if (!WinDivertSetParam(windivert_handle, WINDIVERT_PARAM_QUEUE_LENGTH, queue_len)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WinDivertSetParam QUEUE_LENGTH: " << error << '\n';
        return -1;
    }

    // 큐의 최대 용량 설정 (바이트)
    if (!WinDivertSetParam(windivert_handle, WINDIVERT_PARAM_QUEUE_SIZE, queue_size)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WinDivertSetParam QUEUE_SIZE: " << error << '\n';
        return -1;
    }

    // 큐 보관 시간 설정 (ms)
    if (!WinDivertSetParam(windivert_handle, WINDIVERT_PARAM_QUEUE_TIME, queue_time)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WinDivertSetParam QUEUE_TIME: " << error << '\n';
        return -1;
    }

    return 0;
}

// WinDivert 핸들 리소스 해제 함수
int OsUtil::close_windivert_handle(HANDLE windivert_handle) {
    if (windivert_handle == INVALID_HANDLE_VALUE) return 0;

    if (!WinDivertClose(windivert_handle)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] WinDivertClose: " << error << '\n';
        return -1;
    }

    return 0;
}

// 이벤트 핸들 생성 함수
HANDLE OsUtil::get_event_handle(LPSECURITY_ATTRIBUTES event_attributes, BOOL manual_reset, BOOL initial_state, LPCWSTR event_name) {
    HANDLE recv_event = CreateEventW(event_attributes, manual_reset, initial_state, event_name);
    if (recv_event == nullptr) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] CreateEventW: " << error << '\n';
        return nullptr;
    }

    return recv_event;
}

// Windows 핸들 리소스 해제 함수
int OsUtil::close_handle(HANDLE handle) {
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) return 0;

    if (!CloseHandle(handle)) {
        const DWORD error = GetLastError();
        std::cerr << "[ERROR] CloseHandle: " << error << '\n';
        return -1;
    }

    return 0;
}

#elif defined(__linux__)
    //Linux 함수
    int OsUtil::exec_cmd_util(const std::vector<std::string>& args) {
        pid_t pid;
        std::vector<char*> argv;
        for (const std::string& arg : args)
            argv.push_back(const_cast<char*>(arg.c_str()));
        argv.push_back(nullptr);

        int status = posix_spawnp(&pid, argv[0], nullptr, nullptr, argv.data(), environ);
        if (status != 0) { perror("[ERROR] syscall posix_spawnp"); return -1; }
        if (waitpid(pid, &status, 0) == -1) { perror("[ERROR] syscall waitpid"); return -1; }
        if (WIFEXITED(status)) return WEXITSTATUS(status);

        fprintf(stderr, "[ERROR] Abnormal termination of child process\n");
        return -1;
    }

    bool OsUtil::set_offload(const char* source_nic, __u32 cmd, const char* name, bool enable) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) { perror("[ERROR] socket"); return false; }

        struct ethtool_value eval = {};
        struct ifreq ifr = {};
        std::strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        eval.cmd = cmd;
        eval.data = enable ? 1 : 0;
        ifr.ifr_data = (caddr_t)&eval;

        if (ioctl(fd, SIOCETHTOOL, &ifr) < 0)
            printf("Failed to %s %s on %s: %s\n", enable ? "enable" : "disable", name, source_nic, strerror(errno));
        else
            printf("%s %s on %s\n", enable ? "Enabled" : "Disabled", name, source_nic);

        close(fd);
        return true;
    }

    bool OsUtil::set_signal_handler(int signal, void (*handler_func)(int)) {
        struct sigaction sa;
        std::memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handler_func;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        if (sigaction(signal, &sa, nullptr) == -1) {
            perror("[ERROR] sigaction");
            return false;
        }
        return true;
    }

    int OsUtil::get_epoll_fd(){
        int epoll_fd = epoll_create1(0);
        if (epoll_fd == -1) {
            std::cerr<<"[ERROR] epoll_create1 : "<<strerror(errno)<<" "<< '\n';
            return -1;
        }
        return epoll_fd;
    }

    int OsUtil::close_fd(int fd) {
        if (fd != -1) {
            if (close(fd) == -1) {
                std::cerr << "[ERROR] fd(" << fd << ") fail to close: " << std::strerror(errno) << '\n';
                return -1;
            }
        } 
        return 0;
    }

    int OsUtil::ctl_epoll_fd(int epoll_fd, int option, int target_fd, int flags){
        struct epoll_event evt{};
        evt.events  = flags;
        evt.data.fd = target_fd;
        int ret;
        if (option == EPOLL_CTL_DEL) {
            ret = epoll_ctl(epoll_fd, option, target_fd, NULL);
        } else {
            ret = epoll_ctl(epoll_fd, option, target_fd, &evt);
        }
        if (ret == -1) {
            std::cerr << "[ERROR] epoll_ctl : " << strerror(errno) <<" "<<"\n";
        }
        return ret;
    }
    struct nfq_handle* OsUtil::open_nfq_ipv4_handle(){
        struct nfq_handle* nfq_ipv4_handle = nullptr;
        nfq_ipv4_handle = nfq_open();
        if (!nfq_ipv4_handle) {
            std::cerr<<"[ERROR] nfq_open : "<<strerror(errno)<<" "<< '\n';
            return nullptr;
        }
         // IPv4 unbind & bind
        if (nfq_unbind_pf(nfq_ipv4_handle, AF_INET) < 0) {
            std::cerr<<"[ERROR] nfq_unbind_pf : "<<strerror(errno)<<" "<< '\n';
            nfq_close(nfq_ipv4_handle);
            return nullptr;
        }
        if (nfq_bind_pf(nfq_ipv4_handle, AF_INET) < 0) {
            std::cerr<<"[ERROR] nfq_bind_pf : "<<strerror(errno)<<" "<< '\n';
            nfq_close(nfq_ipv4_handle);
            return nullptr;
        }
        return nfq_ipv4_handle;
    }

    struct nfq_q_handle* OsUtil::create_nfq_q_ipv4_handle(struct nfq_handle* nfq_ipv4_handle, uint16_t nfq_q_num, uint32_t nfq_q_len, nfq_callback* nfq_callback_func, void* nfq_callback_arg){
        struct nfq_q_handle* nfq_q_ipv4_handle = nullptr;
        nfq_q_ipv4_handle = nfq_create_queue(nfq_ipv4_handle, nfq_q_num, nfq_callback_func, nfq_callback_arg);
        if (!nfq_q_ipv4_handle) {
            std::cerr<<"[ERROR] nfq_create_queue : "<<strerror(errno)<<" " << '\n';
            return nullptr;
        }
        // 패킷 복사 모드
        if (nfq_set_mode(nfq_q_ipv4_handle, NFQNL_COPY_PACKET, 0xffff) < 0) {
            std::cerr<<"[ERROR] nfq_set_mode : "<<strerror(errno)<<" " << '\n';
            nfq_destroy_queue(nfq_q_ipv4_handle);
            return nullptr;
        }
        // queue 길이 증가
        if (nfq_set_queue_maxlen(nfq_q_ipv4_handle, nfq_q_len) < 0) {
            std::cerr << "[ERROR] nfq_set_queue_maxlen failed : "
                      << strerror(errno) << '\n';
            nfq_destroy_queue(nfq_q_ipv4_handle);
            return nullptr;
        }
        return nfq_q_ipv4_handle;
    }

    int OsUtil::get_nfq_fd(struct nfq_handle* _nfq_handle){
        int _nfq_fd = nfq_fd(_nfq_handle);
        if (_nfq_fd == -1) {
            std::cerr<<"[ERROR] nfq_fd : "<<strerror(errno)<<" " << '\n';
            return -1;
        }
        return _nfq_fd;
    }

    int OsUtil::close_nfq(struct nfq_handle* _nfq_handle, nfq_q_handle* _nfq_q_handle){
        int chk=0;
        if (_nfq_q_handle != nullptr) {
            if (nfq_destroy_queue(_nfq_q_handle) == -1) {
                std::cerr << "[ERROR] nfq_destroy_queue failed " << '\n';
                chk++;
            }
        }
        if (_nfq_handle != nullptr) {
            if(nfq_close(_nfq_handle)==-1){
                std::cerr << "[ERROR] nfq_close failed "<< '\n';
                chk++;
            }
        }
        if(chk>0) return -1;
        else return 0;
    }
    int OsUtil::get_l2_raw_socket_fd(const char* source_nic){
        struct ifreq ifr;
        struct sockaddr_ll saddrll;
        int raw_socket_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));// RAW 소켓 생성
        if (raw_socket_fd == -1) {
            std::cerr << "[ERROR] SOCK_RAW socket syscall : " << std::strerror(errno)<< '\n';
            return -1;
        }
        // 인터페이스 인덱스 가져오기
        std::memset(&ifr, 0, sizeof(ifr));
        std::strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(raw_socket_fd, SIOCGIFINDEX, &ifr) < 0) {
            std::cerr << "[ERROR] SOCK_RAW ioctl SIOCGIFINDEX : " << std::strerror(errno)<< '\n';
            close(raw_socket_fd);
            return -1;
        }
        // 소켓 바인딩
        std::memset(&saddrll, 0, sizeof(saddrll));
        saddrll.sll_family = AF_PACKET;
        saddrll.sll_ifindex = ifr.ifr_ifindex;
        saddrll.sll_protocol = htons(ETH_P_ALL);
        if (bind(raw_socket_fd, (struct sockaddr*)&saddrll, sizeof(saddrll)) < 0) {
            std::cerr << "[ERROR] SOCK_RAW bind : " << std::strerror(errno) << '\n';
            close(raw_socket_fd);
            return -1;
        }
        return raw_socket_fd;
    }

    int OsUtil::get_l3_raw_socket_fd(const char* source_nic){
        int raw_socket_fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (raw_socket_fd == -1) {
            std::cerr << "[ERROR] SOCK_RAW socket syscall : "
                    << std::strerror(errno) << '\n';
            return -1;
        }

        // 송신 인터페이스 바인딩
        if (setsockopt(raw_socket_fd, SOL_SOCKET, SO_BINDTODEVICE,
                    source_nic, std::strlen(source_nic) + 1) < 0) {
            std::cerr << "[ERROR] SOCK_RAW setsockopt SO_BINDTODEVICE : "
                    << std::strerror(errno) << '\n';
            close(raw_socket_fd);
            return -1;
        }

        return raw_socket_fd;
    }

    int OsUtil::connect_l3_raw_socket(int raw_socket_fd, uint32_t dest_ip){
        struct sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(dest_ip);
        saddr.sin_port = 0;

        if(connect(raw_socket_fd, (struct sockaddr*)&saddr, sizeof(saddr)) < 0){
            std::cerr << "[ERROR] SOCK_RAW connect : "
                    << std::strerror(errno) << '\n';
            return -1;
        }

        return 0;
    }

    int OsUtil::set_bpf_filter(int fd, const std::string& filter_str){
        pcap_t* dummy_handle = pcap_open_dead(DLT_EN10MB, MAX_BUFFER_SIZE);
        if (!dummy_handle) {
			std::cerr << "[ERROR] Failed to open dummy pcap handle "<< '\n';
            return -1;
        }
        struct bpf_program fp;
        if (pcap_compile(dummy_handle, &fp, filter_str.c_str(), 0, PCAP_NETMASK_UNKNOWN) == -1) {
			std::cerr << "[ERROR] Failed to compile filter : " << pcap_geterr(dummy_handle) << '\n';
            pcap_close(dummy_handle);
            return -1;
        }
		// sock_fprog 구조체로 변환
		struct sock_fprog fprog;
		fprog.len = fp.bf_len;
		fprog.filter = (struct sock_filter*)fp.bf_insns;
        if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog, sizeof(fprog)) < 0) {
			std::cerr << "[ERROR] setsockopt SO_ATTACH_FILTER : " << std::strerror(errno) << '\n';
            pcap_freecode(&fp);
            pcap_close(dummy_handle);
            return -1;
        }
        pcap_freecode(&fp);
        pcap_close(dummy_handle);
        return 0;
    }

    int OsUtil::del_bpf_filter(int fd) {
        if (setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, nullptr, 0) ==-1) {
            std::cerr << "[ERROR] setsockopt SO_DETACH_FILTER : "  << std::strerror(errno) << '\n';
            return -1;
        }
        return 0;
    }

    int OsUtil::set_nonblock_fd(int fd){
        int flags = fcntl(fd, F_GETFL);
        if(flags == -1){
            std::cerr << "[ERROR] fcntl F_GETFL : "  << std::strerror(errno) << '\n';
            return -1;
        }
        flags |= O_NONBLOCK;
        if (fcntl(fd, F_SETFL, flags) == -1) {
            std::cerr << "[ERROR] fcntl O_NONBLOCK : " << std::strerror(errno)<< '\n';
            return -1;
        }
        return 0;
    }

    Ip OsUtil::get_source_ip(const char* source_nic){
        struct ifreq ifr;
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
        if (fd ==-1) {
            std::cerr << "[ERROR] socket : " << std::strerror(errno) << '\n';
            return Ip(0);
        }
        std::memset(&ifr, 0, sizeof(ifr));
        std::strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(fd, SIOCGIFADDR, &ifr) == -1) {// IP
            std::cerr << "[ERROR] ioctl SIOCGIFADDR : " << std::strerror(errno)<< '\n';
            close(fd);
            return Ip(0);
        }
        struct sockaddr_in* ipaddr = (struct sockaddr_in*)&ifr.ifr_addr;
        close(fd);
        return Ip(ntohl(ipaddr->sin_addr.s_addr));  
    }
    
    Mac OsUtil::get_source_mac(const char* source_nic){
        struct ifreq ifr;
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
        if (fd ==-1) {
            std::cerr << "[ERROR] socket : " << std::strerror(errno) << '\n';
            return Mac::nullMac();
        }
        std::memset(&ifr, 0, sizeof(ifr));
        std::strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) == -1) {// IP
            std::cerr << "[ERROR] ioctl SIOCGIFHWADDR : " << std::strerror(errno)<< '\n';
            close(fd);
            return Mac::nullMac();
        }
        unsigned char* mac = (unsigned char*)ifr.ifr_hwaddr.sa_data;
        close(fd);
        return Mac(mac);
    }

    int OsUtil::get_source_mtu(const char* source_nic){
        struct ifreq ifr;
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
        if (fd ==-1) {
            std::cerr << "[ERROR] socket : " << std::strerror(errno) << '\n';
            return -1;
        }
        std::memset(&ifr, 0, sizeof(ifr));
        std::strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(fd, SIOCGIFMTU, &ifr) == -1) {// IP
            std::cerr << "[ERROR] ioctl SIOCGIFMTU : " << std::strerror(errno)<< '\n';
            close(fd);
            return -1;
        }
        close(fd);
        return ifr.ifr_mtu;
    }

    Mac OsUtil::get_target_mac(const char* source_nic, Ip source_ip, Mac source_mac, Ip target_ip, uint64_t timeout){
        int raw_socket_fd = get_l2_raw_socket_fd(source_nic);
        if(raw_socket_fd == -1) {
            std::cerr << "[ERROR] get_l2_raw_socket_fd " << '\n';
            return Mac::nullMac();
        }
        if(set_nonblock_fd(raw_socket_fd)== -1){
            std::cerr << "[ERROR] set_nonblock_fd " << '\n';
            return Mac::nullMac();
        }
        if(set_bpf_filter(raw_socket_fd,"arp")==-1){
            std::cerr << "[ERROR] set_bpf_filter " << '\n';
            close_fd(raw_socket_fd);
            return Mac::nullMac();
        }
        int new_eth_len = sizeof(EthHdr)+sizeof(ArpHdr);
        uint8_t new_eth[MAX_BUFFER_SIZE];
        EthHdr* new_ethhdr = (EthHdr*)new_eth;
        new_ethhdr->dmac_ = Mac::broadcastMac();
        new_ethhdr->smac_ = source_mac;
        new_ethhdr->type_ = htons(EthHdr::Arp);
        ArpHdr* new_arphdr = (ArpHdr*)(new_eth + sizeof(EthHdr));
        new_arphdr->hrd_ = htons(ArpHdr::ETHER);
        new_arphdr->pro_ = htons(EthHdr::Ip4);
        new_arphdr->hln_ = Mac::SIZE;
        new_arphdr->pln_ = Ip::SIZE;
        new_arphdr->op_ = htons(ArpHdr::Request);
        new_arphdr->smac_ =source_mac;
        new_arphdr->sip_ = htonl(source_ip);
        new_arphdr->tmac_ = Mac::nullMac();
        new_arphdr->tip_ = htonl(target_ip);
        std::chrono::time_point<std::chrono::steady_clock> send_start_time = std::chrono::steady_clock::now();
        while(1){
            std::chrono::time_point<std::chrono::steady_clock> now = std::chrono::steady_clock::now();
		    uint64_t elapsed = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(now - send_start_time).count());
            if(elapsed > timeout){
                // 패킷은 수신을 못하여 타임아웃을 발생했을 때
                std::cerr<<"[ERROR] Timeout while waiting for ARP reply. "<< '\n';
                close_fd(raw_socket_fd);
                return Mac::nullMac();
            }
            int send_res;
            do{send_res = send(raw_socket_fd, new_eth, new_eth_len, 0);}
            while (send_res == -1 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK|| errno == ENOBUFS));
            if(send_res == -1){
                std::cerr<<"[ERROR] send raw_socket_fd : " <<strerror(errno)<< '\n';
                close_fd(raw_socket_fd);
                return Mac::nullMac();
            }
            else{
                uint8_t recv_buffer[MAX_BUFFER_SIZE];
                while(true){
                    int recv_res = recv(raw_socket_fd, recv_buffer, sizeof(recv_buffer), 0);
                    if (recv_res == -1) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) { // No more data to receive
                            break;
                        } else if (errno == EINTR) {// Signal interrupt 
                            continue;
                        }else if (errno == ENOBUFS) {// Kernel buffer overflow in NFQUEUE
                            continue;
                        }else {
                            std::cerr<<"[ERROR] send raw_socket_fd : " <<strerror(errno)<< '\n';
                            close_fd(raw_socket_fd);
                            return Mac::nullMac();
                        }
                    }
                    else{
                        EthHdr* ethhdr = (EthHdr*)recv_buffer;
                        ArpHdr* arphdr = (ArpHdr*)(recv_buffer + sizeof(EthHdr));
                        if (ethhdr->type() == EthHdr::Arp && arphdr->op() == ArpHdr::Reply && arphdr->sip() == target_ip){
                            close_fd(raw_socket_fd);
                            return arphdr->smac();
                        }
                    }
                }
            }
        }
    }

    int OsUtil::get_tun_fd(const char* virtual_nic, int virtual_nic_mtu,Ip virtual_ip, Ip virtual_subnet){
        int subnet_prefix_len = calc_subnet_prefix_len(virtual_subnet);
        if(subnet_prefix_len<0){
            std::cerr<<"[ERROR] calc_subnet_prefix_len "<< '\n';
            return -1;
        }
        struct ifreq ifr;
        int tun_fd = open("/dev/net/tun", O_RDWR);
        if (tun_fd < 0) {
            std::cerr<<"[ERROR] open /dev/net/tun : "<<strerror(errno)<<" " << '\n';
            return -1;
        }
        std::memset(&ifr, 0, sizeof(ifr));
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;  
        std::strncpy(ifr.ifr_name, virtual_nic, IFNAMSIZ-1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(tun_fd, TUNSETIFF, (void *)&ifr) < 0) {
            std::cerr<<"[ERROR] ioctl TUNSETIFF : "<<strerror(errno)<<" " << '\n';
            close(tun_fd);
            return -1;
        }
        int result=0;
        if(exec_cmd_util({"sysctl", "-w", std::string("net.ipv6.conf.") + virtual_nic + ".disable_ipv6=1"})==0){result++;}
        if(exec_cmd_util({"ip", "link", "set", "dev", virtual_nic, "mtu", std::to_string(virtual_nic_mtu)})==0) {result++;}
        if(exec_cmd_util({"ip", "addr", "add", std::string(virtual_ip) + "/" + std::to_string(subnet_prefix_len), "dev", virtual_nic})==0){result++;}
        if(exec_cmd_util({"ip", "link", "set", virtual_nic, "up"})==0) {result++;}
        if(result!=4){
            std::cerr<<"[ERROR] exec_cmd_util_lnx "<< '\n';
            close(tun_fd);
            return -1;
        }
        return tun_fd;
    }

    int OsUtil::get_tun_fd(const char* virtual_nic){
        struct ifreq ifr;
        int tun_fd = open("/dev/net/tun", O_RDWR);
        if (tun_fd < 0) {
            std::cerr<<"[ERROR] open /dev/net/tun : "<<strerror(errno)<<" " << '\n';
            return -1;
        }
        std::memset(&ifr, 0, sizeof(ifr));
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;  
        std::strncpy(ifr.ifr_name, virtual_nic, IFNAMSIZ-1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(tun_fd, TUNSETIFF, (void *)&ifr) < 0) {
            std::cerr<<"[ERROR] ioctl TUNSETIFF : "<<strerror(errno)<<" " << '\n';
            close(tun_fd);
            return -1;
        }
        return tun_fd;
    }
    
    

    int OsUtil::get_tcp_socket_fd(Ip source_ip, uint16_t source_port){
        int tcp_socket_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (tcp_socket_fd == -1) {
            std::cerr<<"[ERROR] socket SOCK_STREAM : "<<strerror(errno)<<" " << '\n';
            return -1;
        }
        int optval = 1;
        if (setsockopt(tcp_socket_fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval)) == -1) {
            std::cerr<<"[ERROR] syscall setsockopt SO_REUSEADDR : "<<strerror(errno)<<" " << '\n';
            close(tcp_socket_fd);
            return -1;
        }
        struct sockaddr_in tcp_addr;
        memset(&tcp_addr, 0, sizeof(tcp_addr));
        tcp_addr.sin_family = AF_INET;
        tcp_addr.sin_addr.s_addr = htonl(source_ip);
        tcp_addr.sin_port = htons(source_port);
        if (bind(tcp_socket_fd, (struct sockaddr *)&tcp_addr, sizeof(tcp_addr)) == -1) {
            std::cerr<<"[ERROR] syscall bind : "<<strerror(errno)<<" "<< '\n';
            close(tcp_socket_fd);
            return -1;
        }
        return tcp_socket_fd;
    }

    int OsUtil::get_udp_socket_fd(Ip source_ip, uint16_t source_port){
        int udp_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (udp_socket_fd == -1) {
            std::cerr << "[ERROR] socket SOCK_DGRAM : " << strerror(errno) << "\n";
            return -1;
        }
        int optval = 1;
        if (setsockopt(udp_socket_fd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval)) == -1) {
            std::cerr << "[ERROR] setsockopt SO_REUSEADDR : " << strerror(errno) << "\n";
            close(udp_socket_fd);
            return -1;
        }
        struct sockaddr_in udp_addr;
        memset(&udp_addr, 0, sizeof(udp_addr));
        udp_addr.sin_family = AF_INET;
        udp_addr.sin_addr.s_addr = htonl(source_ip);
        udp_addr.sin_port = htons(source_port);
        if (bind(udp_socket_fd, (struct sockaddr *)&udp_addr, sizeof(udp_addr)) == -1) {
            std::cerr << "[ERROR] bind : " << strerror(errno) << "\n";
            close(udp_socket_fd);
            return -1;
        }
        return udp_socket_fd;
    }

    int OsUtil::get_port_from_l4_socket_fd(int l4_socket_fd) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        memset(&addr, 0, sizeof(addr));
        if (getsockname(l4_socket_fd, (struct sockaddr *)&addr, &len) == -1) {
            std::cerr << "[ERROR] getsockname: " << strerror(errno) << "\n";
            return -1; 
        }
        return ntohs(addr.sin_port);
    }

    int OsUtil::get_can_socket_fd(const char* source_nic) {
        int can_socket_fd = socket(AF_CAN, SOCK_RAW, CAN_RAW);
        if (can_socket_fd < 0) {
            std::cerr << "[ERROR] socket(AF_CAN, SOCK_RAW, CAN_RAW): " << strerror(errno) << "\n";
            return -1;
        }
        int enable_canfd = 1;
        setsockopt(can_socket_fd, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &enable_canfd, sizeof(enable_canfd));
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        strncpy(ifr.ifr_name, source_nic, IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        if (ioctl(can_socket_fd, SIOCGIFINDEX, &ifr) < 0) {
            std::cerr << "[ERROR] ioctl(SIOCGIFINDEX): " << strerror(errno) << "\n";
            close(can_socket_fd);
            return -1;
        }
        struct sockaddr_can addr;
        memset(&addr, 0, sizeof(addr));
        addr.can_family = AF_CAN;
        addr.can_ifindex = ifr.ifr_ifindex;
        if (bind(can_socket_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            std::cerr << "[ERROR] bind CAN socket: " << strerror(errno) << "\n";
            close(can_socket_fd);
            return -1;
        }
        return can_socket_fd;
    }

    
#endif
    int OsUtil::calc_subnet_prefix_len(Ip subnet) {
        uint32_t mask = static_cast<uint32_t>(subnet);
        uint32_t inv = ~mask;
        if ((inv & (inv + 1)) != 0) {
            return -1;
        }
        int len = 0;
        while (mask & 0x80000000) {
            len++;
            mask <<= 1;
        }
        return len;
    }
