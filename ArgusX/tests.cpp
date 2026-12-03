#include "scanner.hpp"

#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

static void require(bool condition) {
    if (!condition)
        throw std::runtime_error("regression check failed");
}

int main() {
    require((parse_ports("80,22,80,100-102") == std::vector<int>{22, 80, 100, 101, 102}));
    require(parse_ports("0,65536,invalid").empty());

    auto single = parse_cidr("192.168.1.9/32");
    require((single == std::vector<std::string>{"192.168.1.9"}));

    auto point_to_point = parse_cidr("192.168.1.8/31");
    require((point_to_point == std::vector<std::string>{"192.168.1.8", "192.168.1.9"}));

    auto final_point_to_point = parse_cidr("255.255.255.254/31");
    require((final_point_to_point == std::vector<std::string>{"255.255.255.254", "255.255.255.255"}));

    auto subnet = parse_cidr("192.168.1.99/30");
    require((subnet == std::vector<std::string>{"192.168.1.97", "192.168.1.98"}));

    bool rejected_large_range = false;
    try {
        (void)parse_cidr("10.0.0.0/8");
    } catch (const std::runtime_error&) {
        rejected_large_range = true;
    }
    require(rejected_large_range);

#ifdef _WIN32
    WSADATA wsa{};
    require(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    require(listener != INVALID_SOCKET);
#else
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    require(listener >= 0);
#endif

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    require(bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    require(listen(listener, 1) == 0);
#ifdef _WIN32
    int address_length = sizeof(address);
#else
    socklen_t address_length = sizeof(address);
#endif
    require(getsockname(listener, reinterpret_cast<sockaddr*>(&address), &address_length) == 0);

    ScanConfig cfg;
    cfg.target = "127.0.0.1";
    cfg.timeout_ms = 500;
    cfg.threads = 1;
    {
        Scanner scanner(cfg);
        auto open_ports = scanner.scan(std::vector<int>{ntohs(address.sin_port)});
        require(open_ports.size() == 1 && open_ports.front().open);
    }

#ifdef _WIN32
    closesocket(listener);
    WSACleanup();
#else
    close(listener);
#endif

    return 0;
}
