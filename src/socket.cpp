#include <cerrno>
#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/socket.hpp>
#include <netinet/in.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace net
{

auto monotonic_seconds() -> double
{
    timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) * 1e-9;
}

namespace
{

// sockaddr conversion is deliberately file-local: no sockaddr in any public
// header (Endpoint stays an opaque handle).
auto to_sockaddr(const Endpoint& endpoint, sockaddr_storage& storage) -> socklen_t
{
    std::memset(&storage, 0, sizeof(storage));
    if (endpoint.family() == AddressFamily::ipv4)
    {
        auto& v4 = reinterpret_cast<sockaddr_in&>(storage);
        v4.sin_family = AF_INET;
        v4.sin_port = htons(endpoint.port());
        std::memcpy(&v4.sin_addr, endpoint.address_bytes().data(), 4);
        return sizeof(sockaddr_in);
    }
    auto& v6 = reinterpret_cast<sockaddr_in6&>(storage);
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(endpoint.port());
    std::memcpy(&v6.sin6_addr, endpoint.address_bytes().data(), 16);
    return sizeof(sockaddr_in6);
}

auto from_sockaddr(const sockaddr_storage& storage) -> Endpoint
{
    if (storage.ss_family == AF_INET)
    {
        const auto& v4 = reinterpret_cast<const sockaddr_in&>(storage);
        std::uint8_t bytes[4];
        std::memcpy(bytes, &v4.sin_addr, 4);
        return Endpoint::from_ipv4(std::span<const std::uint8_t, 4>{bytes}, ntohs(v4.sin_port));
    }
    NET_ASSERT(storage.ss_family == AF_INET6, "UdpSocket: unexpected address family");
    const auto& v6 = reinterpret_cast<const sockaddr_in6&>(storage);
    std::uint8_t bytes[16];
    std::memcpy(bytes, &v6.sin6_addr, 16);
    return Endpoint::from_ipv6(std::span<const std::uint8_t, 16>{bytes}, ntohs(v6.sin6_port));
}

auto to_fd(std::uint64_t handle) -> int
{
    return static_cast<int>(handle);
}

} // namespace

UdpSocket::UdpSocket(UdpSocket&& other) noexcept : m_handle{other.m_handle}, m_local{other.m_local}
{
    other.m_handle = k_invalid_handle;
}

auto UdpSocket::operator=(UdpSocket&& other) noexcept -> UdpSocket&
{
    if (this != &other)
    {
        close();
        m_handle = other.m_handle;
        m_local = other.m_local;
        other.m_handle = k_invalid_handle;
    }
    return *this;
}

UdpSocket::~UdpSocket()
{
    close();
}

auto UdpSocket::open(const Endpoint& bind_address) -> NetResult<UdpSocket>
{
    const int domain = bind_address.family() == AddressFamily::ipv4 ? AF_INET : AF_INET6;
    const int fd = ::socket(domain, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        return make_error(NetErrorCode::socket_open_failed, errno);
    }

    if (domain == AF_INET6)
    {
        // Dual-stack: one v6 socket serves v4-mapped peers too.
        const int off = 0;
        (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }

    sockaddr_storage storage;
    const socklen_t length = to_sockaddr(bind_address, storage);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&storage), length) != 0)
    {
        const int error = errno;
        ::close(fd);
        return make_error(NetErrorCode::socket_bind_failed, error);
    }

    UdpSocket socket;
    socket.m_handle = static_cast<std::uint64_t>(fd);

    sockaddr_storage bound;
    socklen_t bound_length = sizeof(bound);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &bound_length) == 0)
    {
        socket.m_local = from_sockaddr(bound);
    }
    return socket;
}

auto UdpSocket::send_to(const Endpoint& to, ConstByteSpan datagram) -> NetResult<void>
{
    NET_ASSERT(is_open(), "UdpSocket: send on closed socket");
    sockaddr_storage storage;
    const socklen_t length = to_sockaddr(to, storage);

    ssize_t sent = 0;
    do
    {
        sent = ::sendto(to_fd(m_handle), datagram.data(), datagram.size(), 0,
                        reinterpret_cast<const sockaddr*>(&storage), length);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0)
    {
        return make_error(NetErrorCode::socket_send_failed, errno);
    }
    return {};
}

auto UdpSocket::recv_from(ByteSpan buffer, Endpoint& out_from) -> NetResult<std::size_t>
{
    NET_ASSERT(is_open(), "UdpSocket: recv on closed socket");
    sockaddr_storage storage;
    socklen_t length = sizeof(storage);

    ssize_t received = 0;
    do
    {
        received = ::recvfrom(to_fd(m_handle), buffer.data(), buffer.size(), 0,
                              reinterpret_cast<sockaddr*>(&storage), &length);
    } while (received < 0 && errno == EINTR);

    if (received < 0)
    {
        if (errno == EWOULDBLOCK || errno == EAGAIN)
        {
            return std::size_t{0}; // nothing pending
        }
        return make_error(NetErrorCode::socket_recv_failed, errno);
    }
    if (received > 0)
    {
        out_from = from_sockaddr(storage);
    }
    return static_cast<std::size_t>(received);
}

void UdpSocket::close()
{
    if (m_handle != k_invalid_handle)
    {
        ::close(to_fd(m_handle));
        m_handle = k_invalid_handle;
    }
}

} // namespace net
