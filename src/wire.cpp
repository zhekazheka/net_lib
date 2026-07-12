#include <cstring>
#include <net_lib/assert.hpp>
#include <net_lib/wire.hpp>

namespace net
{

auto make_datagram_aad(std::uint64_t protocol_id, std::uint8_t prefix) -> DatagramAad
{
    DatagramAad aad;
    std::memcpy(aad.bytes.data(), "netlib", 6);
    const std::uint16_t version = k_protocol_version;
    std::memcpy(aad.bytes.data() + 6, &version, 2);
    std::memcpy(aad.bytes.data() + 8, &protocol_id, 8);
    aad.bytes[16] = prefix;
    return aad;
}

auto encode_datagram_header(ByteSpan out, const DatagramHeader& header) -> std::size_t
{
    NET_ASSERT(out.size() >= k_datagram_header_size, "encode_datagram_header: buffer too small");
    out[0] = static_cast<std::uint8_t>(header.type); // high nibble reserved zero
    std::memcpy(out.data() + 1, &header.sequence, 2);
    return k_datagram_header_size;
}

auto decode_datagram_header(ConstByteSpan datagram) -> NetResult<DatagramHeader>
{
    if (datagram.size() < k_datagram_header_size)
    {
        return make_error(NetErrorCode::packet_malformed);
    }
    const std::uint8_t prefix = datagram[0];
    if ((prefix & 0xF0) != 0 || (prefix & 0x0F) > k_max_packet_type)
    {
        return make_error(NetErrorCode::packet_malformed);
    }
    DatagramHeader header;
    header.type = static_cast<PacketType>(prefix & 0x0F);
    std::memcpy(&header.sequence, datagram.data() + 1, 2);
    return header;
}

auto peek_packet_type(ConstByteSpan datagram) -> NetResult<PacketType>
{
    if (datagram.empty())
    {
        return make_error(NetErrorCode::packet_malformed);
    }
    const std::uint8_t prefix = datagram[0];
    if ((prefix & 0xF0) != 0 || (prefix & 0x0F) > k_max_packet_type)
    {
        return make_error(NetErrorCode::packet_malformed);
    }
    return static_cast<PacketType>(prefix & 0x0F);
}

} // namespace net
