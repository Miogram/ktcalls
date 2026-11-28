package cn.ellerotta.ktcalls.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface

/** the device's udp: [java.net.DatagramSocket]s, one receive thread each, and the addresses of the interfaces that are up */
class DatagramNetwork : UdpNetwork {
    override fun hostAddresses(): List<InetAddress> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback }
            .flatMap { it.inetAddresses.toList() }
            .filter { !it.isLoopbackAddress && !it.isLinkLocalAddress && !it.isAnyLocalAddress && !it.isMulticastAddress }
            .distinct()
    }.getOrDefault(emptyList())

    override fun open(ipv6: Boolean, onPacket: (InetSocketAddress, ByteArray) -> Unit): UdpSocket? {
        if (hostAddresses().none { (it is Inet6Address) == ipv6 }) return null
        val socket = runCatching {
            DatagramSocket(null).apply {
                reuseAddress = false
                bind(InetSocketAddress(InetAddress.getByName(if (ipv6) "::" else "0.0.0.0"), 0))
                receiveBufferSize = BUFFER
                sendBufferSize = BUFFER
            }
        }.getOrNull() ?: return null
        val receiver = Thread({
            val buffer = ByteArray(MAX_PACKET)
            val packet = DatagramPacket(buffer, buffer.size)
            while (!socket.isClosed) {
                try {
                    packet.setData(buffer)
                    socket.receive(packet)
                    val from = packet.socketAddress as? InetSocketAddress ?: continue
                    onPacket(from, buffer.copyOf(packet.length))
                } catch (_: java.io.IOException) {
                    if (socket.isClosed) break
                }
            }
        }, "ktcalls-udp")
        receiver.isDaemon = true
        receiver.start()
        return object : UdpSocket {
            override val localPort: Int = socket.localPort
            override val ipv6: Boolean = ipv6

            override fun send(to: InetSocketAddress, data: ByteArray) {
                runCatching { socket.send(DatagramPacket(data, data.size, to)) }
            }

            override fun close() = socket.close()
        }
    }

    private companion object {
        const val MAX_PACKET = 2048
        const val BUFFER = 256 * 1024
    }
}
