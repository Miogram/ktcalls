package cn.ellerotta.ktcalls.net

import java.net.InetAddress
import java.net.InetSocketAddress

/**
 * a udp internet in virtual time: hosts with their own addresses, optionally behind a nat (endpoint-independent
 * mapping, address-restricted filtering; the lan behind it is the nat's own), packets delivered after [latencyMs] on
 * [loop], [drop] deciding which ones are lost
 */
class FakeInternet(val loop: EventLoop, var latencyMs: Long = 10) {
    class Nat(val publicIp: InetAddress) {
        internal val mappings = HashMap<Int, Int>()
        internal val allowed = HashMap<Int, HashSet<InetAddress>>()
        internal var nextPort = 40_000
    }

    var drop: (from: InetSocketAddress, to: InetSocketAddress, data: ByteArray) -> Boolean = { _, _, _ -> false }
    var sent = 0
        private set

    private val sockets = java.util.concurrent.ConcurrentHashMap<Pair<InetAddress, Int>, FakeSocket>()

    inner class Host(val addresses: List<InetAddress>, val nat: Nat? = null) : UdpNetwork {
        private var nextPort = 50_000
        val opened = ArrayList<FakeSocket>()

        override fun hostAddresses(): List<InetAddress> = addresses

        override fun open(ipv6: Boolean, onPacket: (InetSocketAddress, ByteArray) -> Unit): UdpSocket? {
            val mine = addresses.filter { (it.address.size == 16) == ipv6 }
            if (mine.isEmpty()) return null
            val socket = FakeSocket(this, nextPort++, ipv6, onPacket)
            mine.forEach { sockets[it to socket.localPort] = socket }
            opened += socket
            return socket
        }

        /** a socket on a fixed port, for servers */
        fun bind(port: Int, onPacket: (InetSocketAddress, ByteArray) -> Unit): FakeSocket {
            val socket = FakeSocket(this, port, addresses[0].address.size == 16, onPacket)
            addresses.forEach { sockets[it to port] = socket }
            opened += socket
            return socket
        }
    }

    inner class FakeSocket(val host: Host, override val localPort: Int, override val ipv6: Boolean, private val onPacket: (InetSocketAddress, ByteArray) -> Unit) : UdpSocket {
        var closed = false
            private set

        override fun send(to: InetSocketAddress, data: ByteArray) {
            if (closed) return
            route(this, to, data.copyOf())
        }

        override fun close() {
            closed = true
            sockets.entries.removeAll { it.value === this }
        }

        internal fun receive(from: InetSocketAddress, data: ByteArray) {
            if (!closed) onPacket(from, data)
        }
    }

    @Synchronized
    private fun route(socket: FakeSocket, to: InetSocketAddress, data: ByteArray) {
        val host = socket.host
        val sourceIp = host.addresses.firstOrNull { (it.address.size == 16) == (to.address.address.size == 16) } ?: return
        val nat = host.nat
        val target = sockets[to.address to to.port]
        val sameLan = target != null && target.host.nat === nat && nat != null
        val from = if (nat == null || sameLan || target?.host === host) {
            InetSocketAddress(sourceIp, socket.localPort)
        } else {
            val mapped = nat.mappings.getOrPut(socket.localPort) { nat.nextPort++ }
            nat.allowed.getOrPut(mapped) { HashSet() } += to.address
            InetSocketAddress(nat.publicIp, mapped)
        }
        sent += 1
        if (drop(from, to, data)) return
        loop.schedule(latencyMs) { deliver(from, to, data) }
    }

    @Synchronized
    private fun deliver(from: InetSocketAddress, to: InetSocketAddress, data: ByteArray) {
        sockets[to.address to to.port]?.let {
            // a private address is only reachable from its own lan
            val nat = it.host.nat
            if (nat != null && to.address != nat.publicIp && !samePrivateLan(from, nat)) return
            it.receive(from, data)
            return
        }
        // through a nat's public address to the socket its mapping belongs to
        for (s in sockets.values.toSet()) {
            val nat = s.host.nat ?: continue
            if (nat.publicIp != to.address) continue
            val mapped = nat.mappings[s.localPort] ?: continue
            if (mapped != to.port) continue
            if (nat.allowed[mapped]?.contains(from.address) != true) return
            s.receive(from, data)
            return
        }
    }

    private fun samePrivateLan(from: InetSocketAddress, nat: Nat): Boolean =
        sockets[from.address to from.port]?.host?.nat === nat

    companion object {
        fun ip(text: String): InetAddress = InetAddress.getByName(text)
        fun address(text: String, port: Int) = InetSocketAddress(ip(text), port)
    }
}
