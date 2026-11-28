package cn.ellerotta.ktcalls.stun

import cn.ellerotta.ktcalls.net.FakeInternet
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer

/**
 * a stun and turn server on [host]'s [port]: binding answers with the mapped address; allocations with long-term
 * credentials (a 401 challenge first, [staleOnce] makes the first authenticated request 438), refresh, permissions,
 * channels, send indications and channel data out of the relay, data indications or channel data back in from
 * permitted peers only
 */
class FakeTurnServer(
    private val internet: FakeInternet,
    private val host: FakeInternet.Host,
    val port: Int,
    private val username: String,
    private val password: String,
    private val realm: String = "telegram",
    var staleOnce: Boolean = false,
) {
    inner class Allocation(val client: InetSocketAddress, val relay: FakeInternet.FakeSocket) {
        val permissions = HashSet<InetAddress>()
        val channels = HashMap<Int, InetSocketAddress>()
        var lifetime = 600
        var released = false
    }

    private var nonce = "nonce-1"
    private val key = StunMessage.longTermKey(username, realm, password)
    private val socket = host.bind(port, ::onPacket)
    val allocations = HashMap<InetSocketAddress, Allocation>()
    val requests = ArrayList<Int>()
    var relayedOut = 0
        private set

    val address: InetSocketAddress get() = InetSocketAddress(host.addresses[0], port)

    private fun onPacket(from: InetSocketAddress, data: ByteArray) {
        val first = data[0].toInt() and 0xff
        if (first in 0x40..0x7f) {
            val allocation = allocations[from] ?: return
            val number = ByteBuffer.wrap(data).short.toInt() and 0xffff
            val length = ByteBuffer.wrap(data, 2, 2).short.toInt() and 0xffff
            val peer = allocation.channels[number] ?: return
            relayedOut += 1
            allocation.relay.send(peer, data.copyOfRange(4, 4 + length))
            return
        }
        val message = StunMessage.parse(data) ?: return
        requests += message.method
        if (message.method == StunMessage.BINDING && message.isRequest) {
            reply(from, StunMessage(StunMessage.BINDING, StunMessage.SUCCESS, message.transactionId, listOf(xor(StunMessage.XOR_MAPPED_ADDRESS, from, message))), null)
            return
        }
        if (message.method == StunMessage.SEND && message.isIndication) {
            val allocation = allocations[from] ?: return
            val peer = message.xorAddress(StunMessage.XOR_PEER_ADDRESS) ?: return
            if (peer.address !in allocation.permissions) return
            relayedOut += 1
            allocation.relay.send(peer, message.attribute(StunMessage.DATA) ?: return)
            return
        }
        if (!message.isRequest) return
        // long-term credentials: a challenge without them, 438 for an old nonce
        if (!message.has(StunMessage.MESSAGE_INTEGRITY)) return error(from, message, 401)
        if (message.string(StunMessage.USERNAME) != username || !message.verifyIntegrity(key)) return error(from, message, 401)
        if (staleOnce || message.string(StunMessage.NONCE) != nonce) {
            staleOnce = false
            nonce = "nonce-2"
            return error(from, message, 438)
        }
        when (message.method) {
            StunMessage.ALLOCATE -> {
                if (allocations.containsKey(from)) return error(from, message, 437)
                val relay = host.open(false) { peer, payload -> relayIn(from, peer, payload) } as FakeInternet.FakeSocket
                allocations[from] = Allocation(from, relay)
                ok(from, message, xor(StunMessage.XOR_RELAYED_ADDRESS, InetSocketAddress(host.addresses[0], relay.localPort), message), xor(StunMessage.XOR_MAPPED_ADDRESS, from, message), StunAttribute(StunMessage.LIFETIME, StunMessage.intValue(600)))
            }
            StunMessage.REFRESH -> {
                val allocation = allocations[from] ?: return error(from, message, 437)
                allocation.lifetime = message.int(StunMessage.LIFETIME) ?: 600
                if (allocation.lifetime == 0) {
                    allocation.released = true
                    allocation.relay.close()
                    allocations.remove(from)
                }
                ok(from, message, StunAttribute(StunMessage.LIFETIME, StunMessage.intValue(allocation.lifetime)))
            }
            StunMessage.CREATE_PERMISSION -> {
                val allocation = allocations[from] ?: return error(from, message, 437)
                allocation.permissions += message.xorAddress(StunMessage.XOR_PEER_ADDRESS)?.address ?: return error(from, message, 400)
                ok(from, message)
            }
            StunMessage.CHANNEL_BIND -> {
                val allocation = allocations[from] ?: return error(from, message, 437)
                val number = ByteBuffer.wrap(message.attribute(StunMessage.CHANNEL_NUMBER) ?: return error(from, message, 400)).short.toInt() and 0xffff
                val peer = message.xorAddress(StunMessage.XOR_PEER_ADDRESS) ?: return error(from, message, 400)
                allocation.channels[number] = peer
                allocation.permissions += peer.address
                ok(from, message)
            }
            else -> error(from, message, 400)
        }
    }

    private fun relayIn(client: InetSocketAddress, peer: InetSocketAddress, payload: ByteArray) {
        val allocation = allocations[client] ?: return
        if (peer.address !in allocation.permissions) return
        val channel = allocation.channels.entries.firstOrNull { it.value == peer }?.key
        if (channel != null) {
            socket.send(client, ByteBuffer.allocate(4 + payload.size).putShort(channel.toShort()).putShort(payload.size.toShort()).put(payload).array())
        } else {
            val id = StunMessage.newTransactionId()
            socket.send(client, StunMessage(StunMessage.DATA_INDICATION, StunMessage.INDICATION, id, listOf(StunAttribute(StunMessage.XOR_PEER_ADDRESS, StunMessage.encodeXorAddress(peer, id)), StunAttribute(StunMessage.DATA, payload))).encode())
        }
    }

    private fun xor(type: Int, address: InetSocketAddress, request: StunMessage) = StunAttribute(type, StunMessage.encodeXorAddress(address, request.transactionId))

    private fun ok(to: InetSocketAddress, request: StunMessage, vararg attributes: StunAttribute) =
        reply(to, StunMessage(request.method, StunMessage.SUCCESS, request.transactionId, attributes.toList()), key)

    private fun error(to: InetSocketAddress, request: StunMessage, code: Int) {
        val attributes = listOf(
            StunAttribute(StunMessage.ERROR_CODE, StunMessage.errorCodeValue(code, "error")),
            StunAttribute(StunMessage.REALM, realm.toByteArray()),
            StunAttribute(StunMessage.NONCE, nonce.toByteArray()),
        )
        reply(to, StunMessage(request.method, StunMessage.ERROR, request.transactionId, attributes), null)
    }

    private fun reply(to: InetSocketAddress, message: StunMessage, integrity: ByteArray?) {
        socket.send(to, message.encode(integrity, fingerprint = true))
    }
}
