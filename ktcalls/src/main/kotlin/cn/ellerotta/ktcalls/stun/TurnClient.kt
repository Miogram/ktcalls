package cn.ellerotta.ktcalls.stun

import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.UdpSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer

/**
 * a turn client over udp (rfc 5766) on [socket] to [server] with long-term credentials: an allocation for udp, its
 * refresh before the lifetime runs out, permissions for the peers' addresses (refreshed every 4 minutes), and a
 * channel per peer sent to (bound on the first send, send indications until then, refreshed every 5 minutes). the
 * socket's packets from the server go to [handle]. runs on [loop]
 */
class TurnClient(
    private val loop: EventLoop,
    private val socket: UdpSocket,
    val server: InetSocketAddress,
    private val username: String,
    private val password: String,
    private val listener: Listener,
) {
    interface Listener {
        /** the allocation's relayed address and, when the server said it, this client's address as the server saw it */
        fun onAllocated(relayed: InetSocketAddress, mapped: InetSocketAddress?)
        fun onFailed(reason: String)
        fun onData(peer: InetSocketAddress, data: ByteArray)
    }

    private enum class State { Idle, Allocating, Allocated, Failed, Closed }

    private class Channel(val number: Int) {
        var bound = false
        var binding = false
    }

    private val transactions = StunTransactions(loop)
    private var state = State.Idle
    private var realm: String? = null
    private var nonce: String? = null
    private var key: ByteArray? = null
    private val permissions = HashMap<InetAddress, Long>()
    private val channels = HashMap<InetSocketAddress, Channel>()
    private val peersByChannel = HashMap<Int, InetSocketAddress>()
    private var nextChannel = FIRST_CHANNEL
    private var refreshTimer: Cancellable? = null
    private var maintenanceTimer: Cancellable? = null

    var relayed: InetSocketAddress? = null
        private set

    val allocated: Boolean get() = state == State.Allocated

    fun start() {
        if (state != State.Idle) return
        state = State.Allocating
        allocate(authenticated = false, staleRetries = 0)
    }

    /** a permission for [peer]'s address, so the server lets its packets through */
    fun permit(peer: InetAddress) {
        if (permissions.containsKey(peer)) return
        permissions[peer] = 0
        if (state == State.Allocated) createPermission(peer, 0)
    }

    /** [data] to [peer] through the relay: channel data once its channel is bound, a send indication until then */
    fun send(peer: InetSocketAddress, data: ByteArray) {
        if (state != State.Allocated) return
        permit(peer.address)
        val channel = channels.getOrPut(peer) {
            Channel(nextChannel++).also { peersByChannel[it.number] = peer }
        }
        if (channel.bound) {
            socket.send(server, ByteBuffer.allocate(4 + data.size).putShort(channel.number.toShort()).putShort(data.size.toShort()).put(data).array())
            return
        }
        if (!channel.binding && channel.number <= LAST_CHANNEL) bindChannel(peer, channel, 0)
        val id = StunMessage.newTransactionId()
        val indication = StunMessage(
            StunMessage.SEND,
            StunMessage.INDICATION,
            id,
            listOf(StunAttribute(StunMessage.XOR_PEER_ADDRESS, StunMessage.encodeXorAddress(peer, id)), StunAttribute(StunMessage.DATA, data)),
        )
        socket.send(server, indication.encode())
    }

    /** a packet the socket got from the server; false when it is none of this client's */
    fun handle(data: ByteArray): Boolean {
        if (data.isEmpty()) return false
        val first = data[0].toInt() and 0xff
        if (first in 0x40..0x7f) {
            if (data.size < 4) return true
            val number = ((data[0].toInt() and 0xff) shl 8) or (data[1].toInt() and 0xff)
            val length = ((data[2].toInt() and 0xff) shl 8) or (data[3].toInt() and 0xff)
            val peer = peersByChannel[number] ?: return true
            if (4 + length > data.size) return true
            listener.onData(peer, data.copyOfRange(4, 4 + length))
            return true
        }
        val message = StunMessage.parse(data) ?: return false
        if (message.method == StunMessage.DATA_INDICATION && message.isIndication) {
            val peer = message.xorAddress(StunMessage.XOR_PEER_ADDRESS) ?: return true
            val payload = message.attribute(StunMessage.DATA) ?: return true
            listener.onData(peer, payload)
            return true
        }
        return transactions.handle(message)
    }

    /** gives the allocation back (a refresh with lifetime 0) and stops */
    fun close() {
        if (state == State.Allocated) {
            val request = authenticated(StunMessage(StunMessage.REFRESH, StunMessage.REQUEST, attributes = listOf(StunAttribute(StunMessage.LIFETIME, StunMessage.intValue(0)))))
            socket.send(server, request.encode(key, fingerprint = false))
        }
        state = State.Closed
        transactions.cancelAll()
        refreshTimer?.cancel()
        maintenanceTimer?.cancel()
    }

    private fun allocate(authenticated: Boolean, staleRetries: Int) {
        val base = StunMessage(
            StunMessage.ALLOCATE,
            StunMessage.REQUEST,
            attributes = listOf(StunAttribute(StunMessage.REQUESTED_TRANSPORT, byteArrayOf(UDP, 0, 0, 0))),
        )
        val request = if (authenticated) authenticated(base) else base
        val bytes = request.encode(if (authenticated) key else null)
        transactions.start(request, { socket.send(server, bytes) }, onResponse = { response ->
            if (state != State.Allocating) return@start
            when {
                response.isSuccess -> {
                    if (authenticated && !response.verifyIntegrity(key!!)) return@start fail("allocate answer not authentic")
                    val relay = response.xorAddress(StunMessage.XOR_RELAYED_ADDRESS) ?: return@start fail("no relayed address")
                    relayed = relay
                    state = State.Allocated
                    val lifetime = response.int(StunMessage.LIFETIME) ?: DEFAULT_LIFETIME
                    scheduleRefresh(lifetime)
                    scheduleMaintenance()
                    permissions.keys.toList().forEach { createPermission(it, 0) }
                    listener.onAllocated(relay, response.xorAddress(StunMessage.XOR_MAPPED_ADDRESS))
                }
                response.errorCode == 401 && !authenticated -> {
                    if (!learnChallenge(response)) return@start fail("401 without realm or nonce")
                    allocate(authenticated = true, staleRetries = staleRetries)
                }
                response.errorCode == 438 && staleRetries < MAX_STALE_RETRIES -> {
                    if (!learnChallenge(response)) return@start fail("438 without nonce")
                    allocate(authenticated = true, staleRetries = staleRetries + 1)
                }
                else -> fail("allocate error ${response.errorCode}")
            }
        }, onTimeout = { if (state == State.Allocating) fail("allocate timeout") })
    }

    private fun learnChallenge(response: StunMessage): Boolean {
        val newNonce = response.string(StunMessage.NONCE) ?: return false
        val newRealm = response.string(StunMessage.REALM) ?: realm ?: return false
        nonce = newNonce
        if (newRealm != realm || key == null) {
            realm = newRealm
            key = StunMessage.longTermKey(username, newRealm, password)
        }
        return true
    }

    private fun authenticated(message: StunMessage): StunMessage = StunMessage(
        message.method,
        message.cls,
        message.transactionId,
        message.attributes + listOf(
            StunAttribute(StunMessage.USERNAME, username.toByteArray(Charsets.UTF_8)),
            StunAttribute(StunMessage.REALM, (realm ?: "").toByteArray(Charsets.UTF_8)),
            StunAttribute(StunMessage.NONCE, (nonce ?: "").toByteArray(Charsets.UTF_8)),
        ),
    )

    // a request after the allocation, sent again with a fresh nonce on 438
    private fun authenticatedRequest(method: Int, attributes: (ByteArray) -> List<StunAttribute>, staleRetries: Int, onDone: (Boolean) -> Unit) {
        if (state != State.Allocated) return
        val id = StunMessage.newTransactionId()
        val request = authenticated(StunMessage(method, StunMessage.REQUEST, id, attributes(id)))
        val bytes = request.encode(key)
        transactions.start(request, { socket.send(server, bytes) }, onResponse = { response ->
            if (state != State.Allocated) return@start
            when {
                response.isSuccess -> onDone(true)
                response.errorCode == 438 && staleRetries < MAX_STALE_RETRIES && learnChallenge(response) ->
                    authenticatedRequest(method, attributes, staleRetries + 1, onDone)
                else -> onDone(false)
            }
        }, onTimeout = { onDone(false) })
    }

    private fun createPermission(peer: InetAddress, staleRetries: Int) {
        authenticatedRequest(StunMessage.CREATE_PERMISSION, { id ->
            listOf(StunAttribute(StunMessage.XOR_PEER_ADDRESS, StunMessage.encodeXorAddress(InetSocketAddress(peer, 0), id)))
        }, staleRetries) { ok -> if (ok) permissions[peer] = loop.now() }
    }

    private fun bindChannel(peer: InetSocketAddress, channel: Channel, staleRetries: Int) {
        channel.binding = true
        authenticatedRequest(StunMessage.CHANNEL_BIND, { id ->
            listOf(
                StunAttribute(StunMessage.CHANNEL_NUMBER, byteArrayOf((channel.number shr 8).toByte(), channel.number.toByte(), 0, 0)),
                StunAttribute(StunMessage.XOR_PEER_ADDRESS, StunMessage.encodeXorAddress(peer, id)),
            )
        }, staleRetries) { ok ->
            channel.binding = false
            if (ok) {
                channel.bound = true
                permissions[peer.address] = loop.now()
            }
        }
    }

    private fun scheduleRefresh(lifetimeSeconds: Int) {
        refreshTimer?.cancel()
        val delay = maxOf(lifetimeSeconds - 60, lifetimeSeconds / 2).toLong() * 1000
        refreshTimer = loop.schedule(delay) {
            authenticatedRequest(StunMessage.REFRESH, { listOf(StunAttribute(StunMessage.LIFETIME, StunMessage.intValue(DEFAULT_LIFETIME))) }, 0) { ok ->
                if (ok) scheduleRefresh(DEFAULT_LIFETIME) else fail("refresh failed")
            }
        }
    }

    private fun scheduleMaintenance() {
        maintenanceTimer = loop.schedule(MAINTENANCE_INTERVAL) {
            if (state != State.Allocated) return@schedule
            val now = loop.now()
            permissions.entries.filter { now - it.value >= PERMISSION_REFRESH }.forEach { createPermission(it.key, 0) }
            channels.forEach { (peer, channel) -> if (channel.bound && !channel.binding) bindChannel(peer, channel, 0) }
            scheduleMaintenance()
        }
    }

    private fun fail(reason: String) {
        if (state == State.Failed || state == State.Closed) return
        state = State.Failed
        transactions.cancelAll()
        refreshTimer?.cancel()
        maintenanceTimer?.cancel()
        listener.onFailed(reason)
    }

    companion object {
        private const val UDP: Byte = 17
        private const val DEFAULT_LIFETIME = 600
        private const val FIRST_CHANNEL = 0x4000
        private const val LAST_CHANNEL = 0x7ffe
        private const val MAX_STALE_RETRIES = 2
        private const val MAINTENANCE_INTERVAL = 60_000L
        private const val PERMISSION_REFRESH = 240_000L
    }
}
