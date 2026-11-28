package cn.ellerotta.ktcalls.stun

import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.address
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.net.UdpSocket
import cn.ellerotta.ktcalls.net.VirtualLoop
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress

class TurnClientTest {
    private val loop = VirtualLoop()
    private val internet = FakeInternet(loop)
    private val serverHost = internet.Host(listOf(ip("203.0.113.5")))
    private val server = FakeTurnServer(internet, serverHost, 3478, "user", "secret")
    // the client behind a nat, the peer on a public address
    private val clientHost = internet.Host(listOf(ip("192.168.1.10")), FakeInternet.Nat(ip("198.51.100.7")))
    private val peerHost = internet.Host(listOf(ip("198.51.100.99")))

    private val events = ArrayList<String>()
    private val received = ArrayList<Pair<InetSocketAddress, String>>()
    private var relayed: InetSocketAddress? = null
    private var mapped: InetSocketAddress? = null
    private lateinit var client: TurnClient

    private fun startClient(password: String = "secret"): UdpSocket {
        lateinit var socket: UdpSocket
        socket = clientHost.open(false) { from, data -> if (from == server.address) client.handle(data) }!!
        client = TurnClient(loop, socket, server.address, "user", password, object : TurnClient.Listener {
            override fun onAllocated(relayed: InetSocketAddress, mapped: InetSocketAddress?) {
                this@TurnClientTest.relayed = relayed
                this@TurnClientTest.mapped = mapped
                events += "allocated"
            }

            override fun onFailed(reason: String) {
                events += "failed $reason"
            }

            override fun onData(peer: InetSocketAddress, data: ByteArray) {
                received += peer to String(data)
            }
        })
        client.start()
        return socket
    }

    @Test
    fun allocatesAfterTheChallengeAndLearnsBothAddresses() {
        startClient()
        loop.advance(200)
        assertEquals(listOf("allocated"), events)
        assertEquals(ip("203.0.113.5"), relayed!!.address)
        assertEquals(address("198.51.100.7", 40000), mapped)
        assertEquals("one unauthenticated allocate, one with credentials", listOf(StunMessage.ALLOCATE, StunMessage.ALLOCATE), server.requests)
    }

    @Test
    fun aStaleNonceIsRetried() {
        server.staleOnce = true
        startClient()
        loop.advance(300)
        assertEquals(listOf("allocated"), events)
        assertEquals(3, server.requests.count { it == StunMessage.ALLOCATE })
    }

    @Test
    fun wrongCredentialsFail() {
        startClient(password = "nope")
        loop.advance(500)
        assertEquals(1, events.size)
        assertTrue(events[0], events[0].startsWith("failed"))
    }

    @Test
    fun aSilentServerTimesOut() {
        lateinit var socket: UdpSocket
        socket = clientHost.open(false) { _, data -> client.handle(data) }!!
        client = TurnClient(loop, socket, address("203.0.113.77", 3478), "user", "secret", object : TurnClient.Listener {
            override fun onAllocated(relayed: InetSocketAddress, mapped: InetSocketAddress?) = Unit
            override fun onFailed(reason: String) {
                events += reason
            }

            override fun onData(peer: InetSocketAddress, data: ByteArray) = Unit
        })
        client.start()
        loop.advance(60_000)
        assertEquals(listOf("allocate timeout"), events)
    }

    @Test
    fun dataGoesThroughTheRelayBothWaysOnlyWithAPermission() {
        startClient()
        val peerGot = ArrayList<Pair<InetSocketAddress, String>>()
        lateinit var peerSocket: UdpSocket
        peerSocket = peerHost.open(false) { from, data -> peerGot += from to String(data) }!!
        val peer = InetSocketAddress(ip("198.51.100.99"), peerSocket.localPort)
        loop.advance(200)
        // the peer cannot reach the relay before a permission
        peerSocket.send(relayed!!, "early".toByteArray())
        loop.advance(100)
        assertTrue(received.isEmpty())
        // a send installs the permission and binds a channel; the first goes as a send indication
        client.send(peer, "hello".toByteArray())
        loop.advance(100)
        assertEquals(listOf(relayed!! to "hello"), peerGot)
        peerSocket.send(relayed!!, "hi back".toByteArray())
        loop.advance(100)
        assertEquals(listOf(peer to "hi back"), received)
        // bound by now: channel data both ways
        val allocation = server.allocations.values.single()
        assertEquals(peer, allocation.channels[0x4000])
        client.send(peer, "again".toByteArray())
        peerSocket.send(relayed!!, "again back".toByteArray())
        loop.advance(100)
        assertEquals(relayed!! to "again", peerGot.last())
        assertEquals(peer to "again back", received.last())
    }

    @Test
    fun theAllocationIsRefreshedAndGivenBack() {
        startClient()
        loop.advance(200)
        loop.advance(20 * 60_000L)
        val refreshes = server.requests.count { it == StunMessage.REFRESH }
        assertTrue("refreshed before every lifetime ran out: $refreshes", refreshes >= 2)
        assertEquals(listOf("allocated"), events)
        assertNotNull(server.allocations.values.singleOrNull())
        client.close()
        loop.advance(100)
        assertTrue(server.allocations.isEmpty())
        assertFalse(client.allocated)
    }

    @Test
    fun permissionsAndChannelsAreKeptFresh() {
        startClient()
        loop.advance(200)
        client.permit(ip("198.51.100.42"))
        client.send(address("198.51.100.99", 50000), "x".toByteArray())
        loop.advance(11 * 60_000L)
        assertTrue(server.requests.count { it == StunMessage.CREATE_PERMISSION } >= 3)
        assertTrue(server.requests.count { it == StunMessage.CHANNEL_BIND } >= 3)
    }
}
