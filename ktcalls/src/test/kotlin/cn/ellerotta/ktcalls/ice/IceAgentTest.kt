package cn.ellerotta.ktcalls.ice

import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.net.UdpNetwork
import cn.ellerotta.ktcalls.net.VirtualLoop
import cn.ellerotta.ktcalls.stun.FakeTurnServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.util.Random

class IceAgentTest {
    private val loop = VirtualLoop()
    private val internet = FakeInternet(loop)
    private val serverHost = internet.Host(listOf(ip("203.0.113.5")))
    private val turn = FakeTurnServer(internet, serverHost, 3478, "user", "secret")
    private val servers = listOf(
        IceServer(turn.address, turn = false),
        IceServer(turn.address, turn = true, username = "user", password = "secret"),
    )

    private inner class Side(val name: String, network: UdpNetwork, controlling: Boolean, relayOnly: Boolean = false, seed: Long) {
        val states = ArrayList<IceAgent.State>()
        val candidates = ArrayList<IceCandidate>()
        val lines = ArrayList<String>()
        val packets = ArrayList<String>()
        var pair: Pair<IceCandidate.Type, IceCandidate.Type>? = null
        var peer: Side? = null
        var signal = true
        val agent: IceAgent = IceAgent(loop, network, servers, relayOnly, controlling, object : IceAgent.Listener {
            override fun onLocalCandidate(candidate: IceCandidate) {
                candidates += candidate
                // trickled over the signaling as sdp text, 100 ms later
                val line = candidate.toSdp(agent.localUfrag)
                lines += line
                if (signal) loop.schedule(100) { peer?.agent?.addRemoteCandidate(IceCandidate.parse(line)!!) }
            }

            override fun onStateChanged(state: IceAgent.State) {
                states += state
            }

            override fun onPacket(data: ByteArray) {
                packets += String(data)
            }

            override fun onSelectedPair(local: IceCandidate.Type, remote: IceCandidate.Type) {
                pair = local to remote
            }
        }, Random(seed))
    }

    private fun connect(a: Side, b: Side) {
        a.peer = b
        b.peer = a
        a.agent.start()
        b.agent.start()
        a.agent.setRemoteCredentials(b.agent.localUfrag, b.agent.localPassword)
        b.agent.setRemoteCredentials(a.agent.localUfrag, a.agent.localPassword)
    }

    private fun connected(vararg sides: Side) = sides.all { it.agent.state == IceAgent.State.Connected }

    private fun exchange(a: Side, b: Side) {
        assertTrue(a.agent.send("from ${a.name}".toByteArray()))
        assertTrue(b.agent.send("from ${b.name}".toByteArray()))
        loop.advance(200)
        assertEquals("from ${b.name}", a.packets.last())
        assertEquals("from ${a.name}", b.packets.last())
    }

    @Test
    fun twoPublicHostsConnectDirectly() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 1)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = false, seed = 2)
        connect(a, b)
        assertTrue(loop.advanceUntil(3_000) { connected(a, b) })
        loop.advance(1_000)
        assertEquals(IceCandidate.Type.Host to IceCandidate.Type.Host, a.pair)
        assertEquals(IceCandidate.Type.Host to IceCandidate.Type.Host, b.pair)
        // a public host's reflexive address is its own, so only host and relay are told
        assertEquals(setOf(IceCandidate.Type.Host, IceCandidate.Type.Relay), a.candidates.map { it.type }.toSet())
        exchange(a, b)
    }

    @Test
    fun twoNatsConnectThroughTheirReflexiveAddresses() {
        val a = Side("a", internet.Host(listOf(ip("192.168.1.10")), FakeInternet.Nat(ip("198.51.100.7"))), controlling = true, seed = 3)
        val b = Side("b", internet.Host(listOf(ip("10.0.0.20")), FakeInternet.Nat(ip("192.0.2.9"))), controlling = false, seed = 4)
        connect(a, b)
        assertTrue(loop.advanceUntil(5_000) { connected(a, b) })
        loop.advance(2_000)
        assertTrue("a srflx candidate was gathered", a.candidates.any { it.type == IceCandidate.Type.ServerReflexive && it.address.address == ip("198.51.100.7") })
        // the nat's address is not the relay's: the pair that won is direct
        assertTrue(a.pair.toString(), a.pair!!.first != IceCandidate.Type.Relay && a.pair!!.second != IceCandidate.Type.Relay)
        exchange(a, b)
    }

    @Test
    fun relayOnlyGoesThroughTurn() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, relayOnly = true, seed = 5)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = false, relayOnly = true, seed = 6)
        connect(a, b)
        assertTrue(loop.advanceUntil(5_000) { connected(a, b) })
        assertEquals("only relayed candidates are told", setOf(IceCandidate.Type.Relay), a.candidates.map { it.type }.toSet())
        assertEquals(IceCandidate.Type.Relay to IceCandidate.Type.Relay, a.pair)
        // the relay's related address is masked: the turn server's mapped address is the device's own public one
        val told = a.lines + b.lines
        assertTrue(told.toString(), told.isNotEmpty() && told.all { " typ relay raddr 0.0.0.0 rport 0 " in it })
        assertTrue(told.toString(), told.none { "198.51.100.1" in it || "198.51.100.2" in it })
        val before = turn.relayedOut
        exchange(a, b)
        assertTrue(turn.relayedOut >= before + 2)
    }

    @Test
    fun blockedDirectPathsFallBackToTheRelay() {
        val hostA = internet.Host(listOf(ip("192.168.1.10")), FakeInternet.Nat(ip("198.51.100.7")))
        val hostB = internet.Host(listOf(ip("10.0.0.20")), FakeInternet.Nat(ip("192.0.2.9")))
        // a firewall between the two networks: only the turn server gets through
        internet.drop = { from, to, _ -> from.address != ip("203.0.113.5") && to.address != ip("203.0.113.5") }
        val a = Side("a", hostA, controlling = true, seed = 7)
        val b = Side("b", hostB, controlling = false, seed = 8)
        connect(a, b)
        assertTrue(loop.advanceUntil(10_000) { connected(a, b) })
        // with p2p allowed too, a relay candidate never carries the mapped address
        val relays = (a.lines + b.lines).filter { " typ relay " in it }
        assertTrue(relays.toString(), relays.isNotEmpty() && relays.all { " raddr 0.0.0.0 rport 0 " in it })
        assertTrue(a.pair.toString(), a.pair!!.first == IceCandidate.Type.Relay || a.pair!!.second == IceCandidate.Type.Relay)
        exchange(a, b)
    }

    @Test
    fun twoControllingAgentsSettleTheirRoles() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 9)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = true, seed = 10)
        connect(a, b)
        assertTrue(loop.advanceUntil(5_000) { connected(a, b) })
        assertTrue("exactly one controls", a.agent.controlling != b.agent.controlling)
        exchange(a, b)
    }

    @Test
    fun aPeerThatTellsNoCandidatesIsFoundAsPeerReflexive() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 11)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = false, seed = 12)
        a.signal = false
        connect(a, b)
        assertTrue(loop.advanceUntil(5_000) { connected(a, b) })
        assertEquals(IceCandidate.Type.PeerReflexive, b.pair!!.second)
        exchange(a, b)
    }

    @Test
    fun silenceDisconnectsThenFailsAndTrafficComesBack() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 13)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = false, seed = 14)
        connect(a, b)
        assertTrue(loop.advanceUntil(3_000) { connected(a, b) })
        loop.advance(3_000)
        internet.drop = { _, _, _ -> true }
        loop.advance(4_000)
        assertEquals(IceAgent.State.Disconnected, a.agent.state)
        assertEquals(IceAgent.State.Disconnected, b.agent.state)
        internet.drop = { _, _, _ -> false }
        assertTrue(loop.advanceUntil(6_000) { connected(a, b) })
        internet.drop = { _, _, _ -> true }
        loop.advance(20_000)
        assertEquals(IceAgent.State.Failed, a.agent.state)
        assertEquals(IceAgent.State.Failed, b.agent.state)
    }

    @Test
    fun aRestartConnectsAgainWithNewCredentials() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 15)
        val b = Side("b", internet.Host(listOf(ip("198.51.100.2"))), controlling = false, seed = 16)
        connect(a, b)
        assertTrue(loop.advanceUntil(3_000) { connected(a, b) })
        val oldUfrag = a.agent.localUfrag
        a.agent.restart()
        b.agent.setRemoteCredentials(a.agent.localUfrag, a.agent.localPassword)
        a.agent.setRemoteCredentials(b.agent.localUfrag, b.agent.localPassword)
        b.candidates.forEach { a.agent.addRemoteCandidate(it) }
        assertTrue(oldUfrag != a.agent.localUfrag)
        assertTrue(loop.advanceUntil(5_000) { connected(a, b) && a.agent.send("x".toByteArray()) })
        exchange(a, b)
    }

    @Test
    fun nothingIsSentBeforeAPairWorks() {
        val a = Side("a", internet.Host(listOf(ip("198.51.100.1"))), controlling = true, seed = 17)
        a.agent.start()
        assertTrue(!a.agent.send(ByteArray(1)))
        a.agent.close()
        assertEquals(IceAgent.State.Closed, a.agent.state)
    }

    @Test
    fun candidateLinesParseAsWebrtcWritesThem() {
        val srflx = IceCandidate.parse("candidate:842163049 1 udp 1677729535 198.51.100.7 40000 typ srflx raddr 192.168.1.10 rport 50000 generation 0 ufrag abcd network-id 1 network-cost 10")!!
        assertEquals(IceCandidate.Type.ServerReflexive, srflx.type)
        assertEquals(InetSocketAddress(ip("198.51.100.7"), 40000), srflx.address)
        assertEquals(InetSocketAddress(ip("192.168.1.10"), 50000), srflx.related)
        assertEquals(1677729535L, srflx.priority)
        val v6 = IceCandidate.parse("a=candidate:1 1 UDP 2122262783 2001:db8::5 51000 typ host generation 0")!!
        assertEquals(ip("2001:db8::5"), v6.address.address)
        assertTrue(v6.ipv6)
        assertNull("telegram's reflectors are names", IceCandidate.parse("candidate:3 1 udp 41885439 reflector-2-ab12cd.reflector 1400 typ relay raddr 0.0.0.0 rport 0 generation 0"))
        assertNull("mdns", IceCandidate.parse("candidate:4 1 udp 2122260223 4b1c4d2e-aaaa.local 54321 typ host generation 0"))
        assertNull("tcp", IceCandidate.parse("candidate:5 1 tcp 1518280447 198.51.100.7 9 typ host tcptype active generation 0"))
        assertNull("component 2", IceCandidate.parse("candidate:6 2 udp 2122260222 198.51.100.7 50001 typ host generation 0"))
        // ours round trip: a relay candidate as the agent tells it, its related address masked
        val ours = IceCandidate("31", IceCandidate.priority(IceCandidate.Type.Relay, 64000), InetSocketAddress(ip("203.0.113.5"), 50001), IceCandidate.Type.Relay, InetSocketAddress(ip("0.0.0.0"), 0))
        val line = ours.toSdp("UFRG")
        assertEquals("candidate:31 1 udp 16384255 203.0.113.5 50001 typ relay raddr 0.0.0.0 rport 0 generation 0 ufrag UFRG network-cost 10", line)
        assertEquals(ours, IceCandidate.parse(line))
        assertNotNull(IceCandidate.literal("10.0.0.1"))
        assertNull(IceCandidate.literal("example.org"))
    }
}
