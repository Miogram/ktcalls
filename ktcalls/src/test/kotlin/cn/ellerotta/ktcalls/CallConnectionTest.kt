package cn.ellerotta.ktcalls

import cn.ellerotta.ktcalls.audio.AudioDevice
import cn.ellerotta.ktcalls.audio.AudioFormat
import cn.ellerotta.ktcalls.audio.OpusCodecs
import cn.ellerotta.ktcalls.audio.OpusDecoder
import cn.ellerotta.ktcalls.audio.OpusEncoder
import cn.ellerotta.ktcalls.net.ExecutorLoop
import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.stun.FakeTurnServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** two engines in one process calling each other over a fake udp internet, in real time */
class CallConnectionTest {
    private val executors = ArrayList<ScheduledExecutorService>()

    private fun loop(name: String): ExecutorLoop {
        val executor = Executors.newSingleThreadScheduledExecutor { Thread(it, name).apply { isDaemon = true } }
        executors += executor
        val start = System.nanoTime()
        return ExecutorLoop(executor) { (System.nanoTime() - start) / 1_000_000 }
    }

    @After
    fun stopAll() = executors.forEach { it.shutdownNow() }

    // a codec that keeps the frame's first sample: a 20 ms celt toc byte and two bytes
    private class MarkerCodecs : OpusCodecs {
        override fun encoder(bitrate: Int) = object : OpusEncoder {
            override fun encode(pcm: ShortArray) = listOf(byteArrayOf(0xf8.toByte(), (pcm[0].toInt() shr 8).toByte(), pcm[0].toByte()))
            override fun release() = Unit
        }

        override fun decoder() = object : OpusDecoder {
            override fun decode(packet: ByteArray): ShortArray {
                val marker = (((packet[1].toInt() and 0xff) shl 8) or (packet[2].toInt() and 0xff)).toShort()
                return ShortArray(AudioFormat.FRAME_SAMPLES) { marker }
            }

            override fun release() = Unit
        }
    }

    // a microphone that says 1, 2, 3… one number a frame, and a speaker that writes down what it plays, every 20 ms
    private class FakeAudio : AudioDevice {
        val played: MutableList<Int> = Collections.synchronizedList(ArrayList())
        private var timer: ScheduledExecutorService? = null

        override fun start(capture: (ShortArray) -> Unit, playout: () -> ShortArray) {
            var n = 0
            timer = Executors.newSingleThreadScheduledExecutor { Thread(it, "fake-audio").apply { isDaemon = true } }.also {
                it.scheduleAtFixedRate({
                    n += 1
                    capture(ShortArray(AudioFormat.FRAME_SAMPLES) { n.toShort() })
                    played += playout()[0].toInt()
                }, 0, 20, TimeUnit.MILLISECONDS)
            }
        }

        override fun stop() {
            timer?.shutdownNow()
        }
    }

    private class Events : KtCall.Listener {
        val states: MutableList<KtCall.State> = Collections.synchronizedList(ArrayList())
        val muted: MutableList<Boolean> = Collections.synchronizedList(ArrayList())
        val bars: MutableList<Int> = Collections.synchronizedList(ArrayList())
        var peer: ((ByteArray) -> Unit)? = null

        override fun onSignalingData(data: ByteArray) {
            peer?.invoke(data)
        }

        override fun onStateChanged(state: KtCall.State) {
            states += state
        }

        override fun onSignalBarsChanged(bars: Int) {
            this.bars += bars
        }

        override fun onRemoteMuted(muted: Boolean) {
            this.muted += muted
        }
    }

    private class Side(val connection: CallConnection, val loop: ExecutorLoop, val events: Events, val audio: FakeAudio) {
        /** the messages this side's signaling told the peer, read back as the peer reads them */
        val told: MutableList<SignalingMessage> = Collections.synchronizedList(ArrayList())
    }

    private fun call(p2pAllowed: Boolean, natted: Boolean = false, block: (Side, Side, FakeTurnServer, FakeInternet) -> Unit) {
        val network = loop("network")
        val internet = FakeInternet(network, latencyMs = 15)
        val serverHost = internet.Host(listOf(ip("203.0.113.5")))
        val turn = FakeTurnServer(internet, serverHost, 3478, "user", "secret")
        val servers = listOf(RtcServer("203.0.113.5", 3478, turn = false), RtcServer("203.0.113.5", 3478, turn = true, username = "user", password = "secret"))
        val key = ByteArray(256) { (it * 13 + 5).toByte() }
        fun side(name: String, outgoing: Boolean, host: FakeInternet.Host): Side {
            val events = Events()
            val audio = FakeAudio()
            val loop = loop(name)
            val connection = CallConnection(KtCallConfig(key, outgoing, servers, p2pAllowed, null), events, loop, host, audio, MarkerCodecs())
            return Side(connection, loop, events, audio)
        }
        val caller = side("caller", true, if (natted) internet.Host(listOf(ip("192.168.1.10")), FakeInternet.Nat(ip("198.51.100.7"))) else internet.Host(listOf(ip("198.51.100.1"))))
        val callee = side("callee", false, if (natted) internet.Host(listOf(ip("10.0.0.20")), FakeInternet.Nat(ip("192.0.2.9"))) else internet.Host(listOf(ip("198.51.100.2"))))
        // a reader of each side's packets on its own thread, as the other side's signaling decrypts them
        fun tap(side: Side, outgoing: Boolean): (ByteArray) -> Unit {
            val reader = SignalingConnection(key, !outgoing, { 0L }) { _, _ -> }
            return { data -> reader.receive(data)?.forEach { bytes -> SignalingMessage.decode(bytes)?.let { side.told += it } } }
        }
        val callerTap = tap(caller, true)
        val calleeTap = tap(callee, false)
        // telegram's servers carry the signaling in 50 ms
        caller.events.peer = { data -> callerTap(data); network.schedule(50) { callee.loop.post { callee.connection.receiveSignaling(data) } } }
        callee.events.peer = { data -> calleeTap(data); network.schedule(50) { caller.loop.post { caller.connection.receiveSignaling(data) } } }
        caller.loop.post { caller.connection.start() }
        callee.loop.post { callee.connection.start() }
        try {
            block(caller, callee, turn, internet)
        } finally {
            listOf(caller, callee).forEach { side -> side.loop.post { side.connection.stop() } }
        }
    }

    private fun waitFor(seconds: Int, condition: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + seconds * 1000L
        while (System.currentTimeMillis() < end) {
            if (condition()) return true
            Thread.sleep(20)
        }
        return condition()
    }

    private fun Side.on(block: () -> Unit) = loop.post(block)

    private fun assertHearsTheOther(side: Side) {
        assertTrue("sound comes through", waitFor(10) { synchronized(side.audio.played) { side.audio.played.count { it > 0 } } > 30 })
        // a run of numbers going up by one: the other side's frames in order
        val heard = synchronized(side.audio.played) { side.audio.played.filter { it > 0 } }
        val steps = heard.zipWithNext().count { (a, b) -> b == a + 1 }
        assertTrue("in order: ${heard.take(40)}", steps >= heard.size * 8 / 10)
    }

    @Test
    fun twoEnginesTalkDirectly() = call(p2pAllowed = true) { caller, callee, _, _ ->
        assertTrue("both established", waitFor(15) { caller.events.states.lastOrNull() == KtCall.State.Established && callee.events.states.lastOrNull() == KtCall.State.Established })
        assertEquals(KtCall.State.Connecting, caller.events.states.first())
        assertHearsTheOther(caller)
        assertHearsTheOther(callee)
        // mute goes over the data channel
        caller.on { caller.connection.setMuted(true) }
        assertTrue(waitFor(5) { callee.events.muted.lastOrNull() == true })
        callee.on { callee.connection.setMuted(true) }
        assertTrue(waitFor(5) { caller.events.muted.lastOrNull() == true })
        caller.on { caller.connection.setMuted(false) }
        assertTrue(waitFor(5) { callee.events.muted.lastOrNull() == false })
        assertTrue("signal bars", waitFor(5) { caller.events.bars.lastOrNull() == 4 })
        // a muted microphone sends silence: the other side hears zeros
        callee.on { callee.connection.setMuted(true) }
        Thread.sleep(500)
        val size = caller.audio.played.size
        Thread.sleep(400)
        val recent = synchronized(caller.audio.played) { caller.audio.played.drop(size) }
        assertTrue("silence while muted: $recent", recent.count { it == 0 } >= recent.size - 2)
    }

    @Test
    fun relayOnlyCallsGoThroughTurn() = call(p2pAllowed = false, natted = true) { caller, callee, turn, _ ->
        assertTrue("both established", waitFor(15) { caller.events.states.lastOrNull() == KtCall.State.Established && callee.events.states.lastOrNull() == KtCall.State.Established })
        assertHearsTheOther(callee)
        assertTrue("through the relay", turn.relayedOut > 50)
        // the peer is told relay candidates only, their related address masked: never a nat's public address nor a private one
        for ((side, own) in listOf(caller to listOf("198.51.100.7", "192.168.1.10"), callee to listOf("192.0.2.9", "10.0.0.20"))) {
            val told = synchronized(side.told) { side.told.toList() }
            val candidates = told.filterIsInstance<SignalingMessage.Candidate>().map { it.sdp }
            assertTrue(candidates.toString(), candidates.isNotEmpty() && candidates.all { " typ relay raddr 0.0.0.0 rport 0 " in it })
            val text = told.joinToString("\n") { String(it.encode()) }
            own.forEach { assertTrue("$it is never told: $text", it !in text) }
        }
    }

    @Test
    fun stopReturnsTheDebugLog() = call(p2pAllowed = true) { caller, _, _, _ ->
        assertTrue(waitFor(15) { caller.events.states.lastOrNull() == KtCall.State.Established })
        // the data channel opens right after
        Thread.sleep(1_000)
        var log = ""
        val done = java.util.concurrent.CountDownLatch(1)
        caller.on {
            log = caller.connection.stop()
            done.countDown()
        }
        assertTrue(done.await(5, TimeUnit.SECONDS))
        val json = JSONObject(log)
        assertEquals("10.0.0", json.getString("version"))
        assertTrue(json.getInt("signaling_sent") >= 2)
        val events = json.getJSONArray("events").toString()
        assertTrue(events, "established" in events && "srtp" in events && "data channel open" in events)
        assertTrue("no addresses in the log", !events.contains("198.51.100"))
    }

    @Test
    fun aLostPathIsReportedAndTheCallerRestartsIce() = call(p2pAllowed = true, natted = true) { caller, callee, _, internet ->
        assertTrue("both established", waitFor(15) { caller.events.states.lastOrNull() == KtCall.State.Established && callee.events.states.lastOrNull() == KtCall.State.Established })
        // the network goes for 9 s: ice fails after 8 s and the caller sends a restart offer, which the signaling still carries
        internet.drop = { _, _, _ -> true }
        assertTrue("reconnecting", waitFor(6) { callee.events.states.lastOrNull() == KtCall.State.Reconnecting && caller.events.states.lastOrNull() == KtCall.State.Reconnecting })
        Thread.sleep(4_000)
        internet.drop = { _, _, _ -> false }
        assertTrue("established again", waitFor(10) { caller.events.states.lastOrNull() == KtCall.State.Established && callee.events.states.lastOrNull() == KtCall.State.Established })
        val before = synchronized(callee.audio.played) { callee.audio.played.size }
        assertTrue("sound again", waitFor(5) { synchronized(callee.audio.played) { callee.audio.played.drop(before).count { it > 0 } } > 20 })
        assertTrue(KtCall.State.Failed !in caller.events.states)
    }
}
