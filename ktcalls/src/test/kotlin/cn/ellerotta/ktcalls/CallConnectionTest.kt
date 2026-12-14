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
import cn.ellerotta.ktcalls.video.EncodedFrame
import cn.ellerotta.ktcalls.video.VideoCodec
import cn.ellerotta.ktcalls.video.VideoCodecs
import cn.ellerotta.ktcalls.video.VideoDecoder
import cn.ellerotta.ktcalls.video.VideoEncoder
import cn.ellerotta.ktcalls.video.VideoState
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

    // a camera of numbered h.264 frames, 30 a second while an encoder is on, and a decoder that writes down the numbers
    private class FakeVideo : VideoCodecs {
        val decoded: MutableList<Int> = Collections.synchronizedList(ArrayList())
        val codecs: MutableList<VideoCodec> = Collections.synchronizedList(ArrayList())
        @Volatile var encoder: Encoder? = null
        private var timer: ScheduledExecutorService? = null

        inner class Encoder(val onFrame: (EncodedFrame) -> Unit) : VideoEncoder {
            @Volatile var key = true
            var number = 0

            fun emit() {
                number += 1
                val mark = (number % 250 + 1).toByte()
                val slice = byteArrayOf(0, 0, 0, 1, if (key) 0x65 else 0x41) + ByteArray(2_500) { mark }
                val data = if (key) byteArrayOf(0, 0, 0, 1, 0x67, 0x42, 0xc0.toByte(), 0x1f, 0, 0, 0, 1, 0x68, 0xce.toByte()) + slice else slice
                onFrame(EncodedFrame(data, key, System.nanoTime() / 1_000, rotation = 90))
                key = false
            }

            override fun requestKeyFrame() {
                key = true
            }

            override fun setBitrate(bps: Int) = Unit

            override fun release() {
                if (encoder === this) encoder = null
            }
        }

        override fun encoder(codec: VideoCodec, bitrate: Int, onFrame: (EncodedFrame) -> Unit): VideoEncoder {
            codecs += codec
            return Encoder(onFrame).also { encoder = it }
        }

        override fun decoder(codec: VideoCodec, listener: VideoDecoder.Listener): VideoDecoder = object : VideoDecoder {
            var sized = false

            override fun decode(frame: EncodedFrame) {
                if (!sized) listener.onSize(640, 480)
                sized = true
                decoded += frame.data.last().toInt() and 0xff
            }

            override fun release() = Unit
        }

        fun start() {
            timer = Executors.newSingleThreadScheduledExecutor { Thread(it, "fake-camera").apply { isDaemon = true } }.also {
                it.scheduleAtFixedRate({ encoder?.emit() }, 0, 33, TimeUnit.MILLISECONDS)
            }
        }

        fun stop() {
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

        val video: MutableList<VideoState> = Collections.synchronizedList(ArrayList())
        val formats: MutableList<Triple<Int, Int, Int>> = Collections.synchronizedList(ArrayList())

        override fun onRemoteVideo(state: VideoState) {
            video += state
        }

        override fun onRemoteVideoFormat(width: Int, height: Int, rotation: Int) {
            formats += Triple(width, height, rotation)
        }
    }

    private class Side(val connection: CallConnection, val loop: ExecutorLoop, val events: Events, val audio: FakeAudio, val video: FakeVideo) {
        /** the messages this side's signaling told the peer, read back as the peer reads them */
        val told: MutableList<SignalingMessage> = Collections.synchronizedList(ArrayList())
    }

    private fun call(p2pAllowed: Boolean, natted: Boolean = false, videoFromTheStart: Set<String> = emptySet(), block: (Side, Side, FakeTurnServer, FakeInternet) -> Unit) {
        val network = loop("network")
        val internet = FakeInternet(network, latencyMs = 15)
        val serverHost = internet.Host(listOf(ip("203.0.113.5")))
        val turn = FakeTurnServer(internet, serverHost, 3478, "user", "secret")
        val servers = listOf(RtcServer("203.0.113.5", 3478, turn = false), RtcServer("203.0.113.5", 3478, turn = true, username = "user", password = "secret"))
        val key = ByteArray(256) { (it * 13 + 5).toByte() }
        fun side(name: String, outgoing: Boolean, host: FakeInternet.Host): Side {
            val events = Events()
            val audio = FakeAudio()
            val video = FakeVideo().also { it.start() }
            val loop = loop(name)
            val connection = CallConnection(KtCallConfig(key, outgoing, servers, p2pAllowed, null), events, loop, host, audio, MarkerCodecs(), video)
            if (name in videoFromTheStart) connection.setVideo(true)
            return Side(connection, loop, events, audio, video)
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
            listOf(caller, callee).forEach { side ->
                side.video.stop()
                side.loop.post { side.connection.stop() }
            }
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

    private fun assertSeesTheOther(side: Side, frames: Int = 20) {
        val before = side.video.decoded.size
        assertTrue("video comes through", waitFor(10) { side.video.decoded.size - before > frames })
        val seen = synchronized(side.video.decoded) { side.video.decoded.drop(before) }
        val steps = seen.zipWithNext().count { (a, b) -> b == a % 250 + 1 }
        assertTrue("in order: ${seen.take(40)}", steps >= seen.size * 8 / 10)
    }

    private fun bothEstablished(caller: Side, callee: Side) = waitFor(15) {
        caller.events.states.lastOrNull() == KtCall.State.Established && callee.events.states.lastOrNull() == KtCall.State.Established
    }

    @Test
    fun aVoiceCallTurnsToVideoBothWaysAndBack() = call(p2pAllowed = true) { caller, callee, _, _ ->
        assertTrue("both established", bothEstablished(caller, callee))
        Thread.sleep(500)
        assertEquals(null, caller.video.encoder)
        // the caller's camera: a re-offer with a video section, which the callee takes to receive
        caller.on { caller.connection.setVideo(true) }
        assertTrue(waitFor(5) { callee.events.video.lastOrNull() == VideoState.Active })
        assertSeesTheOther(callee)
        assertEquals(listOf(VideoCodec.H264), caller.video.codecs)
        assertEquals(Triple(640, 480, 90), callee.events.formats.last())
        // the callee's camera: its own offer puts it on the same section
        callee.on { callee.connection.setVideo(true) }
        assertSeesTheOther(caller)
        assertSeesTheOther(callee)
        // paused and back: told over the data channel, the frames stop and come again
        caller.on { caller.connection.setVideoPaused(true) }
        assertTrue(waitFor(5) { callee.events.video.lastOrNull() == VideoState.Suspended })
        Thread.sleep(300)
        val paused = callee.video.decoded.size
        Thread.sleep(500)
        assertTrue("nothing while paused", callee.video.decoded.size - paused <= 1)
        caller.on { caller.connection.setVideoPaused(false) }
        assertTrue(waitFor(5) { callee.events.video.lastOrNull() == VideoState.Active })
        assertSeesTheOther(callee)
        // the caller's camera off: its encoder goes, the callee's video still comes
        caller.on { caller.connection.setVideo(false) }
        assertTrue(waitFor(5) { callee.events.video.lastOrNull() == VideoState.Inactive })
        assertTrue(waitFor(5) { caller.video.encoder == null })
        assertSeesTheOther(caller)
        // and on again on the same section
        caller.on { caller.connection.setVideo(true) }
        assertSeesTheOther(callee)
        assertTrue(KtCall.State.Failed !in caller.events.states + callee.events.states)
    }

    @Test
    fun aVideoCallKeepsItsFramesThroughLossByNacks() = call(p2pAllowed = true, videoFromTheStart = setOf("caller", "callee")) { caller, callee, _, internet ->
        assertTrue("both established", bothEstablished(caller, callee))
        assertSeesTheOther(callee)
        assertSeesTheOther(caller)
        val random = java.util.Random(7)
        internet.drop = { _, _, data -> data.size > 500 && random.nextInt(100) < 5 }
        assertSeesTheOther(callee, frames = 60)
        internet.drop = { _, _, _ -> false }
        var log = ""
        val done = java.util.concurrent.CountDownLatch(1)
        caller.on {
            log = caller.connection.stop()
            done.countDown()
        }
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertTrue(log, JSONObject(log).getInt("video_packets_resent") > 0)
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
