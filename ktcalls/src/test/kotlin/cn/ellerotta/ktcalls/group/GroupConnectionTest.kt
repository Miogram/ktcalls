package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.net.ExecutorLoop
import cn.ellerotta.ktcalls.net.FakeInternet
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.ip
import cn.ellerotta.ktcalls.rtp.AudioLevel
import cn.ellerotta.ktcalls.rtp.RtcpPacket
import cn.ellerotta.ktcalls.video.VideoOrientation
import cn.ellerotta.ktcalls.video.Vp8Payload
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** a member of a group call against a fake sfu over a fake udp internet, in real time */
class GroupConnectionTest {
    private val executors = ArrayList<ScheduledExecutorService>()

    private fun loop(name: String): ExecutorLoop {
        val executor = Executors.newSingleThreadScheduledExecutor { Thread(it, name).apply { isDaemon = true } }
        executors += executor
        val start = System.nanoTime()
        return ExecutorLoop(executor) { (System.nanoTime() - start) / 1_000_000 }
    }

    @After
    fun stopAll() = executors.forEach { it.shutdownNow() }

    private class Events : GroupCall.Listener {
        val states: MutableList<GroupCall.State> = Collections.synchronizedList(ArrayList())
        val levels: MutableList<List<GroupCall.Level>> = Collections.synchronizedList(ArrayList())
        val unknown: MutableList<Long> = Collections.synchronizedList(ArrayList())
        val steps: MutableList<GroupCall.Step> = Collections.synchronizedList(ArrayList())
        val formats: MutableList<String> = Collections.synchronizedList(ArrayList())

        override fun onStateChanged(state: GroupCall.State) {
            states += state
        }

        override fun onLevels(levels: List<GroupCall.Level>) {
            this.levels += levels
        }

        override fun onUnknownSource(ssrc: Long) {
            unknown += ssrc
        }

        override fun onStep(step: GroupCall.Step) {
            steps += step
        }

        override fun onVideoFormat(endpoint: String, width: Int, height: Int, rotation: Int) {
            formats += "$endpoint $width×$height $rotation°"
        }
    }

    private class Member(
        val connection: GroupConnection,
        val loop: ExecutorLoop,
        val events: Events,
        val audio: FakeAudio,
        val codecs: MarkerCodecs,
        val video: FakeGroupVideo,
        val host: FakeInternet.Host,
        val sfu: FakeSfu,
    ) {
        fun on(block: () -> Unit) = loop.post(block)
        val connected get() = events.states.lastOrNull() == GroupCall.State.Connected
    }

    private fun join(wrongFingerprint: Boolean = false, presentation: Boolean = false, block: (Member) -> Unit) {
        val internet = FakeInternet(loop("network"), latencyMs = 15)
        val host = internet.Host(listOf(ip("198.51.100.1")))
        val events = Events()
        val audio = FakeAudio()
        val codecs = MarkerCodecs()
        val video = FakeGroupVideo()
        val loop = loop("group")
        val connection = GroupConnection(events, loop, host, audio.takeUnless { presentation }, codecs, video)
        val sfu = FakeSfu(internet, loop("sfu"), connection.joinPayload)
        val params = if (wrongFingerprint) sfu.answer("AA:" + "00:".repeat(30) + "BB") else sfu.answer()
        val answer = GroupJoinPayload.parse(params) as GroupAnswer.Rtc
        loop.post { connection.connect(answer) }
        try {
            block(Member(connection, loop, events, audio, codecs, video, host, sfu))
        } finally {
            loop.post { connection.stop() }
            sfu.stop()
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

    private fun Member.played(value: Int) = synchronized(audio.played) { audio.played.count { it == value } }

    private fun Member.level(ssrc: Long) = synchronized(events.levels) { events.levels.lastOrNull { list -> list.any { it.ssrc == ssrc } } }?.first { it.ssrc == ssrc }

    @Test
    fun aMemberHearsTheMixAndSpeaksWhenUnmuted() = join { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        assertEquals(GroupCall.State.Connecting, member.events.states.first())
        assertTrue("the sfu has its keys too", waitFor(2) { member.sfu.secured })
        member.on { member.connection.setSources(mapOf(LOUD to 1f, QUIET to 2f)) }
        member.sfu.speak(LOUD, 1000, AudioLevel(10, voice = true))
        member.sfu.speak(QUIET, 300, AudioLevel(90, voice = false))
        // both at once: 1000 + 2 × 300
        assertTrue("mixed", waitFor(5) { member.played(1600) > 20 })
        assertTrue("levels", waitFor(2) { member.level(LOUD) != null && member.level(QUIET) != null })
        val loud = member.level(LOUD)!!
        val quiet = member.level(QUIET)!!
        assertEquals(1f - 10f / 127, loud.level, 0.001f)
        assertEquals(1f - 90f / 127, quiet.level, 0.001f)
        assertTrue(loud.voice && !quiet.voice)
        assertTrue("own level under 0", member.level(0) != null)
        assertTrue("known sources", member.events.unknown.isEmpty())

        // muted from the start: nothing went out
        assertEquals(0, member.sfu.received.size)
        member.on { member.connection.setMuted(false) }
        assertTrue("sending", waitFor(3) { member.sfu.received.size > 10 })
        val sent = synchronized(member.sfu.received) { member.sfu.received.toList() }
        assertTrue(sent.all { (it.ssrc.toLong() and 0xffffffffL) == member.connection.ssrc && it.payloadType == 111 })
        // 8000 in every sample is -12 dbov, voice
        assertTrue(sent.all { AudioLevel.of(it) == AudioLevel(12, voice = true) && markerOf(it.payload) == 8000 })
        assertTrue("sequence goes up by one", sent.zipWithNext().all { (a, b) -> b.sequence == (a.sequence + 1) and 0xffff })
        val own = member.level(0)!!
        assertTrue(own.voice && own.level > 0.8f)

        member.on { member.connection.setMuted(true) }
        Thread.sleep(300)
        val whenMuted = member.sfu.received.size
        Thread.sleep(500)
        assertEquals("nothing while muted", whenMuted, member.sfu.received.size)
        member.on { member.connection.setMuted(false) }
        assertTrue("sending again", waitFor(3) { member.sfu.received.size > whenMuted + 10 })

        member.sfu.speak(STRANGER, 50, AudioLevel(100, voice = false))
        assertTrue("unknown reported", waitFor(3) { member.events.unknown.isNotEmpty() })
        Thread.sleep(500)
        assertEquals(listOf(STRANGER), member.events.unknown.toList())
    }

    @Test
    fun stopFreesEverything() = join { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        member.sfu.speak(LOUD, 1000, AudioLevel(10, voice = true))
        member.on { member.connection.setMuted(false) }
        assertTrue("heard", waitFor(5) { member.played(1000) > 5 })
        val done = CountDownLatch(1)
        member.on {
            member.connection.stop()
            done.countDown()
        }
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertTrue("sockets closed", member.host.opened.isNotEmpty() && member.host.opened.all { it.closed })
        assertTrue("audio stopped", member.audio.stopped)
        assertEquals(1, member.codecs.encoders.get())
        assertEquals(1, member.codecs.encodersReleased.get())
        assertTrue(member.codecs.decoders.get() >= 1)
        assertEquals(member.codecs.decoders.get(), member.codecs.decodersReleased.get())
        Thread.sleep(200)
        val levels = member.events.levels.size
        val states = member.events.states.size
        Thread.sleep(400)
        assertEquals("no levels after stop", levels, member.events.levels.size)
        assertEquals(states, member.events.states.size)
    }

    @Test
    fun theStepsOfAJoinAreToldOnceEachInOrder() = join { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        member.sfu.speak(LOUD, 1000, AudioLevel(10, voice = true))
        assertTrue("heard", waitFor(5) { member.played(1000) > 5 })
        Thread.sleep(200)
        val steps = synchronized(member.events.steps) { member.events.steps.toList() }
        assertEquals(listOf(GroupCall.Step.IceConnected, GroupCall.Step.Secured, GroupCall.Step.AudioStarted, GroupCall.Step.FirstAudio), steps)
    }

    @Test
    fun aParticipantsVideoIsAskedForOverTheDataChannelAndDecodedWithItsLossResent() = join { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        val channel = GroupVideoChannel(
            "e1",
            listOf(SsrcGroup(SsrcGroup.SIMULCAST, listOf(CAMERA, CAMERA_MID, CAMERA_HIGH)), SsrcGroup(SsrcGroup.RETRANSMISSION, listOf(CAMERA, CAMERA_RTX))),
            VideoQuality.Medium,
        )
        member.on { member.connection.setVideoChannels(listOf(channel)) }
        assertTrue("asked for", waitFor(5) { member.sfu.messages.isNotEmpty() })
        assertEquals(
            "{\"colibriClass\": \"ReceiverVideoConstraints\", \"constraints\": {\"e1\": {\"maxHeight\": 360}}, \"defaultConstraints\": {\"maxHeight\": 0}, \"onStageEndpoints\": []}",
            member.sfu.messages.last(),
        )

        // the last packet of the third frame comes only on the retransmission ssrc, once nacked
        member.sfu.show(CAMERA, CAMERA_RTX, frames = 30, rotation = 90, withheld = 8)
        assertTrue("every frame", waitFor(5) { member.video.decoded("e1").size == 30 })
        assertEquals((1..30).toList(), member.video.decoded("e1"))
        assertTrue("nacked", member.sfu.feedback.any { it is RtcpPacket.Nack && it.media == CAMERA.toInt() && 8 in it.sequences })
        assertEquals(listOf("e1 320×180 90°"), member.events.formats.toList())
        assertEquals("its audio is not mixed", 0, member.events.unknown.size)

        member.on { member.connection.setVideoChannels(listOf(channel.copy(quality = VideoQuality.Full))) }
        assertTrue("on stage", waitFor(5) { member.sfu.messages.last().endsWith("\"onStageEndpoints\": [\"e1\"]}") })
        assertTrue(member.sfu.messages.last().contains("{\"e1\": {\"maxHeight\": 720}}"))

        member.on { member.connection.setVideoChannels(emptyList()) }
        assertTrue("no more", waitFor(5) { member.sfu.messages.last().contains("\"constraints\": {}") })
        assertEquals(1, member.video.decoders.get())
        assertEquals(1, member.video.decodersReleased.get())
    }

    @Test
    fun ourCameraGoesOutOnItsSsrcInVp8WithKeyFramesAndResendsAsked() = join { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        val joined = JSONObject(member.connection.joinPayload).getJSONArray("ssrc-groups").getJSONObject(0)
        assertEquals("FID", joined.getString("semantics"))
        assertEquals(member.connection.videoSsrc.toInt(), joined.getJSONArray("sources").getInt(0))
        member.on { member.connection.setVideoSending(true) }
        val video = member.connection.videoSsrc.toInt()
        fun ours() = synchronized(member.sfu.received) { member.sfu.received.filter { it.ssrc == video } }
        assertTrue("sending", waitFor(5) { ours().count { it.marker } >= 10 })
        assertTrue(ours().all { it.payloadType == 100 })
        // each frame's last packet carries its turn in the sfu's orientation extension
        assertTrue(ours().filter { it.marker }.all { it.extension(13)?.data?.let(VideoOrientation::decode) == 270 })
        assertTrue("a vp8 key frame first", Vp8Payload().startsKeyFrame(ours().first().payload))

        val asked = member.video.keyFramesAsked.get()
        member.sfu.tell(RtcpPacket.pli(1, video))
        assertTrue("key frame asked", waitFor(3) { member.video.keyFramesAsked.get() == asked + 1 })

        // one of the last frames, still in the sender's second of history
        val resent = ours().let { it[it.size - 10] }.sequence
        fun arrived() = synchronized(member.sfu.arrivals) { member.sfu.arrivals.count { it == video to resent } }
        assertEquals(1, arrived())
        member.sfu.tell(RtcpPacket.nack(1, video, listOf(resent)))
        assertTrue("resent", waitFor(3) { arrived() == 2 })

        member.on { member.connection.setVideoSending(false) }
        assertTrue("encoder freed", waitFor(3) { member.video.encodersReleased.get() == 1 })
        Thread.sleep(200)
        val stopped = ours().size
        Thread.sleep(300)
        assertEquals("nothing after", stopped, ours().size)
        assertEquals(1, member.video.encoders.get())
    }

    @Test
    fun aSharedScreenSendsVideoAloneWithoutTheMicrophone() = join(presentation = true) { member ->
        assertTrue("connected", waitFor(10) { member.connected })
        member.on { member.connection.setVideoSending(true) }
        val video = member.connection.videoSsrc.toInt()
        assertTrue("sending", waitFor(5) { synchronized(member.sfu.received) { member.sfu.received.count { it.ssrc == video } } > 10 })
        assertTrue("no audio", synchronized(member.sfu.received) { member.sfu.received.none { it.payloadType == GroupConnection.OPUS_PAYLOAD_TYPE } })
        assertTrue("the microphone never started", member.audio.played.isEmpty())
        assertEquals(0, member.codecs.encoders.get())
    }

    @Test
    fun aWrongFingerprintFails() = join(wrongFingerprint = true) { member ->
        assertTrue("failed", waitFor(10) { member.events.states.lastOrNull() == GroupCall.State.Failed })
        assertTrue(GroupCall.State.Connected !in member.events.states)
    }

    private companion object {
        const val LOUD = 3_000_000_001L
        const val QUIET = 2_222L
        const val STRANGER = 3_333L
        const val CAMERA = 4_000_000_001L
        const val CAMERA_MID = 4_000_000_002L
        const val CAMERA_HIGH = 4_000_000_003L
        const val CAMERA_RTX = 4_000_000_004L
    }
}
