package cn.ellerotta.ktcalls

import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.Test

/**
 * the encrypted, acked signaling of library version 10.0.0. the vectors were made outside this code, with python's
 * hashlib and `openssl enc -aes-256-ctr`, from the packet layout and key derivation of tgcalls' EncryptedConnection
 */
class SignalingConnectionTest {
    private val key = ByteArray(256) { ((it * 7 + 3) % 256).toByte() }
    private val candidate = """{"@type":"candidate","mid":"0","mline":0,"sdp":"candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host"}""".toByteArray()

    private class Side(key: ByteArray, outgoing: Boolean, var now: Long = 1_000) {
        val services = ArrayList<Pair<Long, Int>>()
        val connection = SignalingConnection(key, outgoing, { now }) { delay, cause -> services += delay to cause }
    }

    @Test
    fun theCallersFirstMessageIsTheKnownPacket() {
        val caller = Side(key, outgoing = true)
        assertEquals(PACKET, caller.connection.prepare(candidate)!!.hex())
    }

    @Test
    fun theCalleeAcksItWithTheKnownServicePacket() {
        val callee = Side(key, outgoing = false)
        val messages = callee.connection.receive(PACKET.bytes())
        assertEquals(1, messages?.size)
        assertContentEquals(candidate, messages!![0])
        // a message that wants an ack asks for a service packet at once
        assertEquals(listOf(0L to 0), callee.services)
        assertEquals(ACK, callee.connection.service(0)!!.hex())
    }

    @Test
    fun anAckEmptiesTheCallersQueueAndNothingIsResent() {
        val caller = Side(key, outgoing = true)
        caller.connection.prepare(candidate)
        assertEquals(emptyList(), caller.connection.receive(ACK.bytes()))
        caller.now += 10_000
        assertNull(caller.connection.service(SignalingConnection.CAUSE_RESEND))
    }

    @Test
    fun messagesGoBothWaysInOrderAndRepeatsAreDropped() {
        val caller = Side(key, outgoing = true)
        val callee = Side(key, outgoing = false)
        val first = caller.connection.prepare("one".toByteArray())!!
        // the second rides with the first, which is not acked yet
        val second = caller.connection.prepare("two".toByteArray())!!
        assertEquals(listOf("one"), callee.connection.receive(first)!!.map { String(it) })
        assertEquals(listOf("two"), callee.connection.receive(second)!!.map { String(it) })
        assertNull(callee.connection.receive(second))
        val reply = callee.connection.prepare("three".toByteArray())!!
        assertEquals(listOf("three"), caller.connection.receive(reply)!!.map { String(it) })
        // the callee's acks rode along: what is left is the caller's own ack of "three", then nothing
        caller.now += 10_000
        assertEquals(emptyList(), callee.connection.receive(caller.connection.service(SignalingConnection.CAUSE_RESEND)!!))
        assertNull(caller.connection.service(SignalingConnection.CAUSE_RESEND))
    }

    @Test
    fun aLostPacketIsResentAfterThreeSecondsAndTakenOnce() {
        val caller = Side(key, outgoing = true)
        val callee = Side(key, outgoing = false)
        caller.connection.prepare("lost".toByteArray())
        val queued = caller.connection.prepare("next".toByteArray())!!
        // the queued message went with the first one, still unacked: the resend timer runs
        assertTrue(caller.services.any { it == 5_000L to SignalingConnection.CAUSE_RESEND })
        assertEquals(listOf("lost", "next"), callee.connection.receive(queued)!!.map { String(it) })
        caller.now += 1_000
        // too early: the service packet carries nothing new, and the callee finds nothing new in it
        val early = caller.connection.service(SignalingConnection.CAUSE_RESEND)!!
        assertEquals(emptyList(), callee.connection.receive(early))
        caller.now += 3_000
        val resent = caller.connection.service(SignalingConnection.CAUSE_RESEND)!!
        assertEquals(emptyList(), callee.connection.receive(resent))
        val acks = callee.connection.service(0)!!
        assertEquals(emptyList(), caller.connection.receive(acks))
        caller.now += 10_000
        assertNull(caller.connection.service(SignalingConnection.CAUSE_RESEND))
    }

    @Test
    fun anotherKeyOrADamagedPacketIsRefused() {
        val caller = Side(key, outgoing = true)
        val packet = caller.connection.prepare(candidate)!!
        val other = Side(ByteArray(256) { 1 }, outgoing = false)
        assertNull(other.connection.receive(packet))
        val damaged = packet.copyOf().also { it[30] = (it[30].toInt() xor 1).toByte() }
        assertNull(Side(key, outgoing = false).connection.receive(damaged))
        // a packet decrypted with the sender's own direction does not check either
        assertNull(Side(key, outgoing = true).connection.receive(packet))
    }

    @Test
    fun cryptoRoundTripsBothDirections() {
        val plain = ByteArray(100) { it.toByte() }
        val caller = SignalingCrypto(key, outgoing = true)
        val callee = SignalingCrypto(key, outgoing = false)
        assertContentEquals(plain, callee.decrypt(caller.encrypt(plain)))
        assertContentEquals(plain, caller.decrypt(callee.encrypt(plain)))
        assertNotNull(callee.decrypt(PACKET.bytes()))
    }

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

    private fun String.bytes() = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object {
        const val PACKET = "5f265d733512b042e8ce49d9c9e1a8f9757e6c4ef4977fcfd2523327255ab342e1d7f0571df0a92aa9c6776d764e442babeddd48b4c85ccb1e709eec5deaa47fd49764c8892791f8ac6fe5270ed4a6067183cb7d304e25f7e98de27becc9d4e35d5a7831c0b9fcb1172f41606ec356601970192a784ec1acca3895570be60284"
        const val ACK = "f8d445f13dd7743c081009106d382c6555b191bed75dbfcad7b8"
    }
}
