package cn.ellerotta.ktcalls.stun

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.toHex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress

class StunTest {
    // rfc 5769
    private val password = "VOkJxbRl1RmTxUk/WvJxBt".toByteArray()
    private val request = hex(
        "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74" +
            "002400046e0001ff80290008932ff9b151263b36000600096576746a3a6836765920202000080014" +
            "9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf",
    )
    private val responseV4 = hex(
        "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643" +
            "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96",
    )
    private val responseV6 = hex(
        "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9" +
            "00080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c",
    )
    private val longTerm = hex(
        "000100602112a44278ad3433c6ad72c029da412e00060012e3839ee38388e383aae38383e382afe382b90000" +
            "0015001c662f2f3439396b3935346436" + "4f4c33346f4c394653547679" + "36347341" +
            "0014000b6578616d706c652e6f726700" + "00080014f67024656dd64a3e02b8e0712e85c9a28ca89666",
    )

    @Test
    fun theSampleRequestParsesAndVerifies() {
        val message = StunMessage.parse(request)!!
        assertTrue(message.isRequest)
        assertEquals(StunMessage.BINDING, message.method)
        assertEquals("evtj:h6vY", message.string(StunMessage.USERNAME))
        assertEquals(0x6e0001ff, message.int(StunMessage.PRIORITY))
        assertEquals(0x932ff9b151263b36uL.toLong(), message.long(StunMessage.ICE_CONTROLLED))
        assertTrue(message.verifyIntegrity(password))
        assertFalse(message.verifyIntegrity("wrong".toByteArray()))
        assertTrue(StunMessage.verifyFingerprint(request))
        assertFalse(StunMessage.verifyFingerprint(request.copyOf().also { it[30] = 0 }))
    }

    @Test
    fun theSampleRequestEncodesByteForByte() {
        val message = StunMessage.parse(request)!!
        val again = StunMessage(message.method, message.cls, message.transactionId, message.attributes.filter { it.type != StunMessage.MESSAGE_INTEGRITY && it.type != StunMessage.FINGERPRINT })
        // the sample pads with spaces
        assertEquals(request.toHex(), again.encode(password, fingerprint = true, padding = 0x20).toHex())
    }

    @Test
    fun theSampleResponsesCarryTheirAddresses() {
        val v4 = StunMessage.parse(responseV4)!!
        assertTrue(v4.isSuccess)
        assertEquals(InetSocketAddress(InetAddress.getByName("192.0.2.1"), 32853), v4.xorAddress(StunMessage.XOR_MAPPED_ADDRESS))
        assertTrue(v4.verifyIntegrity(password))
        assertTrue(StunMessage.verifyFingerprint(responseV4))
        val v6 = StunMessage.parse(responseV6)!!
        assertEquals(InetSocketAddress(InetAddress.getByName("2001:db8:1234:5678:11:2233:4455:6677"), 32853), v6.xorAddress(StunMessage.XOR_MAPPED_ADDRESS))
        assertTrue(v6.verifyIntegrity(password))
        assertTrue(StunMessage.verifyFingerprint(responseV6))
        // and encode back the same way
        val back = StunMessage(v4.method, v4.cls, v4.transactionId, listOf(v4.attributes[0], StunAttribute(StunMessage.XOR_MAPPED_ADDRESS, StunMessage.encodeXorAddress(v4.xorAddress(StunMessage.XOR_MAPPED_ADDRESS)!!, v4.transactionId))))
        assertEquals(responseV4.toHex(), back.encode(password, fingerprint = true, padding = 0x20).toHex())
    }

    @Test
    fun theLongTermSampleVerifiesWithItsKey() {
        val message = StunMessage.parse(longTerm)!!
        assertEquals("example.org", message.string(StunMessage.REALM))
        assertEquals("f//499k954d6OL34oL9FSTvy64sA", message.string(StunMessage.NONCE))
        val username = message.string(StunMessage.USERNAME)!!
        assertEquals("\u30DE\u30C8\u30EA\u30C3\u30AF\u30B9", username)
        assertTrue(message.verifyIntegrity(StunMessage.longTermKey(username, "example.org", "TheMatrIX")))
    }

    @Test
    fun typesInterleaveMethodAndClass() {
        assertEquals(0x0001, StunMessage.typeOf(StunMessage.BINDING, StunMessage.REQUEST))
        assertEquals(0x0101, StunMessage.typeOf(StunMessage.BINDING, StunMessage.SUCCESS))
        assertEquals(0x0113, StunMessage.typeOf(StunMessage.ALLOCATE, StunMessage.ERROR))
        assertEquals(0x0016, StunMessage.typeOf(StunMessage.SEND, StunMessage.INDICATION))
        assertEquals(0x0017, StunMessage.typeOf(StunMessage.DATA_INDICATION, StunMessage.INDICATION))
        assertEquals(0x0109, StunMessage.typeOf(StunMessage.CHANNEL_BIND, StunMessage.SUCCESS))
        val parsed = StunMessage.parse(StunMessage(StunMessage.CHANNEL_BIND, StunMessage.ERROR).encode())!!
        assertEquals(StunMessage.CHANNEL_BIND, parsed.method)
        assertTrue(parsed.isError)
    }

    @Test
    fun anErrorCodeReadsBack() {
        val message = StunMessage(StunMessage.BINDING, StunMessage.ERROR, attributes = listOf(StunAttribute(StunMessage.ERROR_CODE, StunMessage.errorCodeValue(487, "Role Conflict"))))
        assertEquals(487, StunMessage.parse(message.encode())!!.errorCode)
    }

    @Test
    fun otherPacketsAreNotStun() {
        assertNull(StunMessage.parse(hex("80e00001000000641234567801020304050607080910111213")))
        assertNull(StunMessage.parse(hex("16fefd0000000000000000")))
        assertFalse(StunMessage.isStun(hex("000100002112a443000000000000000000000000")))
    }
}
