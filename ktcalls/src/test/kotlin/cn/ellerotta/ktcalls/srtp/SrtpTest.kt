package cn.ellerotta.ktcalls.srtp

import cn.ellerotta.ktcalls.hex
import cn.ellerotta.ktcalls.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class SrtpTest {
    // rfc 3711 b.3
    private val masterKey = hex("E1F97A0D3E018BE0D64FA32C06DE4139")
    private val masterSalt = hex("0EC675AD498AFEEBB6960B3AABE6")

    @Test
    fun keyDerivationMatchesRfc3711() {
        assertEquals("c61e7a93744f39ee10734afe3ff7a087", SrtpContext.derive(masterKey, masterSalt, 0, 16).toHex())
        assertEquals("30cbbc08863d8c85d49db34a9ae1", SrtpContext.derive(masterKey, masterSalt, 2, 14).toHex())
        assertEquals("cebe321f6ff7716b6fd4ab49af256a156d38baa48f0a0acf3c34e2359e6cdbce", SrtpContext.derive(masterKey, masterSalt, 1, 32).toHex())
    }

    @Test
    fun aesCmKeystreamMatchesRfc3711() {
        // rfc 3711 b.2: an empty-header packet of ssrc 0, seq 0 encrypts zeros into the keystream
        val keys = SrtpKeys(hex("2B7E151628AED2A6ABF7158809CF4F3C"), hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"), ByteArray(20))
        val context = SrtpContext(SrtpProfile.AES_CM_128_HMAC_SHA1_80, keys, keys)
        val packet = hex("800000000000000000000000") + ByteArray(48)
        val keystream = context.protectRtp(packet)!!.copyOfRange(12, 60).toHex()
        assertEquals("e03ead0935c95e80e166b16dd92b4eb4d23513162b02d0f72a43a2fe4a5f97ab41e95b3bb0a2e8dd477901e4fca894c0", keystream)
    }

    @Test
    fun aesCmHmacPacketMatchesTheReference() {
        // made with openssl aes-128-ctr and python's hmac from the rfc 3711 b.3 keys (libsrtp's own vector)
        val sender = SrtpContext.fromMaster(SrtpProfile.AES_CM_128_HMAC_SHA1_80, masterKey, masterSalt)
        val plain = hex("800f1234decafbadcafebabe") + ByteArray(16) { 0xab.toByte() }
        val sealed = sender.protectRtp(plain)!!
        assertEquals("800f1234decafbadcafebabe4e55dc4ce79978d88ca4d215949d2402b78d6acc99ea179b8dbb", sealed.toHex())
        val receiver = SrtpContext.fromMaster(SrtpProfile.AES_CM_128_HMAC_SHA1_80, masterKey, masterSalt)
        assertArrayEquals(plain, receiver.unprotectRtp(sealed))
        assertNull("a replay is dropped", receiver.unprotectRtp(sealed))
    }

    @Test
    fun aesCmHmacRtcpMatchesTheReference() {
        val sender = SrtpContext.fromMaster(SrtpProfile.AES_CM_128_HMAC_SHA1_80, masterKey, masterSalt)
        val rtcp = hex("81c90007cafebabe" + "deadbeef".repeat(6))
        val sealed = sender.protectRtcp(rtcp)!!
        assertEquals("81c90007cafebabe042e161f9181acf9cbfe85058c71b0eca0e9adc51fb993c8800000017f06e14960c45c426401", sealed.toHex())
        val receiver = SrtpContext.fromMaster(SrtpProfile.AES_CM_128_HMAC_SHA1_80, masterKey, masterSalt)
        assertArrayEquals(rtcp, receiver.unprotectRtcp(sealed))
        assertNull(receiver.unprotectRtcp(sealed))
    }

    @Test
    fun gcmRtpMatchesRfc7714() {
        val keys = SrtpKeys(hex("000102030405060708090a0b0c0d0e0f"), hex("517569642070726f2071756f"), ByteArray(0))
        val sender = SrtpContext(SrtpProfile.AEAD_AES_128_GCM, keys, keys)
        val plain = hex("8040f17b8041f8d35501a0b247616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573")
        val sealed = sender.protectRtp(plain)!!
        val expected = "8040f17b8041f8d35501a0b2f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833899d7f27beb16a9152cf765ee4390cce"
        assertEquals(expected, sealed.toHex())
        val receiver = SrtpContext(SrtpProfile.AEAD_AES_128_GCM, keys, keys)
        assertArrayEquals(plain, receiver.unprotectRtp(sealed))
        val damaged = sealed.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        assertNull(SrtpContext(SrtpProfile.AEAD_AES_128_GCM, keys, keys).unprotectRtp(damaged))
    }

    @Test
    fun gcmRtcpMatchesRfc7714() {
        val keys = SrtpKeys(hex("000102030405060708090a0b0c0d0e0f"), hex("517569642070726f2071756f"), ByteArray(0))
        val sealed = hex(
            "81c8000d4d61727363e94885dcdab67ca727d7662f6b7e997ff5c0f76c06f32dc676a5f1730d6fda4ce09b4686303ded0bb9275bc84aa45896cf4d2fc5abf87245d9eade800005d4",
        )
        val receiver = SrtpContext(SrtpProfile.AEAD_AES_128_GCM, keys, keys)
        assertEquals("81c8000d4d6172734e5450314e54503252545020" + "0000042a0000e9304c756e61" + "deadbeef".repeat(5), receiver.unprotectRtcp(sealed)!!.toHex())
    }

    @Test
    fun keyingMaterialSplitsBetweenClientAndServer() {
        for (profile in SrtpProfile.entries) {
            val material = ByteArray(profile.keyingMaterialLength) { it.toByte() }
            val (clientSend, clientReceive) = SrtpContext.fromKeyingMaterial(profile, material, dtlsClient = true)
            val (serverSend, serverReceive) = SrtpContext.fromKeyingMaterial(profile, material, dtlsClient = false)
            val rtp = hex("80e00001000000641234567801020304050607")
            assertArrayEquals(rtp, serverReceive.unprotectRtp(clientSend.protectRtp(rtp)!!))
            assertArrayEquals(rtp, clientReceive.unprotectRtp(serverSend.protectRtp(rtp)!!))
            val rtcp = hex("80c80006123456780000000100000002000000030000000400000005")
            assertArrayEquals(rtcp, serverReceive.unprotectRtcp(clientSend.protectRtcp(rtcp)!!))
            val next = rtp.copyOf().also { it[3] = 2 }
            assertNull("the other direction's keys fail", clientReceive.unprotectRtp(clientSend.protectRtp(next)!!))
        }
    }

    @Test
    fun audioAndVideoPacketsRoundTripAndDamagedTagsAreRefused() {
        for (profile in SrtpProfile.entries) {
            val material = ByteArray(profile.keyingMaterialLength) { (it * 13).toByte() }
            val (send, _) = SrtpContext.fromKeyingMaterial(profile, material, dtlsClient = true)
            val (_, receive) = SrtpContext.fromKeyingMaterial(profile, material, dtlsClient = false)
            for (seq in 0 until 200) {
                val size = if (seq % 2 == 0) 160 else 1100
                val rtp = hex("806f") + byteArrayOf((seq shr 8).toByte(), seq.toByte()) + hex("0000000112345678") + ByteArray(size) { (it * 3 + seq).toByte() }
                val sealed = send.protectRtp(rtp)!!
                assertEquals(rtp.size + profile.tagLength, sealed.size)
                val damaged = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 0x80).toByte() }
                assertNull("$profile $seq: a damaged tag", receive.unprotectRtp(damaged))
                assertArrayEquals("$profile $seq", rtp, receive.unprotectRtp(sealed))
                assertNull("$profile $seq: a replay", receive.unprotectRtp(sealed))
            }
            send.close()
            receive.close()
        }
    }

    @Test
    fun aClosedContextRefusesPackets() {
        val context = SrtpContext.fromMaster(SrtpProfile.AEAD_AES_128_GCM, masterKey, masterSalt.copyOf(12))
        val rtp = hex("80e00001000000641234567801020304050607")
        assertNotNull(context.protectRtp(rtp))
        context.close()
        context.close()
        assertNull(context.protectRtp(rtp))
        assertNull(context.unprotectRtcp(ByteArray(40)))
    }

    @Test
    fun sequenceWrapAndReorderStayInStep() {
        val material = ByteArray(SrtpProfile.AES_CM_128_HMAC_SHA1_80.keyingMaterialLength) { (it * 7).toByte() }
        val (send, _) = SrtpContext.fromKeyingMaterial(SrtpProfile.AES_CM_128_HMAC_SHA1_80, material, true)
        val (_, receive) = SrtpContext.fromKeyingMaterial(SrtpProfile.AES_CM_128_HMAC_SHA1_80, material, false)
        fun packet(seq: Int) = hex("8060") + byteArrayOf((seq shr 8).toByte(), seq.toByte()) + hex("00000000abcdef01") + byteArrayOf(seq.toByte())
        val sealed = (0xfff0..0x1000f).map { packet(it and 0xffff) to send.protectRtp(packet(it and 0xffff))!! }
        // across the wrap, two swapped around it
        val order = sealed.indices.toMutableList().also { val a = it.indexOf(15); it[15] = 16; it[16] = a }
        for (i in order) assertNotNull("packet $i", receive.unprotectRtp(sealed[i].second))
        assertNull("an old one is a replay", receive.unprotectRtp(sealed[20].second))
    }
}
