package cn.ellerotta.ktcalls.dtls

import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class DtlsTransportTest {
    private class End(val name: String) : DtlsTransport.Listener {
        val connected = CountDownLatch(1)
        val failed = CountDownLatch(1)
        var profile: SrtpProfile? = null
        var material: ByteArray? = null
        var failure: String? = null
        val data = LinkedBlockingQueue<ByteArray>()

        override fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray) {
            this.profile = profile
            material = keyingMaterial
            connected.countDown()
        }

        override fun onData(data: ByteArray) {
            this.data.offer(data)
        }

        override fun onFailed(reason: String) {
            failure = reason
            failed.countDown()
        }
    }

    private val clientCertificate = DtlsCertificate.generate()
    private val serverCertificate = DtlsCertificate.generate()

    // the two ends wired to each other; [lose] drops the record with that number (counted both ways together),
    // [clientToServer] rewrites or drops (null) what the client sends
    private fun pair(
        clientExpects: String = serverCertificate.fingerprint,
        serverExpects: String = clientCertificate.fingerprint,
        clientProfiles: List<SrtpProfile> = SrtpProfile.entries.reversed(),
        serverProfiles: List<SrtpProfile> = SrtpProfile.entries.reversed(),
        lose: Set<Int> = emptySet(),
        clientToServer: (ByteArray) -> ByteArray? = { it },
    ): Triple<End, End, Pair<DtlsTransport, DtlsTransport>> {
        val clientEnd = End("client")
        val serverEnd = End("server")
        val count = AtomicInteger()
        lateinit var client: DtlsTransport
        lateinit var server: DtlsTransport
        client = DtlsTransport(true, clientCertificate, { clientExpects }, { if (count.getAndIncrement() !in lose) clientToServer(it)?.let(server::receive) }, clientEnd, clientProfiles)
        server = DtlsTransport(false, serverCertificate, { serverExpects }, { if (count.getAndIncrement() !in lose) client.receive(it) }, serverEnd, serverProfiles)
        server.start()
        client.start()
        return Triple(clientEnd, serverEnd, client to server)
    }

    @Test
    fun bothEndsExportTheSameKeysAndSrtpFlows() {
        val (clientEnd, serverEnd, transports) = pair()
        assertTrue(clientEnd.connected.await(20, TimeUnit.SECONDS))
        assertTrue(serverEnd.connected.await(20, TimeUnit.SECONDS))
        assertEquals(SrtpProfile.AEAD_AES_128_GCM, clientEnd.profile)
        assertEquals(SrtpProfile.AEAD_AES_128_GCM, serverEnd.profile)
        assertEquals(56, clientEnd.material!!.size)
        assertArrayEquals(clientEnd.material, serverEnd.material)
        // srtp keyed from each side's export reads the other's
        val (clientSend, _) = SrtpContext.fromKeyingMaterial(clientEnd.profile!!, clientEnd.material!!, dtlsClient = true)
        val (_, serverReceive) = SrtpContext.fromKeyingMaterial(serverEnd.profile!!, serverEnd.material!!, dtlsClient = false)
        val rtp = byteArrayOf(0x80.toByte(), 111, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 1, 2, 3)
        assertArrayEquals(rtp, serverReceive.unprotectRtp(clientSend.protectRtp(rtp)!!))
        // application data both ways
        transports.first.sendData("to server".toByteArray())
        transports.second.sendData("to client".toByteArray())
        assertEquals("to server", String(serverEnd.data.poll(5, TimeUnit.SECONDS)!!))
        assertEquals("to client", String(clientEnd.data.poll(5, TimeUnit.SECONDS)!!))
        transports.first.close()
        transports.second.close()
    }

    @Test
    fun aesCmIsTakenWhenTheClientOffersOnlyIt() {
        val (clientEnd, serverEnd, transports) = pair(clientProfiles = listOf(SrtpProfile.AES_CM_128_HMAC_SHA1_80))
        assertTrue(clientEnd.connected.await(20, TimeUnit.SECONDS))
        assertTrue(serverEnd.connected.await(20, TimeUnit.SECONDS))
        assertEquals(SrtpProfile.AES_CM_128_HMAC_SHA1_80, clientEnd.profile)
        assertEquals(60, serverEnd.material!!.size)
        assertArrayEquals(clientEnd.material, serverEnd.material)
        transports.first.close()
        transports.second.close()
    }

    @Test
    fun lostRecordsAreSentAgain() {
        // the first client hello and the server's first flight are lost
        val (clientEnd, serverEnd, transports) = pair(lose = setOf(0, 2))
        assertTrue(clientEnd.connected.await(30, TimeUnit.SECONDS))
        assertTrue(serverEnd.connected.await(30, TimeUnit.SECONDS))
        assertArrayEquals(clientEnd.material, serverEnd.material)
        transports.first.close()
        transports.second.close()
    }

    @Test
    fun aCertificateThatIsNotTheSignalledOneFails() {
        val other = DtlsCertificate.generate().fingerprint
        val (clientEnd, _, transports) = pair(clientExpects = other)
        assertTrue(clientEnd.failed.await(20, TimeUnit.SECONDS))
        assertNotNull(clientEnd.failure)
        assertEquals(1L, clientEnd.connected.count)
        transports.first.close()
        transports.second.close()
        val (_, serverEnd, more) = pair(serverExpects = other)
        assertTrue(serverEnd.failed.await(20, TimeUnit.SECONDS))
        assertEquals(1L, serverEnd.connected.count)
        more.first.close()
        more.second.close()
    }

    /**
     * the client's plaintext flight with its Certificate handshake message left out ([omit]: the messages after it
     * renumbered, as a client that never sent one) or emptied (a certificate message of no certificates)
     */
    private fun withoutClientCertificate(omit: Boolean): (ByteArray) -> ByteArray? {
        var certificateSeq = -1
        return { datagram ->
            val out = java.io.ByteArrayOutputStream()
            var i = 0
            while (i + 13 <= datagram.size) {
                val length = u16(datagram, i + 11)
                val record = datagram.copyOfRange(i, i + 13 + length)
                i += 13 + length
                // a handshake record of epoch 0
                if (record[0].toInt() != 22 || u16(record, 3) != 0) {
                    out.write(record)
                    continue
                }
                val messages = java.io.ByteArrayOutputStream()
                var j = 13
                while (j + 12 <= record.size) {
                    val type = record[j].toInt() and 0xff
                    val seq = u16(record, j + 4)
                    val fragment = (record[j + 9].toInt() and 0xff shl 16) or u16(record, j + 10)
                    val message = record.copyOfRange(j, j + 12 + fragment)
                    j += 12 + fragment
                    when {
                        type == 11 -> {
                            certificateSeq = seq
                            // an empty certificate list: its 3 byte length, in a message of 3 bytes in one fragment
                            if (!omit) messages.write(byteArrayOf(11, 0, 0, 3) + message.copyOfRange(4, 6) + byteArrayOf(0, 0, 0, 0, 0, 3, 0, 0, 0))
                        }
                        omit && certificateSeq >= 0 && seq > certificateSeq -> {
                            message[4] = (seq - 1 shr 8).toByte()
                            message[5] = (seq - 1).toByte()
                            messages.write(message)
                        }
                        else -> messages.write(message)
                    }
                }
                val body = messages.toByteArray()
                if (body.isEmpty()) continue
                record[11] = (body.size shr 8).toByte()
                record[12] = body.size.toByte()
                out.write(record.copyOfRange(0, 13) + body)
            }
            out.toByteArray().takeIf { it.isNotEmpty() }
        }
    }

    private fun u16(bytes: ByteArray, at: Int) = (bytes[at].toInt() and 0xff shl 8) or (bytes[at + 1].toInt() and 0xff)

    @Test
    fun aClientThatLeavesOutItsCertificateGetsNoKeys() {
        val (_, serverEnd, transports) = pair(clientToServer = withoutClientCertificate(omit = true))
        assertTrue(serverEnd.failed.await(20, TimeUnit.SECONDS))
        // bctls refuses dtls 1.2 without the message (rfc 5246 7.4.6) before our check is reached
        assertEquals("dtls alert unexpected_message", serverEnd.failure)
        assertEquals(1L, serverEnd.connected.count)
        assertNull(serverEnd.material)
        transports.first.close()
        transports.second.close()
    }

    @Test
    fun aClientWithAnEmptyCertificateGetsNoKeys() {
        val (_, serverEnd, transports) = pair(clientToServer = withoutClientCertificate(omit = false))
        assertTrue(serverEnd.failed.await(20, TimeUnit.SECONDS))
        assertEquals("dtls alert bad_certificate", serverEnd.failure)
        assertEquals(1L, serverEnd.connected.count)
        assertNull(serverEnd.material)
        transports.first.close()
        transports.second.close()
    }

    @Test
    fun theFingerprintIsTheCertificatesSha256() {
        val certificate = DtlsCertificate.generate()
        assertTrue(certificate.fingerprint.matches(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}")))
        assertEquals(certificate.fingerprint, DtlsCertificate.fingerprintOf(certificate.der))
        val parsed = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(certificate.der.inputStream()) as java.security.cert.X509Certificate
        parsed.verify(parsed.publicKey)
        assertEquals("EC", parsed.publicKey.algorithm)
        assertEquals("SHA256withECDSA", parsed.sigAlgName)
    }
}
