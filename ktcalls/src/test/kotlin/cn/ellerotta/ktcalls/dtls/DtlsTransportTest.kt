package cn.ellerotta.ktcalls.dtls

import cn.ellerotta.ktcalls.srtp.SrtpContext
import cn.ellerotta.ktcalls.srtp.SrtpProfile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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

    // the two ends wired to each other; [lose] drops the record with that number (counted both ways together)
    private fun pair(
        clientExpects: String = serverCertificate.fingerprint,
        serverExpects: String = clientCertificate.fingerprint,
        clientProfiles: List<SrtpProfile> = SrtpProfile.entries.reversed(),
        serverProfiles: List<SrtpProfile> = SrtpProfile.entries.reversed(),
        lose: Set<Int> = emptySet(),
    ): Triple<End, End, Pair<DtlsTransport, DtlsTransport>> {
        val clientEnd = End("client")
        val serverEnd = End("server")
        val count = AtomicInteger()
        lateinit var client: DtlsTransport
        lateinit var server: DtlsTransport
        client = DtlsTransport(true, clientCertificate, { clientExpects }, { if (count.getAndIncrement() !in lose) server.receive(it) }, clientEnd, clientProfiles)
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
