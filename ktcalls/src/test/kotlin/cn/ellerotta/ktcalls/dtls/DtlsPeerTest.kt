package cn.ellerotta.ktcalls.dtls

import cn.ellerotta.ktcalls.srtp.SrtpProfile
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.tls.AlertDescription
import org.bouncycastle.tls.Certificate
import org.bouncycastle.tls.CertificateRequest
import org.bouncycastle.tls.CipherSuite
import org.bouncycastle.tls.ClientCertificateType
import org.bouncycastle.tls.DTLSClientProtocol
import org.bouncycastle.tls.DTLSServerProtocol
import org.bouncycastle.tls.DatagramTransport
import org.bouncycastle.tls.DefaultTlsClient
import org.bouncycastle.tls.DefaultTlsServer
import org.bouncycastle.tls.HashAlgorithm
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.ProtocolVersion
import org.bouncycastle.tls.SignatureAlgorithm
import org.bouncycastle.tls.SignatureAndHashAlgorithm
import org.bouncycastle.tls.TlsAuthentication
import org.bouncycastle.tls.TlsCredentialedSigner
import org.bouncycastle.tls.TlsCredentials
import org.bouncycastle.tls.TlsFatalAlert
import org.bouncycastle.tls.TlsSRTPUtils
import org.bouncycastle.tls.TlsServerCertificate
import org.bouncycastle.tls.UseSRTPData
import org.bouncycastle.tls.crypto.TlsCryptoParameters
import org.bouncycastle.tls.crypto.TlsECConfig
import org.bouncycastle.tls.crypto.TlsECDomain
import org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedSigner
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCertificate
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.Hashtable
import java.util.Vector
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * our dtls against a stock bctls peer (every group, every key type) standing in for webrtc's boringssl: the groups a
 * peer offers or picks, the keys its certificate may carry
 */
class DtlsPeerTest {
    private class Ours : DtlsTransport.Listener {
        val connected = CountDownLatch(1)
        var material: ByteArray? = null
        var failure: String? = null

        override fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray) {
            material = keyingMaterial
            connected.countDown()
        }

        override fun onData(data: ByteArray) = Unit

        override fun onFailed(reason: String) {
            failure = reason
        }
    }

    /** a peer's certificate made by the jdk, and the signature its handshake signs with */
    private class Identity(val der: ByteArray, val key: AsymmetricKeyParameter, val signs: SignatureAndHashAlgorithm) {
        val fingerprint = DtlsCertificate.fingerprintOf(der)
    }

    private fun identity(algorithm: String, init: KeyPairGenerator.() -> Unit, signature: String, signatureId: AlgorithmIdentifier, signs: SignatureAndHashAlgorithm): Identity {
        val pair = KeyPairGenerator.getInstance(algorithm).apply(init).generateKeyPair()
        val name = X500Name("CN=peer")
        val now = System.currentTimeMillis()
        val tbs = V3TBSCertificateGenerator().apply {
            setSerialNumber(ASN1Integer(BigInteger.ONE))
            setIssuer(name)
            setSubject(name)
            setStartDate(Time(Date(now - 86_400_000L)))
            setEndDate(Time(Date(now + 86_400_000L)))
            setSignature(signatureId)
            setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(pair.public.encoded))
        }.generateTBSCertificate()
        val signed = Signature.getInstance(signature).run {
            initSign(pair.private)
            update(tbs.getEncoded("DER"))
            sign()
        }
        val der = DERSequence(arrayOf(tbs, signatureId, DERBitString(signed))).getEncoded("DER")
        return Identity(der, PrivateKeyFactory.createKey(pair.private.encoded), signs)
    }

    private fun ec(curve: String, hash: Short, signature: String, signatureId: AlgorithmIdentifier) =
        identity("EC", { initialize(ECGenParameterSpec(curve)) }, signature, signatureId, SignatureAndHashAlgorithm(hash, SignatureAlgorithm.ecdsa))

    private val p256 by lazy { ec("secp256r1", HashAlgorithm.sha256, "SHA256withECDSA", AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)) }
    private val p384 by lazy { ec("secp384r1", HashAlgorithm.sha384, "SHA384withECDSA", AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384)) }
    private val rsa by lazy {
        identity(
            "RSA",
            { initialize(2048) },
            "SHA256withRSA",
            AlgorithmIdentifier(PKCSObjectIdentifiers.sha256WithRSAEncryption, DERNull.INSTANCE),
            SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa),
        )
    }

    private val ourCertificate = DtlsCertificate.generate()

    /**
     * bctls with its whole crypto as the other end: as a client offering [groups] (bctls' own list when null), as a
     * server taking the first of [groups] the client offered (bctls' choice when null). it keys srtp like webrtc
     * (use_srtp, the exporter) and records the group ecdhe ran on and, as a server, the client's offer
     */
    private inner class Peer(val client: Boolean, val identity: Identity, val groups: IntArray? = null) {
        val records = LinkedBlockingQueue<ByteArray>()
        lateinit var deliver: (ByteArray) -> Unit
        val done = CountDownLatch(1)
        @Volatile var group = -1
        @Volatile var offered: IntArray? = null
        @Volatile var material: ByteArray? = null
        @Volatile var failure: Exception? = null
        @Volatile private var closed = false

        val crypto = object : BcTlsCrypto(SecureRandom()) {
            override fun createECDomain(ecConfig: TlsECConfig): TlsECDomain {
                group = ecConfig.namedGroup
                return super.createECDomain(ecConfig)
            }
        }

        private val datagrams = object : DatagramTransport {
            override fun getReceiveLimit() = 1500
            override fun getSendLimit() = 1200

            override fun receive(buf: ByteArray, off: Int, len: Int, waitMillis: Int): Int {
                if (closed) throw java.io.InterruptedIOException("closed")
                val record = records.poll(waitMillis.toLong(), TimeUnit.MILLISECONDS) ?: return -1
                record.copyInto(buf, off, 0, minOf(len, record.size))
                return minOf(len, record.size)
            }

            override fun send(buf: ByteArray, off: Int, len: Int) = deliver(buf.copyOfRange(off, off + len))
            override fun close() = Unit
        }

        private fun signer(context: org.bouncycastle.tls.TlsContext): TlsCredentialedSigner = BcDefaultTlsCredentialedSigner(
            TlsCryptoParameters(context),
            crypto,
            identity.key,
            Certificate(arrayOf(BcTlsCertificate(crypto, identity.der))),
            identity.signs,
        )

        private fun check(certificate: Certificate?) {
            val first = certificate?.takeIf { !it.isEmpty }?.getCertificateAt(0) ?: throw TlsFatalAlert(AlertDescription.bad_certificate)
            if (DtlsCertificate.fingerprintOf(first.encoded) != ourCertificate.fingerprint) throw TlsFatalAlert(AlertDescription.bad_certificate)
        }

        private fun export(context: org.bouncycastle.tls.TlsContext) {
            material = context.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, SrtpProfile.AEAD_AES_128_GCM.keyingMaterialLength)
        }

        // a suite names the server's key: a client offers both, a server the one of its certificate
        private val suites = when {
            client -> intArrayOf(CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
            identity.signs.signature == SignatureAlgorithm.rsa -> intArrayOf(CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
            else -> intArrayOf(CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }

        private inner class Client : DefaultTlsClient(crypto) {
            override fun getSupportedVersions(): Array<ProtocolVersion> = ProtocolVersion.DTLSv12.only()
            override fun getSupportedCipherSuites(): IntArray = suites

            override fun getSupportedGroups(namedGroupRoles: Vector<*>?): Vector<*>? =
                groups?.let { Vector(it.toList()) } ?: super.getSupportedGroups(namedGroupRoles)

            override fun getClientExtensions(): Hashtable<*, *> {
                @Suppress("UNCHECKED_CAST")
                val extensions = (super.getClientExtensions() ?: Hashtable<Any, Any>()) as Hashtable<Int, ByteArray>
                TlsSRTPUtils.addUseSRTPExtension(extensions, UseSRTPData(intArrayOf(SrtpProfile.AEAD_AES_128_GCM.id), ByteArray(0)))
                return extensions
            }

            override fun getAuthentication(): TlsAuthentication = object : TlsAuthentication {
                override fun notifyServerCertificate(serverCertificate: TlsServerCertificate) = check(serverCertificate.certificate)
                override fun getClientCredentials(certificateRequest: CertificateRequest?): TlsCredentials = signer(context)
            }

            override fun notifyHandshakeComplete() = export(context)
        }

        private inner class Server : DefaultTlsServer(crypto) {
            override fun getSupportedVersions(): Array<ProtocolVersion> = ProtocolVersion.DTLSv12.only()
            override fun getSupportedCipherSuites(): IntArray = suites
            override fun getECDSASignerCredentials(): TlsCredentialedSigner = signer(context)
            override fun getRSASignerCredentials(): TlsCredentialedSigner = signer(context)

            override fun selectECDH(minimumCurveBits: Int): Int {
                val clientGroups = context.securityParametersHandshake.clientSupportedGroups
                offered = clientGroups
                return groups?.firstOrNull { it in clientGroups } ?: super.selectECDH(minimumCurveBits)
            }

            override fun getServerExtensions(): Hashtable<*, *> {
                @Suppress("UNCHECKED_CAST")
                val extensions = (super.getServerExtensions() ?: Hashtable<Any, Any>()) as Hashtable<Int, ByteArray>
                TlsSRTPUtils.addUseSRTPExtension(extensions, UseSRTPData(intArrayOf(SrtpProfile.AEAD_AES_128_GCM.id), ByteArray(0)))
                return extensions
            }

            override fun getCertificateRequest(): CertificateRequest = CertificateRequest(
                shortArrayOf(ClientCertificateType.ecdsa_sign),
                Vector(listOf(SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa))),
                null,
            )

            override fun notifyClientCertificate(clientCertificate: Certificate?) = check(clientCertificate)
            override fun notifyHandshakeComplete() = export(context)
        }

        fun start() {
            Thread {
                try {
                    if (client) DTLSClientProtocol().connect(Client(), datagrams) else DTLSServerProtocol().accept(Server(), datagrams)
                } catch (e: Exception) {
                    if (!closed) failure = e
                }
                done.countDown()
            }.apply { isDaemon = true }.start()
        }

        fun close() {
            closed = true
        }
    }

    /** a handshake of our end with [peer] to the end: both export the same keys for srtp */
    private fun handshake(peer: Peer) {
        val ours = Ours()
        val transport = DtlsTransport(!peer.client, ourCertificate, { peer.identity.fingerprint }, { peer.records.offer(it) }, ours)
        peer.deliver = transport::receive
        peer.start()
        transport.start()
        try {
            assertTrue(peer.done.await(20, TimeUnit.SECONDS))
            assertNull(peer.failure)
            assertTrue("ours: ${ours.failure}", ours.connected.await(20, TimeUnit.SECONDS))
            assertArrayEquals(peer.material, ours.material)
        } finally {
            transport.close()
            peer.close()
        }
    }

    @Test
    fun everyGroupWeOfferWorksWhenTheServerPicksIt() {
        val first = Peer(client = false, identity = p256)
        handshake(first)
        val offered = first.offered!!
        // webrtc's boringssl picks x25519, else p-256
        assertTrue(NamedGroup.x25519 in offered)
        assertTrue(NamedGroup.secp256r1 in offered)
        for (group in offered) {
            val peer = Peer(client = false, identity = p256, groups = intArrayOf(group))
            handshake(peer)
            assertEquals(NamedGroup.getName(group), group, peer.group)
        }
    }

    @Test
    fun weTakeAGroupTheClientOffers() {
        // boringssl's own offer, then a client of one group
        for ((offer, expected) in listOf(
            intArrayOf(NamedGroup.x25519, NamedGroup.secp256r1, NamedGroup.secp384r1) to NamedGroup.x25519,
            intArrayOf(NamedGroup.secp256r1) to NamedGroup.secp256r1,
            intArrayOf(NamedGroup.secp384r1) to NamedGroup.secp384r1,
        )) {
            val peer = Peer(client = true, identity = p256, groups = offer)
            handshake(peer)
            assertEquals(expected, peer.group)
        }
        // a client leading with groups webrtc never offers still gets one of its own
        val offer = intArrayOf(NamedGroup.x448, NamedGroup.secp521r1, NamedGroup.secp256r1)
        val peer = Peer(client = true, identity = p256, groups = offer)
        handshake(peer)
        assertTrue(NamedGroup.getName(peer.group), peer.group in offer)
    }

    @Test
    fun aPeerCertificateOnP256OrP384OrRsaIsVerified() {
        for (identity in listOf(p256, p384, rsa)) {
            handshake(Peer(client = true, identity = identity))
            handshake(Peer(client = false, identity = identity))
        }
    }
}
