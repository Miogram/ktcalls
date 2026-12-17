package cn.ellerotta.ktcalls.dtls

import cn.ellerotta.ktcalls.srtp.SrtpProfile
import org.bouncycastle.tls.AlertDescription
import org.bouncycastle.tls.Certificate
import org.bouncycastle.tls.CertificateRequest
import org.bouncycastle.tls.CipherSuite
import org.bouncycastle.tls.ClientCertificateType
import org.bouncycastle.tls.DTLSClientProtocol
import org.bouncycastle.tls.DTLSServerProtocol
import org.bouncycastle.tls.DTLSTransport
import org.bouncycastle.tls.DatagramTransport
import org.bouncycastle.tls.DefaultTlsClient
import org.bouncycastle.tls.DefaultTlsCredentialedSigner
import org.bouncycastle.tls.DefaultTlsServer
import org.bouncycastle.tls.HashAlgorithm
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.ProtocolVersion
import org.bouncycastle.tls.SignatureAlgorithm
import org.bouncycastle.tls.SignatureAndHashAlgorithm
import org.bouncycastle.tls.SignatureScheme
import org.bouncycastle.tls.TlsAuthentication
import org.bouncycastle.tls.TlsContext
import org.bouncycastle.tls.TlsCredentialedSigner
import org.bouncycastle.tls.TlsCredentials
import org.bouncycastle.tls.TlsFatalAlert
import org.bouncycastle.tls.TlsSRTPUtils
import org.bouncycastle.tls.TlsServerCertificate
import org.bouncycastle.tls.UseSRTPData
import org.bouncycastle.tls.crypto.TlsCryptoParameters
import org.bouncycastle.tls.crypto.impl.bc.BcTlsECDSA13Signer
import java.security.SecureRandom
import java.util.Hashtable
import java.util.Vector
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * dtls 1.2 for dtls-srtp (rfc 5764) on bouncy castle's tls (bctls, its lightweight crypto cut to webrtc's needs in
 * [DtlsCrypto], no jca provider): as client or server ([client] follows the sdp's `a=setup`), our [certificate] on both
 * sides, the peer's checked against the sdp fingerprint [remoteFingerprint] gives, use_srtp with aes-gcm and
 * aes-cm/hmac-sha1-80, ecdhe (x25519, p-256, p-384) with ecdsa or rsa and aes-gcm or chacha20-poly1305.
 * the handshake runs on its own thread over the records [receive] hands in and [send] carries out; then
 * [Listener.onConnected] gets the profile and the keying material ("EXTRACTOR-dtls_srtp"), and the thread goes on
 * reading application data (sctp) for [Listener.onData] until [close]. callbacks come from that thread
 */
class DtlsTransport(
    private val client: Boolean,
    private val certificate: DtlsCertificate,
    private val remoteFingerprint: () -> String?,
    private val send: (ByteArray) -> Unit,
    private val listener: Listener,
    private val profiles: List<SrtpProfile> = listOf(SrtpProfile.AEAD_AES_128_GCM, SrtpProfile.AES_CM_128_HMAC_SHA1_80),
) {
    interface Listener {
        fun onConnected(profile: SrtpProfile, keyingMaterial: ByteArray)
        fun onData(data: ByteArray)
        fun onFailed(reason: String)
    }

    private val incoming = LinkedBlockingQueue<ByteArray>()
    private val outgoing = ConcurrentLinkedQueue<ByteArray>()
    private val crypto = DtlsCrypto(SecureRandom())
    @Volatile private var closed = false
    @Volatile private var transport: DTLSTransport? = null
    private var thread: Thread? = null

    // the peer's certificate matched the signalled fingerprint; no keys are exported before. handshake thread only
    private var verified = false

    fun start() {
        thread = Thread(::run, "ktcalls-dtls").apply {
            isDaemon = true
            start()
        }
    }

    /** a dtls record from the peer; any thread */
    fun receive(record: ByteArray) {
        if (!closed) incoming.offer(record)
    }

    /** application data (an sctp packet) for the peer once connected; any thread */
    fun sendData(data: ByteArray) {
        if (!closed) outgoing.offer(data)
    }

    fun close() {
        closed = true
        thread?.interrupt()
    }

    private val datagrams = object : DatagramTransport {
        override fun getReceiveLimit() = MTU
        override fun getSendLimit() = SEND_LIMIT

        override fun receive(buf: ByteArray, off: Int, len: Int, waitMillis: Int): Int {
            if (closed) throw java.io.InterruptedIOException("closed")
            val record = try {
                incoming.poll(waitMillis.toLong(), TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                throw java.io.InterruptedIOException("closed")
            } ?: return -1
            val n = minOf(len, record.size)
            System.arraycopy(record, 0, buf, off, n)
            return n
        }

        override fun send(buf: ByteArray, off: Int, len: Int) {
            if (!closed) send(buf.copyOfRange(off, off + len))
        }

        override fun close() = Unit
    }

    private fun run() {
        try {
            val connected = if (client) DTLSClientProtocol().connect(Client(), datagrams) else DTLSServerProtocol().accept(Server(), datagrams)
            transport = connected
            val buffer = ByteArray(MTU)
            while (!closed) {
                while (true) {
                    val data = outgoing.poll() ?: break
                    connected.send(data, 0, data.size)
                }
                val n = connected.receive(buffer, 0, buffer.size, POLL_MS)
                if (n > 0) listener.onData(buffer.copyOf(n))
            }
        } catch (e: java.io.InterruptedIOException) {
            if (!closed) listener.onFailed("dtls interrupted")
        } catch (e: TlsFatalAlert) {
            if (!closed) listener.onFailed("dtls alert ${AlertDescription.getName(e.alertDescription)}")
        } catch (e: Exception) {
            if (!closed) listener.onFailed("dtls ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun localCertificate(context: TlsContext): Certificate =
        Certificate(arrayOf(crypto.createCertificate(certificate.der)))

    // the signer bctls' BcDefaultTlsCredentialedSigner picks for this key and algorithm, without its other key types
    private fun signer(context: TlsContext): TlsCredentialedSigner = DefaultTlsCredentialedSigner(
        TlsCryptoParameters(context),
        BcTlsECDSA13Signer(crypto, certificate.privateKey, SignatureScheme.ecdsa_secp256r1_sha256),
        localCertificate(context),
        SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa),
    )

    private fun verify(peer: Certificate?) {
        val first = peer?.takeIf { !it.isEmpty }?.getCertificateAt(0) ?: throw TlsFatalAlert(AlertDescription.bad_certificate)
        val expected = remoteFingerprint() ?: throw TlsFatalAlert(AlertDescription.bad_certificate)
        if (!DtlsCertificate.fingerprintOf(first.encoded).equals(expected, ignoreCase = true)) throw TlsFatalAlert(AlertDescription.bad_certificate)
        verified = true
    }

    // a handshake that completed without the peer's certificate checked (bctls skipping the callback on some path:
    // a resumed session, a client that left its certificate out) fails here instead of keying srtp
    private fun connected(context: TlsContext, profileId: Int) {
        if (!verified) throw TlsFatalAlert(AlertDescription.bad_certificate)
        val profile = SrtpProfile.of(profileId) ?: throw TlsFatalAlert(AlertDescription.illegal_parameter)
        listener.onConnected(profile, context.exportKeyingMaterial(EXPORTER_LABEL, null, profile.keyingMaterialLength))
    }

    private inner class Client : DefaultTlsClient(crypto) {
        private var profileId = -1

        override fun getSupportedVersions(): Array<ProtocolVersion> = ProtocolVersion.DTLSv12.only()
        override fun getSupportedCipherSuites(): IntArray = CLIENT_SUITES
        override fun getHandshakeTimeoutMillis() = HANDSHAKE_TIMEOUT_MS

        override fun getClientExtensions(): Hashtable<*, *> {
            @Suppress("UNCHECKED_CAST")
            val extensions = (super.getClientExtensions() ?: Hashtable<Any, Any>()) as Hashtable<Int, ByteArray>
            TlsSRTPUtils.addUseSRTPExtension(extensions, UseSRTPData(profiles.map { it.id }.toIntArray(), ByteArray(0)))
            return extensions
        }

        override fun processServerExtensions(serverExtensions: Hashtable<*, *>?) {
            super.processServerExtensions(serverExtensions)
            val chosen = serverExtensions?.let { TlsSRTPUtils.getUseSRTPExtension(it) } ?: throw TlsFatalAlert(AlertDescription.illegal_parameter)
            val id = chosen.protectionProfiles.singleOrNull() ?: throw TlsFatalAlert(AlertDescription.illegal_parameter)
            if (profiles.none { it.id == id }) throw TlsFatalAlert(AlertDescription.illegal_parameter)
            profileId = id
        }

        override fun getAuthentication(): TlsAuthentication = object : TlsAuthentication {
            override fun notifyServerCertificate(serverCertificate: TlsServerCertificate) = verify(serverCertificate.certificate)
            override fun getClientCredentials(certificateRequest: CertificateRequest?): TlsCredentials = signer(context)
        }

        override fun notifyHandshakeComplete() {
            super.notifyHandshakeComplete()
            connected(context, profileId)
        }
    }

    private inner class Server : DefaultTlsServer(crypto) {
        private var profileId = -1

        override fun getSupportedVersions(): Array<ProtocolVersion> = ProtocolVersion.DTLSv12.only()
        override fun getSupportedCipherSuites(): IntArray = SERVER_SUITES
        override fun getHandshakeTimeoutMillis() = HANDSHAKE_TIMEOUT_MS
        override fun getECDSASignerCredentials(): TlsCredentialedSigner = signer(context)

        // ecdhe on the first of the client's groups we can do ([DtlsCrypto.GROUPS]), p-256 for a client that names
        // none: bctls' own server takes the first curve the client names, any curve
        private fun commonGroups(): List<Int> =
            context.securityParametersHandshake.clientSupportedGroups?.filter { it in DtlsCrypto.GROUPS } ?: listOf(NamedGroup.secp256r1)

        override fun getSupportedGroups(): IntArray = DtlsCrypto.GROUPS.clone()
        override fun getMaximumNegotiableCurveBits(): Int = commonGroups().maxOfOrNull(NamedGroup::getCurveBits) ?: 0
        override fun selectECDH(minimumCurveBits: Int): Int =
            commonGroups().firstOrNull { NamedGroup.getCurveBits(it) >= minimumCurveBits } ?: -1

        override fun processClientExtensions(clientExtensions: Hashtable<*, *>?) {
            super.processClientExtensions(clientExtensions)
            val offered = clientExtensions?.let { TlsSRTPUtils.getUseSRTPExtension(it) } ?: throw TlsFatalAlert(AlertDescription.handshake_failure)
            profileId = profiles.firstOrNull { it.id in offered.protectionProfiles }?.id ?: throw TlsFatalAlert(AlertDescription.handshake_failure)
        }

        override fun getServerExtensions(): Hashtable<*, *> {
            @Suppress("UNCHECKED_CAST")
            val extensions = (super.getServerExtensions() ?: Hashtable<Any, Any>()) as Hashtable<Int, ByteArray>
            TlsSRTPUtils.addUseSRTPExtension(extensions, UseSRTPData(intArrayOf(profileId), ByteArray(0)))
            return extensions
        }

        override fun getCertificateRequest(): CertificateRequest = CertificateRequest(
            shortArrayOf(ClientCertificateType.ecdsa_sign, ClientCertificateType.rsa_sign),
            Vector(
                listOf(
                    SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa),
                    SignatureAndHashAlgorithm(HashAlgorithm.sha384, SignatureAlgorithm.ecdsa),
                    SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa),
                    SignatureAndHashAlgorithm.rsa_pss_rsae_sha256,
                ),
            ),
            null,
        )

        override fun notifyClientCertificate(clientCertificate: Certificate?) = verify(clientCertificate)

        override fun notifyHandshakeComplete() {
            super.notifyHandshakeComplete()
            connected(context, profileId)
        }
    }

    companion object {
        private const val MTU = 1500

        // as webrtc: records small enough for a turn relay's channel data on any path
        private const val SEND_LIMIT = 1200
        private const val POLL_MS = 10
        private const val HANDSHAKE_TIMEOUT_MS = 30_000
        private const val EXPORTER_LABEL = "EXTRACTOR-dtls_srtp"
        private val SERVER_SUITES = intArrayOf(
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        )

        // a peer with an rsa certificate is still understood as the server
        private val CLIENT_SUITES = SERVER_SUITES + intArrayOf(
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        )

        /** whether a packet demultiplexed by its first byte is dtls (rfc 7983: 20 to 63) */
        fun isDtls(packet: ByteArray): Boolean = packet.isNotEmpty() && (packet[0].toInt() and 0xff) in 20..63
    }
}
