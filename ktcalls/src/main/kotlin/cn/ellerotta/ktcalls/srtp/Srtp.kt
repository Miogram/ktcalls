package cn.ellerotta.ktcalls.srtp

/** the two srtp protection profiles webrtc offers over dtls (rfc 5764, rfc 7714), with their dtls `use_srtp` ids */
enum class SrtpProfile(val id: Int, val keyLength: Int, val saltLength: Int, val tagLength: Int) {
    AES_CM_128_HMAC_SHA1_80(0x0001, 16, 14, 10),
    AEAD_AES_128_GCM(0x0007, 16, 12, 16);

    /** the bytes of dtls keying material for both directions: client key, server key, client salt, server salt */
    val keyingMaterialLength: Int get() = 2 * (keyLength + saltLength)

    companion object {
        fun of(id: Int): SrtpProfile? = entries.firstOrNull { it.id == id }
    }
}

/** the session keys of one direction for srtp or srtcp (rfc 3711 4.3); [auth] is empty under gcm */
class SrtpKeys(val encryption: ByteArray, val salt: ByteArray, val auth: ByteArray)

/**
 * one direction of srtp and srtcp under [profile] (rfc 3711, rfc 7714): [protectRtp]/[protectRtcp] for what we send,
 * [unprotectRtp]/[unprotectRtcp] for what we receive, with the rollover counter of each ssrc and a 64 packet replay
 * window. the crypto is ktcalls' native library (`src/main/rust`): the keys are expanded once here, each packet is one
 * native call. [close] frees the native state; a closed context refuses every packet, as it refuses a packet the native
 * side panicked on (thrown as an `IllegalStateException`). calls from several threads take turns
 */
class SrtpContext(profile: SrtpProfile, rtpKeys: SrtpKeys, rtcpKeys: SrtpKeys) : AutoCloseable {
    private var handle: Long = run {
        for (keys in listOf(rtpKeys, rtcpKeys)) {
            require(keys.encryption.size == profile.keyLength) { "a ${profile.keyLength} byte key, not ${keys.encryption.size}" }
            require(keys.salt.size == profile.saltLength) { "a ${profile.saltLength} byte salt, not ${keys.salt.size}" }
            if (profile == SrtpProfile.AES_CM_128_HMAC_SHA1_80) {
                require(keys.auth.size == AUTH_KEY_LENGTH) { "a $AUTH_KEY_LENGTH byte auth key, not ${keys.auth.size}" }
            }
        }
        SrtpNative.create(
            profile == SrtpProfile.AEAD_AES_128_GCM,
            rtpKeys.encryption, rtpKeys.salt, rtpKeys.auth,
            rtcpKeys.encryption, rtcpKeys.salt, rtcpKeys.auth,
        ).also { check(it != 0L) { "srtp keys refused" } }
    }

    /** the srtp packet of the rtp [packet], null when it is not rtp */
    @Synchronized
    fun protectRtp(packet: ByteArray): ByteArray? = refusing { SrtpNative.protectRtp(it, packet) }

    /** the rtp packet in the srtp [packet], null when it fails authentication, is a replay or is not srtp */
    @Synchronized
    fun unprotectRtp(packet: ByteArray): ByteArray? = refusing { SrtpNative.unprotectRtp(it, packet) }

    /** the srtcp packet of the rtcp [packet], encrypted, with the next srtcp index of its sender ssrc */
    @Synchronized
    fun protectRtcp(packet: ByteArray): ByteArray? = refusing { SrtpNative.protectRtcp(it, packet) }

    /** the rtcp packet in the srtcp [packet], null when it fails authentication or is a replay */
    @Synchronized
    fun unprotectRtcp(packet: ByteArray): ByteArray? = refusing { SrtpNative.unprotectRtcp(it, packet) }

    // a closed context and a native panic (its IllegalStateException) refuse the packet, as a bad one is refused
    private inline fun refusing(call: (Long) -> ByteArray?): ByteArray? {
        if (handle == 0L) return null
        return try {
            call(handle)
        } catch (_: IllegalStateException) {
            null
        }
    }

    /** frees the native state; packets after it are refused */
    @Synchronized
    override fun close() {
        if (handle == 0L) return
        SrtpNative.destroy(handle)
        handle = 0L
    }

    companion object {
        private const val LABEL_RTP_ENCRYPTION = 0
        private const val LABEL_RTP_AUTH = 1
        private const val LABEL_RTP_SALT = 2
        private const val LABEL_RTCP_ENCRYPTION = 3
        private const val LABEL_RTCP_AUTH = 4
        private const val LABEL_RTCP_SALT = 5
        private const val AUTH_KEY_LENGTH = 20

        /** the context of one direction from its master key and salt, through the aes-cm prf of rfc 3711 4.3.3 */
        fun fromMaster(profile: SrtpProfile, masterKey: ByteArray, masterSalt: ByteArray): SrtpContext {
            fun keys(encryption: Int, auth: Int, salt: Int) = SrtpKeys(
                derive(masterKey, masterSalt, encryption, profile.keyLength),
                derive(masterKey, masterSalt, salt, profile.saltLength),
                if (profile == SrtpProfile.AEAD_AES_128_GCM) ByteArray(0) else derive(masterKey, masterSalt, auth, AUTH_KEY_LENGTH),
            )
            return SrtpContext(
                profile,
                keys(LABEL_RTP_ENCRYPTION, LABEL_RTP_AUTH, LABEL_RTP_SALT),
                keys(LABEL_RTCP_ENCRYPTION, LABEL_RTCP_AUTH, LABEL_RTCP_SALT),
            )
        }

        /**
         * the sending and receiving contexts from dtls keying material laid out as rfc 5764 4.2 says: client key, server
         * key, client salt, server salt; the dtls client sends with the client's
         */
        fun fromKeyingMaterial(profile: SrtpProfile, material: ByteArray, dtlsClient: Boolean): Pair<SrtpContext, SrtpContext> {
            val k = profile.keyLength
            val s = profile.saltLength
            val clientKey = material.copyOfRange(0, k)
            val serverKey = material.copyOfRange(k, 2 * k)
            val clientSalt = material.copyOfRange(2 * k, 2 * k + s)
            val serverSalt = material.copyOfRange(2 * k + s, 2 * k + 2 * s)
            val client = fromMaster(profile, clientKey, clientSalt)
            val server = fromMaster(profile, serverKey, serverSalt)
            return if (dtlsClient) client to server else server to client
        }

        /** the [length] byte session key of [label] (rfc 3711 4.3.3) from a 16 byte master key and a salt of up to 16 */
        internal fun derive(masterKey: ByteArray, masterSalt: ByteArray, label: Int, length: Int): ByteArray {
            require(masterKey.size == 16 && masterSalt.size <= 16) { "a 16 byte master key and a salt of up to 16 bytes" }
            return checkNotNull(SrtpNative.derive(masterKey, masterSalt, label, length))
        }
    }
}

/**
 * the natives of libktcalls (`src/main/rust/src/lib.rs`, consumer-rules.pro keeps their names). the jvm tests load the
 * host build the `ktcalls.library` system property names
 */
private object SrtpNative {
    init {
        val path = System.getProperty("ktcalls.library")
        if (path != null) System.load(path) else System.loadLibrary("ktcalls")
    }

    @JvmStatic external fun derive(masterKey: ByteArray, masterSalt: ByteArray, label: Int, length: Int): ByteArray?

    @JvmStatic external fun create(
        gcm: Boolean,
        rtpKey: ByteArray,
        rtpSalt: ByteArray,
        rtpAuth: ByteArray,
        rtcpKey: ByteArray,
        rtcpSalt: ByteArray,
        rtcpAuth: ByteArray,
    ): Long

    @JvmStatic external fun destroy(handle: Long)

    @JvmStatic external fun protectRtp(handle: Long, packet: ByteArray): ByteArray?

    @JvmStatic external fun unprotectRtp(handle: Long, packet: ByteArray): ByteArray?

    @JvmStatic external fun protectRtcp(handle: Long, packet: ByteArray): ByteArray?

    @JvmStatic external fun unprotectRtcp(handle: Long, packet: ByteArray): ByteArray?
}
