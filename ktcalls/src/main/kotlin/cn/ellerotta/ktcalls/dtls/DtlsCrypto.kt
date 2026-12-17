package cn.ellerotta.ktcalls.dtls

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.math.ec.ECCurve
import org.bouncycastle.math.ec.WNafUtil
import org.bouncycastle.math.ec.custom.sec.SecP256R1Curve
import org.bouncycastle.math.ec.custom.sec.SecP384R1Curve
import org.bouncycastle.tls.AlertDescription
import org.bouncycastle.tls.CertificateType
import org.bouncycastle.tls.EncryptionAlgorithm
import org.bouncycastle.tls.HashAlgorithm
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.SignatureAlgorithm
import org.bouncycastle.tls.SignatureScheme
import org.bouncycastle.tls.TlsFatalAlert
import org.bouncycastle.tls.crypto.Tls13Verifier
import org.bouncycastle.tls.crypto.TlsAgreement
import org.bouncycastle.tls.crypto.TlsCertificate
import org.bouncycastle.tls.crypto.TlsCipher
import org.bouncycastle.tls.crypto.TlsCryptoParameters
import org.bouncycastle.tls.crypto.TlsDHConfig
import org.bouncycastle.tls.crypto.TlsDHDomain
import org.bouncycastle.tls.crypto.TlsECConfig
import org.bouncycastle.tls.crypto.TlsECDomain
import org.bouncycastle.tls.crypto.TlsEncryptor
import org.bouncycastle.tls.crypto.TlsKemConfig
import org.bouncycastle.tls.crypto.TlsKemDomain
import org.bouncycastle.tls.crypto.TlsSRP6Client
import org.bouncycastle.tls.crypto.TlsSRP6Server
import org.bouncycastle.tls.crypto.TlsSRP6VerifierGenerator
import org.bouncycastle.tls.crypto.TlsSRPConfig
import org.bouncycastle.tls.crypto.TlsSecret
import org.bouncycastle.tls.crypto.TlsVerifier
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCertificate
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto
import org.bouncycastle.tls.crypto.impl.bc.BcTlsECDSAVerifier
import org.bouncycastle.tls.crypto.impl.bc.BcTlsECDomain
import org.bouncycastle.tls.crypto.impl.bc.BcTlsRSAPSSVerifier
import org.bouncycastle.tls.crypto.impl.bc.BcTlsRSAVerifier
import org.bouncycastle.tls.crypto.impl.bc.BcX25519Domain
import org.bouncycastle.util.encoders.Hex
import java.math.BigInteger
import java.security.SecureRandom

/**
 * bctls' lightweight crypto cut to what dtls-srtp with a webrtc peer (boringssl) uses, so that r8 leaves the rest of
 * bouncy castle out of the app: ecdhe on [GROUPS] (x25519, p-256, p-384), the peer's certificate an ecdsa key on p-256
 * or p-384 or an rsa key, records in aes-gcm or chacha20-poly1305 ([DtlsTransport]'s suites). no finite field dh, kem,
 * srp, rsa key exchange, dsa, eddsa or post-quantum signatures. p-256 and p-384 are built here ([P256], [P384]): bctls'
 * own lookup and bouncy castle's key parsing go through the tables of every named curve (`CustomNamedCurves`,
 * `ECNamedCurveTable`), which keep all of them in the dex
 */
internal class DtlsCrypto(random: SecureRandom) : BcTlsCrypto(random) {
    override fun hasNamedGroup(namedGroup: Int) = namedGroup in GROUPS
    override fun hasDHAgreement() = false
    override fun hasKemAgreement() = false
    override fun hasSRPAuthentication() = false
    override fun hasRSAEncryption() = false

    override fun hasEncryptionAlgorithm(encryptionAlgorithm: Int) = when (encryptionAlgorithm) {
        EncryptionAlgorithm.AES_128_GCM, EncryptionAlgorithm.AES_256_GCM, EncryptionAlgorithm.CHACHA20_POLY1305 -> true
        else -> false
    }

    // what [Certificate.createVerifier] verifies; the signature_algorithms we offer come from here
    override fun hasSignatureAlgorithm(signatureAlgorithm: Short) = when (signatureAlgorithm) {
        SignatureAlgorithm.ecdsa, SignatureAlgorithm.rsa,
        SignatureAlgorithm.rsa_pss_rsae_sha256, SignatureAlgorithm.rsa_pss_rsae_sha384, SignatureAlgorithm.rsa_pss_rsae_sha512,
        SignatureAlgorithm.rsa_pss_pss_sha256, SignatureAlgorithm.rsa_pss_pss_sha384, SignatureAlgorithm.rsa_pss_pss_sha512,
        -> true
        else -> false
    }

    override fun hasSignatureScheme(signatureScheme: Int) =
        !SignatureScheme.isMLDSA(signatureScheme) && !SignatureScheme.isSLHDSA(signatureScheme) &&
            signatureScheme != SignatureScheme.sm2sig_sm3 && super.hasSignatureScheme(signatureScheme)

    override fun createCertificate(encoding: ByteArray): TlsCertificate = Certificate(this, encoding)

    override fun createCertificate(type: Short, encoding: ByteArray): TlsCertificate =
        if (type == CertificateType.X509) Certificate(this, encoding) else throw TlsFatalAlert(AlertDescription.internal_error)

    override fun createCipher(cryptoParams: TlsCryptoParameters, encryptionAlgorithm: Int, macAlgorithm: Int): TlsCipher =
        when (encryptionAlgorithm) {
            EncryptionAlgorithm.AES_128_GCM -> createCipher_AES_GCM(cryptoParams, 16, 16)
            EncryptionAlgorithm.AES_256_GCM -> createCipher_AES_GCM(cryptoParams, 32, 16)
            EncryptionAlgorithm.CHACHA20_POLY1305 -> createChaCha20Poly1305(cryptoParams)
            else -> throw TlsFatalAlert(AlertDescription.internal_error)
        }

    override fun createECDomain(ecConfig: TlsECConfig): TlsECDomain = when (ecConfig.namedGroup) {
        NamedGroup.x25519 -> BcX25519Domain(this)
        NamedGroup.secp256r1 -> Domain(P256)
        NamedGroup.secp384r1 -> Domain(P384)
        else -> throw TlsFatalAlert(AlertDescription.internal_error)
    }

    override fun createDHDomain(dhConfig: TlsDHConfig): TlsDHDomain = throw TlsFatalAlert(AlertDescription.internal_error)
    override fun createKemDomain(kemConfig: TlsKemConfig): TlsKemDomain = throw TlsFatalAlert(AlertDescription.internal_error)
    override fun createSRP6Client(srpConfig: TlsSRPConfig): TlsSRP6Client = throw TlsFatalAlert(AlertDescription.internal_error)
    override fun createSRP6Server(srpConfig: TlsSRPConfig, srpVerifier: BigInteger): TlsSRP6Server =
        throw TlsFatalAlert(AlertDescription.internal_error)
    override fun createSRP6VerifierGenerator(srpConfig: TlsSRPConfig): TlsSRP6VerifierGenerator =
        throw TlsFatalAlert(AlertDescription.internal_error)

    /** ecdhe on p-256 or p-384 as bctls' `BcTlsECDH`, over the curve built here */
    private inner class Domain(private val parameters: ECNamedDomainParameters) : TlsECDomain {
        override fun createECDH(): TlsAgreement = object : TlsAgreement {
            private var local: AsymmetricCipherKeyPair? = null
            private var peer: ECPublicKeyParameters? = null

            override fun generateEphemeral(): ByteArray {
                val pair = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(parameters, secureRandom)) }.generateKeyPair()
                local = pair
                return (pair.public as ECPublicKeyParameters).q.getEncoded(false)
            }

            override fun receivePeerValue(peerValue: ByteArray) {
                peer = try {
                    ECPublicKeyParameters(parameters.curve.decodePoint(peerValue), parameters)
                } catch (e: RuntimeException) {
                    throw TlsFatalAlert(AlertDescription.illegal_parameter, e)
                }
            }

            override fun calculateSecret(): TlsSecret =
                BcTlsECDomain.calculateECDHAgreement(this@DtlsCrypto, local!!.private as ECPrivateKeyParameters, peer!!)
        }
    }

    /**
     * an x.509 certificate whose key is read here instead of by bouncy castle's `PublicKeyFactory` (every key type,
     * every named curve): an ec key on [P256] or [P384], an rsa key. the signatures it verifies are
     * [hasSignatureAlgorithm]'s
     */
    private class Certificate(crypto: DtlsCrypto, encoding: ByteArray) : BcTlsCertificate(crypto, encoding) {
        override fun getPublicKey(): AsymmetricKeyParameter = try {
            val algorithm = keyInfo.algorithm
            when (algorithm.algorithm) {
                X9ObjectIdentifiers.id_ecPublicKey -> {
                    // a named curve only, as boringssl takes them
                    val curve = (algorithm.parameters as? ASN1ObjectIdentifier)?.let(::curveOf)
                        ?: throw TlsFatalAlert(AlertDescription.unsupported_certificate)
                    ECPublicKeyParameters(curve.curve.decodePoint(keyInfo.publicKeyData.bytes), curve)
                }
                PKCSObjectIdentifiers.rsaEncryption, PKCSObjectIdentifiers.id_RSASSA_PSS -> {
                    val key = RSAPublicKey.getInstance(keyInfo.parsePublicKey())
                    RSAKeyParameters(false, key.modulus, key.publicExponent)
                }
                else -> throw TlsFatalAlert(AlertDescription.unsupported_certificate)
            }
        } catch (e: RuntimeException) {
            throw TlsFatalAlert(AlertDescription.unsupported_certificate, e)
        }

        override fun createVerifier(signatureAlgorithm: Short): TlsVerifier {
            validateKeyUsage(KeyUsage.digitalSignature)
            return when (signatureAlgorithm) {
                // the getters: the fields of the same names are only their cache
                SignatureAlgorithm.ecdsa -> BcTlsECDSAVerifier(crypto, getPubKeyEC())
                SignatureAlgorithm.rsa -> {
                    validateRSA_PKCS1()
                    BcTlsRSAVerifier(crypto, getPubKeyRSA())
                }
                SignatureAlgorithm.rsa_pss_pss_sha256, SignatureAlgorithm.rsa_pss_pss_sha384, SignatureAlgorithm.rsa_pss_pss_sha512 -> {
                    validateRSA_PSS_PSS(signatureAlgorithm)
                    BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm))
                }
                SignatureAlgorithm.rsa_pss_rsae_sha256, SignatureAlgorithm.rsa_pss_rsae_sha384, SignatureAlgorithm.rsa_pss_rsae_sha512 -> {
                    validateRSA_PSS_RSAE()
                    BcTlsRSAPSSVerifier(crypto, getPubKeyRSA(), SignatureScheme.from(HashAlgorithm.Intrinsic, signatureAlgorithm))
                }
                else -> throw TlsFatalAlert(AlertDescription.internal_error)
            }
        }

        // tls 1.3's, never negotiated here
        override fun createVerifier(signatureScheme: Int): Tls13Verifier = throw TlsFatalAlert(AlertDescription.internal_error)

        // rsa key exchange, never offered
        override fun createEncryptor(tlsCertificateRole: Int): TlsEncryptor = throw TlsFatalAlert(AlertDescription.internal_error)
    }

    companion object {
        /** the groups of ecdhe, in the order we offer them: boringssl's (webrtc's) own */
        val GROUPS = intArrayOf(NamedGroup.x25519, NamedGroup.secp256r1, NamedGroup.secp384r1)

        // the domains as bouncy castle's CustomNamedCurves makes them (its fast field arithmetic, the base point set
        // up for fixed point multiplication)
        val P256: ECNamedDomainParameters by lazy {
            named(
                SECObjectIdentifiers.secp256r1,
                SecP256R1Curve(),
                "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            )
        }

        val P384: ECNamedDomainParameters by lazy {
            named(
                SECObjectIdentifiers.secp384r1,
                SecP384R1Curve(),
                "04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7" +
                    "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
            )
        }

        private fun curveOf(oid: ASN1ObjectIdentifier): ECNamedDomainParameters? = when (oid) {
            SECObjectIdentifiers.secp256r1 -> P256
            SECObjectIdentifiers.secp384r1 -> P384
            else -> null
        }

        private fun named(oid: ASN1ObjectIdentifier, curve: ECCurve, generator: String): ECNamedDomainParameters {
            val g = curve.decodePoint(Hex.decodeStrict(generator))
            WNafUtil.configureBasepoint(g)
            return ECNamedDomainParameters(oid, curve, g, curve.order, curve.cofactor)
        }
    }
}
