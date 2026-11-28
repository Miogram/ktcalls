package cn.ellerotta.ktcalls.dtls

import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Date

/**
 * a call's own dtls identity as webrtc makes one: an ecdsa p-256 key and a self-signed x.509 certificate for it, valid
 * from a day ago for 30 days. the peer checks it against the sha-256 [fingerprint] in our sdp
 */
class DtlsCertificate private constructor(val privateKey: ECPrivateKeyParameters, val der: ByteArray) {
    /** `AB:CD:…`, the uppercase sha-256 of the certificate as sdp's `a=fingerprint:sha-256` writes it */
    val fingerprint: String = fingerprintOf(der)

    companion object {
        private const val DAY_MS = 86_400_000L

        fun generate(random: SecureRandom = SecureRandom()): DtlsCertificate {
            val curve = CustomNamedCurves.getByOID(SECObjectIdentifiers.secp256r1)
            // a named curve: webrtc's boringssl takes no explicit parameters
            val domain = ECNamedDomainParameters(SECObjectIdentifiers.secp256r1, curve)
            val generator = ECKeyPairGenerator().apply { init(ECKeyGenerationParameters(domain, random)) }
            val pair = generator.generateKeyPair()
            val publicKey = pair.public as ECPublicKeyParameters
            val privateKey = pair.private as ECPrivateKeyParameters
            val name = X500Name("CN=" + BigInteger(64, random).toString(16))
            val signature = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
            val now = System.currentTimeMillis()
            val tbs = V3TBSCertificateGenerator().apply {
                setSerialNumber(ASN1Integer(BigInteger(63, random)))
                setIssuer(name)
                setSubject(name)
                setStartDate(Time(Date(now - DAY_MS)))
                setEndDate(Time(Date(now + 30 * DAY_MS)))
                setSignature(signature)
                setSubjectPublicKeyInfo(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKey))
            }.generateTBSCertificate()
            val tbsDer = tbs.getEncoded("DER")
            val digest = SHA256Digest().let { d -> ByteArray(32).also { d.update(tbsDer, 0, tbsDer.size); d.doFinal(it, 0) } }
            val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest())).apply { init(true, privateKey) }
            val (r, s) = signer.generateSignature(digest)
            val signatureDer = DERSequence(ASN1EncodableVector().apply { add(ASN1Integer(r)); add(ASN1Integer(s)) }).getEncoded("DER")
            val certificate = Certificate.getInstance(
                DERSequence(ASN1EncodableVector().apply {
                    add(tbs)
                    add(signature)
                    add(DERBitString(signatureDer))
                }),
            )
            return DtlsCertificate(privateKey, certificate.getEncoded("DER"))
        }

        fun fingerprintOf(der: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(der).joinToString(":") { "%02X".format(it) }
    }
}
