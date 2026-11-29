package cn.ellerotta.ktcalls.ice

import java.net.InetAddress
import java.net.InetSocketAddress

/** an ice candidate of component 1 over udp (rfc 8445 5.1, rfc 8839 5.1) */
data class IceCandidate(
    val foundation: String,
    val priority: Long,
    val address: InetSocketAddress,
    val type: Type,
    val related: InetSocketAddress? = null,
) {
    enum class Type(val sdp: String, val preference: Int) {
        Host("host", 126),
        PeerReflexive("prflx", 110),
        ServerReflexive("srflx", 100),
        Relay("relay", 0),
    }

    val ipv6: Boolean get() = address.address.address.size == 16

    /** the candidate as an sdp attribute value without `a=`, as webrtc writes it in trickle messages */
    fun toSdp(ufrag: String): String = buildString {
        append("candidate:").append(foundation).append(" 1 udp ").append(priority).append(' ')
        append(address.address.hostAddress?.substringBefore('%')).append(' ').append(address.port)
        append(" typ ").append(type.sdp)
        if (related != null) append(" raddr ").append(related.address.hostAddress?.substringBefore('%')).append(" rport ").append(related.port)
        append(" generation 0 ufrag ").append(ufrag).append(" network-cost 10")
    }

    companion object {
        /** the priority of rfc 8445 5.1.2.1 for component 1 */
        fun priority(type: Type, localPreference: Int): Long = (type.preference.toLong() shl 24) + (localPreference.toLong() shl 8) + 255

        /**
         * the related address of a relay candidate: unspecified, port 0, as libwebrtc's sanitized candidates and
         * telegram's clients write it; never the turn-mapped address, the device's own public one (journal 0004)
         */
        fun maskedRelated(ipv6: Boolean): InetSocketAddress = InetSocketAddress(InetAddress.getByAddress(ByteArray(if (ipv6) 16 else 4)), 0)

        /**
         * the udp candidate in an sdp line (with or without `a=`); null for tcp, for host names (telegram's
         * `reflector-…` relays, mdns `.local` names) that are never resolved here, and for lines not understood
         */
        fun parse(line: String): IceCandidate? {
            val text = line.trim().removePrefix("a=")
            if (!text.startsWith("candidate:")) return null
            val parts = text.removePrefix("candidate:").split(' ').filter { it.isNotEmpty() }
            if (parts.size < 8 || parts[1] != "1" || !parts[2].equals("udp", ignoreCase = true) || parts[6] != "typ") return null
            val priority = parts[3].toLongOrNull() ?: return null
            val ip = literal(parts[4]) ?: return null
            val port = parts[5].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            val type = Type.entries.firstOrNull { it.sdp == parts[7] } ?: return null
            var raddr: InetAddress? = null
            var rport: Int? = null
            var i = 8
            while (i + 1 < parts.size) {
                when (parts[i]) {
                    "raddr" -> raddr = literal(parts[i + 1])
                    "rport" -> rport = parts[i + 1].toIntOrNull()
                }
                i += 2
            }
            val related = if (raddr != null && rport != null) InetSocketAddress(raddr, rport) else null
            return IceCandidate(parts[0], priority, InetSocketAddress(ip, port), type, related)
        }

        private val ipv4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")
        private val ipv6 = Regex("""[0-9a-fA-F:.]+""")

        /** an ip literal, never a name lookup */
        fun literal(text: String): InetAddress? {
            val ok = ipv4.matches(text) || (':' in text && ipv6.matches(text))
            if (!ok) return null
            return runCatching { InetAddress.getByName(text) }.getOrNull()
        }
    }
}
