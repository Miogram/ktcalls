package cn.ellerotta.ktcalls.audio

/** what the table of contents byte of an opus packet says (rfc 6716 3.1) */
object OpusPacket {
    /** the samples at 48 khz an opus packet holds, 0 for one that is not well formed */
    fun samples(packet: ByteArray): Int {
        if (packet.isEmpty()) return 0
        val toc = packet[0].toInt() and 0xff
        val config = toc ushr 3
        val frame = when {
            config < 12 -> intArrayOf(480, 960, 1920, 2880)[config and 3]
            config < 16 -> intArrayOf(480, 960)[config and 1]
            else -> intArrayOf(120, 240, 480, 960)[config and 3]
        }
        val frames = when (toc and 3) {
            0 -> 1
            1, 2 -> 2
            else -> if (packet.size < 2) return 0 else packet[1].toInt() and 0x3f
        }
        val total = frame * frames
        return if (total in 1..5760) total else 0
    }
}
