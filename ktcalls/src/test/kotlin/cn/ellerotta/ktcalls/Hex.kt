package cn.ellerotta.ktcalls

fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

fun hex(text: String): ByteArray {
    val clean = text.filter { !it.isWhitespace() }
    return ByteArray(clean.length / 2) { clean.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
