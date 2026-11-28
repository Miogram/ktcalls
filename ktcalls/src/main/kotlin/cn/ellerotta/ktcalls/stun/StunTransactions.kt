package cn.ellerotta.ktcalls.stun

import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop

/**
 * the stun requests in flight on one loop: each is sent again after [rtoMs], doubling up to [maxIntervalMs], [tries]
 * times in all, and times out one interval after the last; a response is matched by its transaction id
 */
class StunTransactions(private val loop: EventLoop) {
    private class Pending(val onResponse: (StunMessage) -> Unit, val onTimeout: () -> Unit) {
        var timer: Cancellable? = null
    }

    private val pending = HashMap<String, Pending>()

    fun start(
        request: StunMessage,
        send: () -> Unit,
        onResponse: (StunMessage) -> Unit,
        onTimeout: () -> Unit = {},
        rtoMs: Long = 500,
        maxIntervalMs: Long = 8_000,
        tries: Int = 7,
    ) {
        val id = key(request.transactionId)
        val entry = Pending(onResponse, onTimeout)
        pending[id] = entry
        fun attempt(n: Int, interval: Long) {
            if (pending[id] !== entry) return
            if (n == tries) {
                pending.remove(id)
                onTimeout()
                return
            }
            send()
            entry.timer = loop.schedule(interval) { attempt(n + 1, minOf(interval * 2, maxIntervalMs)) }
        }
        attempt(0, rtoMs)
    }

    /** gives a response to its request; false when no request of ours has its id */
    fun handle(response: StunMessage): Boolean {
        if (response.isRequest || response.isIndication) return false
        val entry = pending.remove(key(response.transactionId)) ?: return false
        entry.timer?.cancel()
        entry.onResponse(response)
        return true
    }

    fun isPending(transactionId: ByteArray): Boolean = pending.containsKey(key(transactionId))

    fun cancel(transactionId: ByteArray) {
        pending.remove(key(transactionId))?.timer?.cancel()
    }

    fun cancelAll() {
        pending.values.forEach { it.timer?.cancel() }
        pending.clear()
    }

    private fun key(id: ByteArray) = id.joinToString("") { "%02x".format(it) }
}
