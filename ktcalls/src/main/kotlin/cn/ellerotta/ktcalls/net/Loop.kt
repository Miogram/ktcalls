package cn.ellerotta.ktcalls.net

import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.PriorityQueue
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

/** a cancellable scheduled task */
fun interface Cancellable {
    fun cancel()
}

/** the one thread a call's protocol state lives on: tasks run in order, never two at once */
interface EventLoop {
    /** a monotonic clock in ms */
    fun now(): Long
    fun post(task: () -> Unit)
    fun schedule(delayMs: Long, task: () -> Unit): Cancellable
}

/** an [EventLoop] on a single thread executor; tasks after [executor] shut down are dropped */
class ExecutorLoop(private val executor: ScheduledExecutorService, private val clock: () -> Long) : EventLoop {
    override fun now(): Long = clock()

    override fun post(task: () -> Unit) {
        if (executor.isShutdown) return
        runCatching { executor.execute(task) }
    }

    override fun schedule(delayMs: Long, task: () -> Unit): Cancellable {
        if (executor.isShutdown) return Cancellable {}
        val future = runCatching { executor.schedule(task, delayMs, TimeUnit.MILLISECONDS) }.getOrNull() ?: return Cancellable {}
        return Cancellable { future.cancel(false) }
    }
}

/** an [EventLoop] in virtual time for tests: [advance] runs what falls due, in time order, on the caller's thread */
class VirtualLoop : EventLoop {
    private class Task(val at: Long, val order: Long, val block: () -> Unit) {
        var cancelled = false
    }

    private val queue = PriorityQueue<Task>(compareBy<Task>({ it.at }, { it.order }))
    private var time = 0L
    private var counter = 0L

    override fun now(): Long = time

    override fun post(task: () -> Unit) {
        schedule(0, task)
    }

    override fun schedule(delayMs: Long, task: () -> Unit): Cancellable {
        val entry = Task(time + maxOf(0, delayMs), counter++, task)
        queue += entry
        return Cancellable { entry.cancelled = true }
    }

    fun advance(ms: Long) {
        val end = time + ms
        while (true) {
            val next = queue.peek() ?: break
            if (next.at > end) break
            queue.poll()
            time = next.at
            if (!next.cancelled) next.block()
        }
        time = end
    }

    /** runs until [condition] holds or [maxMs] passed; whether it held */
    fun advanceUntil(maxMs: Long, step: Long = 10, condition: () -> Boolean): Boolean {
        var spent = 0L
        while (spent < maxMs) {
            if (condition()) return true
            advance(step)
            spent += step
        }
        return condition()
    }
}

/** a udp socket of a call; [send] never blocks for long and drops what cannot go */
interface UdpSocket {
    val localPort: Int
    val ipv6: Boolean
    fun send(to: InetSocketAddress, data: ByteArray)
    fun close()
}

/** where a call's udp sockets come from: the device's network or a fake one in tests */
interface UdpNetwork {
    /** the addresses of this device usable for host candidates, loopback and link local left out */
    fun hostAddresses(): List<InetAddress>

    /** a socket of the family, bound to every address on a free port; [onPacket] may run on any thread; null when it cannot */
    fun open(ipv6: Boolean, onPacket: (from: InetSocketAddress, data: ByteArray) -> Unit): UdpSocket?
}
