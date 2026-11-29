package cn.ellerotta.ktcalls.ice

import cn.ellerotta.ktcalls.net.Cancellable
import cn.ellerotta.ktcalls.net.EventLoop
import cn.ellerotta.ktcalls.net.UdpNetwork
import cn.ellerotta.ktcalls.net.UdpSocket
import cn.ellerotta.ktcalls.stun.StunAttribute
import cn.ellerotta.ktcalls.stun.StunMessage
import cn.ellerotta.ktcalls.stun.StunTransactions
import cn.ellerotta.ktcalls.stun.TurnClient
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Random

/** a stun or turn server for ice, an ip literal; a turn one has long-term credentials */
data class IceServer(val address: InetSocketAddress, val turn: Boolean, val username: String = "", val password: String = "")

/**
 * a full ice agent for one udp component (rfc 8445) on [loop]. it gathers host candidates from one socket per address
 * family, server reflexive ones from the stun servers and relayed ones from the turn servers ([relayOnly] keeps only
 * these; their related address is masked, never the turn-mapped one), pairs them with the peer's, checks pairs every
 * [PACING_MS] by priority with triggered checks first, answers the peer's checks (peer reflexive candidates, role
 * conflicts by tiebreaker), and selects a pair: the controlling side nominates the best one that worked with
 * use-candidate, the controlled side takes the peer's nomination and sends on the best working pair until then. the
 * selected pair is kept alive with a check every 2.5 s; nothing heard on it for 3 s is [State.Disconnected] (another
 * working pair takes over), 8 s of that [State.Failed]
 */
class IceAgent(
    private val loop: EventLoop,
    private val network: UdpNetwork,
    private val servers: List<IceServer>,
    private val relayOnly: Boolean,
    controlling: Boolean,
    private val listener: Listener,
    private val random: Random = SecureRandom(),
) {
    enum class State { New, Checking, Connected, Disconnected, Failed, Closed }

    interface Listener {
        fun onLocalCandidate(candidate: IceCandidate)
        fun onStateChanged(state: State)

        /** a packet that is not stun from the peer on a pair this agent knows */
        fun onPacket(data: ByteArray)

        /** the kind of the pair now selected: "host", "srflx", "prflx" or "relay" for each side */
        fun onSelectedPair(local: IceCandidate.Type, remote: IceCandidate.Type) = Unit
    }

    private inner class Source(val ipv6: Boolean, val socket: UdpSocket?, val turn: TurnClient?) {
        var candidate: IceCandidate? = null

        fun send(to: InetSocketAddress, data: ByteArray) {
            if (turn != null) turn.send(to, data) else socket?.send(to, data)
        }
    }

    private enum class PairState { Waiting, InProgress, Succeeded, Failed }

    private inner class Pair(val source: Source, val remote: IceCandidate) {
        var state = PairState.Waiting
        var nominated = false
        var remoteNominated = false
        var lastReceived = 0L
        var lastCheck = 0L
        val priority: Long
            get() {
                val local = source.candidate?.priority ?: 0
                val g = if (controlling) local else remote.priority
                val d = if (controlling) remote.priority else local
                return (minOf(g, d) shl 32) + 2 * maxOf(g, d) + if (g > d) 1 else 0
            }
    }

    var localUfrag: String = token(8)
        private set
    var localPassword: String = token(24)
        private set
    var controlling: Boolean = controlling
        private set
    var state: State = State.New
        private set

    private val tiebreaker = random.nextLong()
    private val transactions = StunTransactions(loop)
    private val sockets = ArrayList<UdpSocket>()
    private val direct = HashMap<Boolean, Source>()
    private val relays = ArrayList<Source>()
    private val allocations = ArrayList<Source>()
    private val localCandidates = ArrayList<IceCandidate>()
    private val remoteCandidates = ArrayList<IceCandidate>()
    private val pairs = ArrayList<Pair>()
    private val triggered = ArrayDeque<Pair>()
    private var remoteUfrag: String? = null
    private var remotePassword: String? = null
    private var selected: Pair? = null
    private var lastDataPair: Pair? = null
    private var nominating = false
    private var timer: Cancellable? = null
    private var lastKeepalive = 0L
    private var disconnectedSince = 0L
    private var lastRetry = 0L
    private var started = false
    private var responseFrom: InetSocketAddress? = null
    private var responseSource: Source? = null

    /** opens the sockets and gathers; candidates come one by one through [Listener.onLocalCandidate] */
    fun start() {
        if (started) return
        started = true
        gather()
        tick()
    }

    fun setRemoteCredentials(ufrag: String, password: String) {
        if (ufrag == remoteUfrag && password == remotePassword) return
        val restart = remoteUfrag != null
        remoteUfrag = ufrag
        remotePassword = password
        if (restart) {
            // the peer restarted ice: its old candidates and every pair with them are gone
            remoteCandidates.clear()
            pairs.clear()
            triggered.clear()
            selected = null
            nominating = false
            disconnectedSince = 0
            setState(State.Checking)
        }
        if (state == State.New) setState(State.Checking)
    }

    fun addRemoteCandidate(candidate: IceCandidate) {
        if (remoteCandidates.any { it.address == candidate.address }) return
        remoteCandidates += candidate
        sourcesFor(candidate.ipv6).forEach { pairWith(it, candidate) }
    }

    /**
     * [data] to the peer on the selected pair (the best working one before a nomination), or before any on the pair the
     * peer's last packet came on, so a dtls answer finds its way; false without one
     */
    fun send(data: ByteArray): Boolean {
        val pair = selected ?: lastDataPair?.takeIf { it in pairs } ?: return false
        pair.source.send(pair.remote.address, data)
        return true
    }

    /** new credentials and candidates after a network change or an ice failure; the peer needs them in a new offer */
    fun restart() {
        closeSockets()
        localUfrag = token(8)
        localPassword = token(24)
        remoteUfrag = null
        remotePassword = null
        remoteCandidates.clear()
        localCandidates.clear()
        pairs.clear()
        triggered.clear()
        selected = null
        lastDataPair = null
        nominating = false
        disconnectedSince = 0
        setState(State.New)
        gather()
    }

    fun close() {
        if (state == State.Closed) return
        setState(State.Closed)
        timer?.cancel()
        closeSockets()
    }

    private fun closeSockets() {
        transactions.cancelAll()
        allocations.forEach { it.turn?.close() }
        allocations.clear()
        relays.clear()
        direct.clear()
        sockets.forEach { it.close() }
        sockets.clear()
    }

    // gathering

    private fun gather() {
        for (ipv6 in listOf(false, true)) {
            var socket: UdpSocket? = null
            socket = network.open(ipv6) { from, data -> loop.post { socket?.let { onSocketPacket(it, from, data) } } } ?: continue
            sockets += socket
            val hosts = network.hostAddresses().filter { (it.address.size == 16) == ipv6 }
            val source = Source(ipv6, socket, null)
            hosts.forEachIndexed { index, address ->
                val candidate = IceCandidate(
                    foundation = "1${if (ipv6) 6 else 4}$index",
                    priority = IceCandidate.priority(IceCandidate.Type.Host, localPreference(ipv6, index)),
                    address = InetSocketAddress(address, socket.localPort),
                    type = IceCandidate.Type.Host,
                )
                if (index == 0) source.candidate = candidate
                if (!relayOnly) addLocal(candidate)
            }
            if (!relayOnly && hosts.isNotEmpty()) {
                direct[ipv6] = source
                remoteCandidates.filter { it.ipv6 == ipv6 }.forEach { pairWith(source, it) }
            }
            servers.filter { (it.address.address.address.size == 16) == ipv6 }.forEachIndexed { index, server ->
                if (server.turn) allocate(socket, server, index) else if (!relayOnly) reflexive(socket, server, index)
            }
        }
    }

    private fun localPreference(ipv6: Boolean, index: Int) = (if (ipv6) 65_000 else 64_000) - index

    private fun addLocal(candidate: IceCandidate) {
        if (localCandidates.any { it.address == candidate.address }) return
        localCandidates += candidate
        listener.onLocalCandidate(candidate)
    }

    private fun reflexive(socket: UdpSocket, server: IceServer, index: Int) {
        val request = StunMessage(StunMessage.BINDING, StunMessage.REQUEST)
        val bytes = request.encode()
        transactions.start(request, { socket.send(server.address, bytes) }, onResponse = { response ->
            val mapped = response.xorAddress(StunMessage.XOR_MAPPED_ADDRESS) ?: return@start
            addReflexive(socket, mapped, index)
        }, rtoMs = 500, tries = 4)
    }

    private fun addReflexive(socket: UdpSocket, mapped: InetSocketAddress, index: Int) {
        if (relayOnly || localCandidates.any { it.address == mapped }) return
        val base = direct[socket.ipv6]?.candidate ?: return
        addLocal(
            IceCandidate(
                foundation = "2${if (socket.ipv6) 6 else 4}$index",
                priority = IceCandidate.priority(IceCandidate.Type.ServerReflexive, localPreference(socket.ipv6, 0)),
                address = mapped,
                type = IceCandidate.Type.ServerReflexive,
                related = base.address,
            ),
        )
    }

    private fun allocate(socket: UdpSocket, server: IceServer, index: Int) {
        lateinit var source: Source
        val turn = TurnClient(loop, socket, server.address, server.username, server.password, object : TurnClient.Listener {
            override fun onAllocated(relayed: InetSocketAddress, mapped: InetSocketAddress?) {
                if (mapped != null) addReflexive(socket, mapped, 50 + index)
                val candidate = IceCandidate(
                    foundation = "3${if (socket.ipv6) 6 else 4}$index",
                    priority = IceCandidate.priority(IceCandidate.Type.Relay, localPreference(socket.ipv6, index)),
                    address = relayed,
                    type = IceCandidate.Type.Relay,
                    related = IceCandidate.maskedRelated(socket.ipv6),
                )
                source.candidate = candidate
                relays += source
                addLocal(candidate)
                remoteCandidates.filter { it.ipv6 == socket.ipv6 }.forEach { pairWith(source, it) }
            }

            override fun onFailed(reason: String) {
                relays.remove(source)
                pairs.removeAll { it.source === source }
                if (selected?.source === source) selected = null
            }

            override fun onData(peer: InetSocketAddress, data: ByteArray) = onPeerPacket(source, peer, data)
        })
        source = Source(socket.ipv6, socket, turn)
        allocations += source
        turn.start()
    }

    // packets

    private fun onSocketPacket(socket: UdpSocket, from: InetSocketAddress, data: ByteArray) {
        if (socket !in sockets) return
        val turn = allocations.firstOrNull { it.socket === socket && it.turn?.server == from }?.turn
        if (turn != null && turn.handle(data)) return
        if (turn != null || servers.any { it.address == from }) {
            // a binding answer of a stun server that is also a turn server
            StunMessage.parse(data)?.let { transactions.handle(it) }
            return
        }
        val source = direct[socket.ipv6] ?: return
        onPeerPacket(source, from, data)
    }

    private fun onPeerPacket(source: Source, from: InetSocketAddress, data: ByteArray) {
        if (StunMessage.isStun(data)) {
            val message = StunMessage.parse(data) ?: return
            if (message.isRequest) {
                onRequest(source, from, message, data)
            } else if (!message.isIndication) {
                responseFrom = from
                responseSource = source
                transactions.handle(message)
                responseFrom = null
                responseSource = null
            }
            return
        }
        val pair = pairs.firstOrNull { it.source === source && it.remote.address == from } ?: return
        pair.lastReceived = loop.now()
        lastDataPair = pair
        listener.onPacket(data)
    }

    private fun onRequest(source: Source, from: InetSocketAddress, request: StunMessage, raw: ByteArray) {
        if (request.method != StunMessage.BINDING) return
        if (request.has(StunMessage.FINGERPRINT) && !StunMessage.verifyFingerprint(raw)) return
        val username = request.string(StunMessage.USERNAME) ?: return
        if (!username.startsWith("$localUfrag:")) return
        if (!request.verifyIntegrity(localPassword.toByteArray())) return
        val theirControlling = request.long(StunMessage.ICE_CONTROLLING)
        val theirControlled = request.long(StunMessage.ICE_CONTROLLED)
        if (controlling && theirControlling != null) {
            if (java.lang.Long.compareUnsigned(tiebreaker, theirControlling) >= 0) return respondError(source, from, request, ROLE_CONFLICT)
            switchRole(false)
        } else if (!controlling && theirControlled != null) {
            if (java.lang.Long.compareUnsigned(tiebreaker, theirControlled) >= 0) switchRole(true) else return respondError(source, from, request, ROLE_CONFLICT)
        }
        val response = StunMessage(
            StunMessage.BINDING,
            StunMessage.SUCCESS,
            request.transactionId,
            listOf(StunAttribute(StunMessage.XOR_MAPPED_ADDRESS, StunMessage.encodeXorAddress(from, request.transactionId))),
        )
        source.send(from, response.encode(localPassword.toByteArray(), fingerprint = true))
        val remote = remoteCandidates.firstOrNull { it.address == from } ?: IceCandidate(
            foundation = "p${remoteCandidates.size}",
            priority = (request.int(StunMessage.PRIORITY)?.toLong() ?: 0L) and 0xffffffffL,
            address = from,
            type = IceCandidate.Type.PeerReflexive,
        ).also { remoteCandidates += it }
        val pair = pairs.firstOrNull { it.source === source && it.remote.address == from } ?: pairWith(source, remote) ?: return
        pair.lastReceived = loop.now()
        if (request.has(StunMessage.USE_CANDIDATE) && !controlling) {
            pair.remoteNominated = true
            if (pair.state == PairState.Succeeded) select(pair, nominated = true)
        }
        if (pair.state == PairState.Waiting || pair.state == PairState.Failed) {
            pair.state = PairState.Waiting
            if (pair !in triggered) triggered.addLast(pair)
        }
    }

    private fun respondError(source: Source, from: InetSocketAddress, request: StunMessage, code: Int) {
        val response = StunMessage(
            StunMessage.BINDING,
            StunMessage.ERROR,
            request.transactionId,
            listOf(StunAttribute(StunMessage.ERROR_CODE, StunMessage.errorCodeValue(code, "Role Conflict"))),
        )
        source.send(from, response.encode(localPassword.toByteArray(), fingerprint = true))
    }

    private fun switchRole(nowControlling: Boolean) {
        if (controlling == nowControlling) return
        controlling = nowControlling
        nominating = false
        pairs.forEach { it.nominated = false }
    }

    // pairs and checks

    private fun sourcesFor(ipv6: Boolean): List<Source> = listOfNotNull(direct[ipv6]) + relays.filter { it.ipv6 == ipv6 }

    private fun pairWith(source: Source, remote: IceCandidate): Pair? {
        if (pairs.size >= MAX_PAIRS) return null
        if (pairs.any { it.source === source && it.remote.address == remote.address }) return null
        source.turn?.permit(remote.address.address)
        return Pair(source, remote).also { pairs += it }
    }

    private fun tick() {
        timer = loop.schedule(PACING_MS) {
            if (state == State.Closed) return@schedule
            if (remotePassword != null) {
                nextCheck()
                keepalive()
                liveness()
            }
            tick()
        }
    }

    private fun nextCheck() {
        val pair = triggered.removeFirstOrNull()
            ?: pairs.filter { it.state == PairState.Waiting }.maxByOrNull { it.priority }
            ?: return
        check(pair, nominate = false)
    }

    private fun check(pair: Pair, nominate: Boolean) {
        val ufrag = remoteUfrag ?: return
        val password = remotePassword ?: return
        if (pair.state != PairState.Succeeded) pair.state = PairState.InProgress
        pair.lastCheck = loop.now()
        val sourcePriority = pair.source.candidate?.priority ?: 0
        val prflx = (IceCandidate.Type.PeerReflexive.preference.toLong() shl 24) or (sourcePriority and 0xffffff)
        val attributes = buildList {
            add(StunAttribute(StunMessage.USERNAME, "$ufrag:$localUfrag".toByteArray()))
            add(StunAttribute(StunMessage.PRIORITY, StunMessage.intValue(prflx.toInt())))
            add(StunAttribute(if (controlling) StunMessage.ICE_CONTROLLING else StunMessage.ICE_CONTROLLED, StunMessage.longValue(tiebreaker)))
            if (nominate) add(StunAttribute(StunMessage.USE_CANDIDATE, ByteArray(0)))
        }
        val request = StunMessage(StunMessage.BINDING, StunMessage.REQUEST, attributes = attributes)
        val bytes = request.encode(password.toByteArray(), fingerprint = true)
        transactions.start(request, { pair.source.send(pair.remote.address, bytes) }, onResponse = { response ->
            if (pair !in pairs) return@start
            if (responseFrom != pair.remote.address || responseSource !== pair.source) {
                if (pair.state != PairState.Succeeded) pair.state = PairState.Failed
                return@start
            }
            when {
                response.isSuccess -> {
                    if (!response.verifyIntegrity(password.toByteArray())) return@start
                    pair.state = PairState.Succeeded
                    pair.lastReceived = loop.now()
                    when {
                        controlling && nominate -> {
                            nominating = false
                            select(pair, nominated = true)
                        }
                        !controlling && pair.remoteNominated -> select(pair, nominated = true)
                        else -> provisional()
                    }
                }
                response.errorCode == ROLE_CONFLICT -> {
                    switchRole(!controlling)
                    pair.state = PairState.Waiting
                    if (nominate) nominating = false
                    triggered.addLast(pair)
                }
                else -> if (pair.state != PairState.Succeeded) pair.state = PairState.Failed
            }
        }, onTimeout = {
            if (pair.state != PairState.Succeeded) pair.state = PairState.Failed
            if (nominate) nominating = false
        }, rtoMs = 250, maxIntervalMs = 1_000, tries = 6)
    }

    // the best working pair carries media until a nomination; the controlling side nominates it shortly after
    private fun provisional() {
        val best = pairs.filter { it.state == PairState.Succeeded }.maxByOrNull { it.priority } ?: return
        val current = selected
        if (current == null || (!current.nominated && current !== best)) select(best, nominated = false)
        if (controlling && !nominating && selected?.nominated != true) {
            nominating = true
            loop.schedule(NOMINATION_DELAY_MS) {
                val choice = pairs.filter { it.state == PairState.Succeeded }.maxByOrNull { it.priority }
                if (choice == null || !controlling || state == State.Closed) {
                    nominating = false
                } else {
                    check(choice, nominate = true)
                }
            }
        }
    }

    private fun select(pair: Pair, nominated: Boolean) {
        val changed = selected !== pair
        selected = pair
        if (nominated) {
            pairs.forEach { it.nominated = false }
            pair.nominated = true
        }
        if (changed) listener.onSelectedPair(pair.source.candidate?.type ?: IceCandidate.Type.Host, pair.remote.type)
        disconnectedSince = 0
        setState(State.Connected)
    }

    private fun keepalive() {
        val now = loop.now()
        if (now - lastKeepalive < KEEPALIVE_MS) return
        lastKeepalive = now
        selected?.let { check(it, nominate = controlling && it.nominated) }
        // the other working pairs less often, so one can take over
        pairs.filter { it.state == PairState.Succeeded && it !== selected && now - it.lastCheck >= BACKUP_KEEPALIVE_MS }.forEach { check(it, false) }
    }

    private fun liveness() {
        val pair = selected ?: return
        val now = loop.now()
        if (now - pair.lastReceived <= SILENCE_MS) {
            if (state == State.Disconnected) setState(State.Connected)
            disconnectedSince = 0
            return
        }
        // another working pair heard from lately takes over
        val other = pairs.filter { it !== pair && it.state == PairState.Succeeded && now - it.lastReceived <= SILENCE_MS }.maxByOrNull { it.priority }
        if (other != null) {
            if (controlling) check(other, nominate = true) else select(other, nominated = false)
            return
        }
        if (disconnectedSince == 0L) {
            disconnectedSince = now
            setState(State.Disconnected)
        }
        if (now - lastRetry >= RETRY_MS) {
            lastRetry = now
            pairs.filter { it.state == PairState.Failed }.forEach { it.state = PairState.Waiting }
        }
        if (now - disconnectedSince >= FAIL_MS) setState(State.Failed)
    }

    private fun setState(new: State) {
        if (state == new || state == State.Closed) return
        state = new
        listener.onStateChanged(new)
    }

    private fun token(length: Int): String = buildString { repeat(length) { append(ALPHABET[random.nextInt(ALPHABET.length)]) } }

    companion object {
        const val PACING_MS = 50L
        private const val KEEPALIVE_MS = 2_500L
        private const val BACKUP_KEEPALIVE_MS = 10_000L
        private const val SILENCE_MS = 3_000L
        private const val RETRY_MS = 5_000L
        private const val FAIL_MS = 8_000L
        private const val NOMINATION_DELAY_MS = 300L
        private const val MAX_PAIRS = 100
        private const val ROLE_CONFLICT = 487
        private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    }
}
