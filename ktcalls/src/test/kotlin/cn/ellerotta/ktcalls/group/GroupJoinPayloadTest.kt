package cn.ellerotta.ktcalls.group

import cn.ellerotta.ktcalls.ice.IceCandidate
import cn.ellerotta.ktcalls.net.FakeInternet.Companion.address
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GroupJoinPayloadTest {
    @Test
    fun thePayloadIsWrittenAsJson11Does() {
        val fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
        // an ssrc above 2^31 goes out as the signed int32 tgcalls casts it to
        assertEquals(
            "{\"fingerprints\": [{\"fingerprint\": \"$fingerprint\", \"hash\": \"sha-256\", \"setup\": \"passive\"}], " +
                "\"pwd\": \"a+b/cdefghijklmnopqrstuv\", \"ssrc\": -1294967296, \"ufrag\": \"Xw3f9kLm\"}",
            GroupJoinPayload.serialize(3_000_000_000L, "Xw3f9kLm", "a+b/cdefghijklmnopqrstuv", fingerprint),
        )
        assertEquals(
            "{\"fingerprints\": [{\"fingerprint\": \"AA\", \"hash\": \"sha-256\", \"setup\": \"passive\"}], \"pwd\": \"p\\\"w\\\\d\", \"ssrc\": 12345, \"ufrag\": \"u\"}",
            GroupJoinPayload.serialize(12345, "u", "p\"w\\d", "AA"),
        )
    }

    @Test
    fun anAnswerGivesTheTransport() {
        val answer = """
            {"transport": {"candidates": [
              {"generation": "0", "component": "1", "protocol": "udp", "port": "32000", "ip": "91.108.9.10", "foundation": "1", "id": "5d1f3a2b1c", "priority": "2130706431", "type": "host", "network": "0"},
              {"generation": "0", "component": "1", "protocol": "tcp", "port": "443", "ip": "91.108.9.10", "foundation": "2", "id": "5d1f3a2b1d", "priority": "1694498815", "type": "host", "network": "0", "tcptype": "passive"},
              {"generation": "0", "component": "1", "protocol": "udp", "port": "32001", "ip": "2001:67c:4e8:f004::a", "foundation": "3", "id": "5d1f3a2b1e", "priority": "2130706175", "type": "srflx", "network": "0", "rel-addr": "10.0.0.5", "rel-port": "32001"},
              {"generation": "0", "component": "1", "protocol": "udp", "port": "x", "ip": "91.108.9.10", "foundation": "4", "id": "5d1f3a2b1f", "priority": "1", "type": "host", "network": "0"}
            ], "xmlns": "urn:xmpp:jingle:transports:ice-udp:1", "ufrag": "1a2b3c4d5e6f7g", "rtcp-mux": true, "pwd": "0123456789abcdefghijklmn",
              "fingerprints": [{"fingerprint": "AA:BB:CC", "setup": "active", "hash": "sha-256"}]},
             "video": {"endpoint": "abc", "payload-types": [{"id": 100, "name": "VP8", "clockrate": 90000}], "rtp-hdrexts": [], "server_sources": [-1]}}
        """.trimIndent()
        val parsed = GroupJoinPayload.parse(answer) as GroupAnswer.Rtc
        assertEquals("1a2b3c4d5e6f7g", parsed.ufrag)
        assertEquals("0123456789abcdefghijklmn", parsed.pwd)
        assertEquals(GroupFingerprint("sha-256", "AA:BB:CC", "active"), parsed.fingerprint)
        assertEquals(
            listOf(
                IceCandidate("1", 2130706431, address("91.108.9.10", 32000), IceCandidate.Type.Host),
                IceCandidate("3", 2130706175, address("2001:67c:4e8:f004::a", 32001), IceCandidate.Type.ServerReflexive, address("10.0.0.5", 32001)),
            ),
            parsed.candidates,
        )
    }

    @Test
    fun streamsAndNonsenseAreToldApart() {
        assertEquals(GroupAnswer.Stream(rtmp = false), GroupJoinPayload.parse("{\"stream\": true}"))
        assertEquals(GroupAnswer.Stream(rtmp = true), GroupJoinPayload.parse("{\"stream\": true, \"rtmp\": true}"))
        assertNull(GroupJoinPayload.parse("not json"))
        assertNull(GroupJoinPayload.parse("{}"))
        assertNull("no sha-256 fingerprint", GroupJoinPayload.parse("{\"transport\": {\"ufrag\": \"u\", \"pwd\": \"p\", \"fingerprints\": [], \"candidates\": []}}"))
    }
}
