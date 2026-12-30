package org.guardianfirewall

import org.junit.Assert.*
import org.junit.Test

class DnsPacketCodecTest {
    private val client = byteArrayOf(192.toByte(), 0.toByte(), 2.toByte(), 10.toByte())

    private fun query(name: String = "example.com"): ByteArray {
        val labels = name.split(".").flatMap { label ->
            listOf(label.length.toByte()) + label.toByteArray(Charsets.US_ASCII).toList()
        }
        val dns = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        ) + labels.toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
        return ipv4Udp(client, byteArrayOf(10, 111, 0, 2), 53000, 53, dns)
    }

    private fun List<Byte>.toByteArray(): ByteArray = ByteArray(size) { this[it] }

    private fun ipv4Udp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, data: ByteArray): ByteArray {
        val p = ByteArray(28 + data.size)
        p[0] = 0x45
        put16(p, 2, p.size)
        p[8] = 64
        p[9] = 17
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        put16(p, 20, srcPort)
        put16(p, 22, dstPort)
        put16(p, 24, 8 + data.size)
        System.arraycopy(data, 0, p, 28, data.size)
        return p
    }

    private fun put16(p: ByteArray, at: Int, value: Int) {
        p[at] = (value ushr 8).toByte()
        p[at + 1] = value.toByte()
    }

    @Test fun parsesValidDnsQueryAndExtractsDomain() {
        val parsed = DnsPacketCodec.parseQuery(query())!!
        assertEquals("example.com", DnsPacketCodec.readQueryName(parsed.dnsQuery))
        assertEquals(53000, parsed.clientPort)
        assertArrayEquals(client, parsed.clientAddress)
    }

    @Test fun rejectsWrongDestinationAndNonDnsPackets() {
        val wrongDestination = query()
        wrongDestination[19] = 3
        assertNull(DnsPacketCodec.parseQuery(wrongDestination))

        val wrongPort = query()
        wrongPort[23] = 54
        assertNull(DnsPacketCodec.parseQuery(wrongPort))

        val tcp = query()
        tcp[9] = 6
        assertNull(DnsPacketCodec.parseQuery(tcp))
    }

    @Test fun rejectsFragmentedAndMalformedQueries() {
        val fragmented = query()
        fragmented[6] = 0x20
        assertNull(DnsPacketCodec.parseQuery(fragmented))

        val malformed = query()
        malformed[40] = 0x7f
        assertNull(DnsPacketCodec.parseQuery(malformed))
    }

    @Test fun createsAndValidatesNxdomainReply() {
        val parsed = DnsPacketCodec.parseQuery(query())!!
        val response = DnsPacketCodec.makeNxDomain(parsed.dnsQuery)
        assertTrue((DnsPacketCodec.readU16(response, 2) and 0x8000) != 0)
        assertEquals(3, DnsPacketCodec.readU16(response, 2) and 0x000f)
        assertTrue(DnsPacketCodec.isMatchingReply(parsed.dnsQuery, response))
    }

    @Test fun rejectsReplyForDifferentQuestion() {
        val first = DnsPacketCodec.parseQuery(query("example.com"))!!.dnsQuery
        val second = DnsPacketCodec.parseQuery(query("example.org"))!!.dnsQuery
        assertFalse(DnsPacketCodec.isMatchingReply(first, DnsPacketCodec.makeNxDomain(second)))
    }

    @Test fun buildsReplyWithCorrectVirtualDnsAndClientEndpoints() {
        val parsed = DnsPacketCodec.parseQuery(query())!!
        val dnsResponse = DnsPacketCodec.makeNxDomain(parsed.dnsQuery)
        val packet = DnsPacketCodec.buildReply(parsed.clientAddress, parsed.clientPort, dnsResponse)
        assertEquals(10, packet[12].toInt() and 0xff)
        assertEquals(2, packet[15].toInt() and 0xff)
        assertArrayEquals(client, packet.copyOfRange(16, 20))
        assertEquals(53, DnsPacketCodec.readU16(packet, 20))
        assertEquals(53000, DnsPacketCodec.readU16(packet, 22))
        assertEquals(dnsResponse.size, packet.size - 28)
        assertArrayEquals(dnsResponse, packet.copyOfRange(28, packet.size))
    }
}
