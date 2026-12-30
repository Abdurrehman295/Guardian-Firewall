package org.guardianfirewall

import java.util.Locale

/**
 * Pure JVM packet codec shared by the Android VPN service and unit tests.
 * It deliberately accepts only unfragmented IPv4/UDP DNS queries to 10.111.0.2.
 */
internal object DnsPacketCodec {
    data class QueryPacket(
        val dnsQuery: ByteArray,
        val clientAddress: ByteArray,
        val clientPort: Int
    )

    fun parseQuery(packet: ByteArray): QueryPacket? {
        if (packet.size < 28) return null
        if (((packet[0].toInt() ushr 4) and 0x0f) != 4) return null
        val ipHeaderLength = (packet[0].toInt() and 0x0f) * 4
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 8) return null
        if ((packet[9].toInt() and 0xff) != 17) return null
        val totalLength = readU16(packet, 2)
        if (totalLength < ipHeaderLength + 8 || totalLength > packet.size) return null
        if ((readU16(packet, 6) and 0x3fff) != 0) return null
        if ((packet[16].toInt() and 0xff) != 10 ||
            (packet[17].toInt() and 0xff) != 111 ||
            (packet[18].toInt() and 0xff) != 0 ||
            (packet[19].toInt() and 0xff) != 2) return null

        val udpOffset = ipHeaderLength
        val clientPort = readU16(packet, udpOffset)
        val udpLength = readU16(packet, udpOffset + 4)
        if (readU16(packet, udpOffset + 2) != 53 ||
            udpLength < 20 || udpOffset + udpLength != totalLength) return null

        val query = packet.copyOfRange(udpOffset + 8, udpOffset + udpLength)
        if (readQueryName(query) == null) return null
        return QueryPacket(query, packet.copyOfRange(12, 16), clientPort)
    }

    fun readQueryName(dns: ByteArray): String? {
        if (dns.size < 17 || readU16(dns, 4) != 1) return null
        val flags = readU16(dns, 2)
        if ((flags and 0x8000) != 0 || (flags and 0x7800) != 0) return null
        val labels = ArrayList<String>()
        var offset = 12
        while (offset < dns.size) {
            val length = dns[offset].toInt() and 0xff
            offset++
            if (length == 0) break
            if (length > 63 || offset + length > dns.size || (length and 0xc0) != 0) return null
            labels.add(String(dns, offset, length, Charsets.US_ASCII))
            offset += length
        }
        if (labels.isEmpty() || offset + 4 > dns.size) return null
        return labels.joinToString(".").lowercase(Locale.ROOT).trimEnd('.')
    }

    fun isMatchingReply(query: ByteArray, reply: ByteArray, replyLength: Int = reply.size): Boolean {
        if (query.size < 17 || replyLength < 17 || replyLength > reply.size) return false
        val flags = readU16(reply, 2)
        if ((flags and 0x8000) == 0 || (flags and 0x7800) != 0) return false
        if (readU16(reply, 4) != 1) return false
        val queryEnd = questionEnd(query, query.size) ?: return false
        val replyEnd = questionEnd(reply, replyLength) ?: return false
        if (queryEnd != replyEnd) return false
        for (i in 12 until queryEnd) if (query[i] != reply[i]) return false
        return readU16(query, 0) == readU16(reply, 0)
    }

    fun makeNxDomain(query: ByteArray): ByteArray {
        val response = query.copyOf()
        val oldFlags = readU16(query, 2)
        writeU16(response, 2, 0x8083 or (oldFlags and 0x0100))
        writeU16(response, 6, 0)
        writeU16(response, 8, 0)
        writeU16(response, 10, 0)
        return response
    }

    fun buildReply(clientAddress: ByteArray, clientPort: Int, dnsPayload: ByteArray): ByteArray =
        buildIpv4UdpPacket(byteArrayOf(10, 111, 0, 2), clientAddress, 53, clientPort, dnsPayload)

    fun readU16(data: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 1 >= data.size) return -1
        return ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)
    }

    private fun questionEnd(data: ByteArray, limit: Int): Int? {
        if (limit < 17 || readU16(data, 4) != 1) return null
        var offset = 12
        while (offset < limit) {
            val length = data[offset].toInt() and 0xff
            offset++
            if (length == 0) break
            if (length > 63 || offset + length > limit || (length and 0xc0) != 0) return null
            offset += length
        }
        if (offset + 4 > limit) return null
        return offset + 4
    }

    private fun buildIpv4UdpPacket(
        source: ByteArray, destination: ByteArray,
        sourcePort: Int, destinationPort: Int, payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val packet = ByteArray(20 + udpLength)
        packet[0] = 0x45
        writeU16(packet, 2, packet.size)
        packet[8] = 64
        packet[9] = 17
        System.arraycopy(source, 0, packet, 12, 4)
        System.arraycopy(destination, 0, packet, 16, 4)
        writeU16(packet, 10, checksum(packet, 0, 20))
        writeU16(packet, 20, sourcePort)
        writeU16(packet, 22, destinationPort)
        writeU16(packet, 24, udpLength)
        System.arraycopy(payload, 0, packet, 28, payload.size)
        writeU16(packet, 26, udpChecksum(packet, 20, udpLength))
        return packet
    }

    private fun udpChecksum(packet: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        for (i in 12 until 20 step 2) sum += (((packet[i].toInt() and 0xff) shl 8) or (packet[i + 1].toInt() and 0xff)).toLong()
        sum += 17L + length.toLong()
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += (((packet[i].toInt() and 0xff) shl 8) or (packet[i + 1].toInt() and 0xff)).toLong()
            i += 2
        }
        if (i < end) sum += ((packet[i].toInt() and 0xff) shl 8).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xffffL) + (sum shr 16)
        val result = sum.inv().toInt() and 0xffff
        return if (result == 0) 0xffff else result
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += (((data[i].toInt() and 0xff) shl 8) or (data[i + 1].toInt() and 0xff)).toLong()
            i += 2
        }
        if (i < end) sum += ((data[i].toInt() and 0xff) shl 8).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xffffL) + (sum shr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }
}
