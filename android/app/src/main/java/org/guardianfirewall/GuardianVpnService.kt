package org.guardianfirewall

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Locale

/**
 * Early-access DNS filter.
 * Only IPv4 UDP DNS packets addressed to the virtual DNS address are processed.
 */
class GuardianVpnService : VpnService() {
    @Volatile private var active = false
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var worker: Thread? = null
    @Volatile private var upstream: DatagramSocket? = null

    @Synchronized
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                stopSelfResult(startId)
            }
            ACTION_START -> {
                if (!active) startDnsFilter()
            }
            else -> {
                // Do not silently recreate a VPN after Android kills the process.
                stopVpn()
                stopSelfResult(startId)
            }
        }
        return START_NOT_STICKY
    }

    @Synchronized
    private fun startDnsFilter() {
        if (active) return
        try {
            createNotificationChannel()
            startForeground(NOTIFICATION_ID, buildNotification())

            val descriptor = Builder()
                .setSession("Guardian DNS Filter")
                .setMtu(1500)
                .addAddress(LOCAL_ADDRESS, 32)
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)
                .establish()

            if (descriptor == null) {
                markStopped()
                stopForeground(true)
                stopSelf()
                return
            }

            tun = descriptor
            active = true
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean("running", true)
                .apply()

            worker = Thread({ runPacketLoop(descriptor) }, "GuardianDnsWorker").apply {
                isDaemon = true
                start()
            }
        } catch (_: Exception) {
            stopVpn()
        }
    }

    private fun runPacketLoop(descriptor: ParcelFileDescriptor) {
        try {
            val input = FileInputStream(descriptor.fileDescriptor)
            val output = FileOutputStream(descriptor.fileDescriptor)
            val packetBuffer = ByteArray(32767)
            val socket = DatagramSocket()
            upstream = socket

            if (!protect(socket)) throw IllegalStateException("Could not protect upstream DNS socket")
            socket.soTimeout = 2500

            while (active && tun === descriptor) {
                val count = input.read(packetBuffer)
                if (count <= 0) continue
                val packet = packetBuffer.copyOf(count)
                val response = processDnsPacket(packet, socket) ?: continue
                output.write(response)
                output.flush()
            }
        } catch (_: Exception) {
            // Closing the TUN descriptor or socket during stop is expected.
        } finally {
            synchronized(this) {
                // An older worker must never stop a newer VPN session.
                if (tun === descriptor) {
                    active = false
                    tun = null
                    try { upstream?.close() } catch (_: Exception) { }
                    upstream = null
                    worker = null
                    try { descriptor.close() } catch (_: Exception) { }
                    markStopped()
                    stopForeground(true)
                    stopSelf()
                }
            }
        }
    }

    @Synchronized
    private fun stopVpn() {
        active = false
        val oldTun = tun
        tun = null
        try { upstream?.close() } catch (_: Exception) { }
        upstream = null
        try { oldTun?.close() } catch (_: Exception) { }
        worker?.interrupt()
        worker = null
        markStopped()
        stopForeground(true)
    }

    private fun markStopped() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean("running", false)
            .apply()
    }

    private fun processDnsPacket(packet: ByteArray, socket: DatagramSocket): ByteArray? {
        if (packet.size < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version != 4) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0f) * 4
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 8) return null
        if ((packet[9].toInt() and 0xff) != 17) return null

        val ipTotalLength = readU16(packet, 2)
        if (ipTotalLength < ipHeaderLength + 8 || ipTotalLength > packet.size) return null
        // DNS datagrams must not be fragmented: this small engine does not
        // reassemble IPv4 fragments and must not parse fragment payload as UDP.
        if ((readU16(packet, 6) and 0x3fff) != 0) return null
        if ((packet[16].toInt() and 0xff) != 10 ||
            (packet[17].toInt() and 0xff) != 111 ||
            (packet[18].toInt() and 0xff) != 0 ||
            (packet[19].toInt() and 0xff) != 2) return null

        val udpOffset = ipHeaderLength
        val sourcePort = readU16(packet, udpOffset)
        val destinationPort = readU16(packet, udpOffset + 2)
        val udpLength = readU16(packet, udpOffset + 4)
        if (destinationPort != 53 || udpLength < 20 ||
            udpOffset + udpLength > ipTotalLength) return null

        val dnsOffset = udpOffset + 8
        val dnsLength = udpLength - 8
        if (dnsLength < 12) return null
        val dnsQuery = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        // Accept only a single standard DNS question. Reject malformed, response,
        // multi-question, and unsupported opcode packets before forwarding.
        val domain = readQueryName(dnsQuery) ?: return null

        val blocked = BLOCKED_DOMAINS.any { domain == it || domain.endsWith(".$it") }
        val dnsResponse = if (blocked) {
            makeNxDomain(dnsQuery)
        } else {
            resolveDns(dnsQuery, socket) ?: return null
        }

        val sourceAddress = packet.copyOfRange(16, 20)
        val destinationAddress = packet.copyOfRange(12, 16)
        // A DNS reply must appear to come from the virtual DNS server and return to the app.
        // The previous order reversed these addresses, causing clients to reject valid replies.
        return buildIpv4UdpPacket(destinationAddress, sourceAddress, 53, sourcePort, dnsResponse)
    }

    /**
     * Try independent public resolvers and accept only a reply matching this query.
     * This prevents a delayed UDP reply from being mistaken for another app's DNS answer.
     */
    private fun resolveDns(query: ByteArray, socket: DatagramSocket): ByteArray? {
        val queryId = readU16(query, 0)
        val buffer = ByteArray(4096)
        for (resolver in UPSTREAM_DNS_SERVERS) {
            try {
                val address = InetAddress.getByName(resolver)
                socket.soTimeout = 1400
                socket.send(DatagramPacket(query, query.size, address, 53))
                val deadline = android.os.SystemClock.elapsedRealtime() + 1400L
                while (android.os.SystemClock.elapsedRealtime() < deadline && active) {
                    val reply = DatagramPacket(buffer, buffer.size)
                    socket.receive(reply)
                    if (reply.address == address && reply.port == 53 &&
                        reply.length >= 12 &&
                        readU16(buffer, 0) == queryId &&
                        isMatchingDnsReply(query, buffer, reply.length)) {
                        return buffer.copyOf(reply.length)
                    }
                }
            } catch (_: java.net.SocketTimeoutException) {
                // Try the next resolver.
            } catch (_: Exception) {
                if (!active) return null
                // A resolver may be unreachable; continue to the fallback.
            }
        }
        return null
    }

    private fun readQueryName(dns: ByteArray): String? {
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

    /**
     * A matching transaction ID alone is insufficient: another delayed response
     * could reuse it. Verify the response bit, one-question count, and exact
     * uncompressed question section (QNAME, QTYPE, and QCLASS).
     */
    private fun isMatchingDnsReply(query: ByteArray, reply: ByteArray, replyLength: Int): Boolean {
        if (query.size < 17 || replyLength < 17) return false
        val flags = readU16(reply, 2)
        if ((flags and 0x8000) == 0 || (flags and 0x7800) != 0) return false
        if (readU16(reply, 4) != 1) return false

        val queryEnd = questionEnd(query) ?: return false
        val replyEnd = questionEnd(reply, replyLength) ?: return false
        if (queryEnd != replyEnd) return false
        for (i in 12 until queryEnd) {
            if (query[i] != reply[i]) return false
        }
        return true
    }

    private fun questionEnd(data: ByteArray, limit: Int = data.size): Int? {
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

    private fun makeNxDomain(query: ByteArray): ByteArray {
        val response = query.copyOf()
        val oldFlags = readU16(query, 2)
        writeU16(response, 2, 0x8083 or (oldFlags and 0x0100))
        writeU16(response, 6, 0)
        writeU16(response, 8, 0)
        writeU16(response, 10, 0)
        return response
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
        for (i in 12 until 20 step 2) {
            sum += (((packet[i].toInt() and 0xff) shl 8) or
                (packet[i + 1].toInt() and 0xff)).toLong()
        }
        sum += 17L + length.toLong()
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += (((packet[i].toInt() and 0xff) shl 8) or
                (packet[i + 1].toInt() and 0xff)).toLong()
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
            sum += (((data[i].toInt() and 0xff) shl 8) or
                (data[i + 1].toInt() and 0xff)).toLong()
            i += 2
        }
        if (i < end) sum += ((data[i].toInt() and 0xff) shl 8).toLong()
        while ((sum shr 16) != 0L) sum = (sum and 0xffffL) + (sum shr 16)
        return sum.inv().toInt() and 0xffff
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(CHANNEL_ID, "Guardian DNS protection", NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder.setContentTitle("Guardian Firewall")
            .setContentText("Local DNS filtering is active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.guardianfirewall.START"
        const val ACTION_STOP = "org.guardianfirewall.STOP"
        private const val PREFS = "guardian"
        private const val CHANNEL_ID = "guardian_dns"
        private const val NOTIFICATION_ID = 41
        private const val LOCAL_ADDRESS = "10.111.0.1"
        private const val VIRTUAL_DNS = "10.111.0.2"
        private val UPSTREAM_DNS_SERVERS = listOf("1.1.1.1", "8.8.8.8")
        private val BLOCKED_DOMAINS = setOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adnxs.com", "adservice.google.com", "taboola.com", "outbrain.com"
        )
    }
}
