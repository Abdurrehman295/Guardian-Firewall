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
 *
 * Only IPv4 UDP DNS packets addressed to the private virtual DNS address are
 * processed. Other traffic is not routed through this VPN and is not inspected.
 */
class GuardianVpnService : VpnService() {
    @Volatile private var active = false
    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var upstream: DatagramSocket? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_START && !active) {
            createNotificationChannel()
            startForeground(NOTIFICATION_ID, buildNotification())
            startDnsFilter()
        }
        return START_STICKY
    }

    private fun startDnsFilter() {
        try {
            val descriptor = Builder()
                .setSession("Guardian DNS Filter")
                .setMtu(1500)
                .addAddress(LOCAL_ADDRESS, 32)
                .addDnsServer(VIRTUAL_DNS)
                .addRoute(VIRTUAL_DNS, 32)
                .establish()

            if (descriptor == null) {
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
            active = false
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean("running", false)
                .apply()
            stopSelf()
        }
    }

    private fun runPacketLoop(descriptor: ParcelFileDescriptor) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val packetBuffer = ByteArray(32767)

        try {
            val socket = DatagramSocket()
            upstream = socket
            if (!protect(socket)) {
                socket.close()
                return
            }
            socket.soTimeout = 2500

            while (active) {
                val count = input.read(packetBuffer)
                if (count <= 0) continue
                val packet = packetBuffer.copyOf(count)
                val response = processDnsPacket(packet, socket) ?: continue
                output.write(response)
                output.flush()
            }
        } catch (_: Exception) {
            // A closed TUN descriptor is expected when the user stops the VPN.
        } finally {
            active = false
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean("running", false)
                .apply()
            stopSelf()
        }
    }

    private fun processDnsPacket(packet: ByteArray, socket: DatagramSocket): ByteArray? {
        if (packet.size < 28) return null
        val version = (packet[0].toInt() ushr 4) and 0x0f
        if (version != 4) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0f) * 4
        if (ipHeaderLength < 20 || packet.size < ipHeaderLength + 8) return null
        if ((packet[9].toInt() and 0xff) != 17) return null // UDP only

        val udpOffset = ipHeaderLength
        val sourcePort = readU16(packet, udpOffset)
        val destinationPort = readU16(packet, udpOffset + 2)
        val udpLength = readU16(packet, udpOffset + 4)
        if (destinationPort != 53 || udpLength < 20 ||
            udpOffset + udpLength > packet.size) return null

        val dnsOffset = udpOffset + 8
        val dnsLength = udpLength - 8
        if (dnsLength < 12) return null
        val dnsQuery = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        val domain = readQueryName(dnsQuery) ?: return null

        val blocked = BLOCKED_DOMAINS.any {
            domain == it || domain.endsWith(".$it")
        }

        val dnsResponse = if (blocked) {
            makeNxDomain(dnsQuery)
        } else {
            try {
                val upstreamAddress = InetAddress.getByName(UPSTREAM_DNS)
                val request = DatagramPacket(
                    dnsQuery, dnsQuery.size, upstreamAddress, 53
                )
                socket.send(request)
                val buffer = ByteArray(4096)
                val reply = DatagramPacket(buffer, buffer.size)
                socket.receive(reply)
                buffer.copyOf(reply.length)
            } catch (_: Exception) {
                return null
            }
        }

        val sourceAddress = packet.copyOfRange(16, 20)
        val destinationAddress = packet.copyOfRange(12, 16)
        return buildIpv4UdpPacket(
            sourceAddress, destinationAddress, 53, sourcePort, dnsResponse
        )
    }

    private fun readQueryName(dns: ByteArray): String? {
        if (dns.size < 17) return null
        val labels = ArrayList<String>()
        var offset = 12
        while (offset < dns.size) {
            val length = dns[offset].toInt() and 0xff
            offset++
            if (length == 0) break
            if (length > 63 || offset + length > dns.size) return null
            // Compression pointers are not valid in the original question name.
            if ((length and 0xc0) != 0) return null
            labels.add(String(dns, offset, length, Charsets.US_ASCII))
            offset += length
        }
        if (labels.isEmpty() || offset + 4 > dns.size) return null
        return labels.joinToString(".").lowercase(Locale.ROOT).trimEnd('.')
    }

    private fun makeNxDomain(query: ByteArray): ByteArray {
        val response = query.copyOf()
        val oldFlags = readU16(query, 2)
        // QR=1, RA=1, RCODE=3 (NXDOMAIN); preserve the client's RD bit.
        val flags = 0x8083 or (oldFlags and 0x0100)
        writeU16(response, 2, flags)
        writeU16(response, 6, 0)  // answer count
        writeU16(response, 8, 0)  // authority count
        writeU16(response, 10, 0) // additional count
        return response
    }

    private fun buildIpv4UdpPacket(
        source: ByteArray,
        destination: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val packet = ByteArray(20 + udpLength)
        packet[0] = 0x45
        writeU16(packet, 2, packet.size)
        writeU16(packet, 4, 0)
        writeU16(packet, 6, 0)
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
        ((data[offset].toInt() and 0xff) shl 8) or
            (data[offset + 1].toInt() and 0xff)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = value.toByte()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "Guardian DNS protection",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java)
                .createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Guardian Firewall")
            .setContentText("Local DNS filtering is active")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        active = false
        try { tun?.close() } catch (_: Exception) { }
        try { upstream?.close() } catch (_: Exception) { }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putBoolean("running", false)
            .apply()
        stopForeground(true)
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "org.guardianfirewall.START"
        private const val PREFS = "guardian"
        private const val CHANNEL_ID = "guardian_dns"
        private const val NOTIFICATION_ID = 41
        private const val LOCAL_ADDRESS = "10.111.0.1"
        private const val VIRTUAL_DNS = "10.111.0.2"
        private const val UPSTREAM_DNS = "1.1.1.1"

        // Small starter ad/tracker list. This is not a malware intelligence feed.
        private val BLOCKED_DOMAINS = setOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adnxs.com",
            "adservice.google.com",
            "taboola.com",
            "outbrain.com"
        )
    }
}
