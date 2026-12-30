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
        val parsed = DnsPacketCodec.parseQuery(packet) ?: return null
        val domain = DnsPacketCodec.readQueryName(parsed.dnsQuery) ?: return null
        val blocked = BLOCKED_DOMAINS.any { domain == it || domain.endsWith(".$it") }
        val dnsResponse = if (blocked) {
            DnsPacketCodec.makeNxDomain(parsed.dnsQuery)
        } else {
            resolveDns(parsed.dnsQuery, socket) ?: return null
        }
        return DnsPacketCodec.buildReply(parsed.clientAddress, parsed.clientPort, dnsResponse)
    }

    /**
     * Try independent public resolvers and accept only a reply matching this query.
     * This prevents a delayed UDP reply from being mistaken for another app's DNS answer.
     */
    private fun resolveDns(query: ByteArray, socket: DatagramSocket): ByteArray? {
        val queryId = DnsPacketCodec.readU16(query, 0)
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
                        DnsPacketCodec.readU16(buffer, 0) == queryId &&
                        DnsPacketCodec.isMatchingReply(query, buffer, reply.length)) {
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
