package org.guardianfirewall

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var toggle: Button
    private val handler = Handler(Looper.getMainLooper())
    private var startRequestedAt = 0L
    private var startRequested = false

    private val statePoll = object : Runnable {
        override fun run() {
            refreshState()
            if (startRequested) {
                val running = getSharedPreferences(PREFS, MODE_PRIVATE)
                    .getBoolean("running", false)
                if (running) {
                    startRequested = false
                } else if (SystemClock.elapsedRealtime() - startRequestedAt > 10000L) {
                    startRequested = false
                    status.text = "Startup not confirmed. VPN is not reported as active."
                    toggle.text = "Start DNS filter"
                }
            }
            handler.postDelayed(this, 700L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        render()
    }

    override fun onResume() {
        super.onResume()
        refreshState()
        handler.removeCallbacks(statePoll)
        handler.post(statePoll)
    }

    override fun onPause() {
        handler.removeCallbacks(statePoll)
        super.onPause()
    }

    private fun render() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.TOP
            setPadding(28, 44, 28, 28)
        }
        val title = TextView(this).apply {
            text = "Guardian Firewall"
            textSize = 28f
            setTypeface(null, android.graphics.Typeface.BOLD)
        }
        status = TextView(this).apply {
            textSize = 18f
            setPadding(0, 28, 0, 12)
        }
        val details = TextView(this).apply {
            textSize = 15f
            text = "Early access: local DNS filtering only. Guardian routes DNS requests through this phone and checks a small on-device blocklist. Other network traffic is not inspected or filtered. This is not a complete firewall or antivirus."
        }
        toggle = Button(this).apply {
            textSize = 16f
            setOnClickListener { toggleProtection() }
        }
        val note = TextView(this).apply {
            textSize = 13f
            setPadding(0, 22, 0, 0)
            text = "No account or remote server is required. DNS requests that are not blocked are forwarded to Cloudflare DNS (1.1.1.1). If an app loses connectivity, stop filtering and report the issue."
        }
        root.addView(title)
        root.addView(status)
        root.addView(toggle)
        root.addView(details)
        root.addView(note)
        setContentView(root)
        refreshState()
    }

    private fun refreshState() {
        val running = getSharedPreferences(PREFS, MODE_PRIVATE)
            .getBoolean("running", false)
        if (running) {
            startRequested = false
            status.text = "DNS filter: running"
            toggle.text = "Stop DNS filter"
        } else if (startRequested) {
            status.text = "Starting DNS filter…"
            toggle.text = "Cancel start / Stop"
        } else {
            status.text = "DNS filter: stopped"
            toggle.text = "Start DNS filter"
        }
    }

    private fun toggleProtection() {
        val running = getSharedPreferences(PREFS, MODE_PRIVATE)
            .getBoolean("running", false)
        if (running || startRequested) {
            startRequested = false
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean("running", false).apply()
            val stopIntent = Intent(this, GuardianVpnService::class.java)
                .setAction(GuardianVpnService.ACTION_STOP)
            startService(stopIntent)
            status.text = "Stopping DNS filter…"
            toggle.text = "Stopping…"
            handler.postDelayed({ refreshState() }, 700L)
            return
        }

        // Strict Private DNS (for example AdGuard DNS-over-TLS) cannot be
        // transparently chained by this early DNS-only VPN. Refuse to start
        // rather than silently breaking browser name resolution.
        val privateDnsMode = Settings.Global.getString(contentResolver, "private_dns_mode")
        val privateDnsProvider = Settings.Global.getString(contentResolver, "private_dns_specifier")
        if (privateDnsMode == "hostname" && !privateDnsProvider.isNullOrBlank()) {
            status.text = "AdGuard Private DNS is enabled. This Guardian version cannot safely run alongside encrypted Private DNS. Keep Guardian stopped to preserve browsing."
            toggle.text = "Start DNS filter"
            return
        }

        val consentIntent = VpnService.prepare(this)
        if (consentIntent != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(consentIntent, VPN_REQUEST)
        } else {
            startGuardianService()
        }
    }

    @Deprecated("Uses the platform VPN consent result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST && resultCode == RESULT_OK) {
            startGuardianService()
        }
    }

    private fun startGuardianService() {
        startRequested = true
        startRequestedAt = SystemClock.elapsedRealtime()
        val intent = Intent(this, GuardianVpnService::class.java)
            .setAction(GuardianVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        status.text = "Starting DNS filter…"
        toggle.text = "Cancel start / Stop"
    }

    companion object {
        private const val VPN_REQUEST = 4107
        private const val PREFS = "guardian"
    }
}
