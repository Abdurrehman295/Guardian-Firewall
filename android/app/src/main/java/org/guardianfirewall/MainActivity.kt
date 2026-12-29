package org.guardianfirewall

import android.app.Activity
import android.os.Bundle
import android.graphics.Typeface
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(32, 48, 32, 32)
        }
        val title = TextView(this).apply {
            text = "Guardian Firewall"
            textSize = 28f
            setTypeface(null, Typeface.BOLD)
        }
        val status = TextView(this).apply {
            text = "Development preview"
            textSize = 18f
            setPadding(0, 24, 0, 16)
        }
        val detail = TextView(this).apply {
            text = "The Android traffic-filtering engine is not enabled in this build. This preview does not protect network traffic. Do not rely on it as a firewall."
            textSize = 16f
        }
        root.addView(title)
        root.addView(status)
        root.addView(detail)
        setContentView(root)
    }
}
