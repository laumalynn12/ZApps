package com.zapp.app.re

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.zapp.app.MainActivity
import com.zapp.app.R

/**
 * Keeps the process alive while the user switches apps or turns off the screen
 * with the RE Studio MCP server active.
 */
class ReMcpForegroundService : Service() {

    private val statusListener: (ReMcpServer.McpServerStatus) -> Unit = { st ->
        if (!st.running) {
            stopServiceCleanly()
        } else {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.notify(NOTIF_ID, buildNotification(st))
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        ReMcpController.addListener(statusListener)
    }

    override fun onDestroy() {
        ReMcpController.removeListener(statusListener)
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            ReMcpController.server.stop()
            stopServiceCleanly()
            return START_NOT_STICKY
        }

        val st = ReMcpController.server.status()
        if (!st.running) {
            stopServiceCleanly()
            return START_NOT_STICKY
        }

        val notif = buildNotification(st)
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, notif, fgType)
        } catch (_: Throwable) {
            // Fallback for OEMs with strict background start restrictions; server stays best-effort.
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun stopServiceCleanly() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "RE Studio MCP Server",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Keeps the RE Studio MCP HTTP/SSE server active in background"
                    setShowBadge(false)
                }
                nm.createNotificationChannel(ch)
            }
        }
    }

    private fun buildNotification(st: ReMcpServer.McpServerStatus): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            101,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, ReMcpForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            102,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val clientNote = if (st.activeClients > 0) " • ${st.activeClients} client(s)" else ""
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_re_studio)
            .setContentTitle("RE Studio MCP Running")
            .setContentText("${st.sseUrl}$clientNote")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPi)
            .addAction(0, "Stop", stopPi)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "zapp_re_mcp_channel"
        private const val NOTIF_ID = 4108
        private const val ACTION_STOP = "com.zapp.app.re.MCP_STOP"

        fun startOrUpdate(context: Context) {
            val intent = Intent(context, ReMcpForegroundService::class.java)
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, ReMcpForegroundService::class.java))
            }
        }
    }
}
