package com.zapp.app.terminal

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.core.app.NotificationCompat
import com.zapp.app.R

class DistroInstallNotifications(private val context: Context) {

    fun showProgress(distro: Distro, phase: InstallPhase) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        ensureChannel(nm)
        val notification = when (phase) {
            is InstallPhase.Downloading -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_downloading, distro.name))
                .setContentText(
                    context.getString(
                        R.string.distro_notif_download_detail,
                        phase.percent, phase.receivedMb, phase.totalMb,
                    )
                )
                .setSmallIcon(R.drawable.ic_settings)
                .setProgress(100, phase.percent, false)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            InstallPhase.Verifying -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_verifying, distro.name))
                .setContentText(context.getString(R.string.distro_notif_verifying_detail))
                .setSmallIcon(R.drawable.ic_settings)
                .setProgress(0, 0, true)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            is InstallPhase.Extracting -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_extracting, distro.name))
                .setContentText(phase.entry)
                .setSmallIcon(R.drawable.ic_settings)
                .setProgress(100, phase.percentFromCompressedBytes, false)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            InstallPhase.Finalizing -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_finalizing, distro.name))
                .setContentText(context.getString(R.string.distro_notif_finalizing_detail))
                .setSmallIcon(R.drawable.ic_settings)
                .setProgress(0, 0, true)
                .setOngoing(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            InstallPhase.Done -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_done, distro.name))
                .setContentText(context.getString(R.string.distro_notif_done_detail))
                .setSmallIcon(R.drawable.ic_settings)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            is InstallPhase.Failed -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_failed, distro.name))
                .setContentText(phase.message)
                .setSmallIcon(R.drawable.ic_settings)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .build()
            InstallPhase.Cancelled -> NotificationCompat.Builder(context, CHANNEL_ID)
                .setContentTitle(context.getString(R.string.distro_notif_cancelled, distro.name))
                .setContentText(context.getString(R.string.distro_notif_cancelled_detail))
                .setSmallIcon(R.drawable.ic_settings)
                .setAutoCancel(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .build()
            InstallPhase.Idle -> return
        }
        nm.notify(NOTIFICATION_ID_BASE + distro.id.hashCode(), notification)
        if (phase is InstallPhase.Done || phase is InstallPhase.Failed ||
            phase is InstallPhase.Cancelled
        ) {
        }
    }

    fun dismiss(distro: Distro) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(NOTIFICATION_ID_BASE + distro.id.hashCode())
    }

    private fun ensureChannel(nm: NotificationManager) {
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.distro_notif_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = context.getString(R.string.distro_notif_channel_desc)
            }
            nm.createNotificationChannel(channel)
        }
    }

    companion object {
        private const val CHANNEL_ID = "zapp_distro_install_channel"
        private const val NOTIFICATION_ID_BASE = 3100
    }
}
