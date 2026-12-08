package com.zapp.app.terminal

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.os.VibrationEffect
import android.os.Vibrator
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.termux.shared.termux.terminal.TermuxTerminalSessionClientBase
import com.termux.terminal.TerminalSession
import com.zapp.app.MainActivity
import com.zapp.app.R
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CopyOnWriteArraySet

class TerminalService : Service() {

    interface SessionEventListener {
        fun onSessionFinished(info: TerminalSessionInfo, remainingCount: Int)
        fun onSessionListChanged(sessions: List<TerminalSessionInfo>)
        fun onSessionTitleChanged(info: TerminalSessionInfo)
        fun onTextChanged(info: TerminalSessionInfo)
    }

    inner class LocalBinder : Binder() {
        fun service(): TerminalService = this@TerminalService
    }

    private val binder = LocalBinder()
    private val sessions = CopyOnWriteArrayList<TerminalSessionInfo>()
    private val listeners = CopyOnWriteArraySet<SessionEventListener>()
    private var nativeLoaded = false
    private var currentHandle: String? = null

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_KILL_ALL -> {
                killAllSessions()
                stopSelfCleanly()
                return START_NOT_STICKY
            }
            ACTION_NEW_SESSION -> {
                ensureForeground()
                createSession(
                    distroId = intent.getStringExtra(EXTRA_DISTRO_ID),
                    name = intent.getStringExtra(EXTRA_SESSION_NAME),
                )
                return START_NOT_STICKY
            }
            ACTION_OPEN -> {
                // Notification tap: MainActivity opens the terminal section.
                ensureForeground()
                return START_NOT_STICKY
            }
        }
        // Plain start (first Terminal open): stay foreground while sessions live.
        if (sessions.isNotEmpty()) ensureForeground()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        killAllSessions()
        super.onDestroy()
    }

    fun addListener(listener: SessionEventListener) {
        listeners += listener
    }

    fun removeListener(listener: SessionEventListener) {
        listeners -= listener
    }

    fun getSessions(): List<TerminalSessionInfo> = sessions.toList()

    fun getSession(handle: String?): TerminalSessionInfo? =
        sessions.firstOrNull { it.handle == handle }

    fun getCurrentSession(): TerminalSessionInfo? =
        getSession(currentHandle) ?: sessions.firstOrNull()

    fun setCurrentHandle(handle: String?) {
        currentHandle = handle
    }

    fun sessionCount(): Int = sessions.size

    // Prepared off main; the session itself is created on main.
    class PreparedSession internal constructor(
        internal val executable: String,
        internal val workDir: String,
        internal val args: Array<String>,
        internal val env: Array<String>,
        internal val distroLabel: String,
        internal val distroId: String?,
        internal val name: String?,
    )

    fun prepareSession(
        distroId: String? = null,
        name: String? = null,
        cwd: String? = null,
        failsafe: Boolean = false,
        bootCommand: String? = null,
        requireDistro: Boolean = false,
    ): PreparedSession? {
        if (sessions.size >= MAX_SESSIONS) return null
        if (!ensureNativeLoaded()) return null

        val workDir = cwd ?: ZappShellEnvironment.defaultCwd(this)
        val spec = if (!failsafe) {
            ZappDistroSessions.prootSpec(this, distroId, bootCommand)
        } else {
            null
        }
        if (requireDistro && spec == null) return null

        val executable: String
        val args: Array<String>
        val env: Array<String>
        val distroLabel: String
        val specDistroId: String?
        if (spec != null) {
            executable = spec.executable
            args = spec.args
            env = ZappShellEnvironment.prootHostEnv(spec.hostEnv)
            distroLabel = spec.label
            specDistroId = spec.distroId
        } else {
            if (!failsafe) {
                Log.w(
                    LOG_TAG,
                    "Failsafe session: requested=$distroId " +
                        "active=${DistroPrefs.activeDistroId(this)} " +
                        "installed=${ZappDistroSessions.installedDistros(this).map { it.id }} " +
                        "prootAvailable=${ProotConfig.isAvailable(this)}",
                )
            }
            // Failsafe: plain host shell, no proot, no distro.
            executable = "/system/bin/sh"
            args = arrayOf("sh")
            env = ZappShellEnvironment.failsafeEnv(this, workDir)
            distroLabel = "Failsafe"
            specDistroId = null
        }

        return PreparedSession(
            executable, workDir, args, env, distroLabel, specDistroId, name,
        )
    }

    // Main thread only: session handler and listeners touch UI.
    @Synchronized
    fun createPreparedSession(prepared: PreparedSession?): TerminalSessionInfo? {
        if (prepared == null || sessions.size >= MAX_SESSIONS) return null

        val sessionName = prepared.name ?: defaultSessionName(prepared.distroLabel)
        val client = ZappTerminalSessionClient()
        val terminalSession = TerminalSession(
            prepared.executable, prepared.workDir, prepared.args, prepared.env,
            TRANSCRIPT_ROWS, client,
        )
        terminalSession.mSessionName = sessionName
        val info = TerminalSessionInfo(
            handle = terminalSession.mHandle,
            terminalSession = terminalSession,
            name = sessionName,
            distroLabel = prepared.distroLabel,
            distroId = prepared.distroId,
            cwd = prepared.workDir,
        )
        client.info = info
        sessions += info
        currentHandle = info.handle
        ensureForeground()
        updateNotification()
        notifyListChanged()
        return info
    }

    fun createSession(
        distroId: String? = null,
        name: String? = null,
        cwd: String? = null,
        failsafe: Boolean = false,
        bootCommand: String? = null,
        requireDistro: Boolean = false,
    ): TerminalSessionInfo? = createPreparedSession(
        prepareSession(distroId, name, cwd, failsafe, bootCommand, requireDistro)
    )

    fun killSession(handle: String) {
        val info = getSession(handle) ?: return
        info.terminalSession.finishIfRunning()
        // onSessionFinished (via the client) removes it from the list.
    }

    fun killAllSessions() {
        // Copy: onSessionFinished mutates the list while we iterate.
        sessions.toList().forEach { it.terminalSession.finishIfRunning() }
    }

    fun renameSession(handle: String, newName: String) {
        val info = getSession(handle) ?: return
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        info.terminalSession.mSessionName = trimmed
        val index = sessions.indexOf(info)
        if (index >= 0) sessions[index] = info.copy(name = trimmed)
        notifyListChanged()
    }

    // Called by ZappTerminalSessionClient when a shell process exits.
    internal fun handleSessionFinished(finished: TerminalSession) {
        val info = sessions.firstOrNull { it.terminalSession === finished } ?: return
        info.finished = true
        sessions.remove(info)
        if (currentHandle == info.handle) currentHandle = sessions.firstOrNull()?.handle
        updateNotification()
        notifyListChanged()
        listeners.forEach { it.onSessionFinished(info, sessions.size) }
        if (sessions.isEmpty()) stopSelfCleanly()
    }

    internal fun handleTitleChanged(session: TerminalSession) {
        val info = sessions.firstOrNull { it.terminalSession === session } ?: return
        info.title = session.title
        listeners.forEach { it.onSessionTitleChanged(info) }
    }

    internal fun handleTextChanged(session: TerminalSession) {
        val info = sessions.firstOrNull { it.terminalSession === session } ?: return
        listeners.forEach { it.onTextChanged(info) }
    }

    private fun defaultSessionName(distroLabel: String): String {
        val n = sessions.count { it.distroLabel == distroLabel } + 1
        return if (n == 1) distroLabel else "$distroLabel $n"
    }

    // Load libTools.so before the first session.
    private fun ensureNativeLoaded(): Boolean {
        if (nativeLoaded) return true
        return try {
            System.loadLibrary("Tools")
            nativeLoaded = true
            true
        } catch (e: UnsatisfiedLinkError) {
            Log.e(LOG_TAG, "Failed to load libTools.so", e)
            false
        }
    }

    private fun ensureForeground() {
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(), fgType)
        } catch (e: Exception) {
            Log.e(LOG_TAG, "startForeground failed", e)
            stopSelf()
        }
    }

    private fun stopSelfCleanly() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    fun refreshNotification() = updateNotification()

    private fun updateNotification() {
        if (sessions.isEmpty()) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.notify(NOTIF_ID, buildNotification())
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.terminal_notification_channel),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.terminal_notification_channel_desc)
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification {
        val count = sessions.size
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_TERMINAL, true)
        }
        val openPi = PendingIntent.getActivity(
            this, REQ_OPEN, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val newIntent = Intent(this, TerminalService::class.java).apply { action = ACTION_NEW_SESSION }
        val newPi = PendingIntent.getService(
            this, REQ_NEW, newIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val killIntent = Intent(this, TerminalService::class.java).apply { action = ACTION_KILL_ALL }
        val killPi = PendingIntent.getService(
            this, REQ_KILL_ALL, killIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_terminal)
            .setContentTitle(getString(R.string.terminal_title))
            .setContentText(getString(R.string.terminal_notification_text, count))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPi)
            .addAction(0, getString(R.string.terminal_action_new_session), newPi)
            .addAction(0, getString(R.string.terminal_action_kill_all), killPi)
            .build()
    }

    private fun notifyListChanged() {
        val snapshot = sessions.toList()
        sessionsSnapshot = snapshot
        listeners.forEach { it.onSessionListChanged(snapshot) }
        sessionCountListeners.forEach { it(sessionCount()) }
    }

    inner class ZappTerminalSessionClient : TermuxTerminalSessionClientBase() {
        lateinit var info: TerminalSessionInfo

        override fun onTextChanged(changedSession: TerminalSession) {
            handleTextChanged(changedSession)
        }

        override fun onTitleChanged(updatedSession: TerminalSession) {
            handleTitleChanged(updatedSession)
        }

        override fun onSessionFinished(finishedSession: TerminalSession) {
            handleSessionFinished(finishedSession)
        }

        override fun onCopyTextToClipboard(session: TerminalSession, text: String) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            cm.setPrimaryClip(ClipData.newPlainText("terminal", text))
        }

        override fun onPasteTextFromClipboard(session: TerminalSession?) {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            val text = cm.primaryClip?.getItemAt(0)?.text?.toString() ?: return
            val target = session ?: getCurrentSession()?.terminalSession ?: return
            target.emulator?.paste(text)
        }

        override fun onBell(session: TerminalSession) {
            val vibrator = getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator ?: return
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    vibrator.vibrate(VibrationEffect.createOneShot(50, VibrationEffect.DEFAULT_AMPLITUDE))
                } else {
                    @Suppress("DEPRECATION")
                    vibrator.vibrate(50)
                }
            }
        }

        override fun setTerminalShellPid(session: TerminalSession, pid: Int) {
            sessions.firstOrNull { it.terminalSession === session }?.pid = pid
            notifyListChanged()
        }
    }

    companion object {
        private const val LOG_TAG = "TerminalService"
        private const val CHANNEL_ID = "zapp_terminal_channel"
        private const val NOTIF_ID = 4109
        private const val REQ_OPEN = 201
        private const val REQ_NEW = 202
        private const val REQ_KILL_ALL = 203

        const val MAX_SESSIONS = 8
        const val TRANSCRIPT_ROWS = 1000

        const val ACTION_OPEN = "com.zapp.app.terminal.OPEN"
        const val ACTION_NEW_SESSION = "com.zapp.app.terminal.NEW_SESSION"
        const val ACTION_KILL_ALL = "com.zapp.app.terminal.KILL_ALL"
        const val EXTRA_OPEN_TERMINAL = "com.zapp.app.terminal.OPEN_TERMINAL"
        const val EXTRA_DISTRO_ID = "com.zapp.app.terminal.DISTRO_ID"
        const val EXTRA_SESSION_NAME = "com.zapp.app.terminal.SESSION_NAME"

        @Volatile
        var sessionsSnapshot: List<TerminalSessionInfo> = emptyList()
            private set

        // True when a live session runs inside the given distro id.
        fun hasSessionsFor(distroId: String): Boolean =
            sessionsSnapshot.any { it.distroId == distroId }

        // Live session count for the drawer badge (MainActivity registers).
        private val sessionCountListeners = CopyOnWriteArraySet<(Int) -> Unit>()

        fun addSessionCountListener(listener: (Int) -> Unit) {
            sessionCountListeners += listener
        }

        fun removeSessionCountListener(listener: (Int) -> Unit) {
            sessionCountListeners -= listener
        }

        // LAZY rule: call only when the user first opens Terminal.
        fun start(context: Context) {
            val intent = Intent(context, TerminalService::class.java)
            runCatching { ContextCompat.startForegroundService(context, intent) }
        }

        fun openTerminal(context: Context) {
            val intent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_OPEN_TERMINAL, true)
            }
            context.startActivity(intent)
        }
    }
}
