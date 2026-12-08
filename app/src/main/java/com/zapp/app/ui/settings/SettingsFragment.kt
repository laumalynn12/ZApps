package com.zapp.app.ui.settings

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.zapp.app.R
import com.zapp.app.databinding.FragmentSettingsBinding
import com.zapp.app.terminal.Distro
import com.zapp.app.terminal.DistroCatalogue
import com.zapp.app.terminal.DistroInstallNotifications
import com.zapp.app.terminal.DistroInstaller
import com.zapp.app.terminal.DistroPrefs
import com.zapp.app.terminal.InstallPhase
import com.zapp.app.terminal.ProotConfig
import com.zapp.app.terminal.TerminalService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

fun interface TerminalSessionRegistry {
    fun hasSessionsFor(distroId: String): Boolean
}

class SettingsFragment : Fragment() {

    private var binding: FragmentSettingsBinding? = null
    private lateinit var adapter: DistroAdapter
    private var rows: List<DistroRow> = emptyList()

    private var installingDistroId: String? = null
    private var installer: DistroInstaller? = null
    private var installJob: Job? = null

    private val lastPhase = mutableMapOf<String, InstallPhase>()

    private var lastNotificationAt = 0L
    private val sizingDistroIds = mutableSetOf<String>()

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentSettingsBinding.inflate(inflater, container, false)
        binding = viewBinding
        sessionRegistryProvider = TerminalSessionRegistry { TerminalService.hasSessionsFor(it) }
        adapter = DistroAdapter(
            onInstall = { distro -> startInstall(distro) },
            onUse = { distro -> setActive(distro) },
            onDelete = { distro -> confirmDelete(distro) },
            onCancel = { distro -> cancelInstall(distro) },
        )
        viewBinding.distroList.adapter = adapter
        viewBinding.distroList.setHasFixedSize(true)
        viewBinding.distroList.itemAnimator = null
        viewBinding.settingsTitle.setText(R.string.menu_settings)
        showCachedRows()
        refreshRows()
        return viewBinding.root
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }


    // Cached rows first so the list shows without waiting on file checks.
    private fun showCachedRows() {
        val ctx = context ?: return
        val activeId = DistroPrefs.activeDistroId(ctx)
        val cachedInstalled = DistroPrefs.cachedInstalledIds(ctx)
        rows = DistroCatalogue.all.map { distro ->
            val installed = distro.id in cachedInstalled
            DistroRow(
                distro,
                statusFor(distro, installed, activeId),
                if (installed) DistroPrefs.cachedSizeMb(ctx, distro.id) else null,
                lastPhase[distro.id],
            )
        }
        adapter.submitList(rows)
        updateActiveNote(activeId)
    }

    private fun statusFor(distro: Distro, installed: Boolean, activeId: String): DistroStatus =
        when {
            !distro.isDownloadable -> DistroStatus.UNAVAILABLE
            installingDistroId == distro.id -> DistroStatus.INSTALLING
            distro.id == activeId && installed -> DistroStatus.ACTIVE
            installed -> DistroStatus.INSTALLED
            else -> DistroStatus.NOT_INSTALLED
        }

    private fun refreshRows() {
        val ctx = context ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            val activeId = DistroPrefs.activeDistroId(ctx)
            val installedIds = mutableSetOf<String>()
            val newRows = DistroCatalogue.all.map { distro ->
                val installed = ProotConfig.isInstalled(ctx, distro)
                if (installed) installedIds += distro.id
                DistroRow(
                    distro,
                    statusFor(distro, installed, activeId),
                    if (installed && installingDistroId != distro.id) {
                        DistroPrefs.cachedSizeMb(ctx, distro.id)
                    } else {
                        null
                    },
                    lastPhase[distro.id],
                )
            }
            DistroPrefs.setCachedInstalledIds(ctx, installedIds)
            withContext(Dispatchers.Main) {
                rows = newRows
                adapter.submitList(newRows)
                updateActiveNote(activeId)
            }
            // Sizes fill in after; a cached size is never re-walked here.
            for (row in newRows) {
                if (row.installedSizeMb != null) continue
                if (row.status != DistroStatus.INSTALLED &&
                    row.status != DistroStatus.ACTIVE
                ) continue
                val distro = row.distro
                val sizing = synchronized(sizingDistroIds) {
                    sizingDistroIds.add(distro.id)
                }
                if (!sizing) continue
                try {
                    val sizeMb = installedSizeMb(ProotConfig.rootfsDir(ctx, distro))
                    DistroPrefs.setCachedSizeMb(ctx, distro.id, sizeMb)
                    withContext(Dispatchers.Main) {
                        adapter.updateSize(distro.id, sizeMb)
                    }
                } finally {
                    synchronized(sizingDistroIds) { sizingDistroIds.remove(distro.id) }
                }
            }
        }
    }

    private fun updateActiveNote(activeId: String) {
        val active = DistroCatalogue.byId(activeId)
        binding?.activeDistroNote?.text = if (active != null) {
            getString(R.string.distro_active_note, active.name, active.version)
        } else {
            getString(R.string.distro_active_note_none)
        }
    }

    private fun installedSizeMb(rootfs: File): Double {
        var bytes = 0L
        rootfs.walkTopDown().forEach { file ->
            if (file.isFile) bytes += file.length()
        }
        return bytes / (1024.0 * 1024.0)
    }


    private fun startInstall(distro: Distro) {
        val ctx = context ?: return
        if (installingDistroId != null) {
            Toast.makeText(
                ctx, R.string.distro_install_busy, Toast.LENGTH_SHORT
            ).show()
            return
        }
        if (!ProotConfig.isAvailable(ctx)) {
            Toast.makeText(
                ctx, R.string.distro_libproot_missing, Toast.LENGTH_LONG
            ).show()
            return
        }
        val notifications = DistroInstallNotifications(ctx.applicationContext)
        val newInstaller = DistroInstaller(ctx.applicationContext, distro)
        installer = newInstaller
        installingDistroId = distro.id
        lastNotificationAt = 0L
        adapter.updateInstalling(distro.id, null)
        installJob = lifecycleScope.launch {
            newInstaller.install { phase ->
                lastPhase[distro.id] = phase
                val now = System.currentTimeMillis()
                val terminal = phase is InstallPhase.Done || phase is InstallPhase.Failed ||
                    phase is InstallPhase.Cancelled
                if (terminal || now - lastNotificationAt >= 500) {
                    lastNotificationAt = now
                    notifications.showProgress(distro, phase)
                }
                if (!terminal) {
                    launch(Dispatchers.Main) { adapter.updateInstalling(distro.id, phase) }
                }
            }
            // Install already reported its final phase; just refresh.
            installingDistroId = null
            installer = null
            val finalPhase = lastPhase[distro.id]
            lastPhase.remove(distro.id)
            withContext(Dispatchers.Main) {
                when (finalPhase) {
                    is InstallPhase.Done -> {
                        DistroPrefs.setCachedSizeMb(ctx, distro.id, null)
                        DistroPrefs.setActiveDistroId(ctx, distro.id)
                        Toast.makeText(
                            ctx,
                            ctx.getString(R.string.distro_set_active_toast, distro.name, distro.version),
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                    is InstallPhase.Failed ->
                        Toast.makeText(ctx, finalPhase.message, Toast.LENGTH_LONG).show()
                    else -> Unit
                }
                refreshRows()
            }
        }
    }

    private fun cancelInstall(distro: Distro) {
        if (installingDistroId != distro.id) return
        installer?.cancel()
        // Cancel cleans the tarball and temp dir.
    }


    private fun setActive(distro: Distro) {
        val ctx = context ?: return
        DistroPrefs.setActiveDistroId(ctx, distro.id)
        Toast.makeText(
            ctx,
            getString(R.string.distro_set_active_toast, distro.name, distro.version),
            Toast.LENGTH_SHORT,
        ).show()
        refreshRows()
    }

    private fun confirmDelete(distro: Distro) {
        val ctx = context ?: return
        val activeId = DistroPrefs.activeDistroId(ctx)
        if (distro.id == activeId) {
            Toast.makeText(
                ctx, R.string.distro_delete_active_first, Toast.LENGTH_LONG
            ).show()
            return
        }
        if (sessionRegistryProvider?.hasSessionsFor(distro.id) == true) {
            Toast.makeText(
                ctx,
                getString(R.string.distro_delete_sessions_running, distro.name),
                Toast.LENGTH_LONG,
            ).show()
            return
        }
        MaterialAlertDialogBuilder(ctx)
            .setTitle(getString(R.string.distro_delete_title, distro.name))
            .setMessage(R.string.distro_delete_message)
            .setPositiveButton(R.string.distro_delete_confirm) { _, _ ->
                deleteDistro(distro)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun deleteDistro(distro: Distro) {
        val ctx = context ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            DistroInstaller(ctx.applicationContext, distro).uninstall()
            DistroPrefs.setCachedSizeMb(ctx, distro.id, null)
            DistroInstallNotifications(ctx.applicationContext).dismiss(distro)
            withContext(Dispatchers.Main) {
                Toast.makeText(
                    ctx,
                    getString(R.string.distro_deleted_toast, distro.name),
                    Toast.LENGTH_SHORT,
                ).show()
                refreshRows()
            }
        }
    }

    companion object {
        var sessionRegistryProvider: TerminalSessionRegistry? = null
    }
}
