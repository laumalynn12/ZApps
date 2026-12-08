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

    private var lastRenderAt = 0L
    private var lastRenderedCount = 0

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
        viewBinding.distroList.setHasFixedSize(false)
        viewBinding.settingsTitle.setText(R.string.menu_settings)
        refreshRows()
        return viewBinding.root
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }


    private fun refreshRows() {
        val ctx = context ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            val activeId = DistroPrefs.activeDistroId(ctx)
            val newRows = DistroCatalogue.all.map { distro ->
                val installed = ProotConfig.isInstalled(ctx, distro)
                val sizeMb = if (installed) {
                    installedSizeMb(ProotConfig.rootfsDir(ctx, distro))
                } else {
                    null
                }
                val status = when {
                    !distro.isDownloadable -> DistroStatus.UNAVAILABLE
                    installingDistroId == distro.id -> DistroStatus.INSTALLING
                    distro.id == activeId && installed -> DistroStatus.ACTIVE
                    installed -> DistroStatus.INSTALLED
                    else -> DistroStatus.NOT_INSTALLED
                }
                DistroRow(distro, status, sizeMb, lastPhase[distro.id])
            }
            withContext(Dispatchers.Main) {
                rows = newRows
                adapter.submitList(newRows)
                updateActiveNote(activeId)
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
        lastRenderAt = 0L
        lastRenderedCount = 0
        refreshRows()
        installJob = lifecycleScope.launch {
            newInstaller.install { phase ->
                // install() calls back on Dispatchers.IO.
                notifications.showProgress(distro, phase)
                lastPhase[distro.id] = phase
                val now = System.currentTimeMillis()
                val count = (phase as? InstallPhase.Extracting)?.count ?: 0
                val due = now - lastRenderAt >= 200 ||
                    count - lastRenderedCount >= 50 ||
                    phase is InstallPhase.Done ||
                    phase is InstallPhase.Failed ||
                    phase is InstallPhase.Cancelled
                if (due) {
                    lastRenderAt = now
                    lastRenderedCount = count
                    launch(Dispatchers.Main) { refreshRows() }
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
