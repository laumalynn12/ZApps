package com.zapp.app.ui.settings

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R
import com.zapp.app.databinding.ItemDistroBinding
import com.zapp.app.terminal.Distro
import com.zapp.app.terminal.InstallPhase

data class DistroRow(
    val distro: Distro,
    val status: DistroStatus,
    val installedSizeMb: Double?,
    val phase: InstallPhase?,
)

enum class DistroStatus {
    ACTIVE, INSTALLED, NOT_INSTALLED, INSTALLING, UNAVAILABLE,
}

class DistroAdapter(
    private val onInstall: (Distro) -> Unit,
    private val onUse: (Distro) -> Unit,
    private val onDelete: (Distro) -> Unit,
    private val onCancel: (Distro) -> Unit,
) : ListAdapter<DistroRow, DistroAdapter.ViewHolder>(DIFF) {

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemDistroBinding.inflate(
            LayoutInflater.from(parent.context), parent, false
        )
        return ViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(getItem(position))
    }

    inner class ViewHolder(private val binding: ItemDistroBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(row: DistroRow) {
            val ctx = binding.root.context
            val distro = row.distro
            binding.distroName.text = ctx.getString(
                R.string.distro_card_title, distro.name, distro.version
            )
            binding.distroMeta.text = ctx.getString(
                R.string.distro_card_meta,
                distro.packageManager.name.lowercase(),
                distro.shellPath,
            )
            val sizeText = when {
                row.installedSizeMb != null -> ctx.getString(
                    R.string.distro_card_sizes,
                    distro.downloadSizeMb, row.installedSizeMb,
                )
                row.status == DistroStatus.INSTALLED || row.status == DistroStatus.ACTIVE ->
                    ctx.getString(R.string.distro_card_size_download_only, distro.downloadSizeMb)
                else -> ctx.getString(R.string.distro_card_size_download_only, distro.downloadSizeMb)
            }
            binding.distroSize.text = sizeText

            // Status badge + progress line.
            when (val phase = row.phase) {
                is InstallPhase.Downloading -> {
                    binding.distroStatus.setText(R.string.distro_status_downloading)
                    binding.distroProgress.text = ctx.getString(
                        R.string.distro_progress_download,
                        phase.percent, phase.receivedMb, phase.totalMb,
                    )
                    binding.distroProgressBar.isIndeterminate = false
                    binding.distroProgressBar.progress = phase.percent
                    binding.distroProgressBar.visibility = android.view.View.VISIBLE
                }
                is InstallPhase.Extracting -> {
                    binding.distroStatus.setText(R.string.distro_status_extracting)
                    binding.distroProgress.text = ctx.getString(
                        R.string.distro_progress_extract,
                        phase.entry, phase.count,
                    )
                    binding.distroProgressBar.isIndeterminate = false
                    binding.distroProgressBar.progress = phase.percentFromCompressedBytes
                    binding.distroProgressBar.visibility = android.view.View.VISIBLE
                }
                InstallPhase.Verifying -> {
                    binding.distroStatus.setText(R.string.distro_status_verifying)
                    binding.distroProgress.text = ctx.getString(R.string.distro_progress_verifying)
                    binding.distroProgressBar.isIndeterminate = true
                    binding.distroProgressBar.visibility = android.view.View.VISIBLE
                }
                InstallPhase.Finalizing -> {
                    binding.distroStatus.setText(R.string.distro_status_finalizing)
                    binding.distroProgress.text = ctx.getString(R.string.distro_progress_finalizing)
                    binding.distroProgressBar.isIndeterminate = true
                    binding.distroProgressBar.visibility = android.view.View.VISIBLE
                }
                else -> {
                    binding.distroProgressBar.visibility = android.view.View.GONE
                    binding.distroProgress.text = ""
                    binding.distroStatus.setText(
                        when (row.status) {
                            DistroStatus.ACTIVE -> R.string.distro_status_active
                            DistroStatus.INSTALLED -> R.string.distro_status_installed
                            DistroStatus.NOT_INSTALLED -> R.string.distro_status_not_installed
                            DistroStatus.INSTALLING -> R.string.distro_status_installing
                            DistroStatus.UNAVAILABLE -> R.string.distro_status_unavailable
                        }
                    )
                }
            }

            // Buttons per state.
            val installing = row.status == DistroStatus.INSTALLING
            binding.btnInstall.apply {
                visibility = if (!installing && row.status == DistroStatus.NOT_INSTALLED &&
                    distro.isDownloadable
                ) android.view.View.VISIBLE else android.view.View.GONE
                setOnClickListener { onInstall(distro) }
            }
            binding.btnUse.apply {
                visibility = if (!installing && (row.status == DistroStatus.INSTALLED)) {
                    android.view.View.VISIBLE
                } else {
                    android.view.View.GONE
                }
                setOnClickListener { onUse(distro) }
            }
            binding.btnDelete.apply {
                visibility = if (!installing && (row.status == DistroStatus.INSTALLED ||
                        row.status == DistroStatus.ACTIVE)
                ) android.view.View.VISIBLE else android.view.View.GONE
                setOnClickListener { onDelete(distro) }
            }
            binding.btnCancel.apply {
                visibility = if (installing) android.view.View.VISIBLE
                else android.view.View.GONE
                setOnClickListener { onCancel(distro) }
            }
            // Alpine hint: no bash until `apk add bash`.
            binding.distroHint.visibility =
                if (distro.shellPath == "/bin/sh") android.view.View.VISIBLE
                else android.view.View.GONE
        }
    }

    companion object {
        private val DIFF = object : DiffUtil.ItemCallback<DistroRow>() {
            override fun areItemsTheSame(old: DistroRow, new: DistroRow): Boolean =
                old.distro.id == new.distro.id

            override fun areContentsTheSame(old: DistroRow, new: DistroRow): Boolean =
                old == new
        }
    }
}
