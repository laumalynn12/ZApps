package com.zapp.app.ui.settings

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import androidx.core.content.ContextCompat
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

    override fun onBindViewHolder(holder: ViewHolder, position: Int, payloads: MutableList<Any>) {
        if (payloads.contains(PAYLOAD_PROGRESS)) holder.bindProgress(getItem(position))
        else if (payloads.contains(PAYLOAD_SIZE)) holder.bindSize(getItem(position))
        else super.onBindViewHolder(holder, position, payloads)
    }

    fun updateInstalling(distroId: String, phase: InstallPhase?) {
        val index = currentList.indexOfFirst { it.distro.id == distroId }
        if (index < 0) return
        val updated = currentList.toMutableList()
        updated[index] = updated[index].copy(status = DistroStatus.INSTALLING, phase = phase)
        if (phase == null) submitList(updated) { notifyItemChanged(index) }
        else submitList(updated) { notifyItemChanged(index, PAYLOAD_PROGRESS) }
    }

    fun updateSize(distroId: String, sizeMb: Double) {
        val index = currentList.indexOfFirst { it.distro.id == distroId }
        if (index < 0) return
        val updated = currentList.toMutableList()
        updated[index] = updated[index].copy(installedSizeMb = sizeMb)
        submitList(updated) { notifyItemChanged(index, PAYLOAD_SIZE) }
    }

    inner class ViewHolder(private val binding: ItemDistroBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bindProgress(row: DistroRow) {
            val ctx = binding.root.context
            when (val phase = row.phase) {
                is InstallPhase.Downloading -> {
                    binding.distroStatus.setText(R.string.distro_status_downloading)
                    binding.distroProgress.text = ctx.getString(
                        R.string.distro_progress_download,
                        phase.percent, phase.receivedMb, phase.totalMb,
                    )
                    binding.distroProgressBar.isIndeterminate = false
                    binding.distroProgressBar.progress = phase.percent
                    binding.distroProgressBar.visibility = View.VISIBLE
                }
                is InstallPhase.Extracting -> {
                    binding.distroStatus.setText(R.string.distro_status_extracting)
                    binding.distroProgress.text = ctx.getString(
                        R.string.distro_progress_extract,
                        phase.entry, phase.count,
                    )
                    binding.distroProgressBar.isIndeterminate = false
                    binding.distroProgressBar.progress = phase.percentFromCompressedBytes
                    binding.distroProgressBar.visibility = View.VISIBLE
                }
                InstallPhase.Verifying -> {
                    binding.distroStatus.setText(R.string.distro_status_verifying)
                    binding.distroProgress.text = ctx.getString(R.string.distro_progress_verifying)
                    binding.distroProgressBar.isIndeterminate = true
                    binding.distroProgressBar.visibility = View.VISIBLE
                }
                InstallPhase.Finalizing -> {
                    binding.distroStatus.setText(R.string.distro_status_finalizing)
                    binding.distroProgress.text = ctx.getString(R.string.distro_progress_finalizing)
                    binding.distroProgressBar.isIndeterminate = true
                    binding.distroProgressBar.visibility = View.VISIBLE
                }
                else -> {
                    binding.distroProgressBar.visibility = View.INVISIBLE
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
            styleStatus(row)
        }

        private fun styleStatus(row: DistroRow) {
            val busy = row.phase is InstallPhase.Downloading ||
                row.phase is InstallPhase.Extracting ||
                row.phase == InstallPhase.Verifying || row.phase == InstallPhase.Finalizing
            val (bg, color) = when {
                busy -> R.drawable.bg_badge_busy to R.color.teal
                row.status == DistroStatus.ACTIVE -> R.drawable.bg_badge_active to R.color.navy
                row.status == DistroStatus.INSTALLED -> R.drawable.bg_badge_busy to R.color.teal
                else -> R.drawable.bg_badge_neutral to R.color.text_secondary
            }
            binding.distroStatus.setBackgroundResource(bg)
            binding.distroStatus.setTextColor(ContextCompat.getColor(binding.root.context, color))
        }

        fun bindSize(row: DistroRow) {
            val ctx = binding.root.context
            binding.distroSize.text = if (row.installedSizeMb != null) {
                ctx.getString(
                    R.string.distro_card_sizes,
                    row.distro.downloadSizeMb, row.installedSizeMb,
                )
            } else {
                ctx.getString(
                    R.string.distro_card_size_download_only, row.distro.downloadSizeMb,
                )
            }
        }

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
            bindSize(row)

            bindProgress(row)
            styleStatus(row)

            // Buttons per state.
            val installing = row.status == DistroStatus.INSTALLING
            binding.btnInstall.apply {
                visibility = if (!installing && row.status == DistroStatus.NOT_INSTALLED &&
                    distro.isDownloadable
                ) View.VISIBLE else View.GONE
                setOnClickListener { onInstall(distro) }
            }
            binding.btnUse.apply {
                visibility = if (!installing && (row.status == DistroStatus.INSTALLED)) {
                    View.VISIBLE
                } else {
                    View.GONE
                }
                setOnClickListener { onUse(distro) }
            }
            binding.btnDelete.apply {
                visibility = if (!installing && (row.status == DistroStatus.INSTALLED ||
                        row.status == DistroStatus.ACTIVE)
                ) View.VISIBLE else View.GONE
                setOnClickListener { onDelete(distro) }
            }
            binding.btnCancel.apply {
                visibility = if (installing) View.VISIBLE
                else View.GONE
                setOnClickListener { onCancel(distro) }
            }
            // Alpine hint: no bash until `apk add bash`.
            binding.distroHint.visibility =
                if (distro.shellPath == "/bin/sh") View.VISIBLE
                else View.GONE
        }
    }

    companion object {
        private const val PAYLOAD_PROGRESS = "progress"
        private const val PAYLOAD_SIZE = "size"
        private val DIFF = object : DiffUtil.ItemCallback<DistroRow>() {
            override fun areItemsTheSame(old: DistroRow, new: DistroRow): Boolean =
                old.distro.id == new.distro.id

            override fun areContentsTheSame(old: DistroRow, new: DistroRow): Boolean =
                old == new
        }
    }
}
