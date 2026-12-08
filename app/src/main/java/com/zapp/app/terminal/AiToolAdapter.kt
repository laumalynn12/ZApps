package com.zapp.app.terminal

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import com.zapp.app.R
import com.zapp.app.databinding.ItemAiToolBinding

class AiToolAdapter(
    private val onTap: (AiTool) -> Unit,
) : RecyclerView.Adapter<AiToolAdapter.ViewHolder>() {

    private var installed: Map<String, Boolean> = emptyMap()

    fun submit(installed: Map<String, Boolean>) {
        this.installed = installed
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val binding = ItemAiToolBinding.inflate(
            LayoutInflater.from(parent.context), parent, false,
        )
        return ViewHolder(binding)
    }

    override fun getItemCount(): Int = AiTools.all.size

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        holder.bind(AiTools.all[position], installed[AiTools.all[position].id] == true)
    }

    inner class ViewHolder(
        private val binding: ItemAiToolBinding,
    ) : RecyclerView.ViewHolder(binding.root) {

        fun bind(tool: AiTool, isInstalled: Boolean) {
            binding.toolIcon.setImageResource(tool.iconRes)
            binding.toolName.text = tool.name
            binding.toolStatus.setText(
                if (isInstalled) R.string.terminal_tool_installed
                else R.string.terminal_tool_install
            )
            binding.root.setOnClickListener { onTap(tool) }
        }
    }
}
