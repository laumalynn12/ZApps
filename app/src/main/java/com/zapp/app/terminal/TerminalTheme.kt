package com.zapp.app.terminal

import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.google.android.material.materialswitch.MaterialSwitch
import com.zapp.app.R
import com.zapp.app.databinding.FragmentTerminalBinding
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Controller for the terminal right-drawer Theme tab: palettes, Starship presets, zsh toggle. */
class TerminalThemeController(
    private val fragment: Fragment,
    private val scope: CoroutineScope,
    private val getBinding: () -> FragmentTerminalBinding?,
    private val getSessions: () -> List<TerminalSessionInfo>,
    private val getCurrentSession: () -> TerminalSessionInfo?,
    private val runCommand: (String) -> Boolean,
) {

    fun applySavedPalette(sessions: List<TerminalSessionInfo>? = null) {
        val ctx = fragment.context ?: return
        val palette = TerminalCustomize.paletteById(DistroPrefs.paletteId(ctx))
        TerminalCustomize.applyPalette(palette, sessions ?: getSessions())
        getBinding()?.terminalView?.let { view ->
            view.setBackgroundColor(palette.background)
            view.post {
                view.onScreenUpdated()
                view.postInvalidateOnAnimation()
            }
        }
    }

    fun refreshTheme() {
        val ctx = fragment.context ?: return
        if (getBinding() == null) return
        val current = getCurrentSession()
        scope.launch {
            val state = withContext(Dispatchers.IO) {
                val distro = if (current != null && current.distroId == null) {
                    null
                } else {
                    ZappDistroSessions.resolveDistro(ctx, current?.distroId)
                }
                TerminalCustomize.state(ctx, distro)
            }
            if (fragment.isAdded) buildThemePanel(state)
        }
    }

    private fun dp(value: Int): Int =
        (value * fragment.resources.displayMetrics.density).toInt()

    private fun themeText(text: String, size: Float, colorRes: Int, bold: Boolean = false) =
        TextView(fragment.requireContext()).apply {
            this.text = text
            textSize = size
            setTextColor(ContextCompat.getColor(fragment.requireContext(), colorRes))
            if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        }

    private fun themeRow(selected: Boolean): LinearLayout =
        LinearLayout(fragment.requireContext()).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundResource(
                if (selected) R.drawable.bg_re_tab_active else R.drawable.bg_session_row
            )
            setPadding(dp(14), dp(12), dp(14), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(8) }
        }

    private fun buildThemePanel(state: TerminalCustomize.State) {
        val b = getBinding() ?: return
        val content = b.themeContent
        content.removeAllViews()
        val selectedPalette = DistroPrefs.paletteId(fragment.requireContext())

        content.addView(
            themeText(fragment.getString(R.string.terminal_theme_colors), 16f, R.color.text_primary, true)
                .apply { setPadding(0, 0, 0, dp(10)) }
        )
        for (palette in TerminalCustomize.palettes) {
            val row = themeRow(palette.id == selectedPalette)
            row.addView(
                themeText(palette.name, 15f, R.color.text_primary).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
            )
            val dots = LinearLayout(fragment.requireContext()).apply {
                orientation = LinearLayout.HORIZONTAL
            }
            for (color in palette.ansi.slice(1..6) + palette.cursor) {
                dots.addView(View(fragment.requireContext()).apply {
                    background = GradientDrawable().apply {
                        shape = GradientDrawable.OVAL
                        setColor(color)
                    }
                    layoutParams = LinearLayout.LayoutParams(dp(13), dp(13)).apply {
                        marginStart = dp(4)
                    }
                })
            }
            row.addView(dots)
            row.setOnClickListener {
                DistroPrefs.setPaletteId(fragment.requireContext(), palette.id)
                applySavedPalette()
                buildThemePanel(state)
            }
            content.addView(row)
        }

        content.addView(
            themeText(fragment.getString(R.string.terminal_theme_prompt), 16f, R.color.text_primary, true)
                .apply { setPadding(0, dp(14), 0, dp(6)) }
        )
        content.addView(
            themeText(
                fragment.getString(
                    if (state.distro == null) R.string.terminal_theme_no_distro
                    else R.string.terminal_theme_prompt_note
                ),
                13f, R.color.text_secondary,
            ).apply { setPadding(0, 0, 0, dp(10)) }
        )
        for (preset in TerminalCustomize.presets) {
            val selected = state.distro != null && preset == state.presetId
            val row = themeRow(selected)
            row.alpha = if (state.distro == null) 0.45f else 1f
            row.addView(
                themeText(TerminalCustomize.presetName(preset), 15f, R.color.text_primary).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
            )
            row.setOnClickListener { onPresetTap(preset) }
            content.addView(row)
        }

        content.addView(
            themeText(fragment.getString(R.string.terminal_theme_other), 16f, R.color.text_primary, true)
                .apply { setPadding(0, dp(14), 0, dp(10)) }
        )
        content.addView(
            themeToggleRow(
                state, "zsh",
                fragment.getString(R.string.terminal_theme_zsh),
                fragment.getString(R.string.terminal_theme_zsh_desc),
                state.zshEnabled,
            )
        )
    }

    private fun themeToggleRow(
        state: TerminalCustomize.State,
        id: String,
        name: String,
        desc: String,
        enabled: Boolean,
    ): LinearLayout {
        val row = themeRow(false)
        row.alpha = if (state.distro == null) 0.45f else 1f
        val texts = LinearLayout(fragment.requireContext()).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        texts.addView(themeText(name, 15f, R.color.text_primary))
        texts.addView(themeText(desc, 12f, R.color.text_secondary))
        row.addView(texts)
        val toggle = MaterialSwitch(fragment.requireContext()).apply {
            text = ""
            textOn = ""
            textOff = ""
            showText = false
            isChecked = enabled
            isEnabled = state.distro != null
            isClickable = false
            isFocusable = false
            setOnCheckedChangeListener { _, checked -> onThemeToggle(id, name, checked) }
        }
        row.addView(toggle)
        row.setOnClickListener { toggle.isChecked = !toggle.isChecked }
        return row
    }

    private fun onPresetTap(preset: String) {
        val ctx = fragment.context ?: return
        val current = getCurrentSession()
        if (current == null || current.distroId == null) {
            Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            return
        }
        scope.launch {
            val command = withContext(Dispatchers.IO) {
                val distro = ZappDistroSessions.resolveDistro(ctx, current.distroId)
                    ?: return@withContext null to false
                TerminalCustomize.applyPreset(ctx, distro, preset) to true
            }
            if (!fragment.isAdded) return@launch
            val (typed, ok) = command
            if (!ok) {
                Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            } else if (typed != null) {
                if (!runCommand(typed)) {
                    Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                }
            } else {
                Toast.makeText(
                    ctx,
                    fragment.getString(
                        R.string.terminal_theme_preset_applied,
                        TerminalCustomize.presetName(preset),
                    ),
                    Toast.LENGTH_SHORT,
                ).show()
                refreshTheme()
            }
        }
    }

    private fun onThemeToggle(id: String, name: String, on: Boolean) {
        val ctx = fragment.context ?: return
        val current = getCurrentSession()
        if (current == null || current.distroId == null) {
            Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            refreshTheme()
            return
        }
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                val distro = ZappDistroSessions.resolveDistro(ctx, current.distroId)
                    ?: return@withContext null to false
                TerminalCustomize.setToggle(ctx, distro, id, on) to true
            }
            if (!fragment.isAdded) return@launch
            val (typed, ok) = result
            if (!ok) {
                Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                refreshTheme()
            } else if (typed != null) {
                if (!runCommand(typed)) refreshTheme()
            } else {
                Toast.makeText(
                    ctx,
                    fragment.getString(
                        if (on) R.string.terminal_theme_toggle_on
                        else R.string.terminal_theme_toggle_off,
                        name,
                    ),
                    Toast.LENGTH_SHORT,
                ).show()
                refreshTheme()
            }
        }
    }
}
