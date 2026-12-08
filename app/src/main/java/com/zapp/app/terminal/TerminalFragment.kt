package com.zapp.app.terminal

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.Build
import android.os.IBinder
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.Gravity
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.content.res.ResourcesCompat
import androidx.core.view.GravityCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.google.android.material.button.MaterialButton
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.termux.shared.termux.extrakeys.ExtraKeyButton
import com.termux.shared.termux.extrakeys.ExtraKeysConstants
import com.termux.shared.termux.extrakeys.ExtraKeysInfo
import com.termux.shared.termux.extrakeys.ExtraKeysView
import com.termux.shared.termux.terminal.io.TerminalExtraKeys
import com.termux.view.TerminalView
import com.zapp.app.MainActivity
import com.zapp.app.R
import com.zapp.app.databinding.DialogRenameSessionBinding
import com.zapp.app.databinding.FragmentTerminalBinding

class TerminalFragment : Fragment() {

    private var binding: FragmentTerminalBinding? = null
    private var service: TerminalService? = null
    private var bound = false
    private var currentHandle: String? = null
    private var extraKeysView: ExtraKeysView? = null
    private var viewClient: ZappTerminalViewClient? = null
    private var backCallback: OnBackPressedCallback? = null
    private var creatingSession = false
    private var sessionAdapter: TerminalDrawerSessionAdapter? = null
    private var aiToolAdapter: AiToolAdapter? = null

    private val notificationLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private val sessionListener = object : TerminalService.SessionEventListener {
        override fun onSessionFinished(info: TerminalSessionInfo, remainingCount: Int) {
            if (!isAdded) return
            if (remainingCount == 0) {
                val wasVisible = !isHidden
                detachAndUnbind()
                if (wasVisible) {
                    (activity as? MainActivity)?.openSection(R.id.nav_dashboard)
                }
            } else if (info.handle == currentHandle) {
                // Our session died but others live: switch, stay in terminal.
                val next = service?.getCurrentSession() ?: service?.getSessions()?.firstOrNull()
                if (next != null) showSession(next) else {
                    (activity as? MainActivity)?.openSection(R.id.nav_dashboard)
                }
            }
            refreshSessionList()
            refreshAiTools()
            refreshTema()
        }

        override fun onSessionListChanged(sessions: List<TerminalSessionInfo>) {
            if (isAdded) refreshSessionList()
        }

        override fun onSessionTitleChanged(info: TerminalSessionInfo) {
            if (!isAdded) return
            if (info.handle == currentHandle) updateTopBar(info)
            refreshSessionList()
        }

        override fun onTextChanged(info: TerminalSessionInfo) {
            if (isAdded && info.handle == currentHandle) {
                binding?.terminalView?.onScreenUpdated()
            }
        }
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            val svc = (binder as? TerminalService.LocalBinder)?.service() ?: return
            service = svc
            bound = true
            svc.addListener(sessionListener)
            ensureSessionOnEntry(fromConnection = true)
            refreshSessionList()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service?.removeListener(sessionListener)
            service = null
            bound = false
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        val viewBinding = FragmentTerminalBinding.inflate(inflater, container, false)
        binding = viewBinding
        return viewBinding.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        val b = binding ?: return

        ViewCompat.setOnApplyWindowInsetsListener(b.terminalTopBar) { v, insets ->
            val top = insets.getInsets(WindowInsetsCompat.Type.statusBars()).top
            v.setPadding(v.paddingLeft, top, v.paddingRight, v.paddingBottom)
            insets
        }

        val drawerBaseTop = b.rightDrawer.paddingTop
        ViewCompat.setOnApplyWindowInsetsListener(b.rightDrawer) { v, insets ->
            val top = insets.getInsets(WindowInsetsCompat.Type.statusBars()).top
            v.setPadding(v.paddingLeft, drawerBaseTop + top, v.paddingRight, v.paddingBottom)
            insets
        }
        b.terminalDrawerLayout.setScrimColor(0x99000000.toInt())

        // Keep extra keys above the keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(b.terminalContent) { v, insets ->
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime()).bottom
            val nav = insets.getInsets(WindowInsetsCompat.Type.navigationBars()).bottom
            val bottom = maxOf(ime, nav)
            if (v.paddingBottom != bottom) {
                v.setPadding(v.paddingLeft, v.paddingTop, v.paddingRight, bottom)
                b.terminalView.post {
                    b.terminalView.updateSize()
                    b.terminalView.onScreenUpdated()
                }
            }
            insets
        }

        b.btnTerminalMenu.setOnClickListener {
            (activity as? MainActivity)?.openDrawer()
        }
        b.btnNewSession.setOnClickListener { newSession() }
        b.btnKeyboard.setOnClickListener { toggleSoftKeyboard() }
        b.sessionTitle.setOnClickListener { openRightDrawer(TAB_SESSIONS) }
        setupRightDrawer(b)

        // TerminalView wiring: text size first, so the renderer exists
        // before any session can attach.
        val terminalView = b.terminalView
        val defaultSize = TerminalView.getDefaultTextSize(requireContext())
        val fontSize = DistroPrefs.fontSize(requireContext(), defaultSize)
        terminalView.setTextSize(fontSize)
        ResourcesCompat.getFont(requireContext(), R.font.jetbrains_mono_nerd_font_mono)
            ?.let { terminalView.setTypeface(it) }
        applySavedPalette()
        val client = ZappTerminalViewClient(
            requireContext(), terminalView, fontSize, defaultSize,
            onFontSizeChanged = { DistroPrefs.setFontSize(requireContext(), it) },
        ) { toggleSoftKeyboard() }
        viewClient = client
        terminalView.setTerminalViewClient(client)
        terminalView.isFocusableInTouchMode = true
        // Extra keys inflate many buttons; keep first frame light.
        b.root.post {
            if (binding == null) return@post
            setupExtraKeys(b, terminalView)
            client.extraKeysView = extraKeysView
        }

        backCallback = object : OnBackPressedCallback(false) {
            override fun handleOnBackPressed() {
                val drawer = binding?.terminalDrawerLayout
                if (drawer?.isDrawerOpen(GravityCompat.END) == true) {
                    drawer.closeDrawer(GravityCompat.END)
                } else {
                    // Back goes to Dashboard; sessions stay alive.
                    (activity as? MainActivity)?.openSection(R.id.nav_dashboard)
                }
            }
        }.also { requireActivity().onBackPressedDispatcher.addCallback(viewLifecycleOwner, it) }
    }

    override fun onResume() {
        super.onResume()
        if (isHidden) return
        maybeRequestNotificationPermission()
        (activity as? MainActivity)?.setMenuButtonVisible(false)
        backCallback?.isEnabled = true
        ensureSessionOnEntry()
        binding?.terminalView?.requestFocus()
    }

    override fun onPause() {
        super.onPause()
        backCallback?.isEnabled = false
        hideSoftKeyboard()
        runCatching { binding?.terminalView?.attachSession(null) }
    }

    override fun onHiddenChanged(hidden: Boolean) {
        super.onHiddenChanged(hidden)
        if (!isAdded) return
        if (hidden) {
            backCallback?.isEnabled = false
            binding?.terminalDrawerLayout?.closeDrawer(GravityCompat.END, false)
            (activity as? MainActivity)?.setMenuButtonVisible(true)
        } else {
            maybeRequestNotificationPermission()
            (activity as? MainActivity)?.setMenuButtonVisible(false)
            backCallback?.isEnabled = true
            ensureSessionOnEntry()
            binding?.terminalView?.requestFocus()
        }
    }

    override fun onDestroyView() {
        if (bound) {
            runCatching { requireContext().unbindService(serviceConnection) }
            bound = false
        }
        service?.removeListener(sessionListener)
        service = null
        sessionAdapter = null
        aiToolAdapter = null
        extraKeysView = null
        viewClient = null
        binding = null
        super.onDestroyView()
    }

    private fun maybeRequestNotificationPermission() {
        if (isHidden || Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val ctx = context ?: return
        if (DistroPrefs.notificationAsked(ctx)) return
        if (ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) return
        DistroPrefs.markNotificationAsked(ctx)
        notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    // --- sessions -------------------------------------------------------

    private fun bindTerminalService() {
        if (bound) return
        val ctx = requireContext()
        TerminalService.start(ctx)
        val intent = Intent(ctx, TerminalService::class.java)
        bound = ctx.bindService(intent, serviceConnection, Context.BIND_AUTO_CREATE)
    }

    private fun ensureSessionOnEntry(fromConnection: Boolean = false) {
        if (!isAdded || (isHidden && !fromConnection)) return
        val svc = service
        if (svc == null) {
            bindTerminalService()
            return
        }
        val existing = currentHandle?.let { svc.getSession(it) } ?: svc.getCurrentSession()
        if (existing != null) {
            showSession(existing)
            return
        }
        if (creatingSession || svc.sessionCount() > 0) return
        creatingSession = true
        // File checks off main; session creation itself stays on main.
        lifecycleScope.launch {
            val prepared = withContext(Dispatchers.IO) { svc.prepareSession() }
            val created = svc.createPreparedSession(prepared)
            creatingSession = false
            if (!isAdded || isHidden) return@launch
            if (created != null) {
                showSession(created)
            } else {
                Toast.makeText(
                    requireContext(), R.string.terminal_create_failed, Toast.LENGTH_LONG,
                ).show()
                (activity as? MainActivity)?.openSection(R.id.nav_dashboard)
            }
        }
    }

    private fun detachAndUnbind() {
        currentHandle = null
        binding?.terminalDrawerLayout?.closeDrawer(GravityCompat.END, false)
        runCatching { binding?.terminalView?.attachSession(null) }
        service?.removeListener(sessionListener)
        if (bound) {
            runCatching { context?.unbindService(serviceConnection) }
            bound = false
        }
        service = null
    }

    fun showSession(info: TerminalSessionInfo) {
        currentHandle = info.handle
        service?.setCurrentHandle(info.handle)
        val terminalView = binding?.terminalView ?: return
        if (terminalView.mRenderer == null) {
            val defaultSize = TerminalView.getDefaultTextSize(requireContext())
            terminalView.setTextSize(DistroPrefs.fontSize(requireContext(), defaultSize))
        }
        applySavedPalette(listOf(info))
        terminalView.attachSession(info.terminalSession)
        terminalView.post {
            terminalView.updateSize()
            terminalView.onScreenUpdated()
        }
        terminalView.requestFocus()
        updateTopBar(info)
        refreshSessionList()
    }

    private fun newSession() {
        val svc = service ?: run {
            bindTerminalService()
            Toast.makeText(requireContext(), R.string.terminal_starting, Toast.LENGTH_SHORT).show()
            return
        }
        lifecycleScope.launch {
            val prepared = withContext(Dispatchers.IO) { svc.prepareSession() }
            val created = svc.createPreparedSession(prepared)
            if (!isAdded) return@launch
            if (created == null) {
                Toast.makeText(
                    requireContext(), R.string.terminal_create_failed, Toast.LENGTH_LONG,
                ).show()
            } else {
                showSession(created)
            }
        }
    }

    fun switchToSession(handle: String) {
        service?.getSession(handle)?.let { showSession(it) }
    }

    fun killSession(handle: String) {
        service?.killSession(handle)
    }

    fun renameSession(handle: String, newName: String) {
        service?.renameSession(handle, newName)
        refreshSessionList()
    }

    private fun updateTopBar(info: TerminalSessionInfo) {
        binding?.sessionTitle?.text = info.displayName
    }

    private fun refreshSessionList() {
        val b = binding ?: return
        val sessions = service?.getSessions() ?: emptyList()
        b.sessionCount.text =
            if (sessions.isNotEmpty()) {
                getString(R.string.terminal_session_count, sessions.size)
            } else {
                ""
            }
        b.drawerSessionCount.text = getString(R.string.terminal_session_count, sessions.size)
        b.drawerEmptyText.visibility = if (sessions.isEmpty()) View.VISIBLE else View.GONE
        b.drawerSessionList.visibility = if (sessions.isEmpty()) View.GONE else View.VISIBLE
        sessionAdapter?.submit(sessions, currentHandle)
    }

    // --- extra keys -----------------------------------------------------

    private fun setupExtraKeys(b: FragmentTerminalBinding, terminalView: TerminalView) {
        val keysView = b.extraKeysView
        extraKeysView = keysView
        val delegate = TerminalExtraKeys(terminalView)
        keysView.setExtraKeysViewClient(object : ExtraKeysView.IExtraKeysView {
            override fun onExtraKeyButtonClick(
                view: View, buttonInfo: ExtraKeyButton, button: MaterialButton,
            ) {
                if (buttonInfo.key == DRAWER_KEY) {
                    openRightDrawer(TAB_SESSIONS)
                } else {
                    delegate.onExtraKeyButtonClick(view, buttonInfo, button)
                }
            }

            override fun performExtraKeyButtonHapticFeedback(
                view: View, buttonInfo: ExtraKeyButton, button: MaterialButton,
            ): Boolean = delegate.performExtraKeyButtonHapticFeedback(view, buttonInfo, button)
        })
        val info = try {
            ExtraKeysInfo(
                DEFAULT_EXTRA_KEYS,
                "default",
                ExtraKeysConstants.CONTROL_CHARS_ALIASES,
            )
        } catch (e: Exception) {
            android.util.Log.e("TerminalFragment", "Extra keys parse failed", e)
            return
        }
        val heightPx = (resources.displayMetrics.density * 96).toInt()
        keysView.layoutParams = keysView.layoutParams.apply { height = heightPx }
        keysView.requestLayout()
        keysView.reload(info, heightPx.toFloat())
    }

    // --- right drawer ---------------------------------------------------

    private fun setupRightDrawer(b: FragmentTerminalBinding) {
        val adapter = TerminalDrawerSessionAdapter(
            onSelect = { handle ->
                switchToSession(handle)
                closeRightDrawer()
            },
            onKill = { handle -> killSession(handle) },
            onRename = { handle, name -> showRenameDialog(handle, name) },
        )
        sessionAdapter = adapter
        b.drawerSessionList.layoutManager = LinearLayoutManager(requireContext())
        b.drawerSessionList.itemAnimator = null
        b.drawerSessionList.adapter = adapter
        b.tabSessions.setOnClickListener { selectDrawerTab(TAB_SESSIONS) }
        b.tabTools.setOnClickListener { selectDrawerTab(TAB_TOOLS) }
        b.tabTema.setOnClickListener { selectDrawerTab(TAB_TEMA) }
        b.btnDrawerNewSession.setOnClickListener {
            closeRightDrawer()
            newSession()
        }
        val toolsAdapter = AiToolAdapter { tool -> onAiToolTap(tool) }
        aiToolAdapter = toolsAdapter
        b.panelTools.layoutManager = LinearLayoutManager(requireContext())
        b.panelTools.itemAnimator = null
        b.panelTools.adapter = toolsAdapter
        selectDrawerTab(TAB_SESSIONS)
        refreshSessionList()
    }

    private fun selectDrawerTab(tab: Int) {
        val b = binding ?: return
        b.panelSessions.visibility = if (tab == TAB_SESSIONS) View.VISIBLE else View.GONE
        b.panelTools.visibility = if (tab == TAB_TOOLS) View.VISIBLE else View.GONE
        b.panelTema.visibility = if (tab == TAB_TEMA) View.VISIBLE else View.GONE
        val tabs = listOf(b.tabSessions, b.tabTools, b.tabTema)
        tabs.forEachIndexed { index, view ->
            val active = index == tab
            view.setBackgroundResource(
                if (active) R.drawable.bg_re_tab_active else R.drawable.bg_re_tab_inactive
            )
            view.setTextColor(
                ContextCompat.getColor(
                    requireContext(),
                    if (active) R.color.text_primary else R.color.text_secondary,
                )
            )
        }
        when (tab) {
            TAB_TOOLS -> refreshAiTools()
            TAB_TEMA -> refreshTema()
            else -> refreshSessionList()
        }
    }

    private fun openRightDrawer(tab: Int) {
        val b = binding ?: return
        selectDrawerTab(tab)
        b.terminalDrawerLayout.openDrawer(GravityCompat.END)
    }

    private fun closeRightDrawer() {
        binding?.terminalDrawerLayout?.closeDrawer(GravityCompat.END)
    }

    private fun refreshAiTools() {
        val adapter = aiToolAdapter ?: return
        val ctx = context ?: return
        val current = currentSession()
        val distroId = current?.distroId
        lifecycleScope.launch {
            val installed = withContext(Dispatchers.IO) {
                // Failsafe session has no distro; do not borrow the active one.
                val distro = if (current != null && distroId == null) {
                    null
                } else {
                    ZappDistroSessions.resolveDistro(ctx, distroId)
                }
                if (distro == null) {
                    emptyMap()
                } else {
                    AiTools.all.associate { it.id to AiTools.isInstalled(ctx, distro, it) }
                }
            }
            if (isAdded) adapter.submit(installed)
        }
    }

    private fun currentSession(): TerminalSessionInfo? =
        currentHandle?.let { service?.getSession(it) } ?: service?.getCurrentSession()

    private fun onAiToolTap(tool: AiTool) {
        val ctx = context ?: return
        val svc = service ?: run {
            bindTerminalService()
            Toast.makeText(ctx, R.string.terminal_starting, Toast.LENGTH_SHORT).show()
            return
        }
        val current = currentSession()
        if (current == null || current.distroId == null) {
            Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            return
        }
        lifecycleScope.launch {
            // Installed tool opens in a new session; install runs in current.
            val prepared = withContext(Dispatchers.IO) {
                val distro = ZappDistroSessions.resolveDistro(ctx, current.distroId)
                    ?: return@withContext null
                if (!AiTools.isInstalled(ctx, distro, tool)) {
                    return@withContext AiTools.installCommand(distro, tool) to null
                }
                val session = svc.prepareSession(
                    distroId = distro.id,
                    name = tool.name,
                    bootCommand = AiTools.launchCommand(distro, tool),
                    requireDistro = true,
                ) ?: return@withContext null
                null to session
            }
            if (!isAdded) return@launch
            if (prepared == null) {
                Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                return@launch
            }
            val (installCommand, preparedSession) = prepared
            if (installCommand != null) {
                // Re-check: the session may have ended while resolving.
                val target = svc.getSession(current.handle)
                if (target == null || target.finished) {
                    Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                    return@launch
                }
                closeRightDrawer()
                target.terminalSession.write(installCommand + "\n")
                binding?.terminalView?.requestFocus()
                return@launch
            }
            val created = svc.createPreparedSession(preparedSession)
            if (created == null) {
                Toast.makeText(ctx, R.string.terminal_create_failed, Toast.LENGTH_LONG).show()
            } else {
                closeRightDrawer()
                showSession(created)
            }
        }
    }

    // --- tema -----------------------------------------------------------

    private fun applySavedPalette(sessions: List<TerminalSessionInfo>? = null) {
        val ctx = context ?: return
        val palette = TerminalCustomize.paletteById(DistroPrefs.paletteId(ctx))
        TerminalCustomize.applyPalette(palette, sessions ?: service?.getSessions().orEmpty())
        binding?.terminalView?.setBackgroundColor(palette.background)
        binding?.terminalView?.invalidate()
    }

    private fun refreshTema() {
        val ctx = context ?: return
        if (binding == null) return
        val current = currentSession()
        lifecycleScope.launch {
            val state = withContext(Dispatchers.IO) {
                val distro = if (current != null && current.distroId == null) {
                    null
                } else {
                    ZappDistroSessions.resolveDistro(ctx, current?.distroId)
                }
                TerminalCustomize.state(ctx, distro)
            }
            if (isAdded) buildTemaPanel(state)
        }
    }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private fun temaText(text: String, size: Float, colorRes: Int, bold: Boolean = false) =
        TextView(requireContext()).apply {
            this.text = text
            textSize = size
            setTextColor(ContextCompat.getColor(requireContext(), colorRes))
            if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        }

    private fun temaRow(selected: Boolean): LinearLayout =
        LinearLayout(requireContext()).apply {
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

    private fun temaBadge(): TextView =
        temaText(getString(R.string.terminal_tema_selected), 12f, R.color.teal, bold = true)

    private fun buildTemaPanel(state: TerminalCustomize.State) {
        val b = binding ?: return
        val content = b.temaContent
        content.removeAllViews()
        val selectedPalette = DistroPrefs.paletteId(requireContext())

        content.addView(
            temaText(getString(R.string.terminal_tema_warna), 16f, R.color.text_primary, true)
                .apply { setPadding(0, 0, 0, dp(10)) }
        )
        for (palette in TerminalCustomize.palettes) {
            val row = temaRow(palette.id == selectedPalette)
            row.addView(
                temaText(palette.name, 15f, R.color.text_primary).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
            )
            val dots = LinearLayout(requireContext()).apply {
                orientation = LinearLayout.HORIZONTAL
            }
            for (color in palette.ansi.slice(1..6) + palette.cursor) {
                dots.addView(View(requireContext()).apply {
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
            if (palette.id == selectedPalette) {
                row.addView(temaBadge().apply { setPadding(dp(10), 0, 0, 0) })
            }
            row.setOnClickListener {
                DistroPrefs.setPaletteId(requireContext(), palette.id)
                applySavedPalette()
                buildTemaPanel(state)
            }
            content.addView(row)
        }

        content.addView(
            temaText(getString(R.string.terminal_tema_prompt), 16f, R.color.text_primary, true)
                .apply { setPadding(0, dp(14), 0, dp(6)) }
        )
        content.addView(
            temaText(
                getString(
                    if (state.distro == null) R.string.terminal_tema_no_distro
                    else R.string.terminal_tema_prompt_note
                ),
                13f, R.color.text_secondary,
            ).apply { setPadding(0, 0, 0, dp(10)) }
        )
        for (preset in TerminalCustomize.presets) {
            val selected = state.distro != null && preset == state.presetId
            val row = temaRow(selected)
            row.alpha = if (state.distro == null) 0.45f else 1f
            row.addView(
                temaText(TerminalCustomize.presetName(preset), 15f, R.color.text_primary).apply {
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
            )
            if (selected) row.addView(temaBadge())
            row.setOnClickListener { onPresetTap(preset) }
            content.addView(row)
        }

        content.addView(
            temaText(getString(R.string.terminal_tema_lainnya), 16f, R.color.text_primary, true)
                .apply { setPadding(0, dp(14), 0, dp(10)) }
        )
        content.addView(
            temaToggleRow(
                state, "blesh",
                getString(R.string.terminal_tema_blesh),
                getString(R.string.terminal_tema_blesh_desc),
                state.bleEnabled,
            )
        )
        content.addView(
            temaToggleRow(
                state, "fastfetch",
                getString(R.string.terminal_tema_fastfetch),
                getString(R.string.terminal_tema_fastfetch_desc),
                state.fastfetchEnabled,
            )
        )
    }

    private fun temaToggleRow(
        state: TerminalCustomize.State,
        id: String,
        name: String,
        desc: String,
        enabled: Boolean,
    ): LinearLayout {
        val row = temaRow(false)
        row.alpha = if (state.distro == null) 0.45f else 1f
        val texts = LinearLayout(requireContext()).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        texts.addView(temaText(name, 15f, R.color.text_primary))
        texts.addView(temaText(desc, 12f, R.color.text_secondary))
        row.addView(texts)
        val toggle = MaterialSwitch(requireContext()).apply {
            text = ""
            textOn = ""
            textOff = ""
            showText = false
            isChecked = enabled
            isEnabled = state.distro != null
            isClickable = false
            isFocusable = false
            setOnCheckedChangeListener { _, checked -> onTemaToggle(id, name, checked) }
        }
        row.addView(toggle)
        row.setOnClickListener { toggle.isChecked = !toggle.isChecked }
        return row
    }

    private fun runInCurrentSession(command: String): Boolean {
        val current = currentSession() ?: return false
        val target = service?.getSession(current.handle) ?: return false
        if (target.finished) return false
        closeRightDrawer()
        target.terminalSession.write(command + "\n")
        binding?.terminalView?.requestFocus()
        return true
    }

    private fun onPresetTap(preset: String) {
        val ctx = context ?: return
        val current = currentSession()
        if (current == null || current.distroId == null) {
            Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            return
        }
        lifecycleScope.launch {
            val command = withContext(Dispatchers.IO) {
                val distro = ZappDistroSessions.resolveDistro(ctx, current.distroId)
                    ?: return@withContext null to false
                TerminalCustomize.applyPreset(ctx, distro, preset) to true
            }
            if (!isAdded) return@launch
            val (typed, ok) = command
            if (!ok) {
                Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            } else if (typed != null) {
                if (!runInCurrentSession(typed)) {
                    Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                }
            } else {
                Toast.makeText(
                    ctx,
                    getString(
                        R.string.terminal_tema_preset_applied,
                        TerminalCustomize.presetName(preset),
                    ),
                    Toast.LENGTH_SHORT,
                ).show()
                refreshTema()
            }
        }
    }

    private fun onTemaToggle(id: String, name: String, on: Boolean) {
        val ctx = context ?: return
        val current = currentSession()
        if (current == null || current.distroId == null) {
            Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
            refreshTema()
            return
        }
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                val distro = ZappDistroSessions.resolveDistro(ctx, current.distroId)
                    ?: return@withContext null to false
                TerminalCustomize.setToggle(ctx, distro, id, on) to true
            }
            if (!isAdded) return@launch
            val (typed, ok) = result
            if (!ok) {
                Toast.makeText(ctx, R.string.terminal_tool_no_distro, Toast.LENGTH_LONG).show()
                refreshTema()
            } else if (typed != null) {
                if (!runInCurrentSession(typed)) refreshTema()
            } else {
                Toast.makeText(
                    ctx,
                    getString(
                        if (on) R.string.terminal_tema_toggle_on
                        else R.string.terminal_tema_toggle_off,
                        name,
                    ),
                    Toast.LENGTH_SHORT,
                ).show()
                refreshTema()
            }
        }
    }

    private fun showRenameDialog(handle: String, currentName: String) {
        val dialogBinding = DialogRenameSessionBinding.inflate(layoutInflater)
        val input = dialogBinding.renameInput
        input.setText(currentName)
        input.setSelection(input.text?.length ?: 0)
        input.selectAll()

        val dialog = MaterialAlertDialogBuilder(requireContext())
            .setView(dialogBinding.root)
            .create()
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.window?.setSoftInputMode(
            WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE
        )

        fun save() {
            val name = input.text?.toString()?.trim().orEmpty()
            if (name.isEmpty()) {
                dialogBinding.renameInputLayout.error =
                    getString(R.string.terminal_rename_empty)
                return
            }
            renameSession(handle, name)
            dialog.dismiss()
        }

        dialogBinding.btnRenameCancel.setOnClickListener { dialog.dismiss() }
        dialogBinding.btnRenameSave.setOnClickListener { save() }
        input.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE) {
                save()
                true
            } else {
                false
            }
        }
        dialog.show()
        input.requestFocus()
        input.post {
            val imm = requireContext()
                .getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT)
        }
    }

    // --- keyboard / IME -------------------------------------------------

    private fun toggleSoftKeyboard() {
        val view = binding?.terminalView ?: return
        view.requestFocus()
        val imeVisible = ViewCompat.getRootWindowInsets(view)
            ?.isVisible(WindowInsetsCompat.Type.ime()) == true
        val imm = requireContext().getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            ?: return
        if (imeVisible) {
            imm.hideSoftInputFromWindow(view.windowToken, 0)
        } else {
            view.post { imm.showSoftInput(view, 0) }
        }
    }

    private fun hideSoftKeyboard() {
        val view = binding?.terminalView ?: return
        val imm = requireContext().getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            ?: return
        imm.hideSoftInputFromWindow(view.windowToken, 0)
    }

    companion object {
        private const val DRAWER_KEY = "DRAWER"
        private const val TAB_SESSIONS = 0
        private const val TAB_TOOLS = 1
        private const val TAB_TEMA = 2

        // Default extra-keys layout, two rows.
        const val DEFAULT_EXTRA_KEYS =
            "[[\"ESC\",{\"key\": \"DRAWER\", \"display\": \"≡\", \"popup\": \"/\"}," +
                "{\"key\": \"-\", \"popup\": \"|\"},\"HOME\",\"UP\",\"END\",\"PGUP\"], " +
                "[\"TAB\",\"CTRL\",\"ALT\",\"LEFT\",\"DOWN\",\"RIGHT\",\"PGDN\"]]"
    }
}
