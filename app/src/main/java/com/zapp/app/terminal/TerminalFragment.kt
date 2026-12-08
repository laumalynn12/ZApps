package com.zapp.app.terminal

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Build
import android.os.IBinder
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.termux.shared.termux.extrakeys.ExtraKeysConstants
import com.termux.shared.termux.extrakeys.ExtraKeysInfo
import com.termux.shared.termux.extrakeys.ExtraKeysView
import com.termux.shared.termux.terminal.io.TerminalExtraKeys
import com.termux.view.TerminalView
import com.zapp.app.MainActivity
import com.zapp.app.R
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
        }

        override fun onSessionListChanged(sessions: List<TerminalSessionInfo>) {
            if (isAdded) refreshSessionList()
        }

        override fun onSessionTitleChanged(info: TerminalSessionInfo) {
            if (isAdded && info.handle == currentHandle) updateTopBar(info)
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

        // Keep extra keys above the keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(b.root) { v, insets ->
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
        b.btnSessionList.setOnClickListener { showSessionList() }
        b.btnKeyboard.setOnClickListener { toggleSoftKeyboard() }
        b.sessionTitle.setOnClickListener { showSessionList() }

        // TerminalView wiring: text size first, so the renderer exists
        // before any session can attach.
        val terminalView = b.terminalView
        val defaultSize = TerminalView.getDefaultTextSize(requireContext())
        val fontSize = DistroPrefs.fontSize(requireContext(), defaultSize)
        terminalView.setTextSize(fontSize)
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
                // Back goes to Dashboard; sessions stay alive.
                (activity as? MainActivity)?.openSection(R.id.nav_dashboard)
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
        terminalView.attachSession(info.terminalSession)
        terminalView.post {
            terminalView.updateSize()
            terminalView.onScreenUpdated()
        }
        terminalView.requestFocus()
        updateTopBar(info)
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
        val count = service?.sessionCount() ?: 0
        binding?.sessionCount?.text =
            if (count > 0) getString(R.string.terminal_session_count, count) else ""
    }

    // --- extra keys -----------------------------------------------------

    private fun setupExtraKeys(b: FragmentTerminalBinding, terminalView: TerminalView) {
        val keysView = b.extraKeysView
        extraKeysView = keysView
        keysView.setExtraKeysViewClient(TerminalExtraKeys(terminalView))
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

    // --- session list ---------------------------------------------------

    private fun showSessionList() {
        val svc = service ?: return
        TerminalSessionListSheet.newInstance(
            sessions = svc.getSessions(),
            currentHandle = currentHandle,
        ).apply {
            onSelect = { handle -> switchToSession(handle) }
            onKill = { handle -> killSession(handle) }
            onRename = { handle, name -> renameSession(handle, name) }
        }.show(parentFragmentManager, TAG_SESSION_SHEET)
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
        private const val TAG_SESSION_SHEET = "terminal_sessions"

        // Default extra-keys layout, two rows.
        const val DEFAULT_EXTRA_KEYS =
            "[[\"ESC\",\"/\",{\"key\": \"-\", \"popup\": \"|\"},\"HOME\",\"UP\",\"END\",\"PGUP\"], " +
                "[\"TAB\",\"CTRL\",\"ALT\",\"LEFT\",\"DOWN\",\"RIGHT\",\"PGDN\"]]"
    }
}
