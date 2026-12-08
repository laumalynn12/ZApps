package com.zapp.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.view.inputmethod.InputMethodManager
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.GravityCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import com.zapp.app.databinding.ActivityMainBinding
import com.zapp.app.hex.ui.editor.HexEditorActivity
import com.zapp.app.re.ReLibraryLoader
import com.zapp.app.re.ReMcpController
import com.zapp.app.re.ReStudioFragment
import com.zapp.app.re.ReStudioStore
import com.zapp.app.ui.antisplit.AntiSplitFragment
import com.zapp.app.ui.dashboard.DashboardFragment
import com.zapp.app.ui.dumper.Il2CppDumperFragment
import com.zapp.app.ui.hex.HexViewerFragment
import com.zapp.app.ui.inject.InjectLibFragment
import com.zapp.app.ui.settings.SettingsFragment
import com.zapp.app.terminal.TerminalFragment
import com.zapp.app.terminal.TerminalService

// Hosts the navigation drawer; no action bar, a floating button opens the drawer.
class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var menuButtonHidden = false
    private var currentSectionId = 0

    private val storagePermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Keep the drawer header clear of the status bar.
        val header = binding.navView.getHeaderView(0)
        val headerTop = header.paddingTop
        ViewCompat.setOnApplyWindowInsetsListener(header) { view, insets ->
            val top = insets.getInsets(WindowInsetsCompat.Type.statusBars()).top
            view.setPadding(view.paddingLeft, headerTop + top, view.paddingRight, view.paddingBottom)
            insets
        }
        binding.drawerLayout.setScrimColor(0x99000000.toInt())

        binding.btnMenu.setOnClickListener {
            binding.drawerLayout.openDrawer(GravityCompat.START)
        }

        binding.navView.setNavigationItemSelectedListener { item ->
            openSection(item.itemId)
            binding.drawerLayout.closeDrawer(GravityCompat.START)
            true
        }

        // Live terminal session count on the Terminal drawer item.
        TerminalService.addSessionCountListener { count ->
            val label = getString(R.string.menu_terminal)
            binding.navView.menu.findItem(R.id.nav_terminal).title =
                if (count > 0) "$label ($count)" else label
        }

        // Back closes the drawer first, moves task to background if MCP is running, else default back.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (binding.drawerLayout.isDrawerOpen(GravityCompat.START)) {
                    binding.drawerLayout.closeDrawer(GravityCompat.START)
                } else if (ReMcpController.server.isRunning()) {
                    moveTaskToBack(true)
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        if (savedInstanceState == null &&
            intent.getBooleanExtra(TerminalService.EXTRA_OPEN_TERMINAL, false)
        ) {
            openSection(R.id.nav_terminal)
            return
        }

        if (savedInstanceState == null && handleExternalOpen(intent)) {
            return
        }

        if (savedInstanceState == null) {
            openSection(R.id.nav_dashboard)
            if (StorageAccess.shouldPromptOnFirstLaunch(this)) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    StorageAccess.openAllFilesSettings(this)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    storagePermissionLauncher.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                }
            }
        } else {
            // A restored fragment is already on screen; match and enforce single visible section.
            val savedSection = savedInstanceState.getInt(STATE_SECTION_ID, 0)
            val visible = supportFragmentManager.fragments.firstOrNull { !it.isHidden }
                ?: supportFragmentManager.findFragmentById(R.id.fragment_container)
            currentSectionId = if (savedSection != 0) {
                savedSection
            } else when (visible) {
                is Il2CppDumperFragment -> R.id.nav_dumper
                is AntiSplitFragment -> R.id.nav_antisplit
                is InjectLibFragment -> R.id.nav_inject
                is HexViewerFragment -> R.id.nav_hex
                is ReStudioFragment -> R.id.nav_re_studio
                is SettingsFragment -> R.id.nav_settings
                is TerminalFragment -> R.id.nav_terminal
                else -> R.id.nav_dashboard
            }
            val activeTag = "sec_$currentSectionId"
            val tx = supportFragmentManager.beginTransaction()
            var changed = false
            for (frag in supportFragmentManager.fragments) {
                if (frag.tag == activeTag && frag.isHidden) {
                    tx.show(frag)
                    changed = true
                } else if (frag.tag != activeTag && !frag.isHidden) {
                    tx.hide(frag)
                    changed = true
                }
            }
            if (changed) tx.commit()
            binding.navView.setCheckedItem(currentSectionId)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(TerminalService.EXTRA_OPEN_TERMINAL, false)) {
            openSection(R.id.nav_terminal)
        }
        handleExternalOpen(intent)
    }

    private fun handleExternalOpen(intent: Intent): Boolean {
        if (intent.action != Intent.ACTION_VIEW) return false
        val uri = intent.data ?: return false
        val name = runCatching { ReLibraryLoader.resolveFileName(this, uri) }
            .getOrDefault(uri.lastPathSegment.orEmpty()).lowercase()
        val ext = name.substringAfterLast('.', "")
        val isApk = ext == "apk" ||
            contentResolver.getType(uri) == "application/vnd.android.package-archive"
        if (ext == "so" || ext == "elf" || isApk) {
            ReStudioStore.pendingOpenUri = uri.toString()
            openSection(R.id.nav_re_studio)
            (supportFragmentManager.findFragmentByTag("sec_${R.id.nav_re_studio}") as? ReStudioFragment)
                ?.requestOpen(uri)
            return true
        }
        runCatching {
            contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
        }
        openSection(R.id.nav_hex)
        val hexIntent = Intent(this, HexEditorActivity::class.java)
        hexIntent.data = uri
        hexIntent.addFlags(
            Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        )
        startActivity(hexIntent)
        return true
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (currentSectionId != 0) {
            outState.putInt(STATE_SECTION_ID, currentSectionId)
        }
    }

    // Slides the menu button off to the left, or back in.
    fun setMenuButtonVisible(visible: Boolean) {
        if (menuButtonHidden != visible) return
        menuButtonHidden = !visible
        val button = binding.btnMenu
        val margin = (button.layoutParams as ViewGroup.MarginLayoutParams).leftMargin
        val target = if (visible) 0f else -(button.width + margin).toFloat()
        button.animate()
            .translationX(target)
            .setDuration(250)
            .setInterpolator(DecelerateInterpolator())
            .start()
        button.isClickable = visible
    }

    // Opens the navigation drawer; used by TerminalFragment's own top bar.
    fun openDrawer() {
        binding.drawerLayout.openDrawer(GravityCompat.START)
    }

    // Shows/hides cached drawer fragments so switching sections never destroys RE Studio / active sessions.
    fun openSection(menuId: Int) {
        val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        currentFocus?.windowToken?.let { imm?.hideSoftInputFromWindow(it, 0) }
        // Terminal hides the floating button (it has its own top bar);
        // every other section shows it.
        setMenuButtonVisible(menuId != R.id.nav_terminal)
        val tag = "sec_$menuId"
        val existing = supportFragmentManager.findFragmentByTag(tag)
        if (menuId == currentSectionId && existing != null && !existing.isHidden) {
            binding.navView.setCheckedItem(menuId)
            return
        }
        currentSectionId = menuId
        val tx = supportFragmentManager.beginTransaction()
        for (frag in supportFragmentManager.fragments) {
            if (frag.tag != tag && !frag.isHidden) {
                tx.hide(frag)
            }
        }
        if (existing != null) {
            tx.show(existing)
        } else {
            val fragment: Fragment = when (menuId) {
                R.id.nav_hex -> HexViewerFragment()
                R.id.nav_re_studio -> ReStudioFragment()
                R.id.nav_dumper -> Il2CppDumperFragment()
                R.id.nav_antisplit -> AntiSplitFragment()
                R.id.nav_inject -> InjectLibFragment()
                R.id.nav_settings -> SettingsFragment()
                R.id.nav_terminal -> TerminalFragment()
                else -> DashboardFragment()
            }
            tx.add(R.id.fragment_container, fragment, tag)
        }
        tx.commit()
        binding.navView.setCheckedItem(menuId)
    }

    companion object {
        private const val STATE_SECTION_ID = "zapp_current_section_id"
    }
}
