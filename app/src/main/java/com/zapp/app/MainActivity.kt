package com.zapp.app

import android.Manifest
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.GravityCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import com.zapp.app.databinding.ActivityMainBinding
import com.zapp.app.re.ReStudioFragment
import com.zapp.app.ui.antisplit.AntiSplitFragment
import com.zapp.app.ui.dashboard.DashboardFragment
import com.zapp.app.ui.dumper.Il2CppDumperFragment
import com.zapp.app.ui.hex.HexViewerFragment
import com.zapp.app.ui.inject.InjectLibFragment
import com.zapp.app.ui.settings.SettingsFragment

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

        // Back closes the drawer first, then falls back to the default behavior.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (binding.drawerLayout.isDrawerOpen(GravityCompat.START)) {
                    binding.drawerLayout.closeDrawer(GravityCompat.START)
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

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
            // A restored fragment is already on screen; just resync the state.
            currentSectionId = when (supportFragmentManager.findFragmentById(R.id.fragment_container)) {
                is Il2CppDumperFragment -> R.id.nav_dumper
                is AntiSplitFragment -> R.id.nav_antisplit
                is InjectLibFragment -> R.id.nav_inject
                is HexViewerFragment -> R.id.nav_hex
                is ReStudioFragment -> R.id.nav_re_studio
                is SettingsFragment -> R.id.nav_settings
                else -> R.id.nav_dashboard
            }
            binding.navView.setCheckedItem(currentSectionId)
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

    // Shows a drawer section and marks it as selected. Re-selecting the
    // section that is already open keeps its state untouched.
    fun openSection(menuId: Int) {
        setMenuButtonVisible(true)
        if (menuId == currentSectionId &&
            supportFragmentManager.findFragmentById(R.id.fragment_container) != null
        ) {
            binding.navView.setCheckedItem(menuId)
            return
        }
        currentSectionId = menuId
        val fragment: Fragment = when (menuId) {
            R.id.nav_hex -> HexViewerFragment()
            R.id.nav_re_studio -> ReStudioFragment()
            R.id.nav_dumper -> Il2CppDumperFragment()
            R.id.nav_antisplit -> AntiSplitFragment()
            R.id.nav_inject -> InjectLibFragment()
            R.id.nav_settings -> SettingsFragment()
            else -> DashboardFragment()
        }
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragment_container, fragment)
            .commit()
        binding.navView.setCheckedItem(menuId)
    }
}
