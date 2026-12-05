package com.zapp.app.ui.dashboard

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.zapp.app.MainActivity
import com.zapp.app.R
import com.zapp.app.databinding.FragmentDashboardBinding
import com.zapp.app.ui.home.RecentActivity
import android.graphics.Color
import android.view.Gravity
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

// Dashboard screen; quick actions reuse the drawer navigation.
class DashboardFragment : Fragment() {

    private var binding: FragmentDashboardBinding? = null
    private var scrollAccumulator = 0

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentDashboardBinding.inflate(inflater, container, false)
        binding = viewBinding
        // Accumulated distance decides, so even very slow scrolling toggles the button.
        viewBinding.homeScroll.setOnScrollChangeListener { _, _, scrollY, _, oldScrollY ->
            val activity = requireActivity() as MainActivity
            val dy = scrollY - oldScrollY
            if (scrollY == 0) {
                scrollAccumulator = 0
                activity.setMenuButtonVisible(true)
                return@setOnScrollChangeListener
            }
            // A direction change restarts the accumulation.
            if ((scrollAccumulator > 0 && dy < 0) || (scrollAccumulator < 0 && dy > 0)) {
                scrollAccumulator = 0
            }
            scrollAccumulator += dy
            when {
                scrollAccumulator > 30 -> {
                    scrollAccumulator = 0
                    activity.setMenuButtonVisible(false)
                }
                scrollAccumulator < -30 -> {
                    scrollAccumulator = 0
                    activity.setMenuButtonVisible(true)
                }
            }
        }
        viewBinding.cardHex.setOnClickListener { openSection(R.id.nav_hex) }
        viewBinding.cardReStudio.setOnClickListener { openSection(R.id.nav_re_studio) }
        viewBinding.cardDumper.setOnClickListener { openSection(R.id.nav_dumper) }
        viewBinding.cardAntiSplit.setOnClickListener { openSection(R.id.nav_antisplit) }
        viewBinding.cardInject.setOnClickListener { openSection(R.id.nav_inject) }
        viewBinding.cardSettings.setOnClickListener { openSection(R.id.nav_settings) }
        renderRecent(viewBinding)
        return viewBinding.root
    }

    // Fills the Recent activity section from the local activity log.
    private fun renderRecent(viewBinding: FragmentDashboardBinding) {
        val container = viewBinding.llRecent
        container.removeAllViews()
        val context = requireContext()
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val items = RecentActivity.list(context)
        if (items.isEmpty()) {
            val empty = TextView(context).apply {
                text = getString(R.string.home_recent_empty)
                setTextColor(ContextCompat.getColor(context, R.color.text_secondary))
                textSize = 13f
            }
            container.addView(empty)
            return
        }
        for (item in items) {
            val row = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setBackgroundResource(R.drawable.bg_card)
                setPadding(dp(14), dp(12), dp(14), dp(12))
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(10) }
            }
            val icon = ImageView(context).apply {
                setImageResource(R.drawable.ic_check)
                layoutParams = LinearLayout.LayoutParams(dp(22), dp(22))
            }
            val label = TextView(context).apply {
                text = item.text
                setTextColor(Color.WHITE)
                textSize = 13.5f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    .apply { marginStart = dp(10) }
            }
            val time = TextView(context).apply {
                text = formatTime(item.time)
                setTextColor(ContextCompat.getColor(context, R.color.teal))
                textSize = 12f
            }
            row.addView(icon)
            row.addView(label)
            row.addView(time)
            container.addView(row)
        }
    }

    private fun formatTime(time: Long): String {
        val now = Calendar.getInstance()
        val then = Calendar.getInstance().apply { timeInMillis = time }
        val clock = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(time))
        return when {
            now.get(Calendar.YEAR) == then.get(Calendar.YEAR) &&
                now.get(Calendar.DAY_OF_YEAR) == then.get(Calendar.DAY_OF_YEAR) ->
                "Today \u2022 $clock"
            now.get(Calendar.YEAR) == then.get(Calendar.YEAR) &&
                now.get(Calendar.DAY_OF_YEAR) - then.get(Calendar.DAY_OF_YEAR) == 1 ->
                "Yesterday \u2022 $clock"
            else -> SimpleDateFormat("dd MMM \u2022 HH:mm", Locale.getDefault()).format(Date(time))
        }
    }

    private fun openSection(menuId: Int) {
        (requireActivity() as MainActivity).openSection(menuId)
    }

    override fun onDestroyView() {
        super.onDestroyView()
        (activity as? MainActivity)?.setMenuButtonVisible(true)
        binding = null
    }
}
