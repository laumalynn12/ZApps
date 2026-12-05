package com.zapp.app.ui.settings

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.fragment.app.Fragment
import com.zapp.app.R
import com.zapp.app.databinding.FragmentSectionBinding

// Single section screen; content comes from string resources.
class SettingsFragment : Fragment() {

    private var binding: FragmentSectionBinding? = null

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentSectionBinding.inflate(inflater, container, false)
        binding = viewBinding
        viewBinding.sectionIcon.setImageResource(R.drawable.ic_settings)
        viewBinding.sectionTitle.setText(R.string.menu_settings)
        viewBinding.sectionBody.setText(R.string.settings_body)
        return viewBinding.root
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }
}
