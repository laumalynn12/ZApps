package com.zapp.app.ui.hex

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.Fragment
import com.zapp.app.databinding.FragmentHexViewerBinding
import com.zapp.app.hex.ui.editor.HexEditorActivity

// Entry screen for the hex editor; picks a file, then opens the editor.
class HexViewerFragment : Fragment() {

    private var binding: FragmentHexViewerBinding? = null

    private val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) openEditor(uri)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?
    ): View {
        val viewBinding = FragmentHexViewerBinding.inflate(inflater, container, false)
        binding = viewBinding
        viewBinding.btnSelectFile.setOnClickListener { picker.launch(arrayOf("*/*")) }
        return viewBinding.root
    }

    private fun openEditor(uri: Uri) {
        try {
            requireContext().contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            )
        } catch (e: Exception) {
            // Permission is best-effort; the grant flags below still apply.
        }
        val intent = Intent(requireContext(), HexEditorActivity::class.java)
        intent.data = uri
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        startActivity(intent)
    }

    override fun onDestroyView() {
        super.onDestroyView()
        binding = null
    }
}
