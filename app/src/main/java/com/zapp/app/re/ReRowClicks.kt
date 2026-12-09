package com.zapp.app.re

import android.widget.Toast
import androidx.fragment.app.Fragment

/** Row click routing for list rows, flow-drawer rows, and disassembly rows. */
class RowClickController(
    private val fragment: Fragment,
    private val navigate: (startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) -> Unit,
    private val openPseudo: (va: Long, label: String) -> Unit,
    private val openXrefs: (va: Long, label: String) -> Unit,
    private val copyCb: (text: String, label: String) -> Unit,
    private val hideKeyboard: () -> Unit,
) {
    fun handleListRowClick(row: ReRowUi) {
        hideKeyboard()
        when (row.tag) {
            TAG_EXEC_SECTION -> if (row.va != 0L) {
                ReStudioStore.disasmScopeFunc = false
                navigate(row.va, row.va, row.primary, true)
            }
            TAG_DATA_SECTION -> if (row.va != 0L) {
                openXrefs(row.va, row.primary)
            }
            TAG_STRING -> openXrefs(row.va, row.primary.take(40))
            TAG_FUNCTION -> {
                ReStudioStore.disasmScopeFunc = true
                navigate(row.va, row.va, row.primary, true)
            }
            TAG_EXPORT_SYMBOL -> if (row.va != 0L) {
                ReStudioStore.disasmScopeFunc = true
                navigate(row.va, row.va, row.primary, true)
            }
            TAG_IMPORT_SYMBOL -> if (row.va != 0L) {
                openXrefs(row.va, row.primary)
            } else {
                Toast.makeText(fragment.context, "External dynamic symbol has no local PLT stub", Toast.LENGTH_SHORT).show()
            }
            TAG_XREF -> navigate(row.va, row.va, row.primary, true)
        }
    }

    fun handleFlowRowClick(row: ReRowUi) {
        when (row.tag) {
            TAG_FLOW_CALLER, TAG_FLOW_CALLEE -> {
                if (row.va != 0L) {
                    navigate(row.va, row.va, row.primary, true)
                }
            }
            TAG_FLOW_DATA -> {
                if (row.secondaryVa != 0L) {
                    openXrefs(row.secondaryVa, row.primary)
                }
            }
            TAG_FLOW_BLOCK -> {
                if (row.va != 0L) {
                    navigate(row.va, row.va, row.primary, true)
                }
            }
            TAG_FLOW_DEEP_CALL -> {
                val target = if (row.secondaryVa != 0L) row.secondaryVa else row.va
                if (target != 0L) {
                    navigate(target, target, row.primary, true)
                }
            }
            TAG_FLOW_STRUCT_ACCESS -> {
                if (row.va != 0L) {
                    navigate(row.va, row.va, row.primary, true)
                }
            }
            TAG_FLOW_INFO -> {
                copyCb(row.rightVa, "value")
            }
        }
    }

    fun handleDisasmRowClick(row: DisasmRow) {
        if (!row.isFollowable) return
        if (row.kind == 1 || row.kind == 3) {
            val label = row.comment.ifBlank { row.targetVaHex }
            navigate(row.targetVa, row.targetVa, label, true)
        } else if (row.kind == 4) {
            val label = row.comment.ifBlank { row.targetVaHex }
            openXrefs(row.targetVa, label)
        }
    }

}
