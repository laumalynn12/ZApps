package com.zapp.app.re

import com.zapp.app.R

/** Row context-action menus (open/decompile/xrefs/copy/hex) for list and disassembly rows. */
class ContextActionsController(
    private val listDialog: ReListDialogController,
    private val navigate: (startVa: Long, highlightVa: Long, label: String, pushHistory: Boolean) -> Unit,
    private val openPseudo: (va: Long, label: String) -> Unit,
    private val openXrefs: (va: Long, label: String) -> Unit,
    private val copy: (text: String, label: String) -> Unit,
    private val openInHex: (fileOffset: Long) -> Unit,
) {

    fun showRow(row: ReRowUi) {
        val options = mutableListOf(
            ReDialogOption("Open in Disassembly", row.rightVa, "ASM", R.color.teal),
            ReDialogOption("Decompile (Pseudo-C)", row.rightVa, "PSEUDO", R.color.magenta),
            ReDialogOption("Find Xrefs To", "Cross-references targeting ${row.rightVa}", "XREF", R.color.pink),
            ReDialogOption("Copy Name / Value", row.primary.take(64), "COPY", R.color.orange),
            ReDialogOption("Copy VA Address", row.rightVa, "HEX", R.color.violet),
        )
        if (row.fileOffset >= 0L) {
            options.add(
                ReDialogOption(
                    "Open in Hex Editor", ReTsvParser.formatHex(row.fileOffset),
                    "HEX", R.color.orange
                )
            )
        }
        listDialog.showCustomListDialog(
            title = row.primary.take(44),
            subtitle = "${row.meta} • ${row.rightVa}",
            options = options,
        ) { which ->
            when (which) {
                0 -> if (row.va != 0L) navigate(row.va, row.va, row.primary, true)
                1 -> if (row.va != 0L) openPseudo(row.va, row.primary)
                2 -> {
                    val target = if (row.secondaryVa != 0L) row.secondaryVa else row.va
                    if (target != 0L) openXrefs(target, row.primary)
                }
                3 -> copy(row.primary, "value")
                4 -> copy(row.rightVa, "VA")
                5 -> openInHex(row.fileOffset)
            }
        }
    }

    fun showDisasm(row: DisasmRow) {
        val options = ArrayList<ReDialogOption>()
        val actions = ArrayList<() -> Unit>()

        if (row.targetVa != 0L) {
            options.add(ReDialogOption("Follow Target", row.comment.ifBlank { row.targetVaHex }, row.targetVaHex, R.color.teal))
            actions.add {
                val lbl = row.comment.ifBlank { row.targetVaHex }
                navigate(row.targetVa, row.targetVa, lbl, true)
            }
            options.add(ReDialogOption("Find Xrefs To Target", row.comment.ifBlank { row.targetVaHex }, "XREF", R.color.pink))
            actions.add {
                openXrefs(row.targetVa, row.comment.ifBlank { row.targetVaHex })
            }
        }

        options.add(ReDialogOption("Decompile Function (Pseudo-C)", row.vaHex, "PSEUDO", R.color.magenta))
        actions.add { openPseudo(row.va, "${row.mnemonic} @ ${row.vaHex}") }

        options.add(ReDialogOption("Find Xrefs To This Instruction", row.vaHex, "XREF", R.color.pink))
        actions.add { openXrefs(row.va, "${row.mnemonic} @ ${row.vaHex}") }

        val fullInsn = "${row.mnemonic} ${row.operands}".trim()
        options.add(ReDialogOption("Copy Instruction", fullInsn, "ASM", R.color.orange))
        actions.add { copy(fullInsn, "instruction") }

        options.add(ReDialogOption("Copy VA Address", row.vaHex, "VA", R.color.violet))
        actions.add { copy(row.vaHex, "VA") }

        options.add(ReDialogOption("Copy File Offset", row.fileOffsetHex, "OFF", R.color.text_secondary))
        actions.add { copy(row.fileOffsetHex, "offset") }

        val disasmOffset = ReTsvParser.parseHexAddress(row.fileOffsetHex) ?: -1L
        if (disasmOffset >= 0L) {
            options.add(ReDialogOption("Open in Hex Editor", row.fileOffsetHex, "HEX", R.color.orange))
            actions.add { openInHex(disasmOffset) }
        }

        listDialog.showCustomListDialog(
            title = "${row.vaHex}  ${row.mnemonic}",
            subtitle = row.operands + if (row.comment.isNotEmpty()) "  ; ${row.comment}" else "",
            options = options,
        ) { idx ->
            actions[idx]()
        }
    }

}
