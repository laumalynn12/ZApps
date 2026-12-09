package com.zapp.app.re

import android.os.Handler
import android.view.View
import androidx.fragment.app.Fragment
import com.zapp.app.databinding.FragmentReStudioBinding
import java.util.concurrent.ExecutorService

/** Flow drawer (callers/callees/data refs/CFG blocks/deep calls) inside the Disasm tab. */
class FlowDrawerController(
    private val fragment: Fragment,
    private val worker: ExecutorService,
    private val mainHandler: Handler,
    private val getBinding: () -> FragmentReStudioBinding?,
    private val getSession: () -> ReSession?,
    private val getFlowAdapter: () -> ReRowListAdapter,
    private val setLoading: (Boolean) -> Unit,
) {
    fun toggle(kind: FlowKind) {
        val b = getBinding() ?: return
        if (ReStudioStore.activeFlowDrawer == kind && b.flowDrawer.visibility == View.VISIBLE) {
            ReStudioStore.activeFlowDrawer = null
            b.flowDrawer.visibility = View.GONE
            return
        }
        ReStudioStore.activeFlowDrawer = kind
        populateFlowDrawer(kind)
    }

    fun populateFlowDrawer(kind: FlowKind) {
        val b = getBinding() ?: return
        val flow = ReStudioStore.currentFlow
        val rows = when (kind) {
            FlowKind.CALLERS -> {
                b.tvFlowDrawerTitle.text = "Called By (${ReStudioStore.currentCallers.size})"
                ReStudioStore.currentCallers.map { xr ->
                    ReRowUi(
                        primary = xr.label,
                        meta = xr.kindAndOp,
                        rightVa = xr.siteVaHex,
                        rightSub = "caller",
                        va = xr.siteVa,
                        tag = TAG_FLOW_CALLER,
                    )
                }
            }
            FlowKind.CALLEES -> {
                val list = flow?.callees.orEmpty()
                b.tvFlowDrawerTitle.text = "Calls To (${list.size})"
                list.map { c ->
                    ReRowUi(
                        primary = c.label,
                        meta = "${c.op} @ ${c.siteVaHex}",
                        rightVa = c.targetVaHex,
                        rightSub = "callee",
                        va = c.targetVa,
                        tag = TAG_FLOW_CALLEE,
                    )
                }
            }
            FlowKind.DATA_REFS -> {
                val list = flow?.dataRefs.orEmpty()
                b.tvFlowDrawerTitle.text = "Data & String Refs (${list.size})"
                list.map { d ->
                    ReRowUi(
                        primary = d.label,
                        meta = "${d.op} @ ${d.siteVaHex}",
                        rightVa = d.targetVaHex,
                        rightSub = "data xrefs",
                        va = d.siteVa,
                        secondaryVa = d.targetVa,
                        tag = TAG_FLOW_DATA,
                    )
                }
            }
            FlowKind.CFG_BLOCKS -> {
                val funcKey = flow?.startVa?.takeIf { it != 0L } ?: ReStudioStore.disasmStartVa
                val cachedCfg = ReStudioStore.cfgInfoCache[funcKey]
                if (cachedCfg != null) {
                    renderCfgDrawer(cachedCfg)
                } else {
                    b.tvFlowDrawerTitle.text = "CFG Blocks (loading…)"
                    getFlowAdapter().submitList(emptyList())
                    b.flowDrawer.visibility = View.VISIBLE
                    loadCfgForDrawer(funcKey)
                }
                return
            }
            FlowKind.DEEP_CALLS -> {
                val funcKey = flow?.startVa?.takeIf { it != 0L } ?: ReStudioStore.disasmStartVa
                val cachedDf = ReStudioStore.dataflowInfoCache[funcKey]
                if (cachedDf != null) {
                    renderDataflowDrawer(cachedDf)
                } else {
                    b.tvFlowDrawerTitle.text = "Deep Calls & Args (analyzing…)"
                    getFlowAdapter().submitList(emptyList())
                    b.flowDrawer.visibility = View.VISIBLE
                    loadDataflowForDrawer(funcKey)
                }
                return
            }
        }
        getFlowAdapter().submitList(rows)
        b.flowDrawer.visibility = View.VISIBLE
    }

    fun loadCfgForDrawer(funcKey: Long) {
        val activeSession = getSession() ?: return
        if (funcKey == 0L) return
        setLoading(true)
        worker.execute {
            val cfg = activeSession.inspectCfg(funcKey)
            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession) return@post
                setLoading(false)
                if (cfg != null) {
                    ReStudioStore.cfgInfoCache[funcKey] = cfg
                    if (ReStudioStore.activeFlowDrawer == FlowKind.CFG_BLOCKS) {
                        val curKey = ReStudioStore.currentFlow?.startVa?.takeIf { it != 0L } ?: ReStudioStore.disasmStartVa
                        if (curKey == funcKey) {
                            renderCfgDrawer(cfg)
                        }
                    }
                }
            }
        }
    }

    fun renderCfgDrawer(cfg: FunctionCfgInfo) {
        val b = getBinding() ?: return
        val edgesByBlock = cfg.edges.groupBy { it.fromBlock }
        val truncTag = if (cfg.truncated) " (trunc)" else ""
        val swTag = if (cfg.switchTables > 0) " • ${cfg.switchTables} switch" else ""
        b.tvFlowDrawerTitle.text =
            "CFG: ${cfg.blockCount} blocks, ${cfg.edgeCount} edges$swTag$truncTag"
        val rows = cfg.blocks.map { blk ->
            val outs = edgesByBlock[blk.id].orEmpty()
            val edgeDesc = if (outs.isEmpty()) {
                blk.tailKind
            } else {
                outs.take(3).joinToString(", ") { e ->
                    if (e.toBlock >= 0) "${e.kind}->B${e.toBlock}" else "${e.kind}->${e.toVaHex}"
                } + if (outs.size > 3) " +${outs.size - 3}" else ""
            }
            ReRowUi(
                primary = "B${blk.id}  ${blk.summary}",
                meta = "${blk.insnCount} insns • ${blk.tailKind} • $edgeDesc",
                rightVa = blk.startVaHex,
                rightSub = blk.endVaHex,
                va = blk.startVa,
                tag = TAG_FLOW_BLOCK,
            )
        }
        getFlowAdapter().submitList(rows)
        b.flowDrawer.visibility = View.VISIBLE
    }

    fun loadDataflowForDrawer(funcKey: Long) {
        val activeSession = getSession() ?: return
        if (funcKey == 0L) return
        setLoading(true)
        worker.execute {
            val df = activeSession.inspectDataflow(funcKey)
            mainHandler.post {
                if (!fragment.isAdded || getBinding() == null || getSession() !== activeSession) return@post
                setLoading(false)
                if (df != null) {
                    ReStudioStore.dataflowInfoCache[funcKey] = df
                    if (ReStudioStore.activeFlowDrawer == FlowKind.DEEP_CALLS) {
                        val curKey = ReStudioStore.currentFlow?.startVa?.takeIf { it != 0L } ?: ReStudioStore.disasmStartVa
                        if (curKey == funcKey) {
                            renderDataflowDrawer(df)
                        }
                    }
                }
            }
        }
    }

    fun renderDataflowDrawer(df: FunctionDataflowInfo) {
        val b = getBinding() ?: return
        b.tvFlowDrawerTitle.text =
            "Deep Flow: ${df.callSites.size} calls, ${df.structAccesses.size} field accesses"
        val rows = ArrayList<ReRowUi>(df.callSites.size + df.structAccesses.size + 1)
        if (df.returnVal.isNotBlank()) {
            rows.add(
                ReRowUi(
                    primary = "Return: ${df.returnVal}",
                    meta = "Recovered return expression (tap to copy)",
                    rightVa = df.returnVal,
                    rightSub = "RET",
                    va = df.startVa,
                    tag = TAG_FLOW_INFO,
                )
            )
        }
        for (c in df.callSites) {
            val tagStr = if (c.isIndirect) "${c.mnemonic.uppercase()} [${c.confidence}]" else c.mnemonic.uppercase()
            val argSuffix = if (c.args.isNotBlank()) " • ${c.args}" else ""
            rows.add(
                ReRowUi(
                    primary = c.targetLabel,
                    meta = "$tagStr$argSuffix",
                    rightVa = c.siteVaHex,
                    rightSub = if (c.targetVa != 0L) c.targetVaHex else "indirect",
                    va = c.siteVa,
                    secondaryVa = c.targetVa,
                    tag = TAG_FLOW_DEEP_CALL,
                )
            )
        }
        for (a in df.structAccesses) {
            rows.add(
                ReRowUi(
                    primary = "${a.baseArg}${a.offsetLabel} (${a.widthBytes}B ${a.mode})",
                    meta = "Struct/pointer ${if (a.mode == "W") "write" else "read"}",
                    rightVa = a.siteVaHex,
                    rightSub = a.offsetLabel,
                    va = a.siteVa,
                    tag = TAG_FLOW_STRUCT_ACCESS,
                )
            )
        }
        getFlowAdapter().submitList(rows)
        b.flowDrawer.visibility = View.VISIBLE
    }

}
