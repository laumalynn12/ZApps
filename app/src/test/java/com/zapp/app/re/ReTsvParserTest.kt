package com.zapp.app.re

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReTsvParserTest {

    @Test
    fun parsesSummaryAndSizes() {
        val raw = "AArch64\t64\tShared / PIE (DYN)\tStripped\t1048576\t524288\t18\t4200\t950\t120\t0x1040\n"
        val summary = ReTsvParser.parseSummary(raw)
        assertNotNull(summary)
        assertEquals("AArch64", summary!!.arch)
        assertEquals(64, summary.bits)
        assertEquals("Stripped", summary.strippedLabel)
        assertEquals(4200, summary.stringCount)
        assertEquals(0x1040L, summary.entryVa)
        assertEquals("1.00 MB", ReTsvParser.formatCompactSize(summary.fileSize))
    }

    @Test
    fun parsesFunctionsAndXrefs() {
        val fnTsv = "2\nsub_1400\tUnwind • 64 bytes\t0x1400\t0x400\nPlayer::Update()\tSym • 128 bytes\t0x2000\t0x1000\n"
        val fnRes = ReTsvParser.parseFunctions(fnTsv)
        assertEquals(2, fnRes.totalCount)
        assertEquals("sub_1400", fnRes.items[0].name)
        assertEquals(0x2000L, fnRes.items[1].va)

        val xrefTsv = "1\nmain+0x18\tCall • BL\t0x1018\t0x2000\n"
        val xrefRes = ReTsvParser.parseXrefs(xrefTsv)
        assertEquals(1, xrefRes.totalCount)
        assertEquals(0x1018L, xrefRes.items[0].siteVa)
        assertEquals(0x2000L, xrefRes.items[0].targetVa)
    }

    @Test
    fun parsesFunctionFlowAndDisasmWindow() {
        val flowTsv = buildString {
            appendLine("Player::Update()\t0x2000\t0x2080\t0x1000\t3\t2\t1")
            appendLine("CALL\tstrlen@plt\tBL\t0x2010\t0x900")
            appendLine("CALL\tcheck_valid\tBL\t0x2034\t0x3400")
            appendLine("DATA\t\"is_godmode\"\tADRP+ADD\t0x2020\t0x5100")
        }
        val flow = ReTsvParser.parseFunctionFlow(flowTsv)
        assertNotNull(flow)
        assertEquals(3, flow!!.callersCount)
        assertEquals(2, flow.callees.size)
        assertEquals(1, flow.dataRefs.size)
        assertEquals(0x5100L, flow.dataRefs[0].targetVa)

        val disasmTsv = buildString {
            appendLine("2")
            appendLine("0x2000\t0x1000\tFD 7B BF A9\tstp\tx29, x30, [sp, #-16]!\t0x0\t\t0")
            appendLine("0x2004\t0x1004\t03 00 00 94\tbl\t#0x2010\t0x2010\tstrlen@plt\t1")
        }
        val disasm = ReTsvParser.parseDisasmWindow(disasmTsv)
        assertEquals(2, disasm.totalCount)
        assertFalse(disasm.items[0].isFollowable)
        assertTrue(disasm.items[1].isFollowable)
        assertEquals("strlen@plt", disasm.items[1].comment)
    }

    @Test
    fun parsesHighUnsignedHexSafely() {
        val parsed = ReTsvParser.parseHexAddress("0xFFFFFFFF80001000")
        assertNotNull(parsed)
        assertEquals("0xFFFFFFFF80001000", ReTsvParser.formatHex(parsed!!))
        assertNull(ReTsvParser.parseHexAddress("not_hex"))
    }

    @Test
    fun parsesFunctionCfgAndDataflow() {
        val cfgTsv = buildString {
            appendLine("CFG\tPlayer::Move\t0x1000\t0x1020\t2\t2\t1\t0")
            appendLine("BLK\t0\t0x1000\t0x1010\t4\tSWITCH\tcmp .. br")
            appendLine("BLK\t1\t0x1010\t0x1020\t4\tRET\tmov .. ret")
            appendLine("EDG\t0\t1\t0x1010\tSWITCH\t0")
        }
        val cfg = ReTsvParser.parseFunctionCfg(cfgTsv)
        assertNotNull(cfg)
        assertEquals(2, cfg!!.blocks.size)
        assertEquals(1, cfg.switchTables)
        assertEquals("SWITCH", cfg.blocks[0].tailKind)
        assertEquals(0, cfg.edges[0].switchCase)

        val dfTsv = buildString {
            appendLine("DF\tPlayer::Move\t0x1000\t0x1020\t2\t2\t1\targ0")
            appendLine("CALL\t0x1014\t1\tblr\t0x0\tvcall arg0->vtable[+0x48]\t1\tHEURISTIC\tx0=arg0, x1=\"ok\"")
            appendLine("ACC\t0x1004\targ0\t+0x120\t8\tR")
        }
        val df = ReTsvParser.parseFunctionDataflow(dfTsv)
        assertNotNull(df)
        assertEquals("arg0", df!!.returnVal)
        assertEquals(1, df.callSites.size)
        assertTrue(df.callSites[0].isIndirect)
        assertEquals("HEURISTIC", df.callSites[0].confidence)
        assertEquals(1, df.structAccesses.size)
        assertEquals("+0x120", df.structAccesses[0].offsetLabel)
    }
}
