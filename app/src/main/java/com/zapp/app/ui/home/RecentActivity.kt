package com.zapp.app.ui.home

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

// Small local log of finished jobs (dumps, merges), shown on the Dashboard.
object RecentActivity {

    data class Item(val text: String, val time: Long)

    private const val PREFS = "recent_activity"
    private const val KEY_ITEMS = "items"
    private const val MAX_ITEMS = 5

    fun add(context: Context, text: String) {
        val items = list(context).toMutableList()
        items.add(0, Item(text, System.currentTimeMillis()))
        val array = JSONArray()
        items.take(MAX_ITEMS).forEach { item ->
            array.put(JSONObject().put("t", item.text).put("ts", item.time))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_ITEMS, array.toString())
            .apply()
    }

    fun list(context: Context): List<Item> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_ITEMS, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).map { i ->
                val obj = array.getJSONObject(i)
                Item(obj.getString("t"), obj.getLong("ts"))
            }
        } catch (e: Exception) {
            emptyList()
        }
    }
}
