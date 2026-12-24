package com.apishield.mobile

import android.app.Activity
import android.os.Bundle
import android.graphics.Color
import android.view.Gravity
import android.widget.*
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.util.UUID

class MainActivity : Activity() {
    private val client = OkHttpClient()
    private var token = ""
    private lateinit var deviceId: String
    private lateinit var root: LinearLayout
    private lateinit var apiInput: EditText
    private lateinit var emailInput: EditText
    private lateinit var passwordInput: EditText
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
    private fun text(value: String, size: Float = 15f, color: Int = Color.WHITE) = TextView(this).apply { this.text=value; textSize=size; setTextColor(color); setPadding(0, dp(7), 0, dp(7)) }
    private fun field(hintText: String, value: String = "") = EditText(this).apply { hint=hintText; setText(value); setTextColor(Color.WHITE); setHintTextColor(0xFF8996AA.toInt()); setSingleLine(true); setPadding(dp(12), dp(10), dp(12), dp(10)); setBackgroundColor(0xFF182438.toInt()) }
    private fun button(label: String, action: () -> Unit) = Button(this).apply { text=label; setOnClickListener { action() } }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val preferences = getSharedPreferences("api-shield", MODE_PRIVATE)
        deviceId = preferences.getString("deviceId", null) ?: UUID.randomUUID().toString().also {
            preferences.edit().putString("deviceId", it).apply()
        }
        showLogin()
    }
    private fun base() {
        root = LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(dp(22), dp(35), dp(22), dp(20)); setBackgroundColor(0xFF0A1020.toInt()) }
        setContentView(ScrollView(this).apply { addView(root) })
    }
    private fun showLogin() {
        base()
        root.addView(text("🛡 API SHIELD", 27f, 0xFF55DDBD.toInt()))
        root.addView(text("SECURITY COMMAND CENTER", 11f, 0xFF8FA0B8.toInt()))
        root.addView(text("Sign in to your API security dashboard.", 15f))
        apiInput=field("Backend URL", "http://10.0.2.2:5000"); root.addView(text("BACKEND URL", 11f)); root.addView(apiInput)
        emailInput=field("Email", "admin@apishield.dev"); root.addView(text("EMAIL", 11f)); root.addView(emailInput)
        passwordInput=field("Password", "Shield@123"); passwordInput.inputType=android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        root.addView(text("PASSWORD", 11f)); root.addView(passwordInput)
        root.addView(button("SIGN IN") { login() })
    }
    private fun login() {
        val json=JSONObject().put("email", emailInput.text.toString()).put("password", passwordInput.text.toString()).put("deviceId", deviceId)
        post("/api/auth/login", json, "") { body ->
            token=body.getString("token")
            runOnUiThread { showDashboard() }
        }
    }
    private fun showDashboard() {
        base()
        root.addView(text("🛡 API SHIELD", 25f, 0xFF55DDBD.toInt()))
        root.addView(text("Live security overview", 14f, 0xFF9EADC2.toInt()))
        root.addView(button("REFRESH DASHBOARD") { loadDashboard() })
        root.addView(button("SIGN OUT") { token=""; showLogin() })
        loadDashboard()
    }
    private fun loadDashboard() {
        get("/api/dashboard/overview") { body ->
            runOnUiThread {
                val m=body.getJSONObject("metrics")
                root.removeViews(2, root.childCount-2)
                root.addView(text("TOTAL REQUESTS   ${m.getInt("totalRequests")}", 18f))
                root.addView(text("BLOCKED REQUESTS   ${m.getInt("blockedRequests")}", 18f, 0xFFFF8293.toInt()))
                root.addView(text("ACTIVE ALERTS   ${m.getInt("alerts")}", 18f, 0xFFFFC36B.toInt()))
                root.addView(text("PROTECTION RATE   ${m.getDouble("protectionRate")}%", 18f, 0xFF55DDBD.toInt()))
                root.addView(text("PROTECTION LAYERS", 16f))
                val layers=body.getJSONArray("protection")
                for(i in 0 until layers.length()) root.addView(text("✓ ${layers.getJSONObject(i).getString("name")} — ACTIVE", 13f, 0xFF9EDCCB.toInt()))
                root.addView(button("LOAD SECURITY EVENTS") { loadEvents() })
            }
        }
    }
    private fun loadEvents() {
        get("/api/events") { body ->
            runOnUiThread {
                root.addView(text("RECENT EVENTS", 17f))
                val a=body.getJSONArray("events")
                for(i in 0 until minOf(a.length(), 12)) {
                    val e=a.getJSONObject(i)
                    root.addView(text("${e.getString("severity")} · ${e.getString("type")}\n${e.getString("endpoint")} — ${e.getString("status")}", 13f))
                }
            }
        }
    }
    private fun get(path: String, done: (JSONObject)->Unit) {
        val req=Request.Builder().url(apiInput.text.toString().trimEnd('/')+path).header("Authorization","Bearer $token").build()
        client.newCall(req).enqueue(object: Callback {
            override fun onFailure(call: Call, e: IOException) { runOnUiThread { Toast.makeText(this@MainActivity,e.message,Toast.LENGTH_LONG).show() } }
            override fun onResponse(call: Call, response: Response) { val s=response.body?.string().orEmpty(); if(!response.isSuccessful){ runOnUiThread { Toast.makeText(this@MainActivity,"API error ${response.code}",Toast.LENGTH_LONG).show() }; return }; try { done(JSONObject(s)) } catch(e: Exception) { runOnUiThread { Toast.makeText(this@MainActivity,e.message,Toast.LENGTH_LONG).show() } } }
        })
    }
    private fun post(path: String, body: JSONObject, auth: String, done: (JSONObject)->Unit) {
        val req=Request.Builder().url(apiInput.text.toString().trimEnd('/')+path).post(body.toString().toRequestBody("application/json".toMediaType())).build()
        client.newCall(req).enqueue(object: Callback {
            override fun onFailure(call: Call, e: IOException) { runOnUiThread { Toast.makeText(this@MainActivity,e.message,Toast.LENGTH_LONG).show() } }
            override fun onResponse(call: Call, response: Response) { val s=response.body?.string().orEmpty(); if(!response.isSuccessful){ runOnUiThread { Toast.makeText(this@MainActivity,"Login failed: ${response.code}",Toast.LENGTH_LONG).show() }; return }; try { done(JSONObject(s)) } catch(e: Exception) { runOnUiThread { Toast.makeText(this@MainActivity,e.message,Toast.LENGTH_LONG).show() } } }
        })
    }
}
