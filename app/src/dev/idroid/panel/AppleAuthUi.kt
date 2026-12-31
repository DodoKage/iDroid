// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.text.InputType
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.Toast
import dev.idroid.panel.ui.Item
import dev.idroid.panel.ui.Mark
import dev.idroid.panel.ui.RowItem
import dev.idroid.panel.ui.Section
import dev.idroid.panel.ui.SwitchItem
import java.io.ByteArrayOutputStream
import java.io.IOException
import kotlin.concurrent.thread

/** Settings rows and dialogs for the built-in Apple Account, Store & FairPlay service. */
internal object AppleAuthUi {
    private const val REQUEST_FAIRPLAY_IMPORT = 38

    @Volatile private var cachedStatus: AppleAuth.Status? = null
    @Volatile private var cachedModel: String? = null
    @Volatile private var probing = false

    private val STOREFRONTS = arrayOf(
        "143465-19,29" to "China Mainland (143465-19,29)",
        "143441-1,29" to "United States (143441-1,29)",
        "143463-19,29" to "Hong Kong (143463-19,29)",
        "143470-19,29" to "Taiwan (143470-19,29)",
        "143462-9,29" to "Japan (143462-9,29)",
        "143444-2,29" to "United Kingdom (143444-2,29)",
        "143464-1,29" to "Singapore (143464-1,29)",
    )

    private fun storefrontLabel(code: String?): String {
        if (code.isNullOrEmpty()) return STOREFRONTS[0].second
        return STOREFRONTS.firstOrNull { it.first == code }?.second ?: code
    }

    fun section(a: SettingsActivity, current: Device): Section? {
        if (!AppleAuth.bundled(a, current)) return null
        val prefs = a.getSharedPreferences("panel", Context.MODE_PRIVATE)
        val authKey = AppleAuth.ENABLED_PREFIX + current.model
        val authOn = AppleAuth.enabled(a, current)
        val items = mutableListOf<Item>()

        items += SwitchItem(
            a.getString(R.string.settings_apple_auth),
            authOn,
            "apple account apple id icloud anisette nac sign in 苹果账户 苹果账号 登录",
        ) { checked ->
            if (!checked) {
                prefs.edit().putBoolean(authKey, false).apply()
                a.changed()
            } else {
                Dialogs.builder(a)
                    .setTitle(R.string.settings_apple_auth_confirm)
                    .setMessage(R.string.settings_apple_auth_warning)
                    .setNegativeButton(android.R.string.cancel) { _, _ -> a.changed() }
                    .setPositiveButton(R.string.settings_apple_auth_enable) { _, _ ->
                        prefs.edit().putBoolean(authKey, true).apply()
                        cachedStatus = null
                        a.changed()
                    }
                    .show()
            }
        }

        if (authOn) {
            val haveStatus = cachedStatus != null && current.model == cachedModel
            if (!haveStatus && !probing) probeAsync(a, current)
            val st = if (haveStatus) cachedStatus else null
            val statusDetail = when {
                st == null -> a.getString(R.string.settings_apple_auth_status_loading)
                !st.running -> a.getString(R.string.settings_apple_auth_status_stopped)
                else -> {
                    val ready = a.getString(R.string.settings_apple_auth_state_ready)
                    val none = a.getString(R.string.settings_apple_auth_state_none)
                    a.getString(
                        R.string.settings_apple_auth_status_summary,
                        if (st.serialNumber.isEmpty()) "-" else st.serialNumber,
                        if (st.provisioned) ready else none,
                        if (st.configuratorAuthenticated) ready else none,
                        if (st.fairplayAvailable) ready else none,
                    )
                }
            }
            items += RowItem(
                a.getString(R.string.settings_apple_auth_status),
                detail = statusDetail,
                keywords = "apple account status serial icloud fairplay 服务状态",
            ) { probeAsync(a, current) }

            val cfgDetail = a.getString(
                if (st != null && st.configuratorAuthenticated) R.string.settings_apple_auth_configurator_signed_in
                else R.string.settings_apple_auth_configurator_signed_out,
            )
            items += RowItem(
                a.getString(R.string.settings_apple_auth_configurator),
                detail = cfgDetail,
                mark = Mark.NEXT,
                keywords = "apple configurator app store iphone only apps 仅限 iphone 商店 下载",
            ) { showConfiguratorActions(a, current, st) }

            val fpDetail = a.getString(
                if (st != null && st.fairplayAvailable) R.string.settings_apple_auth_fairplay_ready
                else R.string.settings_apple_auth_fairplay_none,
            )
            items += RowItem(
                a.getString(R.string.settings_apple_auth_fairplay),
                detail = fpDetail,
                mark = Mark.NEXT,
                keywords = "fairplay fpauth decrypt ipa authorization 解密 脱壳 授权 导入",
            ) { showFairPlayActions(a, current, st) }

            val curSf = st?.storefront ?: AppleAuth.DEFAULT_STOREFRONT
            items += RowItem(
                a.getString(R.string.settings_apple_auth_storefront),
                detail = a.getString(R.string.settings_apple_auth_storefront_detail, storefrontLabel(curSf)),
                mark = Mark.NEXT,
                keywords = "storefront region country app store 商店 地区 国家",
            ) { chooseStorefront(a, current) }
        }

        items += RowItem(
            a.getString(R.string.settings_apple_auth_reset),
            detail = a.getString(R.string.settings_apple_auth_reset_detail),
            danger = true,
            keywords = "apple account apple id identity reset clear icloud 苹果账户 身份 重置 清除",
        ) { confirmReset(a, current) }

        return Section(items, footer = a.getString(R.string.settings_apple_auth_detail))
    }

    fun picked(a: SettingsActivity, requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_FAIRPLAY_IMPORT && resultCode == Activity.RESULT_OK && data?.data != null) {
            importFairPlayUri(a, data.data!!)
        }
    }

    private fun probeAsync(a: SettingsActivity, current: Device) {
        if (probing) return
        probing = true
        val app = a.applicationContext
        val model = current.model
        val home = current.home(app)
        thread(name = "probe-apple-auth") {
            val st = AppleAuth.fetchStatus(home)
            a.runOnUiThread {
                probing = false
                if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                cachedStatus = st
                cachedModel = model
                a.changed()
            }
        }
    }

    private fun confirmReset(a: SettingsActivity, current: Device) {
        val dlg = Dialogs.builder(a)
            .setTitle(R.string.settings_apple_auth_reset_confirm)
            .setMessage(R.string.settings_apple_auth_reset_warning)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.settings_apple_auth_reset_action) { _, _ ->
                val app = a.applicationContext
                val home = current.home(app)
                thread(name = "reset-apple-auth-identity") {
                    val ok = AppleAuth.resetIdentity(app, home)
                    a.runOnUiThread {
                        if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                        Toast.makeText(
                            a,
                            if (ok) R.string.settings_apple_auth_reset_done else R.string.settings_apple_auth_reset_failed,
                            Toast.LENGTH_LONG,
                        ).show()
                        cachedStatus = null
                        a.changed()
                    }
                }
            }
            .show()
        Dialogs.danger(dlg)
    }

    private fun showConfiguratorActions(a: SettingsActivity, current: Device, st: AppleAuth.Status?) {
        if (st == null || !st.running) {
            Toast.makeText(a, R.string.settings_apple_auth_need_running, Toast.LENGTH_LONG).show()
            return
        }
        if (st.configuratorAuthenticated) {
            val items = arrayOf<CharSequence>(
                a.getString(R.string.settings_apple_auth_configurator_sign_in),
                a.getString(R.string.settings_apple_auth_configurator_sign_out),
            )
            Dialogs.builder(a)
                .setTitle(R.string.settings_apple_auth_configurator)
                .setItems(items) { _, which ->
                    if (which == 0) {
                        showConfiguratorSignInDialog(a, current, "", "", false)
                    } else {
                        thread(name = "cfg-erase") {
                            val r = AppleAuth.configuratorErase()
                            a.runOnUiThread {
                                if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                                Toast.makeText(
                                    a,
                                    if (r.ok) a.getString(R.string.settings_apple_auth_configurator_erased)
                                    else a.getString(R.string.settings_apple_auth_configurator_failed, r.message),
                                    Toast.LENGTH_LONG,
                                ).show()
                                cachedStatus = null
                                probeAsync(a, current)
                            }
                        }
                    }
                }
                .show()
        } else {
            showConfiguratorSignInDialog(a, current, "", "", false)
        }
    }

    private fun showConfiguratorSignInDialog(
        a: SettingsActivity,
        current: Device,
        prefillEmail: String,
        prefillPassword: String,
        twoFactorStep: Boolean,
    ) {
        val gap = (10 * a.resources.displayMetrics.density).toInt()
        val content = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        val lp = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { bottomMargin = gap }

        val emailInput = Dialogs.field(a).apply {
            isSingleLine = true
            hint = a.getString(R.string.settings_apple_auth_configurator_email_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
            setText(prefillEmail)
        }
        val passInput = Dialogs.field(a).apply {
            isSingleLine = true
            hint = a.getString(R.string.settings_apple_auth_configurator_password_hint)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setText(prefillPassword)
        }
        val codeInput = Dialogs.field(a).apply {
            isSingleLine = true
            hint = a.getString(R.string.settings_apple_auth_configurator_code_hint)
            inputType = InputType.TYPE_CLASS_NUMBER
        }

        if (!twoFactorStep) {
            content.addView(emailInput, lp)
            content.addView(passInput, lp)
        }
        content.addView(codeInput, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))

        val b = Dialogs.builder(a)
            .setTitle(
                if (twoFactorStep) R.string.settings_apple_auth_configurator_2fa_title
                else R.string.settings_apple_auth_configurator,
            )
            .setView(content)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.settings_apple_auth_configurator_sign_in) { _, _ ->
                val em = if (twoFactorStep) prefillEmail else emailInput.text.toString().trim()
                val pw = if (twoFactorStep) prefillPassword else passInput.text.toString()
                val cd = codeInput.text.toString().trim()
                submitConfiguratorAuth(a, current, em, pw, cd)
            }
        if (twoFactorStep) b.setMessage(R.string.settings_apple_auth_configurator_2fa_message)
        b.show()
    }

    private fun submitConfiguratorAuth(
        a: SettingsActivity,
        current: Device,
        email: String,
        password: String,
        code: String,
    ) {
        val progress = Dialogs.builder(a)
            .setTitle(R.string.settings_apple_auth_configurator)
            .setMessage(R.string.settings_apple_auth_configurator_signing_in)
            .setCancelable(false)
            .show()
        thread(name = "cfg-auth") {
            val r = AppleAuth.configuratorAuth(email, password, code)
            a.runOnUiThread {
                progress.dismiss()
                if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                when {
                    r.ok -> {
                        Toast.makeText(a, R.string.settings_apple_auth_configurator_ok, Toast.LENGTH_LONG).show()
                        cachedStatus = null
                        probeAsync(a, current)
                    }
                    r.needs2fa -> showConfiguratorSignInDialog(a, current, email, password, true)
                    else -> {
                        val msg = r.message.ifEmpty { a.getString(R.string.settings_apple_auth_need_running) }
                        Toast.makeText(
                            a,
                            a.getString(R.string.settings_apple_auth_configurator_failed, msg),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            }
        }
    }

    private fun showFairPlayActions(a: SettingsActivity, current: Device, st: AppleAuth.Status?) {
        if (st == null || !st.running) {
            Toast.makeText(a, R.string.settings_apple_auth_need_running, Toast.LENGTH_LONG).show()
            return
        }
        val items = if (st.fairplayAvailable) arrayOf<CharSequence>(
            a.getString(R.string.settings_apple_auth_fairplay_auto),
            a.getString(R.string.settings_apple_auth_fairplay_import),
            a.getString(R.string.settings_apple_auth_fairplay_clear),
        ) else arrayOf<CharSequence>(
            a.getString(R.string.settings_apple_auth_fairplay_auto),
            a.getString(R.string.settings_apple_auth_fairplay_import),
        )
        Dialogs.builder(a)
            .setTitle(R.string.settings_apple_auth_fairplay)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        Toast.makeText(a, R.string.settings_apple_auth_fairplay_auto_running, Toast.LENGTH_SHORT).show()
                        thread(name = "fp-auto-enroll") {
                            val r = AppleAuth.autoEnrollFairPlay(st.fairplayAvailable)
                            a.runOnUiThread {
                                if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                                Toast.makeText(
                                    a,
                                    if (r.ok) a.getString(R.string.settings_apple_auth_fairplay_imported)
                                    else a.getString(R.string.settings_apple_auth_fairplay_failed, r.message),
                                    Toast.LENGTH_LONG,
                                ).show()
                                cachedStatus = null
                                probeAsync(a, current)
                            }
                        }
                    }
                    1 -> launchFairPlayPicker(a)
                    else -> thread(name = "fp-erase") {
                        val r = AppleAuth.eraseFairPlay()
                        a.runOnUiThread {
                            if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                            Toast.makeText(
                                a,
                                if (r.ok) a.getString(R.string.settings_apple_auth_fairplay_cleared)
                                else a.getString(R.string.settings_apple_auth_fairplay_failed, r.message),
                                Toast.LENGTH_LONG,
                            ).show()
                            cachedStatus = null
                            probeAsync(a, current)
                        }
                    }
                }
            }
            .show()
    }

    @Suppress("DEPRECATION")
    private fun launchFairPlayPicker(a: SettingsActivity) {
        val pick = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .setType("*/*")
            .addCategory(Intent.CATEGORY_OPENABLE)
        try {
            a.startActivityForResult(pick, REQUEST_FAIRPLAY_IMPORT)
        } catch (_: ActivityNotFoundException) {
            Toast.makeText(a, R.string.settings_apple_auth_fairplay_none, Toast.LENGTH_LONG).show()
        }
    }

    private fun importFairPlayUri(a: SettingsActivity, uri: Uri) {
        val current = Device.current(a)
        val resolver = a.contentResolver
        thread(name = "fp-import") {
            val res = try {
                resolver.openInputStream(uri)?.use { input ->
                    val out = ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > AppleAuth.MAX_FAIRPLAY_IMPORT_BYTES) {
                            throw IOException("file exceeds 2 MB limit")
                        }
                        out.write(buf, 0, n)
                    }
                    AppleAuth.importFairPlay(out.toByteArray(), true)
                } ?: AppleAuth.Result(false, false, "cannot open file")
            } catch (e: IOException) {
                AppleAuth.Result(false, false, e.message ?: "I/O error")
            } catch (e: SecurityException) {
                AppleAuth.Result(false, false, e.message ?: "permission denied")
            }
            a.runOnUiThread {
                if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                if (res.ok) {
                    Toast.makeText(a, R.string.settings_apple_auth_fairplay_imported, Toast.LENGTH_LONG).show()
                    cachedStatus = null
                    probeAsync(a, current)
                } else {
                    val msg = res.message.ifEmpty { a.getString(R.string.settings_apple_auth_need_running) }
                    Toast.makeText(a, a.getString(R.string.settings_apple_auth_fairplay_failed, msg), Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun chooseStorefront(a: SettingsActivity, current: Device) {
        val labels = STOREFRONTS.map { it.second as CharSequence }.toTypedArray()
        val home = current.home(a.applicationContext)
        Dialogs.builder(a)
            .setTitle(R.string.settings_apple_auth_storefront)
            .setItems(labels) { _, which ->
                val code = STOREFRONTS[which].first
                thread(name = "set-storefront") {
                    val ok = AppleAuth.setStorefront(home, code)
                    a.runOnUiThread {
                        if (a.isFinishing || a.isDestroyed) return@runOnUiThread
                        if (ok) {
                            Toast.makeText(a, R.string.settings_apple_auth_storefront_saved, Toast.LENGTH_SHORT).show()
                        }
                        cachedStatus = null
                        probeAsync(a, current)
                    }
                }
            }
            .show()
    }
}
