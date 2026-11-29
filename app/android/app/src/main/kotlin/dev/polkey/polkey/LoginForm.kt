package dev.polkey.polkey

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

class LoginField(val id: AutofillId, val site: String, val focused: Boolean, val value: String?)

class LoginForm(val site: String, val usernames: List<LoginField>, val passwords: List<LoginField>) {
    companion object {
        private val loopback = setOf("localhost", "127.0.0.1", "[::1]", "::1")

        fun find(structure: AssistStructure): LoginForm? {
            val usernames = mutableListOf<LoginField>()
            val passwords = mutableListOf<LoginField>()
            for (index in 0 until structure.windowNodeCount) {
                visit(structure.getWindowNodeAt(index).rootViewNode, null, null, usernames, passwords)
            }
            val anchor = passwords.firstOrNull { it.focused }
                ?: usernames.firstOrNull { it.focused }
                ?: passwords.firstOrNull()
                ?: return null
            val matching = passwords.filter { it.site == anchor.site }
            if (matching.isEmpty()) return null
            return LoginForm(anchor.site, usernames.filter { it.site == anchor.site }, matching)
        }

        private fun visit(
            node: AssistStructure.ViewNode,
            inheritedDomain: String?,
            inheritedScheme: String?,
            usernames: MutableList<LoginField>,
            passwords: MutableList<LoginField>,
        ) {
            val ownDomain = node.webDomain?.takeIf { it.isNotEmpty() }
            val ownScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null
            val domain = ownDomain ?: inheritedDomain
            val scheme = if (ownDomain != null) ownScheme else inheritedScheme
            val id = node.autofillId
            if (id != null && domain != null && secure(domain, scheme) &&
                node.autofillType == View.AUTOFILL_TYPE_TEXT
            ) {
                val value = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
                val field = LoginField(id, domain.lowercase(), node.isFocused, value)
                if (isPassword(node)) {
                    passwords.add(field)
                } else if (isUsername(node)) {
                    usernames.add(field)
                }
            }
            for (index in 0 until node.childCount) {
                visit(node.getChildAt(index), domain, scheme, usernames, passwords)
            }
        }

        private fun secure(domain: String, scheme: String?): Boolean =
            scheme == "https" || (scheme == "http" && domain.lowercase() in loopback)

        private fun htmlAttribute(node: AssistStructure.ViewNode, name: String): String? =
            node.htmlInfo?.attributes?.firstOrNull { it.first.equals(name, true) }?.second?.lowercase()

        private fun isPassword(node: AssistStructure.ViewNode): Boolean {
            if (htmlAttribute(node, "type") == "password") return true
            if (node.autofillHints?.any { it.contains("password", true) } == true) return true
            if (node.htmlInfo != null) return false
            val kind = node.inputType and InputType.TYPE_MASK_CLASS
            val variation = node.inputType and InputType.TYPE_MASK_VARIATION
            return kind == InputType.TYPE_CLASS_TEXT &&
                (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)
        }

        private fun isUsername(node: AssistStructure.ViewNode): Boolean {
            val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
            if (hints.any { it.contains("username") || it.contains("email") }) return true
            val type = htmlAttribute(node, "type")
            if (type == "email") return true
            if (type != null && type != "text") return false
            val name = (htmlAttribute(node, "name") ?: "") + " " + (htmlAttribute(node, "id") ?: "") +
                " " + (htmlAttribute(node, "autocomplete") ?: "")
            return listOf("user", "email", "login").any { name.contains(it) }
        }
    }
}
