// The app's state, over the two Rust objects the ffi exports: Messenger
// (chat) and AliasInbox (mail aliases). Every call into Rust can block on the
// relay, so each runs on Dispatchers.IO and only the results reach the UI.
package fyi.nido.app

import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import fyi.nido.inbox.Alias
import fyi.nido.inbox.AliasInbox
import fyi.nido.inbox.ChatMessage
import fyi.nido.inbox.Contact
import fyi.nido.inbox.InboxConfig
import fyi.nido.inbox.Mail
import fyi.nido.inbox.Messenger
import fyi.nido.inbox.storedPrfSalt
import fyi.nido.inbox.testStandInsEnabled
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Settings, from intent extras first, so a test script can drive the app with
 * `adb shell am start ... --es relay http://10.0.2.2:8790` and no UI
 * scripting. The emulator reaches the Mac at 10.0.2.2.
 */
data class Settings(
    val relay: String = "http://10.0.2.2:8790",
    val gateway: String = relay,
    val mailDomain: String = "mail.nido.fyi",
    val adminToken: String? = null,
    val name: String? = null,
    /** Debug: import this card on launch, as [contactName], then send [send]. */
    val importCard: String? = null,
    val contactName: String = "contact",
    /** Debug: messages to send on launch, separated by `|`. */
    val send: String? = null,
    /** Debug: send [send] to this existing contact. */
    val sendTo: String? = null,
    /** Debug: log a new card on launch. */
    val printCard: Boolean = false,
)

class AppModel : ViewModel() {
    var contacts by mutableStateOf(listOf<Contact>())
        private set
    var history by mutableStateOf(listOf<ChatMessage>())
        private set
    var aliases by mutableStateOf(listOf<Alias>())
        private set
    var mail by mutableStateOf(listOf<Mail>())
        private set
    var myCard by mutableStateOf<String?>(null)
        private set
    var fingerprint by mutableStateOf("")
        private set
    var problem by mutableStateOf<String?>(null)
    var aliasesUnavailable by mutableStateOf<String?>(null)
        private set

    val testKey: Boolean = testStandInsEnabled()
    private var messenger: Messenger? = null
    private var inbox: AliasInbox? = null
    private var started = false

    private fun log(line: String) = Log.i("nido", line)

    /** Run [work] on the IO dispatcher; show its error, if any. */
    private suspend fun <T> call(work: () -> T): T? =
        try {
            withContext(Dispatchers.IO) { work() }
        } catch (e: Exception) {
            problem = e.message ?: e.toString()
            log("error: $e")
            null
        }

    fun start(filesDir: File, settings: Settings) {
        if (started) return
        started = true
        viewModelScope.launch {
            val dir = File(filesDir, "messaging").path
            val m = call { Messenger.open(dir, settings.relay) } ?: return@launch
            messenger = m
            settings.name?.let { name -> call { m.setName(name) } }
            fingerprint = m.fingerprint()
            openInbox(filesDir, settings)
            runLaunchActions(settings)
            refresh()
            while (true) {
                poll()
                delay(3_000)
            }
        }
    }

    private suspend fun openInbox(filesDir: File, settings: Settings) {
        if (!testKey) {
            aliasesUnavailable = "Aliases unlock with your passkey; this build has no passkey unlock yet."
            return
        }
        val token = settings.adminToken
        if (token == null) {
            aliasesUnavailable = "No gateway admin token: start with --es adminToken <hex>."
            return
        }
        val dir = File(filesDir, "inbox").path
        val config = InboxConfig(settings.gateway, settings.relay, settings.mailDomain, token)
        inbox = call {
            if (storedPrfSalt(dir) != null) AliasInbox.unlockWithTestKey(dir)
            else AliasInbox.createWithTestKey(dir, config)
        }
    }

    private suspend fun runLaunchActions(settings: Settings) {
        val m = messenger ?: return
        if (settings.printCard) {
            call { m.newCard() }?.let {
                myCard = it
                log("card: $it")
            }
        }
        settings.importCard?.let { card ->
            if (call { m.addContact(card, settings.contactName) } != null) {
                log("added contact ${settings.contactName}")
            }
        }
        settings.send?.let { text ->
            val to = settings.sendTo ?: settings.contactName
            for (line in text.split("|")) {
                call { m.send(to, line) }?.let { seq -> log("sent to $to #$seq: $line") }
            }
        }
    }

    private suspend fun poll() {
        val m = messenger ?: return
        call { m.poll() }?.let { result ->
            result.newContacts.forEach { log("new contact: $it") }
            result.messages.forEach { log("received [${it.contact}] ${it.text}") }
            if (result.newContacts.isNotEmpty() || result.messages.isNotEmpty()) refresh()
        }
        inbox?.let { i -> call { i.fetchMail(false) }?.let { mail = it } }
    }

    private suspend fun refresh() {
        val m = messenger ?: return
        val (c, h) = withContext(Dispatchers.IO) { m.contacts() to m.history(null) }
        contacts = c
        history = h
        aliases = inbox?.let { i -> withContext(Dispatchers.IO) { i.aliases() } } ?: emptyList()
    }

    fun conversation(contact: String) = history.filter { it.contact == contact }

    fun newCard() = viewModelScope.launch {
        val m = messenger ?: return@launch
        myCard = call { m.newCard() }
    }

    fun addContact(card: String, name: String, done: () -> Unit) = viewModelScope.launch {
        val m = messenger ?: return@launch
        if (call { m.addContact(card, name) } != null) done()
        refresh()
    }

    fun send(text: String, contact: String) = viewModelScope.launch {
        val m = messenger ?: return@launch
        call { m.send(contact, text) }
        refresh()
    }

    fun remove(contact: String) = viewModelScope.launch {
        val m = messenger ?: return@launch
        call { m.removeContact(contact) }
        refresh()
    }

    fun createAlias(label: String?) = viewModelScope.launch {
        val i = inbox ?: return@launch
        call { i.createAlias(label) }?.let { log("alias created: $it") }
        refresh()
    }

    fun revoke(alias: String) = viewModelScope.launch {
        val i = inbox ?: return@launch
        call { i.revokeAlias(alias) }
        refresh()
    }
}
