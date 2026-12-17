// Nido Inbox: a thin Compose shell over the Rust core (see AppModel.kt).
// Three tabs: chats (Nido-to-Nido messages), aliases, and mail.
package fyi.nido.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import fyi.nido.inbox.isContactCard

class MainActivity : ComponentActivity() {
    private val model: AppModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        model.start(filesDir, settingsFrom(intent))
        setContent { MaterialTheme { Root(model) } }
    }

    private fun settingsFrom(intent: Intent): Settings {
        val d = Settings()
        val relay = intent.getStringExtra("relay") ?: d.relay
        return Settings(
            relay = relay,
            gateway = intent.getStringExtra("gateway") ?: relay,
            mailDomain = intent.getStringExtra("mailDomain") ?: d.mailDomain,
            adminToken = intent.getStringExtra("adminToken"),
            name = intent.getStringExtra("name"),
            importCard = intent.getStringExtra("importCard"),
            contactName = intent.getStringExtra("contactName") ?: d.contactName,
            send = intent.getStringExtra("send"),
            sendTo = intent.getStringExtra("sendTo"),
            printCard = intent.getBooleanExtra("printCard", false),
        )
    }
}

private enum class Tab(val title: String) { Chats("Chats"), Aliases("Aliases"), Mail("Mail") }

@Composable
fun Root(model: AppModel) {
    var tab by remember { mutableStateOf(Tab.Chats) }
    var openChat by remember { mutableStateOf<String?>(null) }
    Scaffold(
        topBar = {
            if (model.testKey) {
                Text(
                    "TEST KEY: not a passkey, never for real mail",
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.fillMaxWidth().background(Color.Red).padding(6.dp),
                )
            }
        },
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t; openChat = null },
                        icon = {},
                        label = { Text(t.title) },
                    )
                }
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when (tab) {
                Tab.Chats -> openChat?.let { ChatScreen(model, it) { openChat = null } }
                    ?: ChatsScreen(model) { openChat = it }
                Tab.Aliases -> AliasesScreen(model)
                Tab.Mail -> MailScreen(model)
            }
        }
    }
    model.problem?.let { p ->
        AlertDialog(
            onDismissRequest = { model.problem = null },
            confirmButton = { TextButton(onClick = { model.problem = null }) { Text("OK") } },
            title = { Text("Something went wrong") },
            text = { Text(p) },
        )
    }
}

@Composable
fun ChatsScreen(model: AppModel, open: (String) -> Unit) {
    var adding by remember { mutableStateOf(false) }
    var card by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { model.newCard() }) { Text("My card") }
            Button(onClick = { adding = !adding }) { Text("Add contact") }
        }
        model.myCard?.let {
            Text("Single use: show it to one person.", style = MaterialTheme.typography.labelMedium)
            SelectionContainer { Text(it, fontFamily = FontFamily.Monospace) }
            Text(model.fingerprint, fontFamily = FontFamily.Monospace, color = Color.Gray)
        }
        if (adding) {
            OutlinedTextField(card, { card = it }, label = { Text("Their card") }, modifier = Modifier.fillMaxWidth())
            if (card.isNotEmpty() && !isContactCard(card)) Text("That is not a Nido card.", color = Color.Red)
            OutlinedTextField(name, { name = it }, label = { Text("Call them") })
            Button(
                enabled = name.isNotBlank() && isContactCard(card),
                onClick = { model.addContact(card, name) { adding = false; card = ""; name = "" } },
            ) { Text("Add") }
        }
        HorizontalDivider()
        if (model.contacts.isEmpty()) Text("No contacts yet. Show your card, or add someone's.", color = Color.Gray)
        LazyColumn {
            items(model.contacts) { c ->
                Column(Modifier.fillMaxWidth().clickable { open(c.name) }.padding(vertical = 8.dp)) {
                    Text(c.name, fontWeight = FontWeight.Bold)
                    Text(
                        if (c.cutOff) "removed you" else c.fingerprint,
                        fontFamily = FontFamily.Monospace,
                        color = if (c.cutOff) Color.Red else Color.Gray,
                    )
                }
            }
        }
    }
}

@Composable
fun ChatScreen(model: AppModel, contact: String, back: () -> Unit) {
    var draft by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = back) { Text("< Chats") }
            Text(contact, style = MaterialTheme.typography.titleLarge)
            TextButton(onClick = { model.remove(contact); back() }) { Text("Remove", color = Color.Red) }
        }
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(model.conversation(contact)) { m ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.outgoing) Arrangement.End else Arrangement.Start) {
                    Text(
                        m.text,
                        color = if (m.outgoing) Color.White else Color.Black,
                        modifier = Modifier
                            .background(if (m.outgoing) Color(0xFF1E66F5) else Color(0xFFE6E6E6))
                            .padding(10.dp),
                    )
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(draft, { draft = it }, modifier = Modifier.weight(1f), label = { Text("Message") })
            Button(enabled = draft.isNotEmpty(), onClick = { model.send(draft, contact); draft = "" }) { Text("Send") }
        }
    }
}

@Composable
fun AliasesScreen(model: AppModel) {
    var label by remember { mutableStateOf("") }
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        val why = model.aliasesUnavailable
        if (why != null) {
            Text(why, color = Color.Gray)
            return@Column
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(label, { label = it }, label = { Text("Who is it for? (optional)") }, modifier = Modifier.weight(1f))
            Button(onClick = { model.createAlias(label.ifBlank { null }); label = "" }) { Text("Create") }
        }
        LazyColumn {
            items(model.aliases) { a ->
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(a.address, fontFamily = FontFamily.Monospace)
                        Text(
                            (if (a.active) "active" else "revoked") + (a.label?.let { "  $it" } ?: ""),
                            color = if (a.active) Color(0xFF2E7D32) else Color.Red,
                        )
                    }
                    if (a.active) TextButton(onClick = { model.revoke(a.address) }) { Text("Revoke") }
                }
            }
        }
    }
}

@Composable
fun MailScreen(model: AppModel) {
    var open by remember { mutableStateOf<Int?>(null) }
    val selected = open?.let { model.mail.getOrNull(it) }
    Column(Modifier.padding(16.dp)) {
        if (selected != null) {
            TextButton(onClick = { open = null }) { Text("< Mail") }
            Text(selected.subject, style = MaterialTheme.typography.titleLarge)
            Text("From ${selected.from}")
            Text("To ${selected.alias}")
            Text("Held sealed by the relay: ${selected.sealedSize} bytes", color = Color.Gray)
            HorizontalDivider()
            Text(selected.body)
            return@Column
        }
        if (model.mail.isEmpty()) Text("No mail waiting.", color = Color.Gray)
        LazyColumn {
            items(model.mail.size) { i ->
                val m = model.mail[i]
                Column(Modifier.fillMaxWidth().clickable { open = i }.padding(vertical = 8.dp)) {
                    Text(m.subject, fontWeight = FontWeight.Bold)
                    Text(m.from, color = Color.Gray)
                }
            }
        }
    }
}
