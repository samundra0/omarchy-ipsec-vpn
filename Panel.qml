import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import QtQuick.Controls as QQC
import QtQuick.Layouts

// Swanlink: remote-access IPsec tunnels (strongSwan) from the Omarchy bar.
// All the work happens in the ipsecctl helper beside this file, which
// answers every command with JSON; this file only draws what it says and
// passes clicks back to it.
Panel {
  id: root
  moduleName: "ipsec.panel"
  ipcTarget: "ipsec.panel"

  // Third-party plugins have no OMARCHY_PATH-style root; resolve our own
  // directory (same convention as Beam).
  readonly property string pluginDir: decodeURIComponent(String(Qt.resolvedUrl(".")).replace(/^file:\/\//, "")).replace(/\/$/, "")
  readonly property string helper: pluginDir + "/ipsecctl"
  // This file's version; keep equal to manifest.json's (a test checks).
  // The shell keeps running the Panel.qml it first loaded until it
  // restarts, even after `omarchy plugin update` replaced the files, so
  // when ipsecctl reports a different version on disk the panel asks for
  // a restart.
  readonly property string panelVersion: "0.3.0"
  property string diskVersion: ""
  readonly property bool shellStale: diskVersion !== "" && diskVersion !== panelVersion

  // ---------------------------------------------------------------- state
  property var profiles: []
  property string activeId: ""
  property var status: ({ state: "idle" })
  property var checks: []
  property bool doctorOk: true
  property bool busy: false
  property string pendingAction: ""
  property string actionError: ""
  // Result of an export or import, shown under the hero like an error.
  property string actionInfo: ""
  property var editing: null
  property var draft: null
  property string editingId: ""
  property int profileIndex: 0
  property bool cursorActive: false
  // Connect-time credential prompt: -1 hidden, 0 user+password, 1 token.
  property int credStage: -1
  property var credProfile: null
  // The credential TextFields live inside the panel's Column, so their
  // ids are not visible to these root functions (house rule: instance
  // ids are scoped to their declaring object). The field text is
  // mirrored through explicit root properties, the way the editor maps
  // its Field component onto `draft`.
  property string credUserText: ""
  property string credPassText: ""
  property string credTokenText: ""
  // Two-click delete in the editor: the first click arms, the second deletes.
  property bool confirmDelete: false
  // Editor's Advanced Settings, laid out like FortiClient's IPsec form:
  // VPN Settings, Phase 1 and Phase 2 each fold on their own.
  property bool showAdvanced: false
  property bool showVpnSettings: false
  property bool showPhase1: true
  property bool showPhase2: true
  // Editor state that the form redraws from, so it lives in real
  // properties (a change inside `draft` notifies nothing): proposal rows
  // as {enc, auth}, the phase 1 DH groups, phase 2's PFS group, the login
  // mode (save / prompt / disable), IKE version and mode.
  property var edP1: []
  property var edEsp: []
  property var edDh: []
  property string edPfsDh: "modp2048"
  property string edXauth: "save"
  property int edIke: 1
  property bool edAggr: false
  property string edOtpMode: "append"

  // FortiClient's DH group numbers and their strongSwan names.
  readonly property var dhGroups: [
    { "n": "1", "v": "modp768" }, { "n": "2", "v": "modp1024" },
    { "n": "5", "v": "modp1536" }, { "n": "14", "v": "modp2048" },
    { "n": "15", "v": "modp3072" }, { "n": "16", "v": "modp4096" },
    { "n": "17", "v": "modp6144" }, { "n": "18", "v": "modp8192" },
    { "n": "19", "v": "ecp256" }, { "n": "20", "v": "ecp384" },
    { "n": "21", "v": "ecp521" }
  ]
  readonly property var encOptions: [
    { "value": "3des", "label": "3DES" }, { "value": "aes128", "label": "AES128" },
    { "value": "aes192", "label": "AES192" }, { "value": "aes256", "label": "AES256" }
  ]
  readonly property var authOptions: [
    { "value": "md5", "label": "MD5" }, { "value": "sha1", "label": "SHA1" },
    { "value": "sha256", "label": "SHA256" }, { "value": "sha384", "label": "SHA384" },
    { "value": "sha512", "label": "SHA512" }
  ]
  // First load after install offers setup once; while its terminal is
  // open the doctor is re-polled so the Setup section clears by itself.
  property bool firstRunChecked: false
  property bool settingUp: false
  // The panel's Flickable, for the editor Component (which cannot see the
  // content's ids).
  property var flick: null

  readonly property string castState: String(status.state || "idle")
  readonly property bool connected: castState === "active" && status.connected === true
  readonly property string activeName: profileName(status.activeProfile || root.activeId)

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function parse(text) {
    try { return JSON.parse(text) } catch (e) { return null }
  }

  // Byte counters as human sizes; the tunnel is young when this panel
  // opens, so KB/MB covers the realistic range.
  function humanBytes(n) {
    n = Number(n) || 0
    if (n >= 1073741824) return Commons.I18n.formatNumber(n / 1073741824, 1) + " GB"
    if (n >= 1048576) return Commons.I18n.formatNumber(n / 1048576, 1) + " MB"
    if (n >= 1024) return Commons.I18n.formatNumber(n / 1024, 1) + " KB"
    return Commons.I18n.formatNumber(n) + " B"
  }

  function intSetting(name, fallback) {
    var v = root.settings ? root.settings[name] : undefined
    var n = parseInt(String(v === undefined || v === null ? fallback : v), 10)
    if (!isFinite(n) || n < 5 || n > 600) n = fallback
    return n
  }

  function profileName(id) {
    for (var i = 0; i < profiles.length; i++)
      if (profiles[i].id === id) return String(profiles[i].name || id)
    return String(id || "")
  }

  function profileGateway(id) {
    for (var i = 0; i < profiles.length; i++)
      if (profiles[i].id === id) return String(profiles[i].gateway || "")
    return ""
  }

  function stateText() {
    if (pendingAction === "connect") return strings.t("state.connecting")
    if (pendingAction === "disconnect") return strings.t("state.disconnecting")
    if (connected) return strings.t("state.connected").arg(activeName)
    if (castState === "service-down") return strings.t("state.serviceDown")
    if (castState === "missing-helper") return strings.t("state.needsSetup")
    if (castState === "error") return strings.t("state.error")
    return strings.t("state.disconnected")
  }

  // ------------------------------------------------------------- refresh
  function refreshStatus() { if (!statusProc.running) statusProc.running = true }
  function refreshDoctor() { if (!doctorProc.running) doctorProc.running = true }
  function refreshProfiles() { if (!profilesProc.running) profilesProc.running = true }

  function runAction(args) {
    if (actionProc.running) return
    actionError = ""
    actionInfo = ""
    pendingAction = String(args[0])
    actionProc.pendingActionWasDoctor = String(args[0]) === "setup"
    busy = true
    actionProc.command = ["python3", helper].concat(args)
    actionProc.running = true
  }

  function connectProfile(id) {
    var arg = id || root.activeId
    if (!arg) return
    if (root.busy) return
    if (root.connected && String(status.activeProfile || "") === arg) { disconnect(); return }
    closeEditor()
    // Ask for whatever the profile does not already hold: the username
    // and password when they are not saved, and the one-time code when
    // the profile is two-factor (it changes every time, so it is always
    // asked for, even with a saved password).
    var p = null
    for (var i = 0; i < profiles.length; i++)
      if (String(profiles[i].id) === arg) { p = profiles[i]; break }
    if (!p) { runAction(["connect", String(arg)]); return }
    if (String(p.psk || "") === "") {
      actionError = strings.t("errors.noPsk")
      startEdit(p)
      return
    }
    // Login disabled: the pre-shared key alone, nothing to ask.
    if (String(p.xauth || "") === "disable") { runAction(["connect", String(arg)]); return }
    var needCreds = String(p.user || "").trim() === "" || String(p.pass || "") === ""
    if (!needCreds && p.mfa !== true) { runAction(["connect", String(arg)]); return }
    credProfile = p
    credStage = needCreds ? 0 : 1
    // Always reset the fields so a previous profile's typed values
    // never leak into this attempt's --user/--pass overrides.
    credUserText = needCreds ? String(p.user || "") : ""
    credPassText = ""
    credTokenText = ""
  }

  // Stage 0 (user+pass) confirmed: go on to the token step when the
  // profile is two-factor, otherwise connect now.
  function confirmCreds() {
    if (!credProfile) return
    if (credProfile.mfa === true) { credStage = 1; return }
    doConnect()
  }

  function backToCreds() { credStage = 0 }
  function cancelCreds() { credStage = -1; credProfile = null; actionError = "" }

  function doConnect() {
    var p = credProfile
    if (!p) return
    var args = ["connect", String(p.id)]
    var u = String(credUserText).trim()
    var pw = String(credPassText)
    var t = String(credTokenText).trim()
    // Overrides are ephemeral: they shape this attempt's staged config
    // only and are not written back to the profile.
    if (u !== "") args.push("--user", u)
    if (pw !== "") args.push("--pass", pw)
    if (t !== "") args.push("--token", t)
    credProfile = null
    credStage = -1
    runAction(args)
  }

  function disconnect() {
    closeEditor()
    runAction(["disconnect"])
  }

  function runSetup() { runAction(["setup", "--terminal"]); settingUp = true }
  function runUninstall() { runAction(["uninstall", "--terminal"]) }

  // Keep a focused control visible in the scrolling panel (Tab through the
  // editor walks off the bottom of the screen otherwise).
  function ensureVisible(item) {
    var f = root.flick
    if (!f || !item) return
    var p = item.mapToItem(f.contentItem, 0, 0)
    var pad = Style.space(12)
    if (p.y - pad < f.contentY)
      f.contentY = Math.max(0, p.y - pad)
    else if (p.y + item.height + pad > f.contentY + f.height)
      f.contentY = Math.min(Math.max(0, f.contentHeight - f.height),
                            p.y + item.height + pad - f.height)
  }

  function splitList(text) {
    return String(text || "").split(",").map(function(x) { return x.trim() })
      .filter(function(x) { return x !== "" })
  }

  // ------------------------------------------------------------- editor
  function blankProfile() {
    return {
      "id": "", "name": "", "gateway": "", "localId": "",
      "psk": "", "user": "", "pass": "", "token": "",
      "ike": 1, "aggressive": false, "dh": "modp2048",
      "phase1": ["aes256-sha256", "aes128-sha256"],
      "esp": ["aes256-sha256", "aes128-sha256"],
      "pfs": true, "natT": true, "modeCfg": true, "fullTunnel": true,
      "remoteNets": [], "dnsServer": "",
      "rekeyIke": 86400, "rekeyEsp": 28800, "dpdDelay": 30,
      "mfa": false
    }
  }

  // "aes128-sha256" -> {enc: "aes128", auth: "sha256"}. A value the
  // dropdowns do not list still shows as typed and saves unchanged.
  function parseProposal(text) {
    var t = String(text || "")
    var i = t.indexOf("-")
    return i < 0 ? { "enc": t, "auth": "" } : { "enc": t.slice(0, i), "auth": t.slice(i + 1) }
  }

  function joinProposals(rows) {
    var out = []
    for (var i = 0; i < rows.length; i++) {
      var enc = String(rows[i].enc || "").trim(), auth = String(rows[i].auth || "").trim()
      if (enc !== "" && auth !== "") out.push(enc + "-" + auth)
    }
    return out
  }

  // Arrays are copied and reassigned so the bindings see the change.
  function setProposal(kind, index, part, value) {
    var rows = (kind === "esp" ? edEsp : edP1).map(function(r) { return { "enc": r.enc, "auth": r.auth } })
    if (index < 0 || index >= rows.length) return
    rows[index][part] = value
    if (kind === "esp") edEsp = rows; else edP1 = rows
  }

  function addProposal(kind) {
    var rows = (kind === "esp" ? edEsp : edP1).slice()
    rows.push({ "enc": "aes256", "auth": "sha256" })
    if (kind === "esp") edEsp = rows; else edP1 = rows
  }

  function removeProposal(kind, index) {
    var rows = (kind === "esp" ? edEsp : edP1).slice()
    if (rows.length <= 1) return
    rows.splice(index, 1)
    if (kind === "esp") edEsp = rows; else edP1 = rows
  }

  function toggleDh(group) {
    var list = edDh.slice()
    var i = list.indexOf(group)
    if (i >= 0) { if (list.length > 1) list.splice(i, 1) }
    else list.push(group)
    edDh = list
  }

  function startEdit(profile) {
    var copy = JSON.parse(JSON.stringify(profile))
    copy._isNew = !root.profiles.some(function(p) { return p.id === copy.id })
    // The remoteNets editor works on a comma-separated string.
    copy._remoteNetsText = (copy.remoteNets || []).join(", ")
    delete copy.remoteNets
    root.edP1 = (copy.phase1 || []).map(parseProposal)
    root.edEsp = (copy.esp || []).map(parseProposal)
    var dh = copy.dh
    root.edDh = Array.isArray(dh) ? dh.slice() : [String(dh || "modp2048")]
    root.edPfsDh = String(copy.pfsDh || root.edDh[0] || "modp2048")
    // Profiles saved before the login mode existed: derive it the way
    // ipsecctl does.
    root.edXauth = ["save", "prompt", "disable"].indexOf(String(copy.xauth || "")) >= 0
      ? String(copy.xauth)
      : (String(copy.user || "") !== "" && String(copy.pass || "") !== "" ? "save" : "prompt")
    root.edIke = Number(copy.ike) === 2 ? 2 : 1
    root.edAggr = copy.aggressive === true
    root.edOtpMode = String(copy.otpMode || "") === "round" ? "round" : "append"
    root.draft = copy
    root.editing = copy
    root.editingId = copy.id
    root.confirmDelete = false
    root.showAdvanced = false
  }

  function addProfile() { actionError = ""; actionInfo = ""; startEdit(blankProfile()) }

  // Export writes ~/Downloads/<name>.swanlink.json without the pre-shared
  // key or the login; import asks the desktop's file chooser for a file.
  function runFile(kind, args) {
    if (fileProc.running) return
    actionError = ""
    actionInfo = ""
    fileProc.kind = kind
    fileProc.command = ["python3", helper].concat(args)
    fileProc.running = true
  }
  function exportProfile(id) { runFile("export", ["export", String(id)]) }
  // A known failure (wrong password, no answer, ...) in the user's language;
  // otherwise ipsecctl's own summary of the log.
  function failureText(r) {
    if (r.reason) {
      var key = "errors." + r.reason
      var t = strings.t(key)
      if (t && t !== key) return t
    }
    return String(r.detail || r.error || "")
  }
  function importProfile() { runFile("pick", ["pick-file"]) }

  function deleteProfile() {
    if (!root.draft || root.draft._isNew) return
    if (!root.confirmDelete) { root.confirmDelete = true; return }
    var id = String(root.draft.id)
    closeEditor()
    runAction(["delete", id])
  }

  function closeEditor() {
    root.editing = null
    root.draft = null
    root.editingId = ""
    root.confirmDelete = false
  }

  function saveProfile() {
    if (!root.draft) return
    var d = root.draft
    var p1 = joinProposals(root.edP1), esp = joinProposals(root.edEsp)
    var login = root.edXauth
    var out = {
      "id": d.id || "",
      "name": String(d.name || "").trim() || String(d.gateway || ""),
      "gateway": String(d.gateway || "").trim(),
      "localId": String(d.localId || "").trim(),
      "psk": String(d.psk || ""),
      // Disable keeps no login at all; Prompt keeps the username only.
      "xauth": login,
      "user": login === "disable" ? "" : String(d.user || "").trim(),
      "pass": login === "save" ? String(d.pass || "") : "",
      "token": login === "disable" ? "" : String(d.token || ""),
      // Advanced settings; empty fields fall back to the generic defaults.
      "ike": root.edIke === 2 ? 2 : 1,
      "aggressive": root.edIke === 1 && root.edAggr,
      "dh": root.edDh.length ? root.edDh.slice() : ["modp2048"],
      "pfsDh": root.edPfsDh || (root.edDh.length ? root.edDh[0] : "modp2048"),
      "phase1": p1.length ? p1 : ["aes256-sha256", "aes128-sha256"],
      "esp": esp.length ? esp : ["aes256-sha256", "aes128-sha256"],
      "rekeyIke": Number(d.rekeyIke) > 0 ? Number(d.rekeyIke) : 86400,
      "rekeyEsp": Number(d.rekeyEsp) > 0 ? Number(d.rekeyEsp) : 28800,
      // Dead peer detection unticked = 0 (off).
      "dpdDelay": d.dpdOn === false ? 0 : (parseInt(d.dpdDelay, 10) > 0 ? parseInt(d.dpdDelay, 10) : 30),
      "pfs": d.pfs === true, "natT": d.natT === true,
      "modeCfg": d.modeCfg === true, "fullTunnel": d.fullTunnel === true,
      "mfa": login !== "disable" && d.mfa === true,
      "otpMode": root.edOtpMode,
      "dnsServer": String(d.dnsServer || "").trim(),
      "remoteNets": splitList(d._remoteNetsText)
    }
    try {
      // The helper takes the whole profile as one JSON argument, so nothing
      // needs to be written to disk from QML (no Quickshell.Util needed).
      saveProc.command = ["python3", helper, "save", "--json", JSON.stringify(out)]
      saveProc.running = true
    } catch (e) {
      root.actionError = String(e)
    }
  }

  // ------------------------------------------------------------ actions
  function activateSelected() {
    if (root.editing) return
    if (profileIndex >= 0 && profileIndex < profiles.length)
      connectProfile(String(profiles[profileIndex].id))
  }

  onOpenedChanged: {
    if (!opened) return
    cursorActive = false
    profileIndex = 0
    refreshStatus()
    refreshDoctor()
    refreshProfiles()
  }

  // Poll fast while the panel is open (or a connect is in flight), slow
  // otherwise so the bar icon still notices the tunnel going up or down.
  Timer {
    interval: root.opened || root.pendingAction !== "" ? 5000 : intSetting("refreshSec", 30) * 1000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: root.refreshStatus()
  }

  Component.onCompleted: root.refreshDoctor()

  Process {
    id: statusProc
    command: ["python3", root.helper, "status"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var s = root.parse(text)
        if (s && s.ok !== false) {
          // "stale" = the passwordless read is unavailable and this is a
          // poll: keep the last known state instead of overwriting it, and
          // never let a poll open a password dialog.
          if (s.state === "stale") return
          root.status = s
        }
      }
    }
  }

  Process {
    id: doctorProc
    command: ["python3", root.helper, "doctor"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var d = root.parse(text)
        if (!d) return
        root.checks = d.checks || []
        root.doctorOk = d.ok === true
        root.diskVersion = String(d.version || "")
        // Omarchy has no post-install hook, so the first load after
        // install offers setup itself; ipsecctl remembers it did.
        if (!root.doctorOk && !root.firstRunChecked) {
          root.firstRunChecked = true
          firstRunProc.running = true
        }
      }
    }
  }

  Process {
    id: firstRunProc
    command: ["python3", root.helper, "first-run"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var r = root.parse(text)
        if (r && r.launched === true) root.settingUp = true
      }
    }
  }

  // While the setup terminal is open, recheck so the warnings clear by
  // themselves when it finishes (or give up after five minutes).
  Timer {
    interval: 3000
    repeat: true
    running: root.settingUp
    property int ticks: 0
    onRunningChanged: ticks = 0
    onTriggered: {
      ticks++
      root.refreshDoctor()
      if (root.doctorOk || ticks > 100) root.settingUp = false
    }
  }

  Process {
    id: profilesProc
    command: ["python3", root.helper, "profiles"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var p = root.parse(text)
        if (!p || !p.ok) return
        root.profiles = p.profiles || []
        root.activeId = String(p.active || "")
        if (root.profileIndex >= root.profiles.length) root.profileIndex = 0
      }
    }
  }

  Process {
    id: actionProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var r = root.parse(text)
        if (r && r.ok === false) root.actionError = root.failureText(r)
      }
    }
    onExited: {
      // Check the doctor flag before clearing pendingAction, then clear.
      if (actionProc.pendingActionWasDoctor) {
        root.refreshDoctor()
        actionProc.pendingActionWasDoctor = false
      }
      if (root.pendingAction === "connect") {
        root.credStage = -1
        root.credProfile = null
      }
      root.pendingAction = ""
      root.busy = false
      root.refreshStatus()
      root.refreshProfiles()
    }
    property bool pendingActionWasDoctor: false
  }

  Process {
    id: fileProc
    property string kind: ""
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var r = root.parse(text)
        if (!r) { root.actionError = strings.t("files.failed"); return }
        if (r.ok === false) { root.actionError = String(r.error || ""); return }
        if (fileProc.kind === "pick") {
          // The picked path goes straight to import, after this process ends.
          if (r.path) Qt.callLater(function() { root.runFile("import", ["import", String(r.path)]) })
        } else if (fileProc.kind === "import") {
          var names = (r.imported || []).map(function(p) { return String(p.name) }).join(", ")
          root.actionInfo = strings.t("files.imported").arg(names)
        } else if (fileProc.kind === "export") {
          root.actionInfo = strings.t("files.exported").arg(String(r.path || ""))
        }
      }
    }
    onExited: if (fileProc.kind === "import") root.refreshProfiles()
  }

  Process {
    id: saveProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        var r = root.parse(text)
        if (r && r.ok === false) root.actionError = String(r.error || "")
        else { root.actionError = ""; root.closeEditor() }
      }
    }
    onExited: {
      root.refreshProfiles()
      root.refreshDoctor()
    }
  }

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  // ------------------------------------------------------------- bar icon
  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    // Nerd Font md-vpn (U+F0582); lit while the tunnel is up.
    text: "\u{F0582}"
    active: root.connected
    activeColor: Commons.Color.accent
    tooltipText: root.opened ? "" : root.stateText()
    onPressed: function(b) {
      if (b === Qt.RightButton && root.connected) root.disconnect()
      else root.toggle()
    }
  }

  // ------------------------------------------------------------ the panel
  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: panel.loadedContent
    contentWidth: panel.fittedContentWidth(Style.space(380))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)

    content: PanelKeyCatcher {
      anchors.fill: parent
      implicitHeight: column.implicitHeight
      onMoveRequested: function(dx, dy) {
        if (!root.cursorActive) { root.cursorActive = true; return }
        if (root.editing || root.profiles.length === 0) return
        if (dy !== 0)
          root.profileIndex = Math.max(0, Math.min(root.profiles.length - 1,
            root.profileIndex + dy))
      }
      onActivateRequested: if (root.cursorActive) root.activateSelected()
      onCloseRequested: root.close()

      // The shell caps the card at the screen height, so a long editor (with
      // Advanced open) must scroll; same pattern as Omarchy's tailscale panel.
      Flickable {
        id: panelFlick
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        flickableDirection: Flickable.VerticalFlick
        interactive: contentHeight > height
        QQC.ScrollBar.vertical: QQC.ScrollBar { policy: QQC.ScrollBar.AsNeeded }
        Component.onCompleted: root.flick = panelFlick
        Component.onDestruction: if (root.flick === panelFlick) root.flick = null

      Column {
        id: column
        width: panelFlick.width
        spacing: Style.space(12)

        // ---------- Hero: state + big connect/disconnect ----------
        Item {
          width: parent.width
          implicitHeight: Math.max(heroIcon.implicitHeight, heroLabels.implicitHeight)

          QQC.Label {
            id: heroIcon
            text: button.text
            color: root.connected ? Commons.Color.accent : root.bar.foreground
            opacity: root.connected ? 1.0 : 0.55
            font.pixelSize: Style.font.display
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
          }

          Column {
            id: heroLabels
            anchors.left: parent.left
            anchors.leftMargin: heroIcon.width + Style.space(12)
            anchors.verticalCenter: parent.verticalCenter
            anchors.right: connectButton.left
            anchors.rightMargin: Style.space(8)
            spacing: Style.space(2)

            QQC.Label {
              textFormat: Text.PlainText
              text: root.activeName !== "" ? root.activeName : strings.t("hero.title")
              font.pixelSize: Style.font.title
              color: root.bar.foreground
              elide: Text.ElideRight
              width: parent.width
            }
            QQC.Label {
              textFormat: Text.PlainText
              text: root.stateText()
              font.pixelSize: Style.font.caption
              color: root.connected ? Commons.Color.accent : Qt.darker(root.bar.foreground, 1.4)
              width: parent.width
            }
          }

          Button {
            id: connectButton
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            readonly property bool noProfiles: root.profiles.length === 0 && !root.connected
            text: root.connected ? strings.t("actions.disconnect")
                : noProfiles ? strings.t("profiles.add") : strings.t("actions.connect")
            active: root.connected
            enabled: !root.busy && (noProfiles || root.doctorOk || root.connected)
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            bordered: true
            onClicked: root.connected ? root.disconnect()
                     : noProfiles ? root.addProfile() : root.connectProfile(root.activeId)
          }
        }

        // ---------- Errors (next to the hero, where the action started) ----------
        QQC.Label {
          visible: root.actionError !== ""
          width: parent.width
          textFormat: Text.PlainText
          color: Commons.Color.urgent
          wrapMode: Text.Wrap
          elide: Text.ElideNone
          maximumLineCount: 4
          font.pixelSize: Style.font.bodySmall
          text: root.actionError
        }
        QQC.Label {
          visible: root.actionInfo !== "" && root.actionError === ""
          width: parent.width
          textFormat: Text.PlainText
          color: root.bar.foreground
          opacity: 0.8
          wrapMode: Text.Wrap
          font.pixelSize: Style.font.bodySmall
          text: root.actionInfo
        }

        // ---------- Connect credentials (only when the profile needs them) ----------
        Column {
          visible: root.credStage >= 0
          width: parent.width
          spacing: Style.space(8)

          PanelSeparator { foreground: root.bar.foreground }
          PanelSectionHeader {
            text: root.credStage === 1
              ? strings.t("creds.tokenHeader")
              : strings.t("creds.header").arg(String(root.credProfile ? (root.credProfile.name || root.credProfile.id) : ""))
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
          }

          TextField {
            id: credUser
            visible: root.credStage === 0
            width: parent.width
            foreground: root.bar.foreground
            text: root.credUserText
            onTextChanged: root.credUserText = text
            placeholderText: strings.t("creds.user")
          }
          TextField {
            id: credPass
            visible: root.credStage === 0
            width: parent.width
            foreground: root.bar.foreground
            password: true
            text: root.credPassText
            onTextChanged: root.credPassText = text
            placeholderText: strings.t("creds.pass")
            onAccepted: if (String(credUser.text).trim() !== "" && text !== "") root.confirmCreds()
          }
          TextField {
            id: credToken
            visible: root.credStage === 1
            width: parent.width
            foreground: root.bar.foreground
            text: root.credTokenText
            onTextChanged: root.credTokenText = text
            placeholderText: "000000"
            inputMethodHints: Qt.ImhDigitsOnly
            validator: RegularExpressionValidator { regularExpression: /[0-9]{0,8}/ }
            onAccepted: if (String(text).trim() !== "") root.doConnect()
          }
          QQC.Label {
            visible: root.credStage === 1
            width: parent.width
            wrapMode: Text.Wrap
            opacity: 0.6
            font.pixelSize: Style.font.caption
            text: strings.t("creds.tokenNote")
          }

          Row {
            spacing: Style.space(8)
            // Plain visible toggles, no declarative if/else: each button
            // pair only exists for one stage of the prompt.
            Button {
              visible: root.credStage === 0
              text: strings.t("creds.continue")
              enabled: !root.busy
                       && String(credUser.text).trim() !== ""
                       && String(credPass.text) !== ""
              active: true
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.confirmCreds()
            }
            Button {
              visible: root.credStage === 0
              text: strings.t("creds.cancel")
              enabled: !root.busy
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.cancelCreds()
            }
            Button {
              visible: root.credStage === 1
              text: strings.t("actions.connect")
              enabled: !root.busy && String(credToken.text).trim() !== ""
              active: true
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.doConnect()
            }
            Button {
              visible: root.credStage === 1
              text: strings.t("creds.back")
              enabled: !root.busy
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.backToCreds()
            }
          }
        }

        // ---------- Update waiting for a shell restart ----------
        Column {
          visible: root.shellStale
          width: parent.width
          spacing: Style.space(8)

          PanelSeparator { foreground: root.bar.foreground }
          QQC.Label {
            textFormat: Text.PlainText
            text: strings.t("update.restart").arg(root.diskVersion)
            font.pixelSize: Style.font.body
            wrapMode: Text.WordWrap
            width: parent.width
          }
          Button {
            text: strings.t("update.restartButton")
            active: true
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            bordered: true
            onClicked: root.bar.run("omarchy restart shell")
          }
        }

        // ---------- Setup (only while something is missing) ----------
        Column {
          visible: !root.doctorOk
          width: parent.width
          spacing: Style.space(8)

          PanelSeparator { foreground: root.bar.foreground }
          PanelSectionHeader {
            text: strings.t("setup.header")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
          }

          Repeater {
            model: root.checks
            Column {
              required property var modelData
              visible: !modelData.ok && !modelData.optional
              width: column.width
              spacing: Style.space(2)
              QQC.Label {
                text: "\u{F0028}  " + String(modelData.label)
                font.pixelSize: Style.font.body
                width: parent.width
              }
              QQC.Label {
                text: String(modelData.detail)
                opacity: 0.6
                font.pixelSize: Style.font.caption
                width: parent.width
                visible: modelData.detail !== ""
              }
            }
          }

          Row {
            spacing: Style.space(8)
            Button {
              text: root.settingUp ? strings.t("setup.running") : strings.t("setup.run")
              enabled: !root.busy && !root.settingUp
              active: true
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.runSetup()
            }
            Button {
              text: strings.t("setup.recheck")
              foreground: root.bar.foreground
              fontFamily: root.bar.fontFamily
              bordered: true
              onClicked: root.refreshDoctor()
            }
          }
        }

        // ---------- Tunnel state (only when up) ----------
        Column {
          visible: root.connected
          width: parent.width
          spacing: Style.space(4)

          PanelSeparator { foreground: root.bar.foreground }
          PanelSectionHeader {
            text: strings.t("status.header")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
          }

          Row {
            spacing: Style.space(16)
            Column {
              spacing: Style.space(1)
              visible: String(root.status.clientIp || "") !== ""
              QQC.Label {
                text: strings.t("status.client")
                opacity: 0.6
                font.pixelSize: Style.font.caption
              }
              QQC.Label {
                text: String(root.status.clientIp || "")
                font.pixelSize: Style.font.body
                font.bold: true
              }
            }
            Column {
              spacing: Style.space(1)
              visible: Number(root.status.bytesSent || 0) + Number(root.status.bytesRecv || 0) > 0
              QQC.Label {
                text: strings.t("status.bytes")
                opacity: 0.6
                font.pixelSize: Style.font.caption
              }
              QQC.Label {
                textFormat: Text.PlainText
                text: root.humanBytes(root.status.bytesSent) + " \u2191 · "
                   + root.humanBytes(root.status.bytesRecv) + " \u2193"
                font.pixelSize: Style.font.body
              }
            }
          }
        }

        // ---------- Profiles ----------
        PanelSeparator { foreground: root.bar.foreground }

        Item {
          width: parent.width
          implicitHeight: Math.max(profilesHeader.implicitHeight, addButton.implicitHeight)
          PanelSectionHeader {
            id: profilesHeader
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("profiles.header")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
          }
          PanelActionButton {
            id: importButton
            anchors.right: addButton.left
            anchors.verticalCenter: parent.verticalCenter
            // md-file-import (U+F0220)
            iconText: "\u{F0220}"
            tooltipText: strings.t("files.import")
            enabled: !root.busy && !fileProc.running
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onClicked: root.importProfile()
          }
          PanelActionButton {
            id: addButton
            anchors.right: parent.right
            anchors.rightMargin: Style.space(4)
            anchors.verticalCenter: parent.verticalCenter
            iconText: "\u{F0415}"
            tooltipText: strings.t("profiles.add")
            enabled: !root.busy
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onClicked: root.addProfile()
          }
        }

        QQC.Label {
          visible: root.profiles.length === 0
          width: parent.width
          opacity: 0.6
          font.pixelSize: Style.font.bodySmall
          text: strings.t("profiles.empty")
        }

        Repeater {
          model: root.profiles
          Rectangle {
            id: row
            required property var modelData
            required property int index
            readonly property bool isActive: String(root.status.activeProfile || root.activeId) === modelData.id
            readonly property bool isConnected: root.connected && row.isActive
            readonly property bool selected: root.cursorActive && root.profileIndex === index
            width: column.width
            implicitHeight: rowContent.implicitHeight + Style.space(12)
            radius: Style.cornerRadius
            color: row.selected ? Qt.rgba(root.bar.foreground.r, root.bar.foreground.g, root.bar.foreground.b, 0.08) : "transparent"

            // Clicking the name makes the profile active without connecting.
            // Not while connected: the bar tracks the active profile, so
            // switching it would show a live tunnel as disconnected.
            MouseArea {
              anchors.fill: rowContent
              enabled: !row.isActive && !root.connected && !root.busy
              cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
              onClicked: root.runAction(["select", String(row.modelData.id)])
            }

            Column {
              id: rowContent
              anchors.left: parent.left
              anchors.leftMargin: Style.space(8)
              anchors.right: rowActions.left
              anchors.rightMargin: Style.space(8)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(2)

              QQC.Label {
                textFormat: Text.PlainText
                text: String(row.modelData.name || row.modelData.id)
                font.pixelSize: Style.font.body
                font.bold: row.isActive
                color: row.isActive ? Commons.Color.accent : root.bar.foreground
                width: parent.width
                elide: Text.ElideRight
              }
              QQC.Label {
                textFormat: Text.PlainText
                opacity: 0.6
                font.pixelSize: Style.font.caption
                width: parent.width
                text: [profileGateway(row.modelData.id),
                       row.isConnected ? strings.t("profiles.connected") : ""].filter(function(s) { return s !== "" }).join(" · ")
              }
            }

            Row {
              id: rowActions
              anchors.right: parent.right
              anchors.rightMargin: Style.space(4)
              anchors.verticalCenter: parent.verticalCenter
              spacing: Style.space(2)

              Button {
                // The hero button drives the active profile; a row button
                // only appears for the others (switch + connect).
                visible: !row.isActive
                anchors.verticalCenter: parent.verticalCenter
                text: strings.t("profiles.connect")
                enabled: !root.busy && (root.doctorOk || row.isConnected)
                active: row.isConnected
                foreground: root.bar.foreground
                fontFamily: root.bar.fontFamily
                bordered: true
                horizontalPadding: Style.space(6)
                hasCursor: row.selected
                onClicked: root.connectProfile(String(row.modelData.id))
              }
              PanelActionButton {
                anchors.verticalCenter: parent.verticalCenter
                // md-cog (U+F0493); F0416 was md-plus-box.
                iconText: "\u{F0493}"
                tooltipText: strings.t("profiles.configure")
                foreground: root.bar.foreground
                fontFamily: root.bar.fontFamily
                onClicked: root.startEdit(row.modelData)
              }
            }
          }
        }

        // ---------- Editor ----------
        Loader {
          width: parent.width
          active: root.editing !== null
          // A Loader keeps its last size after its item is unloaded, and
          // the Column lays out by height, so a closed editor (after save,
          // cancel or delete) left its whole height as empty space. Bind
          // the height to the live item and drop out of layout when idle.
          visible: active
          height: active && item ? item.implicitHeight : 0
          sourceComponent: editorComponent
        }

        // Uninstall runs in a terminal: it lists every step, asks first,
        // and needs sudo to remove what setup installed.
        Item {
          visible: root.editing === null
          width: parent.width
          implicitHeight: uninstallButton.implicitHeight
          Button {
            id: uninstallButton
            anchors.right: parent.right
            text: strings.t("uninstall")
            enabled: !root.busy
            foreground: Qt.darker(root.bar.foreground, 1.4)
            fontFamily: root.bar.fontFamily
            onClicked: root.runUninstall()
          }
        }

      }
      }
    }
  }

  Component {
    id: editorComponent
    // Same order and wording as FortiClient's "Edit VPN Connection"
    // (IPsec VPN tab), so people moving over know where each value goes.
    Column {
      spacing: Style.space(8)

      PanelSeparator { foreground: root.bar.foreground }
      PanelSectionHeader {
        text: root.draft && root.draft._isNew ? strings.t("editor.addHeader") : strings.t("editor.header").arg(String(root.draft ? (root.draft.name || root.draft.id) : ""))
        foreground: root.bar.foreground
        fontFamily: root.bar.fontFamily
      }

      Field { id: fName; width: parent.width; fieldKey: "name"; label: strings.t("editor.name"); value: root.draft ? String(root.draft.name || "") : "" }
      Field { id: fGateway; width: parent.width; fieldKey: "gateway"; label: strings.t("editor.gateway"); placeholder: "vpn.example.com"; value: root.draft ? String(root.draft.gateway || "") : "" }
      // Only pre-shared keys today; the dropdown is FortiClient's place
      // for the choice, and certificates would join it.
      Dropdown {
        width: parent.width
        label: strings.t("editor.authMethod")
        value: "psk"
        options: [{ "value": "psk", "label": strings.t("editor.authPsk") }]
        foreground: root.bar.foreground
        fontFamily: root.bar.fontFamily
      }
      Field { id: fPsk; width: parent.width; fieldKey: "psk"; label: strings.t("editor.psk"); value: root.draft ? String(root.draft.psk || "") : ""; password: true }

      Caption { text: root.edIke === 2 ? strings.t("editor.loginEap") : strings.t("editor.loginXauth") }
      ButtonGroup {
        value: root.edXauth
        options: [
          { "value": "prompt", "label": strings.t("editor.loginPrompt") },
          { "value": "save", "label": strings.t("editor.loginSave") },
          { "value": "disable", "label": strings.t("editor.loginDisable") }
        ]
        foreground: root.bar.foreground
        fontFamily: root.bar.fontFamily
        onChanged: function(v) { root.edXauth = v }
      }
      Field { id: fUser; visible: root.edXauth !== "disable"; width: parent.width; fieldKey: "user"; label: strings.t("editor.user"); placeholder: root.edXauth === "prompt" ? strings.t("editor.askAtConnect") : ""; value: root.draft ? String(root.draft.user || "") : "" }
      Field { id: fPass; visible: root.edXauth === "save"; width: parent.width; fieldKey: "pass"; label: strings.t("editor.pass"); value: root.draft ? String(root.draft.pass || "") : ""; password: true }
      ToggleRow { id: tMfa; visible: root.edXauth !== "disable"; width: parent.width; label: strings.t("editor.mfa"); checked: root.draft ? root.draft.mfa === true : false }
      // Where the code goes: FortiGate + FortiToken asks for it in a second
      // XAuth prompt; RADIUS/OTP setups take it added to the password.
      // IKEv2 (one EAP round) always adds it.
      Caption { visible: root.edXauth !== "disable" && tMfa.checked && root.edIke === 1; text: strings.t("editor.otpMode") }
      ButtonGroup {
        visible: root.edXauth !== "disable" && tMfa.checked && root.edIke === 1
        value: root.edOtpMode
        options: [
          { "value": "round", "label": strings.t("editor.otpRound") },
          { "value": "append", "label": strings.t("editor.otpAppend") }
        ]
        foreground: root.bar.foreground
        fontFamily: root.bar.fontFamily
        onChanged: function(v) { root.edOtpMode = v }
      }
      // A static code only makes sense without the per-connect prompt.
      Field { id: fToken; visible: root.edXauth !== "disable" && !tMfa.checked; width: parent.width; fieldKey: "token"; label: strings.t("editor.token"); placeholder: strings.t("editor.optional"); value: root.draft ? String(root.draft.token || "") : ""; password: true; hint: strings.t("editor.tokenHint") }

      // ---------- Advanced Settings: VPN Settings, Phase 1, Phase 2 ----------
      Fold {
        open: root.showAdvanced
        text: strings.t("editor.advanced")
        onClicked: {
          root.showAdvanced = !root.showAdvanced
          // Bring the opened section into view; it sits at the end.
          if (root.showAdvanced && root.flick) Qt.callLater(function() {
            var f = root.flick
            if (f) f.contentY = Math.max(0, f.contentHeight - f.height)
          })
        }
      }
      Column {
        visible: root.showAdvanced
        width: parent.width
        spacing: Style.space(8)
        leftPadding: Style.space(12)
        readonly property real inner: width - leftPadding

        // ---- VPN Settings ----
        Fold { open: root.showVpnSettings; text: strings.t("editor.vpnSettings"); onClicked: root.showVpnSettings = !root.showVpnSettings }
        Column {
          visible: root.showVpnSettings
          width: parent.inner
          spacing: Style.space(8)
          leftPadding: Style.space(12)
          readonly property real inner: width - leftPadding
          Caption { text: strings.t("editor.ikeVersion") }
          ButtonGroup {
            value: String(root.edIke)
            options: ["1", "2"]
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onChanged: function(v) { root.edIke = v === "2" ? 2 : 1 }
          }
          Caption { visible: root.edIke === 1; text: strings.t("editor.mode") }
          ButtonGroup {
            visible: root.edIke === 1
            value: root.edAggr ? "aggressive" : "main"
            options: [
              { "value": "main", "label": strings.t("editor.modeMain") },
              { "value": "aggressive", "label": strings.t("editor.modeAggressive") }
            ]
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onChanged: function(v) { root.edAggr = v === "aggressive" }
          }
          ToggleRow { id: tModeCfg; width: parent.inner; label: strings.t("editor.modeCfg"); checked: root.draft ? root.draft.modeCfg === true : true }
          ToggleRow { id: tFull; width: parent.inner; label: strings.t("editor.fullTunnel"); checked: root.draft ? root.draft.fullTunnel === true : true }
          // Only read when the tunnel is split.
          Field { id: fNets; visible: !tFull.checked; width: parent.inner; fieldKey: "remoteNets"; label: strings.t("editor.remoteNets"); placeholder: "10.0.0.0/8, 192.168.1.0/24"; value: root.draft ? String(root.draft._remoteNetsText || "") : "" }
        }

        // ---- Phase 1 ----
        Fold { open: root.showPhase1; text: strings.t("editor.phase1"); onClicked: root.showPhase1 = !root.showPhase1 }
        Column {
          visible: root.showPhase1
          width: parent.inner
          spacing: Style.space(8)
          leftPadding: Style.space(12)
          readonly property real inner: width - leftPadding
          Caption { text: strings.t("editor.ikeProposal") }
          Repeater {
            model: root.edP1
            delegate: ProposalRow { required property var modelData; required property int index; width: parent.inner; kind: "p1"; row: index; enc: modelData.enc; auth: modelData.auth; removable: root.edP1.length > 1 }
          }
          Button {
            text: "\u{F0415}  " + strings.t("editor.addProposal")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onClicked: root.addProposal("p1")
          }
          Caption { text: strings.t("editor.dhGroup") }
          // FortiClient's checkbox grid: tick every group the gateway's
          // phase 1 allows (at least one stays ticked).
          Flow {
            width: parent.inner
            spacing: Style.space(6)
            Repeater {
              model: root.dhGroups
              delegate: Button {
                required property var modelData
                text: modelData.n
                selected: root.edDh.indexOf(modelData.v) >= 0
                bordered: true
                foreground: root.bar.foreground
                fontFamily: root.bar.fontFamily
                tooltipText: modelData.v
                onClicked: root.toggleDh(modelData.v)
              }
            }
          }
          Field { id: fRekeyIke; width: parent.inner; fieldKey: "rekeyIke"; label: strings.t("editor.keyLife"); placeholder: "86400"; value: root.draft ? String(root.draft.rekeyIke || "") : "" }
          Field { id: fLocalId; width: parent.inner; fieldKey: "localId"; label: strings.t("editor.localId"); placeholder: strings.t("editor.optional"); value: root.draft ? String(root.draft.localId || "") : "" }
          ToggleRow { id: tDpd; width: parent.inner; label: strings.t("editor.dpd"); checked: root.draft ? Number(root.draft.dpdDelay) > 0 : true }
          Field { id: fDpd; visible: tDpd.checked; width: parent.inner; fieldKey: "dpd"; label: strings.t("editor.dpdInterval"); placeholder: "30"; value: root.draft && Number(root.draft.dpdDelay) > 0 ? String(root.draft.dpdDelay) : "" }
          ToggleRow { id: tNat; width: parent.inner; label: strings.t("editor.natT"); checked: root.draft ? root.draft.natT === true : true }
        }

        // ---- Phase 2 ----
        Fold { open: root.showPhase2; text: strings.t("editor.phase2"); onClicked: root.showPhase2 = !root.showPhase2 }
        Column {
          visible: root.showPhase2
          width: parent.inner
          spacing: Style.space(8)
          leftPadding: Style.space(12)
          readonly property real inner: width - leftPadding
          Caption { text: strings.t("editor.ikeProposal") }
          Repeater {
            model: root.edEsp
            delegate: ProposalRow { required property var modelData; required property int index; width: parent.inner; kind: "esp"; row: index; enc: modelData.enc; auth: modelData.auth; removable: root.edEsp.length > 1 }
          }
          Button {
            text: "\u{F0415}  " + strings.t("editor.addProposal")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onClicked: root.addProposal("esp")
          }
          Field { id: fRekeyEsp; width: parent.inner; fieldKey: "rekeyEsp"; label: strings.t("editor.keyLife"); placeholder: "28800"; value: root.draft ? String(root.draft.rekeyEsp || "") : "" }
          ToggleRow { id: tPfs; width: parent.inner; label: strings.t("editor.pfs"); checked: root.draft ? root.draft.pfs === true : true }
          Dropdown {
            visible: tPfs.checked
            width: parent.inner
            label: strings.t("editor.dhGroup")
            value: root.edPfsDh
            options: root.dhGroups.map(function(g) { return { "value": g.v, "label": g.n } })
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            onChanged: function(v) { root.edPfsDh = v }
          }
        }
      }

      Item {
        width: parent.width
        implicitHeight: editorButtons.implicitHeight
        Row {
            id: editorButtons
            spacing: Style.space(8)
          Button {
            text: strings.t("editor.save")
            active: true
            enabled: !saveProc.running && String(fGateway.value).trim() !== ""
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            bordered: true
            onClicked: {
              root.draft.name = String(fName.value).trim()
              root.draft.gateway = String(fGateway.value).trim()
              root.draft.localId = String(fLocalId.value).trim()
              root.draft.psk = String(fPsk.value)
              root.draft.user = String(fUser.value).trim()
              root.draft.pass = String(fPass.value)
              // A static token is meaningless with the per-connect prompt.
              root.draft.token = tMfa.checked ? "" : String(fToken.value).trim()
              root.draft._remoteNetsText = String(fNets.value)
              root.draft.fullTunnel = tFull.checked
              root.draft.pfs = tPfs.checked
              root.draft.natT = tNat.checked
              root.draft.modeCfg = tModeCfg.checked
              root.draft.mfa = tMfa.checked
              root.draft.rekeyIke = String(fRekeyIke.value).trim()
              root.draft.rekeyEsp = String(fRekeyEsp.value).trim()
              root.draft.dpdOn = tDpd.checked
              root.draft.dpdDelay = String(fDpd.value).trim()
              root.saveProfile()
            }
          }
          Button {
            text: strings.t("editor.cancel")
            foreground: root.bar.foreground
            fontFamily: root.bar.fontFamily
            bordered: true
            onClicked: root.closeEditor()
          }
        }
        // Shares the saved settings (not unsaved edits), never the key or login.
        Button {
          id: exportButton
          anchors.right: deleteButton.left
          anchors.rightMargin: Style.space(8)
          visible: root.draft !== null && root.draft._isNew !== true
          text: strings.t("files.export")
          tooltipText: strings.t("files.exportHint")
          enabled: !fileProc.running
          foreground: root.bar.foreground
          fontFamily: root.bar.fontFamily
          bordered: true
          onClicked: root.exportProfile(root.draft.id)
        }
        // Destructive action kept apart from Save/Cancel.
        Button {
          id: deleteButton
          anchors.right: parent.right
          visible: root.draft !== null && root.draft._isNew !== true
          text: root.confirmDelete ? strings.t("editor.confirmDelete") : strings.t("editor.delete")
          enabled: !root.busy
          foreground: root.confirmDelete ? Commons.Color.urgent : root.bar.foreground
          fontFamily: root.bar.fontFamily
          bordered: true
          onClicked: root.deleteProfile()
        }
      }
    }
  }

  // FortiClient's "+ Phase 1" / "- Phase 1" fold headers.
  component Fold: Button {
    property bool open: false
    iconText: open ? "\u{F0374}" : "\u{F0415}"
    foreground: root.bar.foreground
    fontFamily: root.bar.fontFamily
  }

  // Small dimmed label above a control, matching Field's label.
  component Caption: QQC.Label {
    opacity: 0.6
    font.pixelSize: Style.font.caption
    textFormat: Text.PlainText
  }

  // One proposal: Encryption and Authentication dropdowns, as in
  // FortiClient, plus a remove button while more than one row is left.
  component ProposalRow: Item {
    id: prow
    property string kind: "p1"
    property int row: 0
    property string enc: ""
    property string auth: ""
    property bool removable: false
    readonly property real gap: Style.space(6)
    readonly property real cell: (width - gap * 2 - removeBtn.width) / 2
    implicitHeight: encBox.implicitHeight

    Dropdown {
      id: encBox
      width: prow.cell
      label: prow.row === 0 ? strings.t("editor.encryption") : ""
      value: prow.enc
      options: root.encOptions
      foreground: root.bar.foreground
      fontFamily: root.bar.fontFamily
      onChanged: function(v) { root.setProposal(prow.kind, prow.row, "enc", v) }
    }
    Dropdown {
      x: prow.cell + prow.gap
      width: prow.cell
      label: prow.row === 0 ? strings.t("editor.authentication") : ""
      value: prow.auth
      options: root.authOptions
      foreground: root.bar.foreground
      fontFamily: root.bar.fontFamily
      onChanged: function(v) { root.setProposal(prow.kind, prow.row, "auth", v) }
    }
    Button {
      id: removeBtn
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      opacity: prow.removable ? 1 : 0
      enabled: prow.removable
      iconText: "\u{F0156}"
      tooltipText: strings.t("editor.removeProposal")
      foreground: root.bar.foreground
      fontFamily: root.bar.fontFamily
      onClicked: root.removeProposal(prow.kind, prow.row)
    }
  }

  component Field: Item {
    id: field
    // Zero implicit width: instances set an explicit width (parent.width),
    // so the inner fill-anchored Column cannot feed parent.width back into
    // implicitWidth and collapse the field to zero.
    implicitWidth: 0
    implicitHeight: fieldLabel.implicitHeight + fieldInput.implicitHeight + (hintLabel.visible ? hintLabel.implicitHeight + Style.space(2) : 0) + Style.space(4)

    property alias value: fieldInput.text
    property string label: ""
    property string fieldKey: ""
    property bool password: false
    property string hint: ""
    // Example or "optional"; repeating the label inside the box was noise.
    property string placeholder: ""

    Column {
      id: column
      anchors.fill: parent
      spacing: Style.space(2)

      QQC.Label {
        id: fieldLabel
        text: label
        opacity: 0.6
        font.pixelSize: Style.font.caption
        width: parent.width
      }
      TextField {
        id: fieldInput
        width: parent.width
        foreground: root.bar.foreground
        // The shell's TextField has its own `password`, which shadows ours here.
        password: field.password
        // Same dot spacing as the shell's, without reading font.pixelSize back
        // (that loops when the field starts out filled).
        font.letterSpacing: field.password && text.length > 0 ? Math.round(Style.font.body * 0.25) : 0
        placeholderText: placeholder
        onActiveFocusChanged: if (activeFocus) root.ensureVisible(field)
        onTextChanged: {
          // The instance ids (fName, fPsk, ...) only exist at the call
          // site, so the component maps its own fieldKey to the draft.
          if (root.draft) {
            switch (fieldKey) {
            case "name": root.draft.name = text; break
            case "gateway": root.draft.gateway = text; break
            case "localId": root.draft.localId = text; break
            case "psk": root.draft.psk = text; break
            case "user": root.draft.user = text; break
            case "pass": root.draft.pass = text; break
            case "token": root.draft.token = text; break
            case "remoteNets": root.draft._remoteNetsText = text; break
            case "rekeyIke": root.draft.rekeyIke = text; break
            case "rekeyEsp": root.draft.rekeyEsp = text; break
            case "dpd": root.draft.dpdDelay = text; break
            }
          }
        }
      }
      QQC.Label {
        id: hintLabel
        visible: hint !== ""
        text: hint
        wrapMode: Text.Wrap
        opacity: 0.5
        font.pixelSize: Style.font.caption
        width: parent.width
      }
    }
  }

  // Same house pattern as Beam's OptionRow: a plain Item that lays out a
  // label on the left and a ToggleSwitch on the right. `checked` aliases
  // the switch, so the editor's save button can read the live state.
  component ToggleRow: Item {
    id: togglerow
    implicitWidth: togglerowLabelText.implicitWidth + Style.space(12) + togglerowSwitch.implicitWidth
    implicitHeight: Math.max(togglerowLabelText.implicitHeight, togglerowSwitch.implicitHeight)

    property alias checked: togglerowSwitch.checked
    property string label: ""

    Text {
      id: togglerowLabelText
      anchors.left: parent.left
      anchors.verticalCenter: parent.verticalCenter
      // Elide against whatever room is left of the switch, so a narrow
      // cell (the editor's two-column grid) never pushes the switch out.
      width: Math.min(implicitWidth,
        Math.max(0, parent.width - Style.space(12) - togglerowSwitch.implicitWidth))
      elide: Text.ElideRight
      text: togglerow.label
      color: root.bar.foreground
      font.pixelSize: Style.font.body
      font.family: root.bar.fontFamily
    }
    ToggleSwitch {
      id: togglerowSwitch
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      foreground: root.bar.foreground
      // ToggleSwitch is controlled: it only emits toggled() and the owner
      // flips `checked` (Ui/ToggleSwitch.qml). Without this, clicks did
      // nothing. The save button reads the live value through `checked`.
      onToggled: checked = !checked
    }
    // The label toggles too, like a native checkbox row.
    MouseArea {
      anchors.left: parent.left
      anchors.right: togglerowSwitch.left
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      cursorShape: Qt.PointingHandCursor
      onClicked: togglerowSwitch.checked = !togglerowSwitch.checked
    }
  }
}
