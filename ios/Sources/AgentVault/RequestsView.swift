import PhotosUI
import Shared
import SwiftUI

/// The Requests page (`desktop/src/ui/requests.rs`).
struct RequestsView: View {
    @Environment(Model.self) private var model

    var body: some View {
        let snap = model.snap
        let panel = snap.link == "not_paired" || snap.link == "offline"
            || (snap.link == "connected" && (snap.vault == "locked" || snap.vault == "logged_out"))
        if snap.items.isEmpty && !panel {
            Quiet(snap.link == "connecting" ? "Connecting to the vault…" : "No requests")
        } else {
            ScrollView {
                VStack(spacing: 12) {
                    switch (snap.link, snap.vault) {
                    case ("not_paired", _): SetupPanel()
                    case ("offline", _): OfflinePanel()
                    case ("connected", "locked"): UnlockPanel()
                    case ("connected", "logged_out"): LoggedOutPanel()
                    default: EmptyView()
                    }
                    ForEach(snap.items) { item in
                        Panel { RequestBody(item: item) }
                            .overlay(
                                RoundedRectangle(cornerRadius: Theme.radius, style: .continuous)
                                    .strokeBorder(Theme.accent, lineWidth: model.focused == item.id ? 1.5 : 0)
                            )
                            .transition(.opacity.combined(with: .offset(y: 10)))
                    }
                }
                .padding(.horizontal, 24)
                .padding(.top, 12)
            }
        }
    }
}

struct SetupPanel: View {
    @Environment(Model.self) private var model
    @State private var ticket = ""
    @State private var scanning = false
    @State private var photo: PhotosPickerItem?
    @State private var photoError: String?

    var body: some View {
        let busy = model.isBusy("pair")
        let ready = model.snap.busy == nil && !ticket.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        Panel {
            VStack(alignment: .leading, spacing: 2) {
                Heading("Pair with your vault")
                Text("Run this command on the vault machine, then paste the ticket that it prints.")
                    .font(Theme.body)
                    .foregroundStyle(Theme.textSecondary)
            }
            CommandLine("agent-vault device add")
            FieldFrame {
                HStack {
                    TextField("Ticket", text: $ticket)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onSubmit { if ready { model.pair(ticket) } }
                    Button { scanning = true } label: {
                        Image(systemName: "qrcode.viewfinder").foregroundStyle(Theme.accent)
                    }
                    .accessibilityLabel("Scan")
                    PhotosPicker(selection: $photo, matching: .images) {
                        Image(systemName: "photo").foregroundStyle(Theme.accent)
                    }
                    .accessibilityLabel("Choose a photo")
                }
            }
            Problem(message: photoError ?? model.snap.pairError)
            DesktopButton(label: busy ? "Pairing…" : "Pair", tone: .primary, enabled: ready, busy: busy, grow: true) {
                model.pair(ticket)
            }
        }
        .onChange(of: photo) { _, item in
            guard let item else { return }
            photo = nil
            Task {
                let data = try? await item.loadTransferable(type: Data.self)
                guard let code = data.flatMap(ticketInImage) else {
                    photoError = "No ticket in this photo."
                    return
                }
                photoError = nil
                ticket = code
                model.pair(code)
            }
        }
        .sheet(isPresented: $scanning) {
            ScannerView { code in
                ticket = code
                scanning = false
                model.pair(code)
            }
            .ignoresSafeArea()
        }
    }
}

struct UnlockPanel: View {
    @Environment(Model.self) private var model
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        let busy = model.isBusy("unlock")
        let ready = model.snap.busy == nil && !password.isEmpty
        Panel {
            Heading("Vault locked")
            FieldFrame {
                SecureField("Master password", text: $password)
                    .textContentType(.password)
                    .focused($focused)
                    .submitLabel(.go)
                    .onSubmit { if ready { unlock() } }
            }
            Problem(message: model.snap.unlockError)
            DesktopButton(label: busy ? "Unlocking…" : "Unlock", tone: .primary, enabled: ready, busy: busy, grow: true, action: unlock)
        }
        .onAppear { focused = model.focusPassword }
    }

    private func unlock() {
        model.unlock(password)
        password = ""
        focused = false
    }
}

/// The broker has no Bitwarden account, so there is nothing to unlock from here.
struct LoggedOutPanel: View {
    var body: some View {
        Panel {
            VStack(alignment: .leading, spacing: 2) {
                Heading("Not signed in to Bitwarden")
                Text("On the vault machine, run:").font(Theme.body).foregroundStyle(Theme.textSecondary)
            }
            CommandLine("agent-vault login")
        }
    }
}

/// The vault machine does not answer. The app tries again by itself, and the person can remove
/// the pairing: a vault that no longer exists never answers.
struct OfflinePanel: View {
    @Environment(Model.self) private var model

    var body: some View {
        let asks = model.confirmForget || model.isBusy("unpair")
        Panel {
            VStack(alignment: .leading, spacing: 2) {
                Heading(asks ? "Forget this vault?" : "Cannot reach the vault")
                Text(asks ? forgetEffect : "Trying again every 10 seconds.")
                    .font(Theme.body)
                    .foregroundStyle(Theme.textSecondary)
            }
            if !asks, let reason = model.snap.offlineReason {
                Text(reason).font(Theme.label).foregroundStyle(Theme.textSecondary).lineLimit(3).textSelection(.enabled)
            }
            HStack {
                Spacer()
                ForgetControl()
            }
        }
    }
}
