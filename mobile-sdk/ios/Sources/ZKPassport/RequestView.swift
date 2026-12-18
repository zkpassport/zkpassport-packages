import SwiftUI

// The consent/request screen - a SwiftUI recreation of AccessRequestView.tsx.
struct RequestView: View {
    let consent: Consent
    var onConfirm: () -> Void
    /// Dismiss the request and return to the idle screen (a fresh start).
    var onClose: () -> Void = {}

    @State private var expanded: Set<ConsentCheck> = []

    private static let card = Color(hex: 0x1A2655)
    private static let cardBorder = Color.white.opacity(0.06)
    private static let highlightBorder = Color(hex: 0xF5D598).opacity(0.4)
    private static let rowDivider = Color.white.opacity(0.07)
    private static let met = Color(hex: 0x5CCFA1)
    private static let title = Color(hex: 0xF0F2FC)
    private static let label = Color(hex: 0xC7CDEA)
    private static let muted = Color(hex: 0x9AA4D4)

    var body: some View {
        ZStack {
            ZK.bgNavy.ignoresSafeArea()
            VStack(spacing: 0) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        header
                        Rectangle().fill(ZK.divider).frame(height: 1).padding(.vertical, 24)
                        VStack(alignment: .leading, spacing: 28) {
                            if !consent.shared.isEmpty {
                                section("Shared with \(consent.domain)", highlighted: true) {
                                    ForEach(Array(consent.shared.enumerated()), id: \.offset) { index, sharedField in
                                        valueRow(sharedField, nil, first: index == 0)
                                    }
                                }
                            }
                            if !consent.checks.isEmpty {
                                section("Checked privately",
                                        hint: consent.shared.isEmpty
                                            ? "Nothing about you is revealed, only a **yes or no** answer."
                                            : "Only a **yes or no** answer is revealed.") {
                                    ForEach(Array(consent.checks.enumerated()), id: \.offset) { index, check in
                                        checkRow(check, first: index == 0)
                                    }
                                }
                            }
                            if !consent.boundTo.isEmpty {
                                section("Only valid for") {
                                    ForEach(Array(consent.boundTo.enumerated()), id: \.offset) { index, row in
                                        valueRow(row.label, row.value, first: index == 0)
                                    }
                                }
                            }
                        }
                    }
                    .padding(.horizontal, ZK.hPadding)
                    .padding(.bottom, 24)
                }
                .hidesTopScrollEdge()
                actions
            }
        }
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Text(consent.domain)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                Spacer(minLength: 0)
                Button(action: onClose) {
                    Image(systemName: "xmark")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundColor(ZK.textSecondary)
                        .padding(8)
                }
                .padding(.trailing, -8)
                .accessibilityLabel("Close")
            }
            .padding(.top, 16)

            if let purpose = consent.purpose {
                VStack(alignment: .leading, spacing: 2) {
                    Text("PURPOSE")
                        .font(.system(size: 11, weight: .semibold))
                        .kerning(1)
                        .foregroundColor(Color(hex: 0x8E96C2))
                    Text(purpose)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(Self.label)
                }
                .padding(.top, 18)
            }
        }
    }

    private func section<Rows: View>(_ title: String, hint: LocalizedStringKey? = nil, highlighted: Bool = false,
                                     @ViewBuilder rows: () -> Rows) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title)
                .font(.system(size: 17, weight: .bold))
                .foregroundColor(Self.title)
            if let hint {
                Text(hint)
                    .font(.system(size: 13))
                    .foregroundColor(Self.muted)
                    .padding(.top, -8)
            }
            VStack(spacing: 0, content: rows)
                .padding(.horizontal, 14)
                .background(Self.card)
                .clipShape(RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14)
                    .strokeBorder(highlighted ? Self.highlightBorder : Self.cardBorder, lineWidth: 1))
        }
    }

    private func valueRow(_ label: String, _ value: String?, first: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(Self.label)
            Spacer(minLength: 0)
            if let value {
                Text(value)
                    .font(.system(size: value.contains(" ") ? 15 : 13, weight: .semibold,
                                  design: value.contains(" ") ? .default : .monospaced))
                    .foregroundColor(.white)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .padding(.vertical, 14)
        .overlay(alignment: .top) { if !first { Rectangle().fill(Self.rowDivider).frame(height: 1) } }
    }

    private func checkRow(_ check: ConsentCheck, first: Bool) -> some View {
        let isOpen = expanded.contains(check)
        return Button {
            withAnimation(.easeInOut(duration: 0.2)) {
                if isOpen { expanded.remove(check) } else { expanded.insert(check) }
            }
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 12) {
                    Image(systemName: "checkmark")
                        .font(.system(size: 10, weight: .heavy))
                        .foregroundColor(Self.met)
                        .frame(width: 22, height: 22)
                        .background(Self.met.opacity(0.14), in: Circle())
                    Text(check.text)
                        .font(.system(size: 15, weight: .medium))
                        .foregroundColor(Self.title)
                        .multilineTextAlignment(.leading)
                    Spacer(minLength: 0)
                    if check.detail != nil {
                        Image(systemName: isOpen ? "chevron.up" : "chevron.down")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundColor(Self.muted)
                    }
                }
                if isOpen, let detail = check.detail {
                    Text(detail)
                        .font(.system(size: 13))
                        .foregroundColor(Self.muted)
                        .multilineTextAlignment(.leading)
                        .padding(.leading, 34)
                }
            }
            .padding(.vertical, 14)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .allowsHitTesting(check.detail != nil)
        .overlay(alignment: .top) { if !first { Rectangle().fill(Self.rowDivider).frame(height: 1) } }
    }

    private var actions: some View {
        VStack(spacing: 14) {
            Label("Your ID never leaves your phone", systemImage: "lock.fill")
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(Self.muted)
            SlideToConfirm(onConfirm: onConfirm)
        }
        .padding(.horizontal, 16).padding(.top, 12).padding(.bottom, 8)
    }
}

extension View {
    /// iOS 26 draws a line where scrolled content meets the status bar, even when nothing scrolls
    @ViewBuilder func hidesTopScrollEdge() -> some View {
        if #available(iOS 26.0, *) {
            scrollEdgeEffectHidden(true, for: .top)
        } else {
            self
        }
    }
}
