import SwiftUI

/// The three details that open an ID's chip, for the user to type or to correct, as in the ZKPassport app's manual
/// entry. `refused` holds the details the chip did not accept; without it the fields start empty.
struct DetailsView<Actions: View>: View {
    let refused: MrzScan?
    /// The buttons below the fields. They get the scan for the typed details, or nil while a field cannot be right.
    let actions: (MrzScan?) -> Actions

    @State private var documentNumber: String
    /// The dates as the fields show them: DD/MM/YYYY.
    @State private var dateOfBirth: String
    @State private var dateOfExpiry: String

    init(refused: MrzScan?, @ViewBuilder actions: @escaping (MrzScan?) -> Actions) {
        self.refused = refused
        self.actions = actions
        let refusedDetails = refused.map(typedDetails(scan:))
        _documentNumber = State(initialValue: refusedDetails?.documentNumber ?? "")
        _dateOfBirth = State(initialValue: Self.dateWithSlashes(refusedDetails?.dateOfBirth ?? ""))
        _dateOfExpiry = State(initialValue: Self.dateWithSlashes(refusedDetails?.dateOfExpiry ?? ""))
    }

    /// The scan for what the fields hold, or nil while a field cannot be right.
    private var typedScan: MrzScan? {
        scanFromTypedDetails(details: TypedDetails(
            documentNumber: documentNumber, dateOfBirth: dateOfBirth.filter(\.isNumber),
            dateOfExpiry: dateOfExpiry.filter(\.isNumber)))
    }

    var body: some View {
        VStack(spacing: 16) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text(refused == nil ? "Enter your ID details" : "Check your details")
                        .font(.system(size: 26, weight: .semibold)).foregroundColor(ZK.textNear)
                    Text(refused == nil
                         ? "Type them as they are printed on your ID."
                         : "The chip did not accept these details. Compare them with your ID and correct them.")
                        .font(.system(size: 16)).foregroundColor(ZK.textMuted)
                    field("Document number", $documentNumber) { typed in
                        String(typed.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(24))
                    }
                    .keyboardType(.asciiCapable).textInputAutocapitalization(.characters)
                    dateField("Date of birth", $dateOfBirth)
                    dateField("Expiry date", $dateOfExpiry)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .scrollDismissesKeyboard(.interactively)
            actions(typedScan)
        }
        .padding(.horizontal, ZK.hPadding).padding(.top, 64).padding(.bottom, 24)
    }

    /// Up to eight typed digits as DD/MM/YYYY. A slash comes with the digit after it, so deleting one removes both.
    private static func dateWithSlashes(_ typed: String) -> String {
        typed.filter { $0.isASCII && $0.isNumber }.prefix(8).enumerated()
            .map { index, digit in index == 2 || index == 4 ? "/\(digit)" : "\(digit)" }.joined()
    }

    private func dateField(_ label: String, _ text: Binding<String>) -> some View {
        field(label, text, placeholder: "DD/MM/YYYY", keeping: Self.dateWithSlashes).keyboardType(.numberPad)
    }

    private func field(_ label: String, _ text: Binding<String>, placeholder: String = "",
                       keeping allowed: @escaping (String) -> String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(label).font(.system(size: 14, weight: .medium)).foregroundColor(ZK.textMuted)
            TextField(placeholder, text: text)
                .font(.system(size: 18)).foregroundColor(.white).tint(ZK.goldSolid)
                .autocorrectionDisabled()
                .padding(.horizontal, 16).frame(height: 52)
                .overlay(RoundedRectangle(cornerRadius: ZK.pillRadius).stroke(ZK.textMuted))
                .accessibilityLabel(label)
                .onChange(of: text.wrappedValue) { typed in
                    if allowed(typed) != typed { text.wrappedValue = allowed(typed) }
                }
        }
    }
}
