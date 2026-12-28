import SwiftUI

// zkpassport request-screen design language: flat navy + gold-gradient-on-text.
// Values mirror src/components/AccessRequestView.tsx and friends.
extension Color {
    init(hex: UInt32) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: 1
        )
    }
}

enum ZK {
    // Backgrounds
    static let bgNavy       = Color(hex: 0x0D1742)
    static let cardSurface  = Color(hex: 0x212E6B)
    static let idCard       = Color(hex: 0x222E62)
    static let cardBacking  = Color(hex: 0x142262)
    static let cardBorder   = Color(hex: 0x2A3771)
    static let divider      = Color(hex: 0x27315C)
    static let purposeBox   = Color(hex: 0x202D6A)
    // Text
    static let textPrimary   = Color.white
    static let textNear      = Color(hex: 0xF0F2FC)
    static let textSecondary = Color(hex: 0xE7E7E7)
    static let textMuted     = Color(hex: 0xC7CDEA)
    // Accent
    static let gold = LinearGradient(
        colors: [Color(hex: 0xF2DCB0), Color(hex: 0xF6D38F)],
        startPoint: .top, endPoint: .bottom
    )
    static let goldSolid = Color(hex: 0xF6D38F)
    static let errorPink = Color(hex: 0xE6657E)
    static let pillBG    = Color.white.opacity(0.10)
    // Radii
    static let cardRadius: CGFloat = 12
    static let idCardRadius: CGFloat = 18
    static let pillRadius: CGFloat = 8
    // Spacing
    static let hPadding: CGFloat = 24
}

// Gold-gradient text, matching the app's MaskedView + LinearGradient helper.
struct GoldText: View {
    let text: String
    var size: CGFloat = 16
    var weight: Font.Weight = .semibold
    init(_ text: String, size: CGFloat = 16, weight: Font.Weight = .semibold) {
        self.text = text; self.size = size; self.weight = weight
    }
    var body: some View {
        Text(text)
            .font(.system(size: size, weight: weight))
            .foregroundStyle(ZK.gold)
    }
}
