import SwiftUI

// Gold "Slide to verify" track with a navy circular thumb - mirrors AccessRequestActions.tsx.
struct SlideToConfirm: View {
    var label: String = "Slide to verify"
    var onConfirm: () -> Void

    @State private var dragX: CGFloat = 0
    @State private var confirmed = false
    private let thumb: CGFloat = 48
    private let height: CGFloat = 60

    var body: some View {
        GeometryReader { geo in
            let maxX = geo.size.width - thumb - 6
            ZStack(alignment: .leading) {
                Capsule().fill(ZK.gold)

                Text(confirmed ? "Verifying…" : label)
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundColor(Color(hex: 0x0D1741))
                    .frame(maxWidth: .infinity)
                    .opacity(confirmed ? 0.6 : 1 - Double(dragX / max(maxX, 1)))

                Circle()
                    .fill(Color(hex: 0x0D1741))
                    .frame(width: thumb, height: thumb)
                    .overlay(
                        Image(systemName: confirmed ? "checkmark" : "arrow.right")
                            .font(.system(size: 18, weight: .bold))
                            .foregroundColor(ZK.goldSolid)
                    )
                    .padding(3)
                    .offset(x: dragX)
                    .gesture(
                        DragGesture()
                            .onChanged { v in
                                guard !confirmed else { return }
                                dragX = min(max(0, v.translation.width), maxX)
                            }
                            .onEnded { _ in
                                guard !confirmed else { return }
                                if dragX > maxX * 0.85 {
                                    withAnimation(.spring()) { dragX = maxX; confirmed = true }
                                    let gen = UINotificationFeedbackGenerator()
                                    gen.notificationOccurred(.success)
                                    onConfirm()
                                } else {
                                    withAnimation(.spring()) { dragX = 0 }
                                }
                            }
                    )
            }
        }
        .frame(height: height)
    }
}
