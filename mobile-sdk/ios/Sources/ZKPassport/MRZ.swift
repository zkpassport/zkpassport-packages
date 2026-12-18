import SwiftUI

extension ZKPassport {
    /// Camera view that reads the two lines at the bottom of a passport's photo page.
    public struct MRZScannerView: View {
        let onScan: (MrzScan) -> Void

        public init(onScan: @escaping (MrzScan) -> Void) {
            self.onScan = onScan
        }

        public var body: some View {
            MRZCameraView(onResult: onScan)
                .ignoresSafeArea()
        }
    }
}
