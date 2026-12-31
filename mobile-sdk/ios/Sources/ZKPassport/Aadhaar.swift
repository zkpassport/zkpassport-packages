import UIKit

extension AadhaarQr {
    /// The photo is a bare JPEG 2000 codestream. Where the system decoder refuses that, it
    /// takes the same codestream cut at its end marker or wrapped in a JP2 file.
    private var decodedPhoto: UIImage? {
        if let image = UIImage(data: photo) { return image }
        var codestream = photo
        if let end = photo.range(of: Data([0xff, 0xd9]), options: .backwards) {
            codestream = photo.prefix(upTo: end.upperBound)
            if let image = UIImage(data: codestream) { return image }
        }
        // The image header of the JP2 file repeats the size marker: SOC, SIZ, then the grid
        // and its offset (4 bytes each from byte 8), and the component count at byte 40
        let bytes = [UInt8](codestream)
        guard bytes.count > 42, bytes.starts(with: [0xff, 0x4f, 0xff, 0x51]) else { return nil }
        func word(_ at: Int) -> UInt32 { bytes[at..<at + 4].reduce(0) { $0 << 8 | UInt32($1) } }
        func box(_ type: String, _ body: [UInt8]) -> [UInt8] {
            let length = UInt32(body.count + 8)
            return [UInt8(length >> 24), UInt8(length >> 16 & 0xff), UInt8(length >> 8 & 0xff), UInt8(length & 0xff)]
                + Array(type.utf8) + body
        }
        func be(_ value: UInt32) -> [UInt8] {
            [UInt8(value >> 24), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)]
        }
        let components = bytes[41]
        // Wrapping subtraction: a broken size marker gives a file the decoder refuses, not a crash
        let header = box("ihdr", be(word(12) &- word(20)) + be(word(8) &- word(16)) + [0, components, bytes[42], 7, 0, 0])
            + box("colr", [1, 0, 0] + be(components == 1 ? 17 : 16))
        let file = box("jP  ", [0x0d, 0x0a, 0x87, 0x0a]) + box("ftyp", Array("jp2 ".utf8) + be(0) + Array("jp2 ".utf8))
            + box("jp2h", header) + box("jp2c", bytes)
        return UIImage(data: Data(file))
    }

    /// The face fills the small photo, which the face detector cannot read, so the photo is
    /// enlarged on a white margin as in the full app.
    var faceImage: Data? {
        guard let image = decodedPhoto else { return nil }
        let side: CGFloat = 480
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        return UIGraphicsImageRenderer(size: CGSize(width: side, height: side), format: format)
            .jpegData(withCompressionQuality: 0.95) { context in
                UIColor.white.setFill()
                context.fill(CGRect(x: 0, y: 0, width: side, height: side))
                let scale = side / 2 / max(image.size.width, image.size.height)
                let size = CGSize(width: image.size.width * scale, height: image.size.height * scale)
                image.draw(in: CGRect(x: (side - size.width) / 2, y: (side - size.height) / 2,
                                      width: size.width, height: size.height))
            }
    }
}
