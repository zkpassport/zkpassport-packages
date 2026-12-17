import Foundation

@available(iOS 13, macOS 10.15, *)
public class DataGroup {
    public var datagroupType : DataGroupId = .Unknown

    /// Body contains the actual data
    public private(set) var body : [UInt8] = []

    /// Data contains the whole DataGroup data (as that is what the hash is calculated from
    public private(set) var data : [UInt8] = []

    var pos = 0

    required init( _ data : [UInt8] ) throws {
        self.data = data

        // Skip the first byte which is the header byte
        pos = 1
        let _ = try getNextLength()
        self.body = [UInt8](data[pos...])

        try parse(data)
    }

    func parse( _ data:[UInt8] ) throws {
    }

    func getNextTag() throws -> Int {
        var tag = 0

        // Fix for some passports that may have invalid data - ensure that we do have data!
        guard data.count > pos else {
            throw PassportReaderError.TagNotValid
        }

        if binToHex(data[pos]) & 0x0F == 0x0F {
            guard data.count > pos + 1 else {
                throw PassportReaderError.TagNotValid
            }
            tag = Int(binToHex(data[pos..<pos+2]))
            pos += 2
        } else {
            tag = Int(data[pos])
            pos += 1
        }
        return tag
    }

    func getNextLength() throws -> Int  {
        guard data.count > pos else {
            throw PassportReaderError.CannotDecodeASN1Length
        }
        let end = pos+4 < data.count ? pos+4 : data.count
        let (len, lenOffset) = try asn1Length([UInt8](data[pos..<end]))
        pos += lenOffset
        return len
    }

    func getNextValue() throws -> [UInt8] {
        let length = try getNextLength()
        guard length <= data.count - pos else {
            throw PassportReaderError.InvalidASN1Value
        }
        let value = [UInt8](data[pos ..< pos+length])
        pos += length
        return value
    }

    public func hash( _ hashalgorithm: String ) -> [UInt8]  {
        var ret : [UInt8] = []
        if hashalgorithm == "SHA1" {
            ret = calcSHA1Hash(self.data)
        } else if hashalgorithm == "SHA224" {
            ret = calcSHA224Hash(self.data)
        } else if hashalgorithm == "SHA256" {
            ret = calcSHA256Hash(self.data)
        } else if hashalgorithm == "SHA384" {
            ret = calcSHA384Hash(self.data)
        } else if hashalgorithm == "SHA512" {
            ret = calcSHA512Hash(self.data)
        }

        return ret
    }

}
