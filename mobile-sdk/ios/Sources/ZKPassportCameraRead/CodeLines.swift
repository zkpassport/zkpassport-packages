import Foundation

// The two code lines at the foot of a passport's photo page, and when a second
// read of them may stand in for a misread first one. Used by SecondLook.swift.
// No Regula types here, so the rules can be tested on a Mac.
struct CodeLines: Equatable {
    /// What a printed detail on the page can vouch for.
    enum Detail: CaseIterable {
        case kind, issuer, name, number, birth, sex, expiry
        /// Compared with the print every time. Not every passport prints its
        /// kind or issuer as a code, so those two count when they were misread.
        static let always: [Detail] = [.name, .number, .birth, .sex, .expiry]
    }

    static let lineLength = 44
    let text: String
    private let marks: [Character]

    /// nil unless it is a passport's two whole lines in the characters they allow.
    init?(_ text: String) {
        let marks = Array(text)
        guard marks.count == 2 * Self.lineLength, marks[0] == "P",
              marks.allSatisfy({ Self.value($0) != nil }) else { return nil }
        self.text = text
        self.marks = marks
    }

    /// Every check digit is right.
    var isSound: Bool {
        let l = Array(marks[Self.lineLength...])
        // Unused optional data may carry "<" for its digit; read as 0 it still has to add up.
        return Self.adds(l[0..<9], to: l[9]) && Self.adds(l[13..<19], to: l[19]) && Self.adds(l[21..<27], to: l[27])
            && Self.adds(l[28..<42], to: l[42]) && Self.adds(l[0..<10] + l[13..<20] + l[21..<43], to: l[43])
    }

    /// The details in which this read differs from the first one, or nil if it
    /// differs anywhere the printed page cannot vouch for: the nationality or
    /// the optional data. A second look is for a misread character, never a
    /// way to bring other lines.
    func changes(from first: String) -> Set<Detail>? {
        let before = Array(first)
        guard before.count == marks.count else { return nil }
        var changed: Set<Detail> = []
        for i in marks.indices where marks[i] != before[i] {
            switch Self.place(i) {
            case .detail(let detail): changed.insert(detail)
            case .checkDigit: break
            case .other: return nil
            }
        }
        return changed
    }

    var kind: String { String(marks[0..<2]).filter { $0 != "<" } }
    var issuer: String { String(marks[2..<5]).filter { $0 != "<" } }
    var number: String { String(marks[44..<53]).filter { $0 != "<" } }
    /// As the lines carry them: two digits each for year, month and day.
    var birth: String { String(marks[57..<63]) }
    var expiry: String { String(marks[65..<71]) }
    var sex: String { String(marks[64]) }

    /// Whether a date as the scanner shows it is the `yymmdd` of the lines. `format` is the scanner's own mask for
    /// its dates, such as `dd/mm/yyyy` or `mm-dd-yy`: day, month and year in numbers, once each.
    static func shows(_ date: String, _ yymmdd: String, format: String) -> Bool {
        let digits = Array(yymmdd)
        guard digits.count == 6, digits.allSatisfy({ ("0"..."9").contains($0) }) else { return false }
        let order = format.lowercased().split { !"dmy".contains($0) }
        let shown = date.split { !("0"..."9").contains($0) }
        guard order.count == 3, shown.count == 3, order.allSatisfy({ Set($0).count == 1 }),
              Set(order.compactMap(\.first)) == ["d", "m", "y"] else { return false }
        var parts: [Character: Int] = [:]
        for (part, number) in zip(order, shown) {
            // The mask gives the width too: 08 is not taken for a year of four digits
            guard number.count == part.count, let value = Int(number), let letter = part.first else { return false }
            parts[letter] = letter == "y" ? value % 100 : value
        }
        let coded = stride(from: 0, to: 6, by: 2).compactMap { Int(String(digits[$0...$0 + 1])) }
        return coded.count == 3 && parts["y"] == coded[0] && parts["m"] == coded[1] && parts["d"] == coded[2]
    }

    /// Surname and given names, letters only.
    var names: (surname: String, given: String) {
        let whole = String(marks[5..<Self.lineLength])
        guard let gap = whole.range(of: "<<") else { return (whole.filter { $0 != "<" }, "") }
        return (whole[..<gap.lowerBound].filter { $0 != "<" }, whole[gap.upperBound...].filter { $0 != "<" })
    }

    private enum Place { case detail(Detail), checkDigit, other }

    private static func place(_ index: Int) -> Place {
        if index < lineLength { return .detail(index < 2 ? .kind : index < 5 ? .issuer : .name) }
        switch index - lineLength {
        case 0..<9: return .detail(.number)
        case 13..<19: return .detail(.birth)
        case 20: return .detail(.sex)
        case 21..<27: return .detail(.expiry)
        case 9, 19, 27, 42, 43: return .checkDigit
        default: return .other
        }
    }

    private static func adds(_ body: ArraySlice<Character>, to digit: Character) -> Bool {
        var sum = 0
        for (i, mark) in body.enumerated() { sum += (value(mark) ?? 0) * [7, 3, 1][i % 3] }
        guard digit == "<" || digit.isNumber else { return false }
        return value(digit) == sum % 10
    }

    private static func value(_ mark: Character) -> Int? {
        guard let a = mark.asciiValue else { return nil }
        switch a {
        case 0x3C: return 0
        case 0x30...0x39: return Int(a) - 0x30
        case 0x41...0x5A: return Int(a) - 0x41 + 10
        default: return nil
        }
    }
}

/// What the first scan read off the page itself, and what it found wrong.
struct ScannedPage {
    // As in ScanRules: below this a printed value is a misreading
    static let sureOfPrint = 95

    struct Print { let value: String, confidence: Int }
    /// One field the scanner marked wrong, that was not merely unreadable in print.
    struct Fault {
        /// nil for a field the lines and the five details do not explain
        let detail: CodeLines.Detail?
        /// Worked out from the lines: a check digit, the lines themselves
        var fromLines = false
        /// Something other than the lines was itself invalid
        var elsewhere = false
    }

    /// Per detail, its parts (a name has two), each with every printed read of it
    var printed: [CodeLines.Detail: [[Print]]]
    var faults: [Fault]
    /// The scanner failed the text as a whole
    var textFailed: Bool
    /// An issuer or nationality printed clearly but not found equal to the lines
    var originDisagrees: Bool

    /// Whether `second` is this page's own lines, read properly this time.
    /// `coded` is the scanner's reading of each detail from the second look,
    /// in the same form as the print (a date in the scanner's `dateFormat`).
    func accepts(_ second: CodeLines, coded: [CodeLines.Detail: [String]], dateFormat: String, insteadOf first: String) -> Bool {
        guard second.isSound, let changed = second.changes(from: first) else { return false }
        // The first read must have been at fault, or there is nothing a second one puts right
        guard !changed.isEmpty || CodeLines(first)?.isSound != true else { return false }
        guard !originDisagrees, !(textFailed && faults.isEmpty),
              faults.allSatisfy({ !$0.elsewhere && ($0.fromLines || $0.detail != nil) }) else { return false }
        // Not only what changed: the five details, so nothing rests on what the scanner compared the first time
        let compare = changed.union(faults.compactMap(\.detail)).union(CodeLines.Detail.always)
        return compare.allSatisfy { detail in
            guard let parts = printed[detail], let codedParts = coded[detail],
                  !parts.isEmpty, parts.count == codedParts.count else { return false }
            if detail == .kind, codedParts.map(Self.plain) != [second.kind] { return false }
            if detail == .issuer, codedParts.map(Self.plain) != [second.issuer] { return false }
            if detail == .number, codedParts.map(Self.plain) != [second.number] { return false }
            if detail == .name, codedParts.map(Self.plain) != [second.names.surname, second.names.given] { return false }
            // The scanner's own reading of the lines must be of these lines
            if detail == .birth, !(codedParts.count == 1 && CodeLines.shows(codedParts[0], second.birth, format: dateFormat)) { return false }
            if detail == .expiry, !(codedParts.count == 1 && CodeLines.shows(codedParts[0], second.expiry, format: dateFormat)) { return false }
            if detail == .sex, codedParts.map({ String(Self.plain($0).prefix(1)) }) != [second.sex] { return false }
            return zip(parts, codedParts).allSatisfy { prints, code in
                let code = Self.plain(code)
                return !code.isEmpty && prints.contains { $0.confidence >= Self.sureOfPrint }
                    && prints.allSatisfy { Self.plain($0.value) == code }
            }
        }
    }

    private static func plain(_ value: String) -> String { value.uppercased().filter { $0.isLetter || $0.isNumber } }
}
