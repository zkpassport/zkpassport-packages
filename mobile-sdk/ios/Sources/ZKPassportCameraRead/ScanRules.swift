import DocumentReader
import Foundation
import ZKPassport

// Below this confidence, a printed value unlike the MRZ is a misreading, not a disagreement
private let minPrintedConfidence = 95

private let nameFields: [FieldType] = [.ft_Surname, .ft_Given_Names, .ft_Surname_And_Given_Names]

private let storedFields: [FieldType] = [
    .ft_Surname, .ft_Given_Names, .ft_Document_Number, .ft_Nationality_Code, .ft_Issuing_State_Code,
    .ft_Date_of_Birth, .ft_Date_of_Expiry, .ft_Sex, .ft_MRZ_Strings,
]

// The printed details that tie the MRZ to a passport's page, with the name the user sees for each
private let passportBindingFields: [(name: String, types: [FieldType])] = [
    ("name", nameFields),
    ("date of birth", [.ft_Date_of_Birth]),
    ("passport number", [.ft_Document_Number]),
]

// The page is a print, not a screen or a photocopy
private let requiredSecurityElements: [SecurityFeatureType] = [.livenessElectronicDevice, .livenessBlackAndWhiteCopyCheck]

// The checks that need the document tilted under the flash
private let dynamicSecurityElements: [SecurityFeatureType] = [
    .holoSimple, .holoVerifyStatic, .holoVerifyMultiStatic, .holoVerifyDinamic,
    .livenessOVI, .livenessMLI, .livenessDynaprint,
]

// The checks only a template that knows the document's security features can run
private let templateSecurityElements = dynamicSecurityElements

extension DocumentReaderResults {
    // Upper case, without line breaks; empty when Regula read no MRZ
    var joinedMRZ: String {
        (getTextFieldValueByType(fieldType: .ft_MRZ_Strings) ?? "").filter { !$0.isWhitespace }.uppercased()
    }

    // The face is matched against this portrait, so the screen and photocopy checks must pass on its page
    var portraitField: DocumentReaderGraphicField? {
        graphicResult.fields.first { $0.fieldType == .gf_Portrait }
    }

    // The ZKPassport app's rules for a scan. Empty when the document is accepted.
    func rejections(twoSided: Bool) -> [ScanRejection] {
        let mrz = joinedMRZ
        let optical = status.detailsOptical
        // Nothing recognised: whatever the checks say is about something other than the document
        if mrz.isEmpty, optical.docType == .error { return [.notFound] }

        var reasons: [ScanRejection] = []
        if mrz.isEmpty {
            reasons.append(.mrzMissing)
        } else if !isPassportOrCard(mrz) {
            reasons.append(.mrzFormat)
        }
        if optical.mrz != .ok { reasons.append(.mrzInvalid) }
        // A code that no country uses would pass a request that excludes nationalities
        if !mrz.isEmpty, !reasons.contains(.mrzFormat), !cameraReadNamesAcceptedCountries(mrz: mrz) {
            reasons.append(.issuerUnsupported)
        }
        if optical.docType == .error { reasons.append(.documentType) }

        let failing = textResult.fields.filter {
            $0.status == .error || $0.validityStatus == .error || $0.comparisonStatus == .error
        }
        // A printed value that came out blank or garbled is a read to retry, not zones that disagree
        let disagreeing = failing.filter { !$0.printedValueUnread }
        let textFailed = optical.text == .error && (!disagreeing.isEmpty || failing.isEmpty)
        if disagreeing.contains(where: { storedFields.contains($0.fieldType) }) || textFailed {
            reasons.append(.textInvalid)
        } else if !twoSided {
            let unconfirmed = passportBindingFields.filter { !isConfirmed($0.types) }.map(\.name)
            if !unconfirmed.isEmpty { reasons.append(.textUnread(fields: unconfirmed)) }
        }
        // Else a card's back, with the MRZ, could come from another card than the front with the portrait
        if twoSided, !mrz.isEmpty, !(isConfirmed([.ft_Date_of_Birth]) && isConfirmed(nameFields)) {
            reasons.append(.sidesMismatch)
        }
        if portraitField == nil { reasons.append(.portraitMissing) }
        // A covered page also fails Regula's image quality verdict: one cause, one text
        if isOccluded {
            reasons.append(.occluded)
        } else if optical.imageQA == .error {
            reasons.append(.imageQuality)
        }
        // Regula's verdict also weighs the printed date, and a misread one made a valid passport expired
        if !mrz.isEmpty, mrzExpired(mrz) ?? (optical.expiry == .error) { reasons.append(.expired) }
        if status.captureProcessIntegrity == .error { reasons.append(.deviceIntegrity) }
        if let reason = securityRejection(twoSided: twoSided), !reasons.contains(reason) { reasons.append(reason) }
        return reasons
    }

    // Names and results of the checks only, never the document's data: the SDK runs in other companies' apps
    func logRefusal(_ rejections: [ScanRejection]) {
        NSLog("%@", "Regula scan refused: \(rejections)")
        for check in authenticityResults?.checks ?? [] {
            let elements = (check.elements ?? []).map {
                "\($0.elementTypeName)=\($0.status.name) (\($0.elementDiagnoseName))"
            }
            NSLog("%@", "Regula security check \(check.typeName) page \(check.pageIndex): \(check.status.name) "
                + "[\(elements.joined(separator: ", "))]")
        }
        for group in imageQualityGroup ?? [] {
            let qualityChecks = group.imageQualityList.map {
                "\(ImageQualityCheckType(rawValue: $0.type as String).stringValue)=\($0.result.name)"
            }
            NSLog("%@", "Regula image quality page \(group.pageIndex): \(group.result.name) "
                + "[\(qualityChecks.joined(separator: ", "))]")
        }
    }

    // Regula compared a printed value of one of these fields with the MRZ and found them equal
    private func isConfirmed(_ types: [FieldType]) -> Bool {
        textResult.fields.contains { types.contains($0.fieldType) && $0.comparisonStatus == .ok }
    }

    // Glare is left to Regula's verdict: a reflection off the laminate is normal for a real passport
    private var isOccluded: Bool {
        (imageQualityGroup ?? []).flatMap(\.imageQualityList).contains {
            $0.type as String == ImageQualityCheckType.occlusion.rawValue && $0.result == .error
        }
    }

    // Read element by element: Regula's own security status counts a tilt check that ran out of time as failed
    private func securityRejection(twoSided: Bool) -> ScanRejection? {
        let checks = authenticityResults?.checks ?? []
        let elements = checks.flatMap { $0.elements ?? [] }
        let timedOut = { (element: AuthenticityElement) in element.elementDiagnose == .finishedByTimeout }
        let failed = elements.filter { $0.status == .error && !timedOut($0) }
        if failed.contains(where: { $0.elementDiagnose == .docLivenessVirtualCameraDetected }) {
            return .deviceIntegrity
        }
        // Flickering lights band the picture like a copied page does, so the user is asked to change the light
        if !failed.isEmpty, failed.allSatisfy({ $0.elementDiagnose == .documentNotLive }) { return .documentNotLive }
        if !failed.isEmpty { return .authenticityFailed }

        let portraitPage = portraitField?.pageIndex ?? 0
        let onPortraitPage = checks.filter { $0.pageIndex == portraitPage }.flatMap { $0.elements ?? [] }
        let requiredPassed = requiredSecurityElements.allSatisfy { type in
            onPortraitPage.contains { $0.elementType == type && $0.status == .ok }
        }
        if !requiredPassed { return .authenticityFailed }
        // Regula does not always run these on a card's other side. Where it did, they must have passed.
        let unfinishedOnOtherSide = checks.filter { $0.pageIndex != portraitPage }.flatMap { $0.elements ?? [] }
            .contains { requiredSecurityElements.contains($0.elementType) && $0.status != .ok }
        if unfinishedOnOtherSide { return .authenticityTimeout }

        // One tilt check that passed is proof enough that the printed features move with the light
        let dynamic = elements.filter { dynamicSecurityElements.contains($0.elementType) }
        if !dynamic.isEmpty, !dynamic.contains(where: { $0.status == .ok }) {
            return dynamic.contains(where: timedOut) ? .authenticityTimeout : .authenticityFailed
        }
        if !twoSided { return nil }
        // A card that only passed the checks any page gets is not taken
        let patternPassed = checks.contains { $0.type == .imagePattern && $0.status == .ok }
        let specific = elements.filter { templateSecurityElements.contains($0.elementType) }
        if patternPassed || specific.contains(where: { $0.status == .ok }) { return nil }
        return specific.contains(where: timedOut) ? .authenticityTimeout : .authenticityUnchecked
    }
}

private extension CheckResult {
    var name: String {
        switch self {
        case .ok: "ok"
        case .error: "error"
        default: "not done"
        }
    }
}

private extension DocumentReaderTextField {
    // The field failed only because its printed value was misread, while every other source is valid
    var printedValueUnread: Bool {
        let printed = values.filter { $0.sourceType == .visualOCRExtended }
        let misread = !printed.isEmpty && printed.allSatisfy {
            let value = $0.value.trimmingCharacters(in: .whitespacesAndNewlines)
            return value.isEmpty || value.contains("?") || $0.probability < minPrintedConfidence
        }
        return misread && validityList.allSatisfy { $0.sourceType == .visualOCRExtended || $0.status != .error }
    }
}

private let passportMRZLength = 2 * 44
private let cardMRZLength = 3 * 30

// A passport's MRZ starts with "P", a card's with "I", "A" or "C"
private func isPassportOrCard(_ mrz: String) -> Bool {
    switch mrz.count {
    case passportMRZLength: mrz.hasPrefix("P")
    case cardMRZLength: ["I", "A", "C"].contains(mrz.prefix(1))
    default: false
    }
}

// The MRZ's checksum covers its date of expiry. nil when the date can't be read there.
private func mrzExpired(_ mrz: String) -> Bool? {
    let dateStart: Int
    switch mrz.count {
    case passportMRZLength: dateStart = 44 + 21
    case cardMRZLength: dateStart = 30 + 8
    default: return nil
    }
    let date = mrz.dropFirst(dateStart).prefix(6)
    guard date.allSatisfy({ $0.isASCII && $0.isNumber }), let yymmdd = Int(date) else { return nil }
    let year = yymmdd / 10_000
    var utc = Calendar(identifier: .gregorian)
    utc.timeZone = .gmt
    let expiry = DateComponents(year: (year < 70 ? 2000 : 1900) + year, month: yymmdd / 100 % 100, day: yymmdd % 100)
    guard let expiryDate = utc.date(from: expiry) else { return nil }
    return expiryDate < utc.startOfDay(for: .now)
}
