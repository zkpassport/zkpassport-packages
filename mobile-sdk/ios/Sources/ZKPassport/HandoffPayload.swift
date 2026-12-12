import Foundation

// The details of a saved ID, in the format the App Clip saves them.
public struct HandoffPayload: Codable {
    public var requestJSON: String            // the verification request from the invocation URL
    public var mrzKey: String                 // BAC/PACE key (not the raw MRZ)
    public var firstName: String
    public var lastName: String
    public var nationality: String
    public var documentNumber: String
    public var dateOfBirth: String
    public var dateOfExpiry: String
    public var documentType: String
    public var passiveAuthPassed: Bool        // did the clip's integrity check pass
    public var dataGroupsRead: [String]
    public var capturedAt: Date
    // Optional so older persisted payloads still decode; used by the local
    // eligibility check for gender / issuing-country conditions.
    public var gender: String?
    public var issuingCountry: String?

    public init(requestJSON: String, mrzKey: String, firstName: String, lastName: String,
                nationality: String, documentNumber: String, dateOfBirth: String,
                dateOfExpiry: String, documentType: String, passiveAuthPassed: Bool,
                dataGroupsRead: [String], capturedAt: Date,
                gender: String? = nil, issuingCountry: String? = nil) {
        self.requestJSON = requestJSON
        self.mrzKey = mrzKey
        self.firstName = firstName
        self.lastName = lastName
        self.nationality = nationality
        self.documentNumber = documentNumber
        self.dateOfBirth = dateOfBirth
        self.dateOfExpiry = dateOfExpiry
        self.documentType = documentType
        self.passiveAuthPassed = passiveAuthPassed
        self.dataGroupsRead = dataGroupsRead
        self.capturedAt = capturedAt
        self.gender = gender
        self.issuingCountry = issuingCountry
    }
}
