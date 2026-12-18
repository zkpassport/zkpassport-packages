// AUTO-GENERATED from assets/mock-data/*.json + passport.ts. Dev-only test IDs
// for the App Clip (skip MRZ+NFC, prove the live request against a known SOD).
// SODs only (~13KB); no DG2 photo - the clip's proofs never use it.
import Foundation

struct DevPassport: Identifiable {
    let id: String
    let displayName: String
    let sigType: String
    let mrz: String
    let firstName: String
    let lastName: String
    let nationality: String
    let gender: String
    let documentNumber: String
    let dateOfBirth: String
    let dateOfExpiry: String
    let issuingCountry: String
    let sodBase64: String

    /// EF.DG1 = tag 61 5B, MRZ object 5F1F 58, then the 88-char MRZ (matches passport.ts).
    var dg1: Data { Data([0x61, 0x5B, 0x5F, 0x1F, 0x58]) + Data(mrz.utf8) }
    var sod: Data { Data(base64Encoded: sodBase64) ?? Data() }
}

#if DEBUG
enum DevPassports {
    static let all: [DevPassport] = [
        DevPassport(
            id: "john", displayName: "John Smith", sigType: "RSA-2048 / SHA-256",
            mrz: "P<ZKRSMITH<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<ZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
            firstName: "John", lastName: "Smith", nationality: "ZKR",
            gender: "M", documentNumber: "ZP1111111",
            dateOfBirth: "951112", dateOfExpiry: "350101", issuingCountry: "ZKR",
            sodBase64: "MIIFqgYJKoZIhvcNAQcCoIIFmzCCBZcCAQMxDTALBglghkgBZQMEAgEwbgYGZ4EIAQEBoGQEYjBgAgEAMAsGCWCGSAFlAwQCATBOMCUCAQEEINwYjAVVVMdLC2MhUGDqpyWacq6GdVwFRVjlyf20LD48MCUCAQIEIAECAwQFBgcIAQIDBAUGBwgBAgMEBQYHCAECAwQFBgcIoIIDXjCCA1owggJCoAMCAQICAQIwDQYJKoZIhvcNAQELBQAwNDElMCMGA1UEAxMcWmVybyBLbm93bGVkZ2UgUmVwdWJsaWMgQ1NDQTELMAkGA1UEBhMCWkswHhcNMjUxMTExMTMyODQ1WhcNMzUxMTA5MTMyODQ1WjAzMSQwIgYDVQQDExtaZXJvIEtub3dsZWRnZSBSZXB1YmxpYyBEU0MxCzAJBgNVBAYTAlpLMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAySyCUs2T2nDwuVIIF6kZo8ePSGCTkAIG/qta2QkxTxPP2jPJIIKJlK2Oe2Dw5D38rLolJ77RE2fJeHIy1G7d8xKTXOURClZI+5vhlU+6qEO0nlAafN24KpHADgI6HFl3dbfgedBHnxVRCvmttlbyZepRK+IENhcvdvhTsYwT4K+zBtHkB569CoL3ItGEBOKcVJbxVT83qSafK1yMs1YTwfJQ1bgcNCiyEE9Xk1lEdbDnUVrW2+wVYxs6wnyicgUI8xaAsidQUIpxaghnJMSlQc10H9QAIMoVN7SupDPyjz7BoB9gqM0MQ3XUxpGQI7PkRwDr6HM0ClOK40XeioHR7QIDAQABo3gwdjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDApBgNVHQ4EIgQgXWwxgXVeeczMPR6UkIGLPoVhTEqW7jLBVcw+anpExyEwKwYDVR0jBCQwIoAgVAb5SxCtfn9vlu/RlDRXTHI1FT5VnX7t3vamnvum77AwDQYJKoZIhvcNAQELBQADggEBAMl6dcph7bRPmwo0Sr0NTJ42o8wTWB6HIaYirRPAs7CbyQPS/Zcfm2+kLqjr9jrmSiERqIb1IBl8Ptu7w2srsAw67vPZ34fcXpnmPxer4IHSastAQBTdDifhcT30vM2pXXiQGxRy6sHAFe6zQcDCBPGSQD2cTomWQeZp3dMVQ6ayDok4ai2xfLys+ajk4Rsa91fFYKCe6I3AXZFgRW0Xr66jMGxaecR69w/BUdAW8gZzW2paHJq1dLMwcfWayljzD+F10Xs4m9BMxCMIIHMyWNCAz8HsgX/Xap3mct1kn6/Xfm+4jUGW61HCbHxloRjmVvJs2LT+Ba2+UEFvb3ubLOkxggGvMIIBqwIBAYAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwCwYJYIZIAWUDBAIBoGYwFQYJKoZIhvcNAQkDMQgGBmeBCAEBATAcBgkqhkiG9w0BCQUxDxcNMjQwNTAxMDAwMDAwWjAvBgkqhkiG9w0BCQQxIgQgu8DTHKZxHupf4PRptOE1YqLrLMsY/Fb8bv7+Sm4LuVAwCwYJKoZIhvcNAQELBIIBACkYmhXznYljLDeEDjx5KBjfAc94+jKfMdJ3rn9zELoTMMiBcgIETufSnkVJqD63wbA9tqueWKAvh2DaEvrdh+HrHHrTR7FSJDf9XnsmUdsPiERkSq8AaPRoI0eRlHYSnsMVg/1aC+U3ZHgJA3FATh1CyJP7Fnf4AnywthAtqkWDZo/ueyhEZoV5gmeiJaWdg1yT9YP/AJlfqtjlfkSfs8oJXhur1263gzUuXfi3o7RkDsDene15kK26MVUmK/4bJ/k8sNkb8bQY1S+Fj60j65q4fgI+kbnIUjK9UX6VMKVrP9APRP4/s/EdWZiQEU3hzyTlue0kXkP9q4ix++qycSg="),
    ]
}
#endif
