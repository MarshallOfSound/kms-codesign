import CryptoTokenKit
import Foundation

// Registers and removes token configurations for the bundled extension.
//
//   kms-codesign-host install <port> <instance-id> <certificate.der>
//                                                       (nonce in KMS_CODESIGN_NONCE)
//   kms-codesign-host remove [<instance-id>]
//
// `install` publishes the certificate and a key reference to the keychain as a token identity.
// No key material is involved: the token's "key" is only a handle the extension forwards to the helper.

let classID = "dev.kmscodesign.host.token"

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("kms-codesign-host: \(message)\n".utf8))
    exit(1)
}

/// The extension can take a moment to appear after it is registered with the system.
func driverConfiguration() -> TKTokenDriver.Configuration {
    for _ in 0..<60 {
        if let driver = TKTokenDriver.Configuration.driverConfigurations[classID] { return driver }
        Thread.sleep(forTimeInterval: 0.5)
    }
    fail("the token extension is not registered with the system")
}

let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments.first {
case "install":
    guard arguments.count == 4, let port = Int(arguments[1]), (1...65535).contains(port) else {
        fail("usage: install <port> <instance-id> <certificate.der>")
    }
    guard let nonce = ProcessInfo.processInfo.environment["KMS_CODESIGN_NONCE"], !nonce.isEmpty else {
        fail("KMS_CODESIGN_NONCE is not set")
    }
    func load(_ path: String) -> SecCertificate {
        guard let der = FileManager.default.contents(atPath: path),
              let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            fail("could not read a DER certificate from \(path)")
        }
        return certificate
    }
    let certificate = load(arguments[3])
    guard let certificateItem = TKTokenKeychainCertificate(certificate: certificate, objectID: "certificate"),
          let keyItem = TKTokenKeychainKey(certificate: certificate, objectID: "key") else {
        fail("the certificate cannot be used as a signing identity")
    }
    keyItem.canSign = true
    keyItem.canDecrypt = false
    keyItem.canPerformKeyExchange = false
    keyItem.isSuitableForLogin = false
    // Signing needs no PIN or user presence: access is controlled by the KMS, not by this Mac.
    keyItem.constraints = [TKTokenOperation.signData.rawValue as NSNumber: true as NSNumber]

    let token = driverConfiguration().addTokenConfiguration(for: arguments[2])
    token.configurationData = try JSONSerialization.data(withJSONObject: ["port": port, "nonce": nonce])
    token.keychainItems = [certificateItem, keyItem]
    print("installed \(classID):\(token.instanceID)")

case "remove":
    let driver = driverConfiguration()
    let ids = arguments.count > 1 ? [arguments[1]] : Array(driver.tokenConfigurations.keys)
    for id in ids {
        driver.removeTokenConfiguration(for: id)
        print("removed \(classID):\(id)")
    }

default:
    fail("usage: install <port> <instance-id> <certificate.der> | remove [<instance-id>]")
}
