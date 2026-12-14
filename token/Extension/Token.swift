import CryptoTokenKit
import Foundation

// A persistent CryptoTokenKit token with one signing key. The key itself lives in a remote KMS.
//
// This extension holds no credentials and never talks to the KMS. All it knows is a localhost port
// and a one-time nonce, both handed to it through the token configuration. Every signing request is
// forwarded to the signing helper listening on that port, which makes the actual KMS call.

struct Endpoint: Decodable {
    let port: Int
    let nonce: String
}

enum HelperError: Error { case unreachable, rejected(Int) }

/// Sends a digest to the helper and returns the signature. Blocks: CryptoTokenKit calls are synchronous.
func requestSignature(from endpoint: Endpoint, digest: Data) throws -> Data {
    guard let url = URL(string: "http://127.0.0.1:\(endpoint.port)/sign") else { throw HelperError.unreachable }
    var request = URLRequest(url: url, timeoutInterval: 60)
    request.httpMethod = "POST"
    request.setValue(endpoint.nonce, forHTTPHeaderField: "X-Nonce")
    request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
    request.httpBody = digest

    let done = DispatchSemaphore(value: 0)
    var result: Result<Data, Error> = .failure(HelperError.unreachable)
    let session = URLSession(configuration: .ephemeral)
    session.dataTask(with: request) { data, response, _ in
        if let http = response as? HTTPURLResponse {
            result = http.statusCode == 200 && data != nil ? .success(data!) : .failure(HelperError.rejected(http.statusCode))
        }
        done.signal()
    }.resume()
    done.wait()
    session.invalidateAndCancel()
    return try result.get()
}

final class TokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        guard let data = configuration.configurationData,
              let endpoint = try? JSONDecoder().decode(Endpoint.self, from: data) else {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.badParameter.rawValue)
        }
        return Token(driver: driver, instanceID: configuration.instanceID, endpoint: endpoint)
    }
}

final class Token: TKToken, TKTokenDelegate {
    let endpoint: Endpoint

    init(driver: TKTokenDriver, instanceID: String, endpoint: Endpoint) {
        self.endpoint = endpoint
        super.init(tokenDriver: driver, instanceID: instanceID)
        delegate = self
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        Session(token: self, endpoint: endpoint)
    }
}

final class Session: TKTokenSession, TKTokenSessionDelegate {
    let endpoint: Endpoint

    init(token: TKToken, endpoint: Endpoint) {
        self.endpoint = endpoint
        super.init(token: token)
        delegate = self
    }

    /// The single operation offered: an RSA PKCS#1 v1.5 signature over a SHA-256 digest that the
    /// caller has already computed. macOS asks for higher-level forms first and falls back to this.
    private func isSupported(_ operation: TKTokenOperation, _ algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA256)
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        isSupported(operation, algorithm)
    }

    func tokenSession(_ session: TKTokenSession, sign dataToSign: Data,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard isSupported(.signData, algorithm), dataToSign.count == 32 else {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.badParameter.rawValue)
        }
        do {
            return try requestSignature(from: endpoint, digest: dataToSign)
        } catch {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.communicationError.rawValue)
        }
    }
}
