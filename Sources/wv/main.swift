import Foundation
import Crypto

func hex(_ s: String) -> Data {
    var d = Data(); var i = s.startIndex
    while i < s.endIndex { let j = s.index(i, offsetBy: 2); d.append(UInt8(s[i..<j], radix: 16)!); i = j }
    return d
}
func load(_ dir: String, _ name: String) -> [[String: Any]]? {
    guard let data = FileManager.default.contents(atPath: dir + "/" + name),
          let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let g = j["testGroups"] as? [[String: Any]] else { return nil }
    return g
}
var bad = 0, total = 0
func check(_ file: String, _ t: [String: Any], accepted: Bool, matches: Bool = true) {
    total += 1
    let r = t["result"] as! String
    let tc = t["tcId"] as! Int
    let comment = (t["comment"] as? String) ?? ""
    if (r == "valid" && !(accepted && matches)) || (r == "invalid" && accepted) {
        bad += 1
        print("MISMATCH \(file) tcId=\(tc) result=\(r) accepted=\(accepted) matches=\(matches) comment=\(comment) flags=\(t["flags"] ?? "")")
    }
}
let dir = CommandLine.arguments[1]

func run(_ file: String, _ body: (_ group: [String: Any], _ t: [String: Any]) -> (Bool, Bool)) {
    guard let groups = load(dir, file) else { print("SKIP \(file)"); return }
    let before = total, b0 = bad
    for g in groups { for t in (g["tests"] as! [[String: Any]]) {
        let (a, m) = body(g, t); check(file, t, accepted: a, matches: m)
    } }
    print("DONE \(file) tests=\(total - before) mismatches=\(bad - b0)")
}

run("aes_gcm_test.json") { g, t in
    let key = SymmetricKey(data: hex(t["key"] as! String))
    let ct = hex(t["ct"] as! String), tag = hex(t["tag"] as! String)
    do {
        let n = try AES.GCM.Nonce(data: hex(t["iv"] as! String))
        let box = try AES.GCM.SealedBox(nonce: n, ciphertext: ct, tag: tag)
        let pt = try AES.GCM.open(box, using: key, authenticating: hex(t["aad"] as! String))
        return (true, pt == hex(t["msg"] as! String))
    } catch { return (false, true) }
}
run("chacha20_poly1305_test.json") { g, t in
    let key = SymmetricKey(data: hex(t["key"] as! String))
    do {
        let n = try ChaChaPoly.Nonce(data: hex(t["iv"] as! String))
        let box = try ChaChaPoly.SealedBox(nonce: n, ciphertext: hex(t["ct"] as! String), tag: hex(t["tag"] as! String))
        let pt = try ChaChaPoly.open(box, using: key, authenticating: hex(t["aad"] as! String))
        return (true, pt == hex(t["msg"] as! String))
    } catch { return (false, true) }
}
run("ed25519_test.json") { g, t in
    let pk = hex(((g["publicKey"] as! [String: Any])["pk"]) as! String)
    guard let k = try? Curve25519.Signing.PublicKey(rawRepresentation: pk) else { return (false, true) }
    return (k.isValidSignature(hex(t["sig"] as! String), for: hex(t["msg"] as! String)), true)
}
run("x25519_test.json") { g, t in
    guard let sk = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex(t["private"] as! String)),
          let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: hex(t["public"] as! String)),
          let ss = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return (false, true) }
    return (true, ss.withUnsafeBytes { Data($0) } == hex(t["shared"] as! String))
}
run("hkdf_sha256_test.json") { g, t in
    let ikm = SymmetricKey(data: hex(t["ikm"] as! String))
    let size = t["size"] as! Int
    if size > 255 * 32 { return (false, true) }
    let okm = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: hex(t["salt"] as! String), info: hex(t["info"] as! String), outputByteCount: size)
    return (true, okm.withUnsafeBytes { Data($0) } == hex(t["okm"] as! String))
}

func ecdsa<K>(_ file: String, _ mk: @escaping (Data) throws -> K, _ ver: @escaping (K, Data, Data, Bool) -> Bool, p1363: Bool) {
    run(file) { g, t in
        let ku = hex(((g["key"] as! [String: Any])["uncompressed"]) as! String)
        guard let k = try? mk(ku) else { return (false, true) }
        return (ver(k, hex(t["sig"] as! String), hex(t["msg"] as! String), p1363), true)
    }
}
func v256(_ k: P256.Signing.PublicKey, _ s: Data, _ m: Data, _ raw: Bool) -> Bool {
    guard let sig = raw ? try? P256.Signing.ECDSASignature(rawRepresentation: s) : try? P256.Signing.ECDSASignature(derRepresentation: s) else { return false }
    return k.isValidSignature(sig, for: m)
}
func v384(_ k: P384.Signing.PublicKey, _ s: Data, _ m: Data, _ raw: Bool) -> Bool {
    guard let sig = raw ? try? P384.Signing.ECDSASignature(rawRepresentation: s) : try? P384.Signing.ECDSASignature(derRepresentation: s) else { return false }
    return k.isValidSignature(sig, for: m)
}
func v521(_ k: P521.Signing.PublicKey, _ s: Data, _ m: Data, _ raw: Bool) -> Bool {
    guard let sig = raw ? try? P521.Signing.ECDSASignature(rawRepresentation: s) : try? P521.Signing.ECDSASignature(derRepresentation: s) else { return false }
    return k.isValidSignature(sig, for: m)
}
let mk256 = { (d: Data) throws -> P256.Signing.PublicKey in try P256.Signing.PublicKey(x963Representation: d) }
let mk384 = { (d: Data) throws -> P384.Signing.PublicKey in try P384.Signing.PublicKey(x963Representation: d) }
let mk521 = { (d: Data) throws -> P521.Signing.PublicKey in try P521.Signing.PublicKey(x963Representation: d) }
ecdsa("ecdsa_secp256r1_sha256_test.json", mk256, v256, p1363: false)
ecdsa("ecdsa_secp256r1_sha256_p1363_test.json", mk256, v256, p1363: true)
ecdsa("ecdsa_secp384r1_sha384_test.json", mk384, v384, p1363: false)
ecdsa("ecdsa_secp384r1_sha384_p1363_test.json", mk384, v384, p1363: true)
ecdsa("ecdsa_secp521r1_sha512_test.json", mk521, v521, p1363: false)
ecdsa("ecdsa_secp521r1_sha512_p1363_test.json", mk521, v521, p1363: true)

// ECDH with DER public keys and raw private ints
func pad(_ d: Data, _ n: Int) -> Data? {
    var d = d; while d.count > n && d.first == 0 { d.removeFirst() }
    if d.count > n { return nil }
    return Data(repeating: 0, count: n - d.count) + d
}
run("ecdh_secp256r1_test.json") { g, t in
    guard let p = pad(hex(t["private"] as! String), 32),
          let sk = try? P256.KeyAgreement.PrivateKey(rawRepresentation: p),
          let pk = try? P256.KeyAgreement.PublicKey(derRepresentation: hex(t["public"] as! String)),
          let ss = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return (false, true) }
    return (true, ss.withUnsafeBytes { Data($0) } == hex(t["shared"] as! String))
}
run("ecdh_secp384r1_test.json") { g, t in
    guard let p = pad(hex(t["private"] as! String), 48),
          let sk = try? P384.KeyAgreement.PrivateKey(rawRepresentation: p),
          let pk = try? P384.KeyAgreement.PublicKey(derRepresentation: hex(t["public"] as! String)),
          let ss = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return (false, true) }
    return (true, ss.withUnsafeBytes { Data($0) } == hex(t["shared"] as! String))
}
run("ecdh_secp521r1_test.json") { g, t in
    guard let p = pad(hex(t["private"] as! String), 66),
          let sk = try? P521.KeyAgreement.PrivateKey(rawRepresentation: p),
          let pk = try? P521.KeyAgreement.PublicKey(derRepresentation: hex(t["public"] as! String)),
          let ss = try? sk.sharedSecretFromKeyAgreement(with: pk) else { return (false, true) }
    return (true, ss.withUnsafeBytes { Data($0) } == hex(t["shared"] as! String))
}
print("TOTAL tests=\(total) mismatches=\(bad)")
