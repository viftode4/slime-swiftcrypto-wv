// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "wv",
    dependencies: [.package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0")],
    targets: [.executableTarget(name: "wv", dependencies: [.product(name: "Crypto", package: "swift-crypto"), .product(name: "_CryptoExtras", package: "swift-crypto")])]
)
