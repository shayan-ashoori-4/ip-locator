// Test runner: compiled with VPN/*.swift by tests/run.sh. Exits 1 if any check failed.
import Foundation

var failures = 0
var checks = 0

func check(_ cond: Bool, _ name: String, file: String = #fileID, line: Int = #line) {
    checks += 1
    if !cond { failures += 1; print("FAIL \(name)  (\(file):\(line))") }
}

func checkEqual<T: Equatable>(_ a: T, _ b: T, _ name: String, file: String = #fileID, line: Int = #line) {
    checks += 1
    if a != b { failures += 1; print("FAIL \(name): \(a) != \(b)  (\(file):\(line))") }
}

// tests/run.sh passes a test build of the Keychain reader (test items, any caller), then the shipped one.
DKKeychain.reader = CommandLine.arguments[1]
let shippedKeychainReader = CommandLine.arguments[2]

let suites: [(String, () -> Void)] = [
    ("TOTP", runTOTPTests),
    ("OTPImport", runOTPImportTests),
    ("Keychain", runKeychainTests),
    ("ADFS", runADFSTests),
    ("OpenConnect", runOpenConnectTests),
    ("Helper", runHelperTests),
    ("VPNSetup", runVPNSetupTests),
    ("SignInFailure", runSignInFailureTests),
    ("Speed", runSpeedTests),
    ("VPNSupport", runVPNSupportTests),
    ("Reconnect", runReconnectTests),
    ("Guard", runGuardTests),
    ("RememberedAddresses", runRememberedAddressesTests),
    ("Migration", runMigrationTests),
    ("SecretStore", runSecretStoreTests),
    ("Rules", runRulesTests),
    ("LoginItem", runLoginItemTests),
]
for (name, run) in suites {
    let before = failures
    run()
    print("\(failures == before ? "ok  " : "FAIL") \(name)")
}
print("\(checks - failures)/\(checks) checks passed")
exit(failures == 0 ? 0 : 1)
