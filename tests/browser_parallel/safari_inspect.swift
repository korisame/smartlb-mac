import Foundation

// Read only the generated fixture's entry. Other download records may contain
// private URLs and are never emitted, stored, or submitted to the test daemon.
guard CommandLine.arguments.count == 3 else { exit(2) }
let plistURL = URL(fileURLWithPath: CommandLine.arguments[1])
let fixtureName = CommandLine.arguments[2]
let data = try Data(contentsOf: plistURL)
let plist = try PropertyListSerialization.propertyList(from: data, options: [], format: nil)
guard let root = plist as? [String: Any],
      let entries = root["DownloadHistory"] as? [[String: Any]] else {
    print("[]")
    exit(0)
}
let matches: [[String: Any]] = entries.compactMap { entry in
    guard let path = entry["DownloadEntryPath"] as? String, path.contains(fixtureName) else {
        return nil
    }
    let urls = [entry["DownloadEntryURL"] as? String].compactMap { $0 }
        .filter { $0.hasPrefix("http://127.0.0.1:") }
    return ["keys": entry.keys.sorted(), "localURLs": urls]
}
let json = try JSONSerialization.data(withJSONObject: matches, options: [.sortedKeys])
print(String(decoding: json, as: UTF8.self))
