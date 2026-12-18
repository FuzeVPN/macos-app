// SPDX-License-Identifier: MPL-2.0
//
// Typed access to values decoded by FlutterStandardMethodCodec. The codec
// hands booleans, integers and doubles over as NSNumber, so a plain `as? Int`
// would also accept `true` or `1.0`; the Windows runner distinguishes them
// (std::get_if<bool>, <int32_t>, <int64_t>), and so do these helpers.

import FlutterMacOS
import Foundation

enum StandardValue {
    static func isNull(_ value: Any?) -> Bool {
        value == nil || value is NSNull
    }

    static func bool(_ value: Any?) -> Bool? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
        return number.boolValue
    }

    /// An int32 or int64 (never a boolean or a double).
    static func integer(_ value: Any?) -> Int64? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID(),
              !CFNumberIsFloatType(number as CFNumber) else { return nil }
        return number.int64Value
    }

    static func string(_ value: Any?) -> String? {
        value as? String
    }

    /// A Uint8List.
    static func bytes(_ value: Any?) -> Data? {
        guard let typed = value as? FlutterStandardTypedData, typed.type == .uInt8 else { return nil }
        return typed.data
    }
}
