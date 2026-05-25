//! Integration test for `mcp-manifest-full-exported-list`.
//!
//! Validates that `mcp__droidsaw__manifest` output includes an
//! `exported_components` array with one entry per exported component,
//! each carrying `name`, `kind`, `permission`, `intent_filters`, and
//! `exported_reason`.
//!
//! Acceptance gates exercised:
//! 1. `exported_components` array present with correct length.
//! 2. Activity with intent-filter `scheme="myapp"` → `exported_reason="implicit"`,
//!    `intent_filters[0].data_schemes=["myapp"]`.
//! 3. Activity with `android:exported="true"` + permission → `exported_reason="explicit"`,
//!    `permission` field populated.
//! 4. `exported_count` == `len(exported_components)`.
//! 5. Empty-component case: `exported_components` is an empty array.

#![allow(
    clippy::cast_possible_truncation,
    reason = "PROOF: test harness uses small bounded values (literal sizes, fixture-driven indices); usize↔u32/u64 conversions are lossless on every supported target for these inputs."
)]

use std::io::Write;

use droidsaw::commands::manifest_with_config;
use droidsaw::context::CrossLayerContext;
use droidsaw_apk::ParseConfig;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

// ── AXML builder ──────────────────────────────────────────────────────────

/// Namespace URI for Android attributes (used as namespace index 0).
const NS_ANDROID: &str = "http://schemas.android.com/apk/res/android";

/// Attribute value types used in AXML.
const TYPE_STRING: u8 = 0x03;
const TYPE_BOOLEAN: u8 = 0x12;

/// Helper: write a little-endian u32 into a Vec<u8>.
fn pu32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Helper: write a little-endian u16 into a Vec<u8>.
fn pu16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// Encode a string into the UTF-8 AXML string-pool format:
/// `len_u8 len_u8 bytes NUL` (length appears twice — AXML quirk).
#[allow(clippy::cast_possible_truncation)]
fn encode_pool_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let len = b.len();
    let mut out = Vec::with_capacity(len + 3);
    out.push(len as u8);
    out.push(len as u8);
    out.extend_from_slice(b);
    out.push(0); // NUL terminator
    out
}

/// Build a STRING_POOL chunk for the given strings.
///
/// Returns `(chunk_bytes, namespace_idx, map)` where `namespace_idx`
/// is the pool index of `NS_ANDROID` and `map` maps each string to its
/// index. The chunk is self-contained (header + offsets + body).
#[allow(clippy::cast_possible_truncation)]
fn build_string_pool(strings: &[&str]) -> Vec<u8> {
    // Encode all strings.
    let mut encoded: Vec<Vec<u8>> = strings.iter().map(|s| encode_pool_string(s)).collect();
    // Pad the body so the whole pool is 4-byte aligned.
    let raw_len: usize = encoded.iter().map(|e| e.len()).sum();
    let pad = (4 - (raw_len % 4)) % 4;
    if pad > 0 && let Some(last) = encoded.last_mut() {
        for _ in 0..pad {
            last.push(0);
        }
    }

    // Build offset table.
    let mut offsets: Vec<u32> = Vec::with_capacity(strings.len());
    let mut cursor: u32 = 0;
    for e in &encoded {
        offsets.push(cursor);
        cursor += e.len() as u32;
    }

    let header_size: u16 = 28; // STRING_POOL header is always 28 bytes
    let offset_table_bytes: u32 = (offsets.len() as u32) * 4;
    let strings_start: u32 = u32::from(header_size) + offset_table_bytes;
    let body_len: u32 = encoded.iter().map(|e| e.len() as u32).sum();
    let chunk_size: u32 = strings_start + body_len;

    let mut out = Vec::new();
    pu16(&mut out, 0x0001); // chunk_type STRING_POOL
    pu16(&mut out, header_size);
    pu32(&mut out, chunk_size);
    pu32(&mut out, strings.len() as u32); // string_count
    pu32(&mut out, 0); // style_count
    pu32(&mut out, 1 << 8); // flags = UTF-8
    pu32(&mut out, strings_start); // strings_start
    pu32(&mut out, 0); // styles_start
    for o in &offsets {
        pu32(&mut out, *o);
    }
    for e in &encoded {
        out.extend_from_slice(e);
    }
    out
}

/// Emit a START_ELEMENT chunk.
///
/// `attrs` is a slice of `(ns_idx, name_idx, raw_value_idx, type_byte,
/// data)` where `data` is the u32 raw data field (string index for
/// TYPE_STRING, 0xFFFF_FFFF for -1, 0/1 for booleans).
#[allow(clippy::cast_possible_truncation)]
fn start_element(
    name_idx: u32,
    attrs: &[(u32, u32, u32, u8, u32)],
) -> Vec<u8> {
    // chunk_size = header (36 bytes) + attrs * 20 bytes
    let attr_count = attrs.len() as u16;
    let chunk_size: u32 = 36 + 20 * u32::from(attr_count);

    let mut out = Vec::new();
    pu16(&mut out, 0x0102); // START_ELEMENT
    pu16(&mut out, 16); // header_size
    pu32(&mut out, chunk_size);
    pu32(&mut out, 0); // line_number
    pu32(&mut out, 0xFFFF_FFFF); // comment
    pu32(&mut out, 0xFFFF_FFFF); // namespace = -1 (none)
    pu32(&mut out, name_idx);
    pu16(&mut out, 0x0014); // attribute_start = 20
    pu16(&mut out, 0x0014); // attribute_size = 20
    pu16(&mut out, attr_count);
    pu16(&mut out, 0); // id_attribute = 0
    pu16(&mut out, 0); // class_attribute = 0
    pu16(&mut out, 0); // style_attribute = 0

    for &(ns, name, raw_val, ty, data) in attrs {
        pu32(&mut out, ns);
        pu32(&mut out, name);
        pu32(&mut out, raw_val);
        pu16(&mut out, 8); // size
        out.push(0); // res0
        out.push(ty);
        pu32(&mut out, data);
    }
    out
}

/// Emit an END_ELEMENT chunk.
fn end_element(name_idx: u32) -> Vec<u8> {
    let mut out = Vec::new();
    pu16(&mut out, 0x0103); // END_ELEMENT
    pu16(&mut out, 16); // header_size
    pu32(&mut out, 24); // chunk_size
    pu32(&mut out, 0); // line_number
    pu32(&mut out, 0xFFFF_FFFF); // comment
    pu32(&mut out, 0xFFFF_FFFF); // namespace
    pu32(&mut out, name_idx);
    out
}

/// Build a synthetic AXML manifest with two exported activities:
///
/// Activity A (`com.example.DeepLinkActivity`):
/// - No explicit `exported` attribute; has an `<intent-filter>` with
///   `<action android:name="android.intent.action.VIEW"/>` and
///   `<data android:scheme="myapp"/>`. With `targetSdkVersion=30`
///   (< 31) this makes it implicitly exported.
///
/// Activity B (`com.example.PermActivity`):
/// - `android:exported="true"` + `android:permission="com.example.PERM"`.
/// - No intent-filter.
///
/// The manifest has `targetSdkVersion=30` so SDK-28 implicit-export
/// rule fires for activity A.
#[allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]
fn build_axml_two_activities() -> Vec<u8> {
    // ── String pool ──────────────────────────────────────────────────────
    // All strings must be declared here; referenced by index throughout.
    let pool_strings: &[&str] = &[
        // 0 — android namespace URI
        NS_ANDROID,
        // 1 — "manifest"
        "manifest",
        // 2 — "package"
        "package",
        // 3 — package value
        "com.example.test",
        // 4 — "uses-sdk"
        "uses-sdk",
        // 5 — "targetSdkVersion"
        "targetSdkVersion",
        // 6 — "30" (targetSdkVersion value)
        "30",
        // 7 — "application"
        "application",
        // 8 — "activity"
        "activity",
        // 9 — "name"
        "name",
        // 10 — activity A name
        "com.example.DeepLinkActivity",
        // 11 — "exported"
        "exported",
        // 12 — "permission"
        "permission",
        // 13 — activity B name
        "com.example.PermActivity",
        // 14 — permission value
        "com.example.PERM",
        // 15 — "intent-filter"
        "intent-filter",
        // 16 — "action"
        "action",
        // 17 — action value
        "android.intent.action.VIEW",
        // 18 — "data"
        "data",
        // 19 — "scheme"
        "scheme",
        // 20 — scheme value
        "myapp",
        // 21 — "category"
        "category",
    ];

    // Index constants for readability.
    let i_ns: u32 = 0;
    let i_manifest: u32 = 1;
    let i_package_attr: u32 = 2;
    let i_pkg_val: u32 = 3;
    let i_uses_sdk: u32 = 4;
    let i_target_sdk_attr: u32 = 5;
    let i_sdk30_val: u32 = 6;
    let i_application: u32 = 7;
    let i_activity: u32 = 8;
    let i_name_attr: u32 = 9;
    let i_act_a_name: u32 = 10;
    let i_exported_attr: u32 = 11;
    let i_permission_attr: u32 = 12;
    let i_act_b_name: u32 = 13;
    let i_perm_val: u32 = 14;
    let i_intent_filter: u32 = 15;
    let i_action: u32 = 16;
    let i_action_val: u32 = 17;
    let i_data: u32 = 18;
    let i_scheme_attr: u32 = 19;
    let i_scheme_val: u32 = 20;

    // Unused intentionally; define to keep index alignment visible.
    let _ = i_ns;
    let _ = 21_u32; // category index unused in attrs

    let pool_chunk = build_string_pool(pool_strings);

    // ── Element chunks ────────────────────────────────────────────────────
    let mut body: Vec<u8> = Vec::new();

    // <manifest package="com.example.test">
    body.extend_from_slice(&start_element(
        i_manifest,
        &[(
            0xFFFF_FFFF,
            i_package_attr,
            i_pkg_val,
            TYPE_STRING,
            i_pkg_val,
        )],
    ));

    // <uses-sdk android:targetSdkVersion="30"/>
    body.extend_from_slice(&start_element(
        i_uses_sdk,
        &[(i_ns, i_target_sdk_attr, i_sdk30_val, TYPE_STRING, i_sdk30_val)],
    ));
    body.extend_from_slice(&end_element(i_uses_sdk));

    // <application>
    body.extend_from_slice(&start_element(i_application, &[]));

    //   <activity android:name="com.example.DeepLinkActivity">
    //     (no android:exported attribute — implicitly exported via intent-filter + SDK 30)
    body.extend_from_slice(&start_element(
        i_activity,
        &[(i_ns, i_name_attr, i_act_a_name, TYPE_STRING, i_act_a_name)],
    ));

    //     <intent-filter>
    body.extend_from_slice(&start_element(i_intent_filter, &[]));

    //       <action android:name="android.intent.action.VIEW"/>
    body.extend_from_slice(&start_element(
        i_action,
        &[(i_ns, i_name_attr, i_action_val, TYPE_STRING, i_action_val)],
    ));
    body.extend_from_slice(&end_element(i_action));

    //       <data android:scheme="myapp"/>
    body.extend_from_slice(&start_element(
        i_data,
        &[(i_ns, i_scheme_attr, i_scheme_val, TYPE_STRING, i_scheme_val)],
    ));
    body.extend_from_slice(&end_element(i_data));

    //     </intent-filter>
    body.extend_from_slice(&end_element(i_intent_filter));

    //   </activity>
    body.extend_from_slice(&end_element(i_activity));

    //   <activity android:name="com.example.PermActivity"
    //             android:exported="true"
    //             android:permission="com.example.PERM"/>
    body.extend_from_slice(&start_element(
        i_activity,
        &[
            (i_ns, i_name_attr, i_act_b_name, TYPE_STRING, i_act_b_name),
            (i_ns, i_exported_attr, 0xFFFF_FFFF, TYPE_BOOLEAN, 1),
            (i_ns, i_permission_attr, i_perm_val, TYPE_STRING, i_perm_val),
        ],
    ));
    body.extend_from_slice(&end_element(i_activity));

    // </application>
    body.extend_from_slice(&end_element(i_application));

    // </manifest>
    body.extend_from_slice(&end_element(i_manifest));

    // ── Assemble container ────────────────────────────────────────────────
    // Container header: type=0x0003 (XML), header_size=8, total_size=TBD.
    let total_size = (8 + pool_chunk.len() + body.len()) as u32;
    let mut out = Vec::new();
    pu16(&mut out, 0x0003); // type XML
    pu16(&mut out, 8); // header_size
    pu32(&mut out, total_size);
    out.extend_from_slice(&pool_chunk);
    out.extend_from_slice(&body);
    out
}

// ── APK writer ────────────────────────────────────────────────────────────

fn write_apk(tag: &str, axml: &[u8]) -> std::path::PathBuf {
    let pid = std::process::id();
    let path = std::env::temp_dir()
        .join(format!("manifest-exported-{pid}-{tag}.apk"));
    let file = std::fs::File::create(&path).expect("create temp apk");
    let mut zw = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    zw.start_file("AndroidManifest.xml", opts).expect("start entry");
    zw.write_all(axml).expect("write axml");
    zw.finish().expect("finalize zip");
    path
}

// ── Tests ─────────────────────────────────────────────────────────────────

/// Gate 1-4: two-activity manifest produces `exported_components` with
/// correct shapes for both the implicit (intent-filter + SDK<31) and the
/// explicit (android:exported=true + permission) cases.
#[test]
fn manifest_exported_components_two_activities() {
    let axml = build_axml_two_activities();
    let path = write_apk("two_activities", &axml);

    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let value = manifest_with_config(&ctx, &ParseConfig::lenient())
        .expect("manifest must parse");

    let manifest = value.get("manifest").expect("manifest object present");

    // Gate 4: exported_count matches exported_components length.
    let exported_count = manifest
        .get("exported_count")
        .and_then(|n| n.as_u64())
        .expect("exported_count present");
    let components = manifest
        .get("exported_components")
        .and_then(|a| a.as_array())
        .expect("exported_components array present");
    assert_eq!(
        exported_count as usize,
        components.len(),
        "exported_count ({exported_count}) must match exported_components.len() ({})",
        components.len()
    );

    // Gate 1: exactly 2 exported components.
    assert_eq!(
        components.len(),
        2,
        "expected 2 exported components, got {}; full value: {value}",
        components.len()
    );

    // Find each by name — order is parse-order, but we search by name
    // for robustness.
    let find_by_name = |name: &str| -> Option<&serde_json::Value> {
        components.iter().find(|c| {
            c.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n == name)
        })
    };

    // Gate 2: Activity A — implicit export via intent-filter + SDK 30.
    let act_a = find_by_name("com.example.DeepLinkActivity")
        .expect("DeepLinkActivity must appear in exported_components");
    assert_eq!(
        act_a.get("kind").and_then(|k| k.as_str()),
        Some("activity"),
        "DeepLinkActivity kind must be 'activity'"
    );
    assert_eq!(
        act_a.get("exported_reason").and_then(|r| r.as_str()),
        Some("implicit"),
        "DeepLinkActivity exported_reason must be 'implicit'"
    );
    assert!(
        act_a.get("permission").and_then(|p| p.as_str()).is_none()
            || act_a.get("permission").is_some_and(|p| p.is_null()),
        "DeepLinkActivity permission must be null (none declared)"
    );
    let filters_a = act_a
        .get("intent_filters")
        .and_then(|f| f.as_array())
        .expect("DeepLinkActivity intent_filters present");
    assert_eq!(
        filters_a.len(),
        1,
        "DeepLinkActivity must have exactly 1 intent-filter"
    );
    let schemes_a = filters_a[0]
        .get("data_schemes")
        .and_then(|s| s.as_array())
        .expect("data_schemes present on filter");
    assert!(
        schemes_a
            .iter()
            .any(|s| s.as_str() == Some("myapp")),
        "data_schemes must include 'myapp'; got {schemes_a:?}"
    );

    // Gate 3: Activity B — explicit export with permission.
    let act_b = find_by_name("com.example.PermActivity")
        .expect("PermActivity must appear in exported_components");
    assert_eq!(
        act_b.get("kind").and_then(|k| k.as_str()),
        Some("activity"),
        "PermActivity kind must be 'activity'"
    );
    assert_eq!(
        act_b.get("exported_reason").and_then(|r| r.as_str()),
        Some("explicit"),
        "PermActivity exported_reason must be 'explicit'"
    );
    assert_eq!(
        act_b.get("permission").and_then(|p| p.as_str()),
        Some("com.example.PERM"),
        "PermActivity permission must be 'com.example.PERM'"
    );
    let filters_b = act_b
        .get("intent_filters")
        .and_then(|f| f.as_array())
        .expect("PermActivity intent_filters present (empty array)");
    assert!(
        filters_b.is_empty(),
        "PermActivity must have no intent-filters; got {filters_b:?}"
    );

    let _ = std::fs::remove_file(&path);
}

/// Gate 5: APK with zero exported components → `exported_components` is
/// an empty array, and `exported_count` = 0.
#[test]
fn manifest_exported_components_empty_when_no_exports() {
    // Build a manifest with one non-exported activity
    // (android:exported="false", no intent-filter).
    let pool_strings: &[&str] = &[
        NS_ANDROID,                 // 0
        "manifest",                 // 1
        "package",                  // 2
        "com.example.empty",        // 3
        "application",              // 4
        "activity",                 // 5
        "name",                     // 6
        "com.example.MainActivity", // 7
        "exported",                 // 8
    ];
    let i_ns_android: u32 = 0;
    let i_manifest: u32 = 1;
    let i_package_attr: u32 = 2;
    let i_pkg_val: u32 = 3;
    let i_application: u32 = 4;
    let i_activity: u32 = 5;
    let i_name_attr: u32 = 6;
    let i_act_name: u32 = 7;
    let i_exported_attr: u32 = 8;

    let pool_chunk = build_string_pool(pool_strings);
    let mut body: Vec<u8> = Vec::new();

    body.extend_from_slice(&start_element(
        i_manifest,
        &[(0xFFFF_FFFF, i_package_attr, i_pkg_val, TYPE_STRING, i_pkg_val)],
    ));
    body.extend_from_slice(&start_element(i_application, &[]));
    body.extend_from_slice(&start_element(
        i_activity,
        &[
            (i_ns_android, i_name_attr, i_act_name, TYPE_STRING, i_act_name),
            // android:exported="false"
            (i_ns_android, i_exported_attr, 0xFFFF_FFFF, TYPE_BOOLEAN, 0),
        ],
    ));
    body.extend_from_slice(&end_element(i_activity));
    body.extend_from_slice(&end_element(i_application));
    body.extend_from_slice(&end_element(i_manifest));

    let total_size = (8 + pool_chunk.len() + body.len()) as u32;
    let mut axml = Vec::new();
    pu16(&mut axml, 0x0003);
    pu16(&mut axml, 8);
    pu32(&mut axml, total_size);
    axml.extend_from_slice(&pool_chunk);
    axml.extend_from_slice(&body);

    let path = write_apk("empty_exports", &axml);
    let ctx = CrossLayerContext::parse(&path, None).expect("ctx parse");
    let value = manifest_with_config(&ctx, &ParseConfig::lenient())
        .expect("manifest must parse");

    let manifest = value.get("manifest").expect("manifest object");
    let count = manifest
        .get("exported_count")
        .and_then(|n| n.as_u64())
        .expect("exported_count present");
    let components = manifest
        .get("exported_components")
        .and_then(|a| a.as_array())
        .expect("exported_components array present");

    assert_eq!(count, 0, "exported_count must be 0 for no exported components");
    assert!(
        components.is_empty(),
        "exported_components must be empty array; got {components:?}"
    );

    let _ = std::fs::remove_file(&path);
}
