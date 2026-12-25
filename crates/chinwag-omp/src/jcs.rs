// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! Stricter than the RFC in one place: integers outside `±(2^53 - 1)` are rejected instead of
//! being rounded through an IEEE 754 double, because two distinct `u64` values must never share
//! a signing preimage.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use serde::de::DeserializeOwned;
use serde::{Serialize, ser};
use serde_json::{Number, Value};

use crate::error::OmpError;

pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

const MAX_DEPTH: usize = 128;

/// Canonical bytes of any serializable value.
///
/// A NaN or infinite `f32`/`f64` anywhere in the value is an error. JSON has no encoding for
/// one (RFC 8785 section 3.2.2.3), and `serde_json` would otherwise write it as `null`, the
/// same bytes as an absent `Option`.
pub fn to_canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, OmpError> {
    canonicalize_value(&to_value(value)?)
}

/// Canonical bytes with the named top-level properties removed (detached-signature preimages).
pub fn to_canonical_bytes_without<T: Serialize + ?Sized>(
    value: &T,
    omitted_properties: &[&str],
) -> Result<Vec<u8>, OmpError> {
    let mut value = to_value(value)?;
    let Value::Object(map) = &mut value else {
        return Err(OmpError::Canonicalization("expected a JSON object"));
    };
    for property in omitted_properties {
        if map.remove(*property).is_none() {
            return Err(OmpError::Canonicalization("omitted property is absent"));
        }
    }
    canonicalize_value(&value)
}

pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, OmpError> {
    let mut out = String::new();
    write_value(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

/// Parses `bytes` and accepts them only if they are already the canonical encoding of the result.
pub fn parse_canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, OmpError> {
    let parsed: T = serde_json::from_slice(bytes)
        .map_err(|_| OmpError::Canonicalization("input does not match the schema"))?;
    if to_canonical_bytes(&parsed)? != bytes {
        return Err(OmpError::Canonicalization(
            "input is not RFC 8785 canonical",
        ));
    }
    Ok(parsed)
}

/// ECMA-262 `Number::toString` for a finite double, as RFC 8785 section 3.2.2.3 requires.
pub fn format_es6_number(value: f64) -> Result<String, OmpError> {
    if !value.is_finite() {
        return Err(OmpError::Canonicalization("non-finite number"));
    }
    if value == 0.0 {
        return Ok("0".to_owned());
    }
    // Ryu yields the shortest round-tripping digits with ties broken to even, which is what
    // ECMA-262 specifies. The standard library's `{:e}` breaks exact ties upward instead.
    let mut buffer = ryu::Buffer::new();
    let printed = buffer.format_finite(value.abs());
    let (mantissa, exponent) = printed.split_once('e').unwrap_or((printed, "0"));
    let exponent: i32 = exponent
        .parse()
        .map_err(|_| OmpError::Canonicalization("unexpected float exponent"))?;
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all_digits = format!("{integer}{fraction}");
    if all_digits.is_empty() || !all_digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(OmpError::Canonicalization("unexpected float layout"));
    }
    let leading_zeros = all_digits.len() - all_digits.trim_start_matches('0').len();
    let digits = all_digits.trim_matches('0');
    let as_i32 = |length: usize| {
        i32::try_from(length).map_err(|_| OmpError::Canonicalization("unexpected float digits"))
    };
    let digit_count = as_i32(digits.len())?;
    // value = 0.<digits> * 10^point
    let point = as_i32(integer.len())? - as_i32(leading_zeros)? + exponent;

    let mut out = String::new();
    if value < 0.0 {
        out.push('-');
    }
    if digit_count <= point && point <= 21 {
        out.push_str(digits);
        push_zeros(&mut out, point - digit_count);
    } else if 0 < point && point <= 21 {
        let (integer, fraction) = digits.split_at(point.unsigned_abs() as usize);
        out.push_str(integer);
        out.push('.');
        out.push_str(fraction);
    } else if -6 < point && point <= 0 {
        out.push_str("0.");
        push_zeros(&mut out, -point);
        out.push_str(digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        let scientific_exponent = point - 1;
        out.push('e');
        out.push(if scientific_exponent < 0 { '-' } else { '+' });
        let _ = write!(out, "{}", scientific_exponent.unsigned_abs());
    }
    Ok(out)
}

fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, OmpError> {
    const UNREPRESENTABLE: OmpError =
        OmpError::Canonicalization("value is not representable as JSON");
    // Both `serde_json::to_value` and `serde_json::to_vec` turn a non-finite float into `null`
    // without an error, so finiteness has to be established before either runs.
    value.serialize(FiniteGuard).map_err(|error| match error {
        GuardError::NonFinite => OmpError::Canonicalization("non-finite number"),
        GuardError::Custom => UNREPRESENTABLE,
    })?;
    serde_json::to_value(value).map_err(|_| UNREPRESENTABLE)
}

/// A serializer that produces nothing and fails on the first NaN or infinite float it is shown.
///
/// It walks a value exactly as `serde_json` would, including `Option`, newtype, enum, sequence,
/// map, and struct nesting, so no float reaches `serde_json` unchecked.
struct FiniteGuard;

#[derive(Debug)]
enum GuardError {
    NonFinite,
    /// Raised by a `Serialize` implementation itself.
    Custom,
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NonFinite => "non-finite number",
            Self::Custom => "value is not representable as JSON",
        })
    }
}

impl std::error::Error for GuardError {}

impl ser::Error for GuardError {
    fn custom<T: std::fmt::Display>(_message: T) -> Self {
        Self::Custom
    }
}

fn guard_float(is_finite: bool) -> Result<(), GuardError> {
    if is_finite {
        Ok(())
    } else {
        Err(GuardError::NonFinite)
    }
}

macro_rules! guard_accepts {
    ($($method:ident($scalar:ty)),* $(,)?) => {
        $(fn $method(self, _value: $scalar) -> Result<(), GuardError> {
            Ok(())
        })*
    };
}

impl ser::Serializer for FiniteGuard {
    type Ok = ();
    type Error = GuardError;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    guard_accepts! {
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
        serialize_unit_struct(&'static str),
    }

    fn serialize_f32(self, value: f32) -> Result<(), GuardError> {
        guard_float(value.is_finite())
    }

    fn serialize_f64(self, value: f64) -> Result<(), GuardError> {
        guard_float(value.is_finite())
    }

    fn serialize_none(self) -> Result<(), GuardError> {
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), GuardError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), GuardError> {
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
    ) -> Result<(), GuardError> {
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), GuardError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), GuardError> {
        value.serialize(self)
    }

    fn serialize_seq(self, _length: Option<usize>) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_tuple(self, _length: usize) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _length: usize,
    ) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_map(self, _length: Option<usize>) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_struct(self, _name: &'static str, _length: usize) -> Result<Self, GuardError> {
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Self, GuardError> {
        Ok(self)
    }
}

macro_rules! guard_walks {
    ($($compound:ident :: $method:ident),* $(,)?) => {
        $(impl ser::$compound for FiniteGuard {
            type Ok = ();
            type Error = GuardError;

            fn $method<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), GuardError> {
                value.serialize(FiniteGuard)
            }

            fn end(self) -> Result<(), GuardError> {
                Ok(())
            }
        })*
    };
}

guard_walks! {
    SerializeSeq::serialize_element,
    SerializeTuple::serialize_element,
    SerializeTupleStruct::serialize_field,
    SerializeTupleVariant::serialize_field,
}

impl ser::SerializeMap for FiniteGuard {
    type Ok = ();
    type Error = GuardError;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), GuardError> {
        key.serialize(FiniteGuard)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), GuardError> {
        value.serialize(FiniteGuard)
    }

    fn end(self) -> Result<(), GuardError> {
        Ok(())
    }
}

macro_rules! guard_walks_fields {
    ($($compound:ident),* $(,)?) => {
        $(impl ser::$compound for FiniteGuard {
            type Ok = ();
            type Error = GuardError;

            fn serialize_field<T: Serialize + ?Sized>(
                &mut self,
                _name: &'static str,
                value: &T,
            ) -> Result<(), GuardError> {
                value.serialize(FiniteGuard)
            }

            fn end(self) -> Result<(), GuardError> {
                Ok(())
            }
        })*
    };
}

guard_walks_fields! { SerializeStruct, SerializeStructVariant }

fn push_zeros(out: &mut String, count: i32) {
    for _ in 0..count {
        out.push('0');
    }
}

fn write_value(value: &Value, out: &mut String, depth: usize) -> Result<(), OmpError> {
    if depth > MAX_DEPTH {
        return Err(OmpError::Canonicalization("nesting too deep"));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => write_number(number, out)?,
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            out.push('{');
            for (index, (name, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(name, out);
                out.push(':');
                write_value(item, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_number(number: &Number, out: &mut String) -> Result<(), OmpError> {
    const UNSAFE: OmpError = OmpError::Canonicalization("integer outside the IEEE 754 safe range");
    if let Some(unsigned) = number.as_u64() {
        if unsigned > MAX_SAFE_INTEGER {
            return Err(UNSAFE);
        }
        let _ = write!(out, "{unsigned}");
    } else if let Some(signed) = number.as_i64() {
        if signed.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(UNSAFE);
        }
        let _ = write!(out, "{signed}");
    } else {
        let float = number
            .as_f64()
            .ok_or(OmpError::Canonicalization("unrepresentable number"))?;
        out.push_str(&format_es6_number(float)?);
    }
    Ok(())
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8785 Appendix B, Table 1.
    const NUMBER_VECTORS: &[(u64, &str)] = &[
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"),
        (0x0000_0000_0000_0001, "5e-324"),
        (0x8000_0000_0000_0001, "-5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0xc340_0000_0000_0000, "-9007199254740992"),
        (0x4430_0000_0000_0000, "295147905179352830000"),
        (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
        (0x44b5_2d02_c7e1_4af6, "1e+23"),
        (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
        (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
        (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x41b3_de43_5555_5553, "333333333.3333332"),
        (0x41b3_de43_5555_5554, "333333333.33333325"),
        (0x41b3_de43_5555_5555, "333333333.3333333"),
        (0x41b3_de43_5555_5556, "333333333.3333334"),
        (0x41b3_de43_5555_5557, "333333333.33333343"),
        (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
        (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
    ];

    #[test]
    fn rfc8785_appendix_b_number_serialization_samples() {
        for (bits, expected) in NUMBER_VECTORS {
            assert_eq!(
                format_es6_number(f64::from_bits(*bits)).unwrap(),
                *expected,
                "{bits:016x}"
            );
        }
    }

    #[test]
    fn rfc8785_appendix_b_rejects_nan_and_infinity() {
        for bits in [0x7fff_ffff_ffff_ffff_u64, 0x7ff0_0000_0000_0000] {
            assert_eq!(
                format_es6_number(f64::from_bits(bits)),
                Err(OmpError::Canonicalization("non-finite number"))
            );
        }
    }

    #[test]
    fn rfc8785_section_3_2_3_canonical_sample_bytes() {
        let input = r#"{
            "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
            "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
            "literals": [null, true, false]
        }"#;
        let value: Value = serde_json::from_str(input).unwrap();
        let expected_hex = "7b226c69746572616c73223a5b6e756c6c2c747275652c66616c73655d2c226e756d62657273223a\
5b3333333333333333332e333333333333332c31652b33302c342e352c302e3030322c31652d32375d2c22737472696e67223a22\
e282ac245c75303030665c6e4127425c225c5c5c5c5c222f227d";
        assert_eq!(
            hex::encode(canonicalize_value(&value).unwrap()),
            expected_hex
        );
    }

    #[test]
    fn rfc8785_section_3_2_3_sorts_properties_by_utf16_code_units() {
        let input = r#"{
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\ud83d\ude00": "Emoji: Grinning Face",
            "\u0080": "Control",
            "\u00f6": "Latin Small Letter O With Diaeresis"
        }"#;
        let value: Value = serde_json::from_str(input).unwrap();
        let canonical = String::from_utf8(canonicalize_value(&value).unwrap()).unwrap();
        let reparsed: Value = serde_json::from_str(&canonical).unwrap();
        assert_eq!(reparsed, value);
        let order: Vec<usize> = [
            "Carriage Return",
            "One",
            "Control",
            "Latin Small Letter O With Diaeresis",
            "Euro Sign",
            "Emoji: Grinning Face",
            "Hebrew Letter Dalet With Dagesh",
        ]
        .iter()
        .map(|label| canonical.find(label).unwrap())
        .collect();
        assert!(
            order.windows(2).all(|pair| pair[0] < pair[1]),
            "{canonical}"
        );
    }

    #[test]
    fn integers_beyond_the_safe_range_are_rejected_not_rounded() {
        assert_eq!(
            to_canonical_bytes(&MAX_SAFE_INTEGER).unwrap(),
            b"9007199254740991"
        );
        assert!(to_canonical_bytes(&(MAX_SAFE_INTEGER + 1)).is_err());
        assert!(to_canonical_bytes(&i64::MIN).is_err());
    }

    // SOP-MERGE-01 F-03: a non-finite float has no JSON form and must not become `null`.
    #[test]
    fn f03_non_finite_floats_fail_closed_instead_of_collapsing_to_null() {
        #[derive(serde::Serialize)]
        struct Wrapper {
            score: Option<f64>,
            tag: u8,
        }
        #[derive(serde::Serialize)]
        struct Signed {
            rows: Vec<Vec<f64>>,
            sig: String,
        }
        #[derive(serde::Serialize)]
        enum Shape {
            Newtype(f64),
            Tuple(u8, f64),
            Struct { value: f64 },
        }
        const NON_FINITE: OmpError = OmpError::Canonicalization("non-finite number");
        let signed = |value: f64| Signed {
            rows: vec![vec![1.0], vec![0.25, value]],
            sig: String::new(),
        };

        for bad in [f64::NAN, -f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(to_canonical_bytes(&bad), Err(NON_FINITE), "{bad}");
            assert_eq!(to_canonical_bytes(&Some(bad)), Err(NON_FINITE), "{bad}");
            let wrapper = Wrapper {
                score: Some(bad),
                tag: 1,
            };
            assert_eq!(to_canonical_bytes(&wrapper), Err(NON_FINITE), "{bad}");
            assert_eq!(
                to_canonical_bytes_without(&wrapper, &["tag"]),
                Err(NON_FINITE),
                "{bad}"
            );
            assert_eq!(to_canonical_bytes(&vec![0.5, bad]), Err(NON_FINITE));
            assert_eq!(to_canonical_bytes(&(1_u8, [bad])), Err(NON_FINITE));
            let map = std::collections::BTreeMap::from([("axis", vec![Some(bad)])]);
            assert_eq!(to_canonical_bytes(&map), Err(NON_FINITE), "{bad}");
            assert_eq!(to_canonical_bytes(&signed(bad)), Err(NON_FINITE), "{bad}");
            assert_eq!(
                to_canonical_bytes_without(&signed(bad), &["sig"]),
                Err(NON_FINITE),
                "{bad}"
            );
            for shape in [
                Shape::Newtype(bad),
                Shape::Tuple(1, bad),
                Shape::Struct { value: bad },
            ] {
                assert_eq!(to_canonical_bytes(&shape), Err(NON_FINITE), "{bad}");
            }
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(to_canonical_bytes(&bad), Err(NON_FINITE), "{bad}");
            assert_eq!(to_canonical_bytes(&[Some(bad)]), Err(NON_FINITE), "{bad}");
        }

        // An absent value is still `null`, and stays distinct from every present one.
        let absent = Wrapper {
            score: None,
            tag: 1,
        };
        let present = Wrapper {
            score: Some(0.5),
            tag: 1,
        };
        assert_eq!(
            to_canonical_bytes(&absent).unwrap(),
            br#"{"score":null,"tag":1}"#
        );
        assert_eq!(
            to_canonical_bytes(&present).unwrap(),
            br#"{"score":0.5,"tag":1}"#
        );
        assert_eq!(
            to_canonical_bytes_without(&signed(-0.0), &["sig"]).unwrap(),
            br#"{"rows":[[1],[0.25,0]]}"#
        );
        assert_eq!(
            to_canonical_bytes(&Shape::Tuple(1, 1.5)).unwrap(),
            br#"{"Tuple":[1,1.5]}"#
        );
        // Wide integers keep their own guard: in range they encode, out of range they fail.
        assert_eq!(to_canonical_bytes(&7_u128).unwrap(), b"7");
        assert!(to_canonical_bytes(&u128::MAX).is_err());
    }

    #[test]
    fn parse_canonical_rejects_reordered_and_padded_encodings() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pair {
            a: f64,
            b: u8,
        }
        assert_eq!(
            parse_canonical::<Pair>(br#"{"a":0.5,"b":2}"#).unwrap(),
            Pair { a: 0.5, b: 2 }
        );
        for non_canonical in [
            &br#"{"b":2,"a":0.5}"#[..],
            br#"{"a":0.50,"b":2}"#,
            br#"{"a":0.5, "b":2}"#,
            br#"{"a":0.5,"b":2,"c":1}"#,
            br#"{"a":0.5,"a":0.5,"b":2}"#,
        ] {
            assert!(parse_canonical::<Pair>(non_canonical).is_err());
        }
    }
}
