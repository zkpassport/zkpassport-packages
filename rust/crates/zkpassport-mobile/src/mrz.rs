//! Reads the fields that open an ID's chip from the camera's text lines. Every field carries a
//! checksum, so a misread frame is dropped and the camera keeps scanning.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::flow::phone_time;

/// The photo page details that open an ID's chip. Dates are YYMMDD.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct MrzScan {
    pub document_number: String,
    pub date_of_birth: String,
    pub date_of_expiry: String,
}

/// The key that opens the chip (BAC and PACE): each field padded with `<` and followed by its
/// checksum.
#[uniffi::export]
pub fn chip_access_key(document_number: String, date_of_birth: String, date_of_expiry: String) -> String {
    let with_checksum = |field: &str, length: usize| {
        let padded = format!("{field:<<length$}");
        format!("{padded}{}", checksum(&padded))
    };
    with_checksum(&document_number, 9) + &with_checksum(&date_of_birth, 6) + &with_checksum(&date_of_expiry, 6)
}

/// Other readings of a document number that have the same checksum, fewest changes first. The
/// checksum cannot tell apart characters whose values differ by 10 (L/1, G/6, I/8, S/8, J/9,
/// O/4): the shapes a camera confuses. Each is worth one more try when the chip refuses the key.
#[uniffi::export]
pub fn alternative_document_numbers(document_number: String) -> Vec<String> {
    const MOST_POSITIONS_SWAPPED: usize = 4;
    let same_checksum = |character: char| {
        Some(match character {
            'L' => '1',
            '1' => 'L',
            'G' => '6',
            '6' => 'G',
            'I' => '8',
            '8' => 'I',
            'S' => '8',
            'J' => '9',
            '9' => 'J',
            'O' => '4',
            '4' => 'O',
            _ => return None,
        })
    };
    let characters: Vec<char> = document_number.chars().collect();
    let swaps: Vec<(usize, char)> = characters
        .iter()
        .enumerate()
        .filter_map(|(position, character)| Some((position, same_checksum(*character)?)))
        .take(MOST_POSITIONS_SWAPPED)
        .collect();
    let mut swapped_position_sets: Vec<u32> = (1..1u32 << swaps.len()).collect();
    swapped_position_sets.sort_by_key(|set| set.count_ones());
    swapped_position_sets
        .into_iter()
        .map(|set| {
            let mut alternative = characters.clone();
            for (bit, (position, replacement)) in swaps.iter().enumerate() {
                if set & (1 << bit) != 0 {
                    alternative[*position] = *replacement;
                }
            }
            alternative.into_iter().collect()
        })
        .collect()
}

/// The details that open a chip, in the form a person reads and types them: dates are DDMMYYYY.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct TypedDetails {
    pub document_number: String,
    pub date_of_birth: String,
    pub date_of_expiry: String,
}

/// The longest document number: 9 characters, continued in the 15 of an ID card's optional data.
const MOST_DOCUMENT_NUMBER_CHARACTERS: usize = 24;
const SECONDS_PER_YEAR: u64 = 31_556_952;

/// A scan in the form the details screen shows, for the user to compare with the ID. The MRZ holds
/// two digits of a year: a birth year later than this year is last century's.
#[uniffi::export]
pub fn typed_details(scan: MrzScan) -> TypedDetails {
    let this_year = 1970 + phone_time() / SECONDS_PER_YEAR;
    let typed_date = |date: &str, is_birth_date: bool| {
        let (Some(year), Some(month), Some(day)) = (date.get(0..2), date.get(2..4), date.get(4..6)) else {
            return String::new();
        };
        let is_last_century = is_birth_date && year.parse().is_ok_and(|year: u64| year > this_year % 100);
        format!("{day}{month}{}{year}", if is_last_century { "19" } else { "20" })
    };
    TypedDetails {
        date_of_birth: typed_date(&scan.date_of_birth, true),
        date_of_expiry: typed_date(&scan.date_of_expiry, false),
        document_number: scan.document_number,
    }
}

/// The scan for details typed by hand, or nothing while a field cannot be right.
#[uniffi::export]
pub fn scan_from_typed_details(details: TypedDetails) -> Option<MrzScan> {
    let document_number = details.document_number.trim().to_uppercase();
    let is_document_number = (1..=MOST_DOCUMENT_NUMBER_CHARACTERS).contains(&document_number.len())
        && document_number.bytes().all(|byte| byte.is_ascii_alphanumeric());
    let mrz_date = |typed: &str| {
        let is_eight_digits = typed.len() == 8 && typed.bytes().all(|byte| byte.is_ascii_digit());
        let date = is_eight_digits.then(|| format!("{}{}{}", &typed[6..8], &typed[2..4], &typed[0..2]))?;
        is_plausible_date(&date).then_some(date)
    };
    Some(MrzScan {
        document_number: is_document_number.then_some(document_number)?,
        date_of_birth: mrz_date(&details.date_of_birth)?,
        date_of_expiry: mrz_date(&details.date_of_expiry)?,
    })
}

/// A document number with each letter as `A` and each digit as `9`: what a log may show of it. It tells a
/// misread character or another kind of ID from the right number, without the number itself.
#[uniffi::export]
pub fn document_number_shape(document_number: String) -> String {
    document_number
        .chars()
        .map(|character| match character {
            '0'..='9' => '9',
            'A'..='Z' | 'a'..='z' => 'A',
            _ => '?',
        })
        .collect()
}

/// Reads the camera's text, frame by frame. A clean frame gives the scan at once. Otherwise the
/// frames are kept, and the scan comes from the most frequent character at each position.
#[derive(Default, uniffi::Object)]
pub struct MrzReader {
    frames: Mutex<Frames>,
}

/// The lines of the last frames, by their place in the MRZ, so that a passport's name line and
/// data line are never mixed.
#[derive(Default)]
struct Frames {
    data_lines: Vec<String>,
    id_card_first_lines: Vec<String>,
    id_card_second_lines: Vec<String>,
}

const FRAMES_KEPT: usize = 12;
const FRAMES_TO_AGREE: usize = 3;
const ID_CARD_LINE_LENGTH: usize = 30;
/// The data line of a passport (44 characters) and of an ID card with two lines (36) hold the
/// chip's fields in their first 28 characters.
const DATA_LINE_FIELDS_LENGTH: usize = 28;

#[uniffi::export]
impl MrzReader {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the text lines of one camera frame. Returns the scan once every checksum passes.
    pub fn offer(&self, ocr_lines: Vec<String>) -> Option<MrzScan> {
        let lines: Vec<String> = ocr_lines.iter().filter_map(|line| cleaned(line)).collect();
        if let Some(scan) = parse(&lines) {
            return Some(scan);
        }
        let mut frames = self.frames.lock().unwrap();
        for line in lines {
            let is_id_card_line = line.len() == ID_CARD_LINE_LENGTH;
            if is_plausible_date(&line[13..19]) && is_plausible_date(&line[21..27]) {
                keep(&mut frames.data_lines, line);
            } else if is_id_card_line && is_plausible_date(&line[0..6]) && is_plausible_date(&line[8..14]) {
                keep(&mut frames.id_card_second_lines, line);
            } else if is_id_card_line && line.starts_with(['I', 'A', 'C']) {
                keep(&mut frames.id_card_first_lines, line);
            }
        }
        if let Some(scan) = most_frequent(&frames.data_lines).and_then(|line| parse(&[line])) {
            return Some(scan);
        }
        let first_line = most_frequent(&frames.id_card_first_lines)?;
        let second_line = most_frequent(&frames.id_card_second_lines)?;
        parse(&[first_line, second_line])
    }

    pub fn reset(&self) {
        *self.frames.lock().unwrap() = Frames::default();
    }
}

fn keep(lines: &mut Vec<String>, line: String) {
    lines.push(line);
    if lines.len() > FRAMES_KEPT {
        lines.remove(0);
    }
}

/// The most frequent character at each position, over the lines of the most frequent length.
fn most_frequent(lines: &[String]) -> Option<String> {
    let length = most_frequent_value(lines.iter().map(String::len))?;
    let lines: Vec<&[u8]> = lines.iter().filter(|line| line.len() == length).map(|line| line.as_bytes()).collect();
    if lines.len() < FRAMES_TO_AGREE {
        return None;
    }
    (0..length)
        .map(|position| most_frequent_value(lines.iter().map(|line| line[position])).map(char::from))
        .collect()
}

fn most_frequent_value<Value: Ord>(values: impl Iterator<Item = Value>) -> Option<Value> {
    let mut counts = BTreeMap::new();
    for value in values {
        *counts.entry(value).or_insert(0) += 1;
    }
    counts.into_iter().max_by_key(|(_, count)| *count).map(|(value, _)| value)
}

/// An MRZ line without the spaces a camera adds, or nothing when the text is not an MRZ line.
fn cleaned(line: &str) -> Option<String> {
    let line = line.to_uppercase().replace(' ', "").replace('«', "<");
    let is_mrz_text = line.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'<');
    (line.len() >= DATA_LINE_FIELDS_LENGTH && is_mrz_text).then_some(line)
}

fn parse(lines: &[String]) -> Option<MrzScan> {
    // The name line of a passport fails the checksums
    if let Some(scan) = lines.iter().find_map(|line| checked_scan(&line[0..10], &line[13..20], &line[21..28])) {
        return Some(scan);
    }
    // An ID card with three lines has the document number on the first and the dates on the second
    let is_id_card_line = |line: &String| line.len() == ID_CARD_LINE_LENGTH;
    for (index, first_line) in lines.iter().enumerate() {
        if !is_id_card_line(first_line) || !first_line.starts_with(['I', 'A', 'C']) {
            continue;
        }
        for second_line in lines[index + 1..].iter().filter(|line| is_id_card_line(line)) {
            let scan = checked_scan(&first_line[5..15], &second_line[0..7], &second_line[8..15]);
            if scan.is_some() {
                return scan;
            }
        }
    }
    None
}

/// Each argument is a field followed by its checksum digit.
fn checked_scan(document_number: &str, date_of_birth: &str, date_of_expiry: &str) -> Option<MrzScan> {
    let checked = |field_and_checksum: &str, is_date: bool| {
        let (field, checksum_digit) = field_and_checksum.split_at(field_and_checksum.len() - 1);
        let field = if is_date { digits_only(field) } else { field.to_string() };
        (checksum_digit.parse() == Ok(checksum(&field))).then_some(field)
    };
    Some(MrzScan {
        document_number: checked(document_number, false)?.replace('<', ""),
        date_of_birth: checked(date_of_birth, true)?,
        date_of_expiry: checked(date_of_expiry, true)?,
    })
}

/// A date is all digits, so a letter in one is the digit a camera confuses it with.
fn digits_only(date: &str) -> String {
    date.chars()
        .map(|character| match character {
            'O' | 'Q' | 'D' => '0',
            'I' | 'L' => '1',
            'Z' => '2',
            'B' => '8',
            'S' => '5',
            'G' => '6',
            other => other,
        })
        .collect()
}

/// Tells an MRZ line with dates from one without: the month is 01 to 12, the day 01 to 31.
fn is_plausible_date(date: &str) -> bool {
    let date = digits_only(date);
    if !date.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let month: u8 = date[2..4].parse().unwrap_or(0);
    let day: u8 = date[4..6].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

/// The MRZ checksum: weights 7, 3, 1 over the characters' values, modulo 10.
fn checksum(field: &str) -> u32 {
    let values: Option<Vec<u32>> = field
        .chars()
        .map(|character| match character {
            '<' | ' ' => Some(0),
            'A'..='Z' => Some(character as u32 - 'A' as u32 + 10),
            _ => character.to_digit(10),
        })
        .collect();
    let Some(values) = values else { return 0 };
    values.iter().zip([7, 3, 1].iter().cycle()).map(|(value, weight)| value * weight).sum::<u32>() % 10
}

#[cfg(test)]
mod tests {
    use super::*;

    // The specimen documents of ICAO Doc 9303
    const PASSPORT: [&str; 2] =
        ["P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "L898902C36UTO7408122F1204159ZE184226B<<<<<10"];
    const ID_CARD: [&str; 3] =
        ["I<UTOD231458907<<<<<<<<<<<<<<<", "7408122F1204159UTO<<<<<<<<<<<6", "ERIKSSON<<ANNA<MARIA<<<<<<<<<<"];

    fn frame(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| line.to_string()).collect()
    }

    fn scan(document_number: &str) -> MrzScan {
        MrzScan {
            document_number: document_number.into(),
            date_of_birth: "740812".into(),
            date_of_expiry: "120415".into(),
        }
    }

    #[test]
    fn a_clean_frame_gives_the_scan() {
        assert_eq!(MrzReader::new().offer(frame(&PASSPORT)), Some(scan("L898902C3")));
        assert_eq!(MrzReader::new().offer(frame(&ID_CARD)), Some(scan("D23145890")));
        assert_eq!(
            MrzReader::new().offer(frame(&["L898902C3 6UTO74O8122F12O4159ZE184226B«<<<<10"])),
            Some(scan("L898902C3")),
            "spaces, a « for a < and letters in the dates are a camera's usual mistakes"
        );
    }

    #[test]
    fn a_frame_with_a_wrong_checksum_gives_nothing() {
        let misread_document_number = "L898902D36UTO7408122F1204159ZE184226B<<<<<10";

        assert_eq!(MrzReader::new().offer(frame(&[PASSPORT[0], misread_document_number])), None);
    }

    #[test]
    fn frames_with_different_mistakes_give_the_scan_together() {
        let reader = MrzReader::new();
        let misread_frames = [
            "L898902D36UTO7408122F1204159ZE184226B<<<<<10",
            "L898902C36UTO7408122F1204158ZE184226B<<<<<10",
            "L898802C36UTO7408122F1204159ZE184226B<<<<<10",
        ];

        assert_eq!(reader.offer(frame(&[misread_frames[0]])), None);
        assert_eq!(reader.offer(frame(&[misread_frames[1]])), None);
        assert_eq!(reader.offer(frame(&[misread_frames[2]])), Some(scan("L898902C3")));
    }

    #[test]
    fn the_chip_access_key_has_each_field_with_its_checksum() {
        let key = chip_access_key("L898902C3".into(), "740812".into(), "120415".into());
        let key_of_short_number = chip_access_key("D2314589".into(), "740812".into(), "120415".into());

        assert_eq!(key, "L898902C3674081221204159");
        assert!(key_of_short_number.starts_with("D2314589<"));
    }

    #[test]
    fn typed_details_give_the_scan_and_a_scan_gives_them_back() {
        let typed = |document_number: &str, date_of_birth: &str| TypedDetails {
            document_number: document_number.into(),
            date_of_birth: date_of_birth.into(),
            date_of_expiry: "15042012".into(),
        };

        assert_eq!(scan_from_typed_details(typed(" l898902c3", "12081974")), Some(scan("L898902C3")));
        assert_eq!(typed_details(scan("L898902C3")), typed("L898902C3", "12081974"));
        assert_eq!(scan_from_typed_details(typed("L898902C3", "12131974")), None, "there is no month 13");
        assert_eq!(scan_from_typed_details(typed("L898902<3", "12081974")), None);
        assert_eq!(document_number_shape("L898902C3".into()), "A999999A9");
    }

    #[test]
    fn alternative_document_numbers_start_with_one_change() {
        let alternatives = alternative_document_numbers("L8X".into());

        assert_eq!(alternatives, ["18X", "LIX", "1IX"]);
    }
}
