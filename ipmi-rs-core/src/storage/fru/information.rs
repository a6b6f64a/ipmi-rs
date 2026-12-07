//! FRU Information encoder and decoder.
//!
//! IPMI 2.0 Specification, Section 34 specifies FRU Inventory contents in the Platform Management FRU Information
//! Storage Definition.
//!
//! Reference: Platform Management FRU Information Storage Definition v1.0

use heapless::Vec;

/// Default capacity in bytes for encoded [`FruInformation`].
pub const DEFAULT_FRU_INFORMATION_CAPACITY: usize = 256;

const FORMAT_VERSION: u8 = 0x01;
const COMMON_HEADER_LEN: usize = 8;
const AREA_BLOCK_LEN: usize = 8;
const TYPE_CODE_SHIFT: u8 = 6;
const MAX_FIELD_DATA_LEN: u8 = 0x3F;
const END_OF_FIELDS: u8 = 0xC1;
const MULTI_RECORD_HEADER_LEN: usize = 5;
const END_OF_LIST: u8 = 0x80;
const RECORD_FORMAT_VERSION_MASK: u8 = 0x0F;

/// Errors from encoding FRU Information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FruEncodeError {
    /// A field has more than 63 data bytes.
    FieldTooLong,
    /// A type code `11b` field has exactly one data byte (reserved for `C1h`, end of fields), or a 2-byte UNICODE
    /// field has an odd number of data bytes.
    InvalidFieldLength,
    /// A type code `11b` field does not match its Language Code: 8-bit ASCII+Latin 1 requires English, and 2-byte
    /// UNICODE requires a language other than English.
    LanguageMismatch,
    /// An area length or starting offset does not fit in one byte of 8-byte multiples.
    AreaTooLarge,
    /// A MultiRecord has more than 255 data bytes.
    RecordTooLong,
    /// A MultiRecord Record Format version does not fit in 4 bits.
    InvalidRecordFormatVersion,
    /// The encoded FRU Information does not fit in the [`FruInformation`] capacity.
    BufferTooSmall,
}

/// Errors from decoding FRU Information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FruDecodeError {
    /// The input is shorter than the Common Header.
    InformationTooShort,
    /// The Common Header or an area has a format version other than `1h`.
    UnsupportedVersion(u8),
    /// The Common Header or an area fails its zero checksum.
    InvalidChecksum,
    /// An area starting offset, area length, or MultiRecord extends past the end of the input, or the MultiRecord
    /// Area has no End of List record.
    AreaOutOfBounds,
    /// A field is truncated, a predefined field is missing, or `C1h` (end of fields) is missing.
    InvalidField,
}

/// Board Info Area Mfg. Date / Time: number of minutes from 0:00 hrs 1/1/96.
///
/// The field holds 24 bits, and `00_00_00h` means unspecified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfgDateTime(u32);

impl MfgDateTime {
    /// Unspecified Mfg. Date / Time (`00_00_00h`).
    pub const UNSPECIFIED: Self = Self(0);

    /// Largest representable number of minutes (`FF_FF_FFh`).
    pub const MAX_MINUTES: u32 = 0x00FF_FFFF;

    /// Seconds from the Unix epoch to 0:00 hrs 1/1/96, treating both as UTC.
    const UNIX_SECS_AT_1996: u64 = 820_454_400;

    /// Create from minutes since 0:00 hrs 1/1/96, or `None` if the value does not fit in 24 bits.
    #[must_use]
    pub const fn from_minutes(minutes: u32) -> Option<Self> {
        if minutes > Self::MAX_MINUTES {
            None
        } else {
            Some(Self(minutes))
        }
    }

    /// Create from seconds since the Unix epoch, truncated to the minute.
    ///
    /// Returns `None` for times before 0:00 hrs 1/1/96 or after the 24-bit range ends.
    #[must_use]
    pub fn from_unix_secs(secs: u64) -> Option<Self> {
        let minutes = secs.checked_sub(Self::UNIX_SECS_AT_1996)? / 60;
        Self::from_minutes(u32::try_from(minutes).ok()?)
    }

    /// Minutes since 0:00 hrs 1/1/96; `0` means unspecified.
    #[must_use]
    pub const fn minutes(self) -> u32 {
        self.0
    }

    /// Seconds since the Unix epoch, or `None` if unspecified.
    #[must_use]
    pub fn unix_secs(self) -> Option<u64> {
        (self.0 != 0).then(|| Self::UNIX_SECS_AT_1996 + u64::from(self.0) * 60)
    }
}

/// Field data described by a type/length byte.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 13
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FruField<'a> {
    /// Type code `00b`: binary or unspecified.
    Binary(&'a [u8]),
    /// Type code `01b`: BCD plus.
    BcdPlus(&'a [u8]),
    /// Type code `10b`: 6-bit ASCII, packed.
    SixBitAscii(&'a [u8]),
    /// Type code `11b` with an English Language Code: 8-bit ASCII+Latin 1.
    AsciiLatin1(&'a [u8]),
    /// Type code `11b` with a Language Code other than English: 2-byte UNICODE, least significant byte first.
    Unicode(&'a [u8]),
}

impl FruField<'static> {
    /// An empty 8-bit ASCII+Latin 1 field (`C0h`).
    pub const EMPTY: Self = Self::AsciiLatin1(&[]);
}

impl<'a> FruField<'a> {
    /// Create an 8-bit ASCII+Latin 1 field from ASCII text, or `None` if the text is not ASCII.
    #[must_use]
    pub const fn ascii(text: &'a str) -> Option<Self> {
        if text.is_ascii() {
            Some(Self::AsciiLatin1(text.as_bytes()))
        } else {
            None
        }
    }

    /// Field data bytes, excluding the type/length byte.
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        match *self {
            Self::Binary(data)
            | Self::BcdPlus(data)
            | Self::SixBitAscii(data)
            | Self::AsciiLatin1(data)
            | Self::Unicode(data) => data,
        }
    }

    /// Text of an 8-bit ASCII+Latin 1 field whose data is all ASCII.
    #[must_use]
    pub fn as_ascii_str(&self) -> Option<&'a str> {
        match *self {
            Self::AsciiLatin1(data) if data.is_ascii() => core::str::from_utf8(data).ok(),
            _ => None,
        }
    }

    const fn type_code(&self) -> u8 {
        match self {
            Self::Binary(_) => 0b00,
            Self::BcdPlus(_) => 0b01,
            Self::SixBitAscii(_) => 0b10,
            Self::AsciiLatin1(_) | Self::Unicode(_) => 0b11,
        }
    }
}

/// Common Header, with area starting offsets converted to bytes.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 8, Table 8-1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommonHeader {
    /// Internal Use Area Starting Offset in bytes, or `None` if the area is not present.
    pub internal_use_area_starting_offset: Option<usize>,
    /// Chassis Info Area Starting Offset in bytes, or `None` if the area is not present.
    pub chassis_info_area_starting_offset: Option<usize>,
    /// Board Area Starting Offset in bytes, or `None` if the area is not present.
    pub board_area_starting_offset: Option<usize>,
    /// Product Info Area Starting Offset in bytes, or `None` if the area is not present.
    pub product_info_area_starting_offset: Option<usize>,
    /// MultiRecord Area Starting Offset in bytes, or `None` if the area is not present.
    pub multi_record_area_starting_offset: Option<usize>,
}

/// Custom fields at the end of an area, before `C1h` (end of fields).
///
/// Each field has its own type/length byte and follows the area's Language Code.
#[derive(Clone, Copy)]
pub struct CustomFields<'a>(CustomFieldsSource<'a>);

#[derive(Debug, Clone, Copy)]
enum CustomFieldsSource<'a> {
    /// Fields supplied for encoding.
    Fields(&'a [FruField<'a>]),
    /// Validated encoded fields read from an area.
    Encoded {
        data: &'a [u8],
        area_is_english: bool,
    },
}

impl CustomFields<'static> {
    /// No custom fields.
    pub const NONE: Self = Self(CustomFieldsSource::Fields(&[]));
}

impl<'a> CustomFields<'a> {
    /// Custom fields to encode, in order.
    #[must_use]
    pub const fn new(fields: &'a [FruField<'a>]) -> Self {
        Self(CustomFieldsSource::Fields(fields))
    }

    /// Iterate over the fields in order.
    #[must_use]
    pub const fn iter(&self) -> CustomFieldsIter<'a> {
        CustomFieldsIter(self.0)
    }

    /// Whether there are no custom fields.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self.0 {
            CustomFieldsSource::Fields(fields) => fields.is_empty(),
            CustomFieldsSource::Encoded { data, .. } => data.is_empty(),
        }
    }
}

impl<'a> IntoIterator for CustomFields<'a> {
    type Item = FruField<'a>;
    type IntoIter = CustomFieldsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &CustomFields<'a> {
    type Item = FruField<'a>;
    type IntoIter = CustomFieldsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for CustomFields<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for CustomFields<'_> {}

impl core::fmt::Debug for CustomFields<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over [`CustomFields`].
#[derive(Debug, Clone)]
pub struct CustomFieldsIter<'a>(CustomFieldsSource<'a>);

impl<'a> Iterator for CustomFieldsIter<'a> {
    type Item = FruField<'a>;

    fn next(&mut self) -> Option<FruField<'a>> {
        match &mut self.0 {
            CustomFieldsSource::Fields(fields) => {
                let remaining: &'a [FruField<'a>] = fields;
                let (&field, rest) = remaining.split_first()?;
                *fields = rest;
                Some(field)
            }
            CustomFieldsSource::Encoded {
                data,
                area_is_english,
            } => {
                let remaining: &'a [u8] = data;
                let (field, rest) = split_field(remaining, *area_is_english)?;
                *data = rest;
                Some(field)
            }
        }
    }
}

/// A MultiRecord Area record.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 16, Table 16-1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiRecord<'a> {
    /// Record Type ID; `C0h`-`FFh` are OEM Record Types.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 16.2.1, Table 16-2
    pub record_type_id: u8,
    /// Record Format version, in 4 bits.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 16.2.3
    pub record_format_version: u8,
    /// Record data, excluding the record header.
    pub record_data: &'a [u8],
}

impl<'a> MultiRecord<'a> {
    /// Record Format version for all record types unless otherwise specified.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 16.2.3
    pub const RECORD_FORMAT_VERSION: u8 = 0x02;

    /// Create a record with [`Self::RECORD_FORMAT_VERSION`].
    #[must_use]
    pub const fn new(record_type_id: u8, record_data: &'a [u8]) -> Self {
        Self {
            record_type_id,
            record_format_version: Self::RECORD_FORMAT_VERSION,
            record_data,
        }
    }

    /// The Manufacturer ID and OEM data of an OEM Record, or `None` for other record types or records shorter than
    /// the Manufacturer ID.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 18.7, Table 18-11
    #[must_use]
    pub fn oem_record(&self) -> Option<OemRecord<'a>> {
        if self.record_type_id < 0xC0 {
            return None;
        }
        let ([id_0, id_1, id_2], oem_data) = self.record_data.split_first_chunk::<3>()?;
        Some(OemRecord {
            manufacturer_id: u32::from_le_bytes([*id_0, *id_1, *id_2, 0]),
            oem_data,
        })
    }
}

/// Data of an OEM Record (Record Types `C0h`-`FFh`).
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 18.7, Table 18-11
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OemRecord<'a> {
    /// Manufacturer ID, as in the Get Device ID command.
    pub manufacturer_id: u32,
    /// OEM data, as specified by the party identified by the Manufacturer ID.
    pub oem_data: &'a [u8],
}

/// Records in the MultiRecord Area, in order.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 16
#[derive(Clone, Copy)]
pub struct MultiRecords<'a>(MultiRecordsSource<'a>);

#[derive(Debug, Clone, Copy)]
enum MultiRecordsSource<'a> {
    /// Records supplied for encoding.
    Records(&'a [MultiRecord<'a>]),
    /// Validated encoded records read from the MultiRecord Area, ending with the End of List record.
    Encoded(&'a [u8]),
}

impl MultiRecords<'static> {
    /// No MultiRecord Area.
    pub const NONE: Self = Self(MultiRecordsSource::Records(&[]));
}

impl<'a> MultiRecords<'a> {
    /// Records to encode, in order.
    #[must_use]
    pub const fn new(records: &'a [MultiRecord<'a>]) -> Self {
        Self(MultiRecordsSource::Records(records))
    }

    /// Iterate over the records in order.
    #[must_use]
    pub const fn iter(&self) -> MultiRecordsIter<'a> {
        MultiRecordsIter(self.0)
    }

    /// Whether there are no records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self.0 {
            MultiRecordsSource::Records(records) => records.is_empty(),
            MultiRecordsSource::Encoded(data) => data.is_empty(),
        }
    }
}

impl<'a> IntoIterator for MultiRecords<'a> {
    type Item = MultiRecord<'a>;
    type IntoIter = MultiRecordsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &MultiRecords<'a> {
    type Item = MultiRecord<'a>;
    type IntoIter = MultiRecordsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl PartialEq for MultiRecords<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for MultiRecords<'_> {}

impl core::fmt::Debug for MultiRecords<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over [`MultiRecords`].
#[derive(Debug, Clone)]
pub struct MultiRecordsIter<'a>(MultiRecordsSource<'a>);

impl<'a> Iterator for MultiRecordsIter<'a> {
    type Item = MultiRecord<'a>;

    fn next(&mut self) -> Option<MultiRecord<'a>> {
        match &mut self.0 {
            MultiRecordsSource::Records(records) => {
                let remaining: &'a [MultiRecord<'a>] = records;
                let (&record, rest) = remaining.split_first()?;
                *records = rest;
                Some(record)
            }
            MultiRecordsSource::Encoded(data) => {
                let remaining: &'a [u8] = data;
                let (record, rest, _) = split_record(remaining)?;
                *data = rest;
                Some(record)
            }
        }
    }
}

/// Chassis Info Area.
///
/// The area has no Language Code, so its fields are always encoded as if the Language Code were English.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 10, Table 10-1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChassisInfoArea<'a> {
    /// Chassis Type, from the SMBIOS System Enclosure or Chassis Types enumeration.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 14
    pub chassis_type: u8,
    /// Chassis Part Number.
    pub chassis_part_number: FruField<'a>,
    /// Chassis Serial Number.
    pub chassis_serial_number: FruField<'a>,
    /// Custom Chassis Info fields.
    pub custom_chassis_info_fields: CustomFields<'a>,
}

/// Board Info Area.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 11, Table 11-1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardInfoArea<'a> {
    /// Language Code; `0` and `25` are English.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 15, Table 15-1
    pub language_code: u8,
    /// Mfg. Date / Time.
    pub mfg_date_time: MfgDateTime,
    /// Board Manufacturer.
    pub board_manufacturer: FruField<'a>,
    /// Board Product Name.
    pub board_product_name: FruField<'a>,
    /// Board Serial Number, always encoded as if the Language Code were English.
    pub board_serial_number: FruField<'a>,
    /// Board Part Number.
    pub board_part_number: FruField<'a>,
    /// FRU File ID, always encoded as if the Language Code were English.
    pub fru_file_id: FruField<'a>,
    /// Additional custom Mfg. Info fields.
    pub additional_custom_mfg_info_fields: CustomFields<'a>,
}

/// Product Info Area.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 12, Table 12-1
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductInfoArea<'a> {
    /// Language Code; `0` and `25` are English.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 15, Table 15-1
    pub language_code: u8,
    /// Manufacturer Name.
    pub manufacturer_name: FruField<'a>,
    /// Product Name.
    pub product_name: FruField<'a>,
    /// Product Part/Model Number.
    pub product_part_model_number: FruField<'a>,
    /// Product Version.
    pub product_version: FruField<'a>,
    /// Product Serial Number, always encoded as if the Language Code were English.
    pub product_serial_number: FruField<'a>,
    /// Asset Tag.
    pub asset_tag: FruField<'a>,
    /// FRU File ID.
    pub fru_file_id: FruField<'a>,
    /// Custom product info area fields.
    pub custom_product_info_area_fields: CustomFields<'a>,
}

/// Encoded FRU Information in a fixed-capacity buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FruInformation<const N: usize = DEFAULT_FRU_INFORMATION_CAPACITY> {
    bytes: Vec<u8, N>,
}

impl<const N: usize> FruInformation<N> {
    /// Encode a Common Header followed by each area that is present, in FRU Information Layout order.
    ///
    /// An empty `multi_record_area` leaves the MultiRecord Area out.
    ///
    /// Reference: Platform Management FRU Information Storage Definition v1.0, Section 17, Table 17-1
    ///
    /// # Errors
    ///
    /// - [`FruEncodeError::FieldTooLong`] if a field has more than 63 data bytes.
    /// - [`FruEncodeError::InvalidFieldLength`] if a type code `11b` field has one data byte, or a 2-byte UNICODE
    ///   field has an odd length.
    /// - [`FruEncodeError::LanguageMismatch`] if a type code `11b` field does not match its Language Code.
    /// - [`FruEncodeError::AreaTooLarge`] if an area length or starting offset exceeds `FFh` 8-byte blocks.
    /// - [`FruEncodeError::BufferTooSmall`] if the result does not fit in `N` bytes.
    /// - [`FruEncodeError::RecordTooLong`] if a MultiRecord has more than 255 data bytes.
    /// - [`FruEncodeError::InvalidRecordFormatVersion`] if a MultiRecord Record Format version exceeds `Fh`.
    pub fn build(
        chassis_info_area: Option<&ChassisInfoArea<'_>>,
        board_info_area: Option<&BoardInfoArea<'_>>,
        product_info_area: Option<&ProductInfoArea<'_>>,
        multi_record_area: MultiRecords<'_>,
    ) -> Result<Self, FruEncodeError> {
        let mut bytes = Vec::new();
        push(&mut bytes, &[0; COMMON_HEADER_LEN])?;
        let mut header = [FORMAT_VERSION, 0, 0, 0, 0, 0, 0, 0];

        if let Some(area) = chassis_info_area {
            header[2] = encode_area(
                &mut bytes,
                &[area.chassis_type],
                true,
                &[
                    (area.chassis_part_number, FieldLanguage::English),
                    (area.chassis_serial_number, FieldLanguage::English),
                ],
                area.custom_chassis_info_fields,
            )?;
        }

        if let Some(area) = board_info_area {
            let [date_0, date_1, date_2, _] = area.mfg_date_time.minutes().to_le_bytes();
            header[3] = encode_area(
                &mut bytes,
                &[area.language_code, date_0, date_1, date_2],
                is_english(area.language_code),
                &[
                    (area.board_manufacturer, FieldLanguage::Area),
                    (area.board_product_name, FieldLanguage::Area),
                    (area.board_serial_number, FieldLanguage::English),
                    (area.board_part_number, FieldLanguage::Area),
                    (area.fru_file_id, FieldLanguage::English),
                ],
                area.additional_custom_mfg_info_fields,
            )?;
        }

        if let Some(area) = product_info_area {
            header[4] = encode_area(
                &mut bytes,
                &[area.language_code],
                is_english(area.language_code),
                &[
                    (area.manufacturer_name, FieldLanguage::Area),
                    (area.product_name, FieldLanguage::Area),
                    (area.product_part_model_number, FieldLanguage::Area),
                    (area.product_version, FieldLanguage::Area),
                    (area.product_serial_number, FieldLanguage::English),
                    (area.asset_tag, FieldLanguage::Area),
                    (area.fru_file_id, FieldLanguage::Area),
                ],
                area.custom_product_info_area_fields,
            )?;
        }

        if !multi_record_area.is_empty() {
            header[5] = encode_multi_record_area(&mut bytes, multi_record_area)?;
        }

        header[7] = zero_checksum(&header[..7]);
        bytes[..COMMON_HEADER_LEN].copy_from_slice(&header);
        Ok(Self { bytes })
    }

    /// Encoded FRU Information bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Length of the encoded FRU Information in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the encoded FRU Information is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// Zero-copy view of FRU Information with a validated Common Header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FruInformationRef<'a> {
    bytes: &'a [u8],
    header: CommonHeader,
}

impl<'a> FruInformationRef<'a> {
    /// Validate the Common Header and return a view of the FRU Information.
    ///
    /// Areas are validated when they are read.
    ///
    /// # Errors
    ///
    /// - [`FruDecodeError::InformationTooShort`] if `bytes` is shorter than the Common Header.
    /// - [`FruDecodeError::UnsupportedVersion`] if the Common Header format version is not `1h`.
    /// - [`FruDecodeError::InvalidChecksum`] if the Common Header fails its zero checksum.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FruDecodeError> {
        let header: &[u8; COMMON_HEADER_LEN] = bytes
            .first_chunk()
            .ok_or(FruDecodeError::InformationTooShort)?;
        if header[0] != FORMAT_VERSION {
            return Err(FruDecodeError::UnsupportedVersion(header[0]));
        }
        if !valid_checksum(header) {
            return Err(FruDecodeError::InvalidChecksum);
        }
        let offset = |blocks: u8| (blocks != 0).then(|| usize::from(blocks) * AREA_BLOCK_LEN);
        Ok(Self {
            bytes,
            header: CommonHeader {
                internal_use_area_starting_offset: offset(header[1]),
                chassis_info_area_starting_offset: offset(header[2]),
                board_area_starting_offset: offset(header[3]),
                product_info_area_starting_offset: offset(header[4]),
                multi_record_area_starting_offset: offset(header[5]),
            },
        })
    }

    /// The decoded Common Header.
    #[must_use]
    pub const fn common_header(&self) -> CommonHeader {
        self.header
    }

    /// Read the Chassis Info Area, or `None` if it is not present.
    ///
    /// # Errors
    ///
    /// - [`FruDecodeError::AreaOutOfBounds`] if the area extends past the end of the input.
    /// - [`FruDecodeError::UnsupportedVersion`] if the area format version is not `1h`.
    /// - [`FruDecodeError::InvalidChecksum`] if the area fails its zero checksum.
    /// - [`FruDecodeError::InvalidField`] if a field is truncated, a predefined field is missing, or `C1h` (end of
    ///   fields) is missing.
    pub fn chassis_info_area(&self) -> Result<Option<ChassisInfoArea<'a>>, FruDecodeError> {
        let Some(area) = self.area(self.header.chassis_info_area_starting_offset)? else {
            return Ok(None);
        };
        let mut fields = FieldCursor::new(area, 3, true);
        Ok(Some(ChassisInfoArea {
            chassis_type: area[2],
            chassis_part_number: fields.next(FieldLanguage::English)?,
            chassis_serial_number: fields.next(FieldLanguage::English)?,
            custom_chassis_info_fields: fields.custom_fields()?,
        }))
    }

    /// Read the Board Info Area, or `None` if it is not present.
    ///
    /// # Errors
    ///
    /// - [`FruDecodeError::AreaOutOfBounds`] if the area extends past the end of the input.
    /// - [`FruDecodeError::UnsupportedVersion`] if the area format version is not `1h`.
    /// - [`FruDecodeError::InvalidChecksum`] if the area fails its zero checksum.
    /// - [`FruDecodeError::InvalidField`] if a field is truncated, a predefined field is missing, or `C1h` (end of
    ///   fields) is missing.
    pub fn board_info_area(&self) -> Result<Option<BoardInfoArea<'a>>, FruDecodeError> {
        let Some(area) = self.area(self.header.board_area_starting_offset)? else {
            return Ok(None);
        };
        let language_code = area[2];
        let mut fields = FieldCursor::new(area, 6, is_english(language_code));
        Ok(Some(BoardInfoArea {
            language_code,
            mfg_date_time: MfgDateTime(u32::from_le_bytes([area[3], area[4], area[5], 0])),
            board_manufacturer: fields.next(FieldLanguage::Area)?,
            board_product_name: fields.next(FieldLanguage::Area)?,
            board_serial_number: fields.next(FieldLanguage::English)?,
            board_part_number: fields.next(FieldLanguage::Area)?,
            fru_file_id: fields.next(FieldLanguage::English)?,
            additional_custom_mfg_info_fields: fields.custom_fields()?,
        }))
    }

    /// Read the Product Info Area, or `None` if it is not present.
    ///
    /// # Errors
    ///
    /// - [`FruDecodeError::AreaOutOfBounds`] if the area extends past the end of the input.
    /// - [`FruDecodeError::UnsupportedVersion`] if the area format version is not `1h`.
    /// - [`FruDecodeError::InvalidChecksum`] if the area fails its zero checksum.
    /// - [`FruDecodeError::InvalidField`] if a field is truncated, a predefined field is missing, or `C1h` (end of
    ///   fields) is missing.
    pub fn product_info_area(&self) -> Result<Option<ProductInfoArea<'a>>, FruDecodeError> {
        let Some(area) = self.area(self.header.product_info_area_starting_offset)? else {
            return Ok(None);
        };
        let language_code = area[2];
        let mut fields = FieldCursor::new(area, 3, is_english(language_code));
        Ok(Some(ProductInfoArea {
            language_code,
            manufacturer_name: fields.next(FieldLanguage::Area)?,
            product_name: fields.next(FieldLanguage::Area)?,
            product_part_model_number: fields.next(FieldLanguage::Area)?,
            product_version: fields.next(FieldLanguage::Area)?,
            product_serial_number: fields.next(FieldLanguage::English)?,
            asset_tag: fields.next(FieldLanguage::Area)?,
            fru_file_id: fields.next(FieldLanguage::Area)?,
            custom_product_info_area_fields: fields.custom_fields()?,
        }))
    }

    /// Read the MultiRecord Area, or `None` if it is not present.
    ///
    /// # Errors
    ///
    /// - [`FruDecodeError::AreaOutOfBounds`] if a record extends past the end of the input, or no record has End of
    ///   List set.
    /// - [`FruDecodeError::InvalidChecksum`] if a record header or record data fails its zero checksum.
    pub fn multi_record_area(&self) -> Result<Option<MultiRecords<'a>>, FruDecodeError> {
        let Some(offset) = self.header.multi_record_area_starting_offset else {
            return Ok(None);
        };
        let area = self
            .bytes
            .get(offset..)
            .ok_or(FruDecodeError::AreaOutOfBounds)?;
        let mut rest = area;
        loop {
            let header = rest
                .first_chunk::<MULTI_RECORD_HEADER_LEN>()
                .ok_or(FruDecodeError::AreaOutOfBounds)?;
            if !valid_checksum(header) {
                return Err(FruDecodeError::InvalidChecksum);
            }
            let (record, remaining, end_of_list) =
                split_record(rest).ok_or(FruDecodeError::AreaOutOfBounds)?;
            if byte_sum(record.record_data).wrapping_add(header[3]) != 0 {
                return Err(FruDecodeError::InvalidChecksum);
            }
            rest = remaining;
            if end_of_list {
                break;
            }
        }
        Ok(Some(MultiRecords(MultiRecordsSource::Encoded(
            &area[..area.len() - rest.len()],
        ))))
    }

    fn area(&self, starting_offset: Option<usize>) -> Result<Option<&'a [u8]>, FruDecodeError> {
        starting_offset
            .map(|offset| area_bytes(self.bytes, offset))
            .transpose()
    }
}

/// How a field interprets type code `11b`.
#[derive(Clone, Copy)]
enum FieldLanguage {
    /// Follows the area's Language Code.
    Area,
    /// Always encoded as if the Language Code were English.
    English,
}

impl FieldLanguage {
    const fn is_english(self, area_is_english: bool) -> bool {
        match self {
            Self::Area => area_is_english,
            Self::English => true,
        }
    }
}

/// Reads the fields of an area in order.
struct FieldCursor<'a> {
    data: &'a [u8],
    area_is_english: bool,
}

impl<'a> FieldCursor<'a> {
    /// Start after `fixed_len` bytes of fixed fields and stop before the area checksum.
    fn new(area: &'a [u8], fixed_len: usize, area_is_english: bool) -> Self {
        Self {
            data: &area[fixed_len..area.len() - 1],
            area_is_english,
        }
    }

    fn next(&mut self, language: FieldLanguage) -> Result<FruField<'a>, FruDecodeError> {
        let (field, remaining) = split_field(self.data, language.is_english(self.area_is_english))
            .ok_or(FruDecodeError::InvalidField)?;
        self.data = remaining;
        Ok(field)
    }

    /// Validate the custom fields that remain before `C1h` (end of fields).
    fn custom_fields(self) -> Result<CustomFields<'a>, FruDecodeError> {
        let mut rest = self.data;
        while let Some((_, remaining)) = split_field(rest, self.area_is_english) {
            rest = remaining;
        }
        if rest.first() != Some(&END_OF_FIELDS) {
            return Err(FruDecodeError::InvalidField);
        }
        Ok(CustomFields(CustomFieldsSource::Encoded {
            data: &self.data[..self.data.len() - rest.len()],
            area_is_english: self.area_is_english,
        }))
    }
}

/// Split the next field from `data`, or return `None` at `C1h` (end of fields) or truncated data.
fn split_field(data: &[u8], english: bool) -> Option<(FruField<'_>, &[u8])> {
    let (&type_length, rest) = data.split_first()?;
    if type_length == END_OF_FIELDS {
        return None;
    }
    let (field_data, remaining) =
        rest.split_at_checked(usize::from(type_length & MAX_FIELD_DATA_LEN))?;
    let field = match type_length >> TYPE_CODE_SHIFT {
        0b00 => FruField::Binary(field_data),
        0b01 => FruField::BcdPlus(field_data),
        0b10 => FruField::SixBitAscii(field_data),
        _ if english => FruField::AsciiLatin1(field_data),
        _ => FruField::Unicode(field_data),
    };
    Some((field, remaining))
}

/// Language Codes `0` and `25` are English.
///
/// Reference: Platform Management FRU Information Storage Definition v1.0, Section 15, Table 15-1
const fn is_english(language_code: u8) -> bool {
    matches!(language_code, 0 | 25)
}

/// Validate the area at `offset` and return it, including its trailing checksum.
fn area_bytes(bytes: &[u8], offset: usize) -> Result<&[u8], FruDecodeError> {
    let [format_version, length_blocks] = *bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk::<2>)
        .ok_or(FruDecodeError::AreaOutOfBounds)?;
    if format_version != FORMAT_VERSION {
        return Err(FruDecodeError::UnsupportedVersion(format_version));
    }
    let length = usize::from(length_blocks) * AREA_BLOCK_LEN;
    if length == 0 {
        return Err(FruDecodeError::AreaOutOfBounds);
    }
    let area = bytes
        .get(offset..offset + length)
        .ok_or(FruDecodeError::AreaOutOfBounds)?;
    if !valid_checksum(area) {
        return Err(FruDecodeError::InvalidChecksum);
    }
    Ok(area)
}

/// Append an area and return its starting offset in 8-byte blocks.
fn encode_area<const N: usize>(
    out: &mut Vec<u8, N>,
    fixed_fields: &[u8],
    area_is_english: bool,
    fields: &[(FruField<'_>, FieldLanguage)],
    custom_fields: CustomFields<'_>,
) -> Result<u8, FruEncodeError> {
    let start = out.len();
    let starting_offset =
        u8::try_from(start / AREA_BLOCK_LEN).map_err(|_| FruEncodeError::AreaTooLarge)?;
    push(out, &[FORMAT_VERSION, 0])?;
    push(out, fixed_fields)?;
    for &(field, language) in fields {
        push_field(out, field, language.is_english(area_is_english))?;
    }
    for field in custom_fields {
        push_field(out, field, area_is_english)?;
    }
    push(out, &[END_OF_FIELDS])?;
    while !(out.len() - start + 1).is_multiple_of(AREA_BLOCK_LEN) {
        push(out, &[0])?;
    }
    out[start + 1] = u8::try_from((out.len() - start + 1) / AREA_BLOCK_LEN)
        .map_err(|_| FruEncodeError::AreaTooLarge)?;
    let checksum = zero_checksum(&out[start..]);
    push(out, &[checksum])?;
    Ok(starting_offset)
}

fn push_field<const N: usize>(
    out: &mut Vec<u8, N>,
    field: FruField<'_>,
    english: bool,
) -> Result<(), FruEncodeError> {
    let data = field.data();
    let length = u8::try_from(data.len())
        .ok()
        .filter(|&length| length <= MAX_FIELD_DATA_LEN)
        .ok_or(FruEncodeError::FieldTooLong)?;
    match field {
        FruField::AsciiLatin1(_) | FruField::Unicode(_) if length == 1 => {
            return Err(FruEncodeError::InvalidFieldLength);
        }
        FruField::Unicode(_) if !length.is_multiple_of(2) => {
            return Err(FruEncodeError::InvalidFieldLength)
        }
        FruField::AsciiLatin1(_) if !english && length != 0 => {
            return Err(FruEncodeError::LanguageMismatch)
        }
        FruField::Unicode(_) if english && length != 0 => {
            return Err(FruEncodeError::LanguageMismatch)
        }
        _ => {}
    }
    push(out, &[(field.type_code() << TYPE_CODE_SHIFT) | length])?;
    push(out, data)
}

fn push<const N: usize>(out: &mut Vec<u8, N>, bytes: &[u8]) -> Result<(), FruEncodeError> {
    out.extend_from_slice(bytes)
        .map_err(|()| FruEncodeError::BufferTooSmall)
}

/// Split the next record from `data` and report whether it has End of List set, or return `None` for truncated data.
fn split_record(data: &[u8]) -> Option<(MultiRecord<'_>, &[u8], bool)> {
    let (header, rest) = data.split_first_chunk::<MULTI_RECORD_HEADER_LEN>()?;
    let (record_data, remaining) = rest.split_at_checked(usize::from(header[2]))?;
    let record = MultiRecord {
        record_type_id: header[0],
        record_format_version: header[1] & RECORD_FORMAT_VERSION_MASK,
        record_data,
    };
    Some((record, remaining, header[1] & END_OF_LIST != 0))
}

/// Append the MultiRecord Area and return its starting offset in 8-byte blocks.
fn encode_multi_record_area<const N: usize>(
    out: &mut Vec<u8, N>,
    records: MultiRecords<'_>,
) -> Result<u8, FruEncodeError> {
    let starting_offset =
        u8::try_from(out.len() / AREA_BLOCK_LEN).map_err(|_| FruEncodeError::AreaTooLarge)?;
    let mut records = records.iter().peekable();
    while let Some(record) = records.next() {
        let length =
            u8::try_from(record.record_data.len()).map_err(|_| FruEncodeError::RecordTooLong)?;
        if record.record_format_version > RECORD_FORMAT_VERSION_MASK {
            return Err(FruEncodeError::InvalidRecordFormatVersion);
        }
        let end_of_list = if records.peek().is_none() {
            END_OF_LIST
        } else {
            0
        };
        let mut header = [
            record.record_type_id,
            end_of_list | record.record_format_version,
            length,
            zero_checksum(record.record_data),
            0,
        ];
        header[4] = zero_checksum(&header[..4]);
        push(out, &header)?;
        push(out, record.record_data)?;
    }
    Ok(starting_offset)
}

fn byte_sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |sum, &byte| sum.wrapping_add(byte))
}

fn zero_checksum(bytes: &[u8]) -> u8 {
    byte_sum(bytes).wrapping_neg()
}

fn valid_checksum(bytes: &[u8]) -> bool {
    byte_sum(bytes) == 0
}

#[cfg(test)]
mod tests {
    use super::{
        zero_checksum, BoardInfoArea, ChassisInfoArea, CustomFields, FruDecodeError,
        FruEncodeError, FruField, FruInformation, FruInformationRef, MfgDateTime, MultiRecord,
        MultiRecords, OemRecord, ProductInfoArea,
    };

    fn ascii(text: &'static str) -> FruField<'static> {
        FruField::ascii(text).expect("test text is ASCII")
    }

    fn board_info_area() -> BoardInfoArea<'static> {
        BoardInfoArea {
            language_code: 0,
            mfg_date_time: MfgDateTime::from_minutes(0x01_02_03).unwrap(),
            board_manufacturer: ascii("Example Corp"),
            board_product_name: ascii("Example Board"),
            board_serial_number: ascii("BSN-0001"),
            board_part_number: ascii("BPN-0001"),
            fru_file_id: FruField::EMPTY,
            additional_custom_mfg_info_fields: CustomFields::NONE,
        }
    }

    fn product_info_area() -> ProductInfoArea<'static> {
        ProductInfoArea {
            language_code: 25,
            manufacturer_name: ascii("Example Corp"),
            product_name: ascii("Example System"),
            product_part_model_number: ascii("PPN-0001"),
            product_version: ascii("A1"),
            product_serial_number: ascii("PSN-0001"),
            asset_tag: FruField::EMPTY,
            fru_file_id: FruField::EMPTY,
            custom_product_info_area_fields: CustomFields::NONE,
        }
    }

    #[test]
    fn areas_round_trip_independently() {
        let chassis = ChassisInfoArea {
            chassis_type: 0x17,
            chassis_part_number: ascii("CPN-0001"),
            chassis_serial_number: ascii("CSN-0001"),
            custom_chassis_info_fields: CustomFields::NONE,
        };
        let board = board_info_area();
        let product = product_info_area();
        let information = FruInformation::<256>::build(
            Some(&chassis),
            Some(&board),
            Some(&product),
            MultiRecords::NONE,
        )
        .unwrap();

        let parsed = FruInformationRef::parse(information.as_bytes()).unwrap();
        let header = parsed.common_header();
        assert_eq!(header.internal_use_area_starting_offset, None);
        assert_eq!(header.chassis_info_area_starting_offset, Some(8));
        assert_eq!(header.multi_record_area_starting_offset, None);
        assert_eq!(parsed.chassis_info_area().unwrap(), Some(chassis));
        assert_eq!(parsed.board_info_area().unwrap(), Some(board));
        assert_eq!(parsed.product_info_area().unwrap(), Some(product));
    }

    #[test]
    fn omitted_areas_are_not_present() {
        let information =
            FruInformation::<256>::build(None, Some(&board_info_area()), None, MultiRecords::NONE)
                .unwrap();

        let parsed = FruInformationRef::parse(information.as_bytes()).unwrap();
        assert_eq!(parsed.common_header().board_area_starting_offset, Some(8));
        assert_eq!(parsed.chassis_info_area().unwrap(), None);
        assert_eq!(parsed.product_info_area().unwrap(), None);
    }

    #[test]
    fn rejects_bad_common_header_checksum_and_version() {
        let information =
            FruInformation::<256>::build(None, Some(&board_info_area()), None, MultiRecords::NONE)
                .unwrap();

        let mut corrupted = [0_u8; 256];
        let len = information.len();
        corrupted[..len].copy_from_slice(information.as_bytes());
        corrupted[7] ^= 0xFF;
        assert_eq!(
            FruInformationRef::parse(&corrupted[..len]),
            Err(FruDecodeError::InvalidChecksum)
        );

        corrupted[..len].copy_from_slice(information.as_bytes());
        corrupted[0] = 0x02;
        assert_eq!(
            FruInformationRef::parse(&corrupted[..len]),
            Err(FruDecodeError::UnsupportedVersion(0x02))
        );
    }

    #[test]
    fn rejects_single_byte_type_11b_fields() {
        let board = BoardInfoArea {
            board_part_number: ascii("A"),
            ..board_info_area()
        };
        assert_eq!(
            FruInformation::<256>::build(None, Some(&board), None, MultiRecords::NONE),
            Err(FruEncodeError::InvalidFieldLength)
        );

        let board = BoardInfoArea {
            board_part_number: FruField::Binary(&[0xA5]),
            ..board_info_area()
        };
        assert!(FruInformation::<256>::build(None, Some(&board), None, MultiRecords::NONE).is_ok());
    }

    #[test]
    fn type_11b_follows_language_code() {
        let non_english = ProductInfoArea {
            language_code: 1,
            ..product_info_area()
        };
        assert_eq!(
            FruInformation::<256>::build(None, None, Some(&non_english), MultiRecords::NONE),
            Err(FruEncodeError::LanguageMismatch)
        );

        let unicode_name = [b'E', 0x00, b'x', 0x00];
        let non_english = ProductInfoArea {
            language_code: 1,
            manufacturer_name: FruField::EMPTY,
            product_name: FruField::Unicode(&unicode_name),
            product_part_model_number: FruField::EMPTY,
            product_version: FruField::EMPTY,
            asset_tag: FruField::EMPTY,
            fru_file_id: FruField::EMPTY,
            ..product_info_area()
        };
        let information =
            FruInformation::<256>::build(None, None, Some(&non_english), MultiRecords::NONE)
                .unwrap();

        let decoded = FruInformationRef::parse(information.as_bytes())
            .unwrap()
            .product_info_area()
            .unwrap()
            .unwrap();
        assert_eq!(decoded.product_name, FruField::Unicode(&unicode_name));
        assert_eq!(
            decoded.product_serial_number.as_ascii_str(),
            Some("PSN-0001")
        );
    }

    #[test]
    fn latin_1_data_decodes_without_ascii_text() {
        let board = BoardInfoArea {
            board_manufacturer: FruField::AsciiLatin1(&[b'M', 0xFC]),
            ..board_info_area()
        };
        let information =
            FruInformation::<256>::build(None, Some(&board), None, MultiRecords::NONE).unwrap();

        let decoded = FruInformationRef::parse(information.as_bytes())
            .unwrap()
            .board_info_area()
            .unwrap()
            .unwrap();
        assert_eq!(
            decoded.board_manufacturer,
            FruField::AsciiLatin1(&[b'M', 0xFC])
        );
        assert_eq!(decoded.board_manufacturer.as_ascii_str(), None);
    }

    #[test]
    fn mfg_date_time_converts_unix_time_within_24_bits() {
        let first_minute = MfgDateTime::from_unix_secs(820_454_400 + 90).unwrap();
        assert_eq!(first_minute.minutes(), 1);
        assert_eq!(first_minute.unix_secs(), Some(820_454_460));
        assert_eq!(MfgDateTime::from_unix_secs(820_454_399), None);

        let last = u64::from(MfgDateTime::MAX_MINUTES);
        assert!(MfgDateTime::from_unix_secs(820_454_400 + last * 60).is_some());
        assert_eq!(
            MfgDateTime::from_unix_secs(820_454_400 + (last + 1) * 60),
            None
        );
        assert_eq!(
            MfgDateTime::from_minutes(MfgDateTime::MAX_MINUTES + 1),
            None
        );
        assert_eq!(MfgDateTime::UNSPECIFIED.unix_secs(), None);
    }

    #[test]
    fn custom_fields_round_trip_in_each_area() {
        let chassis_custom = [ascii("CX-01")];
        let board_custom = [ascii("Lot 7"), FruField::Binary(&[0x01, 0x02, 0x03])];
        let product_custom = [FruField::EMPTY, FruField::BcdPlus(&[0x12, 0x34])];
        let chassis = ChassisInfoArea {
            chassis_type: 0x17,
            chassis_part_number: ascii("CPN-0001"),
            chassis_serial_number: ascii("CSN-0001"),
            custom_chassis_info_fields: CustomFields::new(&chassis_custom),
        };
        let board = BoardInfoArea {
            additional_custom_mfg_info_fields: CustomFields::new(&board_custom),
            ..board_info_area()
        };
        let product = ProductInfoArea {
            custom_product_info_area_fields: CustomFields::new(&product_custom),
            ..product_info_area()
        };
        let information = FruInformation::<256>::build(
            Some(&chassis),
            Some(&board),
            Some(&product),
            MultiRecords::NONE,
        )
        .unwrap();

        let parsed = FruInformationRef::parse(information.as_bytes()).unwrap();
        assert_eq!(parsed.chassis_info_area().unwrap(), Some(chassis));
        assert_eq!(parsed.board_info_area().unwrap(), Some(board));
        assert_eq!(parsed.product_info_area().unwrap(), Some(product));
    }

    #[test]
    fn rejects_area_without_end_of_fields() {
        let information =
            FruInformation::<256>::build(None, Some(&board_info_area()), None, MultiRecords::NONE)
                .unwrap();
        let mut corrupted = [0_u8; 256];
        let len = information.len();
        corrupted[..len].copy_from_slice(information.as_bytes());

        let area_end = 8 + usize::from(corrupted[9]) * 8;
        let end_of_fields = 8 + corrupted[8..area_end - 1]
            .iter()
            .rposition(|&byte| byte == 0xC1)
            .unwrap();
        corrupted[end_of_fields] = 0x00;
        corrupted[area_end - 1] = zero_checksum(&corrupted[8..area_end - 1]);

        assert_eq!(
            FruInformationRef::parse(&corrupted[..len])
                .unwrap()
                .board_info_area(),
            Err(FruDecodeError::InvalidField)
        );
    }

    #[test]
    fn multi_record_area_round_trips_with_end_of_list_on_last_record() {
        let records = [
            MultiRecord::new(0xC0, &[0x01, 0x02, 0x03, 0xAA, 0xBB]),
            MultiRecord {
                record_type_id: 0x01,
                record_format_version: 0x02,
                record_data: &[0x80, 0x00, 0x01, 0x02, 0x03, 0x04],
            },
        ];
        let information = FruInformation::<256>::build(
            None,
            Some(&board_info_area()),
            None,
            MultiRecords::new(&records),
        )
        .unwrap();

        let parsed = FruInformationRef::parse(information.as_bytes()).unwrap();
        let offset = parsed
            .common_header()
            .multi_record_area_starting_offset
            .unwrap();
        let bytes = information.as_bytes();
        assert_eq!(bytes[offset + 1], 0x02);
        assert_eq!(bytes[offset + 5 + 5 + 1], 0x82);

        let decoded = parsed.multi_record_area().unwrap().unwrap();
        assert_eq!(decoded, MultiRecords::new(&records));
        let mut decoded = decoded.iter();
        assert_eq!(
            decoded.next().unwrap().oem_record(),
            Some(OemRecord {
                manufacturer_id: 0x03_02_01,
                oem_data: &[0xAA, 0xBB],
            })
        );
        assert_eq!(decoded.next().unwrap().oem_record(), None);
        assert_eq!(decoded.next(), None);
    }

    #[test]
    fn rejects_corrupt_multi_record_area() {
        let records = [MultiRecord::new(0xC0, &[0x01, 0x02, 0x03])];
        let information =
            FruInformation::<256>::build(None, None, None, MultiRecords::new(&records)).unwrap();
        let len = information.len();
        let offset = FruInformationRef::parse(information.as_bytes())
            .unwrap()
            .common_header()
            .multi_record_area_starting_offset
            .unwrap();

        let mut corrupted = [0_u8; 256];
        corrupted[..len].copy_from_slice(information.as_bytes());
        corrupted[offset + 4] ^= 0xFF;
        assert_eq!(
            FruInformationRef::parse(&corrupted[..len])
                .unwrap()
                .multi_record_area(),
            Err(FruDecodeError::InvalidChecksum)
        );

        corrupted[..len].copy_from_slice(information.as_bytes());
        corrupted[offset + 1] &= !0x80;
        corrupted[offset + 4] = zero_checksum(&corrupted[offset..offset + 4]);
        assert_eq!(
            FruInformationRef::parse(&corrupted[..len])
                .unwrap()
                .multi_record_area(),
            Err(FruDecodeError::AreaOutOfBounds)
        );
    }

    #[test]
    fn rejects_unencodable_multi_records() {
        let too_long = [MultiRecord::new(0xC0, &[0; 256])];
        assert_eq!(
            FruInformation::<512>::build(None, None, None, MultiRecords::new(&too_long)),
            Err(FruEncodeError::RecordTooLong)
        );

        let bad_version = [MultiRecord {
            record_type_id: 0xC0,
            record_format_version: 0x10,
            record_data: &[],
        }];
        assert_eq!(
            FruInformation::<256>::build(None, None, None, MultiRecords::new(&bad_version)),
            Err(FruEncodeError::InvalidRecordFormatVersion)
        );
    }
}
