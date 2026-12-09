//! 时间工具：输出带本地时区偏移的 ISO-8601 时间戳与文件名时间戳。
//!
//! 用 `time` crate 取本地时区；取不到（无 tz 数据等）时退化为 UTC，
//! 保证功能可用而不是直接失败。

use time::{Date, Month, OffsetDateTime};

#[derive(Debug, Clone, Copy)]
pub struct Stamp {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// 本地时区相对 UTC 的偏移（秒）
    pub offset_secs: i32,
}

impl Stamp {
    pub fn now() -> Self {
        let odt = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
        Self {
            year: odt.year(),
            month: u8::from(odt.month()),
            day: odt.day(),
            hour: odt.hour(),
            minute: odt.minute(),
            second: odt.second(),
            offset_secs: odt.offset().whole_seconds(),
        }
    }

    /// `2026-12-09T16:15:00+08:00`
    pub fn iso8601(&self) -> String {
        let (sign, abs) = if self.offset_secs < 0 {
            ('-', -self.offset_secs)
        } else {
            ('+', self.offset_secs)
        };
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
            sign,
            abs / 3600,
            (abs % 3600) / 60
        )
    }

    /// `20261209-161500`（用于输出目录名）
    pub fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// 校验「年月日」是否为合法日期（含闰年规则）。
pub fn valid_date(year: i32, month: u32, day: u32) -> bool {
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    let Ok(m) = Month::try_from(month as u8) else {
        return false;
    };
    Date::from_calendar_date(year, m, day as u8).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert!(valid_date(1990, 1, 1));
        assert!(valid_date(2000, 2, 29), "2000 是闰年");
        assert!(!valid_date(1900, 2, 29), "1900 不是闰年");
        assert!(!valid_date(1990, 2, 30));
        assert!(!valid_date(1990, 13, 1));
        assert!(!valid_date(1899, 1, 1));
        assert!(!valid_date(2100, 1, 1));
    }

    #[test]
    fn iso_format() {
        let s = Stamp {
            year: 2026,
            month: 12,
            day: 9,
            hour: 16,
            minute: 15,
            second: 0,
            offset_secs: 8 * 3600,
        };
        assert_eq!(s.iso8601(), "2026-12-09T16:15:00+08:00");
        assert_eq!(s.compact(), "20261209-161500");

        let neg = Stamp {
            offset_secs: -(5 * 3600 + 30 * 60),
            ..s
        };
        assert_eq!(neg.iso8601(), "2026-12-09T16:15:00-05:30");
    }
}
