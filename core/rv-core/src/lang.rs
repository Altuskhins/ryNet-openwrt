use std::sync::atomic::{AtomicBool, Ordering};

static EN: AtomicBool = AtomicBool::new(false);

pub fn set_english(on: bool) {
    EN.store(on, Ordering::Relaxed);
}

pub fn english() -> bool {
    EN.load(Ordering::Relaxed)
}

pub fn code() -> &'static str {
    t("ru", "en")
}

pub fn t(ru: &'static str, en: &'static str) -> &'static str {
    if english() { en } else { ru }
}

#[macro_export]
macro_rules! tr {
    ($ru:literal, $en:literal $(, $a:expr)* $(,)?) => {
        if $crate::lang::english() { format!($en $(, $a)*) } else { format!($ru $(, $a)*) }
    };
}

pub fn forms<'a>(n: usize, one: &'a str, few: &'a str, many: &'a str, en_one: &'a str, en: &'a str) -> &'a str {
    if english() {
        return if n == 1 { en_one } else { en };
    }
    match (n % 10, n % 100) {
        (1, x) if x != 11 => one,
        (2..=4, x) if !(12..=14).contains(&x) => few,
        _ => many,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn russian_forms_follow_the_number() {
        let port = |n| super::forms(n, "порт", "порта", "портов", "port", "ports");
        assert_eq!([0, 1, 2, 5, 11, 12, 21, 1050].map(port), ["портов", "порт", "порта", "портов", "портов", "портов", "порт", "портов"]);
    }
}
