//! Random password generator.
//!
//! Characters are drawn from the operating system's CSPRNG ([`rand_core::OsRng`]) with
//! rejection sampling, so every character of the chosen set is equally likely. Every chosen
//! character class appears at least once (like KeePassXC's "include characters from every
//! group"), and the result is shuffled so those guaranteed characters are not at fixed places.

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
/// The printable ASCII punctuation KeePassXC uses for "special characters".
pub const SYMBOLS: &str = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
/// Characters that are easy to confuse with each other ("look-alike" in KeePassXC).
pub const AMBIGUOUS: &str = "0O1lI|";

pub const MIN_LENGTH: usize = 4;
pub const MAX_LENGTH: usize = 128;

/// What a generated password is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GeneratorError {
    #[error("请至少选择一种字符")]
    NoCharacterSet,
    #[error("密码长度要在 {MIN_LENGTH} 到 {MAX_LENGTH} 之间")]
    BadLength,
}

impl PasswordOptions {
    /// The character classes in use, each without the ambiguous characters when excluded.
    fn classes(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| {
            set.chars()
                .filter(|c| !(self.exclude_ambiguous && AMBIGUOUS.contains(*c)))
                .collect()
        })
        .collect()
    }

    fn check(&self) -> Result<Vec<Vec<char>>, GeneratorError> {
        if !(MIN_LENGTH..=MAX_LENGTH).contains(&self.length) {
            return Err(GeneratorError::BadLength);
        }
        let classes = self.classes();
        if classes.is_empty() {
            return Err(GeneratorError::NoCharacterSet);
        }
        Ok(classes)
    }

    /// Number of distinct characters a password can contain.
    pub fn alphabet_size(&self) -> usize {
        self.classes().iter().map(Vec::len).sum()
    }

    /// Strength estimate in bits: `length × log2(alphabet size)` (0 when the options are
    /// invalid). Requiring every class slightly lowers the real value; it is shown as "about".
    pub fn entropy_bits(&self) -> f64 {
        if self.check().is_err() {
            return 0.0;
        }
        self.length as f64 * (self.alphabet_size() as f64).log2()
    }
}

/// A uniformly random index below `n` (rejection sampling, no modulo bias).
fn index(rng: &mut impl RngCore, n: usize) -> usize {
    let n = n as u32;
    // The largest multiple of n that fits in u32; values at or above it are redrawn.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = rng.next_u32();
        if v < zone {
            return (v % n) as usize;
        }
    }
}

/// Generate a password with the operating system's random number generator.
pub fn generate_password(o: &PasswordOptions) -> Result<Zeroizing<String>, GeneratorError> {
    generate_with(&mut OsRng, o)
}

/// Generate a password with the given random source (tests pass a seeded one).
pub fn generate_with(
    rng: &mut impl RngCore,
    o: &PasswordOptions,
) -> Result<Zeroizing<String>, GeneratorError> {
    let classes = o.check()?;
    if o.length < classes.len() {
        return Err(GeneratorError::BadLength);
    }
    let all: Vec<char> = classes.iter().flatten().copied().collect();
    let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(o.length));
    for class in &classes {
        chars.push(class[index(rng, class.len())]);
    }
    while chars.len() < o.length {
        chars.push(all[index(rng, all.len())]);
    }
    // Fisher–Yates shuffle.
    for i in (1..chars.len()).rev() {
        let j = index(rng, i + 1);
        chars.swap(i, j);
    }
    let mut out = Zeroizing::new(String::with_capacity(o.length));
    out.extend(chars.iter());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic generator (xorshift) so the tests are repeatable.
    struct Xorshift(u64);

    impl RngCore for Xorshift {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest {
                *b = self.next_u32() as u8;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    #[test]
    fn length_and_every_chosen_class_are_respected() {
        let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
        for length in [4, 5, 20, 64, MAX_LENGTH] {
            let o = PasswordOptions {
                length,
                ..PasswordOptions::default()
            };
            for _ in 0..50 {
                let p = generate_with(&mut rng, &o).unwrap();
                assert_eq!(p.chars().count(), length);
                assert!(p.chars().any(|c| LOWERCASE.contains(c)));
                assert!(p.chars().any(|c| UPPERCASE.contains(c)));
                assert!(p.chars().any(|c| DIGITS.contains(c)));
                assert!(p.chars().any(|c| SYMBOLS.contains(c)));
            }
        }
    }

    #[test]
    fn only_chosen_characters_are_used() {
        let mut rng = Xorshift(42);
        let o = PasswordOptions {
            length: 64,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            exclude_ambiguous: true,
        };
        for _ in 0..50 {
            let p = generate_with(&mut rng, &o).unwrap();
            assert!(p.chars().all(|c| "23456789".contains(c)), "{}", *p);
        }
        assert_eq!(o.alphabet_size(), 8);
        let o = PasswordOptions {
            exclude_ambiguous: true,
            ..PasswordOptions::default()
        };
        for _ in 0..50 {
            let p = generate_with(&mut rng, &o).unwrap();
            assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
        }
    }

    #[test]
    fn invalid_options_are_rejected() {
        let none = PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordOptions::default()
        };
        assert_eq!(
            generate_password(&none).unwrap_err(),
            GeneratorError::NoCharacterSet
        );
        for length in [0, MIN_LENGTH - 1, MAX_LENGTH + 1] {
            let o = PasswordOptions {
                length,
                ..PasswordOptions::default()
            };
            assert_eq!(
                generate_password(&o).unwrap_err(),
                GeneratorError::BadLength
            );
            assert_eq!(o.entropy_bits(), 0.0);
        }
    }

    #[test]
    fn characters_are_roughly_uniform() {
        // 10 digits, 20 000 draws: each digit should come up about 2 000 times.
        let mut rng = Xorshift(7);
        let o = PasswordOptions {
            length: 100,
            lowercase: false,
            uppercase: false,
            digits: true,
            symbols: false,
            exclude_ambiguous: false,
        };
        let mut counts = [0usize; 10];
        for _ in 0..200 {
            for c in generate_with(&mut rng, &o).unwrap().chars() {
                counts[c.to_digit(10).unwrap() as usize] += 1;
            }
        }
        assert!(
            counts.iter().all(|&n| (1700..2300).contains(&n)),
            "{counts:?}"
        );
    }

    #[test]
    fn os_random_passwords_differ_and_entropy_is_reported() {
        let o = PasswordOptions::default();
        let a = generate_password(&o).unwrap();
        let b = generate_password(&o).unwrap();
        assert_ne!(*a, *b);
        // 26 + 26 + 10 + 32 = 94 characters, 20 long: about 131 bits.
        assert_eq!(o.alphabet_size(), 94);
        assert!((o.entropy_bits() - 131.09).abs() < 0.1);
    }
}
