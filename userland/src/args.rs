//! Аргументы на стеке ring 3 и проверка одиночного операнда.
use crate::text;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperandError {
    TooMany,
    InvalidUtf8,
}

/// Аргументы командной строки (argv[0] — имя программы).
#[derive(Clone, Copy)]
pub struct Args {
    argc: usize,
    argv: *const *const u8,
    index: usize,
}

impl Args {
    /// # Safety
    /// `argv` должен указывать на `argc` указателей на строки, завершённые нулём
    /// (так их раскладывает ядро на стеке процесса). Таблица должна быть
    /// доступна до конца использования Args и всех его копий, строки неизменны
    /// и доступны до завершения процесса.
    pub unsafe fn new(argc: usize, argv: *const *const u8) -> Self {
        Args {
            argc,
            argv,
            index: 0,
        }
    }

    /// Количество аргументов.
    pub fn count(&self) -> usize {
        self.argc
    }

    /// Ноль или один аргумент после имени программы. Пустая строка
    /// остаётся аргументом. Повреждённая строка не включает путь по умолчанию.
    pub fn operand(&self) -> Result<Option<&'static str>, OperandError> {
        match self.argc {
            0 | 1 => Ok(None),
            2 => self.get(1).map(Some).ok_or(OperandError::InvalidUtf8),
            _ => Err(OperandError::TooMany),
        }
    }

    /// Десятичный аргумент без знака, не подменяет ошибку значением.
    pub fn decimal_u64(&self, index: usize) -> Result<u64, text::DecimalError> {
        let arg = self.get(index);
        if arg.is_none() && index < self.argc {
            return Err(text::DecimalError::InvalidUtf8);
        }
        text::parse_optional_decimal_u64(arg)
    }

    /// Аргумент по индексу.
    pub fn get(&self, index: usize) -> Option<&'static str> {
        if index >= self.argc {
            return None;
        }
        // SAFETY: инвариант конструктора — argv[index] указывает на строку с нулём в конце.
        unsafe {
            let ptr = *self.argv.add(index);
            let mut len = 0;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            core::str::from_utf8(core::slice::from_raw_parts(ptr, len)).ok()
        }
    }
}

impl Iterator for Args {
    type Item = &'static str;
    fn next(&mut self) -> Option<&'static str> {
        let item = self.get(self.index);
        self.index += 1;
        item
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operand_keeps_utf8_and_spaces_and_reports_bad_argv() {
        let path = "/docs/Ёж  тест &.TxT\0";
        let table = [b"notes\0".as_ptr(), path.as_ptr(), b"extra\0".as_ptr()];
        for (argc, expected) in [
            (0, Ok(None)),
            (1, Ok(None)),
            (2, Ok(Some("/docs/Ёж  тест &.TxT"))),
            (3, Err(OperandError::TooMany)),
        ] {
            // SAFETY: argc <= 3, таблица живёт до конца проверки, строки
            // статические, все три завершаются NUL.
            let args = unsafe { Args::new(argc, table.as_ptr()) };
            assert_eq!(Args::count(&args), argc);
            assert_eq!(args.operand(), expected);
        }
        for (bytes, expected) in [
            (&b"\0"[..], Ok(Some(""))),
            (&b"\xd0\0"[..], Err(OperandError::InvalidUtf8)),
        ] {
            let table = [b"notes\0".as_ptr(), bytes.as_ptr()];
            // SAFETY: таблица из двух указателей живёт во время вызова,
            // оба массива байтов статические с завершающим NUL.
            let args = unsafe { Args::new(2, table.as_ptr()) };
            assert_eq!(args.operand(), expected);
        }
    }
}
