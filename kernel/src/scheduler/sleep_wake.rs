//! Причина завершения одного нативного SYS_SLEEP; защищена замком SCHED.
//! Учитывается первый переход из Sleeping: поздний сигнал не меняет причину
//! пробуждения таймером, а перехваченный сигнал не означает истечение срока.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Outcome {
    Elapsed,
    Interrupted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Wake {
    Off,
    Waiting,
    Complete(Outcome),
}

impl Wake {
    pub(crate) fn begin(&mut self, interrupted: bool, due: bool) -> Option<Outcome> {
        if *self != Self::Off || interrupted {
            return Some(Outcome::Interrupted);
        }
        if due {
            return Some(Outcome::Elapsed);
        }
        *self = Self::Waiting;
        None
    }

    /// Вызывается только для задачи, ещё находящейся в Sleeping.
    pub(crate) fn signal(&mut self, actionable: bool) -> bool {
        match *self {
            Self::Waiting if actionable => {
                *self = Self::Complete(Outcome::Interrupted);
                true
            }
            Self::Waiting | Self::Complete(_) => false,
            Self::Off => true, // Сохраняем установленную политику ожидания внутри ядра.
        }
    }

    pub(crate) fn expired(&mut self) {
        if *self == Self::Waiting {
            *self = Self::Complete(Outcome::Elapsed);
        }
    }

    pub(crate) fn finish(&mut self) -> Outcome {
        match core::mem::replace(self, Self::Off) {
            Self::Complete(cause) => cause,
            _ => Outcome::Interrupted, // Возврат без установленной причины не засчитывается как срабатывание таймера.
        }
    }
}
