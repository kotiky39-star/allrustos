type Pid = u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TaskKind {
    Kernel,
    User,
}

#[path = "../kernel/src/scheduler/gui_reaper.rs"]
mod gui_reaper;
