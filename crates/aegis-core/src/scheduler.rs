//! Microkernel Task-State Table & Round-Robin Selection Model.
//!
//! Milestone M1 scope: tracks task domains, states (`Ready`/`Running`/`Faulted`), and
//! fault-restart bookkeeping in memory. Actual CPU register context switching and
//! timer-driven preemptive scheduling are implemented in Milestones M2–M3.

use crate::capability::CSpace;

pub const MAX_TASKS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    Supervisor,
    DriverDomain,
    UserTask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Blocked,
    Faulted,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    TaskTableFull,
    TaskNotFound,
    CannotRestartNonFaulted,
}

pub struct Task {
    pub tid: u16,
    pub name: &'static str,
    pub domain: Domain,
    pub state: TaskState,
    pub restarts: u32,
    pub cspace: CSpace,
}

pub struct Scheduler {
    tasks: [Option<Task>; MAX_TASKS],
    next_tid: u16,
    cursor: usize,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    pub const fn new() -> Self {
        Self {
            tasks: [const { None }; MAX_TASKS],
            next_tid: 1,
            cursor: 0,
        }
    }

    pub fn spawn(&mut self, name: &'static str, domain: Domain) -> Result<u16, SchedError> {
        for slot in self.tasks.iter_mut() {
            if slot.is_none() {
                let tid = self.next_tid;
                self.next_tid += 1;
                *slot = Some(Task {
                    tid,
                    name,
                    domain,
                    state: TaskState::Ready,
                    restarts: 0,
                    cspace: CSpace::new(),
                });
                return Ok(tid);
            }
        }
        Err(SchedError::TaskTableFull)
    }

    pub fn get(&self, tid: u16) -> Option<&Task> {
        self.tasks.iter().flatten().find(|t| t.tid == tid)
    }

    pub fn get_mut(&mut self, tid: u16) -> Option<&mut Task> {
        self.tasks.iter_mut().flatten().find(|t| t.tid == tid)
    }

    /// Select the next Ready task in deterministic round-robin order (state tracking only in M1).
    pub fn schedule_next(&mut self) -> Option<u16> {
        for _ in 0..MAX_TASKS {
            let idx = self.cursor;
            self.cursor = (self.cursor + 1) % MAX_TASKS;
            if let Some(task) = self.tasks[idx].as_mut() {
                if task.state == TaskState::Running {
                    task.state = TaskState::Ready;
                }
                if task.state == TaskState::Ready {
                    task.state = TaskState::Running;
                    return Some(task.tid);
                }
            }
        }
        None
    }

    /// Transition a task to Faulted without altering sibling task states.
    pub fn fault_task(&mut self, tid: u16) -> Result<(), SchedError> {
        let task = self.get_mut(tid).ok_or(SchedError::TaskNotFound)?;
        task.state = TaskState::Faulted;
        Ok(())
    }

    /// Reset a faulted task's CSpace and transition it back to Ready.
    pub fn restart_faulted_task(&mut self, tid: u16) -> Result<u32, SchedError> {
        let task = self.get_mut(tid).ok_or(SchedError::TaskNotFound)?;
        if task.state != TaskState::Faulted {
            return Err(SchedError::CannotRestartNonFaulted);
        }
        task.cspace = CSpace::new();
        task.state = TaskState::Ready;
        task.restarts += 1;
        Ok(task.restarts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_driver_fault_and_restarts_cleanly() {
        let mut sched = Scheduler::new();
        let sup = sched.spawn("supervisor", Domain::Supervisor).unwrap();
        let drv = sched.spawn("virtio-blk", Domain::DriverDomain).unwrap();
        let app = sched.spawn("user-app", Domain::UserTask).unwrap();

        assert_eq!(sched.schedule_next(), Some(sup));
        assert_eq!(sched.schedule_next(), Some(drv));

        sched.fault_task(drv).unwrap();
        assert_eq!(sched.get(drv).unwrap().state, TaskState::Faulted);
        assert_eq!(sched.schedule_next(), Some(app));

        let restarts = sched.restart_faulted_task(drv).unwrap();
        assert_eq!(restarts, 1);
        assert_eq!(sched.get(drv).unwrap().state, TaskState::Ready);
    }
}
