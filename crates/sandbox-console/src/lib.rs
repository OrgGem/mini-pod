#![forbid(unsafe_code)]
//! Shared host-side commands for the terminal and desktop consoles.

pub mod compose;
pub mod containers;
pub mod image_build;
pub mod options;
pub mod actions;

/// Explicit refreshes after a mutation supersede any older periodic poll.
#[derive(Default)]
pub struct SandboxRefresh {
    generation: u64,
    in_flight: bool,
}

impl SandboxRefresh {
    pub fn begin(&mut self) -> u64 {
        self.generation += 1;
        self.in_flight = true;
        self.generation
    }

    pub fn in_flight(&self) -> bool {
        self.in_flight
    }

    /// Only the latest request can update the list or release the poll timer.
    pub fn finish(&mut self, generation: u64) -> bool {
        if self.generation != generation || !self.in_flight {
            return false;
        }
        self.in_flight = false;
        true
    }
}

#[test]
fn an_old_poll_cannot_replace_a_post_spawn_refresh_in_either_order() {
    let mut polls = SandboxRefresh::default();
    let before = polls.begin();
    let after = polls.begin();
    assert!(!polls.finish(before));
    assert!(polls.in_flight());
    assert!(polls.finish(after));
    assert!(!polls.in_flight());
    assert!(!polls.finish(before));
}
