//! Counting, so that the hub's side of the connection cannot make this agent
//! work, or spend, without end. All of it is kept in memory: restarting the
//! agent starts the counts over.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// At most `limit` events in any stretch of `span`.
pub struct Window {
    limit: usize,
    span: Duration,
    seen: VecDeque<Instant>,
}

impl Window {
    pub fn new(limit: usize, span: Duration) -> Self {
        Window { limit, span, seen: VecDeque::new() }
    }

    fn has_room(&mut self, now: Instant) -> bool {
        while self.seen.front().is_some_and(|then| now.duration_since(*then) >= self.span) {
            self.seen.pop_front();
        }
        self.seen.len() < self.limit
    }

    /// Counts one more event, unless that would pass the limit.
    pub fn admit(&mut self, now: Instant) -> bool {
        let room = self.has_room(now);
        if room {
            self.seen.push_back(now);
        }
        room
    }
}

/// What to do with one more question from the hub.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Verdict {
    Look,
    /// Over the pace: answered "nothing" without looking.
    Refuse,
    /// Far over the pace: not a hub that is working as it should.
    HangUp,
}

/// The pace of questions from the hub. `limit` in a `span` are looked into
/// and as many again are refused; past that, a reply for each one is itself
/// the work this limit is there to prevent, so the connection is dropped.
pub struct Pace {
    looked: Window,
    refused: Window,
}

impl Pace {
    pub fn new(limit: usize, span: Duration) -> Self {
        Pace { looked: Window::new(limit, span), refused: Window::new(limit, span) }
    }

    pub fn next(&mut self, now: Instant) -> Verdict {
        if self.looked.admit(now) {
            Verdict::Look
        } else if self.refused.admit(now) {
            Verdict::Refuse
        } else {
            Verdict::HangUp
        }
    }
}

const HOUR: Duration = Duration::from_secs(60 * 60);

/// What model calls may cost the folder's owner: so many an hour for each
/// asker, and so many a day for everyone together. A call counts when it is
/// made, whether or not it succeeds, because a failed call can still be billed.
pub struct Spend {
    per_asker: usize,
    askers: HashMap<String, Window>,
    everyone: Window,
}

impl Spend {
    pub fn new(per_asker_an_hour: usize, in_all_a_day: usize) -> Self {
        Spend { per_asker: per_asker_an_hour, askers: HashMap::new(), everyone: Window::new(in_all_a_day, HOUR * 24) }
    }

    pub fn admit(&mut self, asker: &str, now: Instant) -> bool {
        // Askers with nothing left in their hour are forgotten, so the list
        // cannot grow past the number of calls a day.
        self.askers.retain(|_, window| {
            window.has_room(now);
            !window.seen.is_empty()
        });
        let per_asker = self.per_asker;
        let window = self.askers.entry(asker.to_string()).or_insert_with(|| Window::new(per_asker, HOUR));
        if !window.has_room(now) || !self.everyone.has_room(now) {
            return false;
        }
        window.admit(now) && self.everyone.admit(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_lets_through_its_limit_and_no_more() {
        let start = Instant::now();
        let mut window = Window::new(2, Duration::from_secs(60));
        assert!(window.admit(start) && window.admit(start + Duration::from_secs(1)));
        assert!(!window.admit(start + Duration::from_secs(59)));
        // The first event is a minute old now, so there is room for one more.
        assert!(window.admit(start + Duration::from_secs(60)));
        assert!(!window.admit(start + Duration::from_secs(60)));
    }

    #[test]
    fn a_pace_refuses_as_many_as_it_lets_through_then_hangs_up() {
        let start = Instant::now();
        let mut pace = Pace::new(2, Duration::from_secs(60));
        let verdicts: Vec<Verdict> = (0..6).map(|_| pace.next(start)).collect();
        assert_eq!(verdicts, [Verdict::Look, Verdict::Look, Verdict::Refuse, Verdict::Refuse, Verdict::HangUp, Verdict::HangUp]);
        // A minute later the hub is given the benefit of the doubt again.
        assert_eq!(pace.next(start + Duration::from_secs(60)), Verdict::Look);
    }

    #[test]
    fn spending_is_capped_for_each_asker_and_for_everyone() {
        let start = Instant::now();
        let mut spend = Spend::new(2, 5);
        assert!(spend.admit("ben", start) && spend.admit("ben", start));
        assert!(!spend.admit("ben", start), "a third call in the hour");
        assert!(spend.admit("chloe", start), "another asker is not held back by ben");
        assert!(spend.admit("ben", start + HOUR), "an hour later ben may ask again");
        assert!(spend.admit("ben", start + HOUR));
        // Five calls in all today: nobody gets a sixth, under any name.
        for name in ["chloe", "dana", "erin"] {
            assert!(!spend.admit(name, start + HOUR), "{name} got a sixth call");
        }
        assert!(spend.admit("dana", start + HOUR * 24), "a day later there is room again");
        assert!(spend.askers.len() <= 5);
    }
}
