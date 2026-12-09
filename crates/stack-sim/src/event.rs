//! A bounded deterministic min-heap keyed by `(time, insertion_sequence)`.
//!
//! Ties break on insertion order, never on pointer/value ordering, so replaying
//! the same operations yields the same event order.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// One scheduled value.
#[derive(Debug, Clone)]
struct Entry<T> {
    time_us: u64,
    seq: u64,
    value: T,
}

impl<T> PartialEq for Entry<T> {
    fn eq(&self, other: &Self) -> bool {
        self.time_us == other.time_us && self.seq == other.seq
    }
}

impl<T> Eq for Entry<T> {}

impl<T> PartialOrd for Entry<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Entry<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse the comparison: BinaryHeap is a max-heap, so the earliest
        // time pops first. Insertion sequence breaks ties stably.
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// A bounded event queue with a hard cap.
#[derive(Debug)]
pub struct EventQueue<T> {
    heap: BinaryHeap<Entry<T>>,
    next_seq: u64,
    capacity: usize,
    dropped: u64,
    total_scheduled: u64,
}

impl<T> EventQueue<T> {
    /// Creates a queue with a maximum in-flight event count.
    pub fn new(capacity: usize) -> Self {
        Self {
            heap: BinaryHeap::new(),
            next_seq: 0,
            capacity: capacity.max(1),
            dropped: 0,
            total_scheduled: 0,
        }
    }

    /// Schedules a value at an absolute microsecond time. Returns false and
    /// drops it if the queue is at capacity.
    pub fn schedule(&mut self, time_us: u64, value: T) -> bool {
        if self.heap.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.total_scheduled = self.total_scheduled.saturating_add(1);
        self.heap.push(Entry {
            time_us,
            seq,
            value,
        });
        true
    }

    /// Pops the earliest `(time, value)`.
    pub fn pop(&mut self) -> Option<(u64, T)> {
        self.heap.pop().map(|entry| (entry.time_us, entry.value))
    }

    /// Earliest scheduled time without popping.
    pub fn peek_time(&self) -> Option<u64> {
        self.heap.peek().map(|entry| entry.time_us)
    }

    /// Number of queued events.
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Events dropped because of the cap.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Events ever scheduled.
    pub fn total_scheduled(&self) -> u64 {
        self.total_scheduled
    }

    /// Capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clears the queue but retains counters.
    pub fn clear(&mut self) {
        self.heap.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pops_in_time_order() {
        let mut q = EventQueue::new(16);
        q.schedule(30, "c");
        q.schedule(10, "a");
        q.schedule(20, "b");
        assert_eq!(q.peek_time(), Some(10));
        assert_eq!(q.pop(), Some((10, "a")));
        assert_eq!(q.pop(), Some((20, "b")));
        assert_eq!(q.pop(), Some((30, "c")));
        assert!(q.is_empty());
    }

    #[test]
    fn ties_are_insertion_stable() {
        let mut q = EventQueue::new(16);
        for i in 0..8 {
            q.schedule(100, i);
        }
        let order: Vec<i32> = std::iter::from_fn(|| q.pop().map(|(_, v)| v)).collect();
        assert_eq!(order, (0..8).collect::<Vec<_>>());
    }

    #[test]
    fn capacity_is_hard() {
        let mut q = EventQueue::new(2);
        assert!(q.schedule(1, 'a'));
        assert!(q.schedule(2, 'b'));
        assert!(!q.schedule(3, 'c'));
        assert_eq!(q.len(), 2);
        assert_eq!(q.dropped(), 1);
        assert_eq!(q.total_scheduled(), 2);
        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.dropped(), 1);
    }

    #[test]
    fn zero_capacity_clamped_to_one() {
        let mut q = EventQueue::new(0);
        assert!(q.schedule(1, ()));
        assert!(!q.schedule(2, ()));
        assert_eq!(q.capacity(), 1);
    }
}
