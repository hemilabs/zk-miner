//! Windows: the connections a broker session was handed and still holds.
//!
//! A connected socket reaches the broker by `WSADuplicateSocketW`, which opens a handle to it in
//! the broker's process at once (see `crate::fdpass`). From then on the connection stays open for
//! as long as the broker keeps a handle, used or not, and nothing in Windows caps how many handles
//! a process holds. The connector's pacing bounds how fast connections are made, not how many stay
//! open: a broker that kept every one it was handed would take the host's outbound ports (each
//! connection has one of its own) and its endpoints' connection slots, a few thousand in minutes.
//!
//! So the connector keeps its own handle to every socket it hands over and reads from it how many
//! handles the socket has: more than its own for as long as the broker holds one, whatever the
//! broker says or does with it. [`Handed`] counts those per endpoint against [`held_bound`]; at
//! the bound the broker gets no further connection to that endpoint until it lets one go. A socket
//! the broker let go of is closed here at the next look ([`HELD_SWEEP_EVERY`]), which is when its
//! connection closes: the connector's handle keeps it open till then. When the session ends every
//! connection still held is ended under the broker ([`Kept::end`]).

use std::time::Duration;

use tokio::time::Instant;

/// Connections to one endpoint a broker may hold beyond twice the endpoint's `max_concurrency`.
pub const HELD_SLACK: usize = 8;
/// How often a session looks for handed connections its broker has let go of.
pub const HELD_SWEEP_EVERY: Duration = Duration::from_millis(50);
/// A request that finds its endpoint at the bound looks first, but no more often than this: a
/// broker that asks without end at the bound costs a look per interval, not per request.
const LOOK_AT_BOUND_EVERY: Duration = Duration::from_millis(5);

/// How many connections to an endpoint with `max_concurrency` a broker may hold at once: an honest
/// one has at most that many requests in progress, each on a connection of its own, and keeps at
/// most that many idle ones pooled (`net::Endpoint`), so twice it and [`HELD_SLACK`] to spare.
pub fn held_bound(max_concurrency: u32) -> usize {
    (max_concurrency as usize)
        .saturating_mul(2)
        .saturating_add(HELD_SLACK)
}

/// A socket the connector kept a handle to after handing it over.
pub(super) trait Kept {
    /// Whether a handle other than the connector's is open to it: the broker still holds it.
    fn held_elsewhere(&self) -> bool;
    /// Ends its connection, whoever else holds a handle to it.
    fn end(&self);
}

impl Kept for std::os::windows::io::OwnedSocket {
    fn held_elsewhere(&self) -> bool {
        // A count that cannot be read is taken as held: the socket is then closed with the
        // session, not before.
        crate::fdpass::socket_handles(self).map_or(true, |n| n > 1)
    }

    fn end(&self) {
        crate::fdpass::end_connection(self);
    }
}

/// The sockets one session handed its broker that the broker still holds, by endpoint.
pub(super) struct Handed<S: Kept> {
    bounds: Vec<usize>,
    counts: Vec<usize>,
    held: Vec<(usize, S)>,
    looked: Instant,
    ended: bool,
}

impl<S: Kept> Handed<S> {
    /// For endpoints that may each hold `bounds[index]` at once.
    pub fn new(bounds: Vec<usize>, now: Instant) -> Self {
        Self {
            counts: vec![0; bounds.len()],
            bounds,
            held: Vec::new(),
            looked: now,
            ended: false,
        }
    }

    /// Whether the broker may be handed another connection to endpoint `index`. At the bound it
    /// looks first for ones the broker let go of.
    pub fn has_room(&mut self, index: usize, now: Instant) -> bool {
        let full = |me: &Self| me.counts.get(index) >= me.bounds.get(index);
        if full(self) && now.saturating_duration_since(self.looked) >= LOOK_AT_BOUND_EVERY {
            self.sweep(now);
        }
        !self.ended && !full(self)
    }

    /// Keeps `sock`, just handed over for endpoint `index`. After [`Self::end_all`] (the session
    /// is over) it is ended at once instead.
    pub fn keep(&mut self, index: usize, sock: S) {
        match self.counts.get_mut(index) {
            Some(count) if !self.ended => {
                *count += 1;
                self.held.push((index, sock));
            }
            _ => sock.end(),
        }
    }

    /// Closes every socket the broker no longer holds, and with it the socket's connection.
    /// Returns how many.
    pub fn sweep(&mut self, now: Instant) -> usize {
        self.looked = now;
        let before = self.held.len();
        let counts = &mut self.counts;
        self.held.retain(|(index, sock)| {
            let held = sock.held_elsewhere();
            if !held {
                counts[*index] -= 1;
            }
            held
        });
        before - self.held.len()
    }

    /// How many the broker holds.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// The session is over: every connection the broker still holds is ended and closed here, and
    /// one kept later is too.
    pub fn end_all(&mut self) {
        self.ended = true;
        for (_, sock) in self.held.drain(..) {
            sock.end();
        }
        self.counts.fill(0);
    }
}

impl<S: Kept> Drop for Handed<S> {
    fn drop(&mut self) {
        self.end_all();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    /// A socket whose other holder the test plays.
    #[derive(Clone, Default)]
    struct Fake(Rc<FakeState>);

    #[derive(Default)]
    struct FakeState {
        let_go: Cell<bool>,
        ended: Cell<bool>,
        closed: Cell<bool>,
        looks: Cell<u32>,
    }

    impl Kept for Fake {
        fn held_elsewhere(&self) -> bool {
            self.0.looks.set(self.0.looks.get() + 1);
            !self.0.let_go.get()
        }

        fn end(&self) {
            self.0.ended.set(true);
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            // The last copy is the table's: the test's own are the `Rc`s inside.
            self.0.closed.set(true);
        }
    }

    fn fake() -> (Fake, Rc<FakeState>) {
        let f = Fake::default();
        let state = f.0.clone();
        (f, state)
    }

    #[test]
    fn the_bound_is_twice_the_concurrency_and_some() {
        assert_eq!(held_bound(8), 24);
        assert_eq!(held_bound(1), 10);
        assert_eq!(held_bound(1024), 2056);
        assert_eq!(held_bound(u32::MAX), 2 * u32::MAX as usize + HELD_SLACK);
    }

    /// A broker that keeps every socket gets its bound of them for an endpoint and no more;
    /// another endpoint's are counted apart; one it lets go of is closed and makes room again.
    #[test]
    fn a_broker_holds_at_most_its_bound_for_each_endpoint() {
        let t0 = Instant::now();
        let mut handed = Handed::new(vec![2, 1], t0);
        let mut states = Vec::new();
        for _ in 0..2 {
            assert!(handed.has_room(0, t0));
            let (f, s) = fake();
            handed.keep(0, f);
            states.push(s);
        }
        assert!(!handed.has_room(0, t0), "at its bound");
        assert!(handed.has_room(1, t0), "the other endpoint has its own");
        let (f, other) = fake();
        handed.keep(1, f);
        assert!(!handed.has_room(1, t0));
        assert_eq!(handed.len(), 3);
        assert!(states.iter().all(|s| !s.closed.get() && !s.ended.get()));

        // It lets one go: the next request for that endpoint finds room, and the socket is
        // closed (not ended: nobody else holds it).
        states[0].let_go.set(true);
        let later = t0 + LOOK_AT_BOUND_EVERY;
        assert!(handed.has_room(0, later));
        assert!(states[0].closed.get() && !states[0].ended.get());
        assert!(!states[1].closed.get() && !other.closed.get());
        assert_eq!(handed.len(), 2);
        assert!(
            !handed.has_room(1, later),
            "its other endpoint is still full"
        );
    }

    /// At the bound, a flood of requests looks at the sockets once per interval, not per request.
    #[test]
    fn requests_at_the_bound_look_once_per_interval() {
        let t0 = Instant::now();
        let mut handed = Handed::new(vec![1], t0);
        let (f, state) = fake();
        handed.keep(0, f);
        let at = t0 + LOOK_AT_BOUND_EVERY;
        for _ in 0..1000 {
            assert!(!handed.has_room(0, at));
        }
        assert_eq!(state.looks.get(), 1);
        assert!(!handed.has_room(0, at + LOOK_AT_BOUND_EVERY));
        assert_eq!(state.looks.get(), 2);
        // Below the bound nothing is looked at for a request (the session's own sweep does).
        let mut roomy = Handed::new(vec![4], t0);
        let (f, state) = fake();
        roomy.keep(0, f);
        assert!(roomy.has_room(0, at + LOOK_AT_BOUND_EVERY));
        assert_eq!(state.looks.get(), 0);
    }

    /// The sweep closes exactly the sockets the broker let go of.
    #[test]
    fn a_sweep_closes_what_the_broker_let_go_of() {
        let t0 = Instant::now();
        let mut handed = Handed::new(vec![8], t0);
        let states: Vec<_> = (0..5)
            .map(|_| {
                let (f, s) = fake();
                handed.keep(0, f);
                s
            })
            .collect();
        assert_eq!(handed.sweep(t0), 0);
        states[1].let_go.set(true);
        states[4].let_go.set(true);
        assert_eq!(handed.sweep(t0), 2);
        let closed: Vec<bool> = states.iter().map(|s| s.closed.get()).collect();
        assert_eq!(closed, [false, true, false, false, true]);
        assert_eq!(handed.len(), 3);
    }

    /// When the session ends, every socket still held is ended under the broker and closed; one
    /// that arrives after (an answer written as the session ended) is too, and nothing has room.
    #[test]
    fn the_end_of_the_session_ends_every_connection_still_held() {
        let t0 = Instant::now();
        let mut handed = Handed::new(vec![4], t0);
        let (a, a_state) = fake();
        let (b, b_state) = fake();
        handed.keep(0, a);
        handed.keep(0, b);
        handed.end_all();
        for s in [&a_state, &b_state] {
            assert!(s.ended.get() && s.closed.get());
        }
        assert_eq!(handed.len(), 0);
        let (late, late_state) = fake();
        handed.keep(0, late);
        assert!(late_state.ended.get() && late_state.closed.get());
        assert!(!handed.has_room(0, t0));

        // Dropping the table ends them as well.
        let mut handed = Handed::new(vec![4], t0);
        let (c, c_state) = fake();
        handed.keep(0, c);
        drop(handed);
        assert!(c_state.ended.get() && c_state.closed.get());
    }

    /// An endpoint index the table does not have (none is ever asked for: the session checks the
    /// index first) has no room, and a socket kept for it is ended.
    #[test]
    fn an_unknown_endpoint_has_no_room() {
        let t0 = Instant::now();
        let mut handed = Handed::<Fake>::new(vec![1], t0);
        assert!(!handed.has_room(7, t0));
        let (f, state) = fake();
        handed.keep(7, f);
        assert!(state.ended.get() && state.closed.get());
    }
}
