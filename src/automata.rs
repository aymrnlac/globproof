use std::collections::{HashMap, VecDeque};
use std::fmt;

pub const DEFAULT_STATE_CAP: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutomataError {
    StateCapExceeded { limit: usize },
}

impl fmt::Display for AutomataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AutomataError::StateCapExceeded { limit } => {
                write!(f, "DFA state cap exceeded (limit: {limit} states)")
            }
        }
    }
}

impl std::error::Error for AutomataError {}

/// 256-bit byte set for O(1) character-class operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CharSet(pub [u64; 4]);

impl CharSet {
    pub const fn empty() -> Self {
        Self([0; 4])
    }

    pub const fn single(b: u8) -> Self {
        let mut w = [0u64; 4];
        w[(b / 64) as usize] = 1u64 << (b % 64);
        Self(w)
    }

    pub fn insert(&mut self, b: u8) {
        self.0[(b / 64) as usize] |= 1u64 << (b % 64);
    }

    pub fn insert_range(&mut self, lo: u8, hi: u8) {
        if lo <= hi {
            for b in lo..=hi {
                self.insert(b);
            }
        }
    }

    pub fn printable_ascii() -> Self {
        let mut s = Self::empty();
        s.insert_range(0x20, 0x7E);
        s
    }

    pub fn contains(self, b: u8) -> bool {
        (self.0[(b / 64) as usize] & (1u64 << (b % 64))) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == [0; 4]
    }

    pub fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    pub fn intersect(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    pub fn diff(self, other: Self) -> Self {
        Self([
            self.0[0] & !other.0[0],
            self.0[1] & !other.0[1],
            self.0[2] & !other.0[2],
            self.0[3] & !other.0[3],
        ])
    }
}

/// Equivalence-class partition of the byte alphabet.
/// Every CharSet used by any pattern is an exact union of classes.
#[derive(Debug, Clone)]
pub struct Alphabet {
    pub universe: CharSet,
    pub classes: Vec<CharSet>,
    pub byte_to_class: [u16; 256],
    pub class_reps: Vec<u8>,
    pub class_order: Vec<usize>,
    pub slash_class: usize,
}

impl Alphabet {
    pub fn from_charsets(sets: &[CharSet]) -> Self {
        let mut universe = CharSet::printable_ascii();
        for &cs in sets {
            universe = universe.union(cs);
        }

        let mut classes = vec![universe];
        let slash = CharSet::single(b'/');
        Self::refine(&mut classes, slash);
        for &cs in sets {
            Self::refine(&mut classes, cs);
        }

        let mut byte_to_class = [u16::MAX; 256];
        let mut class_reps = Vec::with_capacity(classes.len());
        let mut slash_class = 0;

        for (idx, &cs) in classes.iter().enumerate() {
            if cs.contains(b'/') {
                slash_class = idx;
            }
            for b in 0u8..=255 {
                if cs.contains(b) {
                    byte_to_class[b as usize] = idx as u16;
                }
            }
            class_reps.push(pick_representative(cs));
        }

        // Order classes by human readability so BFS breaks equal-length ties cleanly.
        let mut class_order: Vec<usize> = (0..classes.len()).collect();
        class_order.sort_by_key(|&c| readability_rank(class_reps[c]));

        Self {
            universe,
            classes,
            byte_to_class,
            class_reps,
            class_order,
            slash_class,
        }
    }

    fn refine(classes: &mut Vec<CharSet>, splitter: CharSet) {
        let mut next = Vec::with_capacity(classes.len() + 2);
        for &c in classes.iter() {
            let inside = c.intersect(splitter);
            let outside = c.diff(splitter);
            if !inside.is_empty() {
                next.push(inside);
            }
            if !outside.is_empty() {
                next.push(outside);
            }
        }
        *classes = next;
    }

    pub fn num_classes(&self) -> usize {
        self.classes.len()
    }

    pub fn classes_for(&self, cs: CharSet) -> Vec<usize> {
        let mut out = Vec::new();
        for (i, &c) in self.classes.iter().enumerate() {
            if !c.intersect(cs).is_empty() {
                out.push(i);
            }
        }
        out
    }
}

fn readability_rank(b: u8) -> (u8, u8) {
    match b {
        b'a'..=b'z' => (0, b),
        b'0'..=b'9' => (1, b),
        b'.' | b'_' | b'-' => (2, b),
        b'A'..=b'Z' => (3, b),
        b'/' => (4, b),
        0x21..=0x7E => (5, b),
        b' ' => (6, b),
        _ => (7, b),
    }
}

fn pick_representative(cs: CharSet) -> u8 {
    let mut best: Option<u8> = None;
    for b in 0u8..=255 {
        if cs.contains(b) {
            best = match best {
                None => Some(b),
                Some(prev) if readability_rank(b) < readability_rank(prev) => Some(b),
                other => other,
            };
        }
    }
    best.expect("equivalence class is non-empty")
}

#[derive(Debug, Default, Clone)]
struct NfaState {
    eps: Vec<usize>,
    trans: Vec<(CharSet, usize)>,
}

#[derive(Debug, Clone, Copy)]
pub struct Frag {
    pub start: usize,
    pub accept: usize,
}

/// Thompson NFA builder.
#[derive(Debug, Default)]
pub struct Nfa {
    states: Vec<NfaState>,
}

impl Nfa {
    pub fn new() -> Self {
        Self::default()
    }

    fn new_state(&mut self) -> usize {
        let id = self.states.len();
        self.states.push(NfaState::default());
        id
    }

    pub fn empty(&mut self) -> Frag {
        let s = self.new_state();
        Frag {
            start: s,
            accept: s,
        }
    }

    pub fn charset(&mut self, cs: CharSet) -> Frag {
        let s = self.new_state();
        let a = self.new_state();
        if !cs.is_empty() {
            self.states[s].trans.push((cs, a));
        }
        Frag {
            start: s,
            accept: a,
        }
    }

    pub fn concat(&mut self, a: Frag, b: Frag) -> Frag {
        self.states[a.accept].eps.push(b.start);
        Frag {
            start: a.start,
            accept: b.accept,
        }
    }

    pub fn alt(&mut self, a: Frag, b: Frag) -> Frag {
        let s = self.new_state();
        let acc = self.new_state();
        self.states[s].eps.push(a.start);
        self.states[s].eps.push(b.start);
        self.states[a.accept].eps.push(acc);
        self.states[b.accept].eps.push(acc);
        Frag {
            start: s,
            accept: acc,
        }
    }

    pub fn star(&mut self, a: Frag) -> Frag {
        let s = self.new_state();
        let acc = self.new_state();
        self.states[s].eps.push(a.start);
        self.states[s].eps.push(acc);
        self.states[a.accept].eps.push(a.start);
        self.states[a.accept].eps.push(acc);
        Frag {
            start: s,
            accept: acc,
        }
    }

    pub fn plus(&mut self, a: Frag) -> Frag {
        let s = self.new_state();
        let acc = self.new_state();
        self.states[s].eps.push(a.start);
        self.states[a.accept].eps.push(a.start);
        self.states[a.accept].eps.push(acc);
        Frag {
            start: s,
            accept: acc,
        }
    }

    pub fn opt(&mut self, a: Frag) -> Frag {
        let s = self.new_state();
        let acc = self.new_state();
        self.states[s].eps.push(a.start);
        self.states[s].eps.push(acc);
        self.states[a.accept].eps.push(acc);
        Frag {
            start: s,
            accept: acc,
        }
    }

    fn eps_closure(&self, seeds: &[usize]) -> Vec<usize> {
        let mut seen = vec![false; self.states.len()];
        let mut stack: Vec<usize> = Vec::new();
        for &s in seeds {
            if !seen[s] {
                seen[s] = true;
                stack.push(s);
            }
        }
        let mut out = Vec::new();
        while let Some(u) = stack.pop() {
            out.push(u);
            for &v in &self.states[u].eps {
                if !seen[v] {
                    seen[v] = true;
                    stack.push(v);
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Subset-construction determinization with alphabet compression and state cap.
    pub fn to_dfa(
        &self,
        frag: Frag,
        alpha: &Alphabet,
        max_states: usize,
    ) -> Result<Dfa, AutomataError> {
        let num_classes = alpha.num_classes();
        // Pre-lower NFA transitions onto equivalence classes for fast subset stepping.
        let mut lowered: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.states.len()];
        for (u, st) in self.states.iter().enumerate() {
            for &(cs, v) in &st.trans {
                for c in alpha.classes_for(cs) {
                    lowered[u].push((c, v));
                }
            }
        }

        let start_set = self.eps_closure(&[frag.start]);
        let mut subset_ids: HashMap<Vec<usize>, usize> = HashMap::new();
        let mut subsets: Vec<Vec<usize>> = Vec::new();
        let mut accept: Vec<bool> = Vec::new();
        let mut transitions: Vec<usize> = Vec::new();

        subset_ids.insert(start_set.clone(), 0);
        accept.push(start_set.binary_search(&frag.accept).is_ok());
        subsets.push(start_set);

        let mut head = 0;
        let mut per_class: Vec<Vec<usize>> = vec![Vec::new(); num_classes];

        while head < subsets.len() {
            for bucket in &mut per_class {
                bucket.clear();
            }
            for &nfa_s in &subsets[head] {
                for &(c, target) in &lowered[nfa_s] {
                    per_class[c].push(target);
                }
            }
            for seeds in &per_class {
                let next_set = if seeds.is_empty() {
                    Vec::new()
                } else {
                    self.eps_closure(seeds)
                };
                let next_id = if let Some(&id) = subset_ids.get(&next_set) {
                    id
                } else {
                    if subsets.len() >= max_states {
                        return Err(AutomataError::StateCapExceeded { limit: max_states });
                    }
                    let id = subsets.len();
                    accept.push(next_set.binary_search(&frag.accept).is_ok());
                    subset_ids.insert(next_set.clone(), id);
                    subsets.push(next_set);
                    id
                };
                transitions.push(next_id);
            }
            head += 1;
        }

        let dfa = Dfa {
            num_classes,
            start: 0,
            accept,
            transitions,
        };
        Ok(dfa.minimize())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum BoolOp {
    Union,
    Intersect,
    Diff,
    SymDiff,
}

impl BoolOp {
    fn eval(self, a: bool, b: bool) -> bool {
        match self {
            BoolOp::Union => a || b,
            BoolOp::Intersect => a && b,
            BoolOp::Diff => a && !b,
            BoolOp::SymDiff => a ^ b,
        }
    }
}

/// Complete, minimized deterministic finite automaton over equivalence classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dfa {
    pub num_classes: usize,
    pub start: usize,
    pub accept: Vec<bool>,
    pub transitions: Vec<usize>,
}

impl Dfa {
    pub fn empty(num_classes: usize) -> Self {
        Self {
            num_classes,
            start: 0,
            accept: vec![false],
            transitions: vec![0; num_classes],
        }
    }

    /// Valid relative path language U = [^/]+('/'[^/]+)*.
    pub fn valid_paths(alpha: &Alphabet) -> Self {
        let k = alpha.num_classes();
        let slash = alpha.slash_class;
        // 0: start, 1: in_seg (accept), 2: after_slash, 3: dead
        let mut transitions = vec![3; 4 * k];
        for c in 0..k {
            if c == slash {
                transitions[c] = 3;
                transitions[k + c] = 2;
                transitions[2 * k + c] = 3;
                transitions[3 * k + c] = 3;
            } else {
                transitions[c] = 1;
                transitions[k + c] = 1;
                transitions[2 * k + c] = 1;
                transitions[3 * k + c] = 3;
            }
        }
        Self {
            num_classes: k,
            start: 0,
            accept: vec![false, true, false, false],
            transitions,
        }
    }

    pub fn num_states(&self) -> usize {
        self.accept.len()
    }

    #[inline]
    pub fn step(&self, state: usize, class: usize) -> usize {
        self.transitions[state * self.num_classes + class]
    }

    pub fn product(
        &self,
        other: &Dfa,
        op: BoolOp,
        max_states: usize,
    ) -> Result<Dfa, AutomataError> {
        debug_assert_eq!(self.num_classes, other.num_classes);
        let k = self.num_classes;
        let mut pair_ids: HashMap<(usize, usize), usize> = HashMap::new();
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        let mut accept: Vec<bool> = Vec::new();
        let mut transitions: Vec<usize> = Vec::new();

        let init = (self.start, other.start);
        pair_ids.insert(init, 0);
        pairs.push(init);
        accept.push(op.eval(self.accept[init.0], other.accept[init.1]));

        let mut head = 0;
        while head < pairs.len() {
            let (s1, s2) = pairs[head];
            for c in 0..k {
                let next = (self.step(s1, c), other.step(s2, c));
                let next_id = if let Some(&id) = pair_ids.get(&next) {
                    id
                } else {
                    if pairs.len() >= max_states {
                        return Err(AutomataError::StateCapExceeded { limit: max_states });
                    }
                    let id = pairs.len();
                    pair_ids.insert(next, id);
                    pairs.push(next);
                    accept.push(op.eval(self.accept[next.0], other.accept[next.1]));
                    id
                };
                transitions.push(next_id);
            }
            head += 1;
        }

        let dfa = Dfa {
            num_classes: k,
            start: 0,
            accept,
            transitions,
        };
        Ok(dfa.minimize())
    }

    pub fn union(&self, other: &Dfa, max_states: usize) -> Result<Dfa, AutomataError> {
        self.product(other, BoolOp::Union, max_states)
    }

    pub fn intersect(&self, other: &Dfa, max_states: usize) -> Result<Dfa, AutomataError> {
        self.product(other, BoolOp::Intersect, max_states)
    }

    pub fn diff(&self, other: &Dfa, max_states: usize) -> Result<Dfa, AutomataError> {
        self.product(other, BoolOp::Diff, max_states)
    }

    pub fn sym_diff(&self, other: &Dfa, max_states: usize) -> Result<Dfa, AutomataError> {
        self.product(other, BoolOp::SymDiff, max_states)
    }

    /// Computes L(self) · "/" · U in O(|self|) states (requires L(self) ⊆ U).
    pub fn descendants(&self, slash_class: usize) -> Dfa {
        let n = self.num_states();
        let k = self.num_classes;
        let u_need_seg = n;
        let u_in_seg = n + 1;
        let u_dead = n + 2;
        let total = n + 3;

        let mut accept = vec![false; total];
        accept[u_in_seg] = true;
        let mut transitions = vec![u_dead; total * k];

        for s in 0..n {
            for c in 0..k {
                transitions[s * k + c] = if c == slash_class && self.accept[s] {
                    u_need_seg
                } else {
                    self.step(s, c)
                };
            }
        }
        for c in 0..k {
            if c == slash_class {
                transitions[u_need_seg * k + c] = u_dead;
                transitions[u_in_seg * k + c] = u_need_seg;
            } else {
                transitions[u_need_seg * k + c] = u_in_seg;
                transitions[u_in_seg * k + c] = u_in_seg;
            }
            transitions[u_dead * k + c] = u_dead;
        }

        let dfa = Dfa {
            num_classes: k,
            start: self.start,
            accept,
            transitions,
        };
        dfa.minimize()
    }

    /// Prunes unreachable states and minimizes via Moore partition refinement.
    pub fn minimize(&self) -> Dfa {
        let k = self.num_classes;
        // 1. Reachable states from start
        let mut remap = vec![usize::MAX; self.num_states()];
        let mut order = Vec::new();
        remap[self.start] = 0;
        order.push(self.start);
        let mut head = 0;
        while head < order.len() {
            let u = order[head];
            for c in 0..k {
                let v = self.step(u, c);
                if remap[v] == usize::MAX {
                    remap[v] = order.len();
                    order.push(v);
                }
            }
            head += 1;
        }
        let n = order.len();
        let mut accept = Vec::with_capacity(n);
        let mut trans = Vec::with_capacity(n * k);
        for &u in &order {
            accept.push(self.accept[u]);
            for c in 0..k {
                trans.push(remap[self.step(u, c)]);
            }
        }

        // 2. Partition refinement
        let any_acc = accept.iter().any(|&a| a);
        let any_rej = accept.iter().any(|&a| !a);
        if !any_acc || !any_rej {
            return Dfa {
                num_classes: k,
                start: 0,
                accept: vec![any_acc],
                transitions: vec![0; k],
            };
        }

        let mut part: Vec<usize> = accept.iter().map(|&a| usize::from(a)).collect();
        let mut num_parts = 2usize;

        loop {
            let mut sig_map: HashMap<(usize, Vec<usize>), usize> = HashMap::new();
            let mut next_part = vec![0usize; n];
            let mut next_num = 0usize;
            for s in 0..n {
                let mut row = Vec::with_capacity(k);
                for c in 0..k {
                    row.push(part[trans[s * k + c]]);
                }
                let sig = (part[s], row);
                let id = *sig_map.entry(sig).or_insert_with(|| {
                    let id = next_num;
                    next_num += 1;
                    id
                });
                next_part[s] = id;
            }
            if next_num == num_parts {
                break;
            }
            part = next_part;
            num_parts = next_num;
        }

        // 3. Reorder groups canonically with start = 0
        let mut group_remap = vec![usize::MAX; num_parts];
        let mut group_rep = Vec::with_capacity(num_parts);
        let mut push_group = |g: usize, rep_state: usize| {
            if group_remap[g] == usize::MAX {
                group_remap[g] = group_rep.len();
                group_rep.push(rep_state);
            }
        };
        push_group(part[0], 0);
        for (s, &g) in part.iter().enumerate() {
            push_group(g, s);
        }

        let mut min_accept = Vec::with_capacity(num_parts);
        let mut min_trans = Vec::with_capacity(num_parts * k);
        for &rep in &group_rep {
            min_accept.push(accept[rep]);
            for c in 0..k {
                min_trans.push(group_remap[part[trans[rep * k + c]]]);
            }
        }

        Dfa {
            num_classes: k,
            start: 0,
            accept: min_accept,
            transitions: min_trans,
        }
    }

    pub fn is_empty(&self) -> bool {
        !self.accept.iter().any(|&a| a)
    }

    pub fn is_equivalent(&self, other: &Dfa, max_states: usize) -> Result<bool, AutomataError> {
        Ok(self.sym_diff(other, max_states)?.is_empty())
    }

    pub fn accepts(&self, alpha: &Alphabet, path: &str) -> bool {
        let mut state = self.start;
        for &b in path.as_bytes() {
            let c = alpha.byte_to_class[b as usize];
            if c == u16::MAX {
                return false;
            }
            state = self.step(state, c as usize);
        }
        self.accept[state]
    }

    /// BFS shortest readable concrete path accepted by this DFA.
    pub fn shortest_witness(&self, alpha: &Alphabet) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let n = self.num_states();
        let mut visited = vec![false; n];
        let mut parent: Vec<Option<(usize, usize)>> = vec![None; n];
        let mut queue = VecDeque::new();

        visited[self.start] = true;
        queue.push_back(self.start);

        while let Some(u) = queue.pop_front() {
            if self.accept[u] {
                let mut bytes = Vec::new();
                let mut cur = u;
                while let Some((prev, c)) = parent[cur] {
                    bytes.push(alpha.class_reps[c]);
                    cur = prev;
                }
                bytes.reverse();
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            for &c in &alpha.class_order {
                let v = self.step(u, c);
                if !visited[v] {
                    visited[v] = true;
                    parent[v] = Some((u, c));
                    queue.push_back(v);
                }
            }
        }
        None
    }
}
