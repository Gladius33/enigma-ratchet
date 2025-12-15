use std::collections::{HashMap, VecDeque};

use crate::types::{DhPublic, MessageKey};

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct SkippedKeyId {
    dh: DhPublic,
    n: u32,
}

pub(crate) struct SkippedKeyStore {
    map: HashMap<SkippedKeyId, MessageKey>,
    order: VecDeque<SkippedKeyId>,
    limit: usize,
}

impl SkippedKeyStore {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            limit,
        }
    }

    pub(crate) fn insert(&mut self, dh: DhPublic, n: u32, key: MessageKey) {
        let id = SkippedKeyId { dh, n };
        if self.map.contains_key(&id) {
            self.order.retain(|item| item != &id);
        }
        self.evict_if_needed();
        self.order.push_back(id);
        self.map.insert(id, key);
    }

    pub(crate) fn take(&mut self, dh: DhPublic, n: u32) -> Option<MessageKey> {
        let id = SkippedKeyId { dh, n };
        if let Some(key) = self.map.remove(&id) {
            self.order.retain(|item| item != &id);
            return Some(key);
        }
        None
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    fn evict_if_needed(&mut self) {
        while self.map.len() >= self.limit {
            if let Some(id) = self.order.pop_front() {
                self.map.remove(&id);
            } else {
                break;
            }
        }
    }
}
