// SPDX-License-Identifier: MIT
pub struct Ledger {
    entries: Vec<i64>,
}

impl Ledger {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    pub fn record(&mut self, amount: i64) {
        self.entries.push(amount);
    }

    pub fn total(&self) -> i64 {
        self.entries.iter().sum()
    }
}

#[cfg(test)]
mod tests {
    use super::Ledger;

    #[test]
    fn sums_recorded_entries() {
        let mut ledger = Ledger::new();
        ledger.record(10);
        ledger.record(5);
        assert_eq!(ledger.total(), 15);
    }
}
