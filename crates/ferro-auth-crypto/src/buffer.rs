use subtle::ConstantTimeEq;
pub fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() == b.len() {
        return bool::from(a.ct_eq(b));
    }
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    bool::from((diff as u64).ct_eq(&0))
}
