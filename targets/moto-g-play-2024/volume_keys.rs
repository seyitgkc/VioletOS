//! Shared Power -> Audio word. GPIO5 is active low, RESIN is active high.
pub fn sample(gpio5: Option<u8>, pon: Option<u8>) -> u32 {
    match (gpio5, pon) {
        (Some(gpio), Some(pon)) => 4 | u32::from(gpio & 1 == 0) | u32::from(pon & 2),
        _ => 0,
    }
}

/// Return the counter that saw a new press, skipping invalid reads, holds,
/// startup with a button already down and simultaneous button presses.
#[cfg(any(fogona_ram_trial, test))]
pub fn edge(last_valid: u32, sample: u32) -> Option<usize> {
    match (last_valid, sample) {
        (4 | 6, 5) => Some(0),
        (4 | 5, 6) => Some(1),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_and_volume_bits_are_independent() {
        for power in [0, 1] {
            assert_eq!(sample(Some(1), Some(power)), 4);
            assert_eq!(sample(Some(0), Some(power)), 5);
            assert_eq!(sample(Some(1), Some(power | 2)), 6);
            assert_eq!(sample(Some(0), Some(power | 2)), 7);
        }
        assert_eq!(sample(None, Some(0)), 0);
        assert_eq!(sample(Some(1), None), 0);
    }

    #[test]
    fn count_edges_without_repeats_or_phantom_presses() {
        let mut last = 0;
        let mut counts = [0, 0];
        for s in [5, 4, 5, 0, 5, 5, 4, 6, 6, 4, 7, 5, 4, 6, 4] {
            if let Some(index) = edge(last, s) {
                counts[index] += 1;
            }
            if s != 0 { last = s; }
        }
        assert_eq!(counts, [1, 2]);
    }
}
